import QRCode from "qrcode";
import type { ResolvedConfig } from "./config.js";
import { hashToken, newId, randomToken, SecretBox } from "./crypto.js";
import { AuthError } from "./errors.js";
import { buildEmail } from "./mailer.js";
import { assertStrongPassword, burnTime, hashPassword, needsRehash, verifyPassword } from "./password.js";
import type { RateRule } from "./rate-limit.js";
import {
  DuplicateEmailError,
  type AuditRecord,
  type Role,
  type SessionRecord,
  type TokenPurpose,
  type UserRecord,
} from "./store/types.js";
import {
  generateBackupCodes,
  generateTotpSecret,
  normalizeBackupCode,
  otpauthUrl,
  verifyTotp,
} from "./totp.js";

/** Who is making the request. Used for rate limits and the audit log. */
export interface RequestContext {
  ip: string | null;
  userAgent: string | null;
}

/** What's safe to send to the browser about a user. Never includes hashes or secrets. */
export interface PublicUser {
  id: string;
  email: string;
  emailVerified: boolean;
  role: Role;
  twoFactorEnabled: boolean;
  createdAt: number;
}

export type LoginResult =
  | { type: "session"; token: string; user: PublicUser; expiresAt: number; persistent: boolean }
  | { type: "two_factor"; challenge: string; expiresAt: number };

const MIN = 60_000;
const TTL: Record<TokenPurpose, number> = {
  verify_email: 24 * 60 * MIN,
  reset_password: 60 * MIN,
  change_email: 60 * MIN,
  login_2fa: 5 * MIN,
};
/** Don't write "last seen" to the database on every request. */
const TOUCH_INTERVAL = 5 * MIN;

export function toPublicUser(u: UserRecord): PublicUser {
  return {
    id: u.id,
    email: u.email,
    emailVerified: u.emailVerifiedAt !== null,
    role: u.role,
    twoFactorEnabled: u.totpEnabledAt !== null,
    createdAt: u.createdAt,
  };
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function normalizeEmail(email: unknown): string {
  if (typeof email !== "string") throw new AuthError("INVALID_INPUT", "Email is required.");
  const clean = email.trim().toLowerCase();
  if (clean.length > 254 || !EMAIL_RE.test(clean)) {
    throw new AuthError("INVALID_INPUT", "Please enter a valid email address.");
  }
  return clean;
}

/**
 * All account logic lives here, independent of Express, so it can be
 * tested directly and reused with other frameworks later.
 */
export class AuthService {
  private readonly box: SecretBox;

  constructor(readonly config: ResolvedConfig) {
    this.box = new SecretBox(config.secret);
  }

  private get store() {
    return this.config.store;
  }

  private now() {
    return this.config.now();
  }

  // ---------------------------------------------------------------- helpers

  private async limit(key: string, rule: RateRule) {
    const r = await this.config.rateLimiter.hit(key, rule.limit, rule.windowMs);
    if (!r.allowed) {
      throw new AuthError(
        "RATE_LIMITED",
        "Too many attempts. Please wait a few minutes and try again.",
        Math.ceil(r.retryAfterMs / 1000),
      );
    }
  }

  async audit(userId: string | null, event: string, ctx: RequestContext, detail?: string) {
    const entry: AuditRecord = {
      userId,
      event,
      ip: ctx.ip,
      userAgent: ctx.userAgent?.slice(0, 300) ?? null,
      detail: detail ?? null,
      createdAt: this.now(),
    };
    // A logged-out event for a user that no longer exists can't reference them.
    if (userId) await this.store.addAudit(entry);
    this.config.onEvent?.({ type: event, userId, ip: ctx.ip, detail });
  }

  private link(page: string, token: string) {
    // The token goes after "#" so it is never sent to the server in the
    // URL, and never shows up in access logs or Referer headers.
    return `${this.config.baseUrl}${this.config.mountPath}/${page}#token=${encodeURIComponent(token)}`;
  }

  private async issueToken(userId: string, purpose: TokenPurpose, data: string | null = null) {
    const token = randomToken();
    const now = this.now();
    await this.store.createToken({
      id: hashToken(token),
      userId,
      purpose,
      data,
      createdAt: now,
      expiresAt: now + TTL[purpose],
    });
    return { token, expiresAt: now + TTL[purpose] };
  }

  private async send(to: string, subject: string, paragraphs: string[], action?: { label: string; url: string }) {
    if (!this.config.mailer) return;
    await this.config.mailer.send(buildEmail(this.config.appName, to, subject, paragraphs, action));
  }

  private async getUser(userId: string): Promise<UserRecord> {
    const user = await this.store.findUserById(userId);
    if (!user) throw new AuthError("UNAUTHENTICATED", "Please sign in.");
    return user;
  }

  /** Re-check the password (and 2FA code, if on) before dangerous actions. */
  private async confirmIdentity(user: UserRecord, password: unknown, code: unknown, ctx: RequestContext) {
    await this.limit(`sensitive:${user.id}`, this.config.rateLimits.sensitivePerUser);
    if (typeof password !== "string" || !(await verifyPassword(user.passwordHash, password))) {
      await this.audit(user.id, "reauth_failed", ctx);
      throw new AuthError("INVALID_CREDENTIALS", "Your password is incorrect.");
    }
    if (user.totpEnabledAt !== null) {
      if (typeof code !== "string" || !code.trim()) {
        throw new AuthError("TWO_FACTOR_REQUIRED", "Enter a code from your authenticator app.");
      }
      if (!(await this.checkSecondFactor(user, code))) {
        await this.audit(user.id, "reauth_failed", ctx, "2fa");
        throw new AuthError("INVALID_CODE", "That code is not valid.");
      }
    }
  }

  /** Accepts a current TOTP code or an unused backup code. */
  private async checkSecondFactor(user: UserRecord, code: string): Promise<boolean> {
    if (!user.totpSecretEnc) return false;
    if (/^\s*\d[\d\s]*$/.test(code)) {
      const step = verifyTotp(this.box.decrypt(user.totpSecretEnc), code, this.now());
      return step !== null && (await this.store.claimTotpStep(user.id, step));
    }
    const normalized = normalizeBackupCode(code);
    return normalized.length === 12 &&
      (await this.store.useBackupCode(user.id, hashToken(normalized), this.now()));
  }

  // ------------------------------------------------------- signup & verify

  /**
   * With email verification on, the response is the same whether or not the
   * email is already registered, so the signup form can't be used to find
   * out who has an account. The owner of an existing account gets a heads-up
   * email instead.
   */
  async signup(emailInput: unknown, password: unknown, ctx: RequestContext): Promise<{ user?: PublicUser }> {
    await this.limit(`signup:${ctx.ip}`, this.config.rateLimits.signupPerIp);
    const email = normalizeEmail(emailInput);
    const pw = await assertStrongPassword(password, this.config.password, email, this.config.fetchImpl);
    const now = this.now();
    const user: UserRecord = {
      id: newId(),
      email,
      emailVerifiedAt: null,
      passwordHash: await hashPassword(pw),
      role: this.config.defaultRole,
      totpSecretEnc: null,
      totpEnabledAt: null,
      totpLastStep: null,
      createdAt: now,
      updatedAt: now,
    };
    try {
      await this.store.createUser(user);
    } catch (err) {
      if (!(err instanceof DuplicateEmailError)) throw err;
      if (!this.config.requireEmailVerification) {
        throw new AuthError("EMAIL_TAKEN", "An account with that email already exists.");
      }
      const existing = await this.store.findUserByEmail(email);
      if (existing) {
        await this.limitEmail(email);
        await this.send(email, "Someone tried to sign up with your email", [
          "Someone (hopefully you) tried to create a new account with this email address, but you already have one.",
          "If it was you, just sign in. If you forgot your password, you can reset it from the sign-in page. If it wasn't you, you can ignore this email.",
        ], { label: "Sign in", url: `${this.config.baseUrl}${this.config.mountPath}/login` });
      }
      return {};
    }
    await this.audit(user.id, "signup", ctx);
    if (this.config.requireEmailVerification) {
      await this.sendVerificationEmail(user);
      return {};
    }
    return { user: toPublicUser(user) };
  }

  private async limitEmail(email: string) {
    await this.limit(`email:${email}`, this.config.rateLimits.emailPerAddress);
  }

  private async sendVerificationEmail(user: UserRecord) {
    await this.limitEmail(user.email);
    await this.store.deleteUserTokens(user.id, "verify_email");
    const { token } = await this.issueToken(user.id, "verify_email");
    await this.send(user.email, "Confirm your email address", [
      `Welcome to ${this.config.appName}! Please confirm your email address to finish setting up your account.`,
      "This link expires in 24 hours. If you didn't sign up, you can ignore this email.",
    ], { label: "Confirm email", url: this.link("verify", token) });
  }

  /** Always succeeds from the caller's view, so it reveals nothing about accounts. */
  async resendVerification(emailInput: unknown, ctx: RequestContext) {
    await this.limit(`signup:${ctx.ip}`, this.config.rateLimits.signupPerIp);
    const user = await this.store.findUserByEmail(normalizeEmail(emailInput));
    if (user && user.emailVerifiedAt === null) {
      await this.sendVerificationEmail(user).catch((e) => {
        if (!(e instanceof AuthError)) throw e; // swallow rate limits silently
      });
    }
  }

  async verifyEmail(token: unknown, ctx: RequestContext): Promise<PublicUser> {
    if (typeof token !== "string") throw new AuthError("INVALID_TOKEN", "This link is invalid or has expired.");
    const record = await this.store.consumeToken(hashToken(token), "verify_email", this.now());
    if (!record) throw new AuthError("INVALID_TOKEN", "This link is invalid or has expired.");
    await this.store.updateUser(record.userId, { emailVerifiedAt: this.now() }, this.now());
    await this.audit(record.userId, "email_verified", ctx);
    return toPublicUser(await this.getUser(record.userId));
  }

  // ------------------------------------------------------------ login flow

  async login(emailInput: unknown, password: unknown, remember: boolean, ctx: RequestContext): Promise<LoginResult> {
    await this.limit(`login-ip:${ctx.ip}`, this.config.rateLimits.loginPerIp);
    const email = normalizeEmail(emailInput);
    // Counted for every email, registered or not, so the limit itself leaks nothing.
    await this.limit(`login-email:${email}`, this.config.rateLimits.loginPerEmail);
    if (typeof password !== "string" || password.length === 0 || password.length > 1024) {
      throw new AuthError("INVALID_CREDENTIALS", "Incorrect email or password.");
    }

    const user = await this.store.findUserByEmail(email);
    if (!user) {
      await burnTime(password);
      throw new AuthError("INVALID_CREDENTIALS", "Incorrect email or password.");
    }
    if (!(await verifyPassword(user.passwordHash, password))) {
      await this.audit(user.id, "login_failed", ctx);
      throw new AuthError("INVALID_CREDENTIALS", "Incorrect email or password.");
    }
    if (needsRehash(user.passwordHash)) {
      await this.store.updateUser(user.id, { passwordHash: await hashPassword(password) }, this.now());
    }
    if (this.config.requireEmailVerification && user.emailVerifiedAt === null) {
      throw new AuthError("EMAIL_NOT_VERIFIED", "Please confirm your email address first. Check your inbox for the link.");
    }

    if (user.totpEnabledAt !== null) {
      const { token, expiresAt } = await this.issueToken(user.id, "login_2fa", remember ? "remember" : null);
      await this.audit(user.id, "login_password_ok", ctx);
      return { type: "two_factor", challenge: token, expiresAt };
    }

    await this.config.rateLimiter.reset(`login-email:${email}`);
    return this.startSession(user, remember, ctx);
  }

  async completeTwoFactorLogin(challenge: unknown, code: unknown, ctx: RequestContext): Promise<LoginResult> {
    if (typeof challenge !== "string" || typeof code !== "string") {
      throw new AuthError("INVALID_TOKEN", "Your sign-in attempt expired. Please sign in again.");
    }
    const id = hashToken(challenge);
    await this.limit(`2fa:${id}`, this.config.rateLimits.twoFactor);
    const record = await this.store.findToken(id, "login_2fa", this.now());
    if (!record) throw new AuthError("INVALID_TOKEN", "Your sign-in attempt expired. Please sign in again.");
    const user = await this.getUser(record.userId);
    if (!(await this.checkSecondFactor(user, code))) {
      await this.audit(user.id, "login_2fa_failed", ctx);
      throw new AuthError("INVALID_CODE", "That code is not valid. Try the newest code from your app.");
    }
    // Consume only after success; a concurrent request that loses the race fails here.
    if (!(await this.store.consumeToken(id, "login_2fa", this.now()))) {
      throw new AuthError("INVALID_TOKEN", "Your sign-in attempt expired. Please sign in again.");
    }
    await this.config.rateLimiter.reset(`login-email:${user.email}`);
    return this.startSession(user, record.data === "remember", ctx);
  }

  private async startSession(user: UserRecord, remember: boolean, ctx: RequestContext): Promise<LoginResult> {
    const token = randomToken();
    const now = this.now();
    const expiresAt = now + (remember ? this.config.rememberMeTtlMs : this.config.sessionTtlMs);
    await this.store.createSession({
      id: hashToken(token),
      userId: user.id,
      createdAt: now,
      lastSeenAt: now,
      expiresAt,
      ip: ctx.ip,
      userAgent: ctx.userAgent?.slice(0, 300) ?? null,
    });
    await this.audit(user.id, "login", ctx);
    return { type: "session", token, user: toPublicUser(user), expiresAt, persistent: remember };
  }

  /** Look up the user for a session cookie. Returns null if missing or expired. */
  async authenticate(token: string | undefined): Promise<{ user: UserRecord; session: SessionRecord } | null> {
    if (!token || token.length > 200) return null;
    const id = hashToken(token);
    const session = await this.store.findSession(id);
    if (!session) return null;
    const now = this.now();
    if (session.expiresAt <= now) {
      await this.store.deleteSession(id);
      return null;
    }
    const user = await this.store.findUserById(session.userId);
    if (!user) return null;
    if (now - session.lastSeenAt > TOUCH_INTERVAL) {
      await this.store.touchSession(id, now);
      session.lastSeenAt = now;
    }
    return { user, session };
  }

  async logout(token: string | undefined, ctx: RequestContext) {
    if (!token) return;
    const id = hashToken(token);
    const session = await this.store.findSession(id);
    await this.store.deleteSession(id);
    if (session) await this.audit(session.userId, "logout", ctx);
  }

  /** Sign out every device, optionally keeping the current one. */
  async logoutAll(userId: string, keepSessionId: string | undefined, ctx: RequestContext) {
    const n = await this.store.deleteUserSessions(userId, keepSessionId);
    await this.audit(userId, "logout_all", ctx, `${n} session(s)`);
    return n;
  }

  async listSessions(userId: string, currentSessionId?: string) {
    const sessions = await this.store.listUserSessions(userId);
    return sessions
      .filter((s) => s.expiresAt > this.now())
      .map((s) => ({
        // A short public id: enough to revoke, useless as a login token.
        id: s.id.slice(0, 16),
        current: s.id === currentSessionId,
        createdAt: s.createdAt,
        lastSeenAt: s.lastSeenAt,
        expiresAt: s.expiresAt,
        ip: s.ip,
        userAgent: s.userAgent,
      }));
  }

  async revokeSession(userId: string, publicId: string, ctx: RequestContext) {
    const sessions = await this.store.listUserSessions(userId);
    const match = sessions.find((s) => s.id.slice(0, 16) === publicId);
    if (!match) throw new AuthError("NOT_FOUND", "That session was not found.");
    await this.store.deleteSession(match.id);
    await this.audit(userId, "session_revoked", ctx);
  }

  // -------------------------------------------------------------- passwords

  /** Always succeeds from the caller's view, so it reveals nothing about accounts. */
  async forgotPassword(emailInput: unknown, ctx: RequestContext) {
    await this.limit(`signup:${ctx.ip}`, this.config.rateLimits.signupPerIp);
    const email = normalizeEmail(emailInput);
    const user = await this.store.findUserByEmail(email);
    if (!user || !this.config.mailer) return;
    try {
      await this.limitEmail(email);
    } catch {
      return;
    }
    await this.store.deleteUserTokens(user.id, "reset_password");
    const { token } = await this.issueToken(user.id, "reset_password");
    await this.audit(user.id, "password_reset_requested", ctx);
    await this.send(email, "Reset your password", [
      "We received a request to reset the password for your account.",
      "This link expires in 1 hour and can only be used once. If you didn't ask for this, you can ignore this email. Your password won't change.",
    ], { label: "Choose a new password", url: this.link("reset", token) });
  }

  async resetPassword(token: unknown, newPassword: unknown, ctx: RequestContext) {
    if (typeof token !== "string") throw new AuthError("INVALID_TOKEN", "This link is invalid or has expired.");
    const id = hashToken(token);
    const preview = await this.store.findToken(id, "reset_password", this.now());
    if (!preview) throw new AuthError("INVALID_TOKEN", "This link is invalid or has expired.");
    const user = await this.getUser(preview.userId);
    // Validate before consuming, so a weak password doesn't burn the link.
    const pw = await assertStrongPassword(newPassword, this.config.password, user.email, this.config.fetchImpl);
    if (!(await this.store.consumeToken(id, "reset_password", this.now()))) {
      throw new AuthError("INVALID_TOKEN", "This link is invalid or has expired.");
    }
    await this.store.updateUser(user.id, {
      passwordHash: await hashPassword(pw),
      // Clicking the emailed link proves they own the inbox.
      emailVerifiedAt: user.emailVerifiedAt ?? this.now(),
    }, this.now());
    // Anyone who was signed in with the old password is kicked out.
    await this.store.deleteUserSessions(user.id);
    await this.audit(user.id, "password_reset", ctx);
    await this.send(user.email, "Your password was changed", [
      "The password for your account was just reset and all devices were signed out.",
      "If you didn't do this, reset your password again right away and contact us.",
    ]);
  }

  async changePassword(userId: string, current: unknown, next: unknown, keepSessionId: string | undefined, ctx: RequestContext) {
    const user = await this.getUser(userId);
    await this.limit(`sensitive:${user.id}`, this.config.rateLimits.sensitivePerUser);
    if (typeof current !== "string" || !(await verifyPassword(user.passwordHash, current))) {
      await this.audit(user.id, "reauth_failed", ctx);
      throw new AuthError("INVALID_CREDENTIALS", "Your current password is incorrect.");
    }
    const pw = await assertStrongPassword(next, this.config.password, user.email, this.config.fetchImpl);
    await this.store.updateUser(user.id, { passwordHash: await hashPassword(pw) }, this.now());
    await this.store.deleteUserSessions(user.id, keepSessionId);
    await this.audit(user.id, "password_changed", ctx);
    await this.send(user.email, "Your password was changed", [
      "The password for your account was just changed, and your other devices were signed out.",
      "If you didn't do this, reset your password right away.",
    ]);
  }

  // ----------------------------------------------------------- email change

  async requestEmailChange(userId: string, password: unknown, newEmailInput: unknown, ctx: RequestContext) {
    const user = await this.getUser(userId);
    await this.confirmIdentity(user, password, undefined, ctx);
    const newEmail = normalizeEmail(newEmailInput);
    if (newEmail === user.email) throw new AuthError("INVALID_INPUT", "That is already your email address.");
    await this.limitEmail(newEmail);
    if (!this.config.mailer) throw new AuthError("FORBIDDEN", "Email changes are not available on this site.");
    const taken = await this.store.findUserByEmail(newEmail);
    if (taken) {
      // Same response as success, so this can't be used to probe for accounts.
      await this.send(newEmail, "Email change request", [
        `Someone asked to move a ${this.config.appName} account to this address, but it already belongs to an account. No changes were made.`,
      ]);
      return;
    }
    await this.store.deleteUserTokens(user.id, "change_email");
    const { token } = await this.issueToken(user.id, "change_email", newEmail);
    await this.audit(user.id, "email_change_requested", ctx);
    await this.send(newEmail, "Confirm your new email address", [
      `Please confirm that you want to use this address for your ${this.config.appName} account.`,
      "This link expires in 1 hour.",
    ], { label: "Confirm new email", url: this.link("confirm-email", token) });
  }

  async confirmEmailChange(token: unknown, ctx: RequestContext): Promise<PublicUser> {
    if (typeof token !== "string") throw new AuthError("INVALID_TOKEN", "This link is invalid or has expired.");
    const record = await this.store.consumeToken(hashToken(token), "change_email", this.now());
    if (!record?.data) throw new AuthError("INVALID_TOKEN", "This link is invalid or has expired.");
    const user = await this.getUser(record.userId);
    const oldEmail = user.email;
    try {
      await this.store.updateUser(user.id, { email: record.data, emailVerifiedAt: this.now() }, this.now());
    } catch (err) {
      if (err instanceof DuplicateEmailError) {
        throw new AuthError("EMAIL_TAKEN", "That email address is now used by another account.");
      }
      throw err;
    }
    await this.audit(user.id, "email_changed", ctx);
    await this.send(oldEmail, "Your email address was changed", [
      `The email for your ${this.config.appName} account was changed to ${record.data}.`,
      "If you didn't do this, contact us right away.",
    ]);
    return toPublicUser(await this.getUser(user.id));
  }

  // ------------------------------------------------------------------- 2FA

  /** Step 1: create a secret and show it as a QR code. Not active until confirmed. */
  async beginTwoFactorSetup(userId: string) {
    const user = await this.getUser(userId);
    if (user.totpEnabledAt !== null) {
      throw new AuthError("TWO_FACTOR_ALREADY_ENABLED", "Two-factor sign-in is already on.");
    }
    const secret = generateTotpSecret();
    await this.store.updateUser(user.id, { totpSecretEnc: this.box.encrypt(secret), totpLastStep: null }, this.now());
    const uri = otpauthUrl(secret, user.email, this.config.appName);
    return { secret, otpauthUrl: uri, qrCodeDataUrl: await QRCode.toDataURL(uri, { margin: 1, width: 220 }) };
  }

  /** Step 2: prove the app works by entering a code. Returns backup codes, shown once. */
  async enableTwoFactor(userId: string, code: unknown, ctx: RequestContext) {
    const user = await this.getUser(userId);
    await this.limit(`sensitive:${user.id}`, this.config.rateLimits.sensitivePerUser);
    if (user.totpEnabledAt !== null) {
      throw new AuthError("TWO_FACTOR_ALREADY_ENABLED", "Two-factor sign-in is already on.");
    }
    if (!user.totpSecretEnc) throw new AuthError("INVALID_INPUT", "Start two-factor setup first.");
    const step = typeof code === "string" ? verifyTotp(this.box.decrypt(user.totpSecretEnc), code, this.now()) : null;
    if (step === null || !(await this.store.claimTotpStep(user.id, step))) {
      throw new AuthError("INVALID_CODE", "That code is not valid. Check your phone's clock and try the newest code.");
    }
    await this.store.updateUser(user.id, { totpEnabledAt: this.now() }, this.now());
    const backupCodes = await this.newBackupCodes(user.id);
    await this.audit(user.id, "2fa_enabled", ctx);
    await this.send(user.email, "Two-factor sign-in is on", [
      "Two-factor sign-in was turned on for your account. You'll now need a code from your authenticator app when you sign in.",
      "If you didn't do this, reset your password right away.",
    ]);
    return { backupCodes };
  }

  async disableTwoFactor(userId: string, password: unknown, code: unknown, ctx: RequestContext) {
    const user = await this.getUser(userId);
    if (user.totpEnabledAt === null) throw new AuthError("TWO_FACTOR_NOT_ENABLED", "Two-factor sign-in is not on.");
    await this.confirmIdentity(user, password, code, ctx);
    await this.store.updateUser(user.id, { totpSecretEnc: null, totpEnabledAt: null, totpLastStep: null }, this.now());
    await this.store.replaceBackupCodes(user.id, []);
    await this.audit(user.id, "2fa_disabled", ctx);
    await this.send(user.email, "Two-factor sign-in was turned off", [
      "Two-factor sign-in was turned off for your account.",
      "If you didn't do this, reset your password and turn it back on right away.",
    ]);
  }

  async regenerateBackupCodes(userId: string, password: unknown, code: unknown, ctx: RequestContext) {
    const user = await this.getUser(userId);
    if (user.totpEnabledAt === null) throw new AuthError("TWO_FACTOR_NOT_ENABLED", "Two-factor sign-in is not on.");
    await this.confirmIdentity(user, password, code, ctx);
    const backupCodes = await this.newBackupCodes(user.id);
    await this.audit(user.id, "backup_codes_regenerated", ctx);
    return { backupCodes };
  }

  private async newBackupCodes(userId: string) {
    const codes = generateBackupCodes();
    await this.store.replaceBackupCodes(userId, codes.map((c) => hashToken(normalizeBackupCode(c))));
    return codes;
  }

  // ------------------------------------------------- account data & deletion

  /** Everything stored about the user, minus secrets (a GDPR-style data export). */
  async exportData(userId: string, ctx: RequestContext) {
    const user = await this.getUser(userId);
    await this.audit(user.id, "data_exported", ctx);
    return {
      exportedAt: new Date(this.now()).toISOString(),
      account: {
        ...toPublicUser(user),
        emailVerifiedAt: user.emailVerifiedAt,
        twoFactorEnabledAt: user.totpEnabledAt,
        backupCodesRemaining: await this.store.countBackupCodes(user.id),
        updatedAt: user.updatedAt,
      },
      sessions: await this.listSessions(user.id),
      securityLog: (await this.store.listAudit(user.id, 500)).map(({ event, ip, userAgent, detail, createdAt }) => ({
        event, ip, userAgent, detail, at: new Date(createdAt).toISOString(),
      })),
    };
  }

  /** Permanently deletes the account and everything linked to it. */
  async deleteAccount(userId: string, password: unknown, code: unknown, ctx: RequestContext) {
    const user = await this.getUser(userId);
    await this.confirmIdentity(user, password, code, ctx);
    await this.store.deleteUser(user.id);
    this.config.onEvent?.({ type: "account_deleted", userId: user.id, ip: ctx.ip });
    await this.send(user.email, "Your account was deleted", [
      `Your ${this.config.appName} account and its data have been permanently deleted.`,
      "Thanks for being a member.",
    ]);
  }

  // ------------------------------------------------------------------ admin

  async listUsers(limit = 50, offset = 0) {
    const users = await this.store.listUsers(Math.min(Math.max(limit, 1), 200), Math.max(offset, 0));
    return users.map(toPublicUser);
  }

  async setRole(adminId: string, userId: string, role: unknown, ctx: RequestContext) {
    if (typeof role !== "string" || !/^[a-z][a-z0-9_-]{0,31}$/.test(role)) {
      throw new AuthError("INVALID_INPUT", "Role must be a short lowercase name like \"member\" or \"admin\".");
    }
    if (adminId === userId && role !== "admin") {
      throw new AuthError("FORBIDDEN", "You can't remove your own admin role.");
    }
    const user = await this.store.findUserById(userId);
    if (!user) throw new AuthError("NOT_FOUND", "User not found.");
    await this.store.updateUser(userId, { role }, this.now());
    await this.audit(userId, "role_changed", ctx, `${user.role} -> ${role} by ${adminId}`);
    return toPublicUser({ ...user, role });
  }
}
