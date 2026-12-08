/**
 * Storage interface. Anything that implements AuthStore can hold the
 * accounts: the built-in SQL store (SQLite or Postgres), or your own
 * adapter for MySQL, MongoDB, etc. All timestamps are Unix milliseconds.
 */
export type Role = string; // "member" | "admin" | anything your app needs

export interface UserRecord {
  id: string;
  email: string;
  emailVerifiedAt: number | null;
  passwordHash: string;
  role: Role;
  /** AES-GCM encrypted TOTP seed. Present but not enabled = setup in progress. */
  totpSecretEnc: string | null;
  totpEnabledAt: number | null;
  totpLastStep: number | null;
  createdAt: number;
  updatedAt: number;
}

export interface SessionRecord {
  /** SHA-256 of the cookie token, never the token itself. */
  id: string;
  userId: string;
  createdAt: number;
  lastSeenAt: number;
  expiresAt: number;
  ip: string | null;
  userAgent: string | null;
}

export type TokenPurpose = "verify_email" | "reset_password" | "change_email" | "login_2fa";

export interface TokenRecord {
  /** SHA-256 of the token sent to the user. */
  id: string;
  userId: string;
  purpose: TokenPurpose;
  /** Extra data, e.g. the new address for change_email. */
  data: string | null;
  expiresAt: number;
  createdAt: number;
}

export interface AuditRecord {
  id?: number;
  userId: string | null;
  event: string;
  ip: string | null;
  userAgent: string | null;
  detail: string | null;
  createdAt: number;
}

export type UserPatch = Partial<
  Pick<
    UserRecord,
    "email" | "emailVerifiedAt" | "passwordHash" | "role" | "totpSecretEnc" | "totpEnabledAt" | "totpLastStep"
  >
>;

export class DuplicateEmailError extends Error {
  constructor() {
    super("email already registered");
  }
}

export interface AuthStore {
  /** Create tables if they don't exist. Safe to call on every start. */
  migrate(): Promise<void>;
  close(): Promise<void>;

  /** Throws DuplicateEmailError if the email is taken. */
  createUser(user: UserRecord): Promise<void>;
  findUserById(id: string): Promise<UserRecord | null>;
  findUserByEmail(email: string): Promise<UserRecord | null>;
  /** Throws DuplicateEmailError if changing email to a taken one. */
  updateUser(id: string, patch: UserPatch, now: number): Promise<void>;
  /** Removes the user and everything linked to them (sessions, tokens, codes, audit). */
  deleteUser(id: string): Promise<void>;
  listUsers(limit: number, offset: number): Promise<UserRecord[]>;
  /**
   * Atomically record a TOTP step as used. Returns false if this step (or a
   * later one) was already used, which blocks replaying a code.
   */
  claimTotpStep(userId: string, step: number): Promise<boolean>;

  createSession(session: SessionRecord): Promise<void>;
  findSession(id: string): Promise<SessionRecord | null>;
  touchSession(id: string, lastSeenAt: number): Promise<void>;
  deleteSession(id: string): Promise<void>;
  /** Delete all of a user's sessions, optionally keeping one. */
  deleteUserSessions(userId: string, exceptId?: string): Promise<number>;
  listUserSessions(userId: string): Promise<SessionRecord[]>;

  createToken(token: TokenRecord): Promise<void>;
  findToken(id: string, purpose: TokenPurpose, now: number): Promise<TokenRecord | null>;
  /** Atomically delete and return a valid token, so it can only be used once. */
  consumeToken(id: string, purpose: TokenPurpose, now: number): Promise<TokenRecord | null>;
  deleteUserTokens(userId: string, purpose: TokenPurpose): Promise<void>;

  replaceBackupCodes(userId: string, codeHashes: string[]): Promise<void>;
  /** Atomically mark an unused code as used. Returns false if invalid or used. */
  useBackupCode(userId: string, codeHash: string, now: number): Promise<boolean>;
  countBackupCodes(userId: string): Promise<number>;

  addAudit(entry: AuditRecord): Promise<void>;
  listAudit(userId: string, limit: number): Promise<AuditRecord[]>;

  /** Remove expired sessions and tokens. Returns how many rows were removed. */
  deleteExpired(now: number): Promise<number>;
}
