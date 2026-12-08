import request from "supertest";
import { beforeEach, describe, expect, it } from "vitest";
import { currentStep, totpAt } from "../src/totp.js";
import { client, member, PASSWORD, setup } from "./helpers.js";

let t: ReturnType<typeof setup>;
beforeEach(async () => {
  t = setup();
  await t.ready;
});

const totpNow = (secret: string) => totpAt(secret, currentStep(t.clock.now));

describe("signup, email verification and login", () => {
  it("runs the full happy path with a secure, HttpOnly cookie", async () => {
    const c = await client(t.app);
    const signup = await c.post("/auth/api/signup", { email: "  New@Example.com ", password: PASSWORD }).expect(200);
    expect(signup.body).toEqual({ status: "check_email" });

    const blocked = await c.post("/auth/api/login", { email: "new@example.com", password: PASSWORD }).expect(403);
    expect(blocked.body.error.code).toBe("EMAIL_NOT_VERIFIED");

    const email = t.mailer.last("new@example.com")!;
    expect(email.text).toContain("http://localhost:3000/auth/verify#token=");
    await c.post("/auth/api/verify-email", { token: t.mailer.token() }).expect(200);
    await c.post("/auth/api/verify-email", { token: t.mailer.token() }).expect(400); // link works once

    const login = await c.post("/auth/api/login", { email: "new@example.com", password: PASSWORD }).expect(200);
    const cookie = login.headers["set-cookie"]![0]!;
    expect(cookie).toMatch(/^session=/);
    expect(cookie).toMatch(/HttpOnly/);
    expect(cookie).toMatch(/SameSite=Lax/);
    expect(cookie).not.toMatch(/Max-Age/); // not "remember me": ends with the browser

    const me = await c.get("/auth/api/me").expect(200);
    expect(me.body.user).toMatchObject({ email: "new@example.com", emailVerified: true, role: "member", twoFactorEnabled: false });
    expect(JSON.stringify(me.body)).not.toMatch(/argon|passwordHash/);
    await c.get("/members").expect(200);

    await c.post("/auth/api/logout").expect(200);
    expect((await c.get("/auth/api/me")).body.user).toBeNull();
    await c.get("/members").set("Accept", "application/json").expect(401);
  });

  it("'remember me' sets a long-lived cookie", async () => {
    await member(t.app, t.mailer);
    const c = await client(t.app);
    const res = await c.post("/auth/api/login", { email: "member@example.com", password: PASSWORD, remember: true }).expect(200);
    expect(res.headers["set-cookie"]![0]).toMatch(/Max-Age=2592000/);
  });

  it("doesn't reveal whether an email is registered", async () => {
    await member(t.app, t.mailer);
    const c = await client(t.app);
    const dup = await c.post("/auth/api/signup", { email: "member@example.com", password: PASSWORD }).expect(200);
    expect(dup.body).toEqual({ status: "check_email" });
    expect(t.mailer.last("member@example.com")!.subject).toMatch(/tried to sign up/);

    const wrongPw = await c.post("/auth/api/login", { email: "member@example.com", password: "not the password" }).expect(401);
    const noUser = await c.post("/auth/api/login", { email: "nobody@example.com", password: "not the password" }).expect(401);
    expect(wrongPw.body).toEqual(noUser.body);

    const before = t.mailer.sent.length;
    await c.post("/auth/api/password/forgot", { email: "nobody@example.com" }).expect(200);
    expect(t.mailer.sent.length).toBe(before);
  });

  it("rejects weak passwords and bad emails", async () => {
    const c = await client(t.app);
    const weak = await c.post("/auth/api/signup", { email: "a@example.com", password: "password123" }).expect(400);
    expect(weak.body.error.code).toBe("WEAK_PASSWORD");
    const bad = await c.post("/auth/api/signup", { email: "not-an-email", password: PASSWORD }).expect(400);
    expect(bad.body.error.code).toBe("INVALID_INPUT");
    await c.agent.post("/auth/api/signup").set("X-CSRF-Token", c.csrf).set("Content-Type", "application/json").send("{bad json").expect(400);
  });

  it("works without email: signs in at signup, and reports taken emails", async () => {
    const t2 = setup({ mailer: undefined });
    await t2.ready;
    const c = await client(t2.app);
    const res = await c.post("/auth/api/signup", { email: "solo@example.com", password: PASSWORD }).expect(200);
    expect(res.body.status).toBe("signed_in");
    await c.get("/members").expect(200);
    const dup = await (await client(t2.app)).post("/auth/api/signup", { email: "solo@example.com", password: PASSWORD }).expect(409);
    expect(dup.body.error.code).toBe("EMAIL_TAKEN");
  });
});

describe("attack protection", () => {
  it("requires a CSRF token and blocks foreign origins", async () => {
    const c = await client(t.app);
    const noToken = await c.agent.post("/auth/api/login").send({ email: "a@b.co", password: "x" }).expect(403);
    expect(noToken.body.error.code).toBe("CSRF_FAILED");
    await c.agent.post("/auth/api/login").set("X-CSRF-Token", "forged").send({}).expect(403);
    const evil = await c.agent.post("/auth/api/login").set("X-CSRF-Token", c.csrf).set("Origin", "https://evil.example")
      .send({ email: "a@b.co", password: "x" }).expect(403);
    expect(evil.body.error.message).toMatch(/origin/);
  });

  it("rate-limits password guessing per email, with Retry-After", async () => {
    await member(t.app, t.mailer);
    const c = await client(t.app);
    for (let i = 0; i < 10; i++) {
      await c.post("/auth/api/login", { email: "member@example.com", password: `guess-${i}` }).expect(401);
    }
    const limited = await c.post("/auth/api/login", { email: "member@example.com", password: "guess-x" });
    expect(limited.status).toBe(429);
    expect(Number(limited.headers["retry-after"])).toBeGreaterThan(0);
    // Even the right password is refused until the window passes...
    await c.post("/auth/api/login", { email: "member@example.com", password: PASSWORD }).expect(429);
    t.clock.now += 16 * 60_000;
    await c.post("/auth/api/login", { email: "member@example.com", password: PASSWORD }).expect(200);
  });

  it("serves pages with a strict Content-Security-Policy", async () => {
    const res = await request(t.app).get("/auth/login").expect(200);
    expect(res.headers["content-security-policy"]).toContain("script-src 'self'");
    expect(res.headers["x-frame-options"]).toBe("DENY");
    expect(res.text).toContain('data-page="login"');
    await request(t.app).get("/auth/assets/auth.js").expect(200).expect("Content-Type", /javascript/);
    await request(t.app).get("/auth/../package.json").expect(404);
  });

  it("uses __Host- cookies with Secure on https sites", async () => {
    const t2 = setup({ baseUrl: "https://mysite.example" });
    await t2.ready;
    const res = await request(t2.app).get("/auth/api/csrf").expect(200);
    expect(res.headers["set-cookie"]![0]).toMatch(/^__Host-csrf=.*; Path=\/; Secure; SameSite=Lax/);
  });

  it("expires sessions", async () => {
    const c = await member(t.app, t.mailer);
    t.clock.now += 25 * 60 * 60_000; // past the 1-day session
    expect((await c.get("/auth/api/me")).body.user).toBeNull();
  });
});

describe("password reset and change", () => {
  it("resets with a one-time link and signs out every device", async () => {
    const phone = await member(t.app, t.mailer);
    const c = await client(t.app);
    await c.post("/auth/api/password/forgot", { email: "member@example.com" }).expect(200);
    const token = t.mailer.token("member@example.com");
    expect(t.mailer.last()!.text).toContain("/auth/reset#token=");

    const weak = await c.post("/auth/api/password/reset", { token, password: "short" }).expect(400);
    expect(weak.body.error.code).toBe("WEAK_PASSWORD"); // link still usable after a weak try
    await c.post("/auth/api/password/reset", { token, password: "a brand new passphrase" }).expect(200);
    await c.post("/auth/api/password/reset", { token, password: "another new passphrase" }).expect(400);

    expect((await phone.get("/auth/api/me")).body.user).toBeNull();
    await c.post("/auth/api/login", { email: "member@example.com", password: PASSWORD }).expect(401);
    await c.post("/auth/api/login", { email: "member@example.com", password: "a brand new passphrase" }).expect(200);
  });

  it("expires reset links after an hour", async () => {
    await member(t.app, t.mailer);
    const c = await client(t.app);
    await c.post("/auth/api/password/forgot", { email: "member@example.com" }).expect(200);
    t.clock.now += 61 * 60_000;
    await c.post("/auth/api/password/reset", { token: t.mailer.token(), password: "a brand new passphrase" }).expect(400);
  });

  it("changing the password needs the current one and signs out other devices", async () => {
    const laptop = await member(t.app, t.mailer);
    const phone = await client(t.app);
    await phone.post("/auth/api/login", { email: "member@example.com", password: PASSWORD }).expect(200);
    await laptop.post("/auth/api/password/change", { currentPassword: "wrong one", newPassword: "fresh passphrase here" }).expect(401);
    await laptop.post("/auth/api/password/change", { currentPassword: PASSWORD, newPassword: "fresh passphrase here" }).expect(200);
    expect((await laptop.get("/auth/api/me")).body.user).not.toBeNull();
    expect((await phone.get("/auth/api/me")).body.user).toBeNull();
  });
});

describe("email change", () => {
  it("confirms the new address before switching", async () => {
    const c = await member(t.app, t.mailer);
    await c.post("/auth/api/email/change", { newEmail: "new@example.com", password: "wrong" }).expect(401);
    await c.post("/auth/api/email/change", { newEmail: "new@example.com", password: PASSWORD }).expect(200);
    expect((await c.get("/auth/api/me")).body.user.email).toBe("member@example.com");
    await c.post("/auth/api/email/confirm", { token: t.mailer.token("new@example.com") }).expect(200);
    expect((await c.get("/auth/api/me")).body.user.email).toBe("new@example.com");
    expect(t.mailer.last("member@example.com")!.subject).toMatch(/email address was changed/);
  });
});

describe("two-factor sign-in", () => {
  async function enable2fa() {
    const c = await member(t.app, t.mailer);
    const setupRes = await c.post("/auth/api/2fa/setup").expect(200);
    expect(setupRes.body.qrCodeDataUrl).toMatch(/^data:image\/png;base64,/);
    expect(setupRes.body.otpauthUrl).toMatch(/^otpauth:\/\/totp\/Test%20Site/);
    const secret = setupRes.body.secret as string;
    await c.post("/auth/api/2fa/enable", { code: "000000" }).expect(400);
    const enabled = await c.post("/auth/api/2fa/enable", { code: totpNow(secret) }).expect(200);
    expect(enabled.body.backupCodes).toHaveLength(10);
    t.clock.now += 30_000; // next code window
    return { c, secret, backupCodes: enabled.body.backupCodes as string[] };
  }

  it("asks for a code after the password, and blocks code replay", async () => {
    const { secret } = await enable2fa();
    const c = await client(t.app);
    const step1 = await c.post("/auth/api/login", { email: "member@example.com", password: PASSWORD }).expect(200);
    expect(step1.body).toEqual({ status: "two_factor_required" });
    expect(step1.headers["set-cookie"]![0]).toMatch(/^2fa=.*HttpOnly/);
    expect((await c.get("/auth/api/me")).body.user).toBeNull(); // not signed in yet

    await c.post("/auth/api/login/2fa", { code: "123456" }).expect(400);
    const code = totpNow(secret);
    await c.post("/auth/api/login/2fa", { code }).expect(200);
    expect((await c.get("/auth/api/me")).body.user.twoFactorEnabled).toBe(true);

    // Same code, new attempt: rejected even though it's still within 30 seconds.
    const other = await client(t.app);
    await other.post("/auth/api/login", { email: "member@example.com", password: PASSWORD }).expect(200);
    await other.post("/auth/api/login/2fa", { code }).expect(400);
  });

  it("accepts each backup code once", async () => {
    const { backupCodes } = await enable2fa();
    const c = await client(t.app);
    await c.post("/auth/api/login", { email: "member@example.com", password: PASSWORD }).expect(200);
    await c.post("/auth/api/login/2fa", { code: backupCodes[0]!.toLowerCase() }).expect(200);
    const again = await client(t.app);
    await again.post("/auth/api/login", { email: "member@example.com", password: PASSWORD }).expect(200);
    await again.post("/auth/api/login/2fa", { code: backupCodes[0] }).expect(400);
  });

  it("limits code guesses and expires the challenge", async () => {
    await enable2fa();
    const c = await client(t.app);
    await c.post("/auth/api/login", { email: "member@example.com", password: PASSWORD }).expect(200);
    for (let i = 0; i < 5; i++) await c.post("/auth/api/login/2fa", { code: "111111" }).expect(400);
    await c.post("/auth/api/login/2fa", { code: "111111" }).expect(429);
    t.clock.now += 6 * 60_000;
    const expired = await c.post("/auth/api/login/2fa", { code: "111111" }).expect(400);
    expect(expired.body.error.code).toBe("INVALID_TOKEN");
  });

  it("needs password and code to turn off", async () => {
    const { c, secret } = await enable2fa();
    const noCode = await c.post("/auth/api/2fa/disable", { password: PASSWORD }).expect(400);
    expect(noCode.body.error.code).toBe("TWO_FACTOR_REQUIRED");
    await c.post("/auth/api/2fa/disable", { password: PASSWORD, code: totpNow(secret) }).expect(200);
    expect((await c.get("/auth/api/me")).body.user.twoFactorEnabled).toBe(false);
  });

  it("stores the 2FA secret encrypted", async () => {
    const { secret } = await enable2fa();
    const user = await t.auth.store.findUserByEmail("member@example.com");
    expect(user!.totpSecretEnc).toMatch(/^v1\./);
    expect(user!.totpSecretEnc).not.toContain(secret);
  });
});

describe("sessions, export and deletion", () => {
  it("lists and revokes sessions", async () => {
    const laptop = await member(t.app, t.mailer);
    const phone = await client(t.app);
    await phone.agent.post("/auth/api/login").set("X-CSRF-Token", phone.csrf).set("User-Agent", "Mozilla/5.0 (iPhone)")
      .send({ email: "member@example.com", password: PASSWORD }).expect(200);
    const { sessions } = (await laptop.get("/auth/api/sessions").expect(200)).body;
    expect(sessions).toHaveLength(2);
    const other = sessions.find((s: { current: boolean }) => !s.current);
    expect(other.id).toHaveLength(16);
    await laptop.del(`/auth/api/sessions/${other.id}`).expect(200);
    expect((await phone.get("/auth/api/me")).body.user).toBeNull();
    await laptop.post("/auth/api/logout-all", { includeThisDevice: true }).expect(200);
    expect((await laptop.get("/auth/api/me")).body.user).toBeNull();
  });

  it("exports account data without any secrets", async () => {
    const c = await member(t.app, t.mailer);
    const res = await c.get("/auth/api/account/export").expect(200);
    expect(res.headers["content-disposition"]).toMatch(/attachment/);
    expect(res.body.account.email).toBe("member@example.com");
    expect(res.body.securityLog.map((e: { event: string }) => e.event)).toEqual(
      expect.arrayContaining(["signup", "email_verified", "login"]));
    expect(JSON.stringify(res.body)).not.toMatch(/argon2|passwordHash|totpSecret/);
  });

  it("deletes the account permanently after re-checking the password", async () => {
    const c = await member(t.app, t.mailer);
    await c.post("/auth/api/account/delete", { password: "wrong" }).expect(401);
    await c.post("/auth/api/account/delete", { password: PASSWORD }).expect(200);
    expect((await c.get("/auth/api/me")).body.user).toBeNull();
    expect(await t.auth.store.findUserByEmail("member@example.com")).toBeNull();
    await c.post("/auth/api/login", { email: "member@example.com", password: PASSWORD }).expect(401);
  });
});

describe("roles and protected pages", () => {
  it("redirects signed-out browsers to the login page", async () => {
    const res = await request(t.app).get("/members").set("Accept", "text/html").expect(303);
    expect(res.headers.location).toBe("/auth/login?next=%2Fmembers");
  });

  it("keeps admin routes for admins", async () => {
    const c = await member(t.app, t.mailer);
    await c.get("/admin").set("Accept", "application/json").expect(403);
    await c.get("/auth/api/admin/users").expect(403);

    const user = await t.auth.store.findUserByEmail("member@example.com");
    await t.auth.store.updateUser(user!.id, { role: "admin" }, t.clock.now);
    await c.get("/admin").expect(200);

    const other = await member(t.app, t.mailer, "second@example.com");
    const { users } = (await c.get("/auth/api/admin/users").expect(200)).body;
    expect(users).toHaveLength(2);
    const second = users.find((u: { email: string }) => u.email === "second@example.com");
    await c.post(`/auth/api/admin/users/${second.id}/role`, { role: "DROP TABLE" }).expect(400);
    await c.post(`/auth/api/admin/users/${second.id}/role`, { role: "editor" }).expect(200);
    expect((await other.get("/auth/api/me")).body.user.role).toBe("editor");
    await c.post(`/auth/api/admin/users/${user!.id}/role`, { role: "member" }).expect(403); // can't demote yourself
  });
});
