import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DuplicateEmailError, postgresStore, sqliteStore, type AuthStore, type UserRecord } from "../src/index.js";

/**
 * The same contract tests run against every storage backend.
 * Postgres runs when TEST_DATABASE_URL is set (it is in CI).
 */
const backends: [string, () => AuthStore][] = [["sqlite", () => sqliteStore(":memory:")]];
if (process.env.TEST_DATABASE_URL) backends.push(["postgres", () => postgresStore(process.env.TEST_DATABASE_URL!)]);

const user = (id: string, email: string): UserRecord => ({
  id, email, emailVerifiedAt: null, passwordHash: "h", role: "member",
  totpSecretEnc: null, totpEnabledAt: null, totpLastStep: null, createdAt: 1, updatedAt: 1,
});

describe.each(backends)("%s store", (_name, make) => {
  let store: AuthStore;

  beforeAll(async () => {
    store = make();
    await store.migrate();
    await store.migrate(); // must be safe to run twice
  });
  afterAll(() => store.close());
  beforeEach(async () => {
    for (const u of await store.listUsers(1000, 0)) await store.deleteUser(u.id);
  });

  it("creates users and rejects duplicate emails", async () => {
    await store.createUser(user("u1", "a@x.com"));
    await expect(store.createUser(user("u2", "a@x.com"))).rejects.toBeInstanceOf(DuplicateEmailError);
    await store.createUser(user("u3", "b@x.com"));
    await expect(store.updateUser("u3", { email: "a@x.com" }, 2)).rejects.toBeInstanceOf(DuplicateEmailError);
    expect((await store.findUserByEmail("a@x.com"))?.id).toBe("u1");
    await store.updateUser("u1", { role: "admin", emailVerifiedAt: 5 }, 9);
    expect(await store.findUserById("u1")).toMatchObject({ role: "admin", emailVerifiedAt: 5, updatedAt: 9 });
  });

  it("uses a token only once", async () => {
    await store.createUser(user("u1", "a@x.com"));
    await store.createToken({ id: "t1", userId: "u1", purpose: "reset_password", data: null, expiresAt: 100, createdAt: 1 });
    expect(await store.consumeToken("t1", "verify_email", 50)).toBeNull(); // wrong purpose
    expect(await store.consumeToken("t1", "reset_password", 150)).toBeNull(); // expired
    expect(await store.consumeToken("t1", "reset_password", 50)).toMatchObject({ userId: "u1" });
    expect(await store.consumeToken("t1", "reset_password", 50)).toBeNull(); // already used
  });

  it("blocks TOTP code replay", async () => {
    await store.createUser(user("u1", "a@x.com"));
    expect(await store.claimTotpStep("u1", 1000)).toBe(true);
    expect(await store.claimTotpStep("u1", 1000)).toBe(false);
    expect(await store.claimTotpStep("u1", 999)).toBe(false);
    expect(await store.claimTotpStep("u1", 1001)).toBe(true);
  });

  it("uses each backup code once", async () => {
    await store.createUser(user("u1", "a@x.com"));
    await store.replaceBackupCodes("u1", ["c1", "c2"]);
    expect(await store.useBackupCode("u1", "c1", 5)).toBe(true);
    expect(await store.useBackupCode("u1", "c1", 6)).toBe(false);
    expect(await store.countBackupCodes("u1")).toBe(1);
  });

  it("deletes a user and everything linked to them", async () => {
    await store.createUser(user("u1", "a@x.com"));
    await store.createSession({ id: "s1", userId: "u1", createdAt: 1, lastSeenAt: 1, expiresAt: 999, ip: null, userAgent: null });
    await store.createToken({ id: "t1", userId: "u1", purpose: "verify_email", data: null, expiresAt: 999, createdAt: 1 });
    await store.replaceBackupCodes("u1", ["c1"]);
    await store.addAudit({ userId: "u1", event: "login", ip: null, userAgent: null, detail: null, createdAt: 1 });
    await store.deleteUser("u1");
    expect(await store.findUserById("u1")).toBeNull();
    expect(await store.findSession("s1")).toBeNull();
    expect(await store.findToken("t1", "verify_email", 0)).toBeNull();
    expect(await store.listAudit("u1", 10)).toEqual([]);
  });

  it("manages sessions and cleans up expired rows", async () => {
    await store.createUser(user("u1", "a@x.com"));
    for (const [id, exp] of [["s1", 100], ["s2", 500], ["s3", 500]] as const) {
      await store.createSession({ id, userId: "u1", createdAt: 1, lastSeenAt: 1, expiresAt: exp, ip: "1.2.3.4", userAgent: "ua" });
    }
    expect(await store.deleteUserSessions("u1", "s2")).toBe(2);
    expect((await store.listUserSessions("u1")).map((s) => s.id)).toEqual(["s2"]);
    await store.createSession({ id: "old", userId: "u1", createdAt: 1, lastSeenAt: 1, expiresAt: 10, ip: null, userAgent: null });
    expect(await store.deleteExpired(50)).toBe(1);
    await store.touchSession("s2", 42);
    expect((await store.findSession("s2"))?.lastSeenAt).toBe(42);
  });
});
