import { describe, expect, it } from "vitest";
import { hashToken, SecretBox } from "../src/crypto.js";
import { assertStrongPassword, DEFAULT_PASSWORD_POLICY, hashPassword, needsRehash, verifyPassword } from "../src/password.js";
import { base32Decode, base32Encode, generateBackupCodes, normalizeBackupCode, totpAt, verifyTotp } from "../src/totp.js";
import { noBreachFetch, SECRET } from "./helpers.js";

const policy = { ...DEFAULT_PASSWORD_POLICY, checkBreached: false };

describe("TOTP", () => {
  // RFC 6238 Appendix B test vector (SHA-1), last 6 digits of 94287082.
  const rfcSecret = base32Encode(Buffer.from("12345678901234567890"));

  it("matches the RFC 6238 test vector", () => {
    expect(totpAt(rfcSecret, Math.floor(59 / 30))).toBe("287082");
    expect(totpAt(rfcSecret, Math.floor(1111111109 / 30))).toBe("081804");
  });

  it("accepts one step of clock drift but no more", () => {
    const now = 1_700_000_000_000;
    const step = Math.floor(now / 30_000);
    expect(verifyTotp(rfcSecret, totpAt(rfcSecret, step), now)).toBe(step);
    expect(verifyTotp(rfcSecret, totpAt(rfcSecret, step - 1), now)).toBe(step - 1);
    expect(verifyTotp(rfcSecret, totpAt(rfcSecret, step - 2), now)).toBeNull();
    expect(verifyTotp(rfcSecret, "abc123", now)).toBeNull();
  });

  it("round-trips base32", () => {
    const buf = Buffer.from([0, 1, 2, 250, 255, 99, 7]);
    expect(base32Decode(base32Encode(buf))).toEqual(buf);
  });

  it("makes unique, well-formed backup codes", () => {
    const codes = generateBackupCodes();
    expect(new Set(codes).size).toBe(10);
    for (const c of codes) expect(c).toMatch(/^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$/);
    expect(normalizeBackupCode(" abcd-efgh 2345 ")).toBe("ABCDEFGH2345");
  });
});

describe("SecretBox", () => {
  it("encrypts and decrypts, and detects tampering", () => {
    const box = new SecretBox(SECRET);
    const sealed = box.encrypt("JBSWY3DPEHPK3PXP");
    expect(sealed).not.toContain("JBSWY3DPEHPK3PXP");
    expect(box.decrypt(sealed)).toBe("JBSWY3DPEHPK3PXP");
    const parts = sealed.split(".");
    parts[3] = parts[3]!.slice(0, -2) + (parts[3]!.endsWith("A") ? "BB" : "AA");
    expect(() => box.decrypt(parts.join("."))).toThrow();
    expect(() => new SecretBox("short")).toThrow(/32 characters/);
  });

  it("hashes tokens one-way", () => {
    expect(hashToken("abc")).toHaveLength(64);
    expect(hashToken("abc")).toBe(hashToken("abc"));
  });
});

describe("passwords", () => {
  it("hashes with argon2id and verifies", async () => {
    const h = await hashPassword("a long enough password");
    expect(h).toMatch(/^\$argon2id\$/);
    expect(needsRehash(h)).toBe(false);
    expect(await verifyPassword(h, "a long enough password")).toBe(true);
    expect(await verifyPassword(h, "wrong")).toBe(false);
    expect(await verifyPassword("not-a-hash", "x")).toBe(false);
    expect(needsRehash("$2b$10$oldbcrypthash")).toBe(true);
  });

  it("enforces the policy", async () => {
    await expect(assertStrongPassword("short", policy)).rejects.toMatchObject({ code: "WEAK_PASSWORD" });
    await expect(assertStrongPassword("password123", policy)).rejects.toMatchObject({ code: "WEAK_PASSWORD" });
    await expect(assertStrongPassword("aaaaaaaaaaaa", policy)).rejects.toMatchObject({ code: "WEAK_PASSWORD" });
    await expect(assertStrongPassword("x".repeat(129), policy)).rejects.toMatchObject({ code: "WEAK_PASSWORD" });
    await expect(assertStrongPassword("davidbeck-rules-2026", policy, "davidbeck@x.com")).rejects.toMatchObject({ code: "WEAK_PASSWORD" });
    await expect(assertStrongPassword(42, policy)).rejects.toMatchObject({ code: "INVALID_INPUT" });
    await expect(assertStrongPassword("purple monkey dishwasher", policy)).resolves.toBe("purple monkey dishwasher");
  });

  it("rejects breached passwords using only a 5-character hash prefix", async () => {
    let calledUrl = "";
    // SHA-1("purple monkey dishwasher") suffix is returned as "seen 3 times".
    const { createHash } = await import("node:crypto");
    const sha1 = createHash("sha1").update("purple monkey dishwasher").digest("hex").toUpperCase();
    const fakeFetch = (async (url: string) => {
      calledUrl = url;
      return new Response(`0000000000000000000000000000000000A:1\r\n${sha1.slice(5)}:3\r\n`);
    }) as unknown as typeof fetch;
    await expect(
      assertStrongPassword("purple monkey dishwasher", { ...policy, checkBreached: true }, undefined, fakeFetch),
    ).rejects.toMatchObject({ code: "WEAK_PASSWORD" });
    expect(calledUrl).toBe(`https://api.pwnedpasswords.com/range/${sha1.slice(0, 5)}`);
    // Fails open when the API is unreachable.
    const down = (async () => { throw new Error("offline"); }) as unknown as typeof fetch;
    await expect(assertStrongPassword("purple monkey dishwasher", { ...policy, checkBreached: true }, undefined, down)).resolves.toBeTruthy();
    await expect(assertStrongPassword("purple monkey dishwasher", { ...policy, checkBreached: true }, undefined, noBreachFetch)).resolves.toBeTruthy();
  });
});
