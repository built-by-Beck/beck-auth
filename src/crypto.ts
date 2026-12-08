import {
  createCipheriv,
  createDecipheriv,
  createHash,
  hkdfSync,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from "node:crypto";

/** A URL-safe random token. 32 bytes = 256 bits, far beyond guessable. */
export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

export function newId(): string {
  return randomUUID();
}

/**
 * Tokens (sessions, email links, reset links) are stored only as SHA-256
 * hashes. A leaked database therefore can't be used to hijack sessions or
 * reset passwords. A fast hash is fine here because the tokens are long
 * random values, not human-chosen passwords.
 */
export function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

/** Constant-time string comparison, so response timing leaks nothing. */
export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

/**
 * AES-256-GCM encryption for secrets that must be readable later
 * (2FA seeds). The key is derived from the app secret with HKDF so the raw
 * secret is never used directly as a key.
 */
export class SecretBox {
  private readonly key: Buffer;

  constructor(appSecret: string) {
    if (appSecret.length < 32) {
      throw new Error("beck-auth: `secret` must be at least 32 characters");
    }
    this.key = Buffer.from(
      hkdfSync("sha256", appSecret, "beck-auth", "totp-secret-encryption", 32),
    );
  }

  encrypt(plain: string): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.key, iv);
    const data = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
    return ["v1", iv, cipher.getAuthTag(), data].map((p) =>
      typeof p === "string" ? p : p.toString("base64url"),
    ).join(".");
  }

  decrypt(box: string): string {
    const [version, iv, tag, data] = box.split(".");
    if (version !== "v1" || !iv || !tag || !data) throw new Error("bad ciphertext");
    const decipher = createDecipheriv("aes-256-gcm", this.key, Buffer.from(iv, "base64url"));
    decipher.setAuthTag(Buffer.from(tag, "base64url"));
    return Buffer.concat([
      decipher.update(Buffer.from(data, "base64url")),
      decipher.final(),
    ]).toString("utf8");
  }
}
