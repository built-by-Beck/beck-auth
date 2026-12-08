import { createHash } from "node:crypto";
import { hash, verify } from "@node-rs/argon2";
import { AuthError } from "./errors.js";

/**
 * Argon2id with OWASP's recommended minimum settings
 * (19 MiB memory, 2 iterations, 1 lane). Argon2id is memory-hard, which
 * makes GPU cracking of a stolen database very expensive.
 */
const ARGON2_OPTIONS = { algorithm: 2 /* Argon2id */, memoryCost: 19456, timeCost: 2, parallelism: 1 } as const;
const PARAMS_TAG = "$m=19456,t=2,p=1$";

export async function hashPassword(password: string): Promise<string> {
  return hash(password, ARGON2_OPTIONS);
}

export async function verifyPassword(stored: string, password: string): Promise<boolean> {
  try {
    return await verify(stored, password);
  } catch {
    return false; // malformed hash: treat as a failed login, never crash
  }
}

/** True when a hash was made with older/weaker settings and should be upgraded. */
export function needsRehash(stored: string): boolean {
  return !stored.startsWith("$argon2id$") || !stored.includes(PARAMS_TAG);
}

/**
 * Comparing against a real hash when the account doesn't exist keeps the
 * response time the same, so attackers can't discover which emails are
 * registered by timing the login endpoint.
 */
let dummyHash: Promise<string> | undefined;
export async function burnTime(password: string): Promise<void> {
  dummyHash ??= hashPassword(`dummy-${Math.random()}`);
  await verifyPassword(await dummyHash, password);
}

// A short list of passwords that should never be accepted even when the
// breach check is turned off or unreachable.
const COMMON = new Set([
  "password", "password1", "password123", "123456789", "1234567890", "12345678910",
  "qwerty123", "qwertyuiop", "iloveyou", "welcome1", "letmein123", "admin123",
  "passw0rd", "p@ssw0rd", "abc123456", "football1", "baseball1", "monkey123",
  "dragon123", "sunshine1", "princess1", "trustno1", "changeme", "changeme123",
  "1q2w3e4r5t", "zaq12wsx", "superman1", "starwars1", "whatever1", "password!",
]);

export interface PasswordPolicy {
  minLength: number;
  maxLength: number;
  /** Check the HaveIBeenPwned k-anonymity API (only 5 hash characters leave the server). */
  checkBreached: boolean;
}

export const DEFAULT_PASSWORD_POLICY: PasswordPolicy = {
  minLength: 10,
  maxLength: 128,
  checkBreached: true,
};

/**
 * Follows NIST SP 800-63B: long passwords, no forced symbol rules, and
 * reject passwords known to be common or breached.
 */
export async function assertStrongPassword(
  password: unknown,
  policy: PasswordPolicy,
  email?: string,
  fetchImpl: typeof fetch = fetch,
): Promise<string> {
  if (typeof password !== "string") {
    throw new AuthError("INVALID_INPUT", "Password is required.");
  }
  if (password.length < policy.minLength) {
    throw new AuthError("WEAK_PASSWORD", `Password must be at least ${policy.minLength} characters.`);
  }
  if (password.length > policy.maxLength) {
    throw new AuthError("WEAK_PASSWORD", `Password must be at most ${policy.maxLength} characters.`);
  }
  const lower = password.toLowerCase();
  if (COMMON.has(lower) || /^(.)\1+$/.test(password)) {
    throw new AuthError("WEAK_PASSWORD", "That password is too common. Please choose another.");
  }
  if (email && lower.includes(email.split("@")[0]!.toLowerCase()) && email.split("@")[0]!.length >= 4) {
    throw new AuthError("WEAK_PASSWORD", "Password must not contain your email name.");
  }
  if (policy.checkBreached && (await isBreached(password, fetchImpl))) {
    throw new AuthError(
      "WEAK_PASSWORD",
      "That password has appeared in a known data breach. Please choose another.",
    );
  }
  return password;
}

/** Fails open: if the API is slow or down, signups still work. */
export async function isBreached(password: string, fetchImpl: typeof fetch = fetch): Promise<boolean> {
  const sha1 = createHash("sha1").update(password).digest("hex").toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);
  try {
    const res = await fetchImpl(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { "Add-Padding": "true" },
      signal: AbortSignal.timeout(2500),
    });
    if (!res.ok) return false;
    const body = await res.text();
    return body.split("\n").some((line) => {
      const [hashSuffix, count] = line.trim().split(":");
      return hashSuffix === suffix && Number(count) > 0;
    });
  } catch {
    return false;
  }
}
