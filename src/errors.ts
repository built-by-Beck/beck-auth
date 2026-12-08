/**
 * Every failure the auth system reports to a client is an AuthError.
 * `code` is stable and safe to show; `status` is the HTTP status to use.
 * Messages are deliberately generic where detail would help an attacker
 * (for example, "wrong password" vs "no such account").
 */
export type AuthErrorCode =
  | "INVALID_INPUT"
  | "INVALID_CREDENTIALS"
  | "EMAIL_TAKEN"
  | "EMAIL_NOT_VERIFIED"
  | "WEAK_PASSWORD"
  | "INVALID_TOKEN"
  | "INVALID_CODE"
  | "TWO_FACTOR_REQUIRED"
  | "TWO_FACTOR_ALREADY_ENABLED"
  | "TWO_FACTOR_NOT_ENABLED"
  | "RATE_LIMITED"
  | "UNAUTHENTICATED"
  | "FORBIDDEN"
  | "CSRF_FAILED"
  | "NOT_FOUND";

const STATUS: Record<AuthErrorCode, number> = {
  INVALID_INPUT: 400,
  INVALID_CREDENTIALS: 401,
  EMAIL_TAKEN: 409,
  EMAIL_NOT_VERIFIED: 403,
  WEAK_PASSWORD: 400,
  INVALID_TOKEN: 400,
  INVALID_CODE: 400,
  TWO_FACTOR_REQUIRED: 400,
  TWO_FACTOR_ALREADY_ENABLED: 409,
  TWO_FACTOR_NOT_ENABLED: 409,
  RATE_LIMITED: 429,
  UNAUTHENTICATED: 401,
  FORBIDDEN: 403,
  CSRF_FAILED: 403,
  NOT_FOUND: 404,
};

export class AuthError extends Error {
  readonly status: number;

  constructor(
    readonly code: AuthErrorCode,
    message: string,
    readonly retryAfterSeconds?: number,
  ) {
    super(message);
    this.name = "AuthError";
    this.status = STATUS[code];
  }
}
