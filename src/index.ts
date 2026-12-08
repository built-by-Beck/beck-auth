export { createAuth, type Auth, type AuthState } from "./express.js";
export type { AuthConfig } from "./config.js";
export { AuthError, type AuthErrorCode } from "./errors.js";
export { AuthService, type PublicUser, type RequestContext, type LoginResult } from "./service.js";
export { consoleMailer, smtpMailer, type Mailer, type EmailMessage, type SmtpOptions } from "./mailer.js";
export { MemoryRateLimiter, DEFAULT_RATE_LIMITS, type RateLimiter, type RateLimits, type RateRule } from "./rate-limit.js";
export { DEFAULT_PASSWORD_POLICY, type PasswordPolicy } from "./password.js";
export { sqliteStore, postgresStore } from "./store/drivers.js";
export { SqlStore, type SqlDriver } from "./store/sql.js";
export {
  DuplicateEmailError,
  type AuthStore,
  type UserRecord,
  type SessionRecord,
  type TokenRecord,
  type TokenPurpose,
  type AuditRecord,
  type Role,
} from "./store/types.js";
