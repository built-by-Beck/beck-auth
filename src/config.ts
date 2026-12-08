import type { Mailer } from "./mailer.js";
import { DEFAULT_PASSWORD_POLICY, type PasswordPolicy } from "./password.js";
import { DEFAULT_RATE_LIMITS, MemoryRateLimiter, type RateLimiter, type RateLimits } from "./rate-limit.js";
import type { AuthStore, Role } from "./store/types.js";

export interface AuthConfig {
  /** Shown in emails and the authenticator app, e.g. "Rich Off Error Coins". */
  appName: string;
  /** Public address of the site, e.g. "https://mysite.com". Used for links, cookies and CSRF origin checks. */
  baseUrl: string;
  /** At least 32 random characters. Keep it in an environment variable, never in code. */
  secret: string;
  store: AuthStore;
  /** Without a mailer, email verification and password reset are turned off. */
  mailer?: Mailer;

  /** Where the routes live. Default "/auth" (pages at /auth/login, API at /auth/api/...). */
  mountPath?: string;
  /** Require a verified email before login. Default: true when a mailer is set. */
  requireEmailVerification?: boolean;
  /** Role given to new accounts. Default "member". */
  defaultRole?: Role;
  /** Session length when "keep me signed in" is ticked. Default 30 days. */
  rememberMeTtlMs?: number;
  /** Session length otherwise (cookie also ends when the browser closes). Default 1 day. */
  sessionTtlMs?: number;
  /** Extra origins allowed to make requests (CSRF), e.g. a separate front-end domain. */
  trustedOrigins?: string[];
  /** Override the cookie Secure flag. Default: true when baseUrl is https. */
  secureCookies?: boolean;
  /** Where to send people after login when no ?next= is given. Default "/". */
  afterLoginPath?: string;
  /** Serve the built-in HTML pages. Default true. */
  pages?: boolean;
  password?: Partial<PasswordPolicy>;
  rateLimits?: Partial<RateLimits>;
  rateLimiter?: RateLimiter;
  /** Called for every security event, e.g. to forward to your own logging. */
  onEvent?: (event: { type: string; userId: string | null; ip: string | null; detail?: string }) => void;
  /** For tests: replaces fetch (breach check) and the clock. */
  fetchImpl?: typeof fetch;
  now?: () => number;
}

export type ResolvedConfig = Required<
  Omit<AuthConfig, "mailer" | "onEvent" | "password" | "rateLimits" | "fetchImpl">
> & {
  mailer?: Mailer;
  onEvent?: AuthConfig["onEvent"];
  password: PasswordPolicy;
  rateLimits: RateLimits;
  fetchImpl: typeof fetch;
  origin: string;
};

const DAY = 24 * 60 * 60 * 1000;

export function resolveConfig(c: AuthConfig): ResolvedConfig {
  if (!c.appName) throw new Error("beck-auth: `appName` is required");
  if (!c.store) throw new Error("beck-auth: `store` is required");
  let url: URL;
  try {
    url = new URL(c.baseUrl);
  } catch {
    throw new Error("beck-auth: `baseUrl` must be a full URL like https://mysite.com");
  }
  if (!c.secret || c.secret.length < 32) {
    throw new Error("beck-auth: `secret` must be at least 32 characters (use a random value from an env variable)");
  }
  const mountPath = (c.mountPath ?? "/auth").replace(/\/+$/, "");
  return {
    appName: c.appName,
    baseUrl: url.origin + url.pathname.replace(/\/+$/, ""),
    origin: url.origin,
    secret: c.secret,
    store: c.store,
    mailer: c.mailer,
    mountPath: mountPath.startsWith("/") ? mountPath : `/${mountPath}`,
    requireEmailVerification: c.requireEmailVerification ?? Boolean(c.mailer),
    defaultRole: c.defaultRole ?? "member",
    rememberMeTtlMs: c.rememberMeTtlMs ?? 30 * DAY,
    sessionTtlMs: c.sessionTtlMs ?? DAY,
    trustedOrigins: c.trustedOrigins ?? [],
    secureCookies: c.secureCookies ?? url.protocol === "https:",
    afterLoginPath: c.afterLoginPath ?? "/",
    pages: c.pages ?? true,
    password: { ...DEFAULT_PASSWORD_POLICY, ...c.password },
    rateLimits: { ...DEFAULT_RATE_LIMITS, ...c.rateLimits },
    rateLimiter: c.rateLimiter ?? new MemoryRateLimiter(c.now),
    onEvent: c.onEvent,
    fetchImpl: c.fetchImpl ?? fetch,
    now: c.now ?? Date.now,
  };
}
