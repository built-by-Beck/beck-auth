import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import express, {
  type NextFunction,
  type Request,
  type RequestHandler,
  type Response,
  type Router,
} from "express";
import { resolveConfig, type AuthConfig } from "./config.js";
import { randomToken, safeEqual } from "./crypto.js";
import { AuthError } from "./errors.js";
import { AuthService, toPublicUser, type PublicUser, type RequestContext } from "./service.js";
import type { Role } from "./store/types.js";

export interface AuthState {
  user: PublicUser;
  /** Internal session id (a hash). Never send this to the browser. */
  sessionId: string;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      /** The signed-in member, or null. Set by auth.handler on every request. */
      auth?: AuthState | null;
    }
  }
}

const UNSAFE = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const PAGES = ["login", "signup", "forgot", "reset", "verify", "confirm-email", "2fa", "account"] as const;

function findPagesDir(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  for (const candidate of [join(here, "..", "pages"), join(here, "..", "..", "pages")]) {
    if (existsSync(join(candidate, "login.html"))) return candidate;
  }
  throw new Error("beck-auth: could not find the pages folder");
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 1) continue;
    const name = part.slice(0, i).trim();
    if (!(name in out)) {
      try {
        out[name] = decodeURIComponent(part.slice(i + 1).trim());
      } catch {
        /* ignore malformed cookie */
      }
    }
  }
  return out;
}

export function createAuth(userConfig: AuthConfig) {
  const config = resolveConfig(userConfig);
  const service = new AuthService(config);
  const secure = config.secureCookies;
  // The __Host- prefix makes browsers refuse cookies that aren't Secure,
  // host-only and Path=/, which blocks subdomains from planting cookies.
  const cookieName = (base: string) => (secure ? `__Host-${base}` : base);
  const SESSION = cookieName("session");
  const CHALLENGE = cookieName("2fa");
  const CSRF = cookieName("csrf");
  const allowedOrigins = new Set([config.origin, ...config.trustedOrigins.map((o) => new URL(o).origin)]);
  const mount = config.mountPath;

  const cookieOpts = (maxAgeMs?: number, httpOnly = true) => ({
    httpOnly,
    secure,
    sameSite: "lax" as const,
    path: "/",
    ...(maxAgeMs !== undefined ? { maxAge: maxAgeMs } : {}),
  });

  const ctx = (req: Request): RequestContext => ({
    ip: req.ip ?? null,
    userAgent: req.get("user-agent") ?? null,
  });

  const wrap = (fn: (req: Request, res: Response) => Promise<unknown>): RequestHandler =>
    (req, res, next) => {
      fn(req, res).then(
        (body) => {
          if (!res.headersSent) res.json(body ?? { ok: true });
        },
        next,
      );
    };

  const body = (req: Request): Record<string, unknown> =>
    req.body && typeof req.body === "object" ? (req.body as Record<string, unknown>) : {};

  // ------------------------------------------------------------ middleware

  /** Reads the session cookie and sets req.auth. Runs on every request. */
  const session: RequestHandler = (req, res, next) => {
    if (req.auth !== undefined) return next();
    const token = parseCookies(req.headers.cookie)[SESSION];
    service.authenticate(token).then((found) => {
      req.auth = found ? { user: toPublicUser(found.user), sessionId: found.session.id } : null;
      if (token && !found) res.clearCookie(SESSION, cookieOpts()); // stale cookie
      next();
    }, next);
  };

  /**
   * CSRF protection (double-submit cookie + Origin check). Every unsafe
   * request must send the csrf cookie's value in an X-CSRF-Token header.
   * A malicious site can make the browser send cookies, but it can't read
   * them, so it can't copy the value into the header.
   */
  const csrf: RequestHandler = (req, _res, next) => {
    if (!UNSAFE.has(req.method)) return next();
    const origin = req.get("origin");
    if (origin && !allowedOrigins.has(origin)) {
      return next(new AuthError("CSRF_FAILED", "Request blocked: unexpected origin."));
    }
    const cookie = parseCookies(req.headers.cookie)[CSRF];
    const header = req.get("x-csrf-token");
    if (!cookie || !header || !safeEqual(cookie, header)) {
      return next(new AuthError("CSRF_FAILED", "Your session expired. Please refresh the page and try again."));
    }
    next();
  };

  function wantsHtml(req: Request) {
    return req.method === "GET" && (req.accepts(["html", "json"]) === "html");
  }

  /** Block signed-out visitors. Browsers are redirected to the login page; API calls get 401. */
  function requireAuth(options: { verified?: boolean } = {}): RequestHandler {
    return (req, res, next) => {
      if (!req.auth) {
        if (wantsHtml(req)) {
          return res.redirect(303, `${mount}/login?next=${encodeURIComponent(req.originalUrl)}`);
        }
        return next(new AuthError("UNAUTHENTICATED", "Please sign in."));
      }
      if (options.verified && !req.auth.user.emailVerified) {
        return next(new AuthError("EMAIL_NOT_VERIFIED", "Please confirm your email address first."));
      }
      next();
    };
  }

  /** Allow only users with one of these roles, e.g. requireRole("admin"). */
  function requireRole(...roles: Role[]): RequestHandler {
    const auth = requireAuth();
    return (req, res, next) =>
      auth(req, res, (err?: unknown) => {
        if (err) return next(err);
        if (!roles.includes(req.auth!.user.role)) {
          return next(new AuthError("FORBIDDEN", "You don't have permission to do that."));
        }
        next();
      });
  }

  const signedIn = requireAuth();

  // ---------------------------------------------------------------- API

  const api = express.Router();
  api.use(express.json({ limit: "16kb" }));
  api.use((_req, res, next) => {
    res.set("Cache-Control", "no-store"); // never cache account data
    next();
  });
  api.use(csrf);

  api.get("/csrf", (req, res) => {
    let token = parseCookies(req.headers.cookie)[CSRF];
    if (!token || token.length < 32 || token.length > 100) {
      token = randomToken();
      res.cookie(CSRF, token, cookieOpts(undefined, false));
    }
    res.json({ csrfToken: token });
  });

  api.get("/config", (_req, res) => {
    res.json({
      appName: config.appName,
      afterLoginPath: config.afterLoginPath,
      emailEnabled: Boolean(config.mailer),
      requireEmailVerification: config.requireEmailVerification,
      minPasswordLength: config.password.minLength,
    });
  });

  api.get("/me", (req, res) => {
    res.json({ user: req.auth?.user ?? null });
  });

  api.post("/signup", wrap(async (req, res) => {
    const b = body(req);
    const result = await service.signup(b.email, b.password, ctx(req));
    if (result.user) {
      // No email verification on this site: sign the new member straight in.
      const login = await service.login(b.email, b.password, false, ctx(req));
      if (login.type === "session") res.cookie(SESSION, login.token, cookieOpts());
      return { status: "signed_in", user: result.user };
    }
    return { status: "check_email" };
  }));

  api.post("/verify-email", wrap(async (req) => ({ user: await service.verifyEmail(body(req).token, ctx(req)) })));

  api.post("/verify-email/resend", wrap(async (req) => {
    await service.resendVerification(body(req).email, ctx(req));
    return { ok: true };
  }));

  api.post("/login", wrap(async (req, res) => {
    const b = body(req);
    const result = await service.login(b.email, b.password, b.remember === true, ctx(req));
    if (result.type === "two_factor") {
      res.cookie(CHALLENGE, result.challenge, cookieOpts(result.expiresAt - config.now()));
      return { status: "two_factor_required" };
    }
    res.cookie(SESSION, result.token, cookieOpts(result.persistent ? result.expiresAt - config.now() : undefined));
    return { status: "signed_in", user: result.user };
  }));

  api.post("/login/2fa", wrap(async (req, res) => {
    const challenge = parseCookies(req.headers.cookie)[CHALLENGE];
    const result = await service.completeTwoFactorLogin(challenge, body(req).code, ctx(req));
    res.clearCookie(CHALLENGE, cookieOpts());
    if (result.type !== "session") throw new AuthError("INVALID_TOKEN", "Please sign in again.");
    res.cookie(SESSION, result.token, cookieOpts(result.persistent ? result.expiresAt - config.now() : undefined));
    return { status: "signed_in", user: result.user };
  }));

  api.post("/logout", wrap(async (req, res) => {
    await service.logout(parseCookies(req.headers.cookie)[SESSION], ctx(req));
    res.clearCookie(SESSION, cookieOpts());
    return { ok: true };
  }));

  api.post("/logout-all", signedIn, wrap(async (req, res) => {
    const everywhere = body(req).includeThisDevice === true;
    const count = await service.logoutAll(req.auth!.user.id, everywhere ? undefined : req.auth!.sessionId, ctx(req));
    if (everywhere) res.clearCookie(SESSION, cookieOpts());
    return { signedOut: count };
  }));

  api.post("/password/forgot", wrap(async (req) => {
    await service.forgotPassword(body(req).email, ctx(req));
    return { ok: true };
  }));

  api.post("/password/reset", wrap(async (req) => {
    const b = body(req);
    await service.resetPassword(b.token, b.password, ctx(req));
    return { ok: true };
  }));

  api.post("/password/change", signedIn, wrap(async (req) => {
    const b = body(req);
    await service.changePassword(req.auth!.user.id, b.currentPassword, b.newPassword, req.auth!.sessionId, ctx(req));
    return { ok: true };
  }));

  api.post("/email/change", signedIn, wrap(async (req) => {
    const b = body(req);
    await service.requestEmailChange(req.auth!.user.id, b.password, b.newEmail, ctx(req));
    return { ok: true };
  }));

  api.post("/email/confirm", wrap(async (req) => ({ user: await service.confirmEmailChange(body(req).token, ctx(req)) })));

  api.get("/sessions", signedIn, wrap(async (req) => ({
    sessions: await service.listSessions(req.auth!.user.id, req.auth!.sessionId),
  })));

  api.delete("/sessions/:id", signedIn, wrap(async (req) => {
    await service.revokeSession(req.auth!.user.id, String(req.params.id), ctx(req));
    return { ok: true };
  }));

  api.post("/2fa/setup", signedIn, wrap(async (req) => service.beginTwoFactorSetup(req.auth!.user.id)));

  api.post("/2fa/enable", signedIn, wrap(async (req) =>
    service.enableTwoFactor(req.auth!.user.id, body(req).code, ctx(req))));

  api.post("/2fa/disable", signedIn, wrap(async (req) => {
    const b = body(req);
    await service.disableTwoFactor(req.auth!.user.id, b.password, b.code, ctx(req));
    return { ok: true };
  }));

  api.post("/2fa/backup-codes", signedIn, wrap(async (req) => {
    const b = body(req);
    return service.regenerateBackupCodes(req.auth!.user.id, b.password, b.code, ctx(req));
  }));

  api.get("/account/export", signedIn, wrap(async (req, res) => {
    res.set("Content-Disposition", 'attachment; filename="my-account-data.json"');
    return service.exportData(req.auth!.user.id, ctx(req));
  }));

  api.post("/account/delete", signedIn, wrap(async (req, res) => {
    const b = body(req);
    await service.deleteAccount(req.auth!.user.id, b.password, b.code, ctx(req));
    res.clearCookie(SESSION, cookieOpts());
    return { ok: true };
  }));

  api.get("/admin/users", requireRole("admin"), wrap(async (req) => ({
    users: await service.listUsers(Number(req.query.limit ?? 50) || 50, Number(req.query.offset ?? 0) || 0),
  })));

  api.post("/admin/users/:id/role", requireRole("admin"), wrap(async (req) => ({
    user: await service.setRole(req.auth!.user.id, String(req.params.id), body(req).role, ctx(req)),
  })));

  api.use((_req, _res, next) => next(new AuthError("NOT_FOUND", "Not found.")));

  // -------------------------------------------------------------- pages

  const handler: Router = express.Router();
  handler.use(session);
  handler.use(`${mount}/api`, api);

  if (config.pages) {
    const dir = findPagesDir();
    const pageHeaders = (res: Response) => {
      res.set({
        "Content-Security-Policy":
          "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; " +
          "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
      });
    };
    for (const page of PAGES) {
      handler.get(`${mount}/${page}`, (_req, res) => {
        pageHeaders(res);
        res.sendFile(join(dir, `${page}.html`));
      });
    }
    handler.get(`${mount}`, (_req, res) => res.redirect(303, `${mount}/account`));
    handler.use(`${mount}/assets`, express.static(join(dir, "assets"), {
      index: false,
      setHeaders: (res) => res.set("X-Content-Type-Options", "nosniff"),
    }));
  }

  // ------------------------------------------------------------- errors

  /** Turns AuthErrors into clean JSON. Add with app.use(auth.errorHandler) after your routes. */
  const errorHandler = (err: unknown, req: Request, res: Response, next: NextFunction) => {
    if (res.headersSent) return next(err);
    if (err instanceof AuthError) {
      if (err.retryAfterSeconds) res.set("Retry-After", String(err.retryAfterSeconds));
      if (err.code === "UNAUTHENTICATED" || err.code === "FORBIDDEN") res.set("Cache-Control", "no-store");
      return res.status(err.status).json({ error: { code: err.code, message: err.message } });
    }
    const e = err as { type?: string; status?: number };
    if (e.type === "entity.parse.failed" || e.type === "entity.too.large") {
      return res.status(e.status ?? 400).json({ error: { code: "INVALID_INPUT", message: "Invalid request body." } });
    }
    console.error("[beck-auth] unexpected error on", req.method, req.originalUrl, err);
    res.status(500).json({ error: { code: "SERVER_ERROR", message: "Something went wrong. Please try again." } });
  };
  handler.use(`${mount}/api`, errorHandler);

  // Hourly cleanup of expired sessions and links.
  const cleanupTimer = setInterval(() => {
    config.store.deleteExpired(config.now()).catch((err) => console.error("[beck-auth] cleanup failed", err));
  }, 60 * 60 * 1000);
  cleanupTimer.unref();

  return {
    /** Mount once, before your own routes: app.use(auth.handler) */
    handler,
    /** Protect your own routes: app.get("/members", auth.requireAuth(), ...) */
    requireAuth,
    /** app.get("/admin", auth.requireRole("admin"), ...) */
    requireRole,
    /** CSRF check for your own POST/PUT/DELETE routes. */
    csrf,
    errorHandler,
    /** Direct access to the account logic (e.g. for scripts). */
    service,
    store: config.store,
    /** Initialize the database tables. Call once at startup. */
    migrate: () => config.store.migrate(),
    close: async () => {
      clearInterval(cleanupTimer);
      await config.store.close();
    },
  };
}

export type Auth = ReturnType<typeof createAuth>;
