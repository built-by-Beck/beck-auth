# beck-auth

**Drop-in, secure member accounts for any Express + TypeScript site.**
Signup, login, logout, email verification, password reset, two-factor sign-in,
roles, "sign out everywhere", data export and account deletion, with
ready-made pages, in one `app.use()`.

Built by **David Beck** ([built-by-Beck](https://github.com/built-by-Beck)).

[![CI](https://github.com/built-by-Beck/beck-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/built-by-Beck/beck-auth/actions/workflows/ci.yml)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

---

## Why I built it

Every site I run eventually needs free member accounts, and I didn't want to
rebuild login (or trust a copy-pasted tutorial) each time. Authentication is
where small mistakes become breaches, so this project follows current
guidance (OWASP and NIST SP 800-63B), and every security rule below has a
test that proves it.

## Features

| | |
|---|---|
| **Accounts** | Signup, login, logout, "keep me signed in", change password, change email (confirmed by link) |
| **Email** | Verification and password-reset links over any SMTP server (Hostinger, Gmail, Zoho...) or your own mailer |
| **Two-factor** | Authenticator-app codes (TOTP, RFC 6238) with QR setup and 10 one-time backup codes |
| **Sessions** | See every signed-in device, sign out one or all of them |
| **Roles** | `member` / `admin` (or any role you like) with `requireRole("admin")` |
| **Privacy** | Download-my-data export and permanent self-service account deletion |
| **Pages** | Login, signup, forgot/reset, verify, 2FA and a full account page. Plain HTML/CSS, dark mode, accessible, easy to restyle |
| **Storage** | SQLite (zero setup) or PostgreSQL built in; bring your own by implementing one interface |

## Quick start

```bash
npm install beck-auth express better-sqlite3   # or: pg instead of better-sqlite3  (Node 22+)
```

```ts
import express from "express";
import { createAuth, sqliteStore, smtpMailer } from "beck-auth";

const app = express();
app.set("trust proxy", 1); // if behind Nginx, Cloudflare, Hostinger, etc.

const auth = createAuth({
  appName: "My Site",
  baseUrl: "https://mysite.com",
  secret: process.env.AUTH_SECRET!, // 32+ random characters
  store: sqliteStore("./members.db"),
  mailer: smtpMailer({
    host: "smtp.hostinger.com", port: 465,
    user: process.env.SMTP_USER!, pass: process.env.SMTP_PASS!,
    from: '"My Site" <no-reply@mysite.com>',
  }),
});
await auth.migrate();

app.use(auth.handler); // adds /auth/* pages + API, and sets req.auth on every request

app.get("/members", auth.requireAuth(), (req, res) => {
  res.send(`Hello ${req.auth!.user.email}`);
});
app.get("/admin", auth.requireRole("admin"), (req, res) => res.send("Admins only"));

app.use(auth.errorHandler);
app.listen(3000);
```

Visitors can now use `/auth/signup`, `/auth/login` and `/auth/account`.

Generate a secret with:

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"
```

### Try the example site

```bash
npm install
npm run example            # http://localhost:3000, emails print to the terminal
npm run make-admin -- you@example.com
```

## Configuration

| Option | Default | What it does |
|---|---|---|
| `appName` | *required* | Shown in emails, pages and the authenticator app |
| `baseUrl` | *required* | Your site's public URL. Used for email links, cookie security and CSRF checks |
| `secret` | *required* | 32+ characters; encrypts 2FA secrets. Keep it in an env variable |
| `store` | *required* | `sqliteStore(file)`, `postgresStore(url)`, or your own `AuthStore` |
| `mailer` | none | `smtpMailer({...})`, `consoleMailer()`, or anything with `send()`. Without one, email features are off |
| `requireEmailVerification` | `true` with a mailer | Block login until the email is confirmed |
| `mountPath` | `/auth` | Where pages (`/auth/login`) and API (`/auth/api/...`) live |
| `afterLoginPath` | `/` | Where to go after login when there's no `?next=` |
| `sessionTtlMs` / `rememberMeTtlMs` | 1 day / 30 days | Session lengths |
| `defaultRole` | `member` | Role for new accounts |
| `trustedOrigins` | `[]` | Extra origins allowed to call the API |
| `password` | 10–128 chars, breach check on | `{ minLength, maxLength, checkBreached }` |
| `rateLimits` / `rateLimiter` | see `src/rate-limit.ts` | Tune limits, or plug in Redis for multi-server setups |
| `pages` | `true` | Set `false` to use only the API with your own front end |
| `onEvent` | none | Callback for every security event (send to your own logs) |

## Middleware

| | |
|---|---|
| `auth.handler` | Mount once. Reads the session cookie into `req.auth` and serves `/auth/*` |
| `auth.requireAuth()` | Signed-in users only. Browsers are redirected to login and API calls get 401 |
| `auth.requireAuth({ verified: true })` | ...and the email must be confirmed |
| `auth.requireRole("admin", ...)` | Only these roles |
| `auth.csrf` | CSRF protection for *your own* POST/PUT/DELETE routes |
| `auth.errorHandler` | Clean JSON errors |
| `auth.service` | All account logic, for scripts and custom routes |

## API

Every `POST`/`DELETE` needs the `X-CSRF-Token` header (get it from `GET /auth/api/csrf`).
The built-in pages handle this for you.

| Method & path | Body | Notes |
|---|---|---|
| `GET /auth/api/me` | | Current user or `null` |
| `POST /auth/api/signup` | `email, password` | |
| `POST /auth/api/verify-email` | `token` | From the emailed link |
| `POST /auth/api/verify-email/resend` | `email` | |
| `POST /auth/api/login` | `email, password, remember?` | May answer `two_factor_required` |
| `POST /auth/api/login/2fa` | `code` | Authenticator or backup code |
| `POST /auth/api/logout` | | |
| `POST /auth/api/logout-all` | `includeThisDevice?` | |
| `POST /auth/api/password/forgot` | `email` | Always succeeds (no account probing) |
| `POST /auth/api/password/reset` | `token, password` | Signs out all devices |
| `POST /auth/api/password/change` | `currentPassword, newPassword` | Signs out other devices |
| `POST /auth/api/email/change` | `newEmail, password` | Sends a confirmation link |
| `POST /auth/api/email/confirm` | `token` | |
| `GET /auth/api/sessions` · `DELETE /auth/api/sessions/:id` | | Signed-in devices |
| `POST /auth/api/2fa/setup` · `/enable` · `/disable` · `/backup-codes` | `code`, `password` | |
| `GET /auth/api/account/export` | | JSON download |
| `POST /auth/api/account/delete` | `password, code?` | Permanent |
| `GET /auth/api/admin/users` · `POST /auth/api/admin/users/:id/role` | `role` | Admins only |

## Security design

| Threat | Defense |
|---|---|
| Stolen database | Passwords hashed with **Argon2id** (OWASP settings). Session and email tokens stored only as SHA-256 hashes. 2FA secrets encrypted with **AES-256-GCM** |
| Password guessing | Per-IP and per-email **rate limits** with `Retry-After`; 2FA codes limited per login attempt |
| Weak or leaked passwords | NIST-style rules: length over complexity, common-password list, and a **HaveIBeenPwned** check that sends only 5 characters of a hash (k-anonymity) |
| Finding out who has an account | Same responses and same timing for real and fake emails on signup, login and reset |
| Session hijacking | 256-bit random tokens in `HttpOnly`, `SameSite=Lax`, `Secure` **`__Host-`** cookies; sessions expire and can be revoked |
| CSRF | Double-submit token header plus **Origin** check on every state-changing request |
| XSS | Strict **Content-Security-Policy** on all pages, no inline scripts, user data written with `textContent` only |
| Clickjacking | `frame-ancestors 'none'` and `X-Frame-Options: DENY` |
| Leaky reset links | Tokens go in the URL `#fragment`, so they never reach server logs or `Referer` headers; single-use and short-lived |
| Code replay | Each TOTP time step can be used once; backup codes are single-use |
| Open redirects | `?next=` only accepts same-site paths |
| SQL injection | Every query uses bound parameters |
| Account takeover after a breach | Password reset or change signs out other devices; email alerts for password, email and 2FA changes |

Found a problem? See [SECURITY.md](SECURITY.md).

## Testing

```bash
npm test                                            # SQLite
TEST_DATABASE_URL=postgres://... npm test           # also runs the Postgres store tests
```

The suite covers the full flows over real HTTP: signup → verify → login, password
reset, 2FA with replay protection, rate limiting, CSRF, cookie flags, session
revocation, export, deletion and roles. CI runs it on every push against
Node 22 and 24, with a real Postgres database.

## Project layout

```
src/
  service.ts      all account logic (framework-independent)
  express.ts      routes, cookies, CSRF, middleware
  password.ts     Argon2id hashing + password policy
  totp.ts         two-factor codes (RFC 6238), no third-party code
  crypto.ts       tokens, hashing, AES-GCM
  store/          storage interface + SQLite/Postgres
pages/            drop-in HTML/CSS/JS pages
examples/basic/   runnable demo site
test/             unit, storage and end-to-end tests
```

## License

MIT © David Beck
