/**
 * A tiny members-only site showing how to plug beck-auth into Express.
 *
 *   npm run example        then open http://localhost:3000
 *
 * Emails (verification, reset links) print to this terminal.
 */
import express from "express";
import helmet from "helmet";
import { consoleMailer, createAuth, sqliteStore, smtpMailer } from "../../src/index.js";

const app = express();
app.set("trust proxy", 1); // behind Nginx/Cloudflare/Hostinger, so req.ip is the visitor's real IP
app.use(helmet());

const auth = createAuth({
  appName: "Example Site",
  baseUrl: process.env.BASE_URL ?? "http://localhost:3000",
  secret: process.env.AUTH_SECRET ?? "dev-only-secret-change-me-dev-only-secret-change-me",
  store: sqliteStore(process.env.DB_FILE ?? "./example.db"),
  mailer: process.env.SMTP_HOST
    ? smtpMailer({
        host: process.env.SMTP_HOST,
        port: Number(process.env.SMTP_PORT ?? 587),
        user: process.env.SMTP_USER ?? "",
        pass: process.env.SMTP_PASS ?? "",
        from: process.env.SMTP_FROM ?? "no-reply@example.com",
      })
    : consoleMailer(),
  afterLoginPath: "/members",
});
await auth.migrate();

app.use(auth.handler); // sessions + /auth/* pages and API

app.get("/", (req, res) => {
  const who = req.auth ? `Signed in as ${escape(req.auth.user.email)} · <a href="/auth/account">Account</a>` : `<a href="/auth/login">Sign in</a> · <a href="/auth/signup">Join free</a>`;
  res.send(page("Home", `<p>${who}</p><p><a href="/members">Members area</a> · <a href="/admin">Admin</a></p>`));
});

app.get("/members", auth.requireAuth(), (req, res) => {
  res.send(page("Members", `<p>Welcome, ${escape(req.auth!.user.email)}! Only signed-in members can see this.</p><p><a href="/">Home</a></p>`));
});

app.get("/admin", auth.requireRole("admin"), (_req, res) => {
  res.send(page("Admin", `<p>Admins only. Make yourself one with <code>npm run make-admin -- you@example.com</code>.</p>`));
});

app.use(auth.errorHandler);

const port = Number(process.env.PORT ?? 3000);
app.listen(port, () => console.log(`Example site on http://localhost:${port}`));

function escape(s: string) {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}
function page(title: string, body: string) {
  return `<!doctype html><meta charset="utf-8"><title>${title}</title><body style="font-family:system-ui;max-width:640px;margin:40px auto"><h1>${title}</h1>${body}</body>`;
}
