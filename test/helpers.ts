import express from "express";
import request from "supertest";
import { createAuth, sqliteStore, type AuthConfig, type EmailMessage, type Mailer } from "../src/index.js";

export class CaptureMailer implements Mailer {
  sent: EmailMessage[] = [];
  async send(m: EmailMessage) {
    this.sent.push(m);
  }
  last(to?: string) {
    const list = to ? this.sent.filter((m) => m.to === to) : this.sent;
    return list[list.length - 1];
  }
  /** Pull the #token=... out of the most recent email's link. */
  token(to?: string) {
    const match = this.last(to)?.text.match(/#token=([A-Za-z0-9_\-%]+)/);
    if (!match) throw new Error("no token link in email");
    return decodeURIComponent(match[1]!);
  }
}

export const PASSWORD = "correct horse battery staple";
export const SECRET = "test-secret-test-secret-test-secret-1234";

/** Never call the real breach API from tests. */
export const noBreachFetch = (async () => new Response("", { status: 200 })) as typeof fetch;

export function setup(overrides: Partial<AuthConfig> = {}) {
  const clock = { now: Date.UTC(2026, 0, 15, 12, 0, 0) };
  const mailer = new CaptureMailer();
  const auth = createAuth({
    appName: "Test Site",
    baseUrl: "http://localhost:3000",
    secret: SECRET,
    store: sqliteStore(":memory:"),
    mailer,
    fetchImpl: noBreachFetch,
    now: () => clock.now,
    ...overrides,
  });
  const app = express();
  app.use(auth.handler);
  app.get("/members", auth.requireAuth(), (req, res) => res.json({ email: req.auth!.user.email }));
  app.get("/admin", auth.requireRole("admin"), (_req, res) => res.json({ ok: true }));
  app.use(auth.errorHandler);
  return { auth, app, mailer, clock, ready: auth.migrate() };
}

/** A browser-like client: keeps cookies and sends the CSRF header. */
export async function client(app: express.Express) {
  const agent = request.agent(app);
  const { body } = await agent.get("/auth/api/csrf");
  const csrf = body.csrfToken as string;
  return {
    agent,
    csrf,
    get: (path: string) => agent.get(path),
    post: (path: string, data: object = {}) => agent.post(path).set("X-CSRF-Token", csrf).send(data),
    del: (path: string) => agent.delete(path).set("X-CSRF-Token", csrf),
  };
}

export type Client = Awaited<ReturnType<typeof client>>;

/** Sign up, confirm the email and sign in. */
export async function member(app: express.Express, mailer: CaptureMailer, email = "member@example.com") {
  const c = await client(app);
  await c.post("/auth/api/signup", { email, password: PASSWORD }).expect(200);
  await c.post("/auth/api/verify-email", { token: mailer.token(email) }).expect(200);
  await c.post("/auth/api/login", { email, password: PASSWORD }).expect(200);
  return c;
}
