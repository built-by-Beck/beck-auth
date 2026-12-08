import { createRequire } from "node:module";

export interface EmailMessage {
  to: string;
  subject: string;
  text: string;
  html: string;
}

/** Anything that can send an email. Bring your own (Resend, SES, ...) by implementing this. */
export interface Mailer {
  send(message: EmailMessage): Promise<void>;
}

export interface SmtpOptions {
  host: string;
  port: number;
  /** true for port 465 (implicit TLS); false uses STARTTLS on 587. */
  secure?: boolean;
  user: string;
  pass: string;
  from: string; // e.g. '"My Site" <no-reply@mysite.com>'
}

/** SMTP works with almost any provider, including Hostinger, Gmail and Zoho mailboxes. */
export function smtpMailer(opts: SmtpOptions): Mailer {
  const require = createRequire(import.meta.url);
  const nodemailer = require("nodemailer") as typeof import("nodemailer");
  const transport = nodemailer.createTransport({
    host: opts.host,
    port: opts.port,
    secure: opts.secure ?? opts.port === 465,
    auth: { user: opts.user, pass: opts.pass },
    requireTLS: !(opts.secure ?? opts.port === 465), // never send credentials in plain text
  });
  return {
    async send(m) {
      await transport.sendMail({ from: opts.from, to: m.to, subject: m.subject, text: m.text, html: m.html });
    },
  };
}

/** For local development: prints emails (with their links) to the terminal. */
export function consoleMailer(): Mailer {
  return {
    async send(m) {
      console.log(`\n--- email to ${m.to} ---\nSubject: ${m.subject}\n\n${m.text}\n--- end email ---\n`);
    },
  };
}

const escapeHtml = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

/** Builds a plain, readable email with an optional button link. */
export function buildEmail(
  appName: string,
  to: string,
  subject: string,
  paragraphs: string[],
  action?: { label: string; url: string },
): EmailMessage {
  const text = [
    ...paragraphs,
    ...(action ? [`${action.label}: ${action.url}`] : []),
    `— ${appName}`,
  ].join("\n\n");
  const html = `<!doctype html><html><body style="font-family:system-ui,sans-serif;line-height:1.5;color:#1f2937;max-width:560px;margin:auto;padding:24px">
<h2 style="margin-top:0">${escapeHtml(subject)}</h2>
${paragraphs.map((p) => `<p>${escapeHtml(p)}</p>`).join("\n")}
${action ? `<p><a href="${escapeHtml(action.url)}" style="display:inline-block;background:#2563eb;color:#fff;padding:10px 18px;border-radius:6px;text-decoration:none">${escapeHtml(action.label)}</a></p>
<p style="font-size:13px;color:#6b7280">Or paste this link into your browser:<br>${escapeHtml(action.url)}</p>` : ""}
<p style="font-size:13px;color:#6b7280">— ${escapeHtml(appName)}</p>
</body></html>`;
  return { to, subject: `${subject} – ${appName}`, text, html };
}
