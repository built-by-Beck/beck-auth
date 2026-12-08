# Security policy

If you find a security problem in beck-auth, please **don't open a public issue**.
Email **davidbeck@richofferrorcoins.com** with the details and steps to reproduce.
I'll reply as soon as I can and credit you in the fix if you'd like.

## Deployment checklist

- Serve your site over **HTTPS** (cookies then get the `Secure` flag and `__Host-` prefix automatically).
- Keep `AUTH_SECRET`, database and SMTP passwords in environment variables, never in git.
- If you're behind a proxy (Nginx, Cloudflare, Hostinger), set `app.set("trust proxy", 1)` so rate limits see real visitor IPs.
- Running more than one server process? Provide a shared `rateLimiter` (e.g. Redis).
- Back up your database. It holds hashed passwords, never plain ones.
