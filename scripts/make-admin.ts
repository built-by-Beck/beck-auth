/**
 * Give an existing account the admin role.
 *   npm run make-admin -- you@example.com            (SQLite, ./example.db)
 *   DATABASE_URL=postgres://... npm run make-admin -- you@example.com
 */
import { postgresStore, sqliteStore } from "../src/index.js";

const email = process.argv[2]?.trim().toLowerCase();
if (!email) {
  console.error("Usage: npm run make-admin -- you@example.com");
  process.exit(1);
}
const store = process.env.DATABASE_URL
  ? postgresStore(process.env.DATABASE_URL)
  : sqliteStore(process.env.DB_FILE ?? "./example.db");
await store.migrate();
const user = await store.findUserByEmail(email);
if (!user) {
  console.error(`No account found for ${email}. Sign up first.`);
  process.exitCode = 1;
} else {
  await store.updateUser(user.id, { role: "admin" }, Date.now());
  await store.addAudit({ userId: user.id, event: "role_changed", ip: null, userAgent: "make-admin script", detail: `${user.role} -> admin`, createdAt: Date.now() });
  console.log(`${email} is now an admin.`);
}
await store.close();
