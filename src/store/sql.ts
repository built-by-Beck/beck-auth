import {
  DuplicateEmailError,
  type AuditRecord,
  type AuthStore,
  type SessionRecord,
  type TokenPurpose,
  type TokenRecord,
  type UserPatch,
  type UserRecord,
} from "./types.js";

/**
 * Minimal driver contract. SQL is written once with $1, $2 placeholders
 * (Postgres style); the SQLite driver rewrites them. Every value is passed
 * as a bound parameter. No user input is ever concatenated into SQL.
 */
export interface SqlDriver {
  readonly dialect: "sqlite" | "postgres";
  all<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
  run(sql: string, params?: unknown[]): Promise<number>; // affected rows
  exec(sql: string): Promise<void>;
  close(): Promise<void>;
}

const schema = (big: string) => `
CREATE TABLE IF NOT EXISTS auth_users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  email_verified_at ${big},
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member',
  totp_secret_enc TEXT,
  totp_enabled_at ${big},
  totp_last_step ${big},
  created_at ${big} NOT NULL,
  updated_at ${big} NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
  created_at ${big} NOT NULL,
  last_seen_at ${big} NOT NULL,
  expires_at ${big} NOT NULL,
  ip TEXT,
  user_agent TEXT
);
CREATE INDEX IF NOT EXISTS auth_sessions_user ON auth_sessions(user_id);
CREATE TABLE IF NOT EXISTS auth_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL,
  data TEXT,
  expires_at ${big} NOT NULL,
  created_at ${big} NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_tokens_user ON auth_tokens(user_id, purpose);
CREATE TABLE IF NOT EXISTS auth_backup_codes (
  user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at ${big},
  PRIMARY KEY (user_id, code_hash)
);
CREATE TABLE IF NOT EXISTS auth_audit (
  id ${big === "BIGINT" ? "BIGSERIAL" : "INTEGER"} PRIMARY KEY,
  user_id TEXT REFERENCES auth_users(id) ON DELETE CASCADE,
  event TEXT NOT NULL,
  ip TEXT,
  user_agent TEXT,
  detail TEXT,
  created_at ${big} NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_audit_user ON auth_audit(user_id, created_at);
`;

const USER_COLUMNS: Record<keyof UserPatch, string> = {
  email: "email",
  emailVerifiedAt: "email_verified_at",
  passwordHash: "password_hash",
  role: "role",
  totpSecretEnc: "totp_secret_enc",
  totpEnabledAt: "totp_enabled_at",
  totpLastStep: "totp_last_step",
};

type Row = Record<string, unknown>;
const num = (v: unknown) => (v === null || v === undefined ? null : Number(v));
const str = (v: unknown) => (v === null || v === undefined ? null : String(v));

function toUser(r: Row): UserRecord {
  return {
    id: String(r.id),
    email: String(r.email),
    emailVerifiedAt: num(r.email_verified_at),
    passwordHash: String(r.password_hash),
    role: String(r.role),
    totpSecretEnc: str(r.totp_secret_enc),
    totpEnabledAt: num(r.totp_enabled_at),
    totpLastStep: num(r.totp_last_step),
    createdAt: Number(r.created_at),
    updatedAt: Number(r.updated_at),
  };
}

function toSession(r: Row): SessionRecord {
  return {
    id: String(r.id),
    userId: String(r.user_id),
    createdAt: Number(r.created_at),
    lastSeenAt: Number(r.last_seen_at),
    expiresAt: Number(r.expires_at),
    ip: str(r.ip),
    userAgent: str(r.user_agent),
  };
}

function toToken(r: Row): TokenRecord {
  return {
    id: String(r.id),
    userId: String(r.user_id),
    purpose: String(r.purpose) as TokenPurpose,
    data: str(r.data),
    expiresAt: Number(r.expires_at),
    createdAt: Number(r.created_at),
  };
}

function isUniqueViolation(err: unknown): boolean {
  const e = err as { code?: string; message?: string };
  return e.code === "23505" || e.code === "SQLITE_CONSTRAINT_UNIQUE" ||
    e.code === "SQLITE_CONSTRAINT_PRIMARYKEY" || /UNIQUE constraint failed/.test(e.message ?? "");
}

export class SqlStore implements AuthStore {
  constructor(private readonly db: SqlDriver) {}

  async migrate() {
    await this.db.exec(schema(this.db.dialect === "postgres" ? "BIGINT" : "INTEGER"));
  }

  close() {
    return this.db.close();
  }

  async createUser(u: UserRecord) {
    try {
      await this.db.run(
        `INSERT INTO auth_users (id, email, email_verified_at, password_hash, role,
           totp_secret_enc, totp_enabled_at, totp_last_step, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
        [u.id, u.email, u.emailVerifiedAt, u.passwordHash, u.role, u.totpSecretEnc,
          u.totpEnabledAt, u.totpLastStep, u.createdAt, u.updatedAt],
      );
    } catch (err) {
      if (isUniqueViolation(err)) throw new DuplicateEmailError();
      throw err;
    }
  }

  async findUserById(id: string) {
    const [row] = await this.db.all(`SELECT * FROM auth_users WHERE id = $1`, [id]);
    return row ? toUser(row) : null;
  }

  async findUserByEmail(email: string) {
    const [row] = await this.db.all(`SELECT * FROM auth_users WHERE email = $1`, [email]);
    return row ? toUser(row) : null;
  }

  async updateUser(id: string, patch: UserPatch, now: number) {
    // Column names come from the fixed USER_COLUMNS map, never from input.
    const entries = Object.entries(patch).filter(([k]) => k in USER_COLUMNS);
    const sets = entries.map(([k], i) => `${USER_COLUMNS[k as keyof UserPatch]} = $${i + 1}`);
    const params = entries.map(([, v]) => v);
    sets.push(`updated_at = $${params.length + 1}`);
    params.push(now, id);
    try {
      await this.db.run(`UPDATE auth_users SET ${sets.join(", ")} WHERE id = $${params.length}`, params);
    } catch (err) {
      if (isUniqueViolation(err)) throw new DuplicateEmailError();
      throw err;
    }
  }

  async deleteUser(id: string) {
    // Explicit deletes so this works even where foreign-key cascades are off.
    for (const table of ["auth_audit", "auth_backup_codes", "auth_tokens", "auth_sessions"]) {
      await this.db.run(`DELETE FROM ${table} WHERE user_id = $1`, [id]);
    }
    await this.db.run(`DELETE FROM auth_users WHERE id = $1`, [id]);
  }

  async listUsers(limit: number, offset: number) {
    const rows = await this.db.all(
      `SELECT * FROM auth_users ORDER BY created_at LIMIT $1 OFFSET $2`, [limit, offset]);
    return rows.map(toUser);
  }

  async claimTotpStep(userId: string, step: number) {
    const changed = await this.db.run(
      `UPDATE auth_users SET totp_last_step = $1
       WHERE id = $2 AND (totp_last_step IS NULL OR totp_last_step < $1)`,
      [step, userId],
    );
    return changed === 1;
  }

  async createSession(s: SessionRecord) {
    await this.db.run(
      `INSERT INTO auth_sessions (id, user_id, created_at, last_seen_at, expires_at, ip, user_agent)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [s.id, s.userId, s.createdAt, s.lastSeenAt, s.expiresAt, s.ip, s.userAgent],
    );
  }

  async findSession(id: string) {
    const [row] = await this.db.all(`SELECT * FROM auth_sessions WHERE id = $1`, [id]);
    return row ? toSession(row) : null;
  }

  async touchSession(id: string, lastSeenAt: number) {
    await this.db.run(`UPDATE auth_sessions SET last_seen_at = $1 WHERE id = $2`, [lastSeenAt, id]);
  }

  async deleteSession(id: string) {
    await this.db.run(`DELETE FROM auth_sessions WHERE id = $1`, [id]);
  }

  async deleteUserSessions(userId: string, exceptId?: string) {
    return exceptId
      ? this.db.run(`DELETE FROM auth_sessions WHERE user_id = $1 AND id <> $2`, [userId, exceptId])
      : this.db.run(`DELETE FROM auth_sessions WHERE user_id = $1`, [userId]);
  }

  async listUserSessions(userId: string) {
    const rows = await this.db.all(
      `SELECT * FROM auth_sessions WHERE user_id = $1 ORDER BY last_seen_at DESC`, [userId]);
    return rows.map(toSession);
  }

  async createToken(t: TokenRecord) {
    await this.db.run(
      `INSERT INTO auth_tokens (id, user_id, purpose, data, expires_at, created_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [t.id, t.userId, t.purpose, t.data, t.expiresAt, t.createdAt],
    );
  }

  async findToken(id: string, purpose: TokenPurpose, now: number) {
    const [row] = await this.db.all(
      `SELECT * FROM auth_tokens WHERE id = $1 AND purpose = $2 AND expires_at > $3`,
      [id, purpose, now],
    );
    return row ? toToken(row) : null;
  }

  async consumeToken(id: string, purpose: TokenPurpose, now: number) {
    // DELETE ... RETURNING is atomic: two simultaneous uses can't both succeed.
    const [row] = await this.db.all(
      `DELETE FROM auth_tokens WHERE id = $1 AND purpose = $2 AND expires_at > $3 RETURNING *`,
      [id, purpose, now],
    );
    return row ? toToken(row) : null;
  }

  async deleteUserTokens(userId: string, purpose: TokenPurpose) {
    await this.db.run(`DELETE FROM auth_tokens WHERE user_id = $1 AND purpose = $2`, [userId, purpose]);
  }

  async replaceBackupCodes(userId: string, codeHashes: string[]) {
    await this.db.run(`DELETE FROM auth_backup_codes WHERE user_id = $1`, [userId]);
    for (const h of codeHashes) {
      await this.db.run(`INSERT INTO auth_backup_codes (user_id, code_hash) VALUES ($1, $2)`, [userId, h]);
    }
  }

  async useBackupCode(userId: string, codeHash: string, now: number) {
    const changed = await this.db.run(
      `UPDATE auth_backup_codes SET used_at = $1
       WHERE user_id = $2 AND code_hash = $3 AND used_at IS NULL`,
      [now, userId, codeHash],
    );
    return changed === 1;
  }

  async countBackupCodes(userId: string) {
    const [row] = await this.db.all<{ n: unknown }>(
      `SELECT COUNT(*) AS n FROM auth_backup_codes WHERE user_id = $1 AND used_at IS NULL`, [userId]);
    return Number(row?.n ?? 0);
  }

  async addAudit(a: AuditRecord) {
    await this.db.run(
      `INSERT INTO auth_audit (user_id, event, ip, user_agent, detail, created_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [a.userId, a.event, a.ip, a.userAgent, a.detail, a.createdAt],
    );
  }

  async listAudit(userId: string, limit: number) {
    const rows = await this.db.all(
      `SELECT * FROM auth_audit WHERE user_id = $1 ORDER BY created_at DESC, id DESC LIMIT $2`,
      [userId, limit],
    );
    return rows.map((r) => ({
      id: Number(r.id),
      userId: str(r.user_id),
      event: String(r.event),
      ip: str(r.ip),
      userAgent: str(r.user_agent),
      detail: str(r.detail),
      createdAt: Number(r.created_at),
    }));
  }

  async deleteExpired(now: number) {
    const a = await this.db.run(`DELETE FROM auth_sessions WHERE expires_at <= $1`, [now]);
    const b = await this.db.run(`DELETE FROM auth_tokens WHERE expires_at <= $1`, [now]);
    return a + b;
  }
}
