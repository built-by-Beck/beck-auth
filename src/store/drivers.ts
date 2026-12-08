import { createRequire } from "node:module";
import { SqlStore, type SqlDriver } from "./sql.js";

// The database libraries are optional peer dependencies: install only the
// one you use (`npm i better-sqlite3` or `npm i pg`).
const require = createRequire(import.meta.url);

/**
 * SQLite via better-sqlite3. `filename` can be a path like "./members.db"
 * or ":memory:" for tests.
 */
export function sqliteStore(filename: string): SqlStore {
  const Database = require("better-sqlite3") as typeof import("better-sqlite3");
  const db = new Database(filename);
  db.pragma("journal_mode = WAL");
  db.pragma("foreign_keys = ON");
  db.pragma("busy_timeout = 5000");

  // Rewrite $1..$n to ? and reorder params to match (a $n may repeat).
  const prepare = (sql: string, params: unknown[]) => {
    const ordered: unknown[] = [];
    const text = sql.replace(/\$(\d+)/g, (_, n: string) => {
      ordered.push(params[Number(n) - 1]);
      return "?";
    });
    return { stmt: db.prepare(text), ordered };
  };

  const driver: SqlDriver = {
    dialect: "sqlite",
    async all(sql, params = []) {
      const { stmt, ordered } = prepare(sql, params);
      return (stmt.reader ? stmt.all(...ordered) : (stmt.run(...ordered), [])) as never;
    },
    async run(sql, params = []) {
      const { stmt, ordered } = prepare(sql, params);
      return stmt.run(...ordered).changes;
    },
    async exec(sql) {
      db.exec(sql);
    },
    async close() {
      db.close();
    },
  };
  return new SqlStore(driver);
}

/**
 * PostgreSQL via node-postgres. Pass a connection string
 * ("postgres://user:pass@host/db") or an existing pg.Pool.
 */
export function postgresStore(connection: string | import("pg").Pool): SqlStore {
  const pg = require("pg") as typeof import("pg");
  // BIGINT columns come back as strings by default; timestamps here fit
  // safely in a JS number, so parse them for this pool only.
  const types = {
    getTypeParser: ((oid: number, format?: string) =>
      oid === 20 ? (v: string) => Number(v) : pg.types.getTypeParser(oid, format as never)) as never,
  };
  const pool = typeof connection === "string"
    ? new pg.Pool({ connectionString: connection, types })
    : connection;
  const ownsPool = typeof connection === "string";

  const driver: SqlDriver = {
    dialect: "postgres",
    async all(sql, params = []) {
      return (await pool.query(sql, params)).rows as never;
    },
    async run(sql, params = []) {
      return (await pool.query(sql, params)).rowCount ?? 0;
    },
    async exec(sql) {
      await pool.query(sql);
    },
    async close() {
      if (ownsPool) await pool.end();
    },
  };
  return new SqlStore(driver);
}
