import type { D1DatabaseLike } from "../server/stores/d1.js";
import type { SqlQuery } from "../server/stores/postgres.js";

/**
 * Remembers spent service-auth token ids (`${iss} ${jti}`) until they expire,
 * so a captured token cannot be replayed.
 *
 * Implementations MUST provide an atomic check-and-set over strongly
 * consistent storage. Do **not** implement `ReplayGuard` over `AuthStore.get` /
 * `AuthStore.set` (non-atomic read-then-write race allows concurrent replays)
 * or eventually-consistent Cloudflare KV (a token accepted in one region can
 * be replayed in another before replication catches up).
 */
export interface ReplayGuard {
  /**
   * Atomically records `jti` until `expiresAtS` (Unix epoch seconds).
   * Resolves `true` if newly claimed, or `false` if it was already claimed.
   */
  claim(jti: string, expiresAtS: number): Promise<boolean>;
}

/**
 * In-memory replay guard for tests and single-process local development only.
 * On Cloudflare Workers each isolate has its own memory, so a token could be
 * replayed across isolates.
 */
export class MemoryReplayGuard implements ReplayGuard {
  private readonly seen = new Map<string, number>();

  constructor(private readonly now: () => number = Date.now) {}

  async claim(jti: string, expiresAtS: number): Promise<boolean> {
    await this.sweep();
    if (this.seen.has(jti)) return false;
    this.seen.set(jti, expiresAtS);
    return true;
  }

  /** Remove entries whose expiry timestamp has passed. */
  async sweep(): Promise<void> {
    const nowS = this.now() / 1000;
    for (const [key, exp] of this.seen) {
      if (exp <= nowS) this.seen.delete(key);
    }
  }
}

const D1_IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;
const PG_IDENT = /^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$/;

function d1TableStatements(table: string): [string, string] {
  return [
    `CREATE TABLE IF NOT EXISTS ${table} (
  id TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
)`,
    `CREATE INDEX IF NOT EXISTS ${table}_expiry ON ${table} (expires_at)`,
  ];
}

function postgresTableStatements(table: string): [string, string] {
  // Postgres forbids schema-qualified index names in CREATE INDEX.
  const dot = table.indexOf(".");
  const indexName = `${dot === -1 ? table : table.slice(dot + 1)}_expiry`;
  return [
    `CREATE TABLE IF NOT EXISTS ${table} (
  id text PRIMARY KEY,
  expires_at bigint NOT NULL
)`,
    `CREATE INDEX IF NOT EXISTS ${indexName} ON ${table} (expires_at)`,
  ];
}

/** SQL migration schema for `D1ReplayGuard`. */
export function d1ReplayGuardSchema(table = "seen_tokens"): string {
  if (!D1_IDENT.test(table)) {
    throw new Error(`d1ReplayGuardSchema: invalid table name ${JSON.stringify(table)}`);
  }
  const [createTable, createIndex] = d1TableStatements(table);
  return `${createTable};\n${createIndex};\n`;
}

/** Default SQL migration schema for `D1ReplayGuard` (table `seen_tokens`). */
export const D1_REPLAY_GUARD_SCHEMA = d1ReplayGuardSchema();

/** SQL migration schema for `PostgresReplayGuard`. */
export function postgresReplayGuardSchema(table = "seen_tokens"): string {
  if (!PG_IDENT.test(table)) {
    throw new Error(`postgresReplayGuardSchema: invalid table name ${JSON.stringify(table)}`);
  }
  const [createTable, createIndex] = postgresTableStatements(table);
  return `${createTable};\n${createIndex};\n`;
}

/** Default SQL migration schema for `PostgresReplayGuard` (table `seen_tokens`). */
export const POSTGRES_REPLAY_GUARD_SCHEMA = postgresReplayGuardSchema();

export interface D1ReplayGuardOptions {
  /** Table name (default `"seen_tokens"`). */
  table?: string;
  /**
   * Default `true`: run `CREATE TABLE IF NOT EXISTS` and index creation on
   * first use. Set to `false` when migrations own the schema (see
   * `D1_REPLAY_GUARD_SCHEMA` / `d1ReplayGuardSchema`).
   */
  createTable?: boolean;
  /** Override current time in milliseconds since the Unix epoch (tests). */
  now?: () => number;
}

function readChanges(result: unknown): number {
  if (typeof result === "object" && result !== null) {
    if ("meta" in result && typeof result.meta === "object" && result.meta !== null && "changes" in result.meta) {
      const changes = result.meta.changes;
      if (typeof changes === "number" || typeof changes === "bigint") return Number(changes);
    }
    if ("changes" in result) {
      const changes = result.changes;
      if (typeof changes === "number" || typeof changes === "bigint") return Number(changes);
    }
  }
  throw new Error("D1ReplayGuard: database run() result did not include meta.changes");
}

/**
 * Atomic replay guard backed by Cloudflare D1 (`INSERT OR IGNORE`).
 *
 * One of two racing claims inserts zero rows, so `meta.changes === 1` grants
 * ownership atomically across all Worker isolates.
 */
export class D1ReplayGuard implements ReplayGuard {
  private readonly table: string;
  private readonly createTable: boolean;
  private readonly now: () => number;
  private ready: Promise<void> | undefined;

  constructor(
    private readonly db: D1DatabaseLike,
    options: D1ReplayGuardOptions = {},
  ) {
    const table = options.table ?? "seen_tokens";
    if (!D1_IDENT.test(table)) {
      throw new Error(`D1ReplayGuard: invalid table name ${JSON.stringify(table)}`);
    }
    this.table = table;
    this.createTable = options.createTable ?? true;
    this.now = options.now ?? Date.now;
  }

  private ensureTable(): Promise<void> {
    if (!this.createTable) return Promise.resolve();
    const [createTable, createIndex] = d1TableStatements(this.table);
    return (this.ready ??= (async () => {
      await this.db.prepare(createTable).run();
      await this.db.prepare(createIndex).run();
    })().catch((err: unknown) => {
      this.ready = undefined; // retry next time rather than wedge the isolate
      throw err;
    }));
  }

  async claim(jti: string, expiresAtS: number): Promise<boolean> {
    await this.ensureTable();
    const res = await this.db
      .prepare(`INSERT OR IGNORE INTO ${this.table} (id, expires_at) VALUES (?1, ?2)`)
      .bind(jti, Math.ceil(expiresAtS))
      .run();
    return readChanges(res) === 1;
  }

  /** Delete rows that expired more than `graceSec` seconds ago (default `60`). */
  async sweep(options: { graceSec?: number } = {}): Promise<void> {
    await this.ensureTable();
    const graceSec = options.graceSec ?? 60;
    await this.db
      .prepare(`DELETE FROM ${this.table} WHERE expires_at < ?1`)
      .bind(Math.floor(this.now() / 1000) - graceSec)
      .run();
  }
}

export interface PostgresReplayGuardOptions {
  /** Table name, optionally schema-qualified (default `"seen_tokens"`). */
  table?: string;
  /**
   * Default `true`: run `CREATE TABLE IF NOT EXISTS` and index creation on
   * first use. Set to `false` when migrations own the schema (see
   * `POSTGRES_REPLAY_GUARD_SCHEMA` / `postgresReplayGuardSchema`).
   */
  createTable?: boolean;
  /** Override current time in milliseconds since the Unix epoch (tests). */
  now?: () => number;
}

function extractRows(result: unknown): Array<Record<string, unknown>> {
  const rows = Array.isArray(result)
    ? result
    : typeof result === "object" && result !== null && "rows" in result && Array.isArray(result.rows)
      ? result.rows
      : null;
  if (rows === null) {
    throw new Error("PostgresReplayGuard: database query() result did not include rows");
  }
  return rows.filter((row): row is Record<string, unknown> => typeof row === "object" && row !== null);
}

/**
 * Atomic replay guard backed by Postgres (`INSERT ... ON CONFLICT DO NOTHING`).
 *
 * Fits `@neondatabase/serverless` (`(text, params) => sql.query(text, params)`),
 * `node-postgres` / Hyperdrive (`pool.query`), and PGlite (`db.query`).
 */
export class PostgresReplayGuard implements ReplayGuard {
  private readonly table: string;
  private readonly createTable: boolean;
  private readonly now: () => number;
  private ready: Promise<void> | undefined;

  constructor(
    private readonly query: SqlQuery,
    options: PostgresReplayGuardOptions = {},
  ) {
    const table = options.table ?? "seen_tokens";
    if (!PG_IDENT.test(table)) {
      throw new Error(`PostgresReplayGuard: invalid table name ${JSON.stringify(table)}`);
    }
    this.table = table;
    this.createTable = options.createTable ?? true;
    this.now = options.now ?? Date.now;
  }

  private ensureTable(): Promise<void> {
    if (!this.createTable) return Promise.resolve();
    const [createTable, createIndex] = postgresTableStatements(this.table);
    return (this.ready ??= (async () => {
      await this.query(createTable, []);
      await this.query(createIndex, []);
    })().catch((err: unknown) => {
      this.ready = undefined; // retry next time rather than wedge the isolate
      throw err;
    }));
  }

  async claim(jti: string, expiresAtS: number): Promise<boolean> {
    await this.ensureTable();
    const result = await this.query(
      `INSERT INTO ${this.table} (id, expires_at) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING RETURNING id`,
      [jti, Math.ceil(expiresAtS)],
    );
    return extractRows(result).length === 1;
  }

  /** Delete rows that expired more than `graceSec` seconds ago (default `60`). */
  async sweep(options: { graceSec?: number } = {}): Promise<void> {
    await this.ensureTable();
    const graceSec = options.graceSec ?? 60;
    await this.query(`DELETE FROM ${this.table} WHERE expires_at < $1`, [
      Math.floor(this.now() / 1000) - graceSec,
    ]);
  }
}
