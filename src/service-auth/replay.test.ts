import { P256Keypair } from "@atproto/crypto";
import { PGlite } from "@electric-sql/pglite";
import { describe, expect, it } from "vitest";
import { sqliteD1 } from "../test/sqlite-d1.js";
import { bytesToBase64Url, jsonToBase64Url } from "./base64url.js";
import {
  D1_REPLAY_GUARD_SCHEMA,
  D1ReplayGuard,
  MemoryReplayGuard,
  POSTGRES_REPLAY_GUARD_SCHEMA,
  PostgresReplayGuard,
  d1ReplayGuardSchema,
  postgresReplayGuardSchema,
  type ReplayGuard,
} from "./replay.js";
import { verifyServiceAuth } from "./verify.js";

describe.each<[string, (now: () => number) => ReplayGuard & { sweep(): Promise<void> }]>([
  ["MemoryReplayGuard", (now) => new MemoryReplayGuard(now)],
  ["D1ReplayGuard", (now) => new D1ReplayGuard(sqliteD1(), { now })],
  [
    "PostgresReplayGuard ({ rows })",
    (now) => {
      const db = new PGlite();
      return new PostgresReplayGuard((text, params) => db.query(text, params), { now });
    },
  ],
  [
    "PostgresReplayGuard (bare array / Neon shape)",
    (now) => {
      const db = new PGlite();
      return new PostgresReplayGuard(async (text, params) => (await db.query(text, params)).rows, { now });
    },
  ],
])("%s", (_name, make) => {
  it("claims a jti once, isolates distinct jtis, and handles concurrent races atomically", async () => {
    let t = 1_760_000_000_000;
    const guard = make(() => t);
    const exp = 1_760_000_060.5;

    expect(await guard.claim("did:plc:a jti-1", exp)).toBe(true);
    expect(await guard.claim("did:plc:a jti-1", exp)).toBe(false);
    expect(await guard.claim("did:plc:b jti-1", exp)).toBe(true);

    const race = await Promise.all([
      guard.claim("did:plc:a race", exp),
      guard.claim("did:plc:a race", exp),
      guard.claim("did:plc:a race", exp),
    ]);
    expect(race.filter(Boolean)).toHaveLength(1);
    expect(race.filter((x) => !x)).toHaveLength(2);
  });

  it("sweeps expired entries while keeping live ones", async () => {
    let t = 1_760_000_000_000;
    const guard = make(() => t);
    const nowS = 1_760_000_000;

    expect(await guard.claim("old", nowS + 10)).toBe(true);
    expect(await guard.claim("live", nowS + 300)).toBe(true);

    // Move past expiry + 60s grace window.
    t = (nowS + 120) * 1000;
    await guard.sweep();

    expect(await guard.claim("old", nowS + 300)).toBe(true);
    expect(await guard.claim("live", nowS + 300)).toBe(false);
  });
});

describe("D1ReplayGuard schema and options", () => {
  it("works with D1_REPLAY_GUARD_SCHEMA and createTable: false, and rejects invalid table names", async () => {
    const db = sqliteD1();
    for (const stmt of D1_REPLAY_GUARD_SCHEMA.split(";").map((s) => s.trim()).filter(Boolean)) {
      await db.prepare(stmt).run();
    }
    const guard = new D1ReplayGuard(db, { createTable: false });
    expect(await guard.claim("a", 1_760_000_060)).toBe(true);
    expect(await guard.claim("a", 1_760_000_060)).toBe(false);

    expect(() => d1ReplayGuardSchema("x; DROP TABLE y")).toThrow();
    expect(() => new D1ReplayGuard(db, { table: "schema.table" })).toThrow();
  });

  it("fails closed when run() omits meta.changes", async () => {
    const broken = {
      prepare: () => ({
        bind: () => ({ first: async () => null, run: async () => ({}), bind: () => ({}) }),
        first: async () => null,
        run: async () => ({}),
      }),
    };
    const guard = new D1ReplayGuard(broken as never, { createTable: false });
    await expect(guard.claim("a", 1_760_000_060)).rejects.toThrow(/meta\.changes/);
  });
});

describe("PostgresReplayGuard schema and options", () => {
  it("works with schema-qualified tables, POSTGRES_REPLAY_GUARD_SCHEMA, and createTable: false", async () => {
    const db = new PGlite();
    await db.exec("CREATE SCHEMA auth;");
    await db.exec(postgresReplayGuardSchema("auth.replay_ids"));

    const seen: string[] = [];
    const guard = new PostgresReplayGuard(
      async (text, params) => {
        seen.push(text);
        return db.query(text, params);
      },
      { table: "auth.replay_ids", createTable: false },
    );
    expect(await guard.claim("a", 1_760_000_060)).toBe(true);
    expect(await guard.claim("a", 1_760_000_060)).toBe(false);
    expect(seen.some((q) => q.includes("CREATE TABLE"))).toBe(false);

    expect(POSTGRES_REPLAY_GUARD_SCHEMA).toContain("CREATE TABLE IF NOT EXISTS seen_tokens");
    expect(() => postgresReplayGuardSchema("x; DROP TABLE y")).toThrow();
    expect(() => new PostgresReplayGuard(async () => [], { table: "a.b.c" })).toThrow();
  });

  it("fails closed when query() returns an unrecognized shape without rows", async () => {
    const emptyObjGuard = new PostgresReplayGuard(async () => ({}), { createTable: false });
    await expect(emptyObjGuard.claim("a", 1_760_000_060)).rejects.toThrow(/rows/);

    const nullGuard = new PostgresReplayGuard(async () => null, { createTable: false });
    await expect(nullGuard.claim("a", 1_760_000_060)).rejects.toThrow(/rows/);

    const signer = await P256Keypair.create();
    const now = 1_760_000_000;
    const h = jsonToBase64Url({ typ: "JWT", alg: "ES256" });
    const p = jsonToBase64Url({
      iss: "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
      aud: "did:web:api.example",
      exp: now + 60,
      jti: "jti-1",
    });
    const sig = await signer.sign(new TextEncoder().encode(`${h}.${p}`));
    const token = `${h}.${p}.${bytesToBase64Url(sig)}`;

    expect(
      await verifyServiceAuth(token, {
        expectedAudience: "did:web:api.example",
        nowSec: now,
        replayGuard: emptyObjGuard,
        resolveDidKey: async () => signer.did(),
      }),
    ).toEqual({ ok: false, reason: "replay-check-failed" });
  });
});
