import {
  formatDidKey,
  formatDidVerificationMethod,
  parseMultikey,
  verifySignature,
} from "@atproto/crypto";
import { isValidDid } from "@atproto/syntax";
import type { AuthStore } from "../server/stores/types.js";
import { decodeBase64Url, parseJsonObject } from "./base64url.js";
import type { ReplayGuard } from "./replay.js";

/**
 * Verifier for AT Protocol inter-service authentication JWTs
 * (supporting both `ES256` P-256 and `ES256K` secp256k1 keys).
 *
 * ## Verification order
 *
 * 1. Audience configuration, JWT structure, `alg` in `["ES256", "ES256K"]`,
 *    and `typ` blocklist (`at+jwt`, `refresh+jwt`, `dpop+jwt`) to prevent
 *    OAuth/DPoP token confusion.
 * 2. Claims shape (`iss` valid `did:plc:` or `did:web:`, `aud`, finite `exp`,
 *    optional `iat`, `lxm`, `jti`).
 * 3. `isAllowedIssuer(iss)` BEFORE any store read or outbound fetch (SSRF guard).
 * 4. Workers-safe HTTPS-only DID document fetch (`redirect: "manual"`, private
 *    and link-local hosts blocked, 5s timeout covering body read, 256 KiB cap,
 *    `doc.id === iss`), cached in a bounded isolate LRU and optional `AuthStore`.
 * 5. Key selection matching the JWT's `kid` (default `#atproto`).
 * 6. Cryptographic signature verification (strict low-S, curve matching `alg`),
 *    with at most one force-refresh per 60s for key rotation.
 * 7. Post-signature checks: `aud`, `lxm`, `exp`, `iat`, lifetime bounds.
 * 8. Replay protection (`requireJti` and atomic `replayGuard.claim`) last, so
 *    invalid or expired tokens cannot poison the replay store.
 */

const DOC_TIMEOUT_MS = 5_000;
/** Far above any real DID document. */
const DOC_MAX_BYTES = 256 * 1024;
const CLOCK_SKEW_SEC = 30;
const MAX_LIFETIME_SEC = 600;
const ALLOWED_ALGS = new Set(["ES256", "ES256K"]);
const DISALLOWED_TYPS = new Set(["at+jwt", "refresh+jwt", "dpop+jwt"]);

const KEY_FRESH_MS = 60 * 60 * 1000; // 1 hour
const KEY_STALE_TOLERANCE_MS = 24 * 60 * 60 * 1000; // 24 hours
const KEY_RETRY_BACKOFF_MS = 60 * 1000; // 60 seconds
/**
 * How long a lookup that failed or found no usable key is remembered. Short so
 * a transient host blip recovers quickly while preventing fetch amplification.
 */
const KEY_FAILURE_TTL_MS = 10 * 1000;
/** Issuers are caller-chosen on public routes, so isolate caches are bounded. */
const KEY_CACHE_MAX_ENTRIES = 1_000;
const MAX_VERIFICATION_METHODS = 64;
const DID_KEY_STORE_PREFIX = "didkey:";
const DEFAULT_PLC_DIRECTORY_URL = "https://plc.directory";
const DID_PLC_RE = /^did:plc:[a-z2-7]{24}$/;
const UNSAFE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/**
 * Derive the expected XRPC lexicon method (`lxm`) from an HTTP path (ignoring
 * any query string). Returns `null` for non-`/xrpc/` or malformed paths.
 */
export function requestLxm(path: string): string | null {
  const cleanPath = path.split("?")[0] ?? "";
  const prefix = "/xrpc/";
  if (!cleanPath.startsWith(prefix)) return null;
  const lxm = cleanPath.slice(prefix.length);
  if (!lxm || lxm.includes("/")) return null;
  return lxm;
}

export type ServiceAuthFailure =
  | "malformed-token"
  | "unsupported-alg"
  | "invalid-typ"
  | "malformed-claims"
  | "issuer-not-allowed"
  | "audience-unconfigured"
  | "did-resolution-failed"
  | "no-atproto-key"
  | "bad-signature"
  | "audience-mismatch"
  | "lxm-mismatch"
  | "expired"
  | "not-yet-valid"
  | "lifetime-too-long"
  | "missing-jti"
  | "replayed"
  | "replay-check-failed";

export interface ServiceAuthClaims {
  iss: string;
  aud: string;
  exp: number;
  iat?: number;
  lxm?: string;
  jti?: string;
}

export type ServiceAuthResult =
  | { ok: true; iss: string; claims: ServiceAuthClaims }
  | { ok: false; reason: ServiceAuthFailure };

export interface VerifyServiceAuthOptions {
  /**
   * This service's own DID (e.g. `did:web:api.example`), or a list of accepted
   * audiences (e.g. `[serviceDid, `${serviceDid}#service`]`).
   */
  expectedAudience: string | readonly string[] | undefined;
  /** Expected XRPC method NSID (`lxm`). Omit only when any method is accepted. */
  expectedLxm?: string;
  /**
   * Refuse an issuer before any store read or outbound DID fetch. Pass wherever
   * only allowlisted issuers are accepted.
   */
  isAllowedIssuer?: (iss: string) => boolean | Promise<boolean>;
  /**
   * Optional shared `AuthStore` used to cache resolved DID keys across Worker
   * isolates under the `didkey:` prefix (1h fresh TTL, 24h stale tolerance).
   */
  store?: AuthStore;
  /**
   * Optional atomic replay guard (`D1ReplayGuard`, `PostgresReplayGuard`, or
   * `MemoryReplayGuard`). When provided and the token carries a `jti`,
   * `${iss} ${jti}` is claimed after signature and temporal validation.
   */
  replayGuard?: ReplayGuard;
  /** Require a `jti` claim on verified tokens (default `false`). */
  requireJti?: boolean;
  /** Maximum allowed token lifetime in seconds (default `600`). */
  maxLifetimeSec?: number;
  /** Clock skew tolerance in seconds (default `30`). */
  clockSkewSec?: number;
  /** PLC directory origin for `did:plc:` lookups (default `"https://plc.directory"`). */
  plcDirectoryUrl?: string;
  /** Override current Unix epoch seconds (tests). */
  nowSec?: number;
  /** Override DID → `did:key:...` resolution for a given `(iss, kid)` (tests). */
  resolveDidKey?: (iss: string, kid: string) => Promise<string | null>;
  /** Override `fetch` used by the built-in DID resolver (tests). */
  fetchImpl?: typeof fetch;
}

interface CachedDidKeys {
  keys: Record<string, string>;
  resolvedAt: number;
  retryNotBefore?: number;
  refreshNotBefore?: number;
}

interface FailedLookup {
  until: number;
  kind: "failed" | "no-key";
}

const didKeyCache = new Map<string, CachedDidKeys>();
const failedLookups = new Map<string, FailedLookup>();

function getLru<V>(cache: Map<string, V>, key: string): V | undefined {
  const value = cache.get(key);
  if (value === undefined) return undefined;
  // Re-insert so the entry becomes most-recently-used.
  cache.delete(key);
  cache.set(key, value);
  return value;
}

function setLru<V>(cache: Map<string, V>, key: string, value: V): void {
  cache.delete(key);
  if (cache.size >= KEY_CACHE_MAX_ENTRIES) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(key, value);
}

/** Pre-populate the isolate DID key cache without network I/O (tests or warm-up). */
export function seedDidKeyCache(
  did: string,
  didKey: string,
  options: { kid?: string; nowMs?: number } = {},
): void {
  const rawKid = options.kid ?? "atproto";
  const kid = rawKid.startsWith("#") ? rawKid.slice(1) : rawKid;
  if (!kid || UNSAFE_KEYS.has(kid)) {
    throw new Error(`seedDidKeyCache: invalid kid ${JSON.stringify(rawKid)}`);
  }
  const existing = didKeyCache.get(did);
  const keys = existing ? { ...existing.keys, [kid]: didKey } : { [kid]: didKey };
  failedLookups.delete(did);
  setLru(didKeyCache, did, { keys, resolvedAt: options.nowMs ?? Date.now() });
}

/** Clear the isolate-local DID key and negative lookup caches. */
export function resetDidKeyCache(): void {
  didKeyCache.clear();
  failedLookups.clear();
}

function escapesHostOrPath(segment: string): boolean {
  return (
    segment.includes("/") ||
    segment.includes("\\") ||
    segment.includes("?") ||
    segment.includes("#") ||
    segment.includes("@") ||
    /[\s\x00-\x1f\x7f]/.test(segment)
  );
}

function didWebToUrl(did: string): string | null {
  const prefix = "did:web:";
  if (!did.startsWith(prefix)) return null;
  const idParts = did.slice(prefix.length).split(":");
  if (!idParts[0]) return null;
  try {
    const host = decodeURIComponent(idParts[0]);
    const pathParts = idParts.slice(1).map(decodeURIComponent);
    if (!host || escapesHostOrPath(host)) return null;
    for (const part of pathParts) {
      if (!part || part === "." || part === ".." || escapesHostOrPath(part)) return null;
    }
    const path = pathParts.length > 0 ? `/${pathParts.join("/")}/did.json` : "/.well-known/did.json";
    const href = `https://${host}${path}`;
    const parsed = new URL(href);
    if (parsed.protocol !== "https:" || parsed.username !== "" || parsed.password !== "" || !parsed.hostname) {
      return null;
    }
    return href;
  } catch {
    return null;
  }
}

function didPlcToUrl(did: string, directory: string = DEFAULT_PLC_DIRECTORY_URL): string | null {
  if (!DID_PLC_RE.test(did)) return null;
  return `${directory.replace(/\/+$/, "")}/${did}`;
}

function isDisallowedDidHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (
    !h ||
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal")
  ) {
    return true;
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) {
    const parts = h.split(".").map(Number);
    if (parts.some((n) => n < 0 || n > 255)) return true;
    const a = parts[0]!;
    const b = parts[1]!;
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224
    ) {
      return true;
    }
  }
  if (h.includes(":")) {
    if (
      h === "::1" ||
      h === "::" ||
      /^fe[89ab][0-9a-f]:/.test(h) ||
      /^f[cd][0-9a-f]{2}:/.test(h) ||
      h.startsWith("::ffff:") ||
      /^ff[0-9a-f]{2}:/.test(h)
    ) {
      return true;
    }
  }
  return false;
}

async function readCapped(res: Response, maxBytes: number): Promise<Uint8Array | "too-large" | "failed"> {
  const rawLength = res.headers.get("content-length");
  if (rawLength !== null) {
    const contentLength = Number(rawLength);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      await res.body?.cancel().catch(() => undefined);
      return "too-large";
    }
  }
  if (!res.body) return new Uint8Array();
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        return "too-large";
      }
      chunks.push(value);
    }
  } catch {
    return "failed";
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/**
 * HTTPS-only, no-redirect fetch of a DID document with a 5s timeout covering
 * both headers and body streaming, and a 256 KiB body cap.
 *
 * Uses `redirect: "manual"` and inspects the status code instead of passing
 * `redirect: "error"` (or calling `@atproto-labs/did-resolver`), because
 * Cloudflare Workers throws a `TypeError` for `redirect: "error"` in both
 * `fetch()` and `new Request()`.
 */
async function fetchDidDocument(iss: string, href: string, fetchImpl: typeof fetch): Promise<unknown> {
  const url = new URL(href);
  if (url.protocol !== "https:") {
    throw new Error(`refused non-HTTPS DID document fetch: ${url.protocol}`);
  }
  if (isDisallowedDidHost(url.hostname)) {
    throw new Error(`refused DID document fetch to disallowed host: ${url.hostname}`);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DOC_TIMEOUT_MS);
  try {
    const res = await fetchImpl(href, {
      headers: { accept: "application/did+ld+json,application/json" },
      redirect: "manual",
      signal: controller.signal,
    });
    if ((res.status >= 300 && res.status < 400) || res.type === "opaqueredirect") {
      await res.body?.cancel().catch(() => undefined);
      throw new Error(`refused DID document redirect (${res.status}) from ${url.hostname}`);
    }
    if (!res.ok) {
      await res.body?.cancel().catch(() => undefined);
      throw new Error(`DID document fetch returned HTTP ${res.status} for ${iss}`);
    }
    const bytes = await readCapped(res, DOC_MAX_BYTES);
    if (typeof bytes === "string") {
      throw new Error(`DID document body ${bytes} for ${iss}`);
    }
    return JSON.parse(decoder.decode(bytes));
  } finally {
    clearTimeout(timer);
  }
}

function extractDidKeys(iss: string, doc: unknown): Record<string, string> {
  if (doc === null || typeof doc !== "object" || Array.isArray(doc) || (doc as { id?: unknown }).id !== iss) {
    throw new Error(`DID document id mismatch for ${iss}`);
  }
  const methods = (doc as { verificationMethod?: unknown }).verificationMethod;
  if (!Array.isArray(methods)) return {};

  const keys: Record<string, string> = {};
  let count = 0;
  for (const vm of methods) {
    if (count >= MAX_VERIFICATION_METHODS) break;
    if (vm === null || typeof vm !== "object" || Array.isArray(vm)) continue;
    const { id, type, publicKeyMultibase } = vm as {
      id?: unknown;
      type?: unknown;
      publicKeyMultibase?: unknown;
    };
    if (typeof id !== "string" || typeof publicKeyMultibase !== "string") continue;

    let fragment: string | null = null;
    if (id.startsWith("#")) {
      fragment = id.slice(1);
    } else if (id.startsWith(`${iss}#`)) {
      fragment = id.slice(iss.length + 1);
    }
    if (!fragment || UNSAFE_KEYS.has(fragment)) continue;

    try {
      let didKey: string;
      if (typeof type === "string") {
        didKey = formatDidVerificationMethod({ type, publicKeyMultibase });
      } else if (type === undefined && publicKeyMultibase.startsWith("z")) {
        const { jwtAlg, keyBytes } = parseMultikey(publicKeyMultibase);
        didKey = formatDidKey(jwtAlg, keyBytes);
      } else {
        continue;
      }
      keys[fragment] = didKey;
      count++;
    } catch {
      continue;
    }
  }
  return keys;
}

async function defaultResolveDidKeys(
  iss: string,
  fetchImpl: typeof fetch,
  plcDirectoryUrl: string,
): Promise<Record<string, string>> {
  const url = iss.startsWith("did:web:")
    ? didWebToUrl(iss)
    : iss.startsWith("did:plc:")
      ? didPlcToUrl(iss, plcDirectoryUrl)
      : null;
  if (!url) {
    throw new Error(`unsupported DID method: ${iss}`);
  }
  const doc = await fetchDidDocument(iss, url, fetchImpl);
  return extractDidKeys(iss, doc);
}

async function readStoreDidKeys(store: AuthStore, did: string): Promise<CachedDidKeys | null> {
  try {
    const raw = await store.get(`${DID_KEY_STORE_PREFIX}${did}`);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as {
      keys?: unknown;
      didKey?: unknown;
      resolvedAt?: unknown;
    };
    if (!parsed || typeof parsed !== "object" || typeof parsed.resolvedAt !== "number" || !Number.isFinite(parsed.resolvedAt)) {
      return null;
    }
    if (parsed.keys && typeof parsed.keys === "object" && !Array.isArray(parsed.keys)) {
      const keys: Record<string, string> = {};
      for (const [k, v] of Object.entries(parsed.keys)) {
        if (!UNSAFE_KEYS.has(k) && typeof v === "string") keys[k] = v;
      }
      return { keys, resolvedAt: parsed.resolvedAt };
    }
    if (typeof parsed.didKey === "string") {
      return { keys: { atproto: parsed.didKey }, resolvedAt: parsed.resolvedAt };
    }
    return null;
  } catch (err) {
    console.warn(`atproto-cf-auth: DID key cache read failed for ${did}`, err);
    return null;
  }
}

async function writeStoreDidKeys(store: AuthStore, did: string, entry: CachedDidKeys): Promise<void> {
  try {
    const atprotoKey = Object.hasOwn(entry.keys, "atproto") ? entry.keys["atproto"] : undefined;
    const payload = JSON.stringify({
      keys: entry.keys,
      resolvedAt: entry.resolvedAt,
      ...(atprotoKey !== undefined ? { didKey: atprotoKey } : {}),
    });
    await store.set(`${DID_KEY_STORE_PREFIX}${did}`, payload, Math.floor(KEY_STALE_TOLERANCE_MS / 1000));
  } catch (err) {
    console.warn(`atproto-cf-auth: DID key cache write failed for ${did}`, err);
  }
}

async function resolveDidKeysCached(
  iss: string,
  opts: {
    store?: AuthStore;
    fetchImpl: typeof fetch;
    plcDirectoryUrl: string;
    nowMs: number;
    forceRefresh?: boolean;
  },
): Promise<{ ok: true; keys: Record<string, string>; fromCache: boolean } | { ok: false }> {
  const local = getLru(didKeyCache, iss);

  if (opts.forceRefresh) {
    if (local?.refreshNotBefore !== undefined && opts.nowMs < local.refreshNotBefore) {
      return { ok: true, keys: local.keys, fromCache: true };
    }
    try {
      const keys = await defaultResolveDidKeys(iss, opts.fetchImpl, opts.plcDirectoryUrl);
      if (Object.keys(keys).length > 0) {
        const entry: CachedDidKeys = {
          keys,
          resolvedAt: opts.nowMs,
          refreshNotBefore: opts.nowMs + KEY_RETRY_BACKOFF_MS,
        };
        setLru(didKeyCache, iss, entry);
        failedLookups.delete(iss);
        if (opts.store) await writeStoreDidKeys(opts.store, iss, { keys, resolvedAt: opts.nowMs });
      } else {
        didKeyCache.delete(iss);
        setLru(failedLookups, iss, { until: opts.nowMs + KEY_FAILURE_TTL_MS, kind: "no-key" });
      }
      return { ok: true, keys, fromCache: false };
    } catch (err) {
      console.warn(`atproto-cf-auth: DID document refresh failed for ${iss}`, err);
      if (local) {
        setLru(didKeyCache, iss, { ...local, refreshNotBefore: opts.nowMs + KEY_RETRY_BACKOFF_MS });
      }
      return { ok: false };
    }
  }

  if (local && opts.nowMs - local.resolvedAt < KEY_FRESH_MS) {
    return { ok: true, keys: local.keys, fromCache: true };
  }
  if (
    local &&
    local.retryNotBefore !== undefined &&
    opts.nowMs < local.retryNotBefore &&
    opts.nowMs - local.resolvedAt < KEY_STALE_TOLERANCE_MS
  ) {
    return { ok: true, keys: local.keys, fromCache: true };
  }

  let storeEntry: CachedDidKeys | null = null;
  if (opts.store) {
    storeEntry = await readStoreDidKeys(opts.store, iss);
    if (storeEntry && opts.nowMs - storeEntry.resolvedAt < KEY_FRESH_MS) {
      setLru(didKeyCache, iss, storeEntry);
      return { ok: true, keys: storeEntry.keys, fromCache: true };
    }
  }

  const failed = getLru(failedLookups, iss);
  if (failed !== undefined) {
    if (opts.nowMs < failed.until) {
      return failed.kind === "no-key" ? { ok: true, keys: {}, fromCache: false } : { ok: false };
    }
    failedLookups.delete(iss);
  }

  try {
    const keys = await defaultResolveDidKeys(iss, opts.fetchImpl, opts.plcDirectoryUrl);
    if (Object.keys(keys).length > 0) {
      const entry: CachedDidKeys = { keys, resolvedAt: opts.nowMs };
      setLru(didKeyCache, iss, entry);
      if (opts.store) await writeStoreDidKeys(opts.store, iss, entry);
    } else {
      setLru(failedLookups, iss, { until: opts.nowMs + KEY_FAILURE_TTL_MS, kind: "no-key" });
    }
    return { ok: true, keys, fromCache: false };
  } catch (err) {
    console.warn(`atproto-cf-auth: DID document resolution failed for ${iss}`, err);
    const lastGood =
      local && storeEntry
        ? storeEntry.resolvedAt > local.resolvedAt
          ? storeEntry
          : local
        : (local ?? storeEntry);
    if (lastGood && opts.nowMs - lastGood.resolvedAt < KEY_STALE_TOLERANCE_MS) {
      setLru(didKeyCache, iss, { ...lastGood, retryNotBefore: opts.nowMs + KEY_RETRY_BACKOFF_MS });
      return { ok: true, keys: lastGood.keys, fromCache: true };
    }
    setLru(failedLookups, iss, { until: opts.nowMs + KEY_FAILURE_TTL_MS, kind: "failed" });
    return { ok: false };
  }
}

function normalizeKid(rawKid: string | undefined, iss: string): string | null {
  if (rawKid === undefined) return "atproto";
  if (rawKid.startsWith("#")) {
    const fragment = rawKid.slice(1);
    return fragment && !UNSAFE_KEYS.has(fragment) ? fragment : null;
  }
  const hash = rawKid.indexOf("#");
  if (hash !== -1) {
    if (rawKid.slice(0, hash) !== iss) return null;
    const fragment = rawKid.slice(hash + 1);
    return fragment && !UNSAFE_KEYS.has(fragment) ? fragment : null;
  }
  return rawKid && !UNSAFE_KEYS.has(rawKid) ? rawKid : null;
}

function lookupKey(keys: Record<string, string>, kid: string): string | null {
  return Object.hasOwn(keys, kid) ? (keys[kid] ?? null) : null;
}

function parseAudiences(expected: string | readonly string[] | undefined): Set<string> | null {
  if (typeof expected === "string") {
    return expected.length > 0 ? new Set([expected]) : null;
  }
  if (Array.isArray(expected)) {
    const valid = expected.filter((a): a is string => typeof a === "string" && a.length > 0);
    return valid.length > 0 ? new Set(valid) : null;
  }
  return null;
}

/**
 * Verify an AT Protocol inter-service authentication JWT.
 *
 * Accepts either a raw compact JWS (`<header>.<payload>.<sig>`) — strip any
 * `Bearer ` prefix before calling.
 */
export async function verifyServiceAuth(
  token: string,
  opts: VerifyServiceAuthOptions,
): Promise<ServiceAuthResult> {
  // 1. Audience configuration, JWT structure, alg allowlist, typ blocklist.
  const audiences = parseAudiences(opts.expectedAudience);
  if (!audiences) {
    return { ok: false, reason: "audience-unconfigured" };
  }

  const parts = token.split(".");
  if (parts.length !== 3) return { ok: false, reason: "malformed-token" };
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];

  const headerBytes = decodeBase64Url(headerB64);
  const payloadBytes = decodeBase64Url(payloadB64);
  const sigBytes = decodeBase64Url(sigB64);
  if (!headerBytes || !payloadBytes || !sigBytes || sigBytes.byteLength === 0) {
    return { ok: false, reason: "malformed-token" };
  }

  const header = parseJsonObject(headerBytes);
  if (!header || typeof header["alg"] !== "string") {
    return { ok: false, reason: "malformed-token" };
  }
  const headerAlg = header["alg"];
  if (!ALLOWED_ALGS.has(headerAlg)) {
    return { ok: false, reason: "unsupported-alg" };
  }
  if (header["typ"] !== undefined && typeof header["typ"] !== "string") {
    return { ok: false, reason: "malformed-token" };
  }
  if (typeof header["typ"] === "string" && DISALLOWED_TYPS.has(header["typ"].toLowerCase())) {
    return { ok: false, reason: "invalid-typ" };
  }
  if (header["kid"] !== undefined && (typeof header["kid"] !== "string" || header["kid"].length === 0)) {
    return { ok: false, reason: "malformed-token" };
  }

  // 2. Claims shape.
  const payload = parseJsonObject(payloadBytes);
  const iss = payload?.["iss"];
  const aud = payload?.["aud"];
  const exp = payload?.["exp"];
  const iat = payload?.["iat"];
  const lxm = payload?.["lxm"];
  const jti = payload?.["jti"];

  if (
    !payload ||
    typeof iss !== "string" ||
    !isValidDid(iss) ||
    !(DID_PLC_RE.test(iss) || didWebToUrl(iss) !== null) ||
    typeof aud !== "string" ||
    aud.length === 0 ||
    typeof exp !== "number" ||
    !Number.isFinite(exp)
  ) {
    return { ok: false, reason: "malformed-claims" };
  }
  if (iat !== undefined && (typeof iat !== "number" || !Number.isFinite(iat))) {
    return { ok: false, reason: "malformed-claims" };
  }
  if (lxm !== undefined && typeof lxm !== "string") {
    return { ok: false, reason: "malformed-claims" };
  }
  if (jti !== undefined && (typeof jti !== "string" || jti.length === 0 || jti.length > 256)) {
    return { ok: false, reason: "malformed-claims" };
  }

  const claims: ServiceAuthClaims = {
    iss,
    aud,
    exp,
    ...(typeof iat === "number" ? { iat } : {}),
    ...(typeof lxm === "string" ? { lxm } : {}),
    ...(typeof jti === "string" ? { jti } : {}),
  };

  // 3. Issuer allowlist BEFORE any store read or outbound DID fetch (SSRF guard).
  if (opts.isAllowedIssuer && !(await opts.isAllowedIssuer(claims.iss))) {
    return { ok: false, reason: "issuer-not-allowed" };
  }

  // 4 & 5. Resolve issuer's DID keys (cached) and match JWT `kid`.
  const kid = normalizeKid(header["kid"] as string | undefined, claims.iss);
  if (!kid) {
    return { ok: false, reason: "no-atproto-key" };
  }

  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const clockSkewSec = opts.clockSkewSec ?? CLOCK_SKEW_SEC;
  const maxLifetimeSec = opts.maxLifetimeSec ?? MAX_LIFETIME_SEC;
  const fetchImpl = opts.fetchImpl ?? fetch;
  const plcDirectoryUrl = opts.plcDirectoryUrl ?? DEFAULT_PLC_DIRECTORY_URL;

  let didKey: string | null;
  let resolvedFromCache = false;
  if (opts.resolveDidKey) {
    try {
      didKey = await opts.resolveDidKey(claims.iss, kid);
    } catch {
      return { ok: false, reason: "did-resolution-failed" };
    }
  } else {
    const resolved = await resolveDidKeysCached(claims.iss, {
      ...(opts.store !== undefined ? { store: opts.store } : {}),
      fetchImpl,
      plcDirectoryUrl,
      nowMs: nowSec * 1000,
    });
    if (!resolved.ok) return { ok: false, reason: "did-resolution-failed" };
    didKey = lookupKey(resolved.keys, kid);
    resolvedFromCache = resolved.fromCache;

    // A rotated key may introduce a new `kid` missing from the cached document.
    if (!didKey && resolvedFromCache) {
      const refreshed = await resolveDidKeysCached(claims.iss, {
        ...(opts.store !== undefined ? { store: opts.store } : {}),
        fetchImpl,
        plcDirectoryUrl,
        nowMs: nowSec * 1000,
        forceRefresh: true,
      });
      if (!refreshed.ok) return { ok: false, reason: "did-resolution-failed" };
      didKey = lookupKey(refreshed.keys, kid);
      resolvedFromCache = refreshed.fromCache;
    }
  }

  if (!didKey) {
    return { ok: false, reason: "no-atproto-key" };
  }

  // 6. Cryptographic signature check (strict low-S) BEFORE claim checks.
  const signingInput = encoder.encode(`${headerB64}.${payloadB64}`);
  let validSig: boolean;
  try {
    validSig = await verifySignature(didKey, signingInput, sigBytes, {
      jwtAlg: headerAlg,
      allowMalleableSig: false,
    });
  } catch {
    validSig = false;
  }

  if (!validSig && !opts.resolveDidKey && resolvedFromCache) {
    const refreshed = await resolveDidKeysCached(claims.iss, {
      ...(opts.store !== undefined ? { store: opts.store } : {}),
      fetchImpl,
      plcDirectoryUrl,
      nowMs: nowSec * 1000,
      forceRefresh: true,
    });
    const refreshedKey = refreshed.ok ? lookupKey(refreshed.keys, kid) : null;
    if (refreshedKey && refreshedKey !== didKey) {
      try {
        validSig = await verifySignature(refreshedKey, signingInput, sigBytes, {
          jwtAlg: headerAlg,
          allowMalleableSig: false,
        });
      } catch {
        validSig = false;
      }
    }
  }

  if (!validSig) {
    return { ok: false, reason: "bad-signature" };
  }

  // 7. Post-signature audience, method, and temporal checks.
  if (!audiences.has(claims.aud)) {
    return { ok: false, reason: "audience-mismatch" };
  }
  if (opts.expectedLxm !== undefined && claims.lxm !== opts.expectedLxm) {
    return { ok: false, reason: "lxm-mismatch" };
  }
  if (claims.exp + clockSkewSec < nowSec) {
    return { ok: false, reason: "expired" };
  }
  if (claims.iat !== undefined) {
    if (claims.iat - clockSkewSec > nowSec) {
      return { ok: false, reason: "not-yet-valid" };
    }
    if (claims.exp - claims.iat > maxLifetimeSec) {
      return { ok: false, reason: "lifetime-too-long" };
    }
  } else if (claims.exp - nowSec > maxLifetimeSec + clockSkewSec) {
    return { ok: false, reason: "lifetime-too-long" };
  }

  // 8. Replay protection after signature + temporal validation.
  if (opts.requireJti && claims.jti === undefined) {
    return { ok: false, reason: "missing-jti" };
  }
  if (opts.replayGuard && claims.jti !== undefined) {
    let claimed: boolean;
    try {
      claimed = await opts.replayGuard.claim(`${claims.iss} ${claims.jti}`, Math.ceil(claims.exp) + clockSkewSec);
    } catch {
      return { ok: false, reason: "replay-check-failed" };
    }
    if (!claimed) {
      return { ok: false, reason: "replayed" };
    }
  }

  return { ok: true, iss: claims.iss, claims };
}
