import { bytesToBase64Url, jsonToBase64Url } from "./base64url.js";

/**
 * Pure WebCrypto ES256 (P-256) signer for AT Protocol inter-service JWTs.
 *
 * Uses only `crypto.subtle`, `crypto.getRandomValues`, `TextEncoder`, `atob`,
 * and `btoa`, so it runs identically on Cloudflare Workers (without
 * `nodejs_compat`), Node 22+, Deno, and Bun.
 */

const encoder = new TextEncoder();

export interface SignServiceAuthOptions {
  /** Caller DID (`did:web:...` or `did:plc:...`). */
  iss: string;
  /** Target service DID (e.g. `did:web:api.example`). */
  aud: string;
  /** WebCrypto ECDSA P-256 private key (`sign` usage). */
  privateKey: CryptoKey;
  /** Optional XRPC method NSID (`lxm`) this token is bound to. */
  lxm?: string;
  /**
   * Key fragment matching the DID document's `verificationMethod` (defaults to
   * `"atproto"`; leading `#` is stripped). Pass `""` to omit `kid` from the header.
   */
  kid?: string;
  /** Token lifetime in seconds (default `60`). */
  lifetimeSec?: number;
  /**
   * Replay identifier claim. Defaults to 16 random bytes encoded as base64url.
   * Pass a non-empty string to supply your own, or `false`/`null` to omit it.
   */
  jti?: string | false | null;
  /** Override current Unix epoch seconds (tests). */
  nowSec?: number;
}

export interface ServiceAuthSignerConfig {
  /** Caller DID (`did:web:...` or `did:plc:...`). */
  iss: string;
  /** Default target service DID. */
  aud: string;
  /** WebCrypto ECDSA P-256 private key (`sign` usage). */
  privateKey: CryptoKey;
  /** Default key fragment (defaults to `"atproto"`). */
  kid?: string;
  /** Default token lifetime in seconds (defaults to `60`). */
  lifetimeSec?: number;
  /** Pass `false` or `null` to omit `jti` by default. */
  jti?: false | null;
}

export interface ServiceAuthSignCallOptions {
  /** Optional XRPC method NSID (`lxm`) override for this call. */
  lxm?: string;
  /** Optional target audience override for this call. */
  aud?: string;
  /** Optional lifetime in seconds override for this call. */
  lifetimeSec?: number;
  /** Optional `jti` override for this call (`false`/`null` omits it). */
  jti?: string | false | null;
  /** Override current Unix epoch seconds (tests). */
  nowSec?: number;
}

/** Reusable signer bound to one issuer DID and private key. */
export type ServiceAuthSigner = (options?: string | ServiceAuthSignCallOptions) => Promise<string>;

/** Import a PKCS#8 PEM or base64-encoded P-256 private key for ES256 signing. */
export async function importPrivateKeyPkcs8(pemOrBase64: string): Promise<CryptoKey> {
  const cleaned = pemOrBase64
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(cleaned);
  const der = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    der[i] = binary.charCodeAt(i);
  }
  return crypto.subtle.importKey(
    "pkcs8",
    der,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
}

/** Import a P-256 JWK private key (object or JSON string) for ES256 signing. */
export async function importPrivateKeyJwk(jwk: JsonWebKey | string): Promise<CryptoKey> {
  const parsed = typeof jwk === "string" ? (JSON.parse(jwk) as JsonWebKey) : jwk;
  return crypto.subtle.importKey(
    "jwk",
    parsed,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
}

/** NIST P-256 (secp256r1) curve order `n` and half-order `floor(n / 2)`. */
const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_ORDER = P256_ORDER >> 1n;

/**
 * Normalize a 64-byte raw IEEE P1363 P-256 `(r || s)` signature to canonical
 * low-S (`s <= floor(n / 2)`), as required by the AT Protocol Cryptography
 * Spec and enforced by `@atproto/crypto`'s `verifySignature`. WebCrypto
 * `crypto.subtle.sign` emits unnormalized high-S values roughly half the time.
 */
function normalizeLowS(sig: Uint8Array): Uint8Array {
  if (sig.length !== 64) return sig;
  let s = 0n;
  for (let i = 32; i < 64; i++) {
    s = (s << 8n) | BigInt(sig[i]!);
  }
  if (s <= P256_HALF_ORDER) return sig;

  const out = new Uint8Array(sig);
  let lowS = P256_ORDER - s;
  for (let i = 63; i >= 32; i--) {
    out[i] = Number(lowS & 0xffn);
    lowS >>= 8n;
  }
  return out;
}

function resolveJti(jti: string | false | null | undefined): string | undefined {
  if (jti === false || jti === null) return undefined;
  if (jti === undefined) {
    return bytesToBase64Url(crypto.getRandomValues(new Uint8Array(16)));
  }
  if (jti.length === 0) {
    throw new Error("signServiceAuth: jti must not be empty");
  }
  return jti;
}

/** Mint a single short-lived ES256 AT Protocol inter-service JWT. */
export async function signServiceAuth(opts: SignServiceAuthOptions): Promise<string> {
  const iat = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const exp = iat + (opts.lifetimeSec ?? 60);
  const rawKid = opts.kid ?? "atproto";
  const kid = rawKid.startsWith("#") ? rawKid.slice(1) : rawKid;
  const jti = resolveJti(opts.jti);

  const header = {
    typ: "JWT",
    alg: "ES256",
    ...(kid ? { kid } : {}),
  };
  const payload = {
    iss: opts.iss,
    aud: opts.aud,
    iat,
    exp,
    ...(opts.lxm !== undefined ? { lxm: opts.lxm } : {}),
    ...(jti !== undefined ? { jti } : {}),
  };

  const signingInput = `${jsonToBase64Url(header)}.${jsonToBase64Url(payload)}`;
  const sigBuffer = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    opts.privateKey,
    encoder.encode(signingInput),
  );
  const sigBytes = normalizeLowS(new Uint8Array(sigBuffer));
  return `${signingInput}.${bytesToBase64Url(sigBytes)}`;
}

/** Create a reusable signer bound to one issuer DID and private key. */
export function createServiceAuthSigner(config: ServiceAuthSignerConfig): ServiceAuthSigner {
  return (options) => {
    const call = typeof options === "string" ? { lxm: options } : options;
    const lxm = call?.lxm;
    const lifetimeSec = call?.lifetimeSec ?? config.lifetimeSec;
    const jti = call?.jti !== undefined ? call.jti : config.jti;
    const nowSec = call?.nowSec;

    return signServiceAuth({
      iss: config.iss,
      aud: call?.aud ?? config.aud,
      privateKey: config.privateKey,
      ...(config.kid !== undefined ? { kid: config.kid } : {}),
      ...(lxm !== undefined ? { lxm } : {}),
      ...(lifetimeSec !== undefined ? { lifetimeSec } : {}),
      ...(jti !== undefined ? { jti } : {}),
      ...(nowSec !== undefined ? { nowSec } : {}),
    });
  };
}
