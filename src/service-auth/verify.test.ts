import { P256Keypair, Secp256k1Keypair, bytesToMultibase, formatDidKey } from "@atproto/crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { memoryStore } from "../server/stores/memory.js";
import { bytesToBase64Url, jsonToBase64Url } from "./base64url.js";
import { MemoryReplayGuard, type ReplayGuard } from "./replay.js";
import { signServiceAuth } from "./sign.js";
import {
  requestLxm,
  resetDidKeyCache,
  seedDidKeyCache,
  verifyServiceAuth,
} from "./verify.js";

const AUD = "did:web:api.example";
const LXM = "com.example.sync.getState";
const ISS = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
const NOW = 1_760_000_000;

const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const SECP256K1_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const WORKERS_REDIRECT_ERR =
  'Invalid redirect value, must be one of "follow" or "manual" ("error" won\'t be implemented since it does not make sense at the edge; use "manual" and check the response status code).';

const encoder = new TextEncoder();

async function signJwt(
  keypair: P256Keypair | Secp256k1Keypair,
  claims: Record<string, unknown>,
  headerOverrides: Record<string, unknown> = {},
): Promise<string> {
  const header = jsonToBase64Url({ typ: "JWT", alg: keypair.jwtAlg, ...headerOverrides });
  const payload = jsonToBase64Url(claims);
  const sig = await keypair.sign(encoder.encode(`${header}.${payload}`));
  return `${header}.${payload}.${bytesToBase64Url(sig)}`;
}

function flipHighS(sig: Uint8Array, order: bigint): Uint8Array {
  let s = 0n;
  for (let i = 32; i < 64; i++) s = (s << 8n) | BigInt(sig[i]!);
  let highS = order - s;
  const out = new Uint8Array(sig);
  for (let i = 63; i >= 32; i--) {
    out[i] = Number(highS & 0xffn);
    highS >>= 8n;
  }
  return out;
}

function didDoc(did: string, methods: Array<{ id: string; type?: string; publicKeyMultibase: string }>): string {
  return JSON.stringify({
    "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
    id: did,
    verificationMethod: methods.map((m) => ({
      id: m.id,
      ...(m.type !== undefined ? { type: m.type } : {}),
      controller: did,
      publicKeyMultibase: m.publicKeyMultibase,
    })),
  });
}

function workersFetch(handler: (url: string, init?: RequestInit) => Response | Promise<Response>): typeof fetch {
  const OrigRequest = globalThis.Request;
  vi.stubGlobal(
    "Request",
    class extends OrigRequest {
      constructor(input: RequestInfo | URL, init?: RequestInit) {
        if (init?.redirect === "error") throw new TypeError(WORKERS_REDIRECT_ERR);
        super(input, init);
      }
    },
  );
  return (async (input: string | URL | Request, init?: RequestInit) => {
    if (init?.redirect === "error") throw new TypeError(WORKERS_REDIRECT_ERR);
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    return handler(url, init);
  }) as typeof fetch;
}

let warnSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  resetDidKeyCache();
  warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("requestLxm", () => {
  it("extracts NSID from /xrpc/ paths and rejects invalid ones", () => {
    expect(requestLxm("/xrpc/com.example.getItem")).toBe("com.example.getItem");
    expect(requestLxm("/xrpc/com.example.getItem?foo=bar")).toBe("com.example.getItem");
    expect(requestLxm("/xrpc/")).toBeNull();
    expect(requestLxm("/xrpc/?foo=bar")).toBeNull();
    expect(requestLxm("/xrpc/a/b")).toBeNull();
    expect(requestLxm("/api/health")).toBeNull();
  });
});

describe("verifyServiceAuth", () => {
  it("round-trips WebCrypto signServiceAuth and verifies ES256 and ES256K tokens", async () => {
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
      "sign",
      "verify",
    ]);
    const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
    const webDidKey = formatDidKey("ES256", rawPub);
    const signed = await signServiceAuth({
      iss: ISS,
      aud: AUD,
      lxm: LXM,
      privateKey: pair.privateKey,
      nowSec: NOW,
    });
    const webRes = await verifyServiceAuth(signed, {
      expectedAudience: AUD,
      expectedLxm: LXM,
      nowSec: NOW,
      resolveDidKey: async () => webDidKey,
    });
    expect(webRes.ok).toBe(true);
    if (webRes.ok) {
      expect(webRes.iss).toBe(ISS);
      expect(webRes.claims.aud).toBe(AUD);
      expect(webRes.claims.lxm).toBe(LXM);
      expect(typeof webRes.claims.jti).toBe("string");
    }

    const k256 = await Secp256k1Keypair.create();
    const k256Token = await signJwt(k256, { iss: ISS, aud: `${AUD}#svc`, lxm: LXM, exp: NOW + 60 });
    expect(
      await verifyServiceAuth(k256Token, {
        expectedAudience: [AUD, `${AUD}#svc`],
        expectedLxm: LXM,
        nowSec: NOW,
        resolveDidKey: async () => k256.did(),
      }),
    ).toEqual({
      ok: true,
      iss: ISS,
      claims: { iss: ISS, aud: `${AUD}#svc`, lxm: LXM, exp: NOW + 60 },
    });
  });

  it("rejects alg/key mismatch and malleable high-S signatures", async () => {
    const p256 = await P256Keypair.create();
    const k256 = await Secp256k1Keypair.create();

    const k256AsEs256 = await signJwt(k256, { iss: ISS, aud: AUD, exp: NOW + 60 }, { alg: "ES256" });
    expect(
      await verifyServiceAuth(k256AsEs256, {
        expectedAudience: AUD,
        nowSec: NOW,
        resolveDidKey: async () => k256.did(),
      }),
    ).toEqual({ ok: false, reason: "bad-signature" });

    const p256AsEs256k = await signJwt(p256, { iss: ISS, aud: AUD, exp: NOW + 60 }, { alg: "ES256K" });
    expect(
      await verifyServiceAuth(p256AsEs256k, {
        expectedAudience: AUD,
        nowSec: NOW,
        resolveDidKey: async () => p256.did(),
      }),
    ).toEqual({ ok: false, reason: "bad-signature" });

    for (const [kp, order] of [
      [p256, P256_ORDER],
      [k256, SECP256K1_ORDER],
    ] as const) {
      const h = jsonToBase64Url({ typ: "JWT", alg: kp.jwtAlg });
      const p = jsonToBase64Url({ iss: ISS, aud: AUD, exp: NOW + 60 });
      const lowSig = await kp.sign(encoder.encode(`${h}.${p}`));
      const highSig = flipHighS(lowSig, order);
      const token = `${h}.${p}.${bytesToBase64Url(highSig)}`;
      expect(
        await verifyServiceAuth(token, {
          expectedAudience: AUD,
          nowSec: NOW,
          resolveDidKey: async () => kp.did(),
        }),
      ).toEqual({ ok: false, reason: "bad-signature" });
    }
  });

  it("rejects unconfigured audience, malformed tokens, unsupported alg, forbidden typ, and bad claims", async () => {
    expect(await verifyServiceAuth("a.b.c", { expectedAudience: undefined })).toEqual({
      ok: false,
      reason: "audience-unconfigured",
    });
    expect(await verifyServiceAuth("a.b.c", { expectedAudience: [] })).toEqual({
      ok: false,
      reason: "audience-unconfigured",
    });
    expect(await verifyServiceAuth("not-a-jwt", { expectedAudience: AUD })).toEqual({
      ok: false,
      reason: "malformed-token",
    });

    const hs256 = `${jsonToBase64Url({ alg: "HS256" })}.${jsonToBase64Url({})}.${bytesToBase64Url(new Uint8Array([1]))}`;
    expect(await verifyServiceAuth(hs256, { expectedAudience: AUD })).toEqual({
      ok: false,
      reason: "unsupported-alg",
    });

    const signer = await P256Keypair.create();
    for (const typ of ["at+jwt", "refresh+jwt", "dpop+jwt", "AT+JWT"]) {
      const tok = await signJwt(signer, { iss: ISS, aud: AUD, exp: NOW + 60 }, { typ });
      expect(
        await verifyServiceAuth(tok, {
          expectedAudience: AUD,
          nowSec: NOW,
          resolveDidKey: async () => signer.did(),
        }),
      ).toEqual({ ok: false, reason: "invalid-typ" });
    }

    const badIss = await signJwt(signer, { iss: "not-a-did", aud: AUD, exp: NOW + 60 });
    expect(await verifyServiceAuth(badIss, { expectedAudience: AUD })).toEqual({
      ok: false,
      reason: "malformed-claims",
    });

    const badDidMethod = await signJwt(signer, { iss: "did:key:z123", aud: AUD, exp: NOW + 60 });
    expect(await verifyServiceAuth(badDidMethod, { expectedAudience: AUD })).toEqual({
      ok: false,
      reason: "malformed-claims",
    });

    const badJti = await signJwt(signer, { iss: ISS, aud: AUD, exp: NOW + 60, jti: "x".repeat(257) });
    expect(await verifyServiceAuth(badJti, { expectedAudience: AUD })).toEqual({
      ok: false,
      reason: "malformed-claims",
    });
  });

  it("checks isAllowedIssuer (sync and async) before any store read or fetch", async () => {
    const signer = await P256Keypair.create();
    const tok = await signJwt(signer, { iss: "did:web:unlisted.example", aud: AUD, exp: NOW + 60 });
    let fetches = 0;
    let storeReads = 0;
    const store = {
      get: async () => {
        storeReads++;
        return undefined;
      },
      set: async () => {},
      delete: async () => {},
    };
    const fetchImpl = workersFetch(() => {
      fetches++;
      return new Response(null, { status: 404 });
    });

    expect(
      await verifyServiceAuth(tok, {
        expectedAudience: AUD,
        nowSec: NOW,
        store,
        fetchImpl,
        isAllowedIssuer: () => false,
      }),
    ).toEqual({ ok: false, reason: "issuer-not-allowed" });

    expect(
      await verifyServiceAuth(tok, {
        expectedAudience: AUD,
        nowSec: NOW,
        store,
        fetchImpl,
        isAllowedIssuer: async () => false,
      }),
    ).toEqual({ ok: false, reason: "issuer-not-allowed" });

    expect(fetches).toBe(0);
    expect(storeReads).toBe(0);
  });

  it("verifies signature before checking aud, lxm, exp, iat, and never burns jti on invalid tokens", async () => {
    const real = await P256Keypair.create();
    const attacker = await P256Keypair.create();
    const replayGuard = new MemoryReplayGuard(() => NOW * 1000);
    const claimSpy = vi.spyOn(replayGuard, "claim");

    const forgedExpired = await signJwt(attacker, {
      iss: ISS,
      aud: "did:web:wrong.example",
      lxm: "com.example.wrong",
      iat: NOW - 5000,
      exp: NOW - 4000,
      jti: "victim-jti",
    });
    expect(
      await verifyServiceAuth(forgedExpired, {
        expectedAudience: AUD,
        expectedLxm: LXM,
        nowSec: NOW,
        replayGuard,
        resolveDidKey: async () => real.did(),
      }),
    ).toEqual({ ok: false, reason: "bad-signature" });

    const realExpired = await signJwt(real, {
      iss: ISS,
      aud: AUD,
      lxm: LXM,
      exp: NOW - 31,
      jti: "victim-jti",
    });
    expect(
      await verifyServiceAuth(realExpired, {
        expectedAudience: AUD,
        expectedLxm: LXM,
        nowSec: NOW,
        replayGuard,
        resolveDidKey: async () => real.did(),
      }),
    ).toEqual({ ok: false, reason: "expired" });

    expect(claimSpy).not.toHaveBeenCalled();

    // The same jti is still accepted once carried by a valid token.
    const valid = await signJwt(real, {
      iss: ISS,
      aud: AUD,
      lxm: LXM,
      iat: NOW,
      exp: NOW + 60,
      jti: "victim-jti",
    });
    expect(
      (
        await verifyServiceAuth(valid, {
          expectedAudience: AUD,
          expectedLxm: LXM,
          nowSec: NOW,
          replayGuard,
          resolveDidKey: async () => real.did(),
        })
      ).ok,
    ).toBe(true);
  });

  it("enforces audience, lxm, skew, and lifetime bounds after signature verification", async () => {
    const signer = await P256Keypair.create();
    const resolveDidKey = async () => signer.did();

    expect(
      await verifyServiceAuth(await signJwt(signer, { iss: ISS, aud: "did:web:other", lxm: LXM, exp: NOW + 60 }), {
        expectedAudience: AUD,
        expectedLxm: LXM,
        nowSec: NOW,
        resolveDidKey,
      }),
    ).toEqual({ ok: false, reason: "audience-mismatch" });

    expect(
      await verifyServiceAuth(await signJwt(signer, { iss: ISS, aud: AUD, lxm: "com.example.other", exp: NOW + 60 }), {
        expectedAudience: AUD,
        expectedLxm: LXM,
        nowSec: NOW,
        resolveDidKey,
      }),
    ).toEqual({ ok: false, reason: "lxm-mismatch" });

    // Within 30s skew boundary is accepted; 31s past is rejected.
    expect(
      (
        await verifyServiceAuth(await signJwt(signer, { iss: ISS, aud: AUD, lxm: LXM, exp: NOW - 30 }), {
          expectedAudience: AUD,
          expectedLxm: LXM,
          nowSec: NOW,
          resolveDidKey,
        })
      ).ok,
    ).toBe(true);
    expect(
      await verifyServiceAuth(await signJwt(signer, { iss: ISS, aud: AUD, lxm: LXM, exp: NOW - 31 }), {
        expectedAudience: AUD,
        expectedLxm: LXM,
        nowSec: NOW,
        resolveDidKey,
      }),
    ).toEqual({ ok: false, reason: "expired" });

    expect(
      (
        await verifyServiceAuth(await signJwt(signer, { iss: ISS, aud: AUD, lxm: LXM, iat: NOW + 30, exp: NOW + 90 }), {
          expectedAudience: AUD,
          expectedLxm: LXM,
          nowSec: NOW,
          resolveDidKey,
        })
      ).ok,
    ).toBe(true);
    expect(
      await verifyServiceAuth(await signJwt(signer, { iss: ISS, aud: AUD, lxm: LXM, iat: NOW + 31, exp: NOW + 90 }), {
        expectedAudience: AUD,
        expectedLxm: LXM,
        nowSec: NOW,
        resolveDidKey,
      }),
    ).toEqual({ ok: false, reason: "not-yet-valid" });

    expect(
      await verifyServiceAuth(await signJwt(signer, { iss: ISS, aud: AUD, lxm: LXM, iat: NOW, exp: NOW + 601 }), {
        expectedAudience: AUD,
        expectedLxm: LXM,
        nowSec: NOW,
        resolveDidKey,
      }),
    ).toEqual({ ok: false, reason: "lifetime-too-long" });

    expect(
      await verifyServiceAuth(await signJwt(signer, { iss: ISS, aud: AUD, lxm: LXM, exp: NOW + 631 }), {
        expectedAudience: AUD,
        expectedLxm: LXM,
        nowSec: NOW,
        resolveDidKey,
      }),
    ).toEqual({ ok: false, reason: "lifetime-too-long" });
  });

  it("enforces replayGuard, requireJti, cross-issuer isolation, skew expiry, and fail-closed errors", async () => {
    const alice = await P256Keypair.create();
    const bob = await P256Keypair.create();
    const aliceDid = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
    const bobDid = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
    const keys = new Map([
      [aliceDid, alice.did()],
      [bobDid, bob.did()],
    ]);
    const guard = new MemoryReplayGuard(() => NOW * 1000);
    const claimSpy = vi.spyOn(guard, "claim");

    const noJti = await signJwt(alice, { iss: aliceDid, aud: AUD, exp: NOW + 60 });
    expect(
      (
        await verifyServiceAuth(noJti, {
          expectedAudience: AUD,
          nowSec: NOW,
          replayGuard: guard,
          resolveDidKey: async (iss) => keys.get(iss) ?? null,
        })
      ).ok,
    ).toBe(true);
    expect(
      await verifyServiceAuth(noJti, {
        expectedAudience: AUD,
        nowSec: NOW,
        replayGuard: guard,
        requireJti: true,
        resolveDidKey: async (iss) => keys.get(iss) ?? null,
      }),
    ).toEqual({ ok: false, reason: "missing-jti" });

    const aliceTok = await signJwt(alice, { iss: aliceDid, aud: AUD, exp: NOW + 60, jti: "shared-jti" });
    const bobTok = await signJwt(bob, { iss: bobDid, aud: AUD, exp: NOW + 60, jti: "shared-jti" });
    expect(
      (
        await verifyServiceAuth(aliceTok, {
          expectedAudience: AUD,
          nowSec: NOW,
          replayGuard: guard,
          resolveDidKey: async (iss) => keys.get(iss) ?? null,
        })
      ).ok,
    ).toBe(true);
    expect(claimSpy).toHaveBeenCalledWith(`${aliceDid} shared-jti`, NOW + 60 + 30);

    // Same jti from a different issuer is distinct.
    expect(
      (
        await verifyServiceAuth(bobTok, {
          expectedAudience: AUD,
          nowSec: NOW,
          replayGuard: guard,
          resolveDidKey: async (iss) => keys.get(iss) ?? null,
        })
      ).ok,
    ).toBe(true);

    // Replay inside the clock-skew window is still rejected.
    expect(
      await verifyServiceAuth(aliceTok, {
        expectedAudience: AUD,
        nowSec: NOW + 80,
        replayGuard: guard,
        resolveDidKey: async (iss) => keys.get(iss) ?? null,
      }),
    ).toEqual({ ok: false, reason: "replayed" });

    const brokenGuard: ReplayGuard = {
      claim: async () => {
        throw new Error("d1 down");
      },
    };
    expect(
      await verifyServiceAuth(aliceTok, {
        expectedAudience: AUD,
        nowSec: NOW,
        replayGuard: brokenGuard,
        resolveDidKey: async (iss) => keys.get(iss) ?? null,
      }),
    ).toEqual({ ok: false, reason: "replay-check-failed" });
  });

  describe("Workers-safe DID resolution", () => {
    it("resolves did:web (host and path) and did:plc without using redirect: error", async () => {
      const signer = await P256Keypair.create();
      const k256 = await Secp256k1Keypair.create();
      const seenUrls: string[] = [];
      const fetchImpl = workersFetch((url, init) => {
        expect(init?.redirect).toBe("manual");
        seenUrls.push(url);
        if (url === "https://tenant.example/.well-known/did.json") {
          return new Response(
            didDoc("did:web:tenant.example", [
              { id: "did:web:tenant.example#atproto", type: "Multikey", publicKeyMultibase: signer.did().slice(8) },
            ]),
          );
        }
        if (url === "https://tenant.example/svc/alpha/did.json") {
          return new Response(
            didDoc("did:web:tenant.example:svc:alpha", [
              { id: "#atproto", type: "Multikey", publicKeyMultibase: signer.did().slice(8) },
            ]),
          );
        }
        if (url === `https://plc.directory/${ISS}`) {
          return new Response(
            didDoc(ISS, [{ id: `${ISS}#atproto`, type: "Multikey", publicKeyMultibase: k256.did().slice(8) }]),
          );
        }
        return new Response(null, { status: 404 });
      });

      expect(
        (
          await verifyServiceAuth(
            await signJwt(signer, { iss: "did:web:tenant.example", aud: AUD, exp: NOW + 60 }),
            { expectedAudience: AUD, nowSec: NOW, fetchImpl },
          )
        ).ok,
      ).toBe(true);
      expect(
        (
          await verifyServiceAuth(
            await signJwt(signer, { iss: "did:web:tenant.example:svc:alpha", aud: AUD, exp: NOW + 60 }),
            { expectedAudience: AUD, nowSec: NOW, fetchImpl },
          )
        ).ok,
      ).toBe(true);
      expect(
        (
          await verifyServiceAuth(await signJwt(k256, { iss: ISS, aud: AUD, exp: NOW + 60 }), {
            expectedAudience: AUD,
            nowSec: NOW,
            fetchImpl,
          })
        ).ok,
      ).toBe(true);

      expect(seenUrls).toEqual([
        "https://tenant.example/.well-known/did.json",
        "https://tenant.example/svc/alpha/did.json",
        `https://plc.directory/${ISS}`,
      ]);
    });

    it("refuses redirects (302 and opaqueredirect), non-HTTPS plcDirectoryUrl, and doc.id mismatch", async () => {
      const signer = await P256Keypair.create();

      expect(
        await verifyServiceAuth(
          await signJwt(signer, { iss: "did:web:redir.example", aud: AUD, exp: NOW + 60 }),
          {
            expectedAudience: AUD,
            nowSec: NOW,
            fetchImpl: workersFetch(
              () => new Response(null, { status: 302, headers: { location: "https://other.example" } }),
            ),
          },
        ),
      ).toEqual({ ok: false, reason: "did-resolution-failed" });

      expect(
        await verifyServiceAuth(
          await signJwt(signer, { iss: "did:web:opaque.example", aud: AUD, exp: NOW + 60 }),
          {
            expectedAudience: AUD,
            nowSec: NOW,
            fetchImpl: workersFetch(() => ({ type: "opaqueredirect", status: 0, ok: false }) as Response),
          },
        ),
      ).toEqual({ ok: false, reason: "did-resolution-failed" });

      let httpFetches = 0;
      expect(
        await verifyServiceAuth(await signJwt(signer, { iss: ISS, aud: AUD, exp: NOW + 60 }), {
          expectedAudience: AUD,
          nowSec: NOW,
          plcDirectoryUrl: "http://plc.example",
          fetchImpl: workersFetch(() => {
            httpFetches++;
            return new Response("{}");
          }),
        }),
      ).toEqual({ ok: false, reason: "did-resolution-failed" });
      expect(httpFetches).toBe(0);

      expect(
        await verifyServiceAuth(
          await signJwt(signer, { iss: "did:web:mismatch.example", aud: AUD, exp: NOW + 60 }),
          {
            expectedAudience: AUD,
            nowSec: NOW,
            fetchImpl: workersFetch(
              () =>
                new Response(
                  didDoc("did:web:someone-else.example", [
                    { id: "#atproto", type: "Multikey", publicKeyMultibase: signer.did().slice(8) },
                  ]),
                ),
            ),
          },
        ),
      ).toEqual({ ok: false, reason: "did-resolution-failed" });
    });

    it.each([
      "did:web:localhost",
      "did:web:foo.localhost",
      "did:web:printer.local",
      "did:web:service.internal",
      "did:web:127.0.0.1",
      "did:web:10.0.0.1",
      "did:web:172.16.5.4",
      "did:web:192.168.1.1",
      "did:web:169.254.169.254",
      "did:web:100.64.0.1",
      "did:web:%5B%3A%3A1%5D",
      "did:web:%5Bfe80%3A%3A1%5D",
      "did:web:%5Bfd00%3A%3A1%5D",
      "did:web:%5B%3A%3Affff%3A127.0.0.1%5D",
    ])("blocks SSRF host %s without fetching", async (iss) => {
      const signer = await P256Keypair.create();
      let fetches = 0;
      const fetchImpl = workersFetch(() => {
        fetches++;
        return new Response("{}");
      });
      const res = await verifyServiceAuth(await signJwt(signer, { iss, aud: AUD, exp: NOW + 60 }), {
        expectedAudience: AUD,
        nowSec: NOW,
        fetchImpl,
      });
      expect(res.ok).toBe(false);
      expect(fetches).toBe(0);
    });

    it("refuses oversized Content-Length and cancels endless streaming bodies past 256 KiB", async () => {
      const signer = await P256Keypair.create();

      expect(
        await verifyServiceAuth(
          await signJwt(signer, { iss: "did:web:big-header.example", aud: AUD, exp: NOW + 60 }),
          {
            expectedAudience: AUD,
            nowSec: NOW,
            fetchImpl: workersFetch(
              () => new Response("{}", { headers: { "content-length": String(256 * 1024 + 1) } }),
            ),
          },
        ),
      ).toEqual({ ok: false, reason: "did-resolution-failed" });

      let sent = 0;
      let cancelled = false;
      const res = await verifyServiceAuth(
        await signJwt(signer, { iss: "did:web:endless.example", aud: AUD, exp: NOW + 60 }),
        {
          expectedAudience: AUD,
          nowSec: NOW,
          fetchImpl: workersFetch(
            () =>
              new Response(
                new ReadableStream<Uint8Array>({
                  pull(controller) {
                    if (sent >= 4 * 1024 * 1024) return controller.close();
                    sent += 64 * 1024;
                    controller.enqueue(new Uint8Array(64 * 1024).fill(0x61));
                  },
                  cancel() {
                    cancelled = true;
                  },
                }),
              ),
          ),
        },
      );
      expect(res).toEqual({ ok: false, reason: "did-resolution-failed" });
      expect(cancelled).toBe(true);
      expect(sent).toBeLessThan(1024 * 1024);
    });

    it("times out a DID document whose body stalls after headers", async () => {
      vi.useFakeTimers();
      const signer = await P256Keypair.create();
      const token = await signJwt(signer, { iss: "did:web:stall.example", aud: AUD, exp: NOW + 60 });
      const fetchImpl = workersFetch(
        (_url, init) =>
          new Response(
            new ReadableStream({
              start(controller) {
                init?.signal?.addEventListener("abort", () => controller.error(new Error("aborted")));
              },
            }),
          ),
      );
      const pending = verifyServiceAuth(token, { expectedAudience: AUD, nowSec: NOW, fetchImpl });
      await vi.advanceTimersByTimeAsync(5_000);
      expect(await pending).toEqual({ ok: false, reason: "did-resolution-failed" });
    });
  });

  describe("kid selection and caching", () => {
    it("selects matching kid, supports legacy 2019 verification method types, and refuses foreign kid", async () => {
      const p256 = await P256Keypair.create();
      const k256 = await Secp256k1Keypair.create();
      const iss = "did:web:multikey.example";
      const fetchImpl = workersFetch(
        () =>
          new Response(
            didDoc(iss, [
              { id: `${iss}#atproto`, type: "EcdsaSecp256r1VerificationKey2019", publicKeyMultibase: bytesToMultibase(p256.publicKeyBytes(), "base58btc") },
              { id: `${iss}#k2`, type: "EcdsaSecp256k1VerificationKey2019", publicKeyMultibase: bytesToMultibase(k256.publicKeyBytes(), "base58btc") },
            ]),
          ),
      );

      expect(
        (
          await verifyServiceAuth(await signJwt(p256, { iss, aud: AUD, exp: NOW + 60 }), {
            expectedAudience: AUD,
            nowSec: NOW,
            fetchImpl,
          })
        ).ok,
      ).toBe(true);
      expect(
        (
          await verifyServiceAuth(await signJwt(k256, { iss, aud: AUD, exp: NOW + 60 }, { kid: "#k2" }), {
            expectedAudience: AUD,
            nowSec: NOW,
            fetchImpl,
          })
        ).ok,
      ).toBe(true);
      expect(
        (
          await verifyServiceAuth(await signJwt(k256, { iss, aud: AUD, exp: NOW + 60 }, { kid: `${iss}#k2` }), {
            expectedAudience: AUD,
            nowSec: NOW,
            fetchImpl,
          })
        ).ok,
      ).toBe(true);
      expect(
        await verifyServiceAuth(
          await signJwt(k256, { iss, aud: AUD, exp: NOW + 60 }, { kid: "did:web:other.example#k2" }),
          { expectedAudience: AUD, nowSec: NOW, fetchImpl },
        ),
      ).toEqual({ ok: false, reason: "no-atproto-key" });
    });

    it("caches resolved keys in isolate LRU and shared AuthStore under didkey: prefix", async () => {
      const signer = await P256Keypair.create();
      const iss = "did:web:cached.example";
      const store = memoryStore(() => NOW * 1000);
      let fetches = 0;
      const fetchImpl = workersFetch(() => {
        fetches++;
        return new Response(
          didDoc(iss, [{ id: `${iss}#atproto`, type: "Multikey", publicKeyMultibase: signer.did().slice(8) }]),
        );
      });
      const tok = await signJwt(signer, { iss, aud: AUD, exp: NOW + 60 });

      expect((await verifyServiceAuth(tok, { expectedAudience: AUD, nowSec: NOW, store, fetchImpl })).ok).toBe(true);
      expect(fetches).toBe(1);
      expect(await store.get(`didkey:${iss}`)).toBeDefined();

      // Second call uses isolate cache.
      expect((await verifyServiceAuth(tok, { expectedAudience: AUD, nowSec: NOW, store, fetchImpl })).ok).toBe(true);
      expect(fetches).toBe(1);

      // Clearing isolate cache still hits shared AuthStore without fetching.
      resetDidKeyCache();
      expect((await verifyServiceAuth(tok, { expectedAudience: AUD, nowSec: NOW, store, fetchImpl })).ok).toBe(true);
      expect(fetches).toBe(1);
    });

    it("refreshes on key rotation (in-place and new kid) and updates AuthStore", async () => {
      const keyA = await P256Keypair.create();
      const keyB = await P256Keypair.create();
      const keyC = await P256Keypair.create();
      const iss = "did:web:rotates.example";
      const store = memoryStore(() => NOW * 1000);
      let methods = [{ id: `${iss}#atproto`, type: "Multikey", publicKeyMultibase: keyA.did().slice(8) }];
      let fetches = 0;
      const fetchImpl = workersFetch(() => {
        fetches++;
        return new Response(didDoc(iss, methods));
      });

      expect(
        (
          await verifyServiceAuth(await signJwt(keyA, { iss, aud: AUD, exp: NOW + 60 }), {
            expectedAudience: AUD,
            nowSec: NOW,
            store,
            fetchImpl,
          })
        ).ok,
      ).toBe(true);
      expect(fetches).toBe(1);

      // In-place #atproto rotation within fresh TTL.
      methods = [{ id: `${iss}#atproto`, type: "Multikey", publicKeyMultibase: keyB.did().slice(8) }];
      expect(
        (
          await verifyServiceAuth(await signJwt(keyB, { iss, aud: AUD, exp: NOW + 70 }), {
            expectedAudience: AUD,
            nowSec: NOW + 10,
            store,
            fetchImpl,
          })
        ).ok,
      ).toBe(true);
      expect(fetches).toBe(2);
      expect(JSON.parse((await store.get(`didkey:${iss}`))!).keys.atproto).toBe(keyB.did());

      // Rotate to a new kid after the 60s refresh cooldown.
      methods = [
        { id: `${iss}#atproto`, type: "Multikey", publicKeyMultibase: keyB.did().slice(8) },
        { id: `${iss}#v2`, type: "Multikey", publicKeyMultibase: keyC.did().slice(8) },
      ];
      expect(
        (
          await verifyServiceAuth(await signJwt(keyC, { iss, aud: AUD, exp: NOW + 140 }, { kid: "#v2" }), {
            expectedAudience: AUD,
            nowSec: NOW + 80,
            store,
            fetchImpl,
          })
        ).ok,
      ).toBe(true);
      expect(fetches).toBe(3);
      expect(JSON.parse((await store.get(`didkey:${iss}`))!).keys.v2).toBe(keyC.did());
    });

    it("rate-limits force refreshes to once per 60s under forged bad-signature and random-kid floods", async () => {
      const real = await P256Keypair.create();
      const attacker = await P256Keypair.create();
      const iss = "did:web:cooldown.example";
      let fetches = 0;
      const fetchImpl = workersFetch(() => {
        fetches++;
        return new Response(
          didDoc(iss, [{ id: `${iss}#atproto`, type: "Multikey", publicKeyMultibase: real.did().slice(8) }]),
        );
      });

      seedDidKeyCache(iss, real.did(), { nowMs: NOW * 1000 });
      for (let i = 0; i < 5; i++) {
        const forged = await signJwt(attacker, { iss, aud: AUD, exp: NOW + 60 + i });
        expect(
          await verifyServiceAuth(forged, { expectedAudience: AUD, nowSec: NOW + i, fetchImpl }),
        ).toEqual({ ok: false, reason: "bad-signature" });
      }
      expect(fetches).toBe(1);

      for (let i = 0; i < 5; i++) {
        const randomKid = await signJwt(attacker, { iss, aud: AUD, exp: NOW + 60 + i }, { kid: `rand-${i}` });
        expect(
          await verifyServiceAuth(randomKid, { expectedAudience: AUD, nowSec: NOW + i + 10, fetchImpl }),
        ).toEqual({ ok: false, reason: "no-atproto-key" });
      }
      expect(fetches).toBe(1);
    });

    it("serves stale cached key within 24h on transient outage and fails past 24h", async () => {
      const signer = await P256Keypair.create();
      const iss = "did:web:stale.example";
      let fail = false;
      let fetches = 0;
      const fetchImpl = workersFetch(() => {
        fetches++;
        if (fail) return new Response("down", { status: 503 });
        return new Response(
          didDoc(iss, [{ id: `${iss}#atproto`, type: "Multikey", publicKeyMultibase: signer.did().slice(8) }]),
        );
      });

      // Warm cache at NOW.
      expect(
        (
          await verifyServiceAuth(await signJwt(signer, { iss, aud: AUD, exp: NOW + 60 }), {
            expectedAudience: AUD,
            nowSec: NOW,
            fetchImpl,
          })
        ).ok,
      ).toBe(true);
      expect(fetches).toBe(1);

      // Outage at +2h: falls back to stale key and backs off for 60s.
      fail = true;
      const t2h = NOW + 2 * 3600;
      expect(
        (
          await verifyServiceAuth(await signJwt(signer, { iss, aud: AUD, exp: t2h + 60 }), {
            expectedAudience: AUD,
            nowSec: t2h,
            fetchImpl,
          })
        ).ok,
      ).toBe(true);
      expect(fetches).toBe(2);

      // Within 60s backoff: does not refetch.
      expect(
        (
          await verifyServiceAuth(await signJwt(signer, { iss, aud: AUD, exp: t2h + 90 }), {
            expectedAudience: AUD,
            nowSec: t2h + 30,
            fetchImpl,
          })
        ).ok,
      ).toBe(true);
      expect(fetches).toBe(2);

      // Past 24h: fails closed.
      const t25h = NOW + 25 * 3600;
      expect(
        await verifyServiceAuth(await signJwt(signer, { iss, aud: AUD, exp: t25h + 60 }), {
          expectedAudience: AUD,
          nowSec: t25h,
          fetchImpl,
        }),
      ).toEqual({ ok: false, reason: "did-resolution-failed" });
    });

    it("negatively caches failed lookups for 10s", async () => {
      const signer = await P256Keypair.create();
      const iss = "did:web:missing.example";
      let fetches = 0;
      const fetchImpl = workersFetch(() => {
        fetches++;
        return new Response(null, { status: 404 });
      });
      const tok = await signJwt(signer, { iss, aud: AUD, exp: NOW + 60 });

      for (let i = 0; i < 5; i++) {
        expect(
          await verifyServiceAuth(tok, { expectedAudience: AUD, nowSec: NOW, fetchImpl }),
        ).toEqual({ ok: false, reason: "did-resolution-failed" });
      }
      expect(fetches).toBe(1);

      await verifyServiceAuth(tok, { expectedAudience: AUD, nowSec: NOW + 11, fetchImpl });
      expect(fetches).toBe(2);
    });

    it("negatively caches HTTP 200 DID documents with empty verificationMethod for 10s", async () => {
      const signer = await P256Keypair.create();
      const iss = "did:web:empty-vm.example";
      let fetches = 0;
      const fetchImpl = workersFetch(() => {
        fetches++;
        return new Response(didDoc(iss, []));
      });
      const tok = await signJwt(signer, { iss, aud: AUD, exp: NOW + 60 });

      for (let i = 0; i < 3; i++) {
        expect(
          await verifyServiceAuth(tok, { expectedAudience: AUD, nowSec: NOW, fetchImpl }),
        ).toEqual({ ok: false, reason: "no-atproto-key" });
      }
      expect(fetches).toBe(1);

      expect(
        await verifyServiceAuth(tok, { expectedAudience: AUD, nowSec: NOW + 11, fetchImpl }),
      ).toEqual({ ok: false, reason: "no-atproto-key" });
      expect(fetches).toBe(2);
    });

    it("evicts the least-recently-used entry at 1,000 entries", async () => {
      const signer = await P256Keypair.create();
      for (let i = 0; i < 1_000; i++) {
        seedDidKeyCache(`did:web:lru-${i}.example`, signer.did(), { nowMs: NOW * 1000 });
      }

      const fetched: string[] = [];
      const fetchImpl = workersFetch((url) => {
        fetched.push(url);
        const host = new URL(url).hostname;
        const iss = `did:web:${host}`;
        return new Response(
          didDoc(iss, [{ id: `${iss}#atproto`, type: "Multikey", publicKeyMultibase: signer.did().slice(8) }]),
        );
      });

      // Touch lru-0 so it moves to MRU; lru-1 becomes the oldest entry.
      expect(
        (
          await verifyServiceAuth(await signJwt(signer, { iss: "did:web:lru-0.example", aud: AUD, exp: NOW + 60 }), {
            expectedAudience: AUD,
            nowSec: NOW,
            fetchImpl,
          })
        ).ok,
      ).toBe(true);
      expect(fetched).toEqual([]);

      // Inserting entry 1,001 evicts lru-1 while keeping lru-0.
      seedDidKeyCache("did:web:lru-1000.example", signer.did(), { nowMs: NOW * 1000 });

      expect(
        (
          await verifyServiceAuth(await signJwt(signer, { iss: "did:web:lru-0.example", aud: AUD, exp: NOW + 60 }), {
            expectedAudience: AUD,
            nowSec: NOW,
            fetchImpl,
          })
        ).ok,
      ).toBe(true);
      expect(fetched).toEqual([]);

      expect(
        (
          await verifyServiceAuth(await signJwt(signer, { iss: "did:web:lru-1.example", aud: AUD, exp: NOW + 60 }), {
            expectedAudience: AUD,
            nowSec: NOW,
            fetchImpl,
          })
        ).ok,
      ).toBe(true);
      expect(fetched).toEqual(["https://lru-1.example/.well-known/did.json"]);
    });

    it("tolerates throwing AuthStore, reads legacy { didKey } entries, and picks fresher store entries across isolates", async () => {
      const signer = await P256Keypair.create();
      const issThrow = "did:web:store-throw.example";
      const throwingStore = {
        get: async () => {
          throw new Error("store read failed");
        },
        set: async () => {
          throw new Error("store write failed");
        },
        delete: async () => {},
      };
      const okFetch = (did: string) =>
        workersFetch(
          () =>
            new Response(
              didDoc(did, [{ id: `${did}#atproto`, type: "Multikey", publicKeyMultibase: signer.did().slice(8) }]),
            ),
        );

      expect(
        (
          await verifyServiceAuth(await signJwt(signer, { iss: issThrow, aud: AUD, exp: NOW + 60 }), {
            expectedAudience: AUD,
            nowSec: NOW,
            store: throwingStore,
            fetchImpl: okFetch(issThrow),
          })
        ).ok,
      ).toBe(true);
      expect(warnSpy).toHaveBeenCalledTimes(2);

      // Legacy single-key cache shape ({ didKey, resolvedAt }) verifies without fetching.
      const issLegacy = "did:web:legacy-cache.example";
      const store = memoryStore(() => NOW * 1000);
      await store.set(
        `didkey:${issLegacy}`,
        JSON.stringify({ didKey: signer.did(), resolvedAt: NOW * 1000 }),
        86_400,
      );
      let fetches = 0;
      const counting503 = workersFetch(() => {
        fetches++;
        return new Response("down", { status: 503 });
      });
      expect(
        (
          await verifyServiceAuth(await signJwt(signer, { iss: issLegacy, aud: AUD, exp: NOW + 60 }), {
            expectedAudience: AUD,
            nowSec: NOW,
            store,
            fetchImpl: counting503,
          })
        ).ok,
      ).toBe(true);
      expect(fetches).toBe(0);

      // Cold isolate falls back to a 2h-old stale AuthStore entry during a 503 outage.
      resetDidKeyCache();
      const t2h = NOW + 2 * 3600;
      expect(
        (
          await verifyServiceAuth(await signJwt(signer, { iss: issLegacy, aud: AUD, exp: t2h + 60 }), {
            expectedAudience: AUD,
            nowSec: t2h,
            store,
            fetchImpl: counting503,
          })
        ).ok,
      ).toBe(true);
      expect(fetches).toBe(1);

      // Warm isolate with a 25h-old local entry picks up a fresh (30m-old) store entry without fetching.
      const issFreshStore = "did:web:fresher-store.example";
      const t25h = NOW + 25 * 3600;
      const freshStore = memoryStore(() => t25h * 1000);
      seedDidKeyCache(issFreshStore, signer.did(), { nowMs: NOW * 1000 });
      await freshStore.set(
        `didkey:${issFreshStore}`,
        JSON.stringify({ keys: { atproto: signer.did() }, resolvedAt: (t25h - 1800) * 1000 }),
        86_400,
      );
      fetches = 0;
      expect(
        (
          await verifyServiceAuth(await signJwt(signer, { iss: issFreshStore, aud: AUD, exp: t25h + 60 }), {
            expectedAudience: AUD,
            nowSec: t25h,
            store: freshStore,
            fetchImpl: counting503,
          })
        ).ok,
      ).toBe(true);
      expect(fetches).toBe(0);

      // Warm isolate with a 25h-old local entry falls back to a 2h-old stale store entry during a 503 outage.
      const issStaleStore = "did:web:stale-store-wins.example";
      const staleStore = memoryStore(() => t25h * 1000);
      seedDidKeyCache(issStaleStore, signer.did(), { nowMs: NOW * 1000 });
      await staleStore.set(
        `didkey:${issStaleStore}`,
        JSON.stringify({ keys: { atproto: signer.did() }, resolvedAt: (t25h - 2 * 3600) * 1000 }),
        86_400,
      );
      fetches = 0;
      expect(
        (
          await verifyServiceAuth(await signJwt(signer, { iss: issStaleStore, aud: AUD, exp: t25h + 60 }), {
            expectedAudience: AUD,
            nowSec: t25h,
            store: staleStore,
            fetchImpl: counting503,
          })
        ).ok,
      ).toBe(true);
      expect(fetches).toBe(1);
    });

    it("handles malformed headers/did:web paths, trailing-dot localhost SSRF, and custom resolveDidKey failures", async () => {
      const signer = await P256Keypair.create();
      let fetches = 0;
      const fetchImpl = workersFetch(() => {
        fetches++;
        return new Response("{}");
      });

      for (const badHeader of [
        { typ: 123, alg: "ES256" },
        { typ: "JWT", alg: "ES256", kid: "" },
        { typ: "JWT", alg: "ES256", kid: 123 },
      ]) {
        const h = jsonToBase64Url(badHeader);
        const p = jsonToBase64Url({ iss: ISS, aud: AUD, exp: NOW + 60 });
        const sig = await signer.sign(encoder.encode(`${h}.${p}`));
        expect(
          await verifyServiceAuth(`${h}.${p}.${bytesToBase64Url(sig)}`, {
            expectedAudience: AUD,
            nowSec: NOW,
            fetchImpl,
          }),
        ).toEqual({ ok: false, reason: "malformed-token" });
      }

      for (const badDid of ["did:web:example.com:..:admin", "did:web:example.com%2Fevil"]) {
        expect(
          await verifyServiceAuth(await signJwt(signer, { iss: badDid, aud: AUD, exp: NOW + 60 }), {
            expectedAudience: AUD,
            nowSec: NOW,
            fetchImpl,
          }),
        ).toEqual({ ok: false, reason: "malformed-claims" });
      }

      expect(
        await verifyServiceAuth(await signJwt(signer, { iss: "did:web:localhost.", aud: AUD, exp: NOW + 60 }), {
          expectedAudience: AUD,
          nowSec: NOW,
          fetchImpl,
        }),
      ).toEqual({ ok: false, reason: "did-resolution-failed" });
      expect(fetches).toBe(0);

      const tok = await signJwt(signer, { iss: ISS, aud: AUD, exp: NOW + 60 });
      expect(
        await verifyServiceAuth(tok, {
          expectedAudience: AUD,
          nowSec: NOW,
          resolveDidKey: async () => null,
        }),
      ).toEqual({ ok: false, reason: "no-atproto-key" });
      expect(
        await verifyServiceAuth(tok, {
          expectedAudience: AUD,
          nowSec: NOW,
          resolveDidKey: async () => {
            throw new Error("resolver down");
          },
        }),
      ).toEqual({ ok: false, reason: "did-resolution-failed" });
    });
  });
});
