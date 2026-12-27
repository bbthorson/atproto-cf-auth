import { formatDidKey, verifySignature } from "@atproto/crypto";
import { describe, expect, it } from "vitest";
import { decodeBase64Url, parseJsonObject } from "./base64url.js";
import { bytesToBase64Url } from "./base64url.js";
import {
  createServiceAuthSigner,
  importPrivateKeyJwk,
  importPrivateKeyPkcs8,
  signServiceAuth,
} from "./sign.js";

const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_ORDER = P256_ORDER >> 1n;

const ISS = "did:web:app.example";
const AUD = "did:web:api.example";
const LXM = "com.example.sync.pushEvent";
const NOW = 1_760_000_000;

async function generateP256() {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ]);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const didKey = formatDidKey("ES256", rawPub);
  return { pair, didKey };
}

function decodeJwt(token: string) {
  const [h, p, s] = token.split(".");
  if (!h || !p || !s) throw new Error("expected 3 JWT segments");
  const hb = decodeBase64Url(h);
  const pb = decodeBase64Url(p);
  const sb = decodeBase64Url(s);
  if (!hb || !pb || !sb) throw new Error("invalid base64url segment");
  return {
    headerB64: h,
    payloadB64: p,
    header: parseJsonObject(hb)!,
    payload: parseJsonObject(pb)!,
    sigBytes: sb,
  };
}

describe("signServiceAuth & createServiceAuthSigner", () => {
  it("signs an ES256 JWT with default kid, lifetimeSec, and random jti verifiable by WebCrypto and @atproto/crypto", async () => {
    const { pair, didKey } = await generateP256();
    const token = await signServiceAuth({
      iss: ISS,
      aud: AUD,
      privateKey: pair.privateKey,
      lxm: LXM,
      nowSec: NOW,
    });

    const { headerB64, payloadB64, header, payload, sigBytes } = decodeJwt(token);
    expect(header).toEqual({ typ: "JWT", alg: "ES256", kid: "atproto" });
    expect(payload).toMatchObject({
      iss: ISS,
      aud: AUD,
      iat: NOW,
      exp: NOW + 60,
      lxm: LXM,
    });
    expect(typeof payload["jti"]).toBe("string");
    expect(payload["jti"] as string).toMatch(/^[A-Za-z0-9_-]{22}$/);

    const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
    expect(
      await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pair.publicKey, sigBytes, signingInput),
    ).toBe(true);
    expect(
      await verifySignature(didKey, signingInput, sigBytes, { jwtAlg: "ES256", allowMalleableSig: false }),
    ).toBe(true);
  });

  it("handles kid normalization, custom jti, omitted jti, and rejects empty jti", async () => {
    const { pair } = await generateP256();

    const stripped = decodeJwt(
      await signServiceAuth({ iss: ISS, aud: AUD, privateKey: pair.privateKey, kid: "#key-2", jti: "fixed-id", nowSec: NOW }),
    );
    expect(stripped.header).toEqual({ typ: "JWT", alg: "ES256", kid: "key-2" });
    expect(stripped.payload["jti"]).toBe("fixed-id");
    expect(stripped.payload["lxm"]).toBeUndefined();

    const noKid = decodeJwt(
      await signServiceAuth({ iss: ISS, aud: AUD, privateKey: pair.privateKey, kid: "", jti: false, nowSec: NOW }),
    );
    expect(noKid.header).toEqual({ typ: "JWT", alg: "ES256" });
    expect("jti" in noKid.payload).toBe(false);

    const nullJti = decodeJwt(
      await signServiceAuth({ iss: ISS, aud: AUD, privateKey: pair.privateKey, jti: null, nowSec: NOW }),
    );
    expect("jti" in nullJti.payload).toBe(false);

    await expect(
      signServiceAuth({ iss: ISS, aud: AUD, privateKey: pair.privateKey, jti: "", nowSec: NOW }),
    ).rejects.toThrow(/jti/);

    const tok1 = decodeJwt(await signServiceAuth({ iss: ISS, aud: AUD, privateKey: pair.privateKey, nowSec: NOW }));
    const tok2 = decodeJwt(await signServiceAuth({ iss: ISS, aud: AUD, privateKey: pair.privateKey, nowSec: NOW }));
    expect(tok1.payload["jti"]).not.toBe(tok2.payload["jti"]);
  });

  it("imports PKCS#8 PEM/base64 and JWK object/string private keys", async () => {
    const { pair, didKey } = await generateP256();
    const pkcs8B64 = bytesToBase64Url(new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey)))
      .replace(/-/g, "+")
      .replace(/_/g, "/");
    const pkcs8Pem = `-----BEGIN PRIVATE KEY-----\n${pkcs8B64}\n-----END PRIVATE KEY-----`;
    const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);

    const keys = await Promise.all([
      importPrivateKeyPkcs8(pkcs8Pem),
      importPrivateKeyPkcs8(pkcs8B64),
      importPrivateKeyJwk(jwk),
      importPrivateKeyJwk(JSON.stringify(jwk)),
    ]);

    for (const privateKey of keys) {
      const token = await signServiceAuth({ iss: ISS, aud: AUD, privateKey, lxm: LXM, nowSec: NOW });
      const { headerB64, payloadB64, sigBytes } = decodeJwt(token);
      expect(
        await verifySignature(didKey, new TextEncoder().encode(`${headerB64}.${payloadB64}`), sigBytes, {
          jwtAlg: "ES256",
          allowMalleableSig: false,
        }),
      ).toBe(true);
    }
  });

  it("createServiceAuthSigner supports string lxm, options object, unscoped calls, and defaults", async () => {
    const { pair } = await generateP256();
    const signer = createServiceAuthSigner({
      iss: ISS,
      aud: AUD,
      kid: "k1",
      lifetimeSec: 120,
      privateKey: pair.privateKey,
    });

    const t1 = decodeJwt(await signer(LXM));
    expect(t1.header["kid"]).toBe("k1");
    expect(t1.payload["aud"]).toBe(AUD);
    expect(t1.payload["lxm"]).toBe(LXM);
    expect((t1.payload["exp"] as number) - (t1.payload["iat"] as number)).toBe(120);
    expect(typeof t1.payload["jti"]).toBe("string");

    const t2 = decodeJwt(
      await signer({ lxm: "com.example.other", aud: "did:web:other.example", lifetimeSec: 30, jti: false, nowSec: NOW }),
    );
    expect(t2.payload).toEqual({
      iss: ISS,
      aud: "did:web:other.example",
      lxm: "com.example.other",
      iat: NOW,
      exp: NOW + 30,
    });

    const t3 = decodeJwt(await signer());
    expect("lxm" in t3.payload).toBe(false);
  });

  it("always emits canonical low-S P-256 signatures across 64 consecutive JWTs", async () => {
    const { pair, didKey } = await generateP256();

    // 64 signatures: probability of missing a high-S without normalization is 2^-64.
    for (let i = 0; i < 64; i++) {
      const token = await signServiceAuth({
        iss: ISS,
        aud: AUD,
        privateKey: pair.privateKey,
        lxm: LXM,
        nowSec: NOW + i,
      });
      const { headerB64, payloadB64, sigBytes } = decodeJwt(token);
      expect(sigBytes.byteLength).toBe(64);

      let s = 0n;
      for (let j = 32; j < 64; j++) s = (s << 8n) | BigInt(sigBytes[j]!);
      expect(s > 0n && s <= P256_HALF_ORDER).toBe(true);

      const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
      expect(
        await verifySignature(didKey, signingInput, sigBytes, { jwtAlg: "ES256", allowMalleableSig: false }),
      ).toBe(true);
    }
  });
});
