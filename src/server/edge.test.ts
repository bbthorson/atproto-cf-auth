import { AtprotoDohHandleResolver } from "@atproto/oauth-client";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createAtprotoAuth } from "./auth.js";
import { edgeDidResolver, edgeFetch, oauthFetch } from "./edge.js";
import { MAX_RESPONSE_BYTES, MAX_RESPONSE_COMMAS } from "./limit.js";
import { memoryStore } from "./stores/memory.js";

const ORIGIN = "https://app.example";
const ALICE = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
const PDS = "https://pds.example";

const REFUSED = 'Invalid redirect value, must be one of "follow" or "manual"';

/** Behaves like Workers: `redirect: "error"` is refused by `fetch()` and by `new Request()`. */
function workersFetch(routes: Record<string, () => Response>) {
  const NodeRequest = globalThis.Request;
  vi.stubGlobal(
    "Request",
    class extends NodeRequest {
      constructor(input: RequestInfo | URL, init?: RequestInit) {
        if (init?.redirect === "error") throw new TypeError(REFUSED);
        super(input, init);
      }
    },
  );
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    if (init?.redirect === "error") throw new TypeError(REFUSED);
    const url = new URL(input instanceof NodeRequest ? input.url : String(input));
    const route = routes[url.origin + decodeURIComponent(url.pathname)];
    return route ? route() : new Response("not found", { status: 404 });
  });
}

const noTxtRecord = () =>
  Response.json({ Status: 0, Answer: [] }, { headers: { "content-type": "application/dns-json" } });

const AUTH = "https://auth.example";
const CLIENT_ID = `${ORIGIN}/auth/client-metadata.json`;

/** alice.bsky.social → her DID → her PDS, as Bluesky serves them. */
const identity: Record<string, () => Response> = {
  "https://cloudflare-dns.com/dns-query": noTxtRecord,
  "https://alice.bsky.social/.well-known/atproto-did": () => new Response(ALICE),
  [`https://plc.directory/${ALICE}`]: () =>
    Response.json({
      "@context": ["https://www.w3.org/ns/did/v1"],
      id: ALICE,
      alsoKnownAs: ["at://alice.bsky.social"],
      service: [{ id: "#atproto_pds", type: "AtprotoPersonalDataServer", serviceEndpoint: PDS }],
    }),
};

/** Her PDS's authorization server, trimmed from what bsky.social publishes. */
const authServer: Record<string, () => Response> = {
  [`${PDS}/.well-known/oauth-protected-resource`]: () =>
    Response.json({ resource: PDS, authorization_servers: [AUTH] }),
  [`${AUTH}/.well-known/oauth-authorization-server`]: () =>
    Response.json({
      issuer: AUTH,
      authorization_endpoint: `${AUTH}/oauth/authorize`,
      token_endpoint: `${AUTH}/oauth/token`,
      pushed_authorization_request_endpoint: `${AUTH}/oauth/par`,
      require_pushed_authorization_requests: true,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "private_key_jwt"],
      token_endpoint_auth_signing_alg_values_supported: ["ES256"],
      dpop_signing_alg_values_supported: ["ES256"],
      scopes_supported: ["atproto", "transition:generic"],
      authorization_response_iss_parameter_supported: true,
      client_id_metadata_document_supported: true,
    }),
  [`${AUTH}/oauth/par`]: () => Response.json({ request_uri: "urn:test", expires_in: 60 }, { status: 201 }),
};

function login(): Promise<Response> {
  const auth = createAtprotoAuth({ appName: "Test App", store: memoryStore(), secret: "s".repeat(40) });
  return auth.handle(
    new Request(`${ORIGIN}/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: ORIGIN },
      body: JSON.stringify({ handle: "alice.bsky.social" }),
    }),
  ) as Promise<Response>;
}

const resolver = () =>
  new AtprotoDohHandleResolver({ dohEndpoint: "https://cloudflare-dns.com/dns-query", fetch: edgeFetch, safeFetch: edgeFetch });

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("sign-in on Workers", () => {
  it("resolves a bsky.social handle through its well-known DID", async () => {
    workersFetch({
      "https://cloudflare-dns.com/dns-query": noTxtRecord,
      "https://alice.bsky.social/.well-known/atproto-did": () => new Response(`${ALICE}\n`),
    });
    expect(await resolver().resolve("alice.bsky.social")).toBe(ALICE);
  });

  it("still treats a redirected well-known lookup as unresolved", async () => {
    workersFetch({
      "https://cloudflare-dns.com/dns-query": noTxtRecord,
      "https://alice.bsky.social/.well-known/atproto-did": () =>
        new Response(null, { status: 302, headers: { location: "https://elsewhere.example/" } }),
    });
    expect(await resolver().resolve("alice.bsky.social")).toBeNull();
  });

  it("signs in a bsky.social handle by default", async () => {
    workersFetch({ ...identity, ...authServer });
    const res = await login();
    expect(await res.json()).toEqual({ url: `${AUTH}/oauth/authorize?client_id=${encodeURIComponent(CLIENT_ID)}&request_uri=urn%3Atest` });
  });

  it("blames the PDS, not the handle, when its OAuth metadata won't load", async () => {
    workersFetch({ ...identity, [`${PDS}/.well-known/oauth-protected-resource`]: () => new Response("down", { status: 500 }) });
    const res = await login();
    expect(res.status).toBe(502);
    expect(await res.json()).toMatchObject({ error: "authorize_failed" });
  });
});

describe("oauthFetch", () => {
  const url = `${PDS}/.well-known/oauth-protected-resource`;

  it("refuses a redirect without passing Workers a mode they reject", async () => {
    workersFetch({ [url]: () => new Response(null, { status: 302, headers: { location: "https://elsewhere.example/" } }) });
    await expect(oauthFetch(url, { redirect: "error" })).rejects.toThrow(/Refused redirect from https:\/\/pds\.example/);
    expect(globalThis.fetch).toHaveBeenCalledWith(url, expect.objectContaining({ redirect: "manual" }));
  });

  it("leaves other redirect modes alone", async () => {
    workersFetch({ [url]: () => Response.json({ ok: true }) });
    await oauthFetch(url, { redirect: "follow" });
    expect(globalThis.fetch).toHaveBeenCalledWith(url, { redirect: "follow" });
  });
});

describe("oversized answers", () => {
  const WEB = "did:web:evil.example";
  const WEB_DOC = "https://evil.example/.well-known/did.json";
  const json = (body: string, headers: Record<string, string> = {}) =>
    new Response(body, { headers: { "content-type": "application/json", ...headers } });
  const manyServices = (count: number) => `{"id":"${WEB}","service":[${Array(count).fill("{}").join(",")}]}`;

  it("refuses a DID document that is small but holds thousands of entries", async () => {
    // 30 KB: under the byte limit, and over 100 MB once zod has listed what is wrong with it.
    const body = manyServices(10_000);
    expect(body.length).toBeLessThan(MAX_RESPONSE_BYTES);
    workersFetch({ [WEB_DOC]: () => json(body) });
    await expect(edgeDidResolver.resolve(WEB)).rejects.toThrow(/oversized response from https:\/\/evil\.example/);
  });

  it("accepts a large but valid DID document, and refuses one entry over the limit", async () => {
    const service = Array.from({ length: 200 }, (_, i) => ({ id: `#s${i}`, type: "T", serviceEndpoint: "https://s.example" }));
    workersFetch({ [WEB_DOC]: () => Response.json({ id: WEB, service }) });
    await expect(edgeDidResolver.resolve(WEB)).resolves.toMatchObject({ id: WEB });
    workersFetch({ [WEB_DOC]: () => json(`{"id":"${WEB}","x":[1${",1".repeat(MAX_RESPONSE_COMMAS)}]}`) });
    await expect(edgeDidResolver.resolve(WEB)).rejects.toThrow(/oversized/);
  });

  it("stops reading an endless body at the byte limit", async () => {
    let sent = 0;
    let cancelled = false;
    const endless = new ReadableStream<Uint8Array>({
      pull(controller) {
        sent += 16_384;
        controller.enqueue(new Uint8Array(16_384).fill(0x61));
      },
      cancel() {
        cancelled = true;
      },
    });
    workersFetch({ [WEB_DOC]: () => new Response(endless) });
    await expect(edgeDidResolver.resolve(WEB)).rejects.toThrow(/oversized/);
    expect(cancelled).toBe(true);
    expect(sent).toBeLessThan(MAX_RESPONSE_BYTES * 2);
  });

  it("believes a content-length that is over the limit", async () => {
    workersFetch({ [WEB_DOC]: () => json("{}", { "content-length": String(MAX_RESPONSE_BYTES + 1) }) });
    await expect(edgeDidResolver.resolve(WEB)).rejects.toThrow(/oversized/);
  });

  it("treats an oversized well-known handle file as unresolved", async () => {
    workersFetch({
      "https://cloudflare-dns.com/dns-query": noTxtRecord,
      "https://alice.bsky.social/.well-known/atproto-did": () => new Response(`${ALICE}\n${"x".repeat(MAX_RESPONSE_BYTES)}`),
    });
    expect(await resolver().resolve("alice.bsky.social")).toBeNull();
  });

  it.each([`${PDS}/.well-known/oauth-protected-resource`, `${AUTH}/.well-known/oauth-authorization-server`, `${AUTH}/oauth/par`])(
    "fails the sign-in cleanly when %s is oversized",
    async (url) => {
      workersFetch({ ...identity, ...authServer, [url]: () => json(`{"x":[1${",1".repeat(5000)}]}`) });
      const res = await login();
      expect(res.status).toBe(502);
      expect(await res.json()).toMatchObject({ error: "authorize_failed" });
    },
  );

  it("doesn't limit what a signed-in session reads from the PDS", async () => {
    const records = `[1${",1".repeat(100_000)}]`;
    workersFetch({ [`${PDS}/xrpc/com.atproto.repo.listRecords`]: () => json(records) });
    const url = `${PDS}/xrpc/com.atproto.repo.listRecords`;
    expect(await (await oauthFetch(url)).text()).toBe(records);
    const write = new Request(url, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    expect(await (await oauthFetch(write)).text()).toBe(records);
  });

  it("limits a form-encoded exchange whichever way the request is passed", async () => {
    const url = `${AUTH}/oauth/token`;
    workersFetch({ [url]: () => json(`[1${",1".repeat(5000)}]`) });
    const init = { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "a=b" };
    await expect(oauthFetch(url, init)).rejects.toThrow(/oversized/);
    await expect(oauthFetch(new Request(url, init))).rejects.toThrow(/oversized/);
  });
});
