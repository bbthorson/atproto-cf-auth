import { JoseKey } from "@atproto/jwk-jose";
import { OAuthClient } from "@atproto/oauth-client";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createAtprotoAuth } from "./auth.js";
import { sessionStore } from "./runtime.js";
import { Sealer } from "./seal.js";
import { memoryStore } from "./stores/memory.js";

/**
 * Identity mode keeps a session when the sign-in was granted one of
 * `extraScopes`, and only then. What matters: an ordinary sign-in never
 * touches a kept session, a new kept session revokes the one it replaces, and
 * a grant the server narrowed keeps nothing.
 */

const ORIGIN = "https://app.example";
const SECRET = "s".repeat(40);
const DID = "did:plc:alice";
const POSTING = "repo:app.bsky.feed.post?action=create";

function get(path: string, cookie?: string): Request {
  return new Request(`${ORIGIN}${path}`, cookie ? { headers: { cookie } } : {});
}
const nonceCookie = (cookies: string[]) => cookies[0]!.split(";")[0]!;

/**
 * Stands in for the PDS. Like the real client, the callback stores the new
 * session under the DID in the client's own session store, so the test sees
 * which store a sign-in landed in.
 */
async function setup(initialGrant: string, extraScope = POSTING) {
  let granted = initialGrant;
  const store = memoryStore();
  const sealer = new Sealer(SECRET);
  const signInStore = sessionStore(store, sealer, "oauth-signin:");
  const keptStore = sessionStore(store, sealer, "oauth:");
  const signOut = vi.fn(async () => undefined);
  let lastState: string | undefined;
  vi.spyOn(OAuthClient.prototype, "authorize").mockImplementation(async (_h, opts) => {
    lastState = opts?.state ?? undefined;
    return new URL("https://pds.example/oauth/authorize?request_uri=x");
  });
  vi.spyOn(OAuthClient.prototype, "callback").mockImplementation(async () => {
    const dpopKey = await JoseKey.generate(["ES256"]);
    await signInStore.set(DID, { dpopKey, tokenSet: { sub: DID, scope: granted } } as never);
    return {
      session: { did: DID, signOut, getTokenInfo: async () => ({ scope: granted }) } as never,
      state: lastState ?? null,
    };
  });
  vi.spyOn(OAuthClient.prototype, "identityResolver", "get").mockReturnValue({
    resolve: async () => ({ did: DID, handle: "alice.bsky.social" }),
  } as never);
  const onSignIn = vi.fn();
  const auth = createAtprotoAuth({
    appName: "Test",
    store,
    secret: SECRET,
    mode: "identity",
    extraScopes: [extraScope],
    onSignIn,
  });
  async function signIn(extraScope?: string) {
    const started = await auth.authorize(get("/"), { handle: "alice.bsky.social", ...(extraScope ? { extraScope } : {}) });
    if (!started.ok) throw new Error("unreachable");
    await auth.handle(get("/auth/callback?code=c", nonceCookie(started.cookies)));
  }
  /** What the PDS grants the next sign-in. */
  const grant = (scope: string) => {
    granted = scope;
  };
  return { auth, signIn, grant, onSignIn, signOut, signInStore, keptStore };
}

afterEach(() => vi.restoreAllMocks());

describe("identity mode with an extra scope", () => {
  it("keeps the session a sign-in was granted it for, and says so", async () => {
    const { signIn, onSignIn, signOut, signInStore, keptStore } = await setup(`atproto ${POSTING}`);

    await signIn(POSTING);

    expect(signOut).not.toHaveBeenCalled();
    expect(await keptStore.get(DID)).toBeDefined();
    expect(await signInStore.get(DID)).toBeUndefined();
    expect(onSignIn).toHaveBeenCalledWith(expect.objectContaining({ keptSession: true, scope: `atproto ${POSTING}` }));
  });

  it("keeps it when the server writes the granted scope another way", async () => {
    // The reference PDS names whose space it is, where the request left it out.
    const asked = "space:com.example.shop?action=read&manage=create";
    const { signIn, onSignIn, signOut, keptStore } = await setup(
      `atproto space:com.example.shop?authority=${DID}&action=read&manage=create`,
      asked,
    );

    await signIn(asked);

    expect(signOut).not.toHaveBeenCalled();
    expect(await keptStore.get(DID)).toBeDefined();
    expect(onSignIn).toHaveBeenCalledWith(expect.objectContaining({ keptSession: true }));
  });

  it("leaves a kept session alone when an ordinary sign-in follows", async () => {
    const { signIn, grant, onSignIn, signOut, keptStore } = await setup(`atproto ${POSTING}`);
    await signIn(POSTING);
    const kept = await keptStore.get(DID);

    grant("atproto");
    await signIn();

    expect(signOut).toHaveBeenCalledTimes(1);
    expect(onSignIn).toHaveBeenLastCalledWith(expect.objectContaining({ keptSession: false, scope: "atproto" }));
    expect((await keptStore.get(DID))?.tokenSet).toEqual(kept?.tokenSet);
  });

  it("revokes the kept session it replaces", async () => {
    const { signIn, onSignIn } = await setup(`atproto ${POSTING}`);
    const previousSignOut = vi.fn(async () => undefined);
    vi.spyOn(OAuthClient.prototype, "restore").mockResolvedValue({ signOut: previousSignOut } as never);

    await signIn(POSTING);

    expect(previousSignOut).toHaveBeenCalled();
    expect(onSignIn).toHaveBeenCalledWith(expect.objectContaining({ keptSession: true }));
  });

  it("keeps nothing when the server narrowed the grant to atproto", async () => {
    const { signIn, onSignIn, signOut, keptStore } = await setup("atproto");

    await signIn(POSTING);

    expect(signOut).toHaveBeenCalled();
    expect(await keptStore.get(DID)).toBeUndefined();
    expect(onSignIn).toHaveBeenCalledWith(expect.objectContaining({ keptSession: false }));
  });
});
