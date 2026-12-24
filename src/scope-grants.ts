import {
  normalizeAtprotoOauthScopeValue,
  RepoPermission,
  RpcPermission,
  SpacePermission,
} from "@atproto/oauth-scopes";

/**
 * Whether a granted scope allows everything `asked` does, for this account.
 *
 * Compares what the scopes allow, not their text: a server may write a scope
 * back differently from how it was asked. The reference PDS adds
 * `authority=<the account's DID>` to a space scope that leaves it out, so
 * looking for the asked text in the granted scope finds nothing. `did` is the
 * account that signed in, which is what a space scope with no `authority`
 * means.
 *
 * Space, repo and rpc scopes count as granted when the grant is as wide or
 * wider, even if spread over several scopes. Any other kind has to be granted
 * as asked. `transition:generic` counts only for itself, and so does an
 * `include:` scope, whose contents aren't looked up. When it can't tell, the
 * answer is false.
 *
 * ```ts
 * const { scope } = await session.getTokenInfo();
 * if (grantsScope(scope, NOTES_SCOPE, session.did)) // use the space
 * ```
 */
export function grantsScope(granted: string | undefined, asked: string, did: string): boolean {
  const have = split(granted);
  const want = split(asked);
  return want.length > 0 && want.every((scope) => have.includes(scope) || allows(have, scope, did));
}

const split = (scopes: string | undefined) => (scopes ?? "").split(/\s+/).filter(Boolean);

function allows(have: string[], asked: string, did: string): boolean {
  const space = SpacePermission.fromString(asked);
  if (space) return allowsSpace(have, space, did);

  const repo = RepoPermission.fromString(asked);
  if (repo) {
    const granted = parsed(have, RepoPermission);
    return repo.collection.every((collection) =>
      repo.action.every((action) => granted.some((g) => g.matches({ collection, action }))),
    );
  }

  const rpc = RpcPermission.fromString(asked);
  if (rpc) {
    const granted = parsed(have, RpcPermission);
    return rpc.lxm.every((lxm) => granted.some((g) => g.matches({ aud: rpc.aud, lxm })));
  }

  const canonical = normalizeAtprotoOauthScopeValue(asked);
  return canonical !== null && have.some((scope) => normalizeAtprotoOauthScopeValue(scope) === canonical);
}

function allowsSpace(have: string[], space: SpacePermission, did: string): boolean {
  const own = (p: SpacePermission) => p.withResolvedAuthority(did as `did:${string}:${string}`);
  const asked = own(space);
  const granted = parsed(have, SpacePermission).map(own);
  const { authority, spaceType, skey, collection } = asked;
  const target = { authority, spaceType, skey };

  const actions = asked.action.every((action) => {
    if (action === "read" || action === "read_self") return granted.some((g) => g.matches({ ...target, action }));
    // Asked without naming collections, the server fills in the ones the space
    // type declares: any it filled in is what was asked for.
    if (!collection) return granted.some((g) => g.hasCollections && g.matches({ ...target, action, collection: g.collection![0] }));
    return collection.every((c) => granted.some((g) => g.matches({ ...target, action, collection: c })));
  });
  return actions && (asked.manage ?? []).every((manage) => granted.some((g) => g.matches({ ...target, manage })));
}

function parsed<P>(scopes: string[], kind: { fromString(scope: string): P | null }): P[] {
  return scopes.map((scope) => kind.fromString(scope)).filter((p) => p !== null);
}
