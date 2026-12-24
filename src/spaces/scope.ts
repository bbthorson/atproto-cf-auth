import { SpacePermission } from "@atproto/oauth-scopes";

export interface SpaceScope {
  /** The space type, an NSID, or `*` for every type. */
  type: string;
  /** Whose spaces: a DID, `*` for anyone's, or by default the person's own. */
  authority?: string;
  /** The space key. Default: every key. */
  key?: string;
  /**
   * The collections `create`, `update` and `delete` apply to. Naming them is
   * safest: left out, the server takes them from the space type's published
   * lexicon, so the type has to be published.
   */
  collections?: string[];
  /** What to do with records. `read` covers every collection in the space. */
  actions: ("read_self" | "read" | "create" | "update" | "delete")[];
  /** What to do with spaces themselves. Default: nothing. */
  manage?: ("create" | "update" | "delete")[];
}

/** The scope that asks for this, in canonical form. Throws if a part isn't valid. */
export function spaceScope(scope: SpaceScope): string {
  // Typed as a permission's own strings; checked by reading the result back.
  const text = new SpacePermission(
    (scope.authority ?? "self") as "self",
    scope.type as "*",
    (scope.key ?? "*") as "*",
    nonEmpty(scope.collections) as ["*"] | undefined,
    scope.actions as ["read"],
    nonEmpty(scope.manage) as ["create"] | undefined,
  ).toString();
  if (scope.actions.length === 0 || !SpacePermission.fromString(text)) {
    throw new Error(`atproto-cf-auth: invalid space scope ${JSON.stringify(scope)}`);
  }
  return text;
}

const nonEmpty = <T>(list: T[] | undefined) => (list?.length ? list : undefined);
