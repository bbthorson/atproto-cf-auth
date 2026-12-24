export {
  createAtprotoAuth,
  type AuthorizeInput,
  type AuthorizeOptions,
  type AuthorizeTarget,
  type AuthorizeResult,
  type AtprotoAuth,
  type AtprotoAuthOptions,
  type SignInErrorEvent,
  type SignInEvent,
  type SignInFlow,
} from "./auth.js";
export {
  grantsScope,
  joinScopes,
  pdsServesMethod,
  type ConditionalScope,
  type PdsInfo,
  type PdsServesMethodOptions,
} from "./scopes.js";
export { ObtainSessionError } from "./handoff.js";
export type { AuthStore } from "./stores/types.js";
export {
  AuthLock,
  durableObjectLock,
  type DurableObjectLockOptions,
  type DurableObjectNamespaceLike,
} from "./lock.js";
export { d1Store, type D1DatabaseLike, type D1PreparedStatementLike } from "./stores/d1.js";
export { kvStore, type KVNamespaceLike } from "./stores/kv.js";
export { memoryStore } from "./stores/memory.js";
export { postgresStore, type PostgresStoreOptions, type SqlQuery } from "./stores/postgres.js";
export {
  AUTH_ERROR_MESSAGES,
  AUTH_ERROR_PARAM,
  AuthError,
  isAuthErrorCode,
  isValidHandle,
  normalizeHandle,
  normalizeServer,
  type AuthErrorCode,
  type User,
} from "../shared.js";
export type { OAuthSession, RuntimeLock } from "@atproto/oauth-client";
/**
 * What `onSignInError`'s `cause` is when the authorization server sent the
 * person back with an error (`cause.params.get("error")`) or the callback was
 * malformed. Re-exported so apps check `instanceof` against the same class the
 * library threw, whatever copy of `@atproto/oauth-client` they have themselves.
 */
export { OAuthCallbackError } from "@atproto/oauth-client";
