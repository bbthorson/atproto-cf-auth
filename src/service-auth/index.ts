/**
 * Cloudflare Workers-safe AT Protocol inter-service JWT signing, verification,
 * DID key caching, and atomic replay guards. Runs on WebCrypto, `fetch`, and
 * pure-JS `@atproto/crypto` with no `nodejs_compat` requirement.
 */
export {
  createServiceAuthSigner,
  importPrivateKeyJwk,
  importPrivateKeyPkcs8,
  signServiceAuth,
  type ServiceAuthSignCallOptions,
  type ServiceAuthSigner,
  type ServiceAuthSignerConfig,
  type SignServiceAuthOptions,
} from "./sign.js";
export {
  requestLxm,
  resetDidKeyCache,
  seedDidKeyCache,
  verifyServiceAuth,
  type ServiceAuthClaims,
  type ServiceAuthFailure,
  type ServiceAuthResult,
  type VerifyServiceAuthOptions,
} from "./verify.js";
export {
  D1_REPLAY_GUARD_SCHEMA,
  D1ReplayGuard,
  MemoryReplayGuard,
  POSTGRES_REPLAY_GUARD_SCHEMA,
  PostgresReplayGuard,
  d1ReplayGuardSchema,
  postgresReplayGuardSchema,
  type D1ReplayGuardOptions,
  type PostgresReplayGuardOptions,
  type ReplayGuard,
} from "./replay.js";
export type { D1DatabaseLike, D1PreparedStatementLike } from "../server/stores/d1.js";
export type { SqlQuery } from "../server/stores/postgres.js";
export type { AuthStore } from "../server/stores/types.js";
