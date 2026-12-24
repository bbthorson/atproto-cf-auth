import { AtUri, isValidDid, isValidNsid, isValidRecordKey, SpaceRef } from "@atproto/syntax";

/** A space: `at:space/{authority}/{type}/{key}`. */
export interface SpaceParts {
  /** The DID whose space it is. */
  authority: string;
  /** The space type, an NSID. */
  type: string;
  /** The space key. */
  key: string;
}

/** A record in a space: `at:space/{authority}/{type}/{key}/{author}/{collection}/{rkey}`. */
export interface SpaceRecordParts extends SpaceParts {
  /** The DID whose record it is. */
  author: string;
  collection: string;
  rkey: string;
}

/** A space's URI. Throws if a part isn't valid. */
export function spaceUri(space: SpaceParts): string {
  return refOf(space).toString();
}

/** The URI of a record in a space. Throws if a part isn't valid. */
export function spaceRecordUri(record: SpaceRecordParts): string {
  const ref = refOf(record);
  const { author, collection, rkey } = record;
  if (!isValidDid(author) || !isValidNsid(collection) || !isValidRecordKey(rkey)) throw invalid(record);
  return ref.recordUri(author, collection, rkey).toString();
}

/** The parts of a space's URI, or null for anything else, a record in one included. */
export function parseSpaceUri(uri: string): SpaceParts | null {
  return exactly(uri, spaceUri, () => {
    const ref = SpaceRef.parse(uri);
    return { authority: ref.spaceDid, type: ref.spaceType, key: ref.skey };
  });
}

/** The parts of a space record's URI, or null for anything else: a public record, a space itself, or a malformed one. */
export function parseSpaceRecordUri(uri: string): SpaceRecordParts | null {
  return exactly(uri, spaceRecordUri, () => {
    const u = new AtUri(uri);
    const { spaceDid, spaceType, skey, authorDid, collection, rkey } = u;
    if (!u.isSpace || !spaceDid || !spaceType || !skey || !authorDid || !collection || !rkey) return null;
    return { authority: spaceDid, type: spaceType, key: skey, author: authorDid, collection, rkey };
  });
}

/** The parser lets some malformed URIs by, such as one with segments left over. Building it again catches them. */
function exactly<P>(uri: string, build: (parts: P) => string, parse: () => P | null): P | null {
  try {
    const parts = parse();
    return parts && build(parts) === uri ? parts : null;
  } catch {
    return null;
  }
}

/** `SpaceRef` takes whatever it's given, so the parts are checked here. */
function refOf(space: SpaceParts): SpaceRef {
  const { authority, type, key } = space;
  if (!isValidDid(authority) || !isValidNsid(type) || !isValidRecordKey(key)) throw invalid(space);
  return new SpaceRef(authority, type, key);
}

const invalid = (parts: SpaceParts) => new Error(`atproto-cf-auth: invalid space URI parts ${JSON.stringify(parts)}`);
