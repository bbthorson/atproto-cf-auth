import { describe, expect, it } from "vitest";
import { grantsScope, parseSpaceRecordUri, parseSpaceUri, spaceRecordUri, spaceScope, spaceUri } from "./index.js";

const space = { authority: "did:plc:alice", type: "com.example.notes", key: "3k2a" };
const record = { ...space, author: "did:web:example.com", collection: "com.example.post", rkey: "3k2b" };
const SPACE = "at:space/did:plc:alice/com.example.notes/3k2a";
const RECORD = `${SPACE}/did:web:example.com/com.example.post/3k2b`;

describe("space URIs", () => {
  it("builds and parses the same ones", () => {
    expect(spaceUri(space)).toBe(SPACE);
    expect(parseSpaceUri(SPACE)).toEqual(space);
    expect(spaceRecordUri(record)).toBe(RECORD);
    expect(parseSpaceRecordUri(RECORD)).toEqual(record);
  });

  it("tells a space from a record, and refuses the rest", () => {
    for (const uri of [RECORD, "at://did:plc:alice/com.example.post/3k2b", "nonsense", ""]) expect(parseSpaceUri(uri), uri).toBeNull();
    for (const uri of [
      SPACE,
      `${RECORD}/extra`,
      `${RECORD}/`,
      "at://did:plc:alice/com.example.post/3k2b",
      // How the alpha spelled it, before 24 November 2026.
      "at://did:plc:alice/space/com.example.notes/3k2a/did:web:example.com/com.example.post/3k2b",
    ]) {
      expect(parseSpaceRecordUri(uri), uri).toBeNull();
    }
  });

  it("won't build a malformed one", () => {
    expect(() => spaceUri({ ...space, authority: "alice.example" })).toThrow();
    expect(() => spaceUri({ ...space, key: "a/b" })).toThrow();
    expect(() => spaceRecordUri({ ...record, collection: "notes" })).toThrow();
  });
});

describe("spaceScope", () => {
  it("writes the scope, leaving out what's the default", () => {
    expect(spaceScope({ type: "com.example.notes", actions: ["read"] })).toBe("space:com.example.notes?action=read");
    expect(
      spaceScope({ type: "com.example.notes", authority: "*", key: "3k2a", collections: ["com.example.post"], actions: ["create", "read"], manage: ["create"] }),
    ).toBe("space:com.example.notes?authority=*&skey=3k2a&collection=com.example.post&action=read&action=create&manage=create");
  });

  it("refuses one no server would take", () => {
    expect(() => spaceScope({ type: "notes", actions: ["read"] })).toThrow(/invalid space scope/);
    expect(() => spaceScope({ type: "com.example.notes", authority: "alice.example", actions: ["read"] })).toThrow(/invalid space scope/);
    expect(() => spaceScope({ type: "com.example.notes", actions: [] })).toThrow(/invalid space scope/);
  });

  it("reads back as granted", () => {
    const scope = spaceScope({ type: "com.example.notes", collections: ["com.example.post"], actions: ["read", "create"] });
    expect(grantsScope(`atproto ${scope}`, scope, "did:plc:alice")).toBe(true);
  });
});
