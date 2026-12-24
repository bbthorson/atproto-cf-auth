import { describe, expect, it } from "vitest";
import { grantsScope } from "./scope-grants.js";

const DID = "did:plc:alice";
const T = "space:com.example.notes";
const POST = "com.example.post";
const yes = (granted: string, asked: string) => expect(grantsScope(granted, asked, DID), `${granted} | ${asked}`).toBe(true);
const no = (granted: string | undefined, asked: string) => expect(grantsScope(granted, asked, DID), `${granted} | ${asked}`).toBe(false);

describe("space scopes", () => {
  it("takes the scope however the server wrote it", () => {
    // As the reference PDS (0.7.3) answered the space test in Bardcast.
    yes(
      `atproto ${T}?authority=${DID}&collection=${POST}&action=read&action=create&action=delete&manage=create&manage=delete blob:audio/*`,
      `${T}?collection=${POST}&action=read&action=create&action=delete&manage=create&manage=delete blob:audio/*`,
    );
    yes(`${T}?action=create&action=read&collection=${POST}`, `${T}?collection=${POST}&action=read&action=create`);
    yes(`${T}?collection=${POST}`, `${T}?authority=${DID}&collection=${POST}`);
  });

  it("refuses anybody else's space, type or key", () => {
    no(`${T}?authority=did:plc:bob&action=read`, `${T}?action=read`);
    no(`${T}?action=read`, `${T}?authority=*&action=read`);
    no(`${T}?action=read`, "space:com.example.other?action=read");
    no(`${T}?skey=one&action=read`, `${T}?action=read`);
  });

  it("refuses a grant that leaves something out", () => {
    no(`${T}?action=read`, `${T}?collection=${POST}&action=read&action=create`);
    no(`${T}?collection=${POST}`, `${T}?collection=${POST}&collection=com.example.other`);
    no(`${T}?action=read`, `${T}?action=read&manage=create`);
    no(`${T}?action=read_self`, `${T}?action=read`);
  });

  it("takes a wider grant, or one in several scopes", () => {
    yes(`${T}?authority=*&action=read`, `${T}?action=read`);
    yes(`${T}?collection=*`, `${T}?collection=${POST}&action=create`);
    yes(`${T}?action=read ${T}?collection=${POST}&action=create`, `${T}?collection=${POST}&action=read&action=create`);
  });

  it("takes the collections the server filled in", () => {
    yes(`${T}?authority=${DID}&collection=${POST}`, T);
    // Naming none, a grant lets nothing be written.
    no(`${T}?authority=${DID}`, T);
  });
});

describe("other scopes", () => {
  it("compares repo and rpc scopes by what they allow", () => {
    yes(`repo?collection=${POST}&collection=com.example.other`, `repo:${POST}?action=create`);
    no(`repo:${POST}?action=create`, `repo:${POST}`);
    no(`repo:${POST}`, "repo:*");
    yes(`rpc?lxm=${POST}&lxm=com.example.other&aud=*`, `rpc:${POST}?aud=did:web:api.example%23svc`);
    no(`rpc:${POST}?aud=did:web:api.example%23svc`, `rpc:${POST}?aud=*`);
  });

  it("wants the rest as asked", () => {
    yes("atproto blob:audio/*", "blob:audio/*");
    no("atproto blob:image/*", "blob:audio/*");
    no("atproto transition:generic", `repo:${POST}`);
    yes("atproto nonsense:x", "nonsense:x");
    no("atproto", "nonsense:x");
  });

  it("wants all of it, and something", () => {
    no("atproto", `atproto repo:${POST}`);
    no(undefined, "atproto");
    no("atproto", " ");
  });
});
