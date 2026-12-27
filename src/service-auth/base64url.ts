const encoder = new TextEncoder();
const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true });

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

/** Encode bytes as unpadded base64url using Web APIs only (no Node `Buffer`). */
export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Encode a JSON-serializable value as unpadded base64url UTF-8. */
export function jsonToBase64Url(value: unknown): string {
  return bytesToBase64Url(encoder.encode(JSON.stringify(value)));
}

/**
 * Decode an unpadded base64url segment into bytes, or return `null` if the
 * segment contains invalid characters or length.
 */
export function decodeBase64Url(segment: string): Uint8Array<ArrayBuffer> | null {
  if (!BASE64URL_RE.test(segment) || segment.length % 4 === 1) return null;
  try {
    const padded = segment + "=".repeat((4 - (segment.length % 4)) % 4);
    const std = padded.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(std);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

/** Decode strict UTF-8 bytes and parse a JSON plain object (non-null, non-array). */
export function parseJsonObject(bytes: Uint8Array): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(fatalUtf8Decoder.decode(bytes));
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}
