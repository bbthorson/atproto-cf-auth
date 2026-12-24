/**
 * Bounds on what a sign-in downloads from servers the person chooses.
 *
 * Anyone can point a handle at a server of their own, and the files it serves
 * (the DID document, the OAuth metadata, the token answers) go through zod,
 * which keeps several objects per invalid entry. A 32 KB DID document holding
 * thousands of `{}` services took over 100 MB, near a Worker's whole 128 MB, so
 * a limit on bytes alone isn't enough: the entries are limited too.
 *
 * Real ones are far below both. Bluesky's authorization server metadata is
 * under 2 KB, and so is a typical DID document.
 */
export const MAX_RESPONSE_BYTES = 64 * 1024;
/** JSON separates entries with commas, so counting commas bounds them without parsing. */
export const MAX_RESPONSE_COMMAS = 1000;

const COMMA = 0x2c;

/** The same response with its body read, or a `TypeError` when it is over a limit. */
export async function limitResponse(response: Response, from: string): Promise<Response> {
  const refuse = () => new TypeError(`Refused an oversized response from ${from}`);
  if (Number(response.headers.get("content-length")) > MAX_RESPONSE_BYTES) {
    await response.body?.cancel();
    throw refuse();
  }
  if (!response.body) return response;

  // Counted as it arrives: the length header can be missing, or be the
  // compressed size.
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  let commas = 0;
  const reader = response.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    if (bytes <= MAX_RESPONSE_BYTES) for (const byte of value) if (byte === COMMA) commas++;
    if (bytes > MAX_RESPONSE_BYTES || commas > MAX_RESPONSE_COMMAS) {
      await reader.cancel();
      throw refuse();
    }
    chunks.push(value);
  }
  const body = new Uint8Array(bytes);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new Response(body, { status: response.status, statusText: response.statusText, headers: response.headers });
}
