/** Scan-create bodies are small; anything larger is a client bug or an attack. */
export const JSON_BODY_LIMIT = 8 * 1024;

/** Every /api and /auth answer carries operator data or session state, so no
 *  shared or local cache may keep a copy of it. */
export const NO_STORE = "private, no-store";

export function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": NO_STORE,
    },
  });
}

/** Stamp the no-store policy on any response (redirects, downloads, plain
 *  errors) without touching status, body, Location or Set-Cookie. */
export function withNoStore(response: Response): Response {
  const headers = new Headers(response.headers);
  headers.set("cache-control", NO_STORE);
  // 101/204/205/304 must not carry a body; re-wrapping one would throw.
  const nullBody = [101, 204, 205, 304].includes(response.status);
  return new Response(nullBody ? null : response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export function jsonError(message: string, status: number): Response {
  return json({ error: message }, status);
}

