/** Scan-create bodies are small; anything larger is a client bug or an attack. */
export const JSON_BODY_LIMIT = 8 * 1024;

export function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

export function jsonError(message: string, status: number): Response {
  return json({ error: message }, status);
}

