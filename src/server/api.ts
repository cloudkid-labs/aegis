import { inventory } from "../inventory/routes";
import { blue } from "../inventory/blue";
import { rdap } from "../inventory/rdap";
import { Invalid } from "../inventory/input";
import { Hono } from "hono";
import type { Env } from "../env";
import { jsonError, withNoStore } from "../http";
import { currentSession } from "../session";
import { d1SessionStore } from "../session-store";
import { parseAllowlist, isAllowedEmail } from "../google-oidc";

export type Api = { Bindings: Env; Variables: { actor: string } };
export const api = new Hono<Api>({ strict: false });
// Nothing under /api may be cached, whatever shape it takes.
api.use("*", async (c, next) => {
  await next();
  c.res = withNoStore(c.res);
});
const retired = () =>
  jsonError(
    "Legacy execution retired. Import observations or SARIF instead. Local status does not establish remote stop.",
    410,
  );
for (const path of [
  "/scans",
  "/scans/:id/retry",
  "/scans/:id/cancel",
  "/executors/callback/:id",
])
  api.post(path, retired);
for (const prefix of ["/scans", "/scopes", "/snapshots"]) {
  api.use(prefix + "/*", async (c, next) => {
    const session = await currentSession(
      c.req.raw,
      d1SessionStore(c.env.AEGIS_DB),
    );
    if (
      !session ||
      !isAllowedEmail(session.email, parseAllowlist(c.env.AEGIS_ALLOWED_EMAILS))
    )
      return jsonError("Sign in required", 401);
    if (
      !["GET", "HEAD"].includes(c.req.method) &&
      (!c.env.AEGIS_ORIGIN || c.req.header("Origin") !== c.env.AEGIS_ORIGIN)
    )
      return jsonError("Same origin required", 403);
    if (
      !["GET", "HEAD"].includes(c.req.method) &&
      c.env.WRITES_DISABLED === "true"
    )
      return jsonError("Writes paused", 503);
    c.set("actor", session.email.toLowerCase());
    await next();
  });
}
// Derived only from the exact historical pair status='failed' AND error='timeout'; raw error is never selected for output.
function withTimeoutRecorded(row: Record<string, unknown>) {
  return {
    ...row,
    timeoutRecorded: row.timeoutRecorded === 1 || row.timeoutRecorded === true,
  };
}
api.get("/scans", async (c) => {
  const after = c.req.query("cursor") ?? "";
  const { results } = await c.env.AEGIS_DB.prepare(
    "SELECT id, phase, status, created_at, (status='failed' AND error='timeout') AS timeoutRecorded FROM scans WHERE id>? ORDER BY id LIMIT 50",
  )
    .bind(after)
    .all();
  return c.json({
    scans: results.map((r) =>
      withTimeoutRecorded(r as Record<string, unknown>),
    ),
    nextCursor: results.length === 50 ? results[49]!.id : null,
    legacy: true,
  });
});
api.get("/scans/:id", async (c) => {
  const scan = await c.env.AEGIS_DB.prepare(
    "SELECT id, phase, status, created_at, (status='failed' AND error='timeout') AS timeoutRecorded FROM scans WHERE id=?",
  )
    .bind(c.req.param("id"))
    .first();
  return scan
    ? c.json({
        scan: withTimeoutRecorded(scan as Record<string, unknown>),
        legacy: true,
      })
    : jsonError("Not found", 404);
});
api.get("/scans/:id/:section", retired);
api.route("/", inventory);
api.route("/", blue);
api.route("/", rdap);
api.onError((e) =>
  jsonError(
    e instanceof Invalid ? e.message : "Storage unavailable",
    e instanceof Invalid ? e.status : 503,
  ),
);
