// The JSON API, mounted at /api by the Worker entry (src/index.ts) and by
// tests with an in-memory store. Business logic stays in src/handlers/*; this
// file only owns paths, method routing and where the bearer gate applies.
import { Hono } from "hono";
import type { Context } from "hono";
import { isAuthorized } from "../auth";
import type { Env } from "../env";
import { isAllowedEmail, parseAllowlist } from "../google-oidc";
import { handleCallback } from "../handlers/callback";
import {
  handleAssets, handleCancelScan, handleCreateScan, handleFindings, handleGetScan,
  handleInvasionPreview, handleListScans, handleRawArtifact, handleRetryScan, handleSarif,
} from "../handlers/scans";
import { jsonError, withNoStore } from "../http";
import type { ScanStore } from "../scan-store";
import { currentSession } from "../session";
import { d1SessionStore, type SessionStore } from "../session-store";

// `operatorEmail` is resolved once by the gate and read by the invasion
// create handler (to attribute the authorization it stores) and by retry
// (to attribute the retried event).
export type ApiEnv = { Bindings: Env; Variables: { operatorEmail: string } };
export type ApiContext = Context<ApiEnv>;

/** Bearer automation has no email. Recording the shared key by name is
 *  truthful about who confirmed, unlike inventing or leaving the column empty. */
const API_KEY_IDENTITY = "api-key";

/** Resolved per request: production reads D1 from c.env, tests pass a memory store. */
export type StoreFactory = (c: ApiContext) => ScanStore;
export type SessionFactory = (c: ApiContext) => SessionStore;

/** Same 32-hex scan id the old hand-rolled regex enforced. A path that does
 * not match falls to notFound, so unknown ids still answer "Not found". */
const SCAN_ID = ":scanId{[0-9a-f]{32}}";

/** Finding ids are sha256 hex (see the invasion normalizers). */
const FINDING_ID = ":findingId{[0-9a-f]{64}}";

/** Methods that change state. GET/HEAD are reads and keep their semantics. */
const STATE_CHANGING = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/** The configured deployment origin, or "" when it is not configured. */
function configuredOrigin(env: Env): string {
  return (env.AEGIS_ORIGIN ?? "").trim().replace(/\/$/, "");
}

/**
 * Fail-closed same-origin check for a browser (cookie-authenticated)
 * state-changing request. cancel and retry never read a JSON body, so the
 * content-type defence in ./http does not cover them; a cross-site request
 * that rides the session cookie must be refused here instead.
 *
 * Missing Origin, a mismatched Origin, or an unconfigured origin all deny.
 * Bearer automation carries no session cookie and is untouched.
 */
function isSameOriginBrowserRequest(request: Request, env: Env): boolean {
  const expected = configuredOrigin(env);
  const origin = request.headers.get("origin");
  if (!expected || !origin) return false;
  return origin === expected;
}

export function createApiApp(
  makeStore: StoreFactory,
  makeSession: SessionFactory = (c) => d1SessionStore(c.env.AEGIS_DB),
): Hono<ApiEnv> {
  const app = new Hono<ApiEnv>({ strict: false });

  // Nothing under /api may be cached, whatever shape it takes: the JSON
  // envelope already says so, and this covers the SARIF download, the plain
  // error paths and anything a handler builds by hand. Status, body, Location
  // and Set-Cookie are untouched.
  app.use("*", async (c, next) => {
    await next();
    c.res = withNoStore(c.res);
  });

  // Executor callback. Authenticated by its own short-lived HMAC token,
  // validated inside the scan's Durable Object, so it must stay outside the
  // operator gate: GitHub Actions never holds AEGIS_API_KEY or a session.
  app.post(`/executors/callback/${SCAN_ID}`, (c) =>
    handleCallback(c.req.raw, c.env, makeStore(c), c.req.param("scanId")),
  );

  // Operator API. Admits a dashboard login session OR the Bearer API key, so
  // browser sign-in and headless automation both work. A missing/junk cookie
  // resolves to null without a database round trip (./session), so the
  // bearer-only path never touches D1.
  const requireOperator = async (c: ApiContext, next: () => Promise<void>) => {
    const session = await currentSession(c.req.raw, makeSession(c));
    if (session) {
      // Revocation: the allowlist is re-read on every cookie-authenticated
      // request, so removing an operator takes effect immediately. A revoked
      // session is refused outright — it never falls through to the bearer
      // path, and nothing has been written or dispatched at this point.
      const allowlist = parseAllowlist(c.env.AEGIS_ALLOWED_EMAILS);
      if (!isAllowedEmail(session.email, allowlist)) {
        return jsonError("Unauthorized", 401);
      }
      if (STATE_CHANGING.has(c.req.method.toUpperCase()) && !isSameOriginBrowserRequest(c.req.raw, c.env)) {
        return jsonError("Cross-origin request refused", 403);
      }
      c.set("operatorEmail", session.email);
      return next();
    }
    if (await isAuthorized(c.req.raw, c.env.AEGIS_API_KEY)) {
      c.set("operatorEmail", API_KEY_IDENTITY);
      return next();
    }
    return jsonError("Unauthorized", 401);
  };
  app.use("/scans", requireOperator);
  app.use("/scans/*", requireOperator);

  app.post("/scans", (c) => handleCreateScan(c.req.raw, c.env, makeStore(c), c.get("operatorEmail")));
  app.get("/scans", (c) => handleListScans(c.env, makeStore(c)));
  app.get(`/scans/${SCAN_ID}`, (c) => handleGetScan(c.env, makeStore(c), c.req.param("scanId")));
  app.get(`/scans/${SCAN_ID}/assets`, (c) => handleAssets(c.env, makeStore(c), c.req.param("scanId")));
  app.get(`/scans/${SCAN_ID}/invasion-preview`, (c) =>
    handleInvasionPreview(c.env, makeStore(c), c.req.param("scanId")),
  );
  app.get(`/scans/${SCAN_ID}/findings`, (c) => handleFindings(c.env, makeStore(c), c.req.param("scanId")));
  // The finding's raw tool output, inline. A GET read behind the same
  // operator gate; it is registered after /findings so it cannot be
  // shadowed by (or shadow) the findings list route.
  app.get(`/scans/${SCAN_ID}/findings/${FINDING_ID}/raw`, (c) =>
    handleRawArtifact(c.env, makeStore(c), c.req.param("scanId"), c.req.param("findingId")),
  );
  app.get(`/scans/${SCAN_ID}/sarif`, (c) => handleSarif(c.env, makeStore(c), c.req.param("scanId")));
  app.post(`/scans/${SCAN_ID}/cancel`, (c) =>
    handleCancelScan(c.req.raw, c.env, makeStore(c), c.req.param("scanId")),
  );
  app.post(`/scans/${SCAN_ID}/retry`, (c) =>
    handleRetryScan(c.req.raw, c.env, makeStore(c), c.req.param("scanId"), c.get("operatorEmail")),
  );

  // The API never answers with an HTML or plain-text body: the dashboard
  // reads any non-JSON response as a failure between it and the Worker.
  // That includes the unexpected: Hono's default 500 is plain text, so the
  // error is logged with its message and answered as the same JSON envelope.
  app.onError((err) => {
    console.error(`Unhandled API error: ${err instanceof Error ? err.message : String(err)}`, err);
    return jsonError("Internal error", 500);
  });
  app.notFound(() => jsonError("Not found", 404));

  return app;
}