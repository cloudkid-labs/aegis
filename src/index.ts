// Worker entry. Routing: /api/* goes to Hono (the API lives in
// src/server/api.ts); every other path falls through to the Astro static
// build in ./dist, bound as ASSETS. See astro.config.mjs for why there is no
// Cloudflare adapter and src/security-headers.ts for the headers stamped on
// every response, static ones included.
import { purge } from "./inventory/store";
import { runRdap } from "./inventory/rdap";
import { Hono } from "hono";
import type { Env } from "./env";
import {
  handleGoogleCallback,
  handleGoogleStart,
  handleLogout,
  handleMe,
} from "./google-oidc";
import { json, jsonError, withNoStore } from "./http";
import { withSecurityHeaders } from "./security-headers";
import { api } from "./server/api";
import { d1SessionStore } from "./session-store";

export { ScanCoordinator } from "./scan-coordinator";

const app = new Hono<{ Bindings: Env }>({ strict: false });
app.get("/api/health", () => json({ ok: true }));
app.get("/api/ready", async (c) => {
  try {
    const migrations = await c.env.AEGIS_DB.prepare(
      "SELECT count(DISTINCT name) AS n FROM d1_migrations WHERE name IN ('0005_inventory.sql','0006_blue.sql')",
    ).first<number>("n");
    if (migrations !== 2) return jsonError("Inventory migration missing", 503);
    // Changes inherit grant expiry, just as findings inherit snapshot expiry.
    const lag = await c.env.AEGIS_DB.prepare(
      `SELECT EXISTS(SELECT 1 FROM snapshots WHERE expiresAt<=?1)
           OR EXISTS(SELECT 1 FROM inventory_events WHERE expiresAt<=?1)
           OR EXISTS(SELECT 1 FROM blue_grants WHERE expiresAt<=?1)
           OR EXISTS(SELECT 1 FROM rdap_checks WHERE expiresAt<=?1)
           OR EXISTS(SELECT 1 FROM blue_audit WHERE expiresAt<=?1) AS lag`,
    )
      .bind(new Date().toISOString())
      .first<number>("lag");
    const retentionLag = lag !== 0;
    return c.json(
      {
        ready: !retentionLag,
        revision: c.env.RELEASE_REVISION,
        schema: 6,
        retentionLag,
      },
      retentionLag ? 503 : 200,
    );
  } catch {
    return jsonError("Inventory schema unavailable", 503);
  }
});
app.route("/api", api);

// Google sign-in. Outside the operator gate: these establish or report the
// session itself. /auth/me is public so the shell can render sign-in state.
app.get("/auth/google/start", (c) => handleGoogleStart(c.req.raw, c.env));
app.get("/auth/google/callback", (c) =>
  handleGoogleCallback(c.req.raw, c.env, d1SessionStore(c.env.AEGIS_DB)),
);
app.get("/auth/logout", (c) =>
  handleLogout(c.req.raw, d1SessionStore(c.env.AEGIS_DB)),
);
app.get("/auth/me", (c) =>
  handleMe(c.req.raw, d1SessionStore(c.env.AEGIS_DB), c.env),
);

app.notFound(() => jsonError("Not found", 404));

/**
 * Paths the Worker interprets. Everything else (/, /_astro/*, 404.html, ...)
 * is Astro output and must reach ASSETS untouched. Keep this list narrow:
 * widening it would route hashed CSS/JS through Hono, which answers JSON.
 */
export function isAppRoute(pathname: string): boolean {
  return (
    pathname === "/api" ||
    pathname.startsWith("/api/") ||
    pathname.startsWith("/auth/")
  );
}

export default {
  async scheduled(_event: ScheduledController, env: Env) {
    if (env.PURGE_APPROVED === "true") await purge(env.AEGIS_DB);
    if (env.RDAP_TERMS_APPROVED === "true" && env.WRITES_DISABLED !== "true")
      await runRdap(env);
  },
  async fetch(
    request: Request,
    env: Env,
    ctx?: ExecutionContext,
  ): Promise<Response> {
    const { pathname } = new URL(request.url);
    const appRoute = isAppRoute(pathname);
    const response = appRoute
      ? await app.fetch(request, env, ctx)
      : await env.ASSETS.fetch(request);
    // Operator data and session state never enter a cache; the Astro build
    // keeps whatever caching the asset server gave it.
    return withSecurityHeaders(appRoute ? withNoStore(response) : response);
  },
} satisfies ExportedHandler<Env>;
