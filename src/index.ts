// Worker entry. Routing: /api/* goes to Hono (the API lives in
// src/server/api.ts); every other path falls through to the Astro static
// build in ./dist, bound as ASSETS. See astro.config.mjs for why there is no
// Cloudflare adapter and src/security-headers.ts for the headers stamped on
// every response, static ones included.
import { purge } from "./inventory/store";
import { Hono } from "hono";
import type { Env } from "./env";
import {
  handleGoogleCallback,
  handleGoogleStart,
  handleLogout,
  handleMe,
} from "./google-oidc";
import { json, jsonError } from "./http";

import { withSecurityHeaders } from "./security-headers";
import { api } from "./server/api";
import { d1SessionStore } from "./session-store";

export { ScanCoordinator } from "./scan-coordinator";

const app = new Hono<{ Bindings: Env }>({ strict: false });
app.get("/api/health", () => json({ ok: true }));
app.get("/api/ready", async (c) => {
  try {
    const schema = await c.env.AEGIS_DB.prepare(
      "SELECT name FROM d1_migrations WHERE name='0005_inventory.sql'",
    ).first();
    if (!schema) return jsonError("Inventory migration missing", 503);
    const t = new Date().toISOString();
    const lag = await c.env.AEGIS_DB.prepare(
      "SELECT EXISTS(SELECT 1 FROM snapshots WHERE expiresAt<=?) OR EXISTS(SELECT 1 FROM inventory_events WHERE expiresAt<=?) AS lag",
    )
      .bind(t, t)
      .first<{ lag: number }>();
    return c.json({
      ready: true,
      revision: c.env.RELEASE_REVISION,
      schema: 5,
      retentionLag: !!lag?.lag,
    });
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
  handleMe(
    c.req.raw,
    d1SessionStore(c.env.AEGIS_DB),
    c.env.AEGIS_ALLOWED_EMAILS,
  ),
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
  },
  async fetch(
    request: Request,
    env: Env,
    ctx?: ExecutionContext,
  ): Promise<Response> {
    const { pathname } = new URL(request.url);
    const response = isAppRoute(pathname)
      ? await app.fetch(request, env, ctx)
      : await env.ASSETS.fetch(request);
    const secured = withSecurityHeaders(response);
    if (isAppRoute(pathname))
      secured.headers.set("cache-control", "private, no-store");
    return secured;
  },
} satisfies ExportedHandler<Env>;
