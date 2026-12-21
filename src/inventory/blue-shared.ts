import type { Env } from "../env";
import { domain, requireInput } from "./input";

export function rootAllowed(env: Env, name: string): boolean {
  try {
    const roots = env.AEGIS_ROOTS.split(",").map((root) => domain(root.trim()));
    return name === domain(name) && roots.includes(name);
  } catch {
    return false;
  }
}

export async function approvedScope(
  env: Env,
  id: string,
): Promise<{ id: string; domain: string }> {
  const scope = await env.AEGIS_DB.prepare(
    "SELECT id,domain FROM scopes WHERE id=?",
  )
    .bind(id)
    .first<{ id: string; domain: string }>();
  requireInput(scope, "Scope not found", 404);
  requireInput(rootAllowed(env, scope.domain), "Root not approved", 403);
  return scope;
}

export async function revokeGrant(
  db: D1Database,
  scopeId: string,
  kind: "blue" | "rdap",
  grantId: string,
  actor: string,
): Promise<void> {
  const now = "strftime('%Y-%m-%dT%H:%M:%fZ','now')";
  const revoked = await db
    .prepare(
      `UPDATE blue_grants SET revokedAt=${now},revokedBy=?
       WHERE scopeId=? AND kind=? AND id=? AND revokedAt IS NULL AND expiresAt>${now}
       RETURNING id`,
    )
    .bind(actor, scopeId, kind, grantId)
    .first();
  requireInput(revoked, "Grant no longer active", 409);
}
