import { Hono } from "hono";
import { parseAllowlist } from "../google-oidc";
import type { Api } from "../server/api";
import { approvedScope, revokeGrant } from "./blue-shared";
import { Invalid, object, readBody, requireInput, type Finding } from "./input";
import { SNAPSHOT, summary, type Snapshot } from "./store";

export const blue = new Hono<Api>({ strict: false });
blue.use("/scopes/:id/blue/*", async (c, next) => {
  requireInput(c.get("actor"), "Sign in required", 401);
  await approvedScope(c.env, c.req.param("id"));
  await next();
});

function fields(value: unknown, keys: string[]) {
  const row = object(value);
  requireInput(Object.keys(row).every((k) => keys.includes(k)), "Unexpected field");
  return row;
}
function identifier(value: unknown) {
  requireInput(
    typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(value),
    "Expected inert identifier",
  );
  return value;
}
function mappings(value: unknown = []) {
  requireInput(Array.isArray(value), "Expected mappings");
  requireInput(value.length <= 200, "Too many mappings", 413);
  const seen = new Set<string>();
  return value.map((entry) => {
    const row = fields(entry, ["producer", "sourceRuleId", "advisoryId"]),
      producer = identifier(row.producer),
      sourceRuleId = identifier(row.sourceRuleId),
      key = `${producer}:${sourceRuleId}`;
    requireInput(!seen.has(key), "Duplicate mapping");
    seen.add(key);
    return { producer, sourceRuleId, advisoryId: identifier(row.advisoryId) };
  });
}
function occurrence(value: string) {
  requireInput(/^(0|[1-9]\d?|1\d\d)$/.test(value), "Invalid ordinal");
  return Number(value);
}
function cursor(token: string | undefined, owner: string, start: number) {
  if (token === undefined) return start;
  requireInput(token.length <= 512, "Invalid cursor");
  let data: unknown;
  try {
    data = JSON.parse(atob(token));
  } catch {
    throw new Invalid("Invalid cursor");
  }
  requireInput(
    Array.isArray(data) && data.length === 2 && data[0] === owner &&
      Number.isSafeInteger(data[1]) && data[1] > 0,
    "Invalid cursor",
  );
  return Number(data[1]);
}
const encode = (owner: string, key: number) => btoa(JSON.stringify([owner, key]));
const staff = (env: Api["Bindings"]) =>
  JSON.stringify([...parseAllowlist(env.AEGIS_ALLOWED_EMAILS)]);

// SQLite's clock is stable within a statement, including the conditional writes.
const now = "strftime('%Y-%m-%dT%H:%M:%fZ','now')";
const eligible = `i.format='aegis-observations-v1' AND r.format='sarif-2.1.0'
  AND i.status IN ('complete','partial') AND r.status IN ('complete','partial')
  AND i.expiresAt>${now} AND r.expiresAt>${now}`;
const active = `SELECT g.id,g.actor,g.at,g.expiresAt,g.inventoryId,g.reportId,g.mappings,i.accepted AS hostCount
  FROM blue_grants g
  JOIN snapshots i ON i.id=g.inventoryId AND i.scopeId=g.scopeId
  JOIN snapshots r ON r.id=g.reportId AND r.scopeId=g.scopeId
  WHERE g.scopeId=?1 AND g.kind='blue' AND g.revokedAt IS NULL AND g.expiresAt>${now}
    AND ${eligible}`;
const usable = `${active} AND g.actor IN (SELECT value FROM json_each(?2))`;

blue.post("/scopes/:id/blue", async (c) => {
  const { body } = await readBody(c.req.raw, 256 * 1024);
  fields(body, ["confirm", "inventoryId", "reportId", "mappings"]);
  requireInput(body.confirm === true, "Confirmation required");
  const inventoryId = identifier(body.inventoryId), reportId = identifier(body.reportId),
    links = JSON.stringify(mappings(body.mappings));
  const created = await c.env.AEGIS_DB.prepare(
    `INSERT INTO blue_grants(id,scopeId,kind,actor,at,expiresAt,inventoryId,reportId,mappings)
     SELECT ?,i.scopeId,'blue',?,${now},
       min(i.expiresAt,r.expiresAt,strftime('%Y-%m-%dT%H:%M:%fZ','now','+90 days')),i.id,r.id,?
     FROM snapshots i JOIN snapshots r ON r.scopeId=i.scopeId
     WHERE i.scopeId=? AND i.id=? AND r.id=? AND ${eligible}
       AND NOT EXISTS (SELECT 1 FROM blue_grants WHERE scopeId=i.scopeId
         AND kind='blue' AND revokedAt IS NULL AND expiresAt>${now})
     RETURNING id`,
  )
    .bind(
      crypto.randomUUID(), c.get("actor"), links,
      c.req.param("id"), inventoryId, reportId,
    )
    .first<{ id: string }>();
  requireInput(created, "Approval already exists or snapshots unavailable", 409);
  return c.json(created, 201);
});

blue.delete("/scopes/:id/blue/:grantId", async (c) => {
  await revokeGrant(
    c.env.AEGIS_DB, c.req.param("id"), "blue",
    identifier(c.req.param("grantId")), c.get("actor"),
  );
  return c.json({ revoked: true });
});

type Grant = {
  id: string;
  actor: string;
  at: string;
  expiresAt: string;
  inventoryId: string;
  reportId: string;
  mappings: string;
  hostCount: number;
};
type Item = Omit<Finding, "fingerprint" | "uncertain"> & {
  ordinal: number;
  uncertain: number;
  rank: number;
  state: string;
  version: number;
  evidenceRef: string | null;
};
const inactive = { grant: null, items: [], nextCursor: null };
const priorities = ["high", "medium", "low", "informational"];
blue.get("/scopes/:id/blue", async (c) => {
  const db = c.env.AEGIS_DB,
    scopeId = c.req.param("id"),
    allowed = staff(c.env),
    current = await db.prepare(`${active} LIMIT 1`).bind(scopeId).first<Grant>();
  if (!current) return c.json(inactive);
  if (!parseAllowlist(c.env.AEGIS_ALLOWED_EMAILS).has(current.actor.toLowerCase()))
    return c.json({
      grant: { id: current.id, actor: current.actor, at: current.at, expiresAt: current.expiresAt, disabled: true },
      items: [],
      nextCursor: null,
    });
  const { inventoryId, reportId, hostCount, mappings: stored, ...grant } = current,
    owner = `${scopeId}/blue/${grant.id}`,
    offset = cursor(c.req.query("cursor"), owner, 0);
  requireInput(offset < 200 && offset % 50 === 0, "Invalid cursor");

  // Recheck the grant in the same read transaction as the page and host claims.
  const [sources, page, ...claims] = await db.batch([
    db.prepare(
      `WITH live AS (${usable} AND g.id=?3)
       SELECT ${SNAPSHOT} FROM snapshots WHERE id IN
         (SELECT inventoryId FROM live UNION ALL SELECT reportId FROM live)`,
    ).bind(scopeId, allowed, grant.id),
    db.prepare(
      `SELECT f.ordinal,f.producer,f.sourceRuleId,f.location,f.parameter,f.severity,f.uncertain,
         CASE f.severity WHEN 'error' THEN 0 WHEN 'warning' THEN 1 WHEN 'note' THEN 2 WHEN 'none' THEN 3 END AS rank,
         coalesce(h.state,'open') AS state,coalesce(h.version,0) AS version,h.evidenceRef
       FROM imported_findings f LEFT JOIN blue_changes h ON h.grantId=?1 AND h.ordinal=f.ordinal
         AND h.version=(SELECT max(version) FROM blue_changes WHERE grantId=?1 AND ordinal=f.ordinal)
       WHERE f.snapshotId=?2 ORDER BY rank,f.ordinal LIMIT 50 OFFSET ?3`,
    ).bind(grant.id, reportId, offset),
    ...[0, 50, 100, 150].filter((n) => n < hostCount).map((n) =>
      db.prepare("SELECT host FROM observations WHERE snapshotId=? ORDER BY ordinal LIMIT 50 OFFSET ?")
        .bind(inventoryId, n),
    ),
  ]);
  const pair = sources.results as Snapshot[],
    inventory = pair.find((s) => s.id === inventoryId),
    report = pair.find((s) => s.id === reportId);
  if (!inventory || !report) return c.json(inactive);
  const hosts = new Set(claims.flatMap(({ results }) =>
    (results as { host: string }[]).map((row) => row.host),
  ));
  const links = mappings(JSON.parse(stored));
  const items = (page.results as Item[]).map(({ rank, uncertain, ...row }) => {
    const host = new URL(row.location).hostname;
    const link = !uncertain && row.producer && row.sourceRuleId
      ? links.find((m) => m.producer === row.producer && m.sourceRuleId === row.sourceRuleId)
      : null;
    return {
      ...row,
      uncertain: !!uncertain,
      priority: priorities[rank],
      matchedHost: hosts.has(host) ? host : null,
      advisoryId: link?.advisoryId ?? null,
    };
  });
  return c.json({
    grant: { ...grant, inventory: summary(inventory), report: summary(report) },
    items,
    nextCursor: offset + items.length < report.accepted ? encode(owner, offset + 50) : null,
  });
});

blue.patch("/scopes/:id/blue/:grantId/items/:ordinal", async (c) => {
  const { id, grantId, ordinal } = c.req.param(),
    { body } = await readBody(c.req.raw),
    { state, version, evidenceRef } = fields(body, ["state", "version", "evidenceRef"]);
  requireInput(
    typeof state === "string" && ["open", "in-progress", "mitigated", "verified"].includes(state) &&
      typeof version === "number" && Number.isSafeInteger(version) && version >= 0 && version < Number.MAX_SAFE_INTEGER,
    "Invalid remediation",
  );
  const approvalId = identifier(grantId), item = occurrence(ordinal), proof = identifier(evidenceRef);
  const change = await c.env.AEGIS_DB.prepare(
    `INSERT INTO blue_changes(grantId,ordinal,version,state,evidenceRef,actor,at)
     SELECT g.id,f.ordinal,?5+1,?6,?7,?8,${now}
     FROM (${usable}) g JOIN imported_findings f ON f.snapshotId=g.reportId
     WHERE g.id=?3 AND f.ordinal=?4 AND ?5=coalesce(
       (SELECT max(version) FROM blue_changes WHERE grantId=g.id AND ordinal=f.ordinal),0)
     RETURNING version,state,evidenceRef`,
  )
    .bind(
      id, staff(c.env), approvalId, item,
      version, state, proof, c.get("actor"),
    )
    .first();
  requireInput(change, "Approval or version changed. Refresh before retry.", 409);
  return c.json(change);
});

blue.get("/scopes/:id/blue/:grantId/items/:ordinal/history", async (c) => {
  const { id, grantId, ordinal } = c.req.param(),
    owner = `${id}/blue/${grantId}/${ordinal}/history`,
    before = cursor(c.req.query("cursor"), owner, Number.MAX_SAFE_INTEGER);
  const { results } = await c.env.AEGIS_DB.prepare(
    `SELECT h.version,h.state,h.evidenceRef,h.actor,h.at
     FROM (${usable}) g JOIN imported_findings f ON f.snapshotId=g.reportId
     LEFT JOIN blue_changes h ON h.grantId=g.id AND h.ordinal=f.ordinal AND h.version<?5
     WHERE g.id=?3 AND f.ordinal=?4 ORDER BY h.version DESC LIMIT 50`,
  )
    .bind(id, staff(c.env), identifier(grantId), occurrence(ordinal), before)
    .all<{ version: number | null }>();
  requireInput(results.length, "Review item not found", 404);
  const items = results.filter((row) => row.version !== null),
    last = items.at(-1)?.version;
  return c.json({ items, nextCursor: items.length === 50 && last && last > 1 ? encode(owner, last) : null });
});

blue.get("/scopes/:id/blue/audit", async (c) => {
  const db = c.env.AEGIS_DB,
    id = c.req.param("id"),
    owner = `${id}/blue/audit`,
    before = cursor(c.req.query("cursor"), owner, Number.MAX_SAFE_INTEGER),
    visible = `FROM blue_audit WHERE scopeId=? AND id<? AND expiresAt>${now}`;
  const { results: items } = await db.prepare(
    `SELECT id,grantId,actor,at,action,ordinal,status ${visible} ORDER BY id DESC LIMIT 50`,
  ).bind(id, before).all<{ id: number }>();
  const last = items.at(-1)?.id;
  const more = items.length === 50 && last &&
    await db.prepare(`SELECT 1 ${visible} LIMIT 1`).bind(id, last).first();
  return c.json({ items, nextCursor: more && last ? encode(owner, last) : null });
});
