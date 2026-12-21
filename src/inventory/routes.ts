import { Hono } from "hono";
import type { Api } from "../server/api";
import {
  digest,
  domain,
  Invalid,
  project,
  readBody,
  requireInput,
} from "./input";
import {
  expiry,
  publishSnapshot,
  sarif,
  SNAPSHOT,
  type Snapshot,
  summary,
} from "./store";
export const inventory = new Hono<Api>({ strict: false });
const now = () => new Date().toISOString();
const states = ["unreviewed", "needs-review", "accepted", "dismissed"];
function pageSize(q: URLSearchParams) {
  const limit = Number(q.get("limit") ?? 50);
  requireInput(
    Number.isInteger(limit) && limit >= 1 && limit <= 50,
    "Invalid page size",
  );
  return limit;
}
function page(url: string, context: string) {
  const q = new URL(url).searchParams;
  const limit = pageSize(q);
  let offset = 0;
  if (q.has("cursor")) {
    try {
      const [owner, n] = JSON.parse(atob(q.get("cursor")!));
      if (owner !== context || !Number.isSafeInteger(n) || n < 0) throw Error();
      offset = n;
    } catch {
      throw new Invalid("Invalid cursor");
    }
  }
  return {
    limit,
    offset,
    result: <T>(items: T[]) => ({
      items,
      nextCursor:
        items.length === limit
          ? btoa(JSON.stringify([context, offset + limit]))
          : null,
    }),
  };
}
async function scope(db: D1Database, id: string) {
  const row = await db
    .prepare("SELECT id,domain FROM scopes WHERE id=?")
    .bind(id)
    .first<{ id: string; domain: string }>();
  requireInput(row, "Scope not found", 404);
  return row;
}
async function snapshot(db: D1Database, id: string) {
  const row = await db
    .prepare(`SELECT ${SNAPSHOT} FROM snapshots WHERE id=? AND expiresAt>?`)
    .bind(id, now())
    .first<Snapshot>();
  requireInput(row, "Snapshot not found", 404);
  return row;
}
inventory.post("/scopes", async (c) => {
  const name = domain((await readBody(c.req.raw)).body.domain);
  const allowed = (c.env.AEGIS_ROOTS || "")
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean)
    .map(domain);
  requireInput(allowed.includes(name), "Root not approved", 403);
  const id = crypto.randomUUID();
  await c.env.AEGIS_DB.prepare(
    "INSERT INTO scopes(id,domain,actor,createdAt) VALUES(?,?,?,?) ON CONFLICT(domain) DO NOTHING",
  )
    .bind(id, name, c.get("actor"), now())
    .run();
  const row = await c.env.AEGIS_DB.prepare(
    "SELECT id AS scopeId,domain,actor,createdAt FROM scopes WHERE domain=?",
  )
    .bind(name)
    .first();
  return c.json(row, row?.scopeId === id ? 201 : 200);
});
inventory.get("/scopes", async (c) => {
  const p = page(c.req.url, "scopes");
  return c.json(
    p.result(
      (
        await c.env.AEGIS_DB.prepare(
          "SELECT id AS scopeId,domain,actor,createdAt FROM scopes ORDER BY rowid LIMIT ? OFFSET ?",
        )
          .bind(p.limit, p.offset)
          .all()
      ).results,
    ),
  );
});
inventory.post("/scopes/:id/imports", async (c) => {
  const root = await scope(c.env.AEGIS_DB, c.req.param("id")),
    key = c.req.header("Idempotency-Key");
  requireInput(
    key && /^[\x21-\x7e]{16,128}$/.test(key),
    "Missing or invalid Idempotency-Key",
  );
  const { body, hash } = await readBody(c.req.raw, 256 * 1024),
    id = crypto.randomUUID();
  return c.json(
    await publishSnapshot(
      c.env.AEGIS_DB,
      id,
      root.id,
      c.get("actor"),
      await digest(key),
      hash,
      await project(body, root, id),
    ),
    201,
  );
});
inventory.get("/scopes/:id/snapshots", async (c) => {
  const root = await scope(c.env.AEGIS_DB, c.req.param("id")),
    q = new URL(c.req.url).searchParams,
    limit = pageSize(q);
  let afterAt = "",
    afterId = "";
  if (q.has("cursor")) {
    try {
      const [scopeId, at, id] = JSON.parse(atob(q.get("cursor")!));
      if (
        scopeId !== root.id ||
        typeof at !== "string" ||
        new Date(at).toISOString() !== at ||
        typeof id !== "string" ||
        !/^[0-9a-f-]{36}$/.test(id)
      )
        throw Error();
      afterAt = at;
      afterId = id;
    } catch {
      throw new Invalid("Invalid cursor");
    }
  }
  const rows = await c.env.AEGIS_DB.prepare(
    `SELECT ${SNAPSHOT} FROM snapshots WHERE scopeId=? AND expiresAt>? AND (importedAt,id)>(?,?) ORDER BY importedAt,id LIMIT ?`,
  )
    .bind(root.id, now(), afterAt, afterId, limit + 1)
    .all<Snapshot>();
  const items = rows.results.slice(0, limit);
  const last = items.at(-1);
  return c.json({
    items: items.map(summary),
    nextCursor:
      rows.results.length > limit && last
        ? btoa(JSON.stringify([root.id, last.importedAt, last.id]))
        : null,
    domain: root.domain,
  });
});
inventory.get("/snapshots/:id", async (c) =>
  c.json(summary(await snapshot(c.env.AEGIS_DB, c.req.param("id")))),
);
inventory.get("/snapshots/:id/observations", async (c) => {
  const s = await snapshot(c.env.AEGIS_DB, c.req.param("id")),
    p = page(c.req.url, s.id + "/obs");
  const { results } = await c.env.AEGIS_DB.prepare(
    "SELECT assetId,kind,host,ordinal FROM observations WHERE snapshotId=? ORDER BY ordinal LIMIT ? OFFSET ?",
  )
    .bind(s.id, p.limit, p.offset)
    .all();
  return c.json(
    p.result(
      results.map((r) => ({
        ...r,
        asset: { id: r.assetId, scopeId: s.scopeId, kind: r.kind, key: r.host },
        snapshotId: s.id,
        source: summary(s).source,
        observedAt: s.observedAt,
        summary: "Imported hostname claim; reachability unknown.",
      })),
    ),
  );
});
inventory.get("/snapshots/:id/findings", async (c) => {
  const s = await snapshot(c.env.AEGIS_DB, c.req.param("id")),
    p = page(c.req.url, s.id + "/findings");
  const rows = await c.env.AEGIS_DB.prepare(
    `SELECT f.*,CASE WHEN e.expiresAt>? THEN e.reviewState ELSE 'unreviewed' END AS reviewState,coalesce(e.version,0) AS version FROM imported_findings f LEFT JOIN inventory_events e ON e.id=(SELECT id FROM inventory_events WHERE scopeId=? AND fingerprint=f.fingerprint ORDER BY version DESC LIMIT 1) WHERE f.snapshotId=? ORDER BY f.ordinal LIMIT ? OFFSET ?`,
  )
    .bind(now(), s.scopeId, s.id, p.limit, p.offset)
    .all();
  return c.json(
    p.result(
      rows.results.map((r) => ({
        ...r,
        observedAt: s.observedAt,
        summary:
          "Source-reported finding. Verify the deployment configuration.",
      })),
    ),
  );
});
inventory.get("/snapshots/:id/compare", async (c) => {
  const db = c.env.AEGIS_DB,
    s = await snapshot(db, c.req.param("id")),
    b = await snapshot(db, c.req.query("baseline") ?? "");
  requireInput(
    s.id !== b.id &&
      s.scopeId === b.scopeId &&
      s.format === b.format &&
      s.sourceName === b.sourceName,
    "Incompatible baseline",
    409,
  );
  const p = page(c.req.url, s.id + "/" + b.id),
    obs = s.format === "aegis-observations-v1";
  const table = obs ? "observations" : "imported_findings",
    k = obs ? "assetId" : "fingerprint",
    label = obs ? "host" : "location";
  const rows = await db
    .prepare(
      `SELECT ${k} AS identity,min(${label}) AS label,CASE WHEN max(snapshotId=?)=0 THEN 'not observed' WHEN max(snapshotId=?)=0 THEN 'first seen' ELSE 'still observed' END AS change FROM ${table} WHERE snapshotId IN (?,?) GROUP BY ${k} ORDER BY identity LIMIT ? OFFSET ?`,
    )
    .bind(s.id, b.id, s.id, b.id, p.limit, p.offset)
    .all();
  return c.json({
    ...p.result(rows.results),
    baseline: b.id,
    snapshotId: s.id,
    coverage: [summary(b).coverage, summary(s).coverage],
    caveat:
      "Coverage is limited to supplied records. Absence does not establish removal or resolution.",
  });
});
inventory.get("/snapshots/:id/sarif", async (c) => {
  const s = await snapshot(c.env.AEGIS_DB, c.req.param("id"));
  type Row = Parameters<typeof sarif>[1][number];
  const rows: Row[] = [];
  for (
    let offset = 0;
    offset < s.accepted && s.format === "sarif-2.1.0";
    offset += 50
  ) {
    rows.push(
      ...(
        await c.env.AEGIS_DB.prepare(
          "SELECT producer,sourceRuleId,location,severity,fingerprint,parameter,uncertain FROM imported_findings WHERE snapshotId=? ORDER BY ordinal LIMIT 50 OFFSET ?",
        )
          .bind(s.id, offset)
          .all<Row>()
      ).results,
    );
  }
  return new Response(JSON.stringify(sarif(s, rows)), {
    headers: {
      "content-type": "application/sarif+json",
      "content-disposition": `attachment; filename="snapshot-${s.id}.sarif"`,
    },
  });
});
async function liveFinding(db: D1Database, scopeId: string, fp: string) {
  requireInput(
    await db
      .prepare(
        "SELECT 1 FROM imported_findings f JOIN snapshots s ON s.id=f.snapshotId WHERE s.scopeId=? AND f.fingerprint=? AND s.expiresAt>? LIMIT 1",
      )
      .bind(scopeId, fp, now())
      .first(),
    "Finding not found",
    404,
  );
}
inventory.get("/scopes/:id/findings/:fp/history", async (c) => {
  const db = c.env.AEGIS_DB,
    { id, fp } = c.req.param();
  await liveFinding(db, id, fp);
  const p = page(c.req.url, id + "/" + fp);
  return c.json(
    p.result(
      (
        await db
          .prepare(
            "SELECT actor,previous,reviewState,at,version FROM inventory_events WHERE scopeId=? AND fingerprint=? AND expiresAt>? ORDER BY version DESC LIMIT ? OFFSET ?",
          )
          .bind(id, fp, now(), p.limit, p.offset)
          .all()
      ).results,
    ),
  );
});
inventory.patch("/scopes/:id/findings/:fp", async (c) => {
  const db = c.env.AEGIS_DB,
    { id, fp } = c.req.param(),
    { body } = await readBody(c.req.raw);
  await liveFinding(db, id, fp);
  requireInput(
    typeof body.reviewState === "string" &&
      states.includes(body.reviewState) &&
      Number.isSafeInteger(body.version) &&
      Number(body.version) >= 0,
    "Invalid review",
  );
  const t = now();
  const result = await db
    .prepare(
      `INSERT INTO inventory_events(scopeId,actor,action,fingerprint,previous,reviewState,version,at,expiresAt) SELECT ?1,?2,'review',?3,coalesce((SELECT reviewState FROM inventory_events WHERE scopeId=?1 AND fingerprint=?3 AND expiresAt>?6 ORDER BY version DESC LIMIT 1),'unreviewed'),?4,?5+1,?6,?7 WHERE coalesce((SELECT max(version) FROM inventory_events WHERE scopeId=?1 AND fingerprint=?3),0)=?5`,
    )
    .bind(
      id,
      c.get("actor"),
      fp,
      body.reviewState,
      body.version,
      t,
      expiry(t, 180),
    )
    .run();
  requireInput(
    result.meta.changes === 1,
    "Review changed. Refresh before retry.",
    409,
  );
  return c.json({
    reviewState: body.reviewState,
    version: Number(body.version) + 1,
  });
});
