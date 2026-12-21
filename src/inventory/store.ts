import { Invalid, type project } from "./input";
export const expiry = (now: string, days: number) =>
  new Date(Date.parse(now) + days * 86400000).toISOString();
type Receipt = {
  snapshotId: string;
  status: string;
  accepted: number;
  excluded: number;
};
export async function publishSnapshot(
  db: D1Database,
  id: string,
  scope: string,
  actor: string,
  key: string,
  hash: string,
  data: Awaited<ReturnType<typeof project>>,
  now = new Date().toISOString(),
): Promise<Receipt> {
  const prior = async () => {
    const row = await db
      .prepare(
        "SELECT id AS snapshotId,status,accepted,excluded,bodyHash,expiresAt FROM snapshots WHERE scopeId=? AND actor=? AND keyHash=?",
      )
      .bind(scope, actor, key)
      .first<Receipt & { bodyHash: string; expiresAt: string }>();
    if (!row) return null;
    if (row.bodyHash !== hash || row.expiresAt <= now)
      throw new Invalid("Import key already used", 409);
    const { snapshotId, status, accepted, excluded } = row;
    return { snapshotId, status, accepted, excluded };
  };
  const replay = await prior();
  if (replay) return replay;
  const {
    format,
    sourceName,
    reference,
    observedAt,
    status,
    accepted,
    excluded,
  } = data;
  const statements = [
    db
      .prepare(
        "INSERT INTO snapshots (id,scopeId,actor,keyHash,bodyHash,format,sourceName,reference,observedAt,importedAt,expiresAt,accepted,excluded,status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      )
      .bind(
        id,
        scope,
        actor,
        key,
        hash,
        format,
        sourceName,
        reference,
        observedAt,
        now,
        expiry(now, 90),
        accepted,
        excluded,
        status,
      ),
  ];
  for (const [i, o] of data.observations.entries())
    statements.push(
      db
        .prepare("INSERT INTO observations VALUES (?,?,?,?,?)")
        .bind(id, i, o.assetId, o.kind, o.host),
    );
  for (const [i, f] of data.findings.entries())
    statements.push(
      db
        .prepare("INSERT INTO imported_findings VALUES (?,?,?,?,?,?,?,?,?)")
        .bind(
          id,
          i,
          f.fingerprint,
          f.producer,
          f.sourceRuleId,
          f.location,
          f.parameter,
          f.severity,
          +f.uncertain,
        ),
    );
  statements.push(
    db
      .prepare(
        "INSERT INTO inventory_events(scopeId,snapshotId,actor,action,at,expiresAt) VALUES (?,?,?,'publish',?,?)",
      )
      .bind(scope, id, actor, now, expiry(now, 180)),
  );
  try {
    await db.batch(statements);
  } catch (e) {
    const concurrent = await prior();
    if (concurrent) return concurrent;
    if (String(e).includes("import quota"))
      throw new Invalid("Hourly import quota reached", 429);
    throw new Invalid(
      "Storage unavailable. Retry with the same import key.",
      503,
    );
  }
  return { snapshotId: id, status, accepted, excluded };
}
export async function purge(db: D1Database, now = new Date().toISOString()) {
  const tables = [
    "inventory_events",
    "snapshots",
    "blue_grants",
    "rdap_checks",
    "blue_audit",
  ];
  await db.batch([
    // Expired grants remain hidden while their unbounded change history drains.
    db
      .prepare(
        `DELETE FROM blue_changes WHERE rowid IN (
           SELECT c.rowid FROM blue_changes c JOIN blue_grants g ON g.id=c.grantId
           WHERE g.expiresAt<=? ORDER BY g.expiresAt,g.id,c.ordinal,c.version LIMIT 50
         )`,
      )
      .bind(now),
    ...tables.map((table) => {
      const key = table === "rdap_checks" ? "rowid" : "id";
      const empty =
        table === "blue_grants"
          ? " AND NOT EXISTS (SELECT 1 FROM blue_changes WHERE grantId=blue_grants.id)"
          : "";
      return db
        .prepare(
          `DELETE FROM ${table} WHERE ${key} IN (SELECT ${key} FROM ${table} WHERE expiresAt<=?${empty} ORDER BY expiresAt,${key} LIMIT 50)`,
        )
        .bind(now);
    }),
  ]);
}
export const SNAPSHOT =
  "id,scopeId,actor,format,sourceName,reference,observedAt,importedAt,status,accepted,excluded";
export type Snapshot = {
  id: string;
  scopeId: string;
  actor: string;
  format: string;
  sourceName: string;
  reference: string;
  observedAt: string;
  importedAt: string;
  status: string;
  accepted: number;
  excluded: number;
};
export function summary(s: Snapshot) {
  const { sourceName, reference, status, accepted, excluded, ...rest } = s;
  return {
    ...rest,
    source: { name: sourceName, reference },
    attribution: "imported/unverified",
    coverage: { status, accepted, excluded },
  };
}
export function sarif(
  s: Snapshot,
  rows: {
    producer: string;
    sourceRuleId: string | null;
    location: string;
    severity: string;
    fingerprint: string;
    parameter: string | null;
    uncertain: boolean | number;
  }[],
) {
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      ...new Set(rows.length ? rows.map((f) => f.producer) : [s.sourceName]),
    ].map((name) => ({
      tool: { driver: { name } },
      automationDetails: { id: s.id + "/" },
      properties: {
        exportScope: "full snapshot",
        coverage: summary(s).coverage,
        source: s.sourceName,
        reference: s.reference,
        observedAt: s.observedAt,
      },
      results: rows
        .filter((f) => f.producer === name)
        .map((f) => ({
          ...(f.sourceRuleId ? { ruleId: f.sourceRuleId } : {}),
          message: {
            text: "Imported observation; not independently verified.",
          },
          level: f.severity,
          locations: [
            { physicalLocation: { artifactLocation: { uri: f.location } } },
          ],
          properties: {
            "aegis/uncertain": Boolean(f.uncertain),
            ...(f.parameter ? { "aegis/parameter": f.parameter } : {}),
          },
          partialFingerprints: { "aegis/v1": f.fingerprint },
        })),
    })),
  };
}
