// V13 V18: rehearse contained reads and SQLite backup/restore, never remote.
import assert from "node:assert/strict";
import { DatabaseSync, backup } from "node:sqlite";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const dir = mkdtempSync(join(tmpdir(), "aegis-restore-"));
try {
  const db = new DatabaseSync(join(dir, "legacy.db"));
  const files = readdirSync("migrations")
    .filter((n) => n.endsWith(".sql"))
    .sort();
  for (const f of files.slice(0, 4))
    db.exec(readFileSync("migrations/" + f, "utf8"));
  db.exec(
    "INSERT INTO scans(id,target,phase,status,created_at,updated_at) VALUES('sample','withheld','explore','completed','2026-01-01','2026-01-01')",
  );
  await backup(db, join(dir, "backup.db"));
  const history =
    "SELECT id,phase,status,created_at FROM scans ORDER BY id LIMIT 50";
  const rows = db.prepare(history).all();
  assert.deepEqual(files.slice(4, 6), ["0005_inventory.sql", "0006_blue.sql"]);
  db.exec(readFileSync("migrations/" + files[4], "utf8"));
  db.exec(`
    INSERT INTO scopes VALUES('root','example.com','operator','2026-01-01');
    INSERT INTO snapshots VALUES('inventory','root','operator','key','hash',
      'aegis-observations-v1','fixture','ref','2026-01-01','2026-01-01','2026-04-01',1,0,'complete');
    INSERT INTO observations VALUES('inventory',0,'asset','hostname','example.com');
    INSERT INTO snapshots VALUES('report','root','operator','second','hash',
      'sarif-2.1.0','fixture','ref','2026-01-01','2026-01-01','2026-04-01',1,0,'complete');
    INSERT INTO imported_findings VALUES('report',0,'fp','fixture','rule','https://example.com/',NULL,'note',0);
  `);
  const inventory = `SELECT s.id,s.scopeId,s.format,s.status,o.host,f.sourceRuleId FROM snapshots s
    LEFT JOIN observations o ON o.snapshotId=s.id LEFT JOIN imported_findings f ON f.snapshotId=s.id
    WHERE s.scopeId='root' AND s.expiresAt>'2026-01-02' ORDER BY s.id LIMIT 50`;
  const snapshots = db.prepare(inventory).all();
  assert.equal(snapshots.length, 2);
  assert.deepEqual(db.prepare(history).all(), rows);
  await backup(db, join(dir, "schema5.db"));

  for (const f of files.slice(5))
    db.exec(readFileSync("migrations/" + f, "utf8"));
  db.exec(`
    INSERT INTO blue_grants(id,scopeId,kind,actor,at,expiresAt,inventoryId,reportId,mappings)
      VALUES('review','root','blue','operator','2026-01-01T00:00:00.123Z','2026-04-01','inventory','report','[]');
    INSERT INTO blue_changes VALUES('review',0,1,'in-progress','inert-ref','operator','2026-01-02');
    UPDATE blue_grants SET revokedAt='2026-01-03',revokedBy='reviewer' WHERE id='review';
    INSERT INTO blue_grants(id,scopeId,kind,actor,at,expiresAt)
      VALUES('registry','root','rdap','operator','2026-01-02','2026-04-01');
    INSERT INTO rdap_checks(scopeId,day,grantId,at,expiresAt)
      VALUES('root','2026-01-02','registry','2026-01-02','2026-04-01');
    UPDATE rdap_checks SET outcome='unavailable';
    UPDATE blue_grants SET revokedAt='2026-01-03',revokedBy='reviewer' WHERE id='registry';
  `);
  const events = db.prepare("SELECT * FROM blue_audit ORDER BY id");
  const audit = events.all();
  assert.deepEqual(
    audit.map((r) => [r.action, r.actor, r.status]),
    [
      ["blue-approved", "operator", null],
      ["remediation", "operator", "in-progress"],
      ["blue-revoked", "reviewer", null],
      ["rdap-approved", "operator", null],
      ["rdap-check", "scheduled", "pending"],
      ["rdap-check", "scheduled", "unavailable"],
      ["rdap-revoked", "reviewer", null],
    ],
  );
  assert.equal(audit[0].expiresAt, "2026-06-30T00:00:00.123Z");
  assert.equal(
    Date.parse(audit[5].expiresAt) - Date.parse(audit[5].at),
    180 * 86400000,
  );
  assert.equal(audit[1].ordinal, 0);
  assert.ok(!JSON.stringify(audit).includes("inert-ref"));
  const sameDay = () => db.exec(`INSERT INTO rdap_checks(scopeId,day,grantId,at,expiresAt)
    VALUES('root','2026-01-02','replacement','2026-01-02','2026-04-01')`);
  assert.throws(sameDay, /UNIQUE/);
  db.exec("UPDATE blue_grants SET revokedAt='2026-01-04' WHERE id='registry'");
  assert.deepEqual(events.all(), audit);
  assert.throws(
    () => db.exec("UPDATE blue_changes SET state='verified'"),
    /immutable remediation/,
  );
  assert.deepEqual(events.all(), audit);
  db.exec(`CREATE TRIGGER audit_fault BEFORE INSERT ON blue_audit
           BEGIN SELECT RAISE(ABORT,'audit fault'); END;`);
  assert.throws(
    () => db.exec(`INSERT INTO blue_grants(id,scopeId,kind,actor,at,expiresAt)
      VALUES('fault','root','rdap','operator','2026-01-04','2026-04-01')`),
    /audit fault/,
  );
  assert.equal(
    db.prepare("SELECT id FROM blue_grants WHERE id='fault'").get(),
    undefined,
  );
  db.exec("DROP TRIGGER audit_fault; DELETE FROM blue_grants;");
  assert.equal(db.prepare("SELECT 1 FROM blue_changes").get(), undefined);
  assert.equal(
    db.prepare("SELECT grantId FROM rdap_checks").get().grantId,
    "registry",
  );
  assert.deepEqual(events.all(), audit);
  db.exec(`
    INSERT INTO blue_grants(id,scopeId,kind,actor,at,expiresAt,inventoryId,reportId,mappings)
      VALUES('bulk','root','blue','operator','2026-01-01','2026-04-01','inventory','report','[]');
    WITH RECURSIVE versions(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM versions WHERE n<120)
      INSERT INTO blue_changes(grantId,ordinal,version,state,evidenceRef,actor,at)
      SELECT 'bulk',0,n,'open','ref','operator','2026-01-01' FROM versions;
  `);
  const drainChanges = db.prepare(`DELETE FROM blue_changes WHERE rowid IN (
    SELECT c.rowid FROM blue_changes c JOIN blue_grants g ON g.id=c.grantId
    WHERE g.expiresAt<=? ORDER BY g.expiresAt,g.id,c.ordinal,c.version LIMIT 50
  )`);
  const drainGrants = db.prepare(`DELETE FROM blue_grants WHERE id IN (
    SELECT id FROM blue_grants WHERE expiresAt<=?
    AND NOT EXISTS (SELECT 1 FROM blue_changes WHERE grantId=blue_grants.id)
    ORDER BY expiresAt,id LIMIT 50
  )`);
  const changeCount = db.prepare("SELECT count(*) AS n FROM blue_changes");
  for (const expected of [70, 20, 0]) {
    db.exec("BEGIN");
    drainChanges.run("2026-05-01");
    drainGrants.run("2026-05-01");
    db.exec("COMMIT");
    assert.equal(changeCount.get().n, expected);
    assert.equal(
      !!db.prepare("SELECT id FROM blue_grants WHERE id='bulk'").get(),
      expected > 0,
    );
  }
  assert.deepEqual(db.prepare(history).all(), rows);
  assert.deepEqual(db.prepare(inventory).all(), snapshots);
  const previous = new DatabaseSync(join(dir, "schema5.db"));
  assert.deepEqual(previous.prepare(history).all(), rows);
  assert.deepEqual(previous.prepare(inventory).all(), snapshots);
  assert.equal(
    previous.prepare("SELECT name FROM sqlite_master WHERE name='blue_grants'").get(),
    undefined,
  );
  previous.close();
  console.log(
    "V18: schema 6 audit verified; schema 5 reads preserved and backup restored",
  );
  const restored = new DatabaseSync(join(dir, "backup.db"));
  assert.deepEqual(restored.prepare(history).all(), rows);
  assert.equal(
    restored
      .prepare("SELECT count(*) AS n FROM sqlite_master WHERE name='snapshots'")
      .get().n,
    0,
  );
  db.close();
  restored.close();
  console.log("V13: legacy rows preserved; verified restored backup");
} finally {
  rmSync(dir, { recursive: true, force: true });
}
