// V13: rehearse legacy read compatibility + SQLite backup/restore, never remote.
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
  for (const f of files.slice(4))
    db.exec(readFileSync("migrations/" + f, "utf8"));
  assert.deepEqual(db.prepare(history).all(), rows);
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
