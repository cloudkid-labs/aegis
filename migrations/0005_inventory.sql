-- Additive: no legacy tables, R2 objects or DO state are changed.
CREATE TABLE scopes (id TEXT PRIMARY KEY, domain TEXT NOT NULL UNIQUE, actor TEXT NOT NULL, createdAt TEXT NOT NULL);
CREATE TABLE snapshots (
 id TEXT PRIMARY KEY, scopeId TEXT NOT NULL REFERENCES scopes(id), actor TEXT NOT NULL,
 keyHash TEXT NOT NULL, bodyHash TEXT NOT NULL, format TEXT NOT NULL, sourceName TEXT NOT NULL,
 reference TEXT NOT NULL, observedAt TEXT NOT NULL, importedAt TEXT NOT NULL, expiresAt TEXT NOT NULL,
 accepted INTEGER NOT NULL, excluded INTEGER NOT NULL, status TEXT NOT NULL,
 UNIQUE(scopeId,actor,keyHash)
);
CREATE INDEX snapshot_scope ON snapshots(scopeId,id);
CREATE INDEX snapshot_time ON snapshots(importedAt,actor);
CREATE INDEX snapshot_expiry ON snapshots(expiresAt,id);
CREATE TRIGGER snapshot_quota BEFORE INSERT ON snapshots WHEN
 (SELECT count(*) FROM snapshots WHERE importedAt>strftime('%Y-%m-%dT%H:%M:%fZ',NEW.importedAt,'-1 hour'))>=50 OR
 (SELECT count(*) FROM snapshots WHERE actor=NEW.actor AND importedAt>strftime('%Y-%m-%dT%H:%M:%fZ',NEW.importedAt,'-1 hour'))>=10
BEGIN SELECT RAISE(ABORT,'import quota'); END;
CREATE TABLE observations (snapshotId TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE, ordinal INTEGER NOT NULL, assetId TEXT NOT NULL, kind TEXT NOT NULL, host TEXT NOT NULL, PRIMARY KEY(snapshotId,ordinal));
CREATE INDEX observation_asset ON observations(snapshotId,assetId);
CREATE TABLE imported_findings (snapshotId TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE, ordinal INTEGER NOT NULL, fingerprint TEXT NOT NULL, producer TEXT NOT NULL, sourceRuleId TEXT, location TEXT NOT NULL, parameter TEXT, severity TEXT NOT NULL, uncertain INTEGER NOT NULL, PRIMARY KEY(snapshotId,ordinal));
CREATE INDEX finding_identity ON imported_findings(fingerprint,snapshotId);
CREATE TABLE inventory_events (id INTEGER PRIMARY KEY, scopeId TEXT NOT NULL, snapshotId TEXT, actor TEXT NOT NULL, action TEXT NOT NULL, fingerprint TEXT, previous TEXT, reviewState TEXT, version INTEGER, at TEXT NOT NULL, expiresAt TEXT NOT NULL);
CREATE INDEX review_history ON inventory_events(scopeId,fingerprint,version DESC);
CREATE INDEX event_expiry ON inventory_events(expiresAt,id);
CREATE UNIQUE INDEX review_version ON inventory_events(scopeId,fingerprint,version) WHERE action='review';
