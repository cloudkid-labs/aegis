-- Approval history belongs to a scope, not to a particular inventory row's lifetime.
CREATE TABLE blue_grants (
 id TEXT PRIMARY KEY NOT NULL, scopeId TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('blue','rdap')), actor TEXT NOT NULL,
 at TEXT NOT NULL, expiresAt TEXT NOT NULL, revokedAt TEXT, revokedBy TEXT,
 inventoryId TEXT, reportId TEXT, mappings TEXT,
 CHECK((kind='rdap' AND inventoryId IS NULL AND reportId IS NULL AND mappings IS NULL) OR
       (kind='blue' AND inventoryId IS NOT NULL AND reportId IS NOT NULL AND
        mappings IS NOT NULL AND json_valid(mappings) AND json_type(mappings)='array'))
);
CREATE INDEX blue_active ON blue_grants(kind,scopeId,expiresAt) WHERE revokedAt IS NULL;
CREATE INDEX blue_grant_expiry ON blue_grants(expiresAt,id);

CREATE TABLE blue_changes (
 grantId TEXT NOT NULL REFERENCES blue_grants(id) ON DELETE CASCADE,
 ordinal INTEGER NOT NULL, version INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('open','in-progress','mitigated','verified')),
 evidenceRef TEXT NOT NULL, actor TEXT NOT NULL, at TEXT NOT NULL,
 PRIMARY KEY(grantId,ordinal,version)
);
CREATE TRIGGER blue_change_immutable BEFORE UPDATE ON blue_changes
BEGIN SELECT RAISE(ABORT,'immutable remediation'); END;

-- A reservation survives replacement or purge of the approving grant.
CREATE TABLE rdap_checks (
 scopeId TEXT NOT NULL, day TEXT NOT NULL, grantId TEXT NOT NULL, at TEXT NOT NULL,
 outcome TEXT NOT NULL DEFAULT 'pending' CHECK(outcome IN ('pending','ok','partial','unavailable','revoked')),
 registeredAt TEXT, registrationExpiresAt TEXT, expiresAt TEXT NOT NULL,
 PRIMARY KEY(scopeId,day)
);
CREATE INDEX rdap_expiry ON rdap_checks(expiresAt);
CREATE INDEX rdap_history ON rdap_checks(scopeId,grantId,day);

-- No evidence foreign keys: an audit event outlives its source.
CREATE TABLE blue_audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT, scopeId TEXT NOT NULL, grantId TEXT NOT NULL,
 actor TEXT NOT NULL, action TEXT NOT NULL, at TEXT NOT NULL, ordinal INTEGER,
 status TEXT, expiresAt TEXT NOT NULL
);
CREATE INDEX blue_audit_expiry ON blue_audit(expiresAt,id);
CREATE INDEX blue_audit_scope ON blue_audit(scopeId,id);

CREATE TRIGGER blue_approved AFTER INSERT ON blue_grants
BEGIN
 INSERT INTO blue_audit(scopeId,grantId,actor,action,at,expiresAt)
 VALUES(NEW.scopeId,NEW.id,NEW.actor,NEW.kind||'-approved',NEW.at,
        strftime('%Y-%m-%dT%H:%M:%fZ',NEW.at,'+180 days'));
END;
CREATE TRIGGER blue_revoked AFTER UPDATE OF revokedAt ON blue_grants
WHEN OLD.revokedAt IS NULL AND NEW.revokedAt IS NOT NULL
BEGIN
 INSERT INTO blue_audit(scopeId,grantId,actor,action,at,expiresAt)
 VALUES(NEW.scopeId,NEW.id,NEW.revokedBy,NEW.kind||'-revoked',NEW.revokedAt,
        strftime('%Y-%m-%dT%H:%M:%fZ',NEW.revokedAt,'+180 days'));
END;
CREATE TRIGGER blue_remediation AFTER INSERT ON blue_changes
BEGIN
 INSERT INTO blue_audit(scopeId,grantId,actor,action,at,ordinal,status,expiresAt)
 VALUES((SELECT scopeId FROM blue_grants WHERE id=NEW.grantId),NEW.grantId,
        NEW.actor,'remediation',NEW.at,NEW.ordinal,NEW.state,
        strftime('%Y-%m-%dT%H:%M:%fZ',NEW.at,'+180 days'));
END;
CREATE TRIGGER rdap_reserved AFTER INSERT ON rdap_checks
BEGIN
 INSERT INTO blue_audit(scopeId,grantId,actor,action,at,status,expiresAt)
 VALUES(NEW.scopeId,NEW.grantId,'scheduled','rdap-check',NEW.at,NEW.outcome,
        strftime('%Y-%m-%dT%H:%M:%fZ',NEW.at,'+180 days'));
END;
CREATE TRIGGER rdap_outcome AFTER UPDATE OF outcome ON rdap_checks
WHEN OLD.outcome<>NEW.outcome AND NEW.outcome<>'pending'
BEGIN
 INSERT INTO blue_audit(scopeId,grantId,actor,action,at,status,expiresAt)
 VALUES(NEW.scopeId,NEW.grantId,'scheduled','rdap-check',
        strftime('%Y-%m-%dT%H:%M:%fZ','now'),NEW.outcome,
        strftime('%Y-%m-%dT%H:%M:%fZ','now','+180 days'));
END;
