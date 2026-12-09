-- 010: database-backed routing rules (replaces routes.json) with change audit.
-- Rules live in syslog.routing_rule; every change is written to the existing append-only,
-- hash-chained syslog.audit_log (event_type = 'rule.*'). Optimistic concurrency via version.

CREATE TABLE IF NOT EXISTS syslog.routing_rule (
    id          text        PRIMARY KEY,
    name        text        NOT NULL,
    enabled     boolean     NOT NULL DEFAULT true,
    rank        integer     NOT NULL DEFAULT 0,
    conditions  jsonb       NOT NULL DEFAULT '[]'::jsonb,
    actions     jsonb       NOT NULL DEFAULT '[]'::jsonb,
    flood       jsonb,
    version     bigint      NOT NULL DEFAULT 1,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    updated_by  text        NOT NULL DEFAULT session_user
);

CREATE INDEX IF NOT EXISTS routing_rule_rank_idx ON syslog.routing_rule (rank, id);

GRANT SELECT, INSERT, UPDATE, DELETE ON syslog.routing_rule TO syslog_admin;
GRANT SELECT ON syslog.routing_rule TO syslog_reader;

-- Every rule change is appended to the tamper-evident audit log. detail carries a JSON
-- snapshot (before/after) so an auditor can reconstruct exactly what changed.
CREATE OR REPLACE FUNCTION syslog.routing_rule_audit() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    typ text;
    d   text;
BEGIN
    IF TG_OP = 'INSERT' THEN
        typ := 'rule.created';
        d := json_build_object('id', NEW.id, 'rule', row_to_json(NEW))::text;
    ELSIF TG_OP = 'UPDATE' THEN
        typ := 'rule.updated';
        d := json_build_object('id', NEW.id, 'before', row_to_json(OLD), 'after', row_to_json(NEW))::text;
    ELSE
        typ := 'rule.deleted';
        d := json_build_object('id', OLD.id, 'rule', row_to_json(OLD))::text;
    END IF;
    INSERT INTO syslog.audit_log (actor, event_type, detail)
    VALUES (coalesce(nullif(current_setting('witness.actor', true), ''), session_user), typ, d);
    RETURN coalesce(NEW, OLD);
END $$;

DROP TRIGGER IF EXISTS routing_rule_audit ON syslog.routing_rule;
CREATE TRIGGER routing_rule_audit AFTER INSERT OR UPDATE OR DELETE ON syslog.routing_rule
    FOR EACH ROW EXECUTE FUNCTION syslog.routing_rule_audit();

-- Record schema version where the meta table exists (older test DBs may not have it).
DO $$
BEGIN
    IF to_regclass('syslog.schema_meta') IS NOT NULL THEN
        INSERT INTO syslog.schema_meta (key, value) VALUES ('schemaVersion', '10')
          ON CONFLICT (key) DO UPDATE SET value = excluded.value;
    END IF;
END $$;

-- The Witness service account reads the rules (collector) and, when the web console runs
-- under it, edits them; every change is still written to audit_log.
GRANT SELECT, INSERT, UPDATE, DELETE ON syslog.routing_rule TO syslog_writer;

INSERT INTO syslog.schema_version (version, description)
VALUES (10, 'Routing rules in the database: routing_rule')
ON CONFLICT (version) DO NOTHING;
