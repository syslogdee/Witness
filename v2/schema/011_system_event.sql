-- 011: system events (administrative/audit notices) kept OUT of the ingested-message stream.
-- Rule/administrative changes must not be injected into syslog.messages: that table feeds the
-- hash-chained ingest_batches and would be flagged by verify_integrity. Instead they are recorded
-- here, in their own append-only log, which the UI can show as a "System log".

CREATE TABLE IF NOT EXISTS syslog.system_event (
    id          bigserial   PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    severity    smallint    NOT NULL DEFAULT 6,   -- syslog severity scale (6 = Informational)
    source      text        NOT NULL DEFAULT 'witness',
    category    text        NOT NULL,             -- e.g. rule, user, auth, service
    action      text        NOT NULL,             -- e.g. created, updated, deleted, login_failed
    actor       text        NOT NULL DEFAULT 'system',
    subject     text,                             -- the object acted on (e.g. rule id)
    detail      jsonb       NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS system_event_time_idx ON syslog.system_event (occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS system_event_cat_idx  ON syslog.system_event (category, occurred_at DESC);

GRANT SELECT, INSERT ON syslog.system_event TO syslog_admin;
GRANT SELECT ON syslog.system_event TO syslog_reader;
GRANT USAGE, SELECT ON SEQUENCE syslog.system_event_id_seq TO syslog_admin;

-- Route rule changes to the system log instead of only the raw audit ledger.
CREATE OR REPLACE FUNCTION syslog.routing_rule_audit() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    typ    text;
    act    text;
    d      text;
    who    text;
    sev    smallint;
BEGIN
    who := coalesce(nullif(current_setting('witness.actor', true), ''), session_user);
    IF TG_OP = 'INSERT' THEN
        typ := 'rule.created'; act := 'created';
        d := json_build_object('rule', row_to_json(NEW))::text;
        sev := 6;
    ELSIF TG_OP = 'UPDATE' THEN
        typ := 'rule.updated'; act := 'updated';
        d := json_build_object('before', row_to_json(OLD), 'after', row_to_json(NEW))::text;
        sev := 6;
    ELSE
        typ := 'rule.deleted'; act := 'deleted';
        d := json_build_object('rule', row_to_json(OLD))::text;
        sev := 4;  -- deleting a rule is a warning-level admin event
    END IF;

    -- tamper-evident ledger (unchanged semantics)
    INSERT INTO syslog.audit_log (actor, event_type, detail) VALUES (who, typ, d);

    -- operator-facing system log
    INSERT INTO syslog.system_event (severity, category, action, actor, subject, detail)
    VALUES (sev, 'rule', act, who, coalesce(NEW.id, OLD.id), d::jsonb);

    RETURN coalesce(NEW, OLD);
END $$;

DO $$
BEGIN
    IF to_regclass('syslog.schema_meta') IS NOT NULL THEN
        INSERT INTO syslog.schema_meta (key, value) VALUES ('schemaVersion', '11')
          ON CONFLICT (key) DO UPDATE SET value = excluded.value;
    END IF;
END $$;

-- The Witness service account records system events (the web console runs under it).
GRANT SELECT, INSERT ON syslog.system_event TO syslog_writer;
GRANT USAGE, SELECT ON SEQUENCE syslog.system_event_id_seq TO syslog_writer;

INSERT INTO syslog.schema_version (version, description)
VALUES (11, 'System events: system_event')
ON CONFLICT (version) DO NOTHING;
