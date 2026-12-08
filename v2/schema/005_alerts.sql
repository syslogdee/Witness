-- Witness: schema version 5 (real-time alerts). PostgreSQL 14 or newer.
-- Run as the superuser, connected to the syslog database (SyslogServer.exe upgrade does it):
--     psql -U postgres -d syslog -f 005_alerts.sql
-- Safe to re-run. Adds one table; nothing existing changes.
--
-- alerts: one row per incident raised by the live alert engine (a repeat within the dedup
-- window updates count and last_at instead of raising a new one), with whether and when it was
-- e-mailed and, later, who acknowledged it. Witness may add and update rows but never delete them.

\set ON_ERROR_STOP on
BEGIN;
SET ROLE syslog_admin;
SET search_path = syslog, pg_catalog;

CREATE TABLE IF NOT EXISTS alerts (
    id               bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    raised_at        timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    rule_id          text        NOT NULL,
    title            text        NOT NULL,
    severity         text        NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
    host             text,
    account          text,
    source           text,
    first_at         timestamptz NOT NULL,
    last_at          timestamptz NOT NULL,
    count            bigint      NOT NULL DEFAULT 1,
    detail           text        NOT NULL DEFAULT '',
    example          text,
    nist             text        NOT NULL DEFAULT '',
    first_message_id bigint,
    emailed_at       timestamptz,
    email_error      text,
    acknowledged_at  timestamptz,
    acknowledged_by  text,
    ack_note         text
);
CREATE INDEX IF NOT EXISTS alerts_raised ON alerts (raised_at DESC);
CREATE INDEX IF NOT EXISTS alerts_open ON alerts (raised_at DESC) WHERE acknowledged_at IS NULL;

GRANT SELECT, INSERT, UPDATE ON alerts TO syslog_writer;
GRANT SELECT ON alerts TO syslog_reader;

INSERT INTO schema_version (version, description)
VALUES (5, 'Real-time alerts: alerts')
ON CONFLICT (version) DO NOTHING;

RESET ROLE;
COMMIT;
