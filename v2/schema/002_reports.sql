-- Syslog server v2: schema version 2 (reports). PostgreSQL 14 or newer.
-- Run as the superuser, connected to the syslog database, after 001_schema.sql:
--     psql -U postgres -d syslog -f 002_reports.sql
-- Safe to re-run. Adds only new tables; nothing existing changes.

\set ON_ERROR_STOP on
BEGIN;
SET ROLE syslog_admin;
SET search_path = syslog, pg_catalog;

-- One row per report run. (job, period_start) is unique, so the scheduler can see
-- exactly which periods are done and catch up on any it missed.
CREATE TABLE IF NOT EXISTS report_runs (
    id            bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    job           text        NOT NULL,
    period_start  timestamptz NOT NULL,
    period_end    timestamptz NOT NULL,
    started_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz,
    status        text        NOT NULL DEFAULT 'running'
                  CHECK (status IN ('running', 'done', 'failed')),
    attempts      integer     NOT NULL DEFAULT 1,
    files         jsonb,
    report_sha256 text,
    emailed       boolean     NOT NULL DEFAULT false,
    error         text,
    UNIQUE (job, period_start)
);

-- Weekly counts per watchlist rule and host: the history that "unusual for this host"
-- is judged against. Written once per weekly packet.
CREATE TABLE IF NOT EXISTS watch_counts (
    week_start  date   NOT NULL,
    rule_id     text   NOT NULL,
    host        text   NOT NULL,
    count       bigint NOT NULL,
    PRIMARY KEY (week_start, rule_id, host)
);

-- The reports read message text by event ID and by time; this index serves the
-- Windows rules (event_id) without scanning whole partitions.
CREATE INDEX IF NOT EXISTS messages_time_event ON messages (received_at, event_id) WHERE event_id IS NOT NULL;

GRANT SELECT, INSERT, UPDATE ON report_runs TO syslog_writer;
GRANT SELECT, INSERT, UPDATE ON watch_counts TO syslog_writer;
GRANT SELECT ON report_runs, watch_counts TO syslog_reader;

INSERT INTO schema_version (version, description)
VALUES (2, 'reports: report_runs, watch_counts')
ON CONFLICT (version) DO NOTHING;

RESET ROLE;
COMMIT;
