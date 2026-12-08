-- Witness: schema version 4 (review sign-off). PostgreSQL 14 or newer.
-- Run as the superuser, connected to the syslog database (SyslogServer.exe upgrade does it):
--     psql -U postgres -d syslog -f 004_review.sql
-- Safe to re-run. Adds one table; nothing existing changes.
--
-- report_reviews (NIST AU-6): who reviewed which weekly packet, when, and the SHA-256 of the
-- packet they reviewed. Witness may add rows but never change or remove them; each sign-off is
-- also written to the hash-chained audit_log.

\set ON_ERROR_STOP on
BEGIN;
SET ROLE syslog_admin;
SET search_path = syslog, pg_catalog;

CREATE TABLE IF NOT EXISTS report_reviews (
    id            bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    job           text        NOT NULL DEFAULT 'weekly',
    period_start  date        NOT NULL,
    reviewed_at   timestamptz NOT NULL DEFAULT now(),
    reviewed_by   text        NOT NULL CHECK (length(trim(reviewed_by)) > 0),
    note          text        NOT NULL DEFAULT '',
    report_sha256 text,
    actor         text        NOT NULL DEFAULT session_user
);
CREATE INDEX IF NOT EXISTS report_reviews_period ON report_reviews (job, period_start);

GRANT SELECT, INSERT ON report_reviews TO syslog_writer;
GRANT SELECT ON report_reviews TO syslog_reader;

INSERT INTO schema_version (version, description)
VALUES (4, 'Review sign-off: report_reviews')
ON CONFLICT (version) DO NOTHING;

RESET ROLE;
COMMIT;
