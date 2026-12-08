-- Witness: schema version 3 (backups). PostgreSQL 15 or newer.
-- Run as the superuser, connected to the syslog database, after 002_reports.sql, giving the
-- backup folder (forward slashes are fine on Windows):
--     psql -U postgres -d syslog -v backup_dir=E:/WitnessBackup -f 003_backup.sql
-- then set the backup role's password:   \password syslog_backup
-- and RESTART PostgreSQL (archive_mode only changes at a restart).
-- Safe to re-run.
--
-- What it does:
--  * role syslog_backup: may take base backups (REPLICATION), nothing else;
--  * continuous WAL archiving with PostgreSQL's own basic_archive module into
--    <backup_dir>/wal: each 16 MB WAL segment is copied (atomically, fsynced, never overwritten)
--    as soon as it is full, and at least every 15 minutes, so a restore can reach within
--    15 minutes of a failure;
--  * table backup_runs: one row per base backup and per restore test, read by the health check;
--  * lets syslog_writer read server settings (data_directory, for the free-space check).

\set ON_ERROR_STOP on
\if :{?backup_dir}
\else
\echo 'Give the backup folder:  psql -U postgres -d syslog -v backup_dir=E:/WitnessBackup -f 003_backup.sql'
\quit
\endif
\set wal_dir :backup_dir '/wal'

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'syslog_backup') THEN
    CREATE ROLE syslog_backup LOGIN REPLICATION;
  END IF;
END $$;
ALTER ROLE syslog_backup LOGIN REPLICATION;
GRANT pg_read_all_settings TO syslog_writer;

BEGIN;
SET ROLE syslog_admin;
SET search_path = syslog, pg_catalog;

-- kind: 'base' (nightly base backup) or 'restore_test'.
CREATE TABLE IF NOT EXISTS backup_runs (
    id           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind         text        NOT NULL CHECK (kind IN ('base', 'restore_test')),
    name         text        NOT NULL,
    started_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz,
    status       text        NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'done', 'failed')),
    bytes        bigint,
    detail       jsonb       NOT NULL DEFAULT '{}'::jsonb,
    error        text
);
CREATE INDEX IF NOT EXISTS backup_runs_kind_time ON backup_runs (kind, started_at DESC);

GRANT SELECT, INSERT, UPDATE ON backup_runs TO syslog_writer;
GRANT SELECT ON backup_runs TO syslog_reader;

INSERT INTO schema_version (version, description)
VALUES (3, 'Backups: syslog_backup role, WAL archiving, backup_runs')
ON CONFLICT (version) DO NOTHING;

RESET ROLE;
COMMIT;

-- ALTER SYSTEM cannot run inside a transaction. Takes effect at the next restart.
ALTER SYSTEM SET wal_level = 'replica';
ALTER SYSTEM SET archive_mode = 'on';
ALTER SYSTEM SET archive_library = 'basic_archive';
LOAD 'basic_archive';   -- so that its setting is known to this session
ALTER SYSTEM SET basic_archive.archive_directory = :'wal_dir';
ALTER SYSTEM SET archive_timeout = '15min';

\echo ''
\echo 'Done. Now set the password (psql: \\password syslog_backup), then restart PostgreSQL.'
\echo 'The WAL folder must exist first: SyslogServer.exe backup setup creates it.'
