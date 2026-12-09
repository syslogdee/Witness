#!/bin/sh
# Runs once on first container init: create the roles the schema expects, apply the schema.
set -e
psql -v ON_ERROR_STOP=1 -U witness -d witness <<'SQL'
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='syslog_admin') THEN CREATE ROLE syslog_admin NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='syslog_writer') THEN CREATE ROLE syslog_writer NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='syslog_reader') THEN CREATE ROLE syslog_reader NOLOGIN; END IF;
END $$;
GRANT syslog_admin TO witness;
GRANT ALL ON DATABASE witness TO syslog_admin;
ALTER DATABASE witness OWNER TO syslog_admin;
SQL
psql -v ON_ERROR_STOP=1 -U witness -d witness -f /schema/001_schema.sql
echo "[init] witness schema applied"
