-- Syslog core v2: roles and database.
-- Run ONCE as the PostgreSQL superuser (postgres), from psql:
--     psql -U postgres -f 000_roles_and_database.sql
-- Then set passwords (psql):  \password syslog_writer   and   \password syslog_reader
--
-- syslog_admin  : owns the schema and runs maintenance (no login)
-- syslog_writer : the collector service (insert + partition upkeep, never update/delete)
-- syslog_reader : GUI, web console, reports (read only)

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'syslog_admin') THEN
    CREATE ROLE syslog_admin NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'syslog_writer') THEN
    CREATE ROLE syslog_writer LOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'syslog_reader') THEN
    CREATE ROLE syslog_reader LOGIN;
  END IF;
END $$;

SELECT 'CREATE DATABASE syslog OWNER syslog_admin ENCODING ''UTF8'' TEMPLATE template0'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'syslog')
\gexec

REVOKE ALL ON DATABASE syslog FROM PUBLIC;
GRANT CONNECT ON DATABASE syslog TO syslog_writer, syslog_reader;
