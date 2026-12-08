-- Syslog core v2: schema version 1.  PostgreSQL 14 or newer.
-- Run as the superuser, connected to the syslog database:
--     psql -U postgres -d syslog -f 001_schema.sql
-- Objects are created owned by syslog_admin. Safe to re-run.

\set ON_ERROR_STOP on
BEGIN;
SET ROLE syslog_admin;

CREATE SCHEMA IF NOT EXISTS syslog AUTHORIZATION syslog_admin;
SET search_path = syslog, pg_catalog;

CREATE TABLE IF NOT EXISTS schema_version (
    version     integer PRIMARY KEY,
    applied_at  timestamptz NOT NULL DEFAULT now(),
    description text NOT NULL
);

-- ── Messages: one row per received syslog message, partitioned by month ──
-- Every message keeps its original bytes in raw. received_at is the
-- server's clock (UTC); source_ts is whatever the sender claimed.
CREATE SEQUENCE IF NOT EXISTS messages_id_seq AS bigint;
CREATE SEQUENCE IF NOT EXISTS ingest_batch_seq AS bigint;

CREATE TABLE IF NOT EXISTS messages (
    id              bigint      NOT NULL DEFAULT nextval('syslog.messages_id_seq'),
    received_at     timestamptz NOT NULL,
    batch_id        bigint      NOT NULL,
    source_ip       inet,
    hostname        text,
    source_ts       timestamptz,
    facility        smallint,
    severity        smallint,
    app_name        text,
    proc_id         text,
    msg_id          text,
    event_id        integer,
    message         text,
    structured_data jsonb,
    raw             bytea       NOT NULL,
    PRIMARY KEY (received_at, id)
) PARTITION BY RANGE (received_at);

CREATE INDEX IF NOT EXISTS messages_host_time  ON messages (hostname, received_at);
CREATE INDEX IF NOT EXISTS messages_ip_time    ON messages (source_ip, received_at);
CREATE INDEX IF NOT EXISTS messages_sev_time   ON messages (severity, received_at);
CREATE INDEX IF NOT EXISTS messages_event_time ON messages (event_id, received_at) WHERE event_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS messages_text       ON messages USING gin (to_tsvector('simple', coalesce(message, '')));

-- Catches any row whose month has no partition yet, so nothing is ever
-- rejected. The service alerts when this holds rows.
CREATE TABLE IF NOT EXISTS messages_default PARTITION OF messages DEFAULT;

-- ── Login attempts and security events (derived from messages) ──
CREATE SEQUENCE IF NOT EXISTS login_attempts_id_seq AS bigint;
CREATE TABLE IF NOT EXISTS login_attempts (
    id          bigint      NOT NULL DEFAULT nextval('syslog.login_attempts_id_seq'),
    received_at timestamptz NOT NULL,
    event_ts    timestamptz,
    message_id  bigint,
    hostname    text,
    source_ip   text,
    username    text,
    success     boolean     NOT NULL,
    method      text,
    raw_message text,
    PRIMARY KEY (received_at, id)
) PARTITION BY RANGE (received_at);
CREATE INDEX IF NOT EXISTS login_success_time ON login_attempts (success, received_at);
CREATE INDEX IF NOT EXISTS login_user_time    ON login_attempts (username, received_at);
CREATE INDEX IF NOT EXISTS login_ip_time      ON login_attempts (source_ip, received_at);
CREATE TABLE IF NOT EXISTS login_attempts_default PARTITION OF login_attempts DEFAULT;

CREATE SEQUENCE IF NOT EXISTS security_events_id_seq AS bigint;
CREATE TABLE IF NOT EXISTS security_events (
    id          bigint      NOT NULL DEFAULT nextval('syslog.security_events_id_seq'),
    received_at timestamptz NOT NULL,
    event_ts    timestamptz,
    message_id  bigint,
    hostname    text,
    event_type  text        NOT NULL,
    severity    smallint,
    details     text,
    source_ip   text,
    username    text,
    PRIMARY KEY (received_at, id)
) PARTITION BY RANGE (received_at);
CREATE INDEX IF NOT EXISTS secevt_type_time ON security_events (event_type, received_at);
CREATE INDEX IF NOT EXISTS secevt_host_time ON security_events (hostname, received_at);
CREATE TABLE IF NOT EXISTS security_events_default PARTITION OF security_events DEFAULT;

-- ── Integrity (AU-9): one row per written batch, hash-chained ──
-- content_sha256 is computed by the database from the rows as stored;
-- chain_sha256 links each batch to the one before it.
CREATE TABLE IF NOT EXISTS ingest_batches (
    batch_id        bigint      PRIMARY KEY,
    chain_seq       bigint      NOT NULL UNIQUE,
    written_at      timestamptz NOT NULL DEFAULT now(),
    first_received  timestamptz NOT NULL,
    last_received   timestamptz NOT NULL,
    row_count       integer     NOT NULL,
    content_sha256  bytea       NOT NULL,
    prev_chain      bytea,
    chain_sha256    bytea       NOT NULL,
    replayed        boolean     NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS ingest_batches_received ON ingest_batches (first_received);

-- Canonical digest of one message: UTC receive time, sender address, raw bytes.
CREATE OR REPLACE FUNCTION row_digest(p_received timestamptz, p_ip inet, p_raw bytea)
RETURNS bytea LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT sha256(convert_to(
               to_char(p_received AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US')
               || '|' || coalesce(host(p_ip), '') || '|', 'UTF8') || p_raw)
$$;

CREATE OR REPLACE FUNCTION batch_link(p_prev bytea, p_content bytea, p_count integer,
                                      p_first timestamptz, p_last timestamptz)
RETURNS bytea LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT sha256(coalesce(p_prev, ''::bytea) || p_content || convert_to(
               p_count::text
               || '|' || to_char(p_first AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US')
               || '|' || to_char(p_last  AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'), 'UTF8'))
$$;

CREATE OR REPLACE FUNCTION ingest_batches_chain() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    last_seq   bigint;
    last_chain bytea;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('syslog.ingest_batches'));
    SELECT chain_seq, chain_sha256 INTO last_seq, last_chain
      FROM syslog.ingest_batches ORDER BY chain_seq DESC LIMIT 1;
    NEW.chain_seq    := coalesce(last_seq, 0) + 1;
    NEW.prev_chain   := last_chain;
    NEW.chain_sha256 := syslog.batch_link(last_chain, NEW.content_sha256, NEW.row_count,
                                          NEW.first_received, NEW.last_received);
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS ingest_batches_chain ON ingest_batches;
CREATE TRIGGER ingest_batches_chain BEFORE INSERT ON ingest_batches
    FOR EACH ROW EXECUTE FUNCTION ingest_batches_chain();

-- ── Audit log (AU-12, AU-9): append-only, hash-chained, kept forever ──
CREATE TABLE IF NOT EXISTS audit_log (
    id           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    chain_seq    bigint      NOT NULL UNIQUE,
    logged_at    timestamptz NOT NULL DEFAULT now(),
    actor        text        NOT NULL DEFAULT session_user,
    event_type   text        NOT NULL,
    detail       text        NOT NULL DEFAULT '',
    prev_chain   bytea,
    chain_sha256 bytea       NOT NULL
);

CREATE OR REPLACE FUNCTION audit_link(p_prev bytea, p_at timestamptz, p_actor text,
                                      p_type text, p_detail text)
RETURNS bytea LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT sha256(coalesce(p_prev, ''::bytea) || convert_to(
               to_char(p_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US')
               || '|' || p_actor || '|' || p_type || '|' || p_detail, 'UTF8'))
$$;

CREATE OR REPLACE FUNCTION audit_log_chain() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    last_seq   bigint;
    last_chain bytea;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('syslog.audit_log'));
    SELECT chain_seq, chain_sha256 INTO last_seq, last_chain
      FROM syslog.audit_log ORDER BY chain_seq DESC LIMIT 1;
    NEW.logged_at    := clock_timestamp();
    NEW.chain_seq    := coalesce(last_seq, 0) + 1;
    NEW.prev_chain   := last_chain;
    NEW.chain_sha256 := syslog.audit_link(last_chain, NEW.logged_at, NEW.actor,
                                          NEW.event_type, NEW.detail);
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION audit_log_readonly() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'syslog.audit_log is append-only (% refused)', TG_OP;
END $$;

DROP TRIGGER IF EXISTS audit_log_chain ON audit_log;
CREATE TRIGGER audit_log_chain BEFORE INSERT ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_chain();
DROP TRIGGER IF EXISTS audit_log_no_change ON audit_log;
CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_readonly();
DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log;
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_readonly();

-- ── Partition upkeep ──
-- Monthly partitions are named <table>_YYYYMM and cover UTC calendar months.
CREATE OR REPLACE FUNCTION ensure_month_partitions(p_from date, p_to date)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER
SET search_path = syslog, pg_catalog AS $$
DECLARE
    tbl     text;
    m       date;
    lo      timestamptz;
    hi      timestamptz;
    part    text;
    created integer := 0;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['messages', 'login_attempts', 'security_events'] LOOP
        m := date_trunc('month', p_from)::date;
        WHILE m <= p_to LOOP
            part := tbl || '_' || to_char(m, 'YYYYMM');
            IF to_regclass('syslog.' || part) IS NULL THEN
                lo := (m::timestamp) AT TIME ZONE 'UTC';
                hi := ((m + interval '1 month')::timestamp) AT TIME ZONE 'UTC';
                EXECUTE format('CREATE TABLE syslog.%I PARTITION OF syslog.%I FOR VALUES FROM (%L) TO (%L)',
                               part, tbl, lo, hi);
                INSERT INTO audit_log (event_type, detail)
                     VALUES ('partition_created', part);
                created := created + 1;
            END IF;
            m := (m + interval '1 month')::date;
        END LOOP;
    END LOOP;
    RETURN created;
END $$;

-- Current month plus the next p_ahead months.
CREATE OR REPLACE FUNCTION ensure_upcoming_partitions(p_ahead integer DEFAULT 3)
RETURNS integer LANGUAGE sql SECURITY DEFINER
SET search_path = syslog, pg_catalog AS $$
    SELECT syslog.ensure_month_partitions(
        (now() AT TIME ZONE 'UTC')::date,
        ((now() AT TIME ZONE 'UTC') + make_interval(months => p_ahead))::date)
$$;

-- Drops whole months that end more than p_keep_days ago (0 = keep everything).
-- Each drop is written to the audit log in the same transaction.
CREATE OR REPLACE FUNCTION drop_expired_partitions(p_keep_days integer)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER
SET search_path = syslog, pg_catalog AS $$
DECLARE
    r       record;
    m       date;
    cutoff  timestamptz;
    dropped integer := 0;
BEGIN
    IF p_keep_days IS NULL OR p_keep_days <= 0 THEN
        RETURN 0;
    END IF;
    cutoff := now() - make_interval(days => p_keep_days);
    FOR r IN
        SELECT c.relname, p.relname AS parent, c.reltuples
          FROM pg_inherits i
          JOIN pg_class c ON c.oid = i.inhrelid
          JOIN pg_class p ON p.oid = i.inhparent
          JOIN pg_namespace n ON n.oid = p.relnamespace
         WHERE n.nspname = 'syslog'
           AND p.relname IN ('messages', 'login_attempts', 'security_events')
           AND c.relname ~ '_[0-9]{6}$'
    LOOP
        m := to_date(right(r.relname, 6), 'YYYYMM');
        IF ((m + interval '1 month')::timestamp AT TIME ZONE 'UTC') <= cutoff THEN
            INSERT INTO audit_log (event_type, detail)
                 VALUES ('retention_drop', format('%s (about %s rows, keep %s days)',
                                                  r.relname, greatest(r.reltuples, 0)::bigint, p_keep_days));
            EXECUTE format('DROP TABLE syslog.%I', r.relname);
            dropped := dropped + 1;
        END IF;
    END LOOP;
    DELETE FROM ingest_batches WHERE last_received < cutoff;
    RETURN dropped;
END $$;

-- Rows that landed in a DEFAULT partition (should be zero).
CREATE OR REPLACE FUNCTION default_partition_rows()
RETURNS bigint LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = syslog, pg_catalog AS $$
    SELECT (SELECT count(*) FROM syslog.messages_default)
         + (SELECT count(*) FROM syslog.login_attempts_default)
         + (SELECT count(*) FROM syslog.security_events_default)
$$;

-- Re-checks the batch chain and each batch's stored rows.
-- Returns one row per problem found; no rows = intact.
CREATE OR REPLACE FUNCTION verify_integrity(p_from timestamptz DEFAULT '-infinity',
                                            p_to   timestamptz DEFAULT 'infinity')
RETURNS TABLE (chain_seq bigint, batch_id bigint, problem text)
LANGUAGE plpgsql STABLE AS $$
-- Checks every batch whose time range touches [p_from, p_to]. Each batch is linked to its real
-- predecessor in the chain (chain_seq - 1), not to the previous batch in this time range:
-- batches can arrive out of time order (spool replay, late TCP delivery), so the batches that
-- touch one day need not be consecutive in the chain.
DECLARE
    b          record;
    prev       bytea;
    first_seq  bigint;
    content    bytea;
    cnt        integer;
BEGIN
    SELECT min(ib.chain_seq) INTO first_seq FROM syslog.ingest_batches ib;
    FOR b IN SELECT * FROM syslog.ingest_batches ib
              WHERE ib.last_received >= p_from AND ib.first_received <= p_to
              ORDER BY ib.chain_seq
    LOOP
        IF b.chain_seq > first_seq THEN
            SELECT ib.chain_sha256 INTO prev FROM syslog.ingest_batches ib WHERE ib.chain_seq = b.chain_seq - 1;
            IF NOT FOUND THEN
                chain_seq := b.chain_seq; batch_id := b.batch_id;
                problem := 'previous batch record missing (chain gap before this one)';
                RETURN NEXT;
            ELSIF b.prev_chain IS DISTINCT FROM prev THEN
                chain_seq := b.chain_seq; batch_id := b.batch_id;
                problem := 'chain link broken (previous batch altered, or this one re-linked)';
                RETURN NEXT;
            END IF;
        END IF;
        IF b.chain_sha256 <> syslog.batch_link(b.prev_chain, b.content_sha256, b.row_count,
                                               b.first_received, b.last_received) THEN
            chain_seq := b.chain_seq; batch_id := b.batch_id;
            problem := 'batch record altered';
            RETURN NEXT;
        END IF;
        SELECT sha256(string_agg(syslog.row_digest(m.received_at, m.source_ip, m.raw), ''::bytea ORDER BY m.id)),
               count(*)
          INTO content, cnt
          FROM syslog.messages m
         WHERE m.batch_id = b.batch_id
           AND m.received_at BETWEEN b.first_received AND b.last_received;
        IF cnt <> b.row_count OR content IS DISTINCT FROM b.content_sha256 THEN
            chain_seq := b.chain_seq; batch_id := b.batch_id;
            problem := CASE WHEN cnt <> b.row_count
                            THEN format('messages missing or added (expected %s rows, found %s)', b.row_count, cnt)
                            ELSE 'message content altered (hash mismatch)' END;
            RETURN NEXT;
        END IF;
    END LOOP;
END
$$;

-- ── Privileges ──
REVOKE ALL ON ALL TABLES IN SCHEMA syslog FROM PUBLIC;
GRANT USAGE ON SCHEMA syslog TO syslog_writer, syslog_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA syslog TO syslog_reader, syslog_writer;
GRANT INSERT ON messages, login_attempts, security_events, ingest_batches, audit_log TO syslog_writer;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA syslog TO syslog_writer;
REVOKE ALL ON FUNCTION ensure_month_partitions(date, date), ensure_upcoming_partitions(integer),
                       drop_expired_partitions(integer), default_partition_rows() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ensure_month_partitions(date, date), ensure_upcoming_partitions(integer),
                          drop_expired_partitions(integer), default_partition_rows() TO syslog_writer;
GRANT EXECUTE ON FUNCTION default_partition_rows(), verify_integrity(timestamptz, timestamptz)
    TO syslog_reader;
ALTER DEFAULT PRIVILEGES IN SCHEMA syslog GRANT SELECT ON TABLES TO syslog_reader, syslog_writer;

INSERT INTO schema_version (version, description)
VALUES (1, 'Monthly partitions, batch hash chain, append-only audit log')
ON CONFLICT (version) DO NOTHING;

SELECT ensure_upcoming_partitions(3);

RESET ROLE;
COMMIT;
