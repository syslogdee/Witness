-- Syslog server v2: schema version 2 (reports). PostgreSQL 14 or newer.
-- Run as the superuser, connected to the syslog database, after 001_schema.sql:
--     psql -U postgres -d syslog -f 002_reports.sql
-- Safe to re-run. Adds new tables for reports, and replaces verify_integrity() with a
-- corrected version (same name, arguments and permissions). Messages are not touched.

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

-- Fix: verify_integrity linked each batch to the previous batch *in the time range*, so a
-- batch delivered out of time order (spool replay, late TCP) showed a false "chain link broken".
-- It now checks each batch against its real predecessor. Same signature; grants are kept.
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

INSERT INTO schema_version (version, description)
VALUES (2, 'reports: report_runs, watch_counts')
ON CONFLICT (version) DO NOTHING;

RESET ROLE;
COMMIT;
