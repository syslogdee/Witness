"""Integration tests for syslog_core against a real PostgreSQL.

    python tests/run_tests.py --writer-dsn "host=... dbname=syslog user=syslog_writer"
                              --admin-dsn  "host=... dbname=syslog user=postgres"
                              [--pg-ctl "<command to stop/start the server>"]

Uses its own spool folder under the system temp directory. Leaves test rows
in the database, so run it against a test database, never production.
"""
import argparse
import shutil
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import psycopg  # noqa: E402
from syslog_core.records import Record  # noqa: E402
from syslog_core.store import PgStore  # noqa: E402

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}{'  ' + detail if detail else ''}", flush=True)


def rec(i, tag, **kw):
    now = datetime.now(timezone.utc)
    raw = f"<34>1 {now.isoformat()} host{i % 7} app - - - {tag} message {i}".encode()
    return Record(received_at=now, raw=raw, source_ip=f"10.0.{i % 3}.{i % 250 + 1}",
                  hostname=f"host{i % 7}", facility=4, severity=2, app_name="app",
                  message=f"{tag} message {i}", **kw)


def count(admin, tag):
    return admin.execute("SELECT count(*) FROM syslog.messages WHERE message LIKE %s",
                         (f"{tag} message %",)).fetchone()[0]


def wait_for(fn, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.5)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--writer-dsn", required=True)
    ap.add_argument("--admin-dsn", required=True)
    ap.add_argument("--reader-dsn")
    ap.add_argument("--pg-stop")
    ap.add_argument("--pg-start")
    a = ap.parse_args()
    admin = psycopg.connect(a.admin_dsn, autocommit=True)
    spool_dir = Path(tempfile.mkdtemp(prefix="syslog_spool_"))

    # 1. Basic write path
    s = PgStore(a.writer_dsn, str(spool_dir), batch_size=500, flush_interval=0.5, maintenance_interval=3600)
    s.start()
    for i in range(5000):
        s.submit(rec(i, "basic"))
    s.stop()
    check("basic: 5,000 submitted, 5,000 stored", count(admin, "basic") == 5000, str(s.stats()))
    bad = admin.execute("SELECT count(*) FROM syslog.verify_integrity()").fetchone()[0]
    check("integrity: chain and contents verify clean", bad == 0, f"{bad} problems")

    # 2. NUL bytes, bad IPs, odd values are cleaned, raw kept intact
    s = PgStore(a.writer_dsn, str(spool_dir), batch_size=10, flush_interval=0.2)
    s.start()
    r = rec(1, "clean")
    r.message = "clean message 1 with \x00 NUL"
    r.raw = b"raw\x00bytes kept"
    r.source_ip = "not-an-ip"
    r.event_id = "4625"
    s.submit(r)
    s.stop()
    row = admin.execute("SELECT message, raw, source_ip, event_id FROM syslog.messages "
                        "WHERE message LIKE 'clean message 1%'").fetchone()
    check("cleaning: NUL stripped from text, kept in raw, bad IP dropped",
          row is not None and "\x00" not in row[0] and bytes(row[1]) == b"raw\x00bytes kept"
          and row[2] is None and row[3] == 4625, str(row))

    # 3. A row the database refuses is quarantined; the rest of its batch is stored
    s = PgStore(a.writer_dsn, str(spool_dir), batch_size=100, flush_interval=0.2)
    s.start()
    for i in range(50):
        r = rec(i, "poison")
        if i == 17:
            r.structured_data = {"bad": float("nan")}   # invalid JSON for jsonb
        s.submit(r)
    s.stop()
    q = list((spool_dir / "quarantine").glob("*.jsonl"))
    check("bad data: 49 stored, 1 quarantined", count(admin, "poison") == 49
          and s.counters["quarantined_rows"] == 1 and len(q) == 1, str(s.counters))

    # 4. Database unreachable: everything spools, then replays with no loss
    dead = a.writer_dsn + " port=1"
    s = PgStore(dead, str(spool_dir), batch_size=200, flush_interval=0.2)
    s.start()
    for i in range(1000):
        s.submit(rec(i, "outage"))
    time.sleep(1.5)
    s.stop()
    files, _ = s.spool.size()
    check("outage: nothing written, all 1,000 spooled", count(admin, "outage") == 0 and files >= 1,
          f"{files} spool files")
    s = PgStore(a.writer_dsn, str(spool_dir), batch_size=200, flush_interval=0.2)
    s.start()
    ok = wait_for(lambda: s.spool.size()[0] == 0)
    s.stop()
    replayed = admin.execute("SELECT coalesce(sum(row_count),0) FROM syslog.ingest_batches WHERE replayed").fetchone()[0]
    check("outage: spool replayed, 1,000 stored, marked replayed",
          ok and count(admin, "outage") == 1000 and replayed >= 1000, f"replayed rows {replayed}")

    # 5. Server stopped mid-stream (optional: needs --pg-stop/--pg-start)
    if a.pg_stop and a.pg_start:
        import subprocess
        s = PgStore(a.writer_dsn, str(spool_dir), batch_size=200, flush_interval=0.2)
        s.start()
        for i in range(1000):
            s.submit(rec(i, "midstream"))
        time.sleep(1)
        subprocess.run(a.pg_stop, shell=True, check=True)
        for i in range(1000, 3000):
            s.submit(rec(i, "midstream"))
        time.sleep(2)
        subprocess.run(a.pg_start, shell=True, check=True)
        admin2 = None
        for _ in range(30):
            try:
                admin2 = psycopg.connect(a.admin_dsn, autocommit=True)
                break
            except psycopg.OperationalError:
                time.sleep(1)
        ok = wait_for(lambda: s.spool.size()[0] == 0 and s.db_up, 90)
        s.stop()
        n = count(admin2, "midstream")
        check("server restart mid-stream: all 3,000 stored", ok and n == 3000, f"stored {n}, {s.stats()}")
        admin = admin2

    # 6. Retention drops whole old months and audits it
    admin.execute("SET ROLE syslog_admin")
    admin.execute("SELECT syslog.ensure_month_partitions('2024-01-01', '2024-02-01')")
    admin.execute("RESET ROLE")
    w = psycopg.connect(a.writer_dsn, autocommit=True)
    w.execute("INSERT INTO syslog.messages (received_at, batch_id, raw) VALUES ('2024-01-15T00:00:00Z', 0, 'old')")
    dropped = w.execute("SELECT syslog.drop_expired_partitions(730)").fetchone()[0]
    gone = admin.execute("SELECT to_regclass('syslog.messages_202401') IS NULL").fetchone()[0]
    audited = admin.execute("SELECT count(*) FROM syslog.audit_log WHERE event_type='retention_drop' "
                            "AND detail LIKE 'messages_202401%'").fetchone()[0]
    check("retention: month older than 730 days dropped and audited", dropped >= 3 and gone and audited == 1,
          f"dropped {dropped}")
    current = admin.execute("SELECT to_regclass('syslog.messages_' || to_char(now() AT TIME ZONE 'UTC','YYYYMM')) IS NOT NULL").fetchone()[0]
    check("retention: current month kept", current)

    # 7. Privileges and append-only audit log
    for sql, label in (("UPDATE syslog.messages SET message='x' WHERE false", "writer cannot UPDATE messages"),
                       ("DELETE FROM syslog.messages WHERE false", "writer cannot DELETE messages"),
                       ("DROP TABLE syslog.messages_default", "writer cannot DROP partitions directly")):
        try:
            w.execute(sql)
            check(label, False)
        except psycopg.Error:
            check(label, True)
    try:
        admin.execute("UPDATE syslog.audit_log SET detail='x' WHERE chain_seq=1")
        check("audit log refuses UPDATE even for the superuser", False)
    except psycopg.Error:
        check("audit log refuses UPDATE even for the superuser", True)
    if a.reader_dsn:
        rd = psycopg.connect(a.reader_dsn, autocommit=True)
        try:
            rd.execute("INSERT INTO syslog.messages (received_at, batch_id, raw) VALUES (now(), 0, 'x')")
            check("reader cannot INSERT", False)
        except psycopg.Error:
            check("reader cannot INSERT", True)

    # 8. Tampering is detected
    victim = admin.execute("SELECT id, received_at FROM syslog.messages WHERE message LIKE 'basic message 42'").fetchone()
    admin.execute("UPDATE syslog.messages SET raw = 'forged' WHERE id=%s AND received_at=%s", victim)
    found = admin.execute("SELECT problem FROM syslog.verify_integrity()").fetchall()
    check("tamper: altered message detected by verify_integrity", any("altered" in p[0] for p in found), str(found[:2]))

    shutil.rmtree(spool_dir, ignore_errors=True)
    failed = [n for n, ok in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
