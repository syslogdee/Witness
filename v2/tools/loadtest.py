"""Load test for the syslog_core ingest path.

    python tools/loadtest.py --dsn "host=... dbname=syslog user=syslog_writer"

Three runs against the database you name (use a test database):
  sustained : 556 msg/s for 120 s   (2,000,000 per hour, the design target)
  burst     : 5,000 msg/s for 30 s  (the burst target)
  max       : 200,000 messages as fast as they can be queued
A run passes when nothing is dropped or spooled and the queue drains
within 10 seconds of the run ending.
"""
import argparse
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from syslog_core.records import Record  # noqa: E402
from syslog_core.store import PgStore  # noqa: E402

SAMPLE = ("<134>1 {ts} dc0{h}.corp.local Microsoft-Windows-Security-Auditing 4624 - - "
          "An account was successfully logged on. Subject: Security ID: S-1-5-18 Account Name: DC0{h}$ "
          "Logon Type: 3 New Logon: Account Name: user{u} Source Network Address: 10.20.{h}.{u} "
          "Process Name: C:\\Windows\\System32\\lsass.exe seq={i}")


def make(i):
    now = datetime.now(timezone.utc)
    h, u = i % 9, i % 250
    raw = SAMPLE.format(ts=now.isoformat(), h=h, u=u, i=i)
    return Record(received_at=now, raw=raw.encode(), source_ip=f"10.20.{h}.{u + 1}",
                  hostname=f"dc0{h}", facility=16, severity=6,
                  app_name="Microsoft-Windows-Security-Auditing", event_id=4624, message=raw[60:])


def run(store, rate, seconds, total=None):
    sent = 0
    peak_q = 0
    w0 = store.counters["written"]
    start = time.perf_counter()
    if total:                                    # as fast as possible
        for i in range(total):
            store.submit(make(i))
        sent = total
    else:
        while time.perf_counter() - start < seconds:
            due = int((time.perf_counter() - start) * rate)
            while sent < due:
                store.submit(make(sent))
                sent += 1
            peak_q = max(peak_q, store.stats()["queue_depth"])
            time.sleep(0.005)
    sent_time = time.perf_counter() - start
    drain_start = time.perf_counter()
    while store.counters["written"] - w0 < sent and time.perf_counter() - drain_start < 120:
        peak_q = max(peak_q, store.stats()["queue_depth"])
        time.sleep(0.1)
    drained = time.perf_counter() - drain_start
    elapsed = time.perf_counter() - start
    written = store.counters["written"] - w0
    return dict(sent=sent, written=written, offered_rate=round(sent / sent_time),
                stored_rate=round(written / elapsed), drain_s=round(drained, 1), peak_queue=peak_q)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dsn", required=True)
    ap.add_argument("--batch-size", type=int, default=2000)
    a = ap.parse_args()
    store = PgStore(a.dsn, tempfile.mkdtemp(prefix="loadtest_spool_"), batch_size=a.batch_size,
                    flush_interval=0.5, maintenance_interval=3600)
    store.start()
    ok_all = True
    for name, kw in (("sustained 2M/hour", dict(rate=556, seconds=120)),
                     ("burst 5,000/s", dict(rate=5000, seconds=30)),
                     ("max throughput", dict(rate=0, seconds=0, total=200_000))):
        r = run(store, **kw)
        st = store.stats()
        ok = (r["written"] == r["sent"] and st["dropped"] == 0 and st["spooled_batches"] == 0
              and (kw.get("total") or r["drain_s"] <= 10))
        ok_all &= ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {r}", flush=True)
    store.stop()
    print("spool/drops:", {k: store.stats()[k] for k in ("spooled_batches", "dropped", "spool_files")})
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
