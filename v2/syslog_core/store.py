"""PostgreSQL message store: queue -> batched COPY, with a disk spool.

Nothing handed to submit() is lost while the disk has room:
  * the database is healthy -> rows are written in batches with COPY,
    and each batch gets a hash-chained integrity record in the same
    transaction (AU-9);
  * the database is down or slow -> batches go to the disk spool and are
    replayed, oldest first, once it is back;
  * the in-memory queue is full -> the batch goes straight to the spool;
  * a batch the database rejects as bad data -> it is split until the bad
    rows are isolated; those rows are kept in the spool quarantine.

One writer thread does all database writes. A second thread does upkeep:
creates next months' partitions, drops expired ones, and checks that the
DEFAULT partitions stay empty.
"""
import logging
import queue
import threading
import time
from datetime import datetime, timezone
from typing import List, Optional

import psycopg
from psycopg.types.json import Jsonb

from .records import Record
from .spool import Spool

log = logging.getLogger("syslog_core.store")

COPY_SQL = (
    "COPY syslog.messages (received_at, batch_id, source_ip, hostname, source_ts, facility, "
    "severity, app_name, proc_id, msg_id, event_id, message, structured_data, raw) FROM STDIN"
)
BATCH_SQL = """
INSERT INTO syslog.ingest_batches (batch_id, first_received, last_received, row_count, content_sha256, replayed)
SELECT %(b)s, %(lo)s, %(hi)s, count(*),
       sha256(string_agg(syslog.row_digest(m.received_at, m.source_ip, m.raw), ''::bytea ORDER BY m.id)),
       %(replayed)s
  FROM syslog.messages m
 WHERE m.batch_id = %(b)s AND m.received_at BETWEEN %(lo)s AND %(hi)s
"""

# Errors that mean "the connection or server is unavailable": spool and retry later.
UNAVAILABLE = (psycopg.OperationalError, psycopg.InterfaceError)


class PgStore:
    def __init__(self, dsn: str, spool_dir: str, batch_size: int = 2000,
                 flush_interval: float = 1.0, queue_max: int = 200_000,
                 spool_max_bytes: int = 100 * 1024**3, retention_days: int = 730,
                 maintenance_interval: float = 3600.0, months_ahead: int = 3):
        self.dsn = dsn
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        self.retention_days = retention_days
        self.maintenance_interval = maintenance_interval
        self.months_ahead = months_ahead
        self.spool = Spool(spool_dir, spool_max_bytes)
        self._q: "queue.Queue[Record]" = queue.Queue(maxsize=queue_max)
        self._running = False
        self._conn: Optional[psycopg.Connection] = None
        self._retry_at = 0.0
        self._backoff = 1.0
        self._threads: List[threading.Thread] = []
        self._stop_evt = threading.Event()
        self.counters = dict(submitted=0, written=0, batches=0, spooled_batches=0,
                             overflow_batches=0, replayed_batches=0, quarantined_rows=0,
                             dropped=0, default_partition_rows=0, partitions_created=0,
                             partitions_dropped=0)
        self.db_up = False
        self.last_write: Optional[datetime] = None
        self.last_error = ""
        self._overflow: List[Record] = []
        self._overflow_lock = threading.Lock()

    # ── lifecycle ─────────────────────────────────────────────────────────
    def start(self):
        self._running = True
        self._stop_evt.clear()
        for target, name in ((self._writer, "PgStoreWriter"), (self._upkeep, "PgStoreUpkeep")):
            t = threading.Thread(target=target, name=name, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self, timeout: float = 30.0):
        """Stop accepting work, write or spool everything still queued, then return."""
        self._running = False
        self._stop_evt.set()
        for t in self._threads:
            t.join(timeout)
        self._threads.clear()
        self._close()

    # ── intake ────────────────────────────────────────────────────────────
    def submit(self, rec: Record) -> None:
        """Hand one message to storage. Never blocks for long, never raises."""
        self.counters["submitted"] += 1
        try:
            self._q.put_nowait(rec)
        except queue.Full:
            with self._overflow_lock:
                self._overflow.append(rec)
                if len(self._overflow) >= self.batch_size:
                    batch, self._overflow = self._overflow, []
                else:
                    return
            self.counters["overflow_batches"] += 1
            self._to_spool([r.normalized() for r in batch])

    def stats(self) -> dict:
        files, size = self.spool.size()
        return dict(self.counters, queue_depth=self._q.qsize(), spool_files=files,
                    spool_bytes=size, db_up=self.db_up,
                    last_write=self.last_write.isoformat() if self.last_write else None,
                    last_error=self.last_error)

    # ── writer thread ─────────────────────────────────────────────────────
    def _writer(self):
        while True:
            with self._overflow_lock:
                leftover, self._overflow = self._overflow, []
            if leftover:
                self._store([r.normalized() for r in leftover], replayed=False)
            batch = self._take_batch()
            if batch:
                self._store(batch, replayed=False)
            elif not self._running and self._q.empty():
                with self._overflow_lock:
                    leftover, self._overflow = self._overflow, []
                if leftover:
                    self._store([r.normalized() for r in leftover], replayed=False)
                    continue
                break
            self._replay_one()

    def _take_batch(self) -> List[Record]:
        batch: List[Record] = []
        deadline = time.monotonic() + self.flush_interval
        while len(batch) < self.batch_size:
            wait = deadline - time.monotonic()
            if wait <= 0 or (not self._running and self._q.empty()):
                break
            try:
                batch.append(self._q.get(timeout=min(wait, 0.25)).normalized())
            except queue.Empty:
                continue
        return batch

    def _store(self, batch: List[Record], replayed: bool) -> bool:
        """Write a batch, or spool it. True if it reached the database."""
        if not self._connect():
            self._to_spool(batch)
            return False
        try:
            self._write(batch, replayed)
            return True
        except UNAVAILABLE as e:
            self._fail(e)
            self._to_spool(batch)
            return False
        except psycopg.Error as e:
            # The database is up but refused this data: isolate the bad rows.
            self.last_error = f"rejected batch: {e}"
            log.error("Database rejected a batch of %d rows: %s", len(batch), e)
            self._reset_txn()
            if len(batch) == 1:
                self.spool.put_quarantine(batch)
                self.counters["quarantined_rows"] += 1
                return True
            mid = len(batch) // 2
            ok_a = self._store(batch[:mid], replayed)
            ok_b = self._store(batch[mid:], replayed)
            return ok_a and ok_b

    def _write(self, batch: List[Record], replayed: bool):
        conn = self._conn
        with conn.transaction():
            with conn.cursor() as cur:
                batch_id = cur.execute("SELECT nextval('syslog.ingest_batch_seq')").fetchone()[0]
                with cur.copy(COPY_SQL) as cp:
                    for r in batch:
                        cp.write_row((r.received_at, batch_id, r.source_ip, r.hostname, r.source_ts,
                                      r.facility, r.severity, r.app_name, r.proc_id, r.msg_id,
                                      r.event_id, r.message,
                                      Jsonb(r.structured_data) if r.structured_data is not None else None,
                                      r.raw))
                lo = min(r.received_at for r in batch)
                hi = max(r.received_at for r in batch)
                cur.execute(BATCH_SQL, dict(b=batch_id, lo=lo, hi=hi, replayed=replayed))
        self.counters["written"] += len(batch)
        self.counters["batches"] += 1
        self.last_write = datetime.now(timezone.utc)

    def _replay_one(self):
        """Replay the oldest spooled batch, if the database is reachable."""
        if self._stop_evt.is_set() and self._q.qsize():
            return                      # shutting down: live messages first
        if self.spool.size()[0] == 0:
            return
        path = self.spool.oldest()
        if path is None:
            return
        records = self.spool.read(path)
        if records is None:
            return
        if not self._connect():
            return
        try:
            self._write(records, replayed=True)
        except UNAVAILABLE as e:
            self._fail(e)
            return
        except psycopg.Error:
            self._reset_txn()
            # Bad data inside a spool file: run it through the splitting path,
            # which quarantines only the offending rows.
            self.spool.done(path)
            self._store(records, replayed=True)
            self.counters["replayed_batches"] += 1
            return
        self.spool.done(path)
        self.counters["replayed_batches"] += 1

    def _to_spool(self, batch: List[Record]):
        if self.spool.put(batch):
            self.counters["spooled_batches"] += 1
        else:
            self.counters["dropped"] += len(batch)
            log.critical("Spool full: dropped %d messages", len(batch))

    # ── connection handling ───────────────────────────────────────────────
    def _connect(self) -> bool:
        if self._conn is not None and not self._conn.closed:
            return True
        if time.monotonic() < self._retry_at:
            return False
        try:
            self._conn = psycopg.connect(self.dsn, autocommit=True, connect_timeout=5,
                                         application_name="syslog_core.writer")
            self._conn.execute("SET TIME ZONE 'UTC'")
            self.db_up = True
            self._backoff = 1.0
            self.last_error = ""
            log.info("Connected to PostgreSQL")
            return True
        except psycopg.Error as e:
            self._fail(e)
            return False

    def _fail(self, e: Exception):
        if self.db_up:
            log.error("PostgreSQL unavailable, spooling to disk: %s", e)
        self.db_up = False
        self.last_error = str(e)
        self._close()
        self._retry_at = time.monotonic() + self._backoff
        self._backoff = min(self._backoff * 2, 30.0)

    def _reset_txn(self):
        try:
            if self._conn is not None and not self._conn.closed:
                self._conn.rollback()
        except psycopg.Error:
            self._close()

    def _close(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except psycopg.Error:
                pass
        self._conn = None

    # ── upkeep thread ─────────────────────────────────────────────────────
    def run_upkeep(self) -> dict:
        """Create upcoming partitions, drop expired ones, check DEFAULT partitions."""
        with psycopg.connect(self.dsn, autocommit=True, connect_timeout=5,
                             application_name="syslog_core.upkeep") as conn:
            created = conn.execute("SELECT syslog.ensure_upcoming_partitions(%s)",
                                   (self.months_ahead,)).fetchone()[0]
            dropped = conn.execute("SELECT syslog.drop_expired_partitions(%s)",
                                   (self.retention_days,)).fetchone()[0]
            stray = conn.execute("SELECT syslog.default_partition_rows()").fetchone()[0]
        self.counters["partitions_created"] += created
        self.counters["partitions_dropped"] += dropped
        self.counters["default_partition_rows"] = stray
        if stray:
            log.warning("%d rows are in a DEFAULT partition: a month partition is missing", stray)
        return dict(created=created, dropped=dropped, default_rows=stray)

    def _upkeep(self):
        while not self._stop_evt.is_set():
            try:
                self.run_upkeep()
            except psycopg.Error as e:
                log.error("Partition upkeep failed: %s", e)
            self._stop_evt.wait(self.maintenance_interval)
