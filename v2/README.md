# Syslog core v2 (0.2.1)

The core of the new syslog server: UDP, TCP and TLS listeners, a parser for
RFC 5424, RFC 3164, Cisco and Windows forwarder formats, and PostgreSQL storage
with monthly partitions that never loses a message while the disk has room.
Phase 1 of the upgrade plan.

## Contents

| Path | What it is |
| --- | --- |
| `schema/000_roles_and_database.sql` | Roles (admin, writer, reader) and the `syslog` database |
| `schema/001_schema.sql` | Tables, monthly partitions, integrity chain, audit log, upkeep functions |
| `syslog_core/collector.py` | The collector service: config, listeners -> parser -> store, status file, clean stop |
| `syslog_core/listeners.py` | UDP, TCP and TLS listeners; RFC 6587 framing (octet-counted and newline) |
| `syslog_core/parser.py` | Frame -> `Record`: RFC 5424 (with structured data), RFC 3164, Cisco, Windows event ID and host |
| `collector.toml.example` | Collector settings, with comments |
| `run_collector.bat`, `stop_collector.bat` | Run in a window; stop cleanly |
| `install_collector_task.ps1` | Startup task (SYSTEM, restart on failure) and firewall rules |
| `tests/test_collector.py` | Parser and framing tests, end-to-end network tests, network load test |
| `syslog_core/redact.py` | Masks names, users and addresses in log text, keeping its shape |
| `tools/old_counts.py` | Runs on the OLD server (read-only): messages per sender per hour, for the daily comparison |
| `tools/compare_day.py` | Old versus new per sender per day; keeps the 30-day history for cutover |
| `tools/export_sample.py` | Runs on the OLD server (read-only): a spread of real messages per sender, optionally masked |
| `tools/replay_corpus.py` | Runs real messages through the new parser and compares with the old server's results |
| `tools/send_test.py` | Send sample messages over UDP, TCP or TLS |
| `syslog_core/records.py` | `Record`: one message as handed from the collector to storage |
| `syslog_core/store.py` | `PgStore`: queue, batched COPY, spool, partition upkeep |
| `syslog_core/spool.py` | Disk spool used during database outages |
| `tests/run_tests.py` | Integration tests against a real PostgreSQL |
| `tools/loadtest.py` | Load test at the design targets |
| `wheels/` | psycopg 3 and tzdata for Python 3.11 on Windows, for offline install |
| `INSTALL.md` | Step-by-step install on Windows Server 2022 |

## How it fits together

- **Messages** go into `syslog.messages`, split into one partition per UTC
  calendar month (`messages_202612`, ...). Every row keeps its original bytes in `raw`.
- **Retention** drops whole months older than 730 days
  (`drop_expired_partitions`), writing each drop to the audit log first.
  Upkeep creates partitions three months ahead. A DEFAULT partition catches
  anything without a month partition, so no insert is ever refused; the store
  warns if it holds rows.
- **Integrity (AU-9):** each written batch gets a row in `ingest_batches` whose
  `content_sha256` the database computes from the stored rows, chained to the
  previous batch. `SELECT * FROM syslog.verify_integrity()` re-checks the chain
  and the stored messages; no rows back means intact.
- **Audit log (AU-12):** `syslog.audit_log` is hash-chained and refuses
  UPDATE, DELETE and TRUNCATE, even for the superuser.
- **Roles:** the collector logs in as `syslog_writer` (insert only, plus
  partition upkeep through functions); GUI, web console and reports use
  `syslog_reader` (read only).

## Using the store

```python
from datetime import datetime, timezone
from syslog_core.records import Record
from syslog_core.store import PgStore

store = PgStore("host=localhost dbname=syslog user=syslog_writer password=...",
                spool_dir=r"D:\SyslogV2\spool", retention_days=730)
store.start()
store.submit(Record(received_at=datetime.now(timezone.utc), raw=b"<34>1 ...",
                    source_ip="10.0.0.5", hostname="dc01", severity=2, message="..."))
print(store.stats())
store.stop()          # writes or spools everything still queued
```

`submit()` never blocks for long and never raises. If PostgreSQL is down,
batches are written to the spool folder and replayed oldest first when it
returns. If the database refuses a row as bad data, the batch is split until
that row is isolated; it is kept in `spool\quarantine`, never discarded.

Delivery is at least once: if the server stops exactly while confirming a
batch, that batch can be stored twice. The integrity check still passes, and
duplicates can be found by `raw` and `received_at`.

## Lab results (2 CPU cores, 7 GB RAM, PostgreSQL 16)

| Test | Result |
| --- | --- |
| Integration tests | 15 of 15 passed, including a database restart mid-stream with no loss |
| Sustained 2,000,000 per hour | Kept up; queue peaked at 48 messages |
| Bursts of 5,000 per second for 30 s | Kept up; queue peaked at 1,028 |
| Maximum | About 15,700 messages per second stored (about 56 million per hour) |
