# Syslog core v2: installing on the parallel server (Windows Server 2022)

Version 0.2.1. This installs the database, the storage layer and the collector
(UDP, TCP and TLS listeners), runs the tests and load tests, and starts collecting.
Do this on the NEW server only, never on production.

## What to bring over

From an internet-connected machine:

1. This bundle (`syslog_v2_0.2.1.zip`). It already contains the Python
   database driver for Windows (`wheels\`).
2. PostgreSQL 18 for Windows x86-64 (the EDB installer), from
   https://www.postgresql.org/download/windows/ . Use 18, the current mature
   release (supported until November 2030); 19.0 only came out in November 2026.
3. Python 3.11 for Windows (64-bit installer), from https://www.python.org/downloads/windows/ ,
   if the new server does not have it yet.

## 1. Install PostgreSQL 18

Run the installer as administrator:

- Installation directory: the default is fine.
- Data directory: put it on the data drive, for example `D:\PostgreSQL\18\data`.
- Superuser (postgres) password: choose one and store it safely.
- Port: 5432. Locale: default. Skip Stack Builder at the end.

Then keep it local-only until the web console phase. In
`D:\PostgreSQL\18\data\postgresql.conf`, set:

    listen_addresses = 'localhost'

and in `pg_hba.conf`, keep only the local lines (`127.0.0.1/32` and `::1/128`,
method `scram-sha-256`). Restart the "postgresql-x64-18" service.

Starting settings for this workload (also in `postgresql.conf`; restart after):

    shared_buffers = 25% of RAM (for example 4GB on a 16 GB server)
    max_wal_size = 8GB
    checkpoint_timeout = 15min
    wal_compression = on

## 2. Create the database

Open PowerShell in the unzipped bundle folder:

    $psql = "C:\Program Files\PostgreSQL\18\bin\psql.exe"
    & $psql -U postgres -f schema\000_roles_and_database.sql
    & $psql -U postgres -d syslog -f schema\001_schema.sql

Set passwords for the two login roles:

    & $psql -U postgres -c "\password syslog_writer"
    & $psql -U postgres -c "\password syslog_reader"

The schema file prints `ensure_upcoming_partitions = 12` the first time
(this month plus the next three, for three tables). Running it again is safe.

## 3. Install the Python driver (no internet needed)

    py -3.11 -m pip install --no-index --find-links wheels "psycopg[binary]" tzdata

## 4. Run the tests

The tests write test rows, so run them now, before anything real is stored.
Replace the passwords:

    py -3.11 tests\run_tests.py `
      --writer-dsn "host=localhost dbname=syslog user=syslog_writer password=WRITERPW" `
      --admin-dsn  "host=localhost dbname=syslog user=postgres password=POSTGRESPW" `
      --reader-dsn "host=localhost dbname=syslog user=syslog_reader password=READERPW"

Expect `14/14 passed`. Then the collector tests, which also send real
traffic over the network on spare ports (15514, 15468) and push it through to
the database:

    py -3.11 tests\test_collector.py --load `
      --writer-dsn "host=localhost dbname=syslog user=syslog_writer password=WRITERPW" `
      --admin-dsn  "host=localhost dbname=syslog user=postgres password=POSTGRESPW"

Expect `29/29 passed` (about 2 minutes; the last three are load tests). Send
the output back. (The 15th test, a database restart mid-stream, needs
extra options and was run in the lab.)

## 5. Run the load test

    py -3.11 tools\loadtest.py --dsn "host=localhost dbname=syslog user=syslog_writer password=WRITERPW"

Expect three PASS lines: 2,000,000 per hour sustained, 5,000 per second
bursts, and a max-throughput figure. Send the output back; it tells us how
much headroom the real server has.

## 6. Reset the database before real use

The tests and load test leave test rows behind. Start clean:

    & $psql -U postgres -c "DROP DATABASE syslog"
    & $psql -U postgres -f schema\000_roles_and_database.sql
    & $psql -U postgres -d syslog -f schema\001_schema.sql

Then set the two passwords again (step 2).

## 7. Configure the collector

Unzip the bundle to `D:\SyslogV2\app` (any folder works). Copy
`collector.toml.example` to `collector.toml` in the same folder and change the
`password=` in `dsn` to the syslog_writer password. The defaults listen on
UDP 514, TCP 1468 and 601, IPv4 and IPv6, and keep files under `D:\SyslogV2`.

Check it (says whether it can reach the database):

    py -3.11 -m syslog_core.collector --config collector.toml --check

## 8. Try it in a window first

Double-click `run_collector.bat`. In a second PowerShell window:

    py -3.11 tools\send_test.py --host 127.0.0.1

That sends one RFC 5424, RFC 3164, Cisco and Windows message. The collector
window shows a line once a minute; `D:\SyslogV2\status.json` updates every 5
seconds. Stop it with Ctrl+C (it writes everything queued before exiting).

## 9. Run it at startup

In PowerShell as administrator, in the app folder:

    powershell -ExecutionPolicy Bypass -File .\install_collector_task.ps1

This registers the "Syslog Collector v2" startup task (runs as SYSTEM,
restarts after a crash) and opens the syslog ports in Windows Firewall. To
stop it cleanly, run `stop_collector.bat`; start it again from Task Scheduler
or by rebooting. Do not use "End" in Task Scheduler: that kills it without
writing the last second of queued messages.

## 10. Point senders at it (dual-send)

Keep every sender pointed at production and add the new server as a second
destination. For example, on the RHEL box, a new file
`/etc/rsyslog.d/90-syslog-v2.conf` with

    *.* @@NEW_SERVER_IP:1468

then `systemctl restart rsyslog`. Network devices: add a second `logging host`.
Windows: add the new server as a second destination in the forwarder.

## Optional: TLS (port 6514)

The collector needs a PEM certificate and key. To make a test one on the RHEL
box, then carry both files to `D:\SyslogV2\tls\`:

    openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj /CN=syslog-v2 -keyout server.key -out server.crt

For real use, ask your CA for a server certificate in PEM (Base64) form. Then
set `enabled = true` under `[tls]` in collector.toml and restart the collector.

## 11. Daily comparison: old server versus new (the 30-day cutover gate)

Two small tools, one on each server. Nothing is installed on production; the
production one only reads the database.

**On the production server**, copy `tools\old_counts.py` anywhere (for example
`C:\Syslog_Server\tools\`) and run it each morning:

    python old_counts.py

It writes `D:\Syslog_Server\SyslogServer\compare\old_counts_<yesterday>.csv`
(a few KB: counts per sender per hour). `python old_counts.py 7` does the last
7 days at once.

**Carry the CSV to the new server**, into `D:\SyslogV2\compare\in\`, then in the
app folder:

    py -3.11 tools\compare_day.py

It compares every CSV it has not compared yet and prints the result. Reports go
to `D:\SyslogV2\compare\reports\`: `compare_<day>.txt` to read,
`compare_<day>.csv` per sender, and `history.csv`, one line per day, which is the
evidence for cutover. The last line says how many matching days in a row so far
(30 needed).

Verdicts per sender: MATCH (within 0.1%), MISSING ON NEW (chase these), EXTRA ON
NEW (usually the old server dropping UDP), NEW ONLY, and NOT SENDING TO NEW
(dual-send not set up for that sender yet, so the day cannot count).

## 12. Check the parser against real traffic

**On the production server**, copy `tools\export_sample.py` and run:

    python export_sample.py

It reads the last 3 days and keeps a spread of different kinds of message per
sender (at most 300 per sender), with what the current server made of each. It
writes `D:\Syslog_Server\SyslogServer\compare\sample_<date>.jsonl.gz`. This file
holds real log content: treat it like the database.

**Carry it to the new server** and run, in the app folder:

    py -3.11 tools\replay_corpus.py D:\SyslogV2\compare\sample_<date>.jsonl.gz

It runs every message through the new parser and compares host, event ID,
facility and severity with the old server's answers. The report
(`replay_sample_<date>.txt`, next to the sample) lists problems and notes per
sender, with up to 3 examples each. Names, users and addresses in the examples
are masked, so the report is what to send back. Review it first; masking is
pattern-based.

If I need more than the report, `python export_sample.py 3 --redact` makes a
masked copy of the whole sample (`sample_<date>_redacted.jsonl.gz`). Only send
that after reviewing it and checking your site's rules for audit data.
