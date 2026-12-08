# Syslog Server v2: installing beside the production server

Release 0.3.1. The new server runs on the SAME machine as the current
(production) syslog server until cutover, on its own ports, so the two never
compete: the current server keeps UDP 514; the new one uses UDP 5514 and
TCP 5468. Everything is one program, `SyslogServer.exe`, plus PostgreSQL.

## 1. Install PostgreSQL 18 (skip if done)

Run the EDB installer as administrator: data directory on a drive with room
for two years of logs, a postgres password you store safely, port 5432, no
Stack Builder. Then in the data folder's `postgresql.conf`:

    listen_addresses = 'localhost'
    shared_buffers = 2GB
    max_wal_size = 8GB
    checkpoint_timeout = 15min
    wal_compression = on

and in `pg_hba.conf` keep only the `127.0.0.1/32` and `::1/128` lines
(`scram-sha-256`). Restart the "postgresql-x64-18" service.

## 2. Put the program in place

Unzip `syslog_server_0.3.1.zip` anywhere. It contains one folder,
`syslog_server_0.3.1`. Copy **the contents of that folder** into `C:\SyslogV2`,
so that you have `C:\SyslogV2\SyslogServer.exe` (not one folder deeper).

Upgrading from 0.3.0: copy the new files over the old ones, but keep your
edited `appsettings.json` and add the new `Compare` section to it from the new
file (or start from the new file and put your password back in).

`C:\SyslogV2` holds the program and settings. `D:\SyslogV2` is where it keeps
its data (status, logs, spool, comparison reports); it creates that itself.

## 3. Create the database

PowerShell **as administrator**, in `C:\SyslogV2`:

    $psql = "C:\Program Files\PostgreSQL\18\bin\psql.exe"
    & $psql -U postgres -f schema\000_roles_and_database.sql
    & $psql -U postgres -d syslog -f schema\001_schema.sql
    & $psql -U postgres -c "\password syslog_writer"
    & $psql -U postgres -c "\password syslog_reader"

## 4. Settings

Open `C:\SyslogV2\appsettings.json` in Notepad and replace `CHANGE_ME` with the
syslog_writer password. Leave the ports as shipped (UDP 5514, TCP 5468) while
the old server is running. `Compare:OldDatabase` points at the old server's
database (`D:\Syslog_Server\SyslogServer\syslog.db`); it is only ever read.

    .\SyslogServer.exe check

Every line should say PASS, ending with "Ready."

## 5. Tests

    .\SyslogServer.exe selftest

Expect `28/28 passed`. Safe on a live server: no network, no database.

    .\SyslogServer.exe replay

Reads a spread of real messages from the last 3 days of the old server's
database (read-only) and runs them through the new parser. Takes a few
minutes on a big database. The report (also saved under
`D:\SyslogV2\compare`) masks names, users and addresses: send it back.

The load test, with the new server running in a window (`.\SyslogServer.exe`):

    .\SyslogServer.exe loadtest

It first checks that its test traffic reaches THIS server's own service, and
stops without sending anything if not. The default is gentle (2 million per
hour for one minute), safe beside the live server. `loadtest full` adds a
5,000-per-second burst and a maximum-rate run: only outside working hours.
Stop the window with Ctrl+C afterwards.

Do not run `verify-db` here: it is for a test database, and this one is about
to hold real logs.

## 6. Reset the database

The load test leaves rows tagged LOADTEST. Start clean:

    & $psql -U postgres -c "DROP DATABASE syslog"
    & $psql -U postgres -f schema\000_roles_and_database.sql
    & $psql -U postgres -d syslog -f schema\001_schema.sql

and set the two passwords again (end of step 3).

## 7. Install the service

PowerShell as administrator, in `C:\SyslogV2`:

    .\SyslogServer.exe install

One line per step. It registers the "Syslog Server v2" service (automatic
start, restart on failure, running as the low-privilege `NT SERVICE\SyslogServerV2`
account), gives that account write access to `D:\SyslogV2` only, locks
`appsettings.json` to administrators and the service, opens UDP 5514 and
TCP 5468 in Windows Firewall, registers with the event log, schedules the
daily comparison at 06:10, and starts the service.

Check: `Get-Service SyslogServerV2` says Running, and
`D:\SyslogV2\status.json` updates every 5 seconds.
`.\SyslogServer.exe send-test 127.0.0.1 udp 5514` sends four test messages.

## 8. Dual-send: add the new server as a second destination

Every sender keeps sending to the old server exactly as now, and ALSO sends to
this machine's address on the new ports. Start with the RHEL box; add the
others once its comparison looks clean.

- RHEL (rsyslog): a new file `/etc/rsyslog.d/90-syslog-v2.conf` containing
  `*.* @@SERVER_IP:5468` (TCP), then `systemctl restart rsyslog`.
- Windows (event log forwarder): add a second destination, this server's
  address, UDP port 5514 (or TCP 5468 if the forwarder offers TCP).
- Cisco and other network devices: a second `logging host SERVER_IP
  transport udp port 5514`.

## 9. The daily comparison

Runs by itself at 06:10 for the day before. To run it by hand:

    .\SyslogServer.exe compare              yesterday
    .\SyslogServer.exe compare 2026-12-09   one day
    .\SyslogServer.exe compare 7            each of the last 7 days

Reports: `D:\SyslogV2\compare\reports\compare_<day>.txt`, and `history.csv`
with one line per day. Each report ends with "Matching days in a row: N of 30
needed for cutover". A sender shows NOT SENDING TO NEW until step 8 is done
for it; MISSING ON NEW is the one to chase.

## Cutover (later, after 30 matching days)

Stop the old service; in `appsettings.json` set UDP to 514 and TCP to 1468
(and 601 if used); `.\SyslogServer.exe uninstall`, then `install` again so the
firewall rules follow the new ports; remove the second destination from the
senders. Detailed steps will come with the cutover release.

## Where things are

| What | Where |
| --- | --- |
| Program and settings | `C:\SyslogV2` |
| Status (every 5 s) | `D:\SyslogV2\status.json` |
| Service log (daily files, 90 days) | `D:\SyslogV2\logs` |
| Errors and warnings | also Event Viewer, Windows Logs, Application, source SyslogServerV2 |
| Comparison and replay reports | `D:\SyslogV2\compare` |
| Spool (only while the database is down) | `D:\SyslogV2\spool` |
| Rows the database refused (kept, never deleted) | `D:\SyslogV2\spool\quarantine` |

## Commands

| Command | What it does |
| --- | --- |
| `SyslogServer.exe` | Runs in this window (Ctrl+C stops it cleanly) |
| `check` | Settings, database connection, folders, certificate |
| `selftest` | Parser, framing, masking, 4,941-message golden corpus |
| `replay [days]` | Old server's real messages through the new parser (read-only) |
| `compare [day or N]` | Old versus new, per sender |
| `send-test [host] [udp/tcp/tls] [port] [count]` | Sends test messages |
| `loadtest [full]` | Load test against the running service, after checking it is ours |
| `verify-db "<admin>" ["<reader>"]` | Storage tests, for a TEST database only |
| `install` / `uninstall` | The Windows service, firewall rules and daily comparison |
| `version` | Version |
