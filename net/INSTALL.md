# Witness: installing beside the production server

Release 0.4.0. The new server runs on the SAME machine as the current
(production) syslog server until cutover, on its own ports, so the two never
compete: the current server keeps UDP 514; the new one uses UDP 5514 and
TCP 5468. Everything is one program, `SyslogServer.exe`, plus PostgreSQL.

## Upgrading from 0.3.x to 0.4.0 (the production server today)

0.4.0 adds the daily report and the weekly audit packet (e-mailed and saved),
and fixes a false "chain link broken" in the integrity check. Collection is
unchanged. About ten minutes:

1. **Stop the service:** `Stop-Service SyslogServerV2`
2. **Copy the new files** from the zip's `witness_0.4.0` folder over
   `C:\SyslogV2`, **except `appsettings.json`**: keep yours. If you have edited
   `watchlist.json`, keep yours too (it is new in 0.4.0, so the first time there
   is nothing to keep).
3. **Update the database** (PowerShell as administrator, in `C:\SyslogV2`):

       & "C:\Program Files\PostgreSQL\18\bin\psql.exe" -U postgres -d syslog -f schema\002_reports.sql

   It ends with `COMMIT`. It adds two report tables and replaces the integrity
   check; no message is touched.
4. **Settings.** Open the new `appsettings.json` from the zip next to yours and
   copy its `"Reports"` and `"Email"` sections into yours (after `"Compare"`).
   Fill in `Email` with the values from the `[email]` section of the old
   server's `config.ini`: server, port, from, the same recipients, and the
   user name and password if it uses them. Set `"Enabled": true`.
   For hMailServer on this machine, `"Server": "localhost"` and `"Port": 25`
   with `"Security": "None"` is usual.
5. **Check, then start:**

       .\SyslogServer.exe check
       .\SyslogServer.exe watchlist
       .\SyslogServer.exe test-email
       Start-Service SyslogServerV2

   `test-email` shows each step of the conversation with hMailServer and says
   OK or exactly what was refused. `watchlist` checks the rule file and writes
   `WATCHLIST.md`, the readable list of all 85 rules and their NIST controls.
6. **First reports:** within a minute of starting, the service makes every
   daily report it has data for (up to 14 days back) and last week's packet,
   and e-mails them. Or make one by hand without e-mail:

       .\SyslogServer.exe report daily --no-email

   Reports land in `D:\SyslogV2\reports\daily` and `...\weekly`. Each has a
   `.sha256` file, and its hash is recorded in the database audit log, so a
   report shown later can be proven unaltered.

The weekly packet's "baseline" rules (unusual volume for a host) need two
weeks of history before they flag anything; until then they say so.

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

Unzip `witness_0.4.0.zip` anywhere. It contains one folder,
`witness_0.4.0`. Copy **the contents of that folder** into `C:\SyslogV2`,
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
    & $psql -U postgres -d syslog -f schema\002_reports.sql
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
    & $psql -U postgres -d syslog -f schema\002_reports.sql

and set the two passwords again (end of step 3).

## 7. Install the service

PowerShell as administrator, in `C:\SyslogV2`:

    .\SyslogServer.exe install

One line per step. It registers the "Witness Syslog Server" service (service name SyslogServerV2) (automatic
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

- RHEL (rsyslog): a second forwarding action to `SERVER_IP` TCP 5468 with its
  own disk-assisted queue (`queue.type="LinkedList"`), placed beside the
  existing forwarding action, plus
  `semanage port -a -t syslogd_port_t -p tcp 5468` so SELinux allows the port.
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
| Daily reports and weekly audit packets (kept 730 days) | `D:\SyslogV2\reports` |
| Watchlist rules (edit to tune) and the readable list | `C:\SyslogV2\watchlist.json`, `WATCHLIST.md` |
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
| `report daily [YYYY-MM-DD]` | Makes (or re-makes) a day's report; yesterday if no date |
| `report weekly [a date in the week]` | Makes the weekly audit packet; last week if no date |
| `report due` | Makes every report that is due and missing, as the service does |
| `... --no-email` | Add to any `report` command to save without e-mailing |
| `test-email` | Sends one test message and shows each step |
| `watchlist` | Checks `watchlist.json` and writes `WATCHLIST.md` |
| `install` / `uninstall` | The Windows service, firewall rules and daily comparison |
| `version` | Version |
