# Witness: installing beside the production server

Release 0.5.0. The new server runs on the SAME machine as the current
(production) syslog server until cutover, on its own ports, so the two never
compete: the current server keeps UDP 514; the new one uses UDP 5514 and
TCP 5468. Everything is one program, `SyslogServer.exe`, plus PostgreSQL.

## Upgrading to 0.5.0 (the production server today)

0.5.0 = 0.4.0 (the daily report and the weekly audit packet, e-mailed and saved;
a fix for a false "chain link broken" in the integrity check) plus backups and
health alerts. Collection is unchanged. Upgrading from 0.3.x takes about ten
minutes; backups are set up afterwards (next section).

1. **Stop the service:** `Stop-Service SyslogServerV2`
2. **Copy the new files** from the zip's `witness_0.5.0` folder over
   `C:\SyslogV2`, **except `appsettings.json`**: keep yours. If you have edited
   `watchlist.json`, keep yours too.
3. **Update the database** (PowerShell as administrator, in `C:\SyslogV2`). Skip if
   0.4.0 was installed:

       & "C:\Program Files\PostgreSQL\18\bin\psql.exe" -U postgres -d syslog -f schema\002_reports.sql

   It ends with `COMMIT`. It adds two report tables and replaces the integrity
   check; no message is touched.
4. **Settings.** Open the new `appsettings.json` from the zip next to yours and
   copy into yours the sections you do not have yet: `"Reports"`, `"Email"`,
   `"Backup"`, `"Health"` (after `"Compare"`). Fill in `Email` with the values
   from the `[email]` section of the old server's `config.ini`: server, port,
   from, the same recipients, and the user name and password if it uses them.
   Set `"Enabled": true` in `Email`. For hMailServer on this machine,
   `"Server": "localhost"`, `"Port": 25`, `"Security": "None"` is usual.
   Leave `Backup` disabled for now.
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
   and e-mails them. Reports land in `D:\SyslogV2\reports\daily` and
   `...\weekly`, each with a `.sha256` file whose hash is also in the database
   audit log, so a report shown later can be proven unaltered.
7. **Health alerts** start by themselves (they use the same e-mail). A problem
   is e-mailed when it appears, again every 6 hours while it lasts, and once
   more when it is fixed. `.\SyslogServer.exe health` runs the checks once.

The weekly packet's "baseline" rules (unusual volume for a host) need two
weeks of history before they flag anything; until then they say so.

## Setting up backups (once, about fifteen minutes)

Every night Witness takes a compressed base backup of the database, and
PostgreSQL copies every 16 MB of changes (WAL) to the backup folder as soon as
it is written, and at least every 15 minutes. Together they can bring the
database back to any minute, losing at most the last 15. Every Sunday Witness
proves it: it restores the newest backup plus all the WAL since into a
temporary copy on a spare port, checks that its hash chain is identical to the
live one and that its integrity verifies, then deletes it. It e-mails the result.

**Where:** pick a folder on a different disk from the database if there is
one (a disk failure then cannot take both). It needs room for about 15 nights
of compressed backups plus WAL, and the weekly test needs free room for one
full uncompressed copy of the database. Put the folder in `Backup:Directory`
in `appsettings.json` first (the default is `D:\WitnessBackup`).

PowerShell as administrator, in `C:\SyslogV2`:

1. **Folders, permissions, pg_hba.conf:**

       .\SyslogServer.exe backup setup

   It creates the folders, lets the Witness service write to them and the
   PostgreSQL service write the WAL folder, and allows the backup role to
   connect from this machine (keeping the old pg_hba.conf beside it). It then
   prints the next three commands with your paths filled in; copy them as
   they are. They are, in short:
2. **Run schema 003** (creates the `syslog_backup` role, turns WAL archiving
   on, adds the `backup_runs` table), **set the backup role's password**, and
   **restart PostgreSQL**. While PostgreSQL restarts (a few seconds) Witness
   keeps messages in its spool and writes them when it is back; the old server
   is not affected.
3. **Settings:** in `appsettings.json`, `Backup` section, put the
   syslog_backup password in place of `CHANGE_ME` and set `"Enabled": true`.
4. **Check and prove it:**

       .\SyslogServer.exe backup check
       .\SyslogServer.exe backup now
       .\SyslogServer.exe backup test-restore
       Restart-Service SyslogServerV2

   `backup check` should end with "Ready." `test-restore` takes a few minutes
   per 10 GB of database and should say PASSED. From then on everything runs
   by itself: base backup at 01:30, restore test Sunday 03:00, old backups
   removed after 14 days (always keeping the last 3 good ones).

`.\SyslogServer.exe backup list` shows the backups, recent runs and the WAL archive.

## Restoring the database (only after a failure)

Make the restored data folder first; this changes nothing:

    .\SyslogServer.exe backup prepare-restore D:\PostgreSQL\data-restored

or, to go back to just before a moment (for example before something was
deleted), in local time:

    .\SyslogServer.exe backup prepare-restore D:\PostgreSQL\data-restored --until "2026-12-08 16:08"

Then swap it in:

1. `Stop-Service SyslogServerV2`, then stop PostgreSQL (`Stop-Service postgresql-x64-18`).
2. Rename the live data folder (for example `data` to `data-broken`), and
   rename `data-restored` to `data`. Keep `data-broken` until all is well.
3. Give PostgreSQL's service account the folder (as `backup setup` reported it,
   normally `NT AUTHORITY\NetworkService`):
   `icacls D:\PostgreSQL\data /grant "NT AUTHORITY\NetworkService:(OI)(CI)F" /T`
4. Start PostgreSQL. It replays the archived WAL (watch its log folder) and
   then opens. `.\SyslogServer.exe check`, then `Start-Service SyslogServerV2`.
5. Take a fresh base backup at once: `.\SyslogServer.exe backup now`.

Rehearsed in the lab: restoring to 16:08 gave exactly the 254,581 messages
stored before 16:08 and none of the 500 that came after, with the integrity
chain intact.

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

Unzip `witness_0.5.0.zip` anywhere. It contains one folder,
`witness_0.5.0`. Copy **the contents of that folder** into `C:\SyslogV2`,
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
| Health (current problems, updated every minute) | `D:\SyslogV2\health.json` |
| Backups: base backups, WAL archive, restore test | `Backup:Directory` (default `D:\WitnessBackup`): `base`, `wal`, `restore-test` |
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
| `health` | Runs the health checks once and lists any problem |
| `backup setup` | (as administrator, once) backup folders, permissions, pg_hba.conf |
| `backup check` | Everything backups depend on, one line each |
| `backup now` | Takes a base backup now |
| `backup test-restore` | Restores the newest backup into a temporary copy and checks it |
| `backup list` | Backups on disk, recent runs, the WAL archive |
| `backup prepare-restore <folder> [--until "yyyy-MM-dd HH:mm"]` | Builds a restored data folder for a real restore |
| `install` / `uninstall` | The Windows service, firewall rules and daily comparison |
| `version` | Version |
