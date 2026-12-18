# Witness 0.18.5 maintenance candidate

**Status: source-only preview based on supplied Witness 0.18.4. Not approved for production.** The candidate assembly version is 0.18.5; no schema migration is included. The original source and supplied release archive were not changed. No production service, database, GitHub branch or backup files were accessed or changed.

## Why this change

Reported behavior: a restore reaches PostgreSQL "ready to accept connections" and exits recovery, yet Witness's command does not complete; multiple historical rows remain running, and health continues to show an earlier connection failure. These symptoms do not prove the exact root cause. The baseline code has an unbounded restored SQL timeout, a child-process wait that can block on inherited redirected handles, and inherited PostgreSQL settings that can override the restored data directory. The changes address these independent hazards.

## Changes
- Explicit stages in the service log and manual backup command. A stage is the last action begun, not a percentage or proof it finished.
- Exclusive file lock in the shared backup root for manual/scheduled backups, restore tests, retention during backup and prepare-restore. The file remains on disk; only its open handle is the lock.
- Whole-job cancellation deadline; PostgreSQL launcher exit wait independent of child stdout/stderr EOF; bounded output-tail collection and stop attempts.
- Restore into a fresh unique directory with validation of production data path and port, checksums and required files, safe tar extraction, dedicated HBA/ident/config, explicit local data directory and port, archive disabled, no inherited preload/include settings, loopback-only listening. Validate the connected copy before running integrity queries. Require confirmed shutdown; preserve failed artifacts.
- Final run status recorded using a separate bounded database connection, only against a running row. Reconcile abandoned running rows after job limit plus five minutes while holding the lock; retain history, mark interrupted rows failed and record reason.
- Retry spacing based on completed failure time; maximum three failed attempts per schedule window. Health flags missing or unreadable backup history and stale jobs, honors disabled restore tests, and marks old health files unknown rather than green.
- Required archives checked for completeness; WAL segment size read from PostgreSQL rather than assuming 16 MB. Retention still follows existing policy; incomplete backups may be pruned later under that policy.
- Unit tests for config isolation, path/port conflict, lock, stale PID, checksum failure, tar links, retry, health and process output.

## Release build and upgrade changes (second development pass)

- Revised 0.18.5 fixes an upgrade preflight false positive: the live PostgreSQL Windows service may use pg_ctl runservice. Instead of checking every pg_ctl process name, require the configured restore port to be free, retain PID-file checks, and check for active backup/Witness processes. Never stop the live PostgreSQL service to satisfy this guard.

- Version metadata and INSTALL.md now refer to 0.18.5.
- New `net/build-release.ps1` builds on Windows, requires a .NET 10 SDK, Node.js/npm and the approved locked dependency feeds. It generates the self-contained server and notifier, UI, schema, collectors, watchlist, golden corpus, checksum file and ZIP. No production data belongs in the source checkout.
- Optional manually triggered GitHub Actions workflow (also runs on pushes to the isolated maintenance/restore-reliability branch so the first build does not require a merge to main): `.github/workflows/build-witness.yml`. It uploads an artifact to the workflow run only, not a GitHub release or production target. It is unexecuted here.
- The upgrade verifies all files in a separate extracted release against the manifest; refuses extra files, missing required members, tampered files and linked paths. SHA-256 detects corruption; the trusted separate ZIP hash and approved transfer process are still required for authenticity.
- Upgrade preflight checks for restore PID files and PostgreSQL backup processes before stopping; after stopping it checks for remaining Witness processes before copying. The shared lock is held during the upgrade. Old binaries do not honor that lock. If an old restore is still active or a stale PID remains, stop and verify safely; do not blindly delete the PID or kill PostgreSQL. If the service had already stopped, explicitly restore service availability under the approved procedure.
- This retains the existing (non-transactional) copy, settings merge and schema update behavior. It is not a full automatic rollback system. A failed copy or schema step may require operator recovery from the preserved install and configuration.

## Before building / testing

Use a disposable Windows lab matching production: PostgreSQL 18 (ideally same installed minor release), Witness service identity Local Service, equivalent permissions, copied or synthetic backup/test data, and comparable PostgreSQL settings. Do not transfer actual classified or sensitive logs or credentials to an online machine. Source can be built on the approved connected build host then moved using authorized media. No new packages or schema changes.

From repository root (PowerShell):
```powershell
Set-Location net
dotnet --info
dotnet restore SyslogServer.sln --locked-mode
dotnet build SyslogServer.sln -c Release --no-restore
dotnet test SyslogServer.sln -c Release --no-build --filter 'Category!=Database'
```

Run the repository's documented database tests on an isolated seeded test DB (see net/README.md; set the test writer/admin connection strings locally). Do not use production DB connection strings for a test suite. The Windows release script runs the non-database checks (not the lab database tests), publishes both binaries, builds the UI, self-tests the packaged server, generates the SHA-256 manifest and creates the original ZIP layout. Use it on an authorized connected Windows build host (with .NET 10 and Node 22):
```powershell
.\build-release.ps1
Get-FileHash .\artifacts\witness_0.18.5.zip -Algorithm SHA256
```
Retain exact build logs, hashes, full output and promotion approval. Windows integration is not replaceable by a successful unit test run.

## Lab acceptance checklist

1. Use a backup rooted on a test-only volume; set distinct PostgreSQL data directory and restore port (e.g. 55432), and ensure enough free capacity (the test intentionally requires 120% of manifest data size plus 4 GiB). Verify the configured role can read data_directory (schema 003 grants pg_read_all_settings to syslog_writer).
2. Create backup with normal setup in the lab; ensure actual archive WAL is readable and SHA256SUMS.txt verifies. Run from the candidate's configured lab installation:
   ```powershell
   .\SyslogServer.exe backup check
   .\SyslogServer.exe backup list
   .\SyslogServer.exe backup test-restore
   ```
3. Expect stages: isolation, checksum validation, base and WAL extraction, private configuration, starting/replay, connection, hash chain, verify integrity, counting, shutdown, recording. A running query can take time; do not infer completion just from a PostgreSQL checkpoint or ready message.
4. While the test is running, inspect only the lab temporary PostgreSQL instance. Confirm actual data_directory points inside the unique restore folder, inet_server_port() = 55432, archive_mode = off, and pg_is_in_recovery() = false after startup. Confirm the production-equivalent lab instance remains on its own directory/port and continues ingesting. Do not connect or stop using a guessed process ID.
5. On success CLI returns 0, latest row is done and has finished_at, error is null, detail contains verification results, temporary instance has stopped and successful work directory has been removed. Health should reflect the newer successful result within its refresh interval if no other problem exists.
6. Induce controlled failures in lab: occupied test port; corrupted copy of a base file; denied permissions; prior PID file; timeout during replay or integrity; manual and scheduled overlap; process interruption. Expect refusal or failed row with detail, no production-directory writes and no unexpected shutdown. For interruption wait past configured deadline plus grace, then allow next scheduler check; ensure abandoned row becomes failed, and retry spacing and caps behave as documented. Test that newer success clears an older restore error, and that stale health JSON is unknown.
7. Verify process launcher on Windows specifically with PostgreSQL pg_ctl, not just an echo test. Validate retention on disposable backup copies including non-default WAL segment sizes. Ensure collection, reports and console still work.

Read-only run history (connect to the **live lab** syslog database, not the recovered copy):
```sql
SELECT id, kind, name, status, started_at, finished_at, error, detail
FROM syslog.backup_runs
ORDER BY id DESC
LIMIT 20;
```
Do not manually rewrite run status, purge WAL, delete PID files or terminate PostgreSQL as a shortcut.

## Deployment gate / rollback

Only after all lab checks pass and change approval is recorded: prepare a full approved release package, preserve the current install/configuration and known-good backup outside the upgrade location, hash and transfer via your authorized DVD ISO process, verify hash on target, plan audit/collection coverage during downtime, stop the old Witness service and ensure all old manual maintenance processes and isolated restore instances are stopped before starting the candidate. Old versions do not honor the new lock. The compiled and lab-approved release is intended to use the standard one-command upgrade: extract witness_0.18.5.zip to C:\witness_0.18.5 and run .\SyslogServer.exe upgrade from that folder in elevated PowerShell. The new command verifies the release checksums and checks maintenance before copying. Do not run the command against production until the lab approves the built package. Follow site-approved service stop/start and binary rollback procedures; no schema change is needed for this candidate. If new code fails, revert to preserved binaries/configuration through that procedure without deleting WAL or overwriting the live PostgreSQL data directory.

## Limitations / outstanding evidence

- Source static review and patch application validation only in this workspace; no .NET 10 SDK, PostgreSQL executable or Windows service access. Unit and integration tests are supplied, not executed here. Build warnings may need correction before release.
- Exact current deployed settings, database sizes, timings, account ACLs and PostgreSQL settings are not yet available. The clean test configuration is deliberately restrictive; custom extensions/preload-dependent installations, external tablespaces, links/junctions, or non-standard authentication may require a dedicated lab-tested restore procedure. The test fails rather than inheriting arbitrary production configuration.
- The lock coordinates new processes using the same backup root only. It does not coordinate different roots, external jobs, or old executables. A stale PID file is intentionally not automatically removed.
- The configured deadline applies to main backup/restore work; bounded shutdown, recording/audit and retention may add time. Failed restore folders remain for inspection; review disk usage and remove them only after verifying the instance is stopped and following retention policy.
- The real disaster-recovery prepare-restore workflow was not redesigned (only coordination added). This candidate is not a claim that real PITR is production-ready or that the observed hang's precise cause is proven.
- Stages appear in CLI/service logs, not as a live GUI progress bar. A stale health file is marked unknown.
