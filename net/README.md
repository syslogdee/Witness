# Witness (C# / .NET 10)

*Every event, on the record.*

The production code base of the new syslog server, replacing the Python
version in `v2/` (which stays as the reference implementation and test oracle).
See the plan's "Design decisions" section, D1, for why C#.

## Layout

| Project | What it is |
| --- | --- |
| `src/Syslog.Core` | Message record, parser (RFC 5424, RFC 3164, Cisco, Windows forwarders), RFC 6587 framing, masking |
| `src/Syslog.Storage` | PostgreSQL store: batched binary COPY, disk spool (same format as the Python version), split-and-quarantine of bad rows, integrity chain, partition upkeep |
| `src/Syslog.Collector` | UDP, TCP and TLS listeners; per-listener counters; a listener loop can never be stopped by what a sender sends |
| `src/Syslog.Service` | `SyslogServer.exe`: the Windows service, plus the report scheduler, and the commands check, selftest, verify-db, send-test, loadtest, compare, replay, report, test-email, watchlist, install, uninstall |
| `src/Syslog.Reports` | Daily report and weekly audit packet: watchlist (`catalog/watchlist.json`, 85 rules mapped to NIST SP 800-53 Rev 5), one-pass analyzer, HTML and CSV writers, e-mail (MailKit), scheduled jobs with catch-up and an audit trail |
| `src/Syslog.Ops` | Backups (nightly pg_basebackup, WAL archive retention, the weekly restore test into a temporary instance, prepare-restore for a real or point-in-time restore) and the health monitor (rules and the alert state: new, reminder, fixed) |
| `src/Witness.Notifier` | Windows tray app: notifications for new alerts, read from alerts.json |
| `src/Syslog.Verify` | The checks, shared by the test suite and the shipped .exe, and the golden corpus |
| `tests/Syslog.Tests` | xUnit: one test per core check, plus the storage checks against a test database |
| `tests/Syslog.SelfTest` | Developer harness: `--parity` for comparing with the Python reference |

The database schema is shared with the Python version (`v2/schema/*.sql`, shipped in the release as `schema/`). 002 adds the report tables and the corrected `verify_integrity()`.

## Testing

    dotnet test                                   # needs SYSLOG_TEST_WRITER and SYSLOG_TEST_ADMIN
    dotnet test --filter Category!=Database       # no database

Lab results for 0.3.0 (2 cores, 7 GB, PostgreSQL 16): 29 of 29 tests, run twice in a row
with the database verifying clean afterwards; storage checks including a PostgreSQL
restart mid-stream with no loss; through the running service, all 33,360 messages at
556/s, all 50,000 in a 5,000/s burst, and 100,000 over TCP at about 15,000/s.

Added in 0.4.0: a storage check that one day's integrity verifies clean when its batches
are not consecutive in the chain (it fails on the 0.3.x function, passes on the fix), and
the reports run end to end on a mock week (6,441 messages, 56 senders): every planted
incident found, the packet e-mailed with its CSVs and hash file through a local SMTP server.

Added in 0.5.0: 15 tests of the backup and health logic (WAL names as PostgreSQL computes
them, pruning, every health rule, the alert state, the pg_hba.conf edit, the restore
configuration). In the lab with archiving on: a base backup, the restore test passing
(hash chain identical to live, rolled forward through the WAL archive), the test reproducing
and then surviving a slow recovery, a point-in-time restore exact to the minute, and the
health monitor e-mailing "database unreachable" during a PostgreSQL outage and "fixed"
after it, with every message from the outage written from the spool.

Added in 0.6.0: the one-command upgrade (settings merge and config.ini import), fully
automatic backup setup, correlations (failures then success, password spray, new account then
privileged change, logging turned off then activity), failed-login bursts at 3 in 30 minutes,
the logbook entry and logbook items in both reports, review sign-off (schema 004), host names,
and per-host daily log files sealed with SHA-256 manifests. 55 tests.

Added in 0.7.0: real-time alerts (the watchlist and correlations evaluated live through the
same RuleMatcher as the reports, one alert per incident, e-mail with an hourly cap and digest,
schema 005) and Witness Notifier (WinForms tray app reading alerts.json). Fixed: a message with
a NUL byte made convert_from fail the whole report query; raw is now decoded in Witness.
64 tests.

Added in 0.8.0: the web console hosted in the service (console setup: certificate, firewall,
first admin), https required off localhost, a generated token-signing key separate from the
bootstrap secret (off by default, closed once an Admin exists), security headers; live view and
search on indexes ((received_at, id) cursor; full-text with ILIKE confirmation); routing reloads
on a timer, actions through a bounded queue with a per-rule rate, program arguments passed one
by one, log-file actions kept inside Routing:LogDirectory. 132 tests.

## Releasing

On the authorized connected Windows build host, with the .NET 10 SDK and Node 22:

    .\build-release.ps1

This builds and tests the solution, publishes both self-contained executables,
builds the UI, executes the published server's self-test and packages
`artifacts/witness_0.18.5.zip` with an internal SHA-256 manifest and a separate
ZIP hash. The GitHub Actions workflow is an alternative build route (manual trigger
or push to the isolated maintenance/restore-reliability branch); it does not publish a release. The ZIP requires separate lab
PostgreSQL and Windows upgrade validation before production promotion.

## Build rules

- .NET 10 (long-term support until November 2028), C# latest, nullable references on.
- Warnings are errors; Microsoft's code analyzers at `latest-recommended`.
- Invariant globalization, deterministic builds.
- Released as one self-contained `win-x64` .exe: nothing to install on the server.

## Golden corpus

`src/Syslog.Verify/golden/` holds 4,941 frames (real-shaped messages from
every sender type plus deliberately mangled copies) and the exact fields the
reference parser produces for each. The C# parser must match every one, so a
change that alters parsing anywhere fails the build. Regenerate `expected.txt`
only for an intended change, and record why.

