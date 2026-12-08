# Witness

*Every event, on the record.*

An in-house syslog server for Windows Server: PostgreSQL storage with a tamper-evident hash chain, daily and weekly audit reports mapped to NIST SP 800-53 Rev 5, nightly backups with continuous WAL archiving and a weekly automatic restore test, e-mail health alerts, review sign-off with a copy-ready logbook entry, and per-host daily log files. Real-time alerts by e-mail and Windows notifications (Witness Notifier). Upgrades are one command.


| Folder | What it is |
|---|---|
| `net/` | **The server.** C# on .NET 10, runs as a Windows service. See `net/README.md` and `net/INSTALL.md`. |
| `v2/` | Python reference version, the database schema (`v2/schema/`) and helper tools. The C# parser matches it on every frame of the golden test set. |

The repo holds no credentials. Every connection string in it is a `CHANGE_ME` placeholder, and the real values stay on the server.
