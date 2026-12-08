# Witness

*Every event, on the record.*

An in-house syslog server for Windows Server.


| Folder | What it is |
|---|---|
| `net/` | **The server.** C# on .NET 10, runs as a Windows service. See `net/README.md` and `net/INSTALL.md`. |
| `v2/` | Python reference version, the database schema (`v2/schema/`) and helper tools. The C# parser matches it on every frame of the golden test set. |

The repo holds no credentials. Every connection string in it is a `CHANGE_ME` placeholder, and the real values stay on the server.
