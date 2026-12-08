using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Syslog.Ops;

namespace Syslog.Service;

/// <summary>The backup and health commands.</summary>
public static class OpsCommands
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    public static async Task<int> BackupAsync(Settings s, string[] args)
    {
        ArgumentNullException.ThrowIfNull(s);
        ArgumentNullException.ThrowIfNull(args);
        var b = new Backups(s.Database.ConnectionString, s.Backup, NullLogger.Instance);
        switch (args.FirstOrDefault()?.ToLowerInvariant())
        {
            case "setup":
                return OperatingSystem.IsWindows() ? Setup(s) : NotWindows();
            case "check":
                return await CheckAsync(s).ConfigureAwait(false);
            case "now":
            {
                Console.WriteLine($"Taking a base backup into {s.Backup.BaseDir} ...");
                var r = await b.RunBaseAsync(CancellationToken.None).ConfigureAwait(false);
                Console.WriteLine(r.Ok ? "  OK: " + r.Summary : "  FAILED: " + r.Error);
                return r.Ok ? 0 : 1;
            }
            case "test-restore":
            {
                Console.WriteLine("Restoring the newest base backup and the archived WAL into a temporary PostgreSQL instance");
                Console.WriteLine($"on port {s.Backup.RestoreTestPort}, in {s.Backup.RestoreDir}. This takes a while on a big database...");
                var r = await b.RestoreTestAsync(CancellationToken.None).ConfigureAwait(false);
                Console.WriteLine(r.Ok ? "  PASSED: " + r.Summary : "  FAILED: " + r.Error);
                return r.Ok ? 0 : 1;
            }
            case "prepare-restore":
            {
                var rest = args.Skip(1).ToList();
                DateTime? until = null;
                var u = rest.FindIndex(a => a.Equals("--until", StringComparison.OrdinalIgnoreCase));
                if (u >= 0 && u + 1 < rest.Count)
                {
                    until = DateTime.ParseExact(rest[u + 1], "yyyy-MM-dd HH:mm", Inv, DateTimeStyles.AssumeLocal);
                    rest.RemoveRange(u, 2);
                }
                if (rest.Count != 1)
                {
                    Console.WriteLine("Usage: SyslogServer.exe backup prepare-restore <new folder> [--until \"yyyy-MM-dd HH:mm\"]");
                    return 2;
                }
                Console.WriteLine(await b.PrepareRestoreAsync(rest[0], until, CancellationToken.None).ConfigureAwait(false));
                Console.WriteLine("Nothing else was changed. INSTALL.md, \"Restoring the database\", has the steps to put it in place.");
                return 0;
            }
            case "list":
            {
                foreach (var x in b.List())
                {
                    Console.WriteLine($"  {x.Name,-24} {x.TakenUtc.ToLocalTime():yyyy-MM-dd HH:mm}  {Backups.Mb(x.Bytes),9}  {(x.Complete ? "complete" : "INCOMPLETE")}");
                }
                Console.WriteLine();
                Console.WriteLine("Recent runs:");
                foreach (var r in await b.RecentRunsAsync(12, CancellationToken.None).ConfigureAwait(false))
                {
                    Console.WriteLine($"  {r.Started.ToLocalTime():yyyy-MM-dd HH:mm}  {r.Kind,-12} {r.Status,-7} {r.Name}{(r.Error is null ? "" : "  " + r.Error)}");
                }
                var wal = Directory.Exists(s.Backup.WalDir) ? new DirectoryInfo(s.Backup.WalDir).GetFiles() : [];
                Console.WriteLine();
                Console.WriteLine($"Archived WAL: {wal.Length} file(s), {Backups.Mb(wal.Sum(f => f.Length))}, newest {wal.MaxBy(f => f.LastWriteTimeUtc)?.LastWriteTime.ToString("yyyy-MM-dd HH:mm", Inv) ?? "none"}");
                return 0;
            }
            default:
                Console.WriteLine("Usage: SyslogServer.exe backup setup | check | now | test-restore | list | prepare-restore <folder> [--until \"yyyy-MM-dd HH:mm\"]");
                return 2;
        }
    }

    private static int NotWindows()
    {
        Console.WriteLine("backup setup is for the Windows server. Elsewhere: create the backup folders, let PostgreSQL write to the wal folder, and allow replication for syslog_backup in pg_hba.conf.");
        return 2;
    }

    /// <summary>
    /// As administrator: creates the backup folders, lets the Witness service write to them and
    /// PostgreSQL's service write the WAL archive, adds a replication line for syslog_backup to
    /// pg_hba.conf if none allows it, and prints the remaining steps.
    /// </summary>
    [SupportedOSPlatform("windows")]
    private static int Setup(Settings s)
    {
        using (var id = WindowsIdentity.GetCurrent())
        {
            if (!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
            {
                Console.WriteLine("Run this in PowerShell opened as administrator.");
                return 1;
            }
        }
        var services = PgTools.PostgresServices();
        var pg = services.Count > 0 ? services[0] : null;
        if (pg is null)
        {
            Console.WriteLine("No PostgreSQL service was found.");
            return 1;
        }
        var witness = PgTools.ServiceAccount(Commands.ServiceName) ?? @"NT AUTHORITY\LocalService";
        Console.WriteLine($"PostgreSQL service: {pg.Name}, account {pg.Account}");
        Console.WriteLine($"  data folder {pg.DataDir}");
        Console.WriteLine($"Witness service account: {witness}");
        var ok = true;
        void Step(string what, Func<(bool, string)> act)
        {
            var (good, detail) = act();
            ok &= good;
            Console.WriteLine($"  {(good ? "OK  " : "FAIL")} {what}{(detail.Length > 0 ? ": " + detail : "")}");
        }
        foreach (var d in new[] { s.Backup.Directory, s.Backup.BaseDir, s.Backup.WalDir, s.Backup.RestoreDir })
        {
            Step($"folder {d}", () => { Directory.CreateDirectory(d); return (true, ""); });
        }
        Step($"Witness ({witness}) may write to {s.Backup.Directory}", () => Icacls(s.Backup.Directory, witness));
        Step($"PostgreSQL ({pg.Account}) may write to {s.Backup.WalDir}", () => Icacls(s.Backup.WalDir, pg.Account));
        if (!string.Equals(Path.GetFullPath(s.Backup.RestoreDir), Path.GetFullPath(Path.Combine(s.Backup.Directory, "restore-test")), StringComparison.OrdinalIgnoreCase))
        {
            Step($"Witness may write to {s.Backup.RestoreDir}", () => Icacls(s.Backup.RestoreDir, witness));
        }
        var hba = Path.Combine(pg.DataDir, "pg_hba.conf");
        Step("pg_hba.conf allows syslog_backup to take backups from this machine", () => PgTools.AllowReplication(hba));
        if (!ok)
        {
            return 1;
        }
        var bin = pg.BinDir;
        Console.WriteLine();
        Console.WriteLine("Next (each line can be copied as it is):");
        Console.WriteLine();
        Console.WriteLine($"  & \"{Path.Combine(bin, "psql.exe")}\" -U postgres -d syslog -v backup_dir={s.Backup.Directory.Replace('\\', '/')} -f schema\\003_backup.sql");
        Console.WriteLine($"  & \"{Path.Combine(bin, "psql.exe")}\" -U postgres -c \"\\password syslog_backup\"");
        Console.WriteLine($"  Restart-Service {pg.Name}");
        Console.WriteLine();
        Console.WriteLine("Then in appsettings.json, Backup section: put that password in place of CHANGE_ME and set \"Enabled\": true.");
        Console.WriteLine("Then:  .\\SyslogServer.exe backup check");
        return 0;
    }

    private static (bool, string) Icacls(string dir, string account)
    {
        var psi = new ProcessStartInfo("icacls.exe") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in new[] { dir, "/grant", $"{account}:(OI)(CI)M" })
        {
            psi.ArgumentList.Add(a);
        }
        using var p = Process.Start(psi)!;
        var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode == 0, p.ExitCode == 0 ? "" : output.Trim());
    }

    /// <summary>Checks everything backups depend on, one line each.</summary>
    public static async Task<int> CheckAsync(Settings s)
    {
        ArgumentNullException.ThrowIfNull(s);
        var ok = true;
        void Line(bool good, string text)
        {
            ok &= good;
            Console.WriteLine($"  {(good ? "PASS" : "FAIL")}  {text}");
        }
        Console.WriteLine("Backup check");
        Line(s.Backup.Enabled, s.Backup.Enabled ? "Backup:Enabled is true" : "Backup:Enabled is false (nothing runs on schedule)");
        var bin = PgTools.FindBin(s.Backup.PgBin);
        Line(bin is not null && File.Exists(PgTools.Exe(bin, "pg_basebackup")) && File.Exists(PgTools.Exe(bin, "pg_ctl")),
             bin is null ? "PostgreSQL bin folder not found (set Backup:PgBin)" : $"PostgreSQL programs in {bin}");
        foreach (var d in new[] { s.Backup.BaseDir, s.Backup.WalDir, s.Backup.RestoreDir })
        {
            var good = Directory.Exists(d) && CanWrite(d);
            Line(good, good ? $"{d} exists and is writable" : $"{d} is missing or not writable (run: backup setup)");
        }
        try
        {
            var cs = new NpgsqlConnectionStringBuilder(s.Backup.ConnectionString) { Database = "postgres", Timeout = 10 };
            await using var c = new NpgsqlConnection(cs.ConnectionString);
            await c.OpenAsync().ConfigureAwait(false);
            await using var cmd = new NpgsqlCommand("SELECT rolreplication FROM pg_roles WHERE rolname = current_user", c);
            var repl = (bool)(await cmd.ExecuteScalarAsync().ConfigureAwait(false))!;
            Line(repl, repl ? $"{cs.Username} signs in and may take backups" : $"{cs.Username} signs in but has no REPLICATION (run schema 003)");
        }
        catch (Exception e) when (e is NpgsqlException or ArgumentException)
        {
            Line(false, $"cannot sign in as the backup role: {e.Message}");
        }
        try
        {
            await using var c = new NpgsqlConnection(s.Database.ConnectionString);
            await c.OpenAsync().ConfigureAwait(false);
            await using var cmd = new NpgsqlCommand("""
                SELECT current_setting('archive_mode'), current_setting('archive_library'),
                       current_setting('basic_archive.archive_directory', true),
                       archived_count, last_archived_wal, last_archived_time, failed_count, last_failed_time,
                       (SELECT count(*) FROM pg_tables WHERE schemaname='syslog' AND tablename='backup_runs')
                  FROM pg_stat_archiver
                """, c);
            await using var rd = await cmd.ExecuteReaderAsync().ConfigureAwait(false);
            await rd.ReadAsync().ConfigureAwait(false);
            Line(rd.GetInt64(8) == 1, "schema 003 is applied (backup_runs)");
            Line(rd.GetString(0) != "off" && rd.GetString(1) == "basic_archive",
                 $"WAL archiving: archive_mode={rd.GetString(0)}, archive_library={rd.GetString(1)}{(rd.GetString(0) == "off" ? " (restart PostgreSQL after schema 003)" : "")}");
            var dir = rd.IsDBNull(2) ? "" : rd.GetString(2);
            var same = dir.Length > 0 && string.Equals(Path.GetFullPath(dir), Path.GetFullPath(s.Backup.WalDir), StringComparison.OrdinalIgnoreCase);
            Line(same, $"PostgreSQL archives to {(dir.Length > 0 ? dir : "(not set)")}{(same ? "" : $", but Witness expects {s.Backup.WalDir}")}");
            var failedLater = !rd.IsDBNull(7) && (rd.IsDBNull(5) || rd.GetDateTime(7) > rd.GetDateTime(5));
            Line(!failedLater, failedLater ? $"archiving is FAILING (failed {rd.GetInt64(6)} times; last at {rd.GetDateTime(7).ToLocalTime():yyyy-MM-dd HH:mm})"
                                           : $"archiving works: {rd.GetInt64(3)} segment(s) archived{(rd.IsDBNull(4) ? "" : $", last {rd.GetString(4)} at {rd.GetDateTime(5).ToLocalTime():yyyy-MM-dd HH:mm}")}");
        }
        catch (NpgsqlException e)
        {
            Line(false, $"cannot read archiving state: {e.Message}");
        }
        Console.WriteLine(ok ? "Ready. Next: backup now, then backup test-restore." : "Fix the FAIL lines above.");
        return ok ? 0 : 1;
    }

    private static bool CanWrite(string dir)
    {
        try
        {
            var f = Path.Combine(dir, ".witness-write-test");
            File.WriteAllText(f, "");
            File.Delete(f);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public static async Task<int> HealthAsync(Settings s)
    {
        ArgumentNullException.ThrowIfNull(s);
        var monitor = new HealthMonitor(s);
        var (problems, events, _) = await monitor.CheckAsync(CancellationToken.None).ConfigureAwait(false);
        if (problems.Count + events.Count == 0)
        {
            Console.WriteLine("Healthy: collection, database, disks" + (s.Backup.Enabled ? ", archiving and backups" : "") + " all OK.");
            return 0;
        }
        foreach (var p in problems.Concat(events))
        {
            Console.WriteLine("  PROBLEM  " + p.Text);
        }
        return 1;
    }
}
