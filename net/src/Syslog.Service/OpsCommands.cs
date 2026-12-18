using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json.Nodes;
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
        var b = new Backups(s.Database.ConnectionString, s.Backup, NullLogger.Instance, Console.WriteLine);
        switch (args.FirstOrDefault()?.ToLowerInvariant())
        {
            case "setup":
                return OperatingSystem.IsWindows() ? await SetupAsync(s).ConfigureAwait(false) : NotWindows();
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
    private static async Task<int> SetupAsync(Settings s)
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
        // Database side: schema 003 (role, archiving, backup_runs), a generated password for the
        // backup role stored in appsettings.json, then a PostgreSQL restart so archiving starts.
        var settingsPath = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        var needSchema = !await HasSchemaAsync(s, 3).ConfigureAwait(false);
        var needPassword = s.Backup.ConnectionString.Contains("CHANGE_ME", StringComparison.Ordinal);
        if (needSchema || needPassword)
        {
            var pw = Upgrade.ReadPassword("  PostgreSQL superuser (postgres) password: ");
            if (needSchema)
            {
                var r = await Upgrade.Psql(pg.BinDir, pw, Path.Combine(AppContext.BaseDirectory, "schema", "003_backup.sql"),
                                           ["-v", "backup_dir=" + s.Backup.Directory.Replace('\\', '/')]).ConfigureAwait(false);
                Step("database: backup role, WAL archiving, backup_runs (schema 003)", () => (r.Ok, r.Ok ? "" : r.Tail(4)));
                if (!r.Ok)
                {
                    return 1;
                }
            }
            var secret = RandomNumberGenerator.GetString("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789", 32);
            try
            {
                var admin = new NpgsqlConnectionStringBuilder(s.Database.ConnectionString) { Username = "postgres", Password = pw, Database = "syslog" };
                await using var c = new NpgsqlConnection(admin.ConnectionString);
                await c.OpenAsync().ConfigureAwait(false);
                await using var cmd = new NpgsqlCommand($"ALTER ROLE syslog_backup PASSWORD '{secret}'", c);
                await cmd.ExecuteNonQueryAsync().ConfigureAwait(false);
                var root = JsonNode.Parse(await File.ReadAllTextAsync(settingsPath).ConfigureAwait(false))!.AsObject();
                var backup = root["Backup"] as JsonObject ?? new JsonObject();
                root["Backup"] = backup;
                var cs = new NpgsqlConnectionStringBuilder(s.Backup.ConnectionString) { Password = secret };
                backup["ConnectionString"] = cs.ConnectionString;
                backup["Enabled"] = true;
                File.Copy(settingsPath, settingsPath + ".before-backup-setup", overwrite: true);
                await File.WriteAllTextAsync(settingsPath, SettingsMerge.Format(root)).ConfigureAwait(false);
                s.Backup.ConnectionString = cs.ConnectionString;
                s.Backup.Enabled = true;
                Step("backup role password generated and stored in appsettings.json; Backup:Enabled set to true", () => (true, ""));
            }
            catch (Exception e) when (e is NpgsqlException or IOException or UnauthorizedAccessException)
            {
                Step("set the backup role password", () => (false, Backups.Plain(e)));
                return 1;
            }
        }
        if (!await ArchivingOnAsync(s).ConfigureAwait(false))
        {
            Console.WriteLine($"  ....  restarting {pg.Name} so that WAL archiving starts (a few seconds; Witness spools meanwhile)");
            try
            {
                using var sc = new System.ServiceProcess.ServiceController(pg.Name);
                sc.Stop();
                sc.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Stopped, TimeSpan.FromMinutes(3));
                sc.Start();
                sc.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Running, TimeSpan.FromMinutes(3));
                await Task.Delay(5000).ConfigureAwait(false);
                Step($"{pg.Name} restarted", () => (true, ""));
            }
            catch (Exception e) when (e is InvalidOperationException or System.ServiceProcess.TimeoutException)
            {
                Step($"restart {pg.Name}", () => (false, e.Message + " (restart it from Services, then run: backup setup again)"));
                return 1;
            }
        }
        Console.WriteLine();
        if (await CheckAsync(s).ConfigureAwait(false) != 0)
        {
            return 1;
        }
        var b = new Backups(s.Database.ConnectionString, s.Backup, NullLogger.Instance, Console.WriteLine);
        Console.WriteLine();
        Console.WriteLine("First base backup...");
        var first = await b.RunBaseAsync(CancellationToken.None).ConfigureAwait(false);
        Console.WriteLine(first.Ok ? "  OK: " + first.Summary : "  FAILED: " + first.Error);
        if (!first.Ok)
        {
            return 1;
        }
        Console.WriteLine("Restore test (proves the backup can be restored; a few minutes per 10 GB)...");
        var test = await b.RestoreTestAsync(CancellationToken.None).ConfigureAwait(false);
        Console.WriteLine(test.Ok ? "  PASSED: " + test.Summary : "  FAILED: " + test.Error);
        try
        {
            using var w = new System.ServiceProcess.ServiceController(Commands.ServiceName);
            if (w.Status == System.ServiceProcess.ServiceControllerStatus.Running)
            {
                w.Stop();
                w.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(60));
                w.Start();
                w.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Running, TimeSpan.FromSeconds(60));
                Console.WriteLine("Witness restarted: nightly backups at " + s.Backup.At + ", restore test every " + s.Backup.RestoreTestDay + " at " + s.Backup.RestoreTestAt + ".");
            }
        }
        catch (Exception e) when (e is InvalidOperationException or System.ServiceProcess.TimeoutException)
        {
            Console.WriteLine("Restart the Witness service yourself so it starts scheduling backups: Restart-Service SyslogServerV2 (" + e.Message + ")");
        }
        return test.Ok ? 0 : 1;
    }

    private static async Task<bool> HasSchemaAsync(Settings s, int version)
    {
        await using var c = new NpgsqlConnection(s.Database.ConnectionString);
        await c.OpenAsync().ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand("SELECT count(*) FROM syslog.schema_version WHERE version = @v", c);
        cmd.Parameters.AddWithValue("v", version);
        return (long)(await cmd.ExecuteScalarAsync().ConfigureAwait(false))! > 0;
    }

    private static async Task<bool> ArchivingOnAsync(Settings s)
    {
        await using var c = new NpgsqlConnection(s.Database.ConnectionString);
        await c.OpenAsync().ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand("SELECT current_setting('archive_mode') <> 'off' AND current_setting('archive_library') = 'basic_archive'", c);
        return (bool)(await cmd.ExecuteScalarAsync().ConfigureAwait(false))!;
    }

    private static (bool, string) Icacls(string dir, string account)
    {
        var psi = new ProcessStartInfo("icacls.exe") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in new[] { dir, "/grant", $"{PgTools.IcaclsAccount(account)}:(OI)(CI)M" })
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

    /// <summary>notifier install | uninstall: Witness Notifier starts at sign-in for every user of this server.</summary>
    public static int Notifier(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("Witness Notifier is for the Windows server.");
            return 2;
        }
        return NotifierWindows(args.FirstOrDefault()?.ToLowerInvariant());
    }

    [SupportedOSPlatform("windows")]
    private static int NotifierWindows(string? what)
    {
        var exe = Path.Combine(AppContext.BaseDirectory, "WitnessNotifier.exe");
        using (var id = WindowsIdentity.GetCurrent())
        {
            if (!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
            {
                Console.WriteLine("Run this in PowerShell opened as administrator.");
                return 1;
            }
        }
        using var run = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run");
        switch (what)
        {
            case "install":
                if (!File.Exists(exe))
                {
                    Console.WriteLine($"{exe} is missing: copy it from the release.");
                    return 1;
                }
                run.SetValue("WitnessNotifier", $"\"{exe}\"");
                Console.WriteLine("Witness Notifier will start at sign-in for every user of this server.");
                Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true })?.Dispose();
                Console.WriteLine("Started for you now: look for the round W in the notification area (it may be under the ^ arrow).");
                Console.WriteLine("Others signed in now get it at their next sign-in. Try it: SyslogServer.exe alerts test");
                return 0;
            case "uninstall":
                run.DeleteValue("WitnessNotifier", throwOnMissingValue: false);
                foreach (var p in Process.GetProcessesByName("WitnessNotifier"))
                {
                    using (p)
                    {
                        p.Kill();
                    }
                }
                Console.WriteLine("Witness Notifier removed from sign-in and closed.");
                return 0;
            default:
                Console.WriteLine("Usage: SyslogServer.exe notifier install | uninstall");
                return 2;
        }
    }

    /// <summary>alerts [N] | open | test | ack id|all --by "Name" [--note "text"]</summary>
    public static async Task<int> AlertsAsync(Settings s, string[] args)
    {
        ArgumentNullException.ThrowIfNull(s);
        ArgumentNullException.ThrowIfNull(args);
        string? Opt(string name)
        {
            var i = Array.FindIndex(args, a => a.Equals(name, StringComparison.OrdinalIgnoreCase));
            return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
        }
        var cmd = args.FirstOrDefault()?.ToLowerInvariant() ?? "20";
        if (cmd == "ack")
        {
            var by = Opt("--by");
            if (args.Length < 2 || string.IsNullOrWhiteSpace(by))
            {
                Console.WriteLine("Usage: SyslogServer.exe alerts ack <id|all> --by \"Name\" [--note \"text\"]");
                return 2;
            }
            var id = args[1].Equals("all", StringComparison.OrdinalIgnoreCase) ? 0 : long.Parse(args[1], Inv);
            var n = await AlertEngine.AcknowledgeAsync(s.Database.ConnectionString, id, by, Opt("--note") ?? "", CancellationToken.None).ConfigureAwait(false);
            Console.WriteLine(n == 0 ? "Nothing to acknowledge (already done, or no such alert)." : $"{n} alert(s) acknowledged by {by}. Recorded in the audit log.");
            AlertEngine.WriteNotifierFile(s.AlertsFile, await AlertEngine.RecentAsync(s.Database.ConnectionString, 200, false, CancellationToken.None).ConfigureAwait(false), s.Alerts.NotifyMinimum);
            return 0;
        }
        if (cmd == "test")
        {
            await using (var c = new NpgsqlConnection(s.Database.ConnectionString))
            {
                await c.OpenAsync().ConfigureAwait(false);
                await using var ins = new NpgsqlCommand(
                    "INSERT INTO syslog.alerts (rule_id, title, severity, host, account, source, first_at, last_at, detail, nist) " +
                    "VALUES ('test', 'Test alert', 'high', @h, 'test', '127.0.0.1', now(), now(), 'A test from SyslogServer.exe alerts test: no action needed', 'SI-4') RETURNING id", c);
                ins.Parameters.AddWithValue("h", Environment.MachineName);
                var id = (long)(await ins.ExecuteScalarAsync().ConfigureAwait(false))!;
                Console.WriteLine($"  test alert #{id} stored");
            }
            var recent = await AlertEngine.RecentAsync(s.Database.ConnectionString, 200, false, CancellationToken.None).ConfigureAwait(false);
            AlertEngine.WriteNotifierFile(s.AlertsFile, recent, s.Alerts.NotifyMinimum);
            Console.WriteLine($"  {s.AlertsFile} updated: Witness Notifier shows it within a few seconds");
            var mailer = new Syslog.Reports.Mailer(s.Email);
            if (mailer.Ready)
            {
                var (subject, html, text) = AlertEngine.Email(recent[0], Environment.MachineName);
                await mailer.SendAsync(subject, html, text, null, null, CancellationToken.None).ConfigureAwait(false);
                Console.WriteLine($"  e-mailed to {string.Join(", ", s.Email.To)}");
            }
            else
            {
                Console.WriteLine("  not e-mailed: e-mail is not set up");
            }
            Console.WriteLine($"Acknowledge it: SyslogServer.exe alerts ack {recent[0].Id} --by \"Name\"");
            return 0;
        }
        var open = cmd == "open";
        var limit = int.TryParse(cmd, NumberStyles.None, Inv, out var lim) ? lim : 20;
        var list = await AlertEngine.RecentAsync(s.Database.ConnectionString, open ? 500 : limit, open, CancellationToken.None).ConfigureAwait(false);
        if (list.Count == 0)
        {
            Console.WriteLine(open ? "No open alerts." : "No alerts yet.");
            return 0;
        }
        foreach (var a in list)
        {
            Console.WriteLine($"  #{a.Id,-6} {a.RaisedAt.ToLocalTime():MM-dd HH:mm}  {a.Severity,-6} {a.Headline}  ({a.Detail}){(a.AcknowledgedBy is null ? "" : $"  [ack {a.AcknowledgedBy}]")}");
        }
        Console.WriteLine(open ? $"{list.Count} open. Acknowledge: SyslogServer.exe alerts ack <id|all> --by \"Name\"" : "Open ones only: SyslogServer.exe alerts open");
        return 0;
    }

    /// <summary>hostlogs [status] | write | seal YYYY-MM-DD [YYYY-MM-DD]</summary>
    public static async Task<int> HostLogsAsync(Settings s, string[] args)
    {
        ArgumentNullException.ThrowIfNull(s);
        ArgumentNullException.ThrowIfNull(args);
        var h = new HostLogs(s.Database.ConnectionString, s.HostLogs, new Syslog.Reports.HostNames(s.Hosts));
        switch (args.FirstOrDefault()?.ToLowerInvariant() ?? "status")
        {
            case "write":
                Console.WriteLine("  " + (await h.TickAsync(DateTime.Now, CancellationToken.None).ConfigureAwait(false) is { Length: > 0 } r ? r : "up to date"));
                return 0;
            case "seal":
            {
                if (args.Length < 2)
                {
                    Console.WriteLine("Usage: SyslogServer.exe hostlogs seal YYYY-MM-DD [last YYYY-MM-DD]   (writes those days' files in full from the database)");
                    return 2;
                }
                var from = DateOnly.ParseExact(args[1], "yyyy-MM-dd", Inv);
                var to = args.Length > 2 ? DateOnly.ParseExact(args[2], "yyyy-MM-dd", Inv) : from;
                for (var d = from; d <= to; d = d.AddDays(1))
                {
                    Console.WriteLine("  " + await h.SealAsync(d, CancellationToken.None).ConfigureAwait(false));
                }
                return 0;
            }
            default:
            {
                var st = h.LoadState();
                Console.WriteLine($"Folder: {s.HostLogs.Directory} ({(s.HostLogs.Enabled ? "on" : "OFF")}, format {s.HostLogs.Format}, every {s.HostLogs.IntervalMinutes} min, gzip after {s.HostLogs.CompressAfterDays} days, keep {s.HostLogs.KeepDays} days)");
                Console.WriteLine(st.LastOk == default ? "Not written yet." : $"Last written {st.LastOk.ToLocalTime():yyyy-MM-dd HH:mm}; writing since {st.Since:yyyy-MM-dd}; sealed days: {string.Join(", ", st.Sealed.TakeLast(7).Select(d => d.ToString("MM-dd", Inv)))}");
                if (Directory.Exists(s.HostLogs.Directory))
                {
                    foreach (var d in new DirectoryInfo(s.HostLogs.Directory).GetDirectories().Where(d => d.Name != "_manifest").OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase))
                    {
                        var files = d.GetFiles("syslog_*");
                        Console.WriteLine($"  {d.Name,-30} {files.Length,4} file(s)  {Backups.Mb(files.Sum(f => f.Length)),9}  newest {files.MaxBy(f => f.Name)?.Name}");
                    }
                }
                Console.WriteLine("To write older days from the database: SyslogServer.exe hostlogs seal 2026-12-01 2026-12-07");
                return 0;
            }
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
