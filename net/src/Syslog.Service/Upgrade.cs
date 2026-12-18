using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Syslog.Ops;

namespace Syslog.Service;

/// <summary>
/// SyslogServer.exe upgrade, run from the unzipped release folder: one command for everything an
/// upgrade needs, each step on its own line, stopping at the first failure with the previous
/// version still in place.
/// </summary>
public static class Upgrade
{
    /// <summary>
    /// SHA-256 of every watchlist.json this product has shipped. An installed watchlist.json with
    /// one of these hashes was never edited, so the new catalog replaces it; any other one was
    /// edited on site and is kept (the new catalog is saved beside it as watchlist.json.new).
    /// </summary>
    private static readonly HashSet<string> ShippedWatchlists = new(StringComparer.OrdinalIgnoreCase)
    {
        "1ea8cf5480fdd37a8fbc2c7d79c7f2456733f5afb355d7019ac2b2568e67a1b2",   // 0.4.0, 0.5.0
        "6332b4ad2ac215b1de7f8d1561fc7f424bc0766eceb291748d16fed78e185bf4",   // 0.6.0 to 0.13.0
        "e10e42ebbe5059857fbdce9b87af0c32bfe32431d69685811cf0bbcb895529dc",   // 0.14.0
        "4f43e2204940b5bace7d1be4888bda367222019d348e21a8df23d6c82aa950c8",   // 0.15.0
        "8ac299974d8b55f2fb959eaa9e6115262f244788929319bdf10c75c5fd3c7bcf",   // 0.16.0
        "cf89c7d9e6c456562f61609bb95f63a3b27ade5de34d0c03998305c917551fbe",   // 0.16.1, 0.16.2
        "719f1607e4b7f1d7d8af6031eda50211e1c82fbaf02153f7fbd584829a0d2451",   // 0.17.0 to 0.18.3
        "4dea278fd55215d3a75c1ee589e107ddf54c2771cdb0be631403fb8bace1f657",   // 0.18.4 and 0.18.5
    };

    /// <summary>Schema files the upgrade applies; 003 (backups) is applied by "backup setup".</summary>
    private static readonly (int Version, string File)[] Schemas = [(1, "001_schema.sql"), (2, "002_reports.sql"), (4, "004_review.sql"), (5, "005_alerts.sql"), (10, "010_routing.sql"), (11, "011_system_event.sql")];

    public static async Task<int> RunAsync(string[] args)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("upgrade is for the Windows server.");
            return 2;
        }
        return await RunWindowsAsync(args).ConfigureAwait(false);
    }

    [SupportedOSPlatform("windows")]
    private static async Task<int> RunWindowsAsync(string[] args)
    {
        using (var id = WindowsIdentity.GetCurrent())
        {
            if (!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
            {
                Console.WriteLine("Run this in PowerShell opened as administrator.");
                return 1;
            }
        }
        var source = AppContext.BaseDirectory.TrimEnd('\\');
        var target = Option(args, "--to") ?? InstalledFolder() ?? @"C:\SyslogV2";
        var version = typeof(Upgrade).Assembly.GetName().Version?.ToString(3) ?? "?";
        Console.WriteLine($"Upgrading Witness in {target} to {version}");
        Console.WriteLine();
        var step = 0;
        bool Fail(string what, string why)
        {
            Console.WriteLine($"  [{++step}] FAIL  {what}: {why}");
            Console.WriteLine();
            Console.WriteLine("Stopped here. Nothing after this step was done.");
            return false;
        }
        void Ok(string what, string detail = "") => Console.WriteLine($"  [{++step}] OK    {what}{(detail.Length > 0 ? ": " + detail : "")}");

        var settingsPath = Path.Combine(target, "appsettings.json");
        if (!File.Exists(settingsPath))
        {
            Fail("find the installed Witness", $"{settingsPath} does not exist (give the folder: upgrade --to C:\\SyslogV2)");
            return 1;
        }
        var samePlace = string.Equals(Path.GetFullPath(source), Path.GetFullPath(target), StringComparison.OrdinalIgnoreCase);

        // Verify extracted release contents before disturbing the installed service. An installed
        // directory contains site-specific configuration, so only a separate release is verified.
        if (!samePlace)
        {
            try
            {
                ReleasePackage.Verify(source);
                Ok("release SHA-256 manifest verified");
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                Fail("verify the release", e.Message);
                return 1;
            }
        }

        // 1. Settings: merge the new sections in, import from the old server's config.ini.
        var shipped = Path.Combine(source, "appsettings.json");
        var installedText = await File.ReadAllTextAsync(settingsPath).ConfigureAwait(false);
        var merge = samePlace ? new SettingsMerge.Result(installedText, []) : SettingsMerge.Merge(installedText, await File.ReadAllTextAsync(shipped).ConfigureAwait(false));
        var node = JsonNode.Parse(merge.Json)!.AsObject();
        var changes = merge.Changes.ToList();
        var oldDb = node["Compare"]?["OldDatabase"]?.GetValue<string>();
        var ini = Option(args, "--old-config") ?? SettingsMerge.OldConfigCandidates(oldDb).FirstOrDefault(File.Exists);
        if (ini is not null)
        {
            var parsed = SettingsMerge.ReadIni(await File.ReadAllTextAsync(ini).ConfigureAwait(false));
            var imported = SettingsMerge.ImportEmail(node, parsed).Concat(SettingsMerge.ImportAliases(node, parsed)).ToList();
            changes.AddRange(imported.Select(x => $"{x} (read from {ini})"));
        }
        var newText = SettingsMerge.Format(node);
        var settings = Bind(newText);
        var problems = settings.Validate();
        if (problems.Count > 0)
        {
            Fail("check the settings", string.Join("; ", problems));
            return 1;
        }
        Ok("settings checked", changes.Count == 0 ? "nothing new" : $"{changes.Count} change(s), listed at the end");

        // Coordinate maintenance with new executables. Old releases do not honor the lock;
        // check for restore PID files and backup executables before stopping, and again afterwards.
        FileStream? maintenance = null;
        try
        {
            if (settings.Backup.Enabled || Directory.Exists(settings.Backup.Directory))
                maintenance = Backups.AcquireJobLock(settings.Backup.Directory);
            Backups.EnsureNoPreviousRunningRestore(settings.Backup.RestoreDir);
            EnsureNoOtherProcess("pg_basebackup");
            // pg_ctl runservice is the normal supervisor of the live Windows PostgreSQL service.
            // Check the restore endpoint instead of blocking every pg_ctl process.
            if (settings.Backup.Enabled || Directory.Exists(settings.Backup.RestoreDir))
                Backups.EnsureRestorePortNotListening(settings.Backup.RestoreTestPort);
        }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            maintenance?.Dispose();
            Fail("check for active backup/restore jobs", e.Message);
            return 1;
        }
        using var upgradeLock = maintenance;
        Ok("backup/restore preflight");

        // 2. Stop the service.
        using var svc = Service();
        if (svc is not null && svc.Status != ServiceControllerStatus.Stopped)
        {
            try
            {
                svc.Stop();
                svc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(60));
            }
            catch (Exception e) when (e is InvalidOperationException or System.ServiceProcess.TimeoutException)
            {
                Fail("stop the service", e.Message);
                return 1;
            }
            Ok("service stopped", "for about a minute: TCP senders (RHEL) hold their messages and resend them; UDP messages in that minute reach only the old server, which keeps running");
        }
        else
        {
            Ok("service", svc is null ? "not installed yet (run install afterwards)" : "already stopped");
        }

        try
        {
            EnsureNoOtherProcess("SyslogServer");
            EnsureNoOtherProcess("pg_basebackup");
            // pg_ctl runservice is the normal supervisor of the live Windows PostgreSQL service.
            // Check the restore endpoint instead of blocking every pg_ctl process.
            if (settings.Backup.Enabled || Directory.Exists(settings.Backup.RestoreDir))
                Backups.EnsureRestorePortNotListening(settings.Backup.RestoreTestPort);
            Backups.EnsureNoPreviousRunningRestore(settings.Backup.RestoreDir);
        }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            Fail("confirm maintenance is idle", e.Message + " (no files copied; if the service was stopped, follow the approved service restart procedure)");
            return 1;
        }

        // 3. Files. (A running Witness Notifier holds its exe open: close it; it starts again at sign-in.)
        if (!samePlace)
        {
            var closed = 0;
            foreach (var p in System.Diagnostics.Process.GetProcessesByName("WitnessNotifier"))
            {
                using (p)
                {
                    try
                    {
                        p.Kill();
                        p.WaitForExit(5000);
                        closed++;
                    }
                    catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception)
                    {
                        // already gone
                    }
                }
            }
            if (closed > 0)
            {
                Ok("Witness Notifier closed for the upgrade", "it starts again at each user's next sign-in");
            }
            try
            {
                var copied = CopyFiles(source, target, out var keptWatchlist);
                Ok("program files copied", $"{copied} file(s); the previous SyslogServer.exe is kept as SyslogServer.exe.previous" +
                                          (keptWatchlist ? "; your edited watchlist.json is kept, the new one is watchlist.json.new" : ""));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Fail("copy the program files", e.Message + " (the service is stopped; start it again with Start-Service SyslogServerV2)");
                return 1;
            }
            var backup = settingsPath + ".before-" + version;
            File.Copy(settingsPath, backup, overwrite: true);
            await File.WriteAllTextAsync(settingsPath, newText).ConfigureAwait(false);   // in place: keeps the file's permissions
            Ok("appsettings.json updated", $"the previous one is kept as {Path.GetFileName(backup)}");
        }

        // 4. Database.
        var pending = await PendingSchemasAsync(settings).ConfigureAwait(false);
        if (pending.Count > 0)
        {
            var bin = PgTools.FindBin(settings.Backup.PgBin);
            if (bin is null)
            {
                Fail("update the database", "PostgreSQL's psql.exe was not found (set Backup:PgBin)");
                return 1;
            }
            var pw = ReadPassword($"  PostgreSQL superuser (postgres) password, to apply {string.Join(", ", pending.Select(p => p.File))}: ");
            foreach (var (_, file) in pending)
            {
                var r = await Psql(bin, pw, Path.Combine(target, "schema", file), []).ConfigureAwait(false);
                if (!r.Ok)
                {
                    Fail($"apply {file}", r.Tail(4));
                    return 1;
                }
                Ok($"database updated with {file}");
            }
        }
        else
        {
            Ok("database", "already up to date");
        }

        // 5. Start, and prove it works. Release maintenance lock so the new service can use it.
        upgradeLock?.Dispose();
        if (svc is not null)
        {
            try
            {
                svc.Refresh();
                svc.Start();
                svc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(60));
            }
            catch (Exception e) when (e is InvalidOperationException or System.ServiceProcess.TimeoutException)
            {
                Fail("start the service", e.Message + " (see Event Viewer, Application log, source SyslogServerV2)");
                return 1;
            }
            await Task.Delay(TimeSpan.FromSeconds(8)).ConfigureAwait(false);
            var fresh = File.Exists(settings.Status.File) && File.GetLastWriteTimeUtc(settings.Status.File) > DateTime.UtcNow.AddSeconds(-30);
            Ok("service started", fresh ? "collecting (status.json is updating)" : "started; status.json not updated yet, check it in a minute");
        }
        if (settings.Email.Enabled)
        {
            var jobs = ReportScheduler.Jobs(settings, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance);
            var trace = new List<string>();
            var sent = await jobs.TestEmailAsync(trace.Add, CancellationToken.None).ConfigureAwait(false);
            if (sent)
            {
                Ok("test e-mail sent", $"to {string.Join(", ", settings.Email.To)}");
            }
            else
            {
                Console.WriteLine($"  [{++step}] WARN  test e-mail failed: {trace.LastOrDefault()}");
                Console.WriteLine("           Fix the Email section of appsettings.json, then: .\\SyslogServer.exe test-email");
            }
        }
        else
        {
            Console.WriteLine($"  [{++step}] NOTE  e-mail is off (Email:Enabled is false): no reports or alerts will be sent");
        }

        Console.WriteLine();
        if (changes.Count > 0)
        {
            Console.WriteLine("Settings changes:");
            foreach (var c in changes)
            {
                Console.WriteLine("  - " + c);
            }
            Console.WriteLine();
        }
        Console.WriteLine($"Done: Witness {version} is running.");
        if (!settings.Backup.Enabled)
        {
            Console.WriteLine("Backups are not set up yet. When ready (the folder is Backup:Directory, now " + settings.Backup.Directory + "):");
            Console.WriteLine("  cd " + target);
            Console.WriteLine("  .\\SyslogServer.exe backup setup");
        }
        return 0;
    }

    private static void EnsureNoOtherProcess(string name)
    {
        var processes = System.Diagnostics.Process.GetProcessesByName(name);
        try
        {
            if (processes.Any(p => p.Id != Environment.ProcessId))
                throw new InvalidOperationException($"{name} is still running; finish that operation before upgrading.");
        }
        finally
        {
            foreach (var process in processes) process.Dispose();
        }
    }

    private static string? Option(string[] args, string name)
    {
        var i = Array.FindIndex(args, a => a.Equals(name, StringComparison.OrdinalIgnoreCase));
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }

    [SupportedOSPlatform("windows")]
    private static ServiceController? Service()
    {
        try
        {
            var s = new ServiceController(Commands.ServiceName);
            _ = s.Status;   // throws when it does not exist
            return s;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>The folder the installed service runs from.</summary>
    [SupportedOSPlatform("windows")]
    private static string? InstalledFolder()
    {
        using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{Commands.ServiceName}");
        var image = k?.GetValue("ImagePath") as string;
        if (image is null)
        {
            return null;
        }
        image = image.Trim();
        var exe = image.StartsWith('"') ? image[1..image.IndexOf('"', 1)] : image.Split(' ')[0];
        return Path.GetDirectoryName(exe);
    }

    private static Settings Bind(string json)
    {
        var cfg = new ConfigurationBuilder().AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json))).Build();
        return (cfg.Get<Settings>() ?? new Settings()).WithDefaults();
    }

    private static int CopyFiles(string source, string target, out bool keptWatchlist)
    {
        keptWatchlist = false;
        var n = 0;
        foreach (var f in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(source, f);
            var name = Path.GetFileName(f);
            if (rel.Equals("appsettings.json", StringComparison.OrdinalIgnoreCase) || name.StartsWith("appsettings.json.", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            var dest = Path.Combine(target, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
            if (rel.Equals("routes.json", StringComparison.OrdinalIgnoreCase) && File.Exists(dest))
            {
                continue;                       // the site's routing rules: never replaced
            }
            if (rel.Equals("watchlist.json", StringComparison.OrdinalIgnoreCase) && File.Exists(dest)
                && !ShippedWatchlists.Contains(Sha(dest)) && Sha(dest) != Sha(f))
            {
                File.Copy(f, dest + ".new", overwrite: true);
                keptWatchlist = true;
                continue;
            }
            if (rel.Equals("SyslogServer.exe", StringComparison.OrdinalIgnoreCase) && File.Exists(dest))
            {
                File.Copy(dest, dest + ".previous", overwrite: true);
            }
            File.Copy(f, dest, overwrite: true);
            n++;
        }
        return n;
    }

    private static string Sha(string path)
    {
        using var s = File.OpenRead(path);
        return Convert.ToHexStringLower(SHA256.HashData(s));
    }

    private static async Task<List<(int Version, string File)>> PendingSchemasAsync(Settings s)
    {
        await using var c = new NpgsqlConnection(s.Database.ConnectionString);
        await c.OpenAsync().ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand("SELECT version FROM syslog.schema_version", c);
        var have = new HashSet<int>();
        await using var rd = await cmd.ExecuteReaderAsync().ConfigureAwait(false);
        while (await rd.ReadAsync().ConfigureAwait(false))
        {
            have.Add(rd.GetInt32(0));
        }
        return Schemas.Where(x => !have.Contains(x.Version)).ToList();
    }

    /// <summary>Runs a schema file with psql as postgres (the password goes in the environment, never on the command line).</summary>
    internal static Task<ToolResult> Psql(string bin, string password, string file, IEnumerable<string> extra) =>
        PgTools.RunAsync(PgTools.Exe(bin, "psql"),
            ["-h", "localhost", "-U", "postgres", "-d", "syslog", "-v", "ON_ERROR_STOP=1", "-X", "-q", .. extra, "-f", file],
            new Dictionary<string, string> { ["PGPASSWORD"] = password, ["PGCONNECT_TIMEOUT"] = "15" },
            TimeSpan.FromMinutes(30), CancellationToken.None);

    /// <summary>Reads a password without showing it.</summary>
    internal static string ReadPassword(string prompt)
    {
        Console.Write(prompt);
        var sb = new StringBuilder();
        while (true)
        {
            var k = Console.ReadKey(intercept: true);
            if (k.Key == ConsoleKey.Enter)
            {
                break;
            }
            if (k.Key == ConsoleKey.Backspace)
            {
                if (sb.Length > 0)
                {
                    sb.Length--;
                }
                continue;
            }
            if (!char.IsControl(k.KeyChar))
            {
                sb.Append(k.KeyChar);
            }
        }
        Console.WriteLine();
        return sb.ToString();
    }
}
