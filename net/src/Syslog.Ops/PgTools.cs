using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using System.Text;

namespace Syslog.Ops;

/// <summary>Result of running a PostgreSQL client program.</summary>
public sealed record ToolResult(int ExitCode, string Output, bool TimedOut)
{
    public bool Ok => ExitCode == 0 && !TimedOut;

    /// <summary>The last few lines of output, for an error message.</summary>
    public string Tail(int lines = 6) =>
        string.Join(" | ", Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).TakeLast(lines));
}

/// <summary>Finds and runs the PostgreSQL programs (pg_basebackup, pg_ctl) of the installed server.</summary>
public static class PgTools
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    /// <summary>
    /// The PostgreSQL bin folder: the configured one, else the one the PostgreSQL Windows service
    /// runs from, else the newest under Program Files\PostgreSQL (or /usr/lib/postgresql), else
    /// null.
    /// </summary>
    public static string? FindBin(string configured)
    {
        if (!string.IsNullOrWhiteSpace(configured))
        {
            return Directory.Exists(configured) ? configured : null;
        }
        if (OperatingSystem.IsWindows())
        {
            var all = PostgresServices();
            var svc = all.Count > 0 ? all[0] : null;
            if (svc is not null && Directory.Exists(svc.BinDir))
            {
                return svc.BinDir;
            }
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PostgreSQL");
            return Newest(root, "pg_basebackup.exe");
        }
        return Newest("/usr/lib/postgresql", "pg_basebackup");
    }

    private static string? Newest(string root, string probe)
    {
        if (!Directory.Exists(root))
        {
            return null;
        }
        return Directory.GetDirectories(root)
            .Select(d => (Dir: Path.Combine(d, "bin"), Ver: int.TryParse(Path.GetFileName(d).Split('.')[0], NumberStyles.None, Inv, out var v) ? v : 0))
            .Where(x => File.Exists(Path.Combine(x.Dir, probe)))
            .OrderByDescending(x => x.Ver)
            .Select(x => x.Dir)
            .FirstOrDefault();
    }

    public static string Exe(string bin, string name) => Path.Combine(bin, OperatingSystem.IsWindows() ? name + ".exe" : name);

    /// <summary>A PostgreSQL Windows service: its name, account, bin folder and data folder.</summary>
    public sealed record PgService(string Name, string Account, string BinDir, string DataDir);

    /// <summary>The installed PostgreSQL services (from the registry), newest version first.</summary>
    [SupportedOSPlatform("windows")]
    public static IReadOnlyList<PgService> PostgresServices()
    {
        var list = new List<PgService>();
        using var services = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        if (services is null)
        {
            return list;
        }
        foreach (var name in services.GetSubKeyNames().Where(n => n.StartsWith("postgresql", StringComparison.OrdinalIgnoreCase)))
        {
            using var k = services.OpenSubKey(name);
            var image = k?.GetValue("ImagePath") as string;
            if (image is null)
            {
                continue;
            }
            var exe = FirstQuotedOrWord(image);
            var data = ArgumentAfter(image, "-D");
            if (exe is null || data is null)
            {
                continue;
            }
            list.Add(new PgService(name, (k!.GetValue("ObjectName") as string) ?? "LocalSystem",
                                   Path.GetDirectoryName(exe) ?? "", data));
        }
        return list.OrderByDescending(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>The account a Windows service runs as (registry ObjectName), or null.</summary>
    [SupportedOSPlatform("windows")]
    public static string? ServiceAccount(string serviceName)
    {
        using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{serviceName}");
        return k?.GetValue("ObjectName") as string;
    }

    /// <summary>Adds replication lines for syslog_backup (localhost, scram) unless an active line already allows it.</summary>
    public static (bool, string) AllowReplication(string hba)
    {
        if (!File.Exists(hba))
        {
            return (false, $"{hba} not found");
        }
        var lines = File.ReadAllLines(hba);
        var has = lines.Select(l => l.Split('#')[0].Split((char[])[' ', '\t'], StringSplitOptions.RemoveEmptyEntries))
                       .Any(f => f.Length >= 4 && f[0] is "host" or "hostssl" && f[1].Split(',').Contains("replication")
                                 && f[2].Split(',').Any(u => u is "all" or "syslog_backup"));
        if (has)
        {
            return (true, "already allowed");
        }
        File.Copy(hba, hba + ".before-witness", overwrite: true);
        File.AppendAllText(hba, "\n# Witness backups (added by SyslogServer.exe backup setup)\n" +
                                "host    replication     syslog_backup   127.0.0.1/32            scram-sha-256\n" +
                                "host    replication     syslog_backup   ::1/128                 scram-sha-256\n");
        return (true, "added (old file kept as pg_hba.conf.before-witness); takes effect at the PostgreSQL restart");
    }

    /// <summary>
    /// The account as icacls takes it. The registry names built-in service accounts in ways icacls
    /// refuses ("LocalSystem"), and their names are translated on non-English Windows, so the
    /// built-in ones are given by their fixed security identifiers.
    /// </summary>
    public static string IcaclsAccount(string account)
    {
        var a = (account ?? "").Trim();
        return a.ToUpperInvariant() switch
        {
            "LOCALSYSTEM" or "SYSTEM" or @"NT AUTHORITY\SYSTEM" or @".\LOCALSYSTEM" => "*S-1-5-18",
            "LOCALSERVICE" or @"NT AUTHORITY\LOCALSERVICE" or @"NT AUTHORITY\LOCAL SERVICE" => "*S-1-5-19",
            "NETWORKSERVICE" or @"NT AUTHORITY\NETWORKSERVICE" or @"NT AUTHORITY\NETWORK SERVICE" => "*S-1-5-20",
            _ => a,
        };
    }

    internal static string? FirstQuotedOrWord(string s)
    {
        s = s.Trim();
        if (s.StartsWith('"'))
        {
            var end = s.IndexOf('"', 1);
            return end > 1 ? s[1..end] : null;
        }
        var sp = s.IndexOf(' ', StringComparison.Ordinal);
        return sp < 0 ? s : s[..sp];
    }

    internal static string? ArgumentAfter(string s, string flag)
    {
        var i = s.IndexOf(" " + flag + " ", StringComparison.Ordinal);
        if (i < 0)
        {
            return null;
        }
        return FirstQuotedOrWord(s[(i + flag.Length + 2)..]);
    }

    /// <summary>Runs a program with arguments (never through a shell), capturing its output.</summary>
    public static async Task<ToolResult> RunAsync(string exe, IEnumerable<string> args, IDictionary<string, string>? env,
                                                  TimeSpan timeout, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(exe)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }
        foreach (var (k, v) in env ?? new Dictionary<string, string>())
        {
            psi.Environment[k] = v;
        }
        using var p = new Process { StartInfo = psi };
        var output = new StringBuilder();
        void Add(string? line)
        {
            if (line is null)
            {
                return;
            }
            lock (output)
            {
                if (output.Length < 200_000)
                {
                    output.AppendLine(line);
                }
            }
        }
        var exited = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var stdoutClosed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var stderrClosed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        p.EnableRaisingEvents = true;
        p.Exited += (_, _) => exited.TrySetResult();
        p.OutputDataReceived += (_, e) => { Add(e.Data); if (e.Data is null) stdoutClosed.TrySetResult(); };
        p.ErrorDataReceived += (_, e) => { Add(e.Data); if (e.Data is null) stderrClosed.TrySetResult(); };
        p.Start();
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        if (p.HasExited) exited.TrySetResult();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        try
        {
            // Wait for the actual launcher process, not EOF on inherited child-process pipes.
            await exited.Task.WaitAsync(limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            if (!p.HasExited)
            {
                try
                {
                    p.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                    // already gone
                }
                await exited.Task.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken.None).ConfigureAwait(false);
            }
            ct.ThrowIfCancellationRequested();
            lock (output) return new ToolResult(-1, output.ToString(), TimedOut: true);
        }

        // A detached server may retain the redirected handles. Give normal commands time to
        // flush their tail, but never wait indefinitely for EOF from a long-lived descendant.
        await Task.WhenAny(Task.WhenAll(stdoutClosed.Task, stderrClosed.Task), Task.Delay(TimeSpan.FromSeconds(2), CancellationToken.None)).ConfigureAwait(false);
        lock (output) return new ToolResult(p.ExitCode, output.ToString(), TimedOut: false);
    }
}

/// <summary>WAL file names and LSNs.</summary>
public static class Wal
{
    /// <summary>Parses an LSN such as "0/A3000028".</summary>
    public static ulong ParseLsn(string lsn)
    {
        ArgumentNullException.ThrowIfNull(lsn);
        var parts = lsn.Split('/');
        if (parts.Length != 2)
        {
            throw new FormatException($"Not an LSN: {lsn}");
        }
        return (ulong.Parse(parts[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture) << 32)
             | ulong.Parse(parts[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
    }

    /// <summary>The name of the WAL segment file holding an LSN (as pg_walfile_name does).</summary>
    public static string FileName(uint timeline, ulong lsn, long segmentSize = 16L * 1024 * 1024)
    {
        var seg = lsn / (ulong)segmentSize;
        var perId = 0x1_0000_0000UL / (ulong)segmentSize;
        return string.Create(CultureInfo.InvariantCulture, $"{timeline:X8}{seg / perId:X8}{seg % perId:X8}");
    }

    /// <summary>True for a WAL segment name (24 hex digits), optionally with a suffix like ".partial".</summary>
    private static readonly System.Buffers.SearchValues<char> Hex = System.Buffers.SearchValues.Create("0123456789ABCDEF");

    public static bool IsSegment(string name) =>
        name is not null && name.Length >= 24 && !name.AsSpan(0, 24).ContainsAnyExcept(Hex);

    /// <summary>
    /// True when the WAL file (segment, ".partial" or ".backup") is older than the segment
    /// <paramref name="keepFrom"/>, comparing log and segment numbers only, as pg_archivecleanup
    /// does. Timeline history files are never "older".
    /// </summary>
    public static bool OlderThan(string name, string keepFrom)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(keepFrom);
        if (!IsSegment(name) || name.EndsWith(".history", StringComparison.Ordinal))
        {
            return false;
        }
        return string.CompareOrdinal(name.Substring(8, 16), keepFrom.Substring(8, 16)) < 0;
    }
}
