using Syslog.Reports;
using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using Npgsql;
using Syslog.Collector;

namespace Syslog.Service;

/// <summary>The one-off commands: check, send-test, install, uninstall.</summary>
public static class Commands
{
    public const string ServiceName = "SyslogServerV2";
    private const string DisplayName = "Witness Syslog Server";
    private const string Account = @"NT SERVICE\" + ServiceName;
    private const string CompareTask = "Syslog v2 daily comparison";
    private const string LocalServiceAccount = @"NT AUTHORITY\LocalService";

    private static IEnumerable<string> DataDirectories(Settings s) =>
        new[] { s.Database.SpoolDirectory, s.Log.Directory, Path.GetDirectoryName(Path.GetFullPath(s.Status.File))! }
            .Where(d => !string.IsNullOrWhiteSpace(d)).Distinct(StringComparer.OrdinalIgnoreCase);

    [SupportedOSPlatform("windows")]
    public static void ConfigureEventLog(Microsoft.Extensions.Logging.EventLog.EventLogSettings o)
    {
        ArgumentNullException.ThrowIfNull(o);
        o.SourceName = ServiceName;
        o.LogName = "Application";
    }

    // ── check ────────────────────────────────────────────────────────────

    public static async Task<int> CheckAsync(Settings s)
    {
        ArgumentNullException.ThrowIfNull(s);
        var ok = true;
        var problems = s.Validate();
        foreach (var p in problems)
        {
            Console.WriteLine($"[FAIL] {p}");
        }
        ok &= problems.Count == 0;
        if (problems.Count == 0)
        {
            Console.WriteLine("[PASS] appsettings.json is complete");
        }
        try
        {
            var csb = new NpgsqlConnectionStringBuilder(s.Database.ConnectionString) { Timeout = 10 };
            await using var conn = new NpgsqlConnection(csb.ConnectionString);
            await conn.OpenAsync().ConfigureAwait(false);
            await using var cmd = new NpgsqlCommand(
                "SELECT (SELECT count(*) FROM syslog.ingest_batches), (SELECT max(version) FROM syslog.schema_version), version()", conn);
            await using var rd = await cmd.ExecuteReaderAsync().ConfigureAwait(false);
            await rd.ReadAsync().ConfigureAwait(false);
            Console.WriteLine($"[PASS] database reachable as {csb.Username}: schema version {rd.GetInt32(1)}, " +
                              $"{rd.GetInt64(0):N0} batches stored; {rd.GetString(2).Split(',')[0]}");
        }
        catch (Exception e) when (e is NpgsqlException or ArgumentException or IOException or SocketException)
        {
            Console.WriteLine($"[FAIL] database: {e.Message}");
            ok = false;
        }
        foreach (var dir in new[] { s.Database.SpoolDirectory, s.Log.Directory, Path.GetDirectoryName(Path.GetFullPath(s.Status.File)) })
        {
            if (string.IsNullOrWhiteSpace(dir))
            {
                continue;
            }
            try
            {
                Directory.CreateDirectory(dir);
                var probe = Path.Combine(dir, $".write_test_{Environment.ProcessId}");
                await File.WriteAllTextAsync(probe, "ok").ConfigureAwait(false);
                File.Delete(probe);
                Console.WriteLine($"[PASS] can write to {dir}");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Console.WriteLine($"[FAIL] cannot write to {dir}: {e.Message}");
                ok = false;
            }
        }
        if (s.Tls.Enabled)
        {
            try
            {
                using var cert = Listeners.LoadCertificate(s.Tls.CertificateThumbprint, s.Tls.PfxFile, s.Tls.PfxPassword,
                                                           s.Tls.PemCertificateFile, s.Tls.PemKeyFile);
                var days = (cert.NotAfter - DateTime.Now).TotalDays;
                Console.WriteLine($"[{(cert.HasPrivateKey && days > 0 ? "PASS" : "FAIL")}] TLS certificate {cert.Subject}, " +
                                  $"private key {(cert.HasPrivateKey ? "present" : "MISSING")}, expires {cert.NotAfter:yyyy-MM-dd} ({days:N0} days)");
                ok &= cert.HasPrivateKey && days > 0;
            }
            catch (Exception e) when (e is InvalidOperationException or System.Security.Cryptography.CryptographicException or IOException)
            {
                Console.WriteLine($"[FAIL] TLS certificate: {e.Message}");
                ok = false;
            }
        }
        Console.WriteLine(ok ? "\nReady." : "\nFix the FAIL lines above, then run check again.");
        return ok ? 0 : 1;
    }

    // ── send-test ────────────────────────────────────────────────────────

#pragma warning disable CA5359 // only with --insecure: for testing with a self-signed server certificate
    private static SslStream AnyCertificate(Stream inner) => new(inner, false, (_, _, _, _) => true);
#pragma warning restore CA5359

    /// <summary>send-test [host] [udp|tcp|tls] [port] [count] [--insecure]: one message of each format per round.</summary>
    public static async Task<int> SendTestAsync(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        var insecure = args.Contains("--insecure", StringComparer.OrdinalIgnoreCase);
        var a = args.Where(x => !x.StartsWith("--", StringComparison.Ordinal)).ToArray();
        var host = a.Length > 0 ? a[0] : "127.0.0.1";
        var proto = a.Length > 1 ? a[1].ToLowerInvariant() : "udp";
        var port = a.Length > 2 ? int.Parse(a[2], System.Globalization.CultureInfo.InvariantCulture)
            : proto switch { "tcp" => 1468, "tls" => 6514, _ => 514 };
        var count = a.Length > 3 ? int.Parse(a[3], System.Globalization.CultureInfo.InvariantCulture) : 4;
        var tag = $"SENDTEST-{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}";
        var frames = Enumerable.Range(0, count).Select(n => Encoding.UTF8.GetBytes(Sample(n, tag))).ToList();
        var sw = Stopwatch.StartNew();
        if (proto == "udp")
        {
            using var u = new UdpClient(host.Contains(':', StringComparison.Ordinal) ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork);
            foreach (var f in frames)
            {
                await u.SendAsync(f, host, port).ConfigureAwait(false);
            }
        }
        else
        {
            using var tcp = new TcpClient();
            using (var ct = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
            {
                await tcp.ConnectAsync(host, port, ct.Token).ConfigureAwait(false);
            }
            Stream stream = tcp.GetStream();
            if (proto == "tls")
            {
                var ssl = insecure ? AnyCertificate(stream) : new SslStream(stream, false);
                using var hs = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, hs.Token).ConfigureAwait(false);
                stream = ssl;
            }
            foreach (var f in frames)
            {
                var framed = proto == "tls" ? Encoding.ASCII.GetBytes($"{f.Length} ").Concat(f).ToArray() : [.. f, (byte)'\n'];
                await stream.WriteAsync(framed).ConfigureAwait(false);
            }
            await stream.FlushAsync().ConfigureAwait(false);
            await stream.DisposeAsync().ConfigureAwait(false);
        }
        Console.WriteLine($"sent {count} messages over {proto.ToUpperInvariant()} to {host}:{port} in {sw.Elapsed.TotalSeconds:N1}s; tag {tag}");
        Console.WriteLine($"find them: SELECT hostname, event_id, message FROM syslog.messages WHERE message LIKE '%{tag}%';");
        return 0;
    }

    private static string Sample(int n, string tag)
    {
        var now = DateTimeOffset.Now;
        var bsd = now.ToString("MMM", System.Globalization.CultureInfo.InvariantCulture) + " " +
                  now.Day.ToString(System.Globalization.CultureInfo.InvariantCulture).PadLeft(2) + " " +
                  now.ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        return (n % 4) switch
        {
            0 => $"<34>1 {now:yyyy-MM-ddTHH:mm:ss.fffzzz} testhost-5424 sshd 4711 ID47 [origin ip=\"10.0.0.1\"] {tag} RFC 5424 message {n}",
            1 => $"<13>{bsd} testhost-3164 sshd[4711]: {tag} RFC 3164 message {n}",
            2 => $"<189>{n}: *{bsd}.123: %SEC_LOGIN-5-LOGIN_SUCCESS: {tag} Cisco message {n}",
            _ => $"<14>{bsd} TESTWIN01 MSWinEventLog\t1\tSecurity\t{n}\t{now:ddd MMM dd HH:mm:ss yyyy}\t4625\t" +
                 $"Microsoft-Windows-Security-Auditing\tN/A\tAudit Failure\tTESTWIN01\t12544\t{tag} Windows message {n}",
        };
    }

    // ── loadtest ─────────────────────────────────────────────────────────

    /// <summary>
    /// Drives the RUNNING service on this machine and counts what was stored.
    /// Before sending any load it proves that our own service is the one receiving on each
    /// port (a probe must arrive in our database), so test traffic can never land in another
    /// syslog server. "gentle" (the default, safe beside a live server): 556/s for 60 s over UDP.
    /// "full" adds 5,000/s for 10 s over UDP and 100,000 over TCP as fast as possible.
    /// Leaves test rows tagged LOADTEST-...
    /// </summary>
    public static async Task<int> LoadTestAsync(Settings s, string mode)
    {
        ArgumentNullException.ThrowIfNull(s);
        var full = string.Equals(mode, "full", StringComparison.OrdinalIgnoreCase);
        var udpPort = s.Udp.Port;
        var tcpPort = s.Tcp.Ports.FirstOrDefault(1468);
        var run = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture);
        static byte[] Msg(int i, string tag) => Encoding.UTF8.GetBytes(
            $"<14>Dec 07 11:32:59 LOADTEST-HOST MSWinEventLog\t1\tSecurity\t{i}\tMon Dec 07 11:32:56 2026\t4624\t" +
            $"Microsoft-Windows-Security-Auditing\tN/A\tAudit Success\tLOADTEST-HOST\t12544\t{tag} An account was successfully " +
            "logged on. Subject: Security ID: S-1-5-18 Account Name: LOADTEST$ " + new string('x', 300));
        await using var db = new NpgsqlConnection(s.Database.ConnectionString);
        await db.OpenAsync().ConfigureAwait(false);
        async Task<long> Stored(string tag, long want, int seconds)
        {
            var end = DateTime.UtcNow.AddSeconds(seconds);
            long got = 0;
            while (DateTime.UtcNow < end)
            {
                await using var cmd = new NpgsqlCommand(
                    "SELECT count(*) FROM syslog.messages WHERE received_at > now() - interval '30 minutes' AND message LIKE @t", db);
                cmd.Parameters.AddWithValue("t", $"%{tag} An account%");
                got = (long)(await cmd.ExecuteScalarAsync().ConfigureAwait(false))!;
                if (got >= want)
                {
                    break;
                }
                await Task.Delay(500).ConfigureAwait(false);
            }
            return got;
        }

        // Probe: one message per port must reach OUR database first.
        Console.WriteLine($"Checking that this server's own service is receiving on UDP {udpPort}{(full ? $" and TCP {tcpPort}" : "")}...");
        var probe = $"LOADTEST-{run}-probe";
        using (var u = new UdpClient())
        {
            await u.SendAsync(Msg(0, probe + "u"), "127.0.0.1", udpPort).ConfigureAwait(false);
        }
        if (await Stored(probe + "u", 1, 15).ConfigureAwait(false) < 1)
        {
            Console.WriteLine($"STOPPED: a test message to UDP port {udpPort} did not reach this server's database within 15 s.");
            Console.WriteLine("Either SyslogServer is not running, or another program (such as the old syslog server) owns that port.");
            Console.WriteLine("Nothing more was sent. Start SyslogServer in another window, check its ports in appsettings.json, and try again.");
            return 2;
        }
        if (full)
        {
            try
            {
                using var t = new TcpClient();
                await t.ConnectAsync("127.0.0.1", tcpPort).ConfigureAwait(false);
                await t.GetStream().WriteAsync((byte[])[.. Msg(0, probe + "t"), (byte)'\n']).ConfigureAwait(false);
            }
            catch (SocketException)
            {
                // reported below
            }
            if (await Stored(probe + "t", 1, 15).ConfigureAwait(false) < 1)
            {
                Console.WriteLine($"STOPPED: a test message to TCP port {tcpPort} did not reach this server's database. Nothing more was sent.");
                return 2;
            }
        }
        Console.WriteLine("Confirmed: test traffic goes only to this server's own service.\n");

        var ok = true;
        var steps = new List<(string Label, int Rate, int Secs)> { ("sustained 556/s for 60 s over UDP (2 million per hour)", 556, 60) };
        if (full)
        {
            steps.Add(("burst 5,000/s for 10 s over UDP", 5000, 10));
        }
        foreach (var (label, rate, secs) in steps)
        {
            var tag = $"LOADTEST-{run}-{rate}";
            var n = rate * secs;
            Console.WriteLine($"... {label}");
            using var u = new UdpClient();
            var sw = Stopwatch.StartNew();
            for (var i = 0; i < n; i++)
            {
                var due = TimeSpan.FromSeconds((double)i / rate) - sw.Elapsed;
                if (due > TimeSpan.FromMilliseconds(1))
                {
                    await Task.Delay(due).ConfigureAwait(false);
                }
                await u.SendAsync(Msg(i, tag), "127.0.0.1", udpPort).ConfigureAwait(false);
            }
            var got = await Stored(tag, n, 120).ConfigureAwait(false);
            ok &= got == n;
            Console.WriteLine($"[{(got == n ? "PASS" : "FAIL")}] {label}: {got:N0} of {n:N0} stored");
        }
        if (full)
        {
            const int n = 100_000;
            var tag = $"LOADTEST-{run}-tcp";
            Console.WriteLine("... maximum: 100,000 over one TCP connection");
            var sw = Stopwatch.StartNew();
            using (var tcp = new TcpClient())
            {
                await tcp.ConnectAsync("127.0.0.1", tcpPort).ConfigureAwait(false);
                var stream = tcp.GetStream();
                for (var i = 0; i < n; i++)
                {
                    await stream.WriteAsync((byte[])[.. Msg(i, tag), (byte)'\n']).ConfigureAwait(false);
                }
            }
            var got = await Stored(tag, n, 300).ConfigureAwait(false);
            var secs = sw.Elapsed.TotalSeconds;
            ok &= got == n;
            Console.WriteLine($"[{(got == n ? "PASS" : "FAIL")}] maximum over TCP: {got:N0} of {n:N0} stored in {secs:N1} s = {got / secs:N0} per second");
        }
        else
        {
            Console.WriteLine("\n(Gentle mode, safe beside the live server. \"loadtest full\" adds a 5,000/s burst and a maximum-rate run;");
            Console.WriteLine(" on a shared server run that outside working hours.)");
        }
        Console.WriteLine(ok ? "\nAll load targets met." : "\nSome load targets were missed: send this output back.");
        return ok ? 0 : 1;
    }

    // ── reports ──────────────────────────────────────────────────────────

    /// <summary>
    /// report audit-day [Mon..Sun]: shows the day of the weekly audit, or changes it (Reports:WeeklyDay in
    /// appsettings.json) and restarts the service. The weekly packet is made that morning and covers the
    /// seven days before it.
    /// </summary>
    private static int AuditDay(Settings s, ReportJobs jobs, string? day)
    {
        var inv = System.Globalization.CultureInfo.InvariantCulture;
        var today = DateOnly.FromDateTime(DateTime.Now);
        void Describe(DayOfWeek audit)
        {
            var start = ReportJobs.WeekStart(today, audit);          // the audit week under way
            var next = start.AddDays(7);
            if (audit == today.DayOfWeek && TimeOnly.FromDateTime(DateTime.Now) < TimeOnly.Parse(s.Reports.WeeklyAt, inv))
            {
                next = today;
                start = today.AddDays(-7);
            }
            Console.WriteLine($"  The weekly packet is made every {audit} at {s.Reports.WeeklyAt} and covers {audit} to {(DayOfWeek)(((int)audit + 6) % 7)}.");
            Console.WriteLine($"  Next: {next.ToString("ddd MMM d", inv)}, covering {next.AddDays(-7).ToString("ddd MMM d", inv)} to {next.AddDays(-1).ToString("ddd MMM d", inv)}.");
        }
        if (string.IsNullOrWhiteSpace(day))
        {
            Console.WriteLine($"Weekly audit day: {jobs.AuditDay}.");
            Describe(jobs.AuditDay);
            Console.WriteLine("To change it:  SyslogServer.exe report audit-day Wed");
            return 0;
        }
        var wanted = Enum.GetValues<DayOfWeek>().Where(d => day.Trim().Length >= 3 && d.ToString().StartsWith(day.Trim(), StringComparison.OrdinalIgnoreCase)).ToList();
        if (wanted.Count != 1)
        {
            Console.WriteLine($"\"{day}\" is not a day. Use Mon, Tue, Wed, Thu, Fri, Sat or Sun.");
            return 2;
        }
        var audit = wanted[0];
        var path = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        try
        {
            var root = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(path))!.AsObject();
            var reports = root["Reports"] as System.Text.Json.Nodes.JsonObject ?? new System.Text.Json.Nodes.JsonObject();
            root["Reports"] ??= reports;
            reports["WeeklyDay"] = audit.ToString()[..3];
            File.Copy(path, path + ".before-audit-day", overwrite: true);
            File.WriteAllText(path, Syslog.Ops.SettingsMerge.Format(root));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            Console.WriteLine($"appsettings.json could not be changed: {e.Message}");
            Console.WriteLine("Run this in PowerShell opened as administrator.");
            return 1;
        }
        Console.WriteLine($"Weekly audit day set to {audit} (Reports:WeeklyDay; the previous appsettings.json is kept beside it).");
        Describe(audit);
        if (audit != jobs.AuditDay)
        {
            var bridge = ReportJobs.WeekStart(today, audit).AddDays(-7);
            Console.WriteLine($"  So that no day is missed, a packet for {bridge.ToString("ddd MMM d", inv)} to {bridge.AddDays(6).ToString("ddd MMM d", inv)} is made within a few minutes");
            Console.WriteLine("  of the restart, unless earlier packets already cover those days. It overlaps the last packet by a few days.");
        }
        if (OperatingSystem.IsWindows())
        {
            RestartService();
        }
        else
        {
            Console.WriteLine("Restart Witness for it to take effect.");
        }
        return 0;
    }

    [SupportedOSPlatform("windows")]
    private static void RestartService()
    {
        try
        {
            using var svc = new System.ServiceProcess.ServiceController(ServiceName);
            if (svc.Status == System.ServiceProcess.ServiceControllerStatus.Running)
            {
                svc.Stop();
                svc.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(60));
            }
            svc.Start();
            svc.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Running, TimeSpan.FromSeconds(60));
            Console.WriteLine("Witness restarted.");
        }
        catch (Exception e) when (e is InvalidOperationException or System.ServiceProcess.TimeoutException or System.ComponentModel.Win32Exception)
        {
            Console.WriteLine($"Restart Witness yourself for it to take effect (as administrator): Restart-Service {ServiceName}   ({e.Message})");
        }
    }

    /// <summary>report daily [YYYY-MM-DD] | report weekly [any day in the week] | report due [--no-email]</summary>
    public static async Task<int> ReportAsync(Settings s, string[] args)
    {
        ArgumentNullException.ThrowIfNull(s);
        ArgumentNullException.ThrowIfNull(args);
        var email = !args.Contains("--no-email", StringComparer.OrdinalIgnoreCase);
        var a = args.Where(x => !x.StartsWith("--", StringComparison.Ordinal)).ToArray();
        var log = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
        var jobs = ReportScheduler.Jobs(s, log);
        var today = DateOnly.FromDateTime(DateTime.Now);
        List<(string Job, DateOnly First)> todo;
        switch (a.FirstOrDefault()?.ToLowerInvariant())
        {
            case "daily":
                todo = [(ReportJobs.Daily, a.Length > 1 ? DateOnly.ParseExact(a[1], "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) : today.AddDays(-1))];
                break;
            case "weekly":
                // No date: the audit week that ended most recently. A date: the packet that already covers it
                // (it may be on an earlier audit day's boundary), else the audit week it falls in.
                var inWeek = a.Length > 1 ? DateOnly.ParseExact(a[1], "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) : today.AddDays(-7);
                var existing = a.Length > 1 ? await jobs.WeeklyContainingAsync(inWeek, CancellationToken.None).ConfigureAwait(false) : null;
                todo = [(ReportJobs.Weekly, existing ?? jobs.WeekStartFor(inWeek))];
                break;
            case "audit-day":
                return AuditDay(s, jobs, a.Length > 1 ? a[1] : null);
            case "due":
                todo = await jobs.DueAsync(DateTime.Now, CancellationToken.None).ConfigureAwait(false);
                if (todo.Count == 0)
                {
                    Console.WriteLine("Nothing is due: every report up to now has been made.");
                    return 0;
                }
                break;
            default:
                Console.WriteLine("Usage: SyslogServer.exe report daily [YYYY-MM-DD] | weekly [a date in the week] | due   [--no-email]");
                Console.WriteLine("       SyslogServer.exe report audit-day [Mon..Sun]     the day of the weekly audit (shows it, or changes it)");
                return 2;
        }
        var ok = true;
        foreach (var (job, first) in todo)
        {
            Console.WriteLine($"Making the {job} report for {first:yyyy-MM-dd}{(job == ReportJobs.Weekly ? " week" : "")}...");
            var r = await jobs.RunAsync(job, first, email, CancellationToken.None).ConfigureAwait(false);
            if (r.Ok)
            {
                Console.WriteLine($"  {r.Summary}");
                Console.WriteLine($"  {r.HtmlPath}");
                Console.WriteLine($"  SHA-256 {r.Sha256} (recorded in the audit log)");
                Console.WriteLine(email ? (r.Emailed ? "  e-mailed" : $"  not e-mailed: {r.Error ?? "e-mail for this report is turned off"}") : "  not e-mailed (--no-email)");
            }
            else
            {
                Console.WriteLine($"  FAILED: {r.Error}");
                ok = false;
            }
        }
        return ok ? 0 : 1;
    }

    public static async Task<int> TestEmailAsync(Settings s)
    {
        ArgumentNullException.ThrowIfNull(s);
        var jobs = ReportScheduler.Jobs(s, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance);
        Console.WriteLine($"Sending a test message from {s.Email.From} to {string.Join(", ", s.Email.To)} through {s.Email.Server}:{s.Email.Port}...");
        return await jobs.TestEmailAsync(m => Console.WriteLine("  " + m), CancellationToken.None).ConfigureAwait(false) ? 0 : 1;
    }

    /// <summary>review [weeks] | review sign [YYYY-MM-DD in the week] --by "Name" [--note "text"]</summary>
    public static async Task<int> ReviewAsync(Settings s, string[] args)
    {
        ArgumentNullException.ThrowIfNull(s);
        ArgumentNullException.ThrowIfNull(args);
        var jobs = ReportScheduler.Jobs(s, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance);
        string? Opt(string name)
        {
            var i = Array.FindIndex(args, a => a.Equals(name, StringComparison.OrdinalIgnoreCase));
            return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
        }
        var status = await jobs.ReviewStatusAsync(12, CancellationToken.None).ConfigureAwait(false);
        static string Iso(DateOnly d) => ReportJobs.WeekLabel(d);
        if (args.FirstOrDefault()?.Equals("sign", StringComparison.OrdinalIgnoreCase) == true)
        {
            var by = Opt("--by");
            if (string.IsNullOrWhiteSpace(by))
            {
                Console.WriteLine("Usage: SyslogServer.exe review sign [YYYY-MM-DD in the week] --by \"Name\" [--note \"text\"]");
                return 2;
            }
            DateOnly week;
            var dateArg = args.Skip(1).FirstOrDefault(a => !a.StartsWith("--", StringComparison.Ordinal) && a != by && a != Opt("--note"));
            if (dateArg is not null)
            {
                var day = DateOnly.ParseExact(dateArg, "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
                week = await jobs.WeeklyContainingAsync(day, CancellationToken.None).ConfigureAwait(false) ?? jobs.WeekStartFor(day);
            }
            else
            {
                var open = status.FirstOrDefault(x => x.Review is null);
                if (open.Start == default)
                {
                    Console.WriteLine("Every weekly packet is already signed off.");
                    return 0;
                }
                week = status.Where(x => x.Review is null).Min(x => x.Start);   // oldest unsigned first
            }
            var iso = await jobs.SignAsync(week, by, Opt("--note") ?? "", CancellationToken.None).ConfigureAwait(false);
            Console.WriteLine($"Signed off: weekly packet {iso} reviewed by {by} at {DateTime.Now:yyyy-MM-dd HH:mm}. Recorded in the audit log.");
            var left = status.Count(x => x.Review is null && x.Start != week);
            if (left > 0)
            {
                Console.WriteLine($"{left} more packet(s) not signed off yet: SyslogServer.exe review");
            }
            return 0;
        }
        if (status.Count == 0)
        {
            Console.WriteLine("No weekly packet has been made yet.");
            return 0;
        }
        Console.WriteLine("Weekly packets, newest first:");
        foreach (var (start, sha, r) in status)
        {
            Console.WriteLine($"  {Iso(start)}  ({start:MMM d})  " + (r is null ? "NOT SIGNED OFF" : $"signed {r.ReviewedAt.ToLocalTime():yyyy-MM-dd HH:mm} by {r.ReviewedBy}{(r.Note.Length > 0 ? " - " + r.Note : "")}"));
        }
        Console.WriteLine();
        Console.WriteLine("To sign off the oldest unsigned one: SyslogServer.exe review sign --by \"Your Name\"");
        return 0;
    }

    /// <summary>Checks watchlist.json and writes WATCHLIST.md beside it.</summary>
    public static int WatchlistCheck(Settings s)
    {
        ArgumentNullException.ThrowIfNull(s);
        var path = ReportScheduler.Jobs(s, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance).WatchlistPath;
        var w = Syslog.Reports.Watchlist.Load(path);
        var doc = Path.Combine(Path.GetDirectoryName(path)!, "WATCHLIST.md");
        File.WriteAllText(doc, Syslog.Reports.WatchlistDoc.Build(w));
        Console.WriteLine($"{path}: OK. {w.Enabled.Count()} of {w.Rules.Count} rules active " +
                          $"({w.Enabled.Count(r => r.Severity == "high")} high, {w.Enabled.Count(r => r.Severity == "medium")} medium, {w.Enabled.Count(r => r.Severity == "low")} low).");
        Console.WriteLine($"SHA-256 {w.Sha256} (a change is recorded in the audit log at the next report).");
        Console.WriteLine($"Readable version written: {doc}");
        return 0;
    }

    // ── install / uninstall (Windows) ────────────────────────────────────

    public static int Install(Settings s, string baseDir)
    {
        ArgumentNullException.ThrowIfNull(s);
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("install is for Windows.");
            return 2;
        }
        return InstallWindows(s, baseDir);
    }

    [SupportedOSPlatform("windows")]
    private static int InstallWindows(Settings s, string baseDir)
    {
        if (!IsAdmin())
        {
            Console.WriteLine("Run this from a PowerShell or command prompt opened as administrator.");
            return 2;
        }
        var problems = s.Validate();
        if (problems.Count > 0)
        {
            Console.WriteLine("appsettings.json needs fixing first:");
            problems.ForEach(p => Console.WriteLine("  " + p));
            return 2;
        }
        var exe = Environment.ProcessPath!;
        var steps = new List<(string What, string File, string Args)>
        {
            ("create the service", "sc.exe",
                $"create {ServiceName} binPath= \"\\\"{exe}\\\"\" start= delayed-auto obj= \"{Account}\" DisplayName= \"{DisplayName}\""),
            ("describe it", "sc.exe", $"description {ServiceName} \"Receives syslog (UDP, TCP, TLS) and stores it in PostgreSQL.\""),
            ("restart it after a failure", "sc.exe", $"failure {ServiceName} reset= 86400 actions= restart/60000/restart/60000/restart/300000"),
            ("restart on error exits too", "sc.exe", $"failureflag {ServiceName} 1"),
            ("allow a clean stop (60 s)", "reg.exe",
                $"add HKLM\\SYSTEM\\CurrentControlSet\\Services\\{ServiceName} /v PreshutdownTimeout /t REG_DWORD /d 60000 /f"),
        };
        foreach (var dir in DataDirectories(s))
        {
            Directory.CreateDirectory(dir);
            steps.Add(($"let the service write to {dir}", "icacls.exe", $"\"{dir}\" /grant \"{Account}:(OI)(CI)M\""));
        }
        var settingsFile = Path.Combine(baseDir, "appsettings.json");
        steps.Add(("protect appsettings.json (it holds the database password)", "icacls.exe",
                   $"\"{settingsFile}\" /inheritance:r /grant:r \"*S-1-5-32-544:F\" \"*S-1-5-18:F\" \"{Account}:R\""));
        foreach (var (proto, port) in s.Ports())
        {
            var rule = $"Syslog v2 {proto} {port}";
            steps.Add(($"open {proto} {port} in Windows Firewall", "netsh.exe", $"advfirewall firewall delete rule name=\"{rule}\""));
            steps.Add(("", "netsh.exe", $"advfirewall firewall add rule name=\"{rule}\" dir=in action=allow protocol={proto} localport={port}"));
        }
        steps.Add(("schedule the daily old-versus-new comparison (06:10)", "schtasks.exe",
                   $"/Create /TN \"{CompareTask}\" /TR \"\\\"{exe}\\\" compare\" /SC DAILY /ST 06:10 /RU SYSTEM /RL HIGHEST /F"));
        foreach (var (what, file, arguments) in steps)
        {
            var (code, output) = Run(file, arguments);
            var ignorable = file == "netsh.exe" && arguments.Contains("delete rule", StringComparison.Ordinal);
            if (!string.IsNullOrEmpty(what))
            {
                Console.WriteLine($"[{(code == 0 || ignorable ? " OK " : "FAIL")}] {what}");
            }
            if (code != 0 && !ignorable)
            {
                Console.WriteLine("       " + output.Trim().Replace("\n", "\n       ", StringComparison.Ordinal));
                if (what == "create the service")
                {
                    return 1;
                }
            }
        }
        if (!System.Diagnostics.EventLog.SourceExists(ServiceName))
        {
            System.Diagnostics.EventLog.CreateEventSource(ServiceName, "Application");
        }
        Console.WriteLine("[ OK ] register with the Windows event log");
        var account = Account;
        var (startCode, startOut) = Run("sc.exe", $"start {ServiceName}");
        if (startCode == 1069 || startOut.Contains("1069", StringComparison.Ordinal))
        {
            // "Logon failure": the server's policy does not let the service's own virtual account
            // log on as a service (common on hardened servers, often set by Group Policy).
            // Fall back to Local Service: built in, low-privilege, always allowed to run services.
            Console.WriteLine($"[NOTE] Windows policy does not allow {Account} to log on as a service on this server;");
            Console.WriteLine("       using Local Service instead (also a low-privilege account).");
            account = LocalServiceAccount;
            Run("sc.exe", $"config {ServiceName} obj= \"{LocalServiceAccount}\" password= \"\"");
            foreach (var dir in DataDirectories(s))
            {
                Run("icacls.exe", $"\"{dir}\" /grant \"{LocalServiceAccount}:(OI)(CI)M\"");
            }
            Run("icacls.exe", $"\"{settingsFile}\" /grant \"{LocalServiceAccount}:R\"");
            (startCode, startOut) = Run("sc.exe", $"start {ServiceName}");
        }
        Console.WriteLine($"[{(startCode == 0 ? " OK " : "FAIL")}] start the service");
        if (startCode != 0)
        {
            Console.WriteLine("       " + startOut.Trim());
        }
        Console.WriteLine($"\nInstalled as \"{DisplayName}\", running as {account} (a low-privilege account).");
        Console.WriteLine($"Status: {s.Status.File}   Logs: {s.Log.Directory}   Errors also go to the Application event log.");
        Console.WriteLine($"Daily comparison reports: {Path.Combine(s.Compare.Directory, "reports")}");
        return startCode == 0 ? 0 : 1;
    }

    public static int Uninstall(Settings s)
    {
        ArgumentNullException.ThrowIfNull(s);
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("uninstall is for Windows.");
            return 2;
        }
        if (!IsAdmin())
        {
            Console.WriteLine("Run this from a PowerShell or command prompt opened as administrator.");
            return 2;
        }
        Console.WriteLine("Stopping (it writes what is still queued first)...");
        Run("sc.exe", $"stop {ServiceName}");
        for (var i = 0; i < 90 && Run("sc.exe", $"query {ServiceName}").Output.Contains("STOP_PENDING", StringComparison.Ordinal); i++)
        {
            Thread.Sleep(1000);
        }
        var (code, output) = Run("sc.exe", $"delete {ServiceName}");
        Console.WriteLine(code == 0 ? "[ OK ] service removed" : "[FAIL] " + output.Trim());
        foreach (var (proto, port) in s.Ports())
        {
            Run("netsh.exe", $"advfirewall firewall delete rule name=\"Syslog v2 {proto} {port}\"");
        }
        Console.WriteLine("[ OK ] firewall rules removed");
        Run("schtasks.exe", $"/Delete /TN \"{CompareTask}\" /F");
        Console.WriteLine("[ OK ] daily comparison task removed");
        Console.WriteLine("Data, spool, logs and the database are left as they are.");
        return code == 0 ? 0 : 1;
    }

    [SupportedOSPlatform("windows")]
    private static bool IsAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static (int Code, string Output) Run(string file, string arguments)
    {
        var psi = new ProcessStartInfo(file, arguments)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        using var p = Process.Start(psi)!;
        var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, output);
    }
}
