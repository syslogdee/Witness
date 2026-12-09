using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace Syslog.Reports;

#pragma warning disable CA1819 // bound from appsettings.json

/// <summary>Report settings (appsettings.json "Reports").</summary>
public sealed class ReportSettings
{
    public bool Enabled { get; set; } = true;
    public string Directory { get; set; } = @"D:\SyslogV2\reports";
    /// <summary>The watchlist file; a relative path is relative to the program folder.</summary>
    public string Watchlist { get; set; } = "watchlist.json";
    public string DailyAt { get; set; } = "06:00";
    /// <summary>
    /// The day of the weekly log audit (Mon to Sun). The weekly packet is made that morning, at WeeklyAt,
    /// and covers the seven days before it: for "Wed", Wednesday to Tuesday.
    /// </summary>
    public string WeeklyDay { get; set; } = "Mon";
    public string WeeklyAt { get; set; } = "06:30";
    public int CatchUpDays { get; set; } = 14;
    public int RetentionDays { get; set; } = 730;
    public int TimeLimitMinutes { get; set; } = 60;
    public bool EmailDaily { get; set; } = true;
    public bool EmailWeekly { get; set; } = true;
    /// <summary>The weekly packet's "Logbook entry" lines, in the logbook's order (empty = the defaults).</summary>
    public LogbookField[] Logbook { get; set; } = [];
}

/// <summary>The outcome of one report run.</summary>
public sealed record RunResult(string Job, string Period, bool Ok, string Summary, string? HtmlPath, string? Sha256, bool Emailed, string? Error);

/// <summary>
/// Runs the daily report and the weekly audit packet for a period: analysis, files, SHA-256,
/// a row in report_runs, an entry in the tamper-evident audit log, and e-mail.
/// </summary>
public sealed partial class ReportJobs(string connectionString, ReportSettings settings, EmailSettings email, string programDir,
                                       string version, ILogger log, HostSettings? hosts = null)
{
    private readonly HostNames _names = new(hosts ?? new HostSettings());
    public const string Daily = "daily";
    public const string Weekly = "weekly";

    public string WatchlistPath => Path.IsPathRooted(settings.Watchlist) ? settings.Watchlist : Path.Combine(programDir, settings.Watchlist);

    public static (DateTimeOffset From, DateTimeOffset To) LocalRange(DateOnly first, int days)
    {
        static DateTimeOffset At(DateOnly d)
        {
            var t = d.ToDateTime(TimeOnly.MinValue);
            return new DateTimeOffset(t, TimeZoneInfo.Local.GetUtcOffset(t));
        }
        return (At(first), At(first.AddDays(days)));
    }

    /// <summary>The first day of the audit week that <paramref name="d"/> falls in, for weeks that start on <paramref name="first"/>.</summary>
    public static DateOnly WeekStart(DateOnly d, DayOfWeek first = DayOfWeek.Monday) => d.AddDays(-(((int)d.DayOfWeek - (int)first + 7) % 7));

    /// <summary>"Mon", "wednesday" and the like as a day; Monday when it cannot be read.</summary>
    public static DayOfWeek ParseDay(string? day)
    {
        var t = (day ?? "").Trim();
        foreach (var d in Enum.GetValues<DayOfWeek>())
        {
            if (t.Length >= 3 && d.ToString().StartsWith(t, StringComparison.OrdinalIgnoreCase))
            {
                return d;
            }
        }
        return DayOfWeek.Monday;
    }

    /// <summary>The day of the weekly audit (Reports:WeeklyDay): audit weeks start on it.</summary>
    public DayOfWeek AuditDay => ParseDay(settings.WeeklyDay);

    /// <summary>The first day of the audit week that <paramref name="d"/> falls in.</summary>
    public DateOnly WeekStartFor(DateOnly d) => WeekStart(d, AuditDay);

    /// <summary>
    /// The name of a week in file names and tables: "2026-W49" for a Monday week (the ISO week), and
    /// "2026-W49-Wed" for a week that starts on another day, so packets made before and after the audit
    /// day was changed never share a file name.
    /// </summary>
    public static string WeekLabel(DateOnly weekStart)
    {
        var d = weekStart.ToDateTime(TimeOnly.MinValue);
        var iso = string.Create(CultureInfo.InvariantCulture, $"{ISOWeek.GetYear(d)}-W{ISOWeek.GetWeekOfYear(d):00}");
        return weekStart.DayOfWeek == DayOfWeek.Monday ? iso : iso + "-" + weekStart.DayOfWeek.ToString()[..3];
    }

    /// <summary>The start of the existing weekly packet whose seven days include <paramref name="d"/>, if there is one.</summary>
    public async Task<DateOnly?> WeeklyContainingAsync(DateOnly d, CancellationToken ct)
    {
        await using var c = new NpgsqlConnection(connectionString);
        await c.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(
            "SELECT period_start FROM syslog.report_runs WHERE job = 'weekly' AND period_start <= @t AND period_end > @t ORDER BY period_start DESC LIMIT 1", c);
        cmd.Parameters.AddWithValue("t", LocalRange(d, 1).From.UtcDateTime);
        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) is DateTime t
            ? DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(t, DateTimeKind.Utc), TimeZoneInfo.Local)) : null;
    }

    // ── run ──────────────────────────────────────────────────────────────

    public async Task<RunResult> RunAsync(string job, DateOnly first, bool sendEmail, CancellationToken ct)
    {
        var days = job == Weekly ? 7 : 1;
        var (from, to) = LocalRange(first, days);
        var period = job == Weekly ? first.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + " week" : first.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await StartRunAsync(conn, job, from, to, ct).ConfigureAwait(false);
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(TimeSpan.FromMinutes(Math.Max(5, settings.TimeLimitMinutes)));
            var w = Watchlist.Load(WatchlistPath);
            await AuditWatchlistAsync(conn, w, ct).ConfigureAwait(false);
            var analyzer = new Analyzer(connectionString, w, _names);
            ReportOutput output;
            var extra = new Dictionary<string, object>(StringComparer.Ordinal);
            if (job == Daily)
            {
                var a = await analyzer.RunAsync(from, to, baseline: false, integrity: true, limit.Token).ConfigureAwait(false);
                output = ReportWriter.Daily(first, a, w, version);
                extra["integrity_problems"] = a.IntegrityProblems.Count;
                extra["batches"] = a.Batches;
                extra["rows"] = a.BatchRows;
                extra["messages"] = a.Messages;
            }
            else
            {
                var a = await analyzer.RunAsync(from, to, baseline: true, integrity: false, limit.Token).ConfigureAwait(false);
                var integrity = await WeekIntegrityAsync(conn, first, limit.Token).ConfigureAwait(false);
                var extras = new WeeklyExtras
                {
                    Logbook = settings.Logbook.Length > 0 ? settings.Logbook : Logbook_.Defaults,
                    Earlier = await EarlierAsync(conn, first, 6, limit.Token).ConfigureAwait(false),
                };
                output = ReportWriter.Weekly(first, a, w, integrity, version, extras);
                await Analyzer.SaveWeeklyCountsAsync(connectionString, first, a, limit.Token).ConfigureAwait(false);
                extra["integrity_problems"] = integrity.Sum(i => i.Problems);
                extra["messages"] = a.Messages;
            }
            var (htmlPath, sha, files) = Write(job, output);
            if (output.Logbook.Count > 0)
            {
                Logbook_.AppendCsv(Path.Combine(settings.Directory, job, "logbook.csv"), output.Logbook, sha);
            }
            var emailed = false;
            string? emailError = null;
            if (sendEmail)
            {
                (emailed, emailError) = await EmailAsync(job, output, files, ct).ConfigureAwait(false);
            }
            await FinishRunAsync(conn, job, from, "done", files, sha, emailed, emailError, extra, ct).ConfigureAwait(false);
            await AuditAsync(conn, "report_generated", $"{job} {period} sha256={sha} file={Path.GetFileName(htmlPath)}", ct).ConfigureAwait(false);
            Log.Generated(log, job, period, htmlPath);
            return new RunResult(job, period, true, output.Summary, htmlPath, sha, emailed, emailError);
        }
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            var reason = e is OperationCanceledException ? $"took longer than {settings.TimeLimitMinutes} minutes" : e.Message;
            await FinishRunAsync(conn, job, from, "failed", [], null, false, reason, null, CancellationToken.None).ConfigureAwait(false);
            Log.Failed(log, job, period, reason, e);
            return new RunResult(job, period, false, "", null, null, false, reason);
        }
    }

    private (string Html, string Sha, List<string> Files) Write(string job, ReportOutput o)
    {
        var dir = Path.Combine(settings.Directory, job);
        System.IO.Directory.CreateDirectory(dir);
        var files = new List<string>();
        var htmlPath = Path.Combine(dir, o.FileStem + ".html");
        var bytes = new UTF8Encoding(false).GetBytes(o.Html);
        File.WriteAllBytes(htmlPath, bytes);
        files.Add(htmlPath);
        var sha = Convert.ToHexStringLower(SHA256.HashData(bytes));
        var sums = new StringBuilder().Append(CultureInfo.InvariantCulture, $"{sha}  {Path.GetFileName(htmlPath)}\n");
        foreach (var (name, csv) in o.Csv)
        {
            var p = Path.Combine(dir, name);
            var cb = new UTF8Encoding(true).GetBytes(csv);       // BOM so Excel opens it as UTF-8
            File.WriteAllBytes(p, cb);
            files.Add(p);
            sums.Append(CultureInfo.InvariantCulture, $"{Convert.ToHexStringLower(SHA256.HashData(cb))}  {name}\n");
        }
        var sumPath = Path.Combine(dir, o.FileStem + ".sha256");
        File.WriteAllText(sumPath, sums.ToString());
        files.Add(sumPath);
        return (htmlPath, sha, files);
    }

    private async Task<(bool, string?)> EmailAsync(string job, ReportOutput o, List<string> files, CancellationToken ct)
    {
        if ((job == Daily && !settings.EmailDaily) || (job == Weekly && !settings.EmailWeekly))
        {
            return (false, null);
        }
        var mailer = new Mailer(email);
        if (!mailer.Ready)
        {
            return (false, "e-mail is not configured (Email section of appsettings.json)");
        }
        try
        {
            var attach = files.Where(f => f.EndsWith(".csv", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".sha256", StringComparison.OrdinalIgnoreCase))
                              .ToDictionary(f => Path.GetFileName(f), File.ReadAllBytes, StringComparer.Ordinal);
            attach[Path.GetFileName(files[0])] = File.ReadAllBytes(files[0]);
            var subject = (o.High > 0 ? "[ATTENTION] " : "") + "Witness: " + o.Title;
            var text = o.Logbook.Count > 0
                ? "LOGBOOK ENTRY\n" + Logbook_.Line(o.Logbook) + "\nReport SHA-256: " + Sha256Of(files[0]) + "\n\n" + o.Summary
                : o.Summary;
            await mailer.SendAsync(subject, o.Html, text + "\n\nThe full report is attached and saved at " + files[0], attach, null, ct).ConfigureAwait(false);
            return (true, null);
        }
#pragma warning disable CA1031 // a mail failure must never lose the report: it is saved, logged and retried
        catch (Exception e) when (e is not OperationCanceledException)
#pragma warning restore CA1031
        {
            Log.EmailFailed(log, job, e.Message);
            return (false, e.Message);
        }
    }

    private static string Sha256Of(string path) => Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));

    // ── review sign-off (AU-6) ───────────────────────────────────────────

    /// <summary>Earlier weekly packets that were made (newest first), with their sign-off if any.</summary>
    private static async Task<List<(DateOnly, ReviewRecord?)>> EarlierAsync(NpgsqlConnection c, DateOnly before, int count, CancellationToken ct)
    {
        var list = new List<(DateOnly, ReviewRecord?)>();
        await using var cmd = new NpgsqlCommand("""
            SELECT r.period_start::date, v.reviewed_at, v.reviewed_by, v.note
              FROM syslog.report_runs r
              LEFT JOIN LATERAL (SELECT reviewed_at, reviewed_by, note FROM syslog.report_reviews x
                                  WHERE x.job = 'weekly' AND x.period_start = r.period_start::date
                                  ORDER BY reviewed_at DESC LIMIT 1) v ON true
             WHERE r.job = 'weekly' AND r.status = 'done' AND r.period_start::date < @b
             ORDER BY r.period_start DESC LIMIT @n
            """, c);
        cmd.Parameters.AddWithValue("b", before);
        cmd.Parameters.AddWithValue("n", count);
        try
        {
            await using var rd = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await rd.ReadAsync(ct).ConfigureAwait(false))
            {
                var start = DateOnly.FromDateTime(rd.GetDateTime(0));
                list.Add((start, rd.IsDBNull(1) ? null
                    : new ReviewRecord(start, new DateTimeOffset(rd.GetDateTime(1), TimeSpan.Zero), rd.GetString(2), rd.GetString(3))));
            }
        }
        catch (PostgresException e) when (e.SqlState == "42P01")
        {
            // report_reviews does not exist yet (schema 004 not applied)
        }
        return list;
    }

    /// <summary>Weekly packets of the last <paramref name="weeks"/> weeks and their sign-offs (newest first).</summary>
    public async Task<List<(DateOnly Start, string? Sha256, ReviewRecord? Review)>> ReviewStatusAsync(int weeks, CancellationToken ct)
    {
        await using var c = new NpgsqlConnection(connectionString);
        await c.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand("""
            SELECT r.period_start::date, r.report_sha256, v.reviewed_at, v.reviewed_by, v.note
              FROM syslog.report_runs r
              LEFT JOIN LATERAL (SELECT reviewed_at, reviewed_by, note FROM syslog.report_reviews x
                                  WHERE x.job = 'weekly' AND x.period_start = r.period_start::date
                                  ORDER BY reviewed_at DESC LIMIT 1) v ON true
             WHERE r.job = 'weekly' AND r.status = 'done'
             ORDER BY r.period_start DESC LIMIT @n
            """, c);
        cmd.Parameters.AddWithValue("n", weeks);
        var list = new List<(DateOnly, string?, ReviewRecord?)>();
        await using var rd = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await rd.ReadAsync(ct).ConfigureAwait(false))
        {
            var start = DateOnly.FromDateTime(rd.GetDateTime(0));
            list.Add((start, rd.IsDBNull(1) ? null : rd.GetString(1), rd.IsDBNull(2) ? null
                : new ReviewRecord(start, new DateTimeOffset(rd.GetDateTime(2), TimeSpan.Zero), rd.GetString(3), rd.GetString(4))));
        }
        return list;
    }

    /// <summary>
    /// Records that a weekly packet was reviewed: a row in report_reviews and an entry in the
    /// tamper-evident audit log naming the reviewer and the packet's SHA-256.
    /// </summary>
    public Task<string> SignAsync(DateOnly weekStart, string by, string note, CancellationToken ct) =>
        SignAsync(connectionString, weekStart, by, note, ct);

    /// <summary>The same, for callers without a ReportJobs (the web console).</summary>
    public static async Task<string> SignAsync(string connectionString, DateOnly weekStart, string by, string note, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(by);
        await using var c = new NpgsqlConnection(connectionString);
        await c.OpenAsync(ct).ConfigureAwait(false);
        string? sha;
        await using (var q = new NpgsqlCommand("SELECT report_sha256 FROM syslog.report_runs WHERE job = 'weekly' AND status = 'done' AND period_start::date = @p", c))
        {
            q.Parameters.AddWithValue("p", weekStart);
            sha = await q.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
        }
        if (sha is null)
        {
            throw new InvalidOperationException($"there is no weekly packet for the week starting {weekStart:yyyy-MM-dd}");
        }
        await using (var ins = new NpgsqlCommand(
            "INSERT INTO syslog.report_reviews (job, period_start, reviewed_by, note, report_sha256) VALUES ('weekly', @p, @b, @n, @s)", c))
        {
            ins.Parameters.AddWithValue("p", weekStart);
            ins.Parameters.AddWithValue("b", by.Trim());
            ins.Parameters.AddWithValue("n", note ?? "");
            ins.Parameters.AddWithValue("s", sha);
            await ins.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        var iso = WeekLabel(weekStart);
        await AuditAsync(c, "report_reviewed", $"weekly {iso} reviewed by {by.Trim()}{(string.IsNullOrWhiteSpace(note) ? "" : ": " + note)}; packet sha256={sha}", ct).ConfigureAwait(false);
        return iso;
    }

    /// <summary>Sends one test message and reports each step.</summary>
    public async Task<bool> TestEmailAsync(Action<string> trace, CancellationToken ct)
    {
        var mailer = new Mailer(email);
        if (!mailer.Ready)
        {
            trace("e-mail is not configured: set Email:Enabled, Server, Port, From and To in appsettings.json");
            return false;
        }
        try
        {
            await mailer.SendAsync($"Witness {version}: test message",
                $"<p>Test message from Witness {version} on {Environment.MachineName} at {DateTime.Now:yyyy-MM-dd HH:mm:ss}.</p>",
                $"Test message from Witness {version} on {Environment.MachineName}.", null, trace, ct).ConfigureAwait(false);
            trace("OK: the test message was accepted. Check that it arrived.");
            return true;
        }
#pragma warning disable CA1031 // report any failure to the person testing
        catch (Exception e)
#pragma warning restore CA1031
        {
            trace($"FAILED: {e.GetType().Name}: {e.Message}");
            return false;
        }
    }

    // ── what is due ──────────────────────────────────────────────────────

    /// <summary>Periods that should have a report by now and do not (or failed fewer than 3 times).</summary>
    public async Task<List<(string Job, DateOnly First)>> DueAsync(DateTime nowLocal, CancellationToken ct)
    {
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        DateOnly? firstData = null;
        await using (var cmd = new NpgsqlCommand("SELECT min(first_received) FROM syslog.ingest_batches", conn))
        {
            if (await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) is DateTime t)
            {
                firstData = DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(t, DateTimeKind.Utc), TimeZoneInfo.Local));
            }
        }
        if (firstData is null)
        {
            return [];
        }
        var done = new Dictionary<(string, DateTime), (string Status, int Attempts)>();
        await using (var cmd = new NpgsqlCommand("SELECT job, period_start, status, attempts FROM syslog.report_runs WHERE period_start >= now() - interval '120 days'", conn))
        await using (var rd = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await rd.ReadAsync(ct).ConfigureAwait(false))
            {
                done[(rd.GetString(0), rd.GetDateTime(1).ToUniversalTime())] = (rd.GetString(2), rd.GetInt32(3));
            }
        }
        bool Needed(string job, DateOnly d)
        {
            var key = (job, LocalRange(d, 1).From.UtcDateTime);
            return !done.TryGetValue(key, out var r) || (r.Status == "failed" && r.Attempts < 3);
        }
        var due = new List<(string, DateOnly)>();
        var today = DateOnly.FromDateTime(nowLocal);
        var dailyAt = TimeOnly.Parse(settings.DailyAt, CultureInfo.InvariantCulture);
        for (var d = today.AddDays(-Math.Max(1, settings.CatchUpDays)); d < today; d = d.AddDays(1))
        {
            var dueAt = d.AddDays(1).ToDateTime(dailyAt);
            if (d >= firstData && nowLocal >= dueAt && Needed(Daily, d))
            {
                due.Add((Daily, d));
            }
        }
        // Weekly: audit weeks start on the audit day, and each packet is due on the morning its week ends
        // (the next audit day). After the audit day is changed, weeks on the new boundary that earlier
        // packets already cover in full are not made again; the first new packet overlaps the last old one
        // by a few days, so no day falls between two packets.
        var weeklyAt = TimeOnly.Parse(settings.WeeklyAt, CultureInfo.InvariantCulture);
        var coveredTo = done.Where(kv => kv.Key.Item1 == Weekly && kv.Value.Status == "done")
            .Select(kv => DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(kv.Key.Item2, TimeZoneInfo.Local)).AddDays(7))
            .DefaultIfEmpty(DateOnly.MinValue).Max();
        var thisWeek = WeekStartFor(today);
        for (var ws = thisWeek.AddDays(-7 * Math.Max(1, (settings.CatchUpDays / 7) + 1)); ws < thisWeek; ws = ws.AddDays(7))
        {
            var exists = done.ContainsKey((Weekly, LocalRange(ws, 1).From.UtcDateTime));
            if (!exists && ws.AddDays(7) <= coveredTo)
            {
                continue;
            }
            if (ws.AddDays(7) > firstData && nowLocal >= ws.AddDays(7).ToDateTime(weeklyAt) && Needed(Weekly, ws))
            {
                due.Add((Weekly, ws));
            }
        }
        return due;
    }

    /// <summary>Deletes report files older than the retention period (2 years by default).</summary>
    public int Prune()
    {
        var removed = 0;
        if (!System.IO.Directory.Exists(settings.Directory))
        {
            return 0;
        }
        var cutoff = DateTime.Now.AddDays(-Math.Max(30, settings.RetentionDays));
        foreach (var f in System.IO.Directory.EnumerateFiles(settings.Directory, "*", SearchOption.AllDirectories))
        {
            if (File.GetLastWriteTime(f) < cutoff)
            {
                File.Delete(f);
                removed++;
            }
        }
        return removed;
    }

    // ── database ─────────────────────────────────────────────────────────

    private static async Task StartRunAsync(NpgsqlConnection c, string job, DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand(
            "INSERT INTO syslog.report_runs (job, period_start, period_end) VALUES (@j, @f, @t) " +
            "ON CONFLICT (job, period_start) DO UPDATE SET started_at = now(), finished_at = NULL, status = 'running', " +
            "attempts = syslog.report_runs.attempts + 1, error = NULL", c);
        cmd.Parameters.AddWithValue("j", job);
        cmd.Parameters.AddWithValue("f", from.UtcDateTime);
        cmd.Parameters.AddWithValue("t", to.UtcDateTime);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static async Task FinishRunAsync(NpgsqlConnection c, string job, DateTimeOffset from, string status, List<string> files,
                                             string? sha, bool emailed, string? error, Dictionary<string, object>? extra, CancellationToken ct)
    {
        var info = new Dictionary<string, object>(extra ?? [], StringComparer.Ordinal) { ["files"] = files };
        await using var cmd = new NpgsqlCommand(
            "UPDATE syslog.report_runs SET finished_at = now(), status = @s, files = @files::jsonb, report_sha256 = @sha, " +
            "emailed = @e, error = @err WHERE job = @j AND period_start = @f", c);
        cmd.Parameters.AddWithValue("s", status);
        cmd.Parameters.AddWithValue("files", JsonSerializer.Serialize(info));
        cmd.Parameters.AddWithValue("sha", (object?)sha ?? DBNull.Value);
        cmd.Parameters.AddWithValue("e", emailed);
        cmd.Parameters.AddWithValue("err", (object?)error ?? DBNull.Value);
        cmd.Parameters.AddWithValue("j", job);
        cmd.Parameters.AddWithValue("f", from.UtcDateTime);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static async Task AuditAsync(NpgsqlConnection c, string type, string detail, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("INSERT INTO syslog.audit_log (event_type, detail) VALUES (@t, @d)", c);
        cmd.Parameters.AddWithValue("t", type);
        cmd.Parameters.AddWithValue("d", detail);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    /// <summary>Records the watchlist's hash in the audit log whenever it differs from the last one recorded.</summary>
    private static async Task AuditWatchlistAsync(NpgsqlConnection c, Watchlist w, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand(
            "SELECT detail FROM syslog.audit_log WHERE event_type IN ('watchlist_loaded','watchlist_changed') ORDER BY chain_seq DESC LIMIT 1", c);
        var last = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
        if (last is null || !last.Contains(w.Sha256, StringComparison.Ordinal))
        {
            await AuditAsync(c, last is null ? "watchlist_loaded" : "watchlist_changed",
                $"sha256={w.Sha256} rules={w.Rules.Count} active={w.Enabled.Count()} file={w.Path}", ct).ConfigureAwait(false);
        }
    }

    /// <summary>Integrity for each day of a week: from that day's report, or checked now if it has none.</summary>
    private async Task<List<DayIntegrity>> WeekIntegrityAsync(NpgsqlConnection c, DateOnly weekStart, CancellationToken ct)
    {
        var list = new List<DayIntegrity>();
        for (var i = 0; i < 7; i++)
        {
            var d = weekStart.AddDays(i);
            var (from, to) = LocalRange(d, 1);
            string? json = null;
            await using (var cmd = new NpgsqlCommand("SELECT files::text FROM syslog.report_runs WHERE job = 'daily' AND period_start = @f AND status = 'done'", c))
            {
                cmd.Parameters.AddWithValue("f", from.UtcDateTime);
                json = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
            }
            if (json is not null)
            {
                using var doc = JsonDocument.Parse(json);
                var r = doc.RootElement;
                list.Add(new DayIntegrity(d, r.TryGetProperty("batches", out var b) ? b.GetInt64() : 0,
                                          r.TryGetProperty("rows", out var n) ? n.GetInt64() : 0,
                                          r.TryGetProperty("integrity_problems", out var p) ? p.GetInt32() : 0, "daily report"));
                continue;
            }
            try
            {
                var w = Watchlist.Load(WatchlistPath);
                var check = await new Analyzer(connectionString, w).RunAsync(from, to, baseline: false, integrity: true, ct).ConfigureAwait(false);
                list.Add(new DayIntegrity(d, check.Batches, check.BatchRows, check.IntegrityProblems.Count, "weekly packet"));
            }
            catch (NpgsqlException)
            {
                list.Add(new DayIntegrity(d, 0, 0, 0, "not checked"));
            }
        }
        return list;
    }

    private static partial class Log
    {
        [LoggerMessage(4001, LogLevel.Information, "Report {Job} {Period} written: {Path}")]
        public static partial void Generated(ILogger log, string job, string period, string path);

        [LoggerMessage(4002, LogLevel.Error, "Report {Job} {Period} FAILED: {Reason}")]
        public static partial void Failed(ILogger log, string job, string period, string reason, Exception exception);

        [LoggerMessage(4003, LogLevel.Error, "Report {Job} could not be e-mailed (it is saved): {Error}")]
        public static partial void EmailFailed(ILogger log, string job, string error);
    }
}
