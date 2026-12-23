using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using HotChocolate;
using HotChocolate.Authorization;
using HotChocolate.Types;
using Microsoft.AspNetCore.Http;
using Npgsql;
using Path = System.IO.Path;

namespace Syslog.Api;

/// <summary>Where the service keeps what the console shows: set by the hosting service.</summary>
public sealed record ApiContext(string DataDirectory, string HealthFile, string ReportsDirectory, string CompareDirectory, string Machine)
{
    public int HealthMaxAgeSeconds { get; init; } = 180;
    /// <summary>Routes dashboard timing diagnostics to the hosting service log.</summary>
    public Microsoft.Extensions.Logging.ILogger PerformanceLogger { get; init; } = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
    public string WatchlistFile { get; init; } = Path.Combine(AppContext.BaseDirectory, "watchlist.json");
    public Syslog.Reports.HostSettings Hosts { get; init; } = new();
    /// <summary>The report and e-mail settings the service is using. The same objects, so a change made here takes effect at once.</summary>
    public Syslog.Reports.ReportSettings Reports { get; init; } = new();
    public Syslog.Reports.EmailSettings Email { get; init; } = new();
    /// <summary>The day of the weekly audit and the time its packet is made.</summary>
    public string WeeklyDay => Reports.WeeklyDay;
    public string WeeklyAt => Reports.WeeklyAt;
    /// <summary>Where the report schedule and recipients set from the console are kept.</summary>
    public string SiteSettingsPath { get; init; } = Path.Combine(DataDirectory, "site-settings.json");
    /// <summary>Where the watchlist choices set from the console are kept. Null: the console cannot change the watchlist.</summary>
    public string? WatchlistSiteFile { get; init; }
    /// <summary>Whether routing rules run on this server (Routing:Enabled).</summary>
    public bool RoutingEnabled { get; init; }
    /// <summary>Where sender names set from the console are kept.</summary>
    public string AliasFile { get; init; } = Path.Combine(DataDirectory, "host-aliases.json");
    public string Version { get; init; } = typeof(ApiContext).Assembly.GetName().Version?.ToString(3) ?? "";
    public string SettingsFile { get; init; } = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
    /// <summary>The settings in effect as JSON (masked again before they are shown).</summary>
    public Func<string>? SettingsJson { get; init; }
    public System.Security.Cryptography.X509Certificates.X509Certificate2? Certificate { get; init; }

    public static ApiContext Default(string dataDirectory) =>
        new(dataDirectory, Path.Combine(dataDirectory, "health.json"), Path.Combine(dataDirectory, "reports"),
            Path.Combine(dataDirectory, "compare"), Environment.MachineName);
}

public sealed record HealthDto(DateTimeOffset? CheckedAt, bool Healthy, IReadOnlyList<string> Problems, bool Known);
public sealed record RunDto(string Kind, string Name, DateTimeOffset StartedAt, DateTimeOffset? FinishedAt, string Status, string? Error);
public sealed record ReportBriefDto(string Job, DateOnly PeriodStart, string Status, DateTimeOffset? FinishedAt);
public sealed record CutoverDto(int MatchingDays, int Needed, string? LastDay, string? LastVerdict);
public sealed record AlertDto(long Id, DateTimeOffset RaisedAt, string RuleId, string Title, string Severity, string? Host, string? Account, string? Source,
                              DateTimeOffset FirstAt, DateTimeOffset LastAt, long Count, string Detail, string? Example, string Nist,
                              DateTimeOffset? AcknowledgedAt, string? AcknowledgedBy, string? AckNote);
public sealed record DashboardStatusDto(string Machine, DateTimeOffset At, HealthDto Health, long MessagesLast5Min, long MessagesLastHour,
                                        int OpenAlerts, int OpenHighAlerts, IReadOnlyList<AlertDto> RecentAlerts,
                                        RunDto? LastBackup, RunDto? LastRestoreTest, ReportBriefDto? LastDaily, ReportBriefDto? LastWeekly,
                                        int UnsignedWeekly, CutoverDto? Cutover, string AuditDay, DateTimeOffset NextWeeklyAt);
public sealed record DashboardHistoryDto(DateTimeOffset At, long MessagesLast24h, int SendersActive, int OverdueSenders, int StoppedSenders,
                                         IReadOnlyList<SenderSummaryDto> Overdue, IReadOnlyList<long> Hourly, DateTimeOffset HourlyFrom);
public sealed record OverviewDto(string Machine, DateTimeOffset At, HealthDto Health, long MessagesLast5Min, long MessagesLastHour, long MessagesLast24h,
                                 int SendersActive, int OverdueSenders, int StoppedSenders, IReadOnlyList<SenderSummaryDto> Overdue,
                                 IReadOnlyList<long> Hourly, DateTimeOffset HourlyFrom, int OpenAlerts, int OpenHighAlerts, IReadOnlyList<AlertDto> RecentAlerts,
                                 RunDto? LastBackup, RunDto? LastRestoreTest, ReportBriefDto? LastDaily, ReportBriefDto? LastWeekly, int UnsignedWeekly, CutoverDto? Cutover,
                                 string AuditDay, DateTimeOffset NextWeeklyAt);
public sealed record ReviewDto(DateTimeOffset ReviewedAt, string ReviewedBy, string Note);
public sealed record ReportFileDto(string Name, long Bytes);
public sealed record ReportDto(string Job, DateOnly PeriodStart, DateOnly PeriodEnd, string Status, DateTimeOffset? FinishedAt, string? Sha256, bool Emailed,
                               string? Error, string? Summary, IReadOnlyList<ReportFileDto> Files, ReviewDto? Review);

/// <summary>Console queries: the overview, alerts, reports, search and context.</summary>
[ExtendObjectType(typeof(Query))]
public sealed class ConsoleQueries
{
    private static readonly SemaphoreSlim OverviewGate = new(1, 1);
    private static volatile DashboardStatusDto? _cached;

    /// <summary>Makes the next Overview count afresh (after a change it shows, such as the audit day).</summary>
    internal static void ForgetOverview() => _cached = default;

    [Authorize(Scopes.MessagesRead)]
    public async Task<OverviewDto> Overview([Service] ApiContext ctx, [Service] ApiConnection db, CancellationToken ct)
    {
        // Preserve the original field for older consoles and API consumers.
        var d = await DashboardStatus(ctx, db, ct).ConfigureAwait(false);
        var h = await DashboardHistory(ctx, db, ct).ConfigureAwait(false);
        return new OverviewDto(d.Machine, d.At, d.Health, d.MessagesLast5Min, d.MessagesLastHour, h.MessagesLast24h,
            h.SendersActive, h.OverdueSenders, h.StoppedSenders, h.Overdue, h.Hourly, h.HourlyFrom,
            d.OpenAlerts, d.OpenHighAlerts, d.RecentAlerts, d.LastBackup, d.LastRestoreTest, d.LastDaily,
            d.LastWeekly, d.UnsignedWeekly, d.Cutover, d.AuditDay, d.NextWeeklyAt);
    }

    [Authorize(Scopes.MessagesRead)]
    public async Task<DashboardHistoryDto> DashboardHistory([Service] ApiContext ctx, [Service] ApiConnection db, CancellationToken ct)
    {
        var stats = await SenderData.GetAsync(db.ConnectionString, ctx, 7, ct).ConfigureAwait(false);
        return SummarizeHistory(stats, DateTimeOffset.UtcNow);
    }

    internal static DashboardHistoryDto SummarizeHistory(IReadOnlyList<SenderStat> stats, DateTimeOffset now)
    {
        var hourly = new long[48];
        foreach (var st in stats)
        {
            for (var i = 0; i < 48; i++)
            {
                hourly[i] += st.Hourly[st.Hourly.Length - 48 + i];
            }
        }
        var hourlyFrom = stats.Count > 0 ? stats[0].HourlyFrom.AddHours(stats[0].Hourly.Length - 48)
            : DateTimeOffset.FromUnixTimeSeconds((now.ToUnixTimeSeconds() / 3600 - 47) * 3600);
        var overdue = stats.Where(x => x.Status == "overdue").OrderByDescending(x => x.SilentHours).ToList();
        return new DashboardHistoryDto(now, hourly[24..].Sum(), stats.Count(x => x.Hourly[^24..].Any(n => n > 0)),
            overdue.Count, stats.Count(x => x.Status == "stopped"),
            overdue.Take(8).Select(x => SenderSummaryDto.From(x, 7)).ToList(), hourly, hourlyFrom);
    }

    [Authorize(Scopes.MessagesRead)]
    public async Task<DashboardStatusDto> DashboardStatus([Service] ApiContext ctx, [Service] ApiConnection db, CancellationToken ct)
    {
        // Cached for 30 seconds: several admins with the page open cost one set of queries.
        if (_cached is { } v && DateTimeOffset.UtcNow - v.At < TimeSpan.FromSeconds(30))
        {
            return v;
        }
        await DashboardTiming.WaitAsync(ctx.PerformanceLogger, "overview.cache_wait", OverviewGate, ct).ConfigureAwait(false);
        try
        {
            if (_cached is { } v2 && DateTimeOffset.UtcNow - v2.At < TimeSpan.FromSeconds(30))
            {
                return v2;
            }
            var o = await DashboardTiming.MeasureAsync(ctx.PerformanceLogger, "overview.status_total",
                () => BuildOverviewAsync(ctx, db.ConnectionString, ct)).ConfigureAwait(false);
            _cached = o;
            return o;
        }
        finally
        {
            OverviewGate.Release();
        }
    }

    private static async Task<DashboardStatusDto> BuildOverviewAsync(ApiContext ctx, string cs, CancellationToken ct)
    {
        await using var c = new NpgsqlConnection(cs);
        await c.OpenAsync(ct).ConfigureAwait(false);
        var (last5, lastHour) = await DashboardTiming.MeasureAsync(ctx.PerformanceLogger, "overview.message_counts", async () =>
        {
            // The five-minute range is contained in the one-hour range: count both in a single scan.
            await using var cmd = new NpgsqlCommand("""
                SELECT count(*) FILTER (WHERE received_at > now() - interval '5 minutes'), count(*)
                  FROM syslog.messages
                 WHERE received_at > now() - interval '1 hour'
                """, c) { CommandTimeout = 30 };
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            await r.ReadAsync(ct).ConfigureAwait(false);
            return (r.GetInt64(0), r.GetInt64(1));
        }).ConfigureAwait(false);

        var alerts = await DashboardTiming.MeasureAsync(ctx.PerformanceLogger, "overview.alerts_recent", () => AlertsCoreAsync(c, true, 5, null, ct)).ConfigureAwait(false);
        var open = await DashboardTiming.MeasureAsync(ctx.PerformanceLogger, "overview.alerts_open", () => SafeCount(c, "SELECT count(*) FROM syslog.alerts WHERE acknowledged_at IS NULL", ct)).ConfigureAwait(false);
        var openHigh = await DashboardTiming.MeasureAsync(ctx.PerformanceLogger, "overview.alerts_high", () => SafeCount(c, "SELECT count(*) FROM syslog.alerts WHERE acknowledged_at IS NULL AND severity = 'high'", ct)).ConfigureAwait(false);
        var backup = await DashboardTiming.MeasureAsync(ctx.PerformanceLogger, "overview.backup", () => LastRunAsync(c, "base", ct)).ConfigureAwait(false);
        var restore = await DashboardTiming.MeasureAsync(ctx.PerformanceLogger, "overview.restore", () => LastRunAsync(c, "restore_test", ct)).ConfigureAwait(false);
        var daily = await DashboardTiming.MeasureAsync(ctx.PerformanceLogger, "overview.report_daily", () => LastReportAsync(c, "daily", ct)).ConfigureAwait(false);
        var weekly = await DashboardTiming.MeasureAsync(ctx.PerformanceLogger, "overview.report_weekly", () => LastReportAsync(c, "weekly", ct)).ConfigureAwait(false);
        var unsigned = await DashboardTiming.MeasureAsync(ctx.PerformanceLogger, "overview.unsigned_reports", () => SafeCount(c, """
            SELECT count(*) FROM syslog.report_runs r
             WHERE r.job = 'weekly' AND r.status = 'done' AND r.period_start > now() - interval '70 days'
               AND NOT EXISTS (SELECT 1 FROM syslog.report_reviews v WHERE v.job = 'weekly' AND v.period_start = r.period_start::date)
            """, ct)).ConfigureAwait(false);
        return new DashboardStatusDto(ctx.Machine, DateTimeOffset.UtcNow, ReadHealth(ctx.HealthFile, DateTimeOffset.UtcNow, ctx.HealthMaxAgeSeconds), last5, lastHour,
                               (int)open, (int)openHigh, alerts, backup, restore, daily, weekly, (int)unsigned,
                               ReadCutover(Path.Combine(ctx.CompareDirectory, "reports", "history.csv")),
                               Syslog.Reports.ReportJobs.ParseDay(ctx.WeeklyDay).ToString(), NextWeekly(ctx, DateTime.Now));
    }

    /// <summary>When the next weekly packet is made: the next audit day at the weekly time (local).</summary>
    internal static DateTimeOffset NextWeekly(ApiContext ctx, DateTime nowLocal)
    {
        var day = Syslog.Reports.ReportJobs.ParseDay(ctx.WeeklyDay);
        var at = TimeOnly.TryParse(ctx.WeeklyAt, CultureInfo.InvariantCulture, out var t) ? t : new TimeOnly(6, 30);
        var d = DateOnly.FromDateTime(nowLocal);
        while (d.DayOfWeek != day || d.ToDateTime(at) <= nowLocal)
        {
            d = d.AddDays(1);
        }
        var when = d.ToDateTime(at);
        return new DateTimeOffset(when, TimeZoneInfo.Local.GetUtcOffset(when));
    }

    private static async Task<long> SafeCount(NpgsqlConnection c, string sql, CancellationToken ct)
    {
        try
        {
            await using var cmd = new NpgsqlCommand(sql, c);
            return Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) ?? 0L, CultureInfo.InvariantCulture);
        }
        catch (PostgresException e) when (e.SqlState == "42P01")
        {
            return 0;      // that part of the schema is not applied yet
        }
    }

    private static async Task<RunDto?> LastRunAsync(NpgsqlConnection c, string kind, CancellationToken ct)
    {
        try
        {
            await using var cmd = new NpgsqlCommand(
                "SELECT kind, name, started_at, finished_at, status, error FROM syslog.backup_runs WHERE kind = @k ORDER BY id DESC LIMIT 1", c);
            cmd.Parameters.AddWithValue("k", kind);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            return await r.ReadAsync(ct).ConfigureAwait(false)
                ? new RunDto(r.GetString(0), r.GetString(1), new DateTimeOffset(r.GetDateTime(2), TimeSpan.Zero),
                             r.IsDBNull(3) ? null : new DateTimeOffset(r.GetDateTime(3), TimeSpan.Zero), r.GetString(4), r.IsDBNull(5) ? null : r.GetString(5))
                : null;
        }
        catch (PostgresException e) when (e.SqlState == "42P01")
        {
            return null;
        }
    }

    private static async Task<ReportBriefDto?> LastReportAsync(NpgsqlConnection c, string job, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand(
            "SELECT period_start, status, finished_at FROM syslog.report_runs WHERE job = @j ORDER BY period_start DESC LIMIT 1", c);
        cmd.Parameters.AddWithValue("j", job);
        try
        {
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            return await r.ReadAsync(ct).ConfigureAwait(false)
                ? new ReportBriefDto(job, LocalDate(r.GetDateTime(0)), r.GetString(1), r.IsDBNull(2) ? null : new DateTimeOffset(r.GetDateTime(2), TimeSpan.Zero))
                : null;
        }
        catch (PostgresException e) when (e.SqlState == "42P01")
        {
            return null;
        }
    }

    internal static DateOnly LocalDate(DateTime utc) => DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), TimeZoneInfo.Local));

    internal static HealthDto ReadHealth(string file, DateTimeOffset now, int maxAgeSeconds = 180)
    {
        try
        {
            if (!File.Exists(file))
            {
                return new HealthDto(null, false, [], false);
            }
            var j = JsonNode.Parse(File.ReadAllText(file))!;
            var problems = j["Problems"]?.AsArray().Select(x => x!.GetValue<string>()).ToList() ?? [];
            var checkedAt = j["CheckedAt"]?.GetValue<DateTimeOffset>();
            if (checkedAt is null || now - checkedAt.Value > TimeSpan.FromSeconds(Math.Max(1, maxAgeSeconds)) || checkedAt.Value > now.AddMinutes(1))
                return new HealthDto(checkedAt, false, ["Health status is stale or its timestamp is invalid."], false);
            return new HealthDto(checkedAt, j["Healthy"]?.GetValue<bool>() ?? problems.Count == 0, problems, true);
        }
        catch (Exception e) when (e is IOException or JsonException or InvalidOperationException or FormatException)
        {
            return new HealthDto(null, false, [], false);
        }
    }

    /// <summary>From the comparison history: how many days in a row matched the old server (30 are needed for cutover).</summary>
    internal static CutoverDto? ReadCutover(string historyCsv)
    {
        try
        {
            if (!File.Exists(historyCsv))
            {
                return null;
            }
            var rows = File.ReadAllLines(historyCsv).Skip(1).Where(l => l.Length > 0).Select(l => l.Split(',')).Where(f => f.Length > 1).ToList();
            var streak = 0;
            for (var i = rows.Count - 1; i >= 0 && rows[i][1] == "MATCH"; i--)
            {
                streak++;
            }
            return new CutoverDto(streak, 30, rows.Count > 0 ? rows[^1][0] : null, rows.Count > 0 ? rows[^1][1] : null);
        }
        catch (IOException)
        {
            return null;
        }
    }

    [Authorize(Scopes.MessagesRead)]
    public async Task<IReadOnlyList<AlertDto>> Alerts([Service] ApiConnection db, CancellationToken ct, bool openOnly = false, int first = 100, long? beforeId = null)
    {
        await using var c = new NpgsqlConnection(db.ConnectionString);
        await c.OpenAsync(ct).ConfigureAwait(false);
        return await AlertsCoreAsync(c, openOnly, first, beforeId, ct).ConfigureAwait(false);
    }

    internal static async Task<IReadOnlyList<AlertDto>> AlertsCoreAsync(NpgsqlConnection c, bool openOnly, int first, long? beforeId, CancellationToken ct)
    {
        var list = new List<AlertDto>();
        try
        {
            await using var cmd = new NpgsqlCommand(
                "SELECT id, raised_at, rule_id, title, severity, host, account, source, first_at, last_at, count, detail, example, nist, acknowledged_at, acknowledged_by, ack_note " +
                "FROM syslog.alerts WHERE (@open = false OR acknowledged_at IS NULL) AND (@before IS NULL OR id < @before) ORDER BY id DESC LIMIT @n", c);
            cmd.Parameters.AddWithValue("open", openOnly);
            cmd.Parameters.AddWithValue("before", NpgsqlTypes.NpgsqlDbType.Bigint, (object?)beforeId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("n", Math.Clamp(first, 1, 500));
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                DateTimeOffset T(int i) => new(r.GetDateTime(i), TimeSpan.Zero);
                string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
                list.Add(new AlertDto(r.GetInt64(0), T(1), r.GetString(2), r.GetString(3), r.GetString(4), S(5), S(6), S(7), T(8), T(9), r.GetInt64(10),
                                      r.GetString(11), S(12), r.GetString(13), r.IsDBNull(14) ? null : T(14), S(15), S(16)));
            }
        }
        catch (PostgresException e) when (e.SqlState == "42P01")
        {
            // schema 005 not applied yet: no alerts
        }
        return list;
    }

    [Authorize(Scopes.MessagesRead)]
    public async Task<IReadOnlyList<ReportDto>> Reports([Service] ApiConnection db, [Service] ApiContext ctx, CancellationToken ct, string job = "weekly", int first = 26)
    {
        var list = new List<ReportDto>();
        await using var c = new NpgsqlConnection(db.ConnectionString);
        await c.OpenAsync(ct).ConfigureAwait(false);
        var reviews = job == "weekly";
        await using var cmd = new NpgsqlCommand(
            "SELECT r.period_start, r.period_end, r.status, r.finished_at, r.report_sha256, r.emailed, r.error, r.files::text" +
            (reviews ? ", v.reviewed_at, v.reviewed_by, v.note" : "") +
            " FROM syslog.report_runs r" +
            (reviews ? " LEFT JOIN LATERAL (SELECT reviewed_at, reviewed_by, note FROM syslog.report_reviews x WHERE x.job = 'weekly' AND x.period_start = r.period_start::date ORDER BY reviewed_at DESC LIMIT 1) v ON true" : "") +
            " WHERE r.job = @j ORDER BY r.period_start DESC LIMIT @n", c);
        cmd.Parameters.AddWithValue("j", job);
        cmd.Parameters.AddWithValue("n", Math.Clamp(first, 1, 400));
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            var files = new List<ReportFileDto>();
            string? summary = null;
            try
            {
                var j = r.IsDBNull(7) ? null : JsonNode.Parse(r.GetString(7));
                var parts = new List<string>();
                if (j?["messages"] is JsonValue m) parts.Add($"{m} messages");
                if (j?["rows"] is JsonValue rws) parts.Add($"{rws} rows");
                if (j?["integrity_problems"] is JsonNode ip) parts.Add(ip is JsonArray a ? $"{a.Count} integrity problems" : $"{ip} integrity problems");
                summary = parts.Count > 0 ? string.Join(", ", parts) : null;
                foreach (var f in j?["files"]?.AsArray() ?? [])
                {
                    var name = Path.GetFileName(f!.GetValue<string>());
                    var full = Path.Combine(ctx.ReportsDirectory, job, name);
                    files.Add(new ReportFileDto(name, File.Exists(full) ? new FileInfo(full).Length : 0));
                }
            }
            catch (Exception e) when (e is JsonException or InvalidOperationException)
            {
                // an older row without a file list
            }
            ReviewDto? review = reviews && !r.IsDBNull(8) ? new ReviewDto(new DateTimeOffset(r.GetDateTime(8), TimeSpan.Zero), r.GetString(9), r.GetString(10)) : null;
            var start = LocalDate(r.GetDateTime(0));
            list.Add(new ReportDto(job, start, LocalDate(r.GetDateTime(1)).AddDays(-1), r.GetString(2),
                                   r.IsDBNull(3) ? null : new DateTimeOffset(r.GetDateTime(3), TimeSpan.Zero), r.IsDBNull(4) ? null : r.GetString(4),
                                   r.GetBoolean(5), r.IsDBNull(6) ? null : r.GetString(6), summary, files, review));
        }
        return list;
    }

    [Authorize(Scopes.MessagesRead)]
    public async Task<IReadOnlyList<MessageDto>> SearchMessages([Service] MessageReader reader, CancellationToken ct,
        string? hostname = null, string? sourceIp = null, short? minSeverity = null, int? eventId = null, string? text = null,
        DateTimeOffset? since = null, DateTimeOffset? until = null, int first = 200, long? beforeId = null, DateTimeOffset? beforeReceived = null,
        IReadOnlyList<long>? ids = null)
        => await reader.SearchAsync(hostname, sourceIp, minSeverity, eventId, text, since, until, first, beforeId, beforeReceived, ct, ids).ConfigureAwait(false);

    /// <summary>How many messages the search matches in all; null when counting took longer than 8 seconds.</summary>
    [Authorize(Scopes.MessagesRead)]
    public async Task<long?> SearchMessagesCount([Service] MessageReader reader, CancellationToken ct,
        string? hostname = null, string? sourceIp = null, short? minSeverity = null, int? eventId = null, string? text = null,
        DateTimeOffset? since = null, DateTimeOffset? until = null, IReadOnlyList<long>? ids = null)
        => await reader.SearchCountAsync(hostname, sourceIp, minSeverity, eventId, text, since, until, 8, ct, ids).ConfigureAwait(false);

    [Authorize(Scopes.MessagesRead)]
    public async Task<IReadOnlyList<MessageDto>> MessagesAround([Service] MessageReader reader,
        long id, DateTimeOffset receivedAt, string sourceIp, int each = 20, CancellationToken ct = default)
        => await reader.AroundAsync(id, receivedAt, sourceIp, each, ct).ConfigureAwait(false);
}

/// <summary>Console actions: acknowledge alerts and sign off weekly packets, both recorded in the audit log.</summary>
[ExtendObjectType(typeof(Mutation))]
public sealed class ConsoleMutations
{
    [Authorize(Scopes.AlertsWrite)]
    public async Task<int> AcknowledgeAlerts([Service] ApiConnection db, [Service] IHttpContextAccessor http, [Service] SystemEventWriter sys,
        IReadOnlyList<long> ids, string? note, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(ids);
        var by = Actor.From(http);
        var n = 0;
        foreach (var id in ids.Where(i => i > 0).Distinct().Take(500))
        {
            n += await Syslog.Ops.AlertEngine.AcknowledgeAsync(db.ConnectionString, id, by, note ?? "", ct).ConfigureAwait(false);
        }
        sys.Write("alert", "acknowledged", by, 6, string.Join(",", ids.Take(20)), new { count = n, note });
        return n;
    }

    [Authorize(Scopes.ReportsSign)]
    public async Task<string> SignReport([Service] ApiConnection db, [Service] IHttpContextAccessor http, [Service] SystemEventWriter sys,
        DateOnly periodStart, string? note, CancellationToken ct)
    {
        var by = Actor.From(http);
        var iso = await Syslog.Reports.ReportJobs.SignAsync(db.ConnectionString, periodStart, by, note ?? "", ct).ConfigureAwait(false);
        sys.Write("report", "signed", by, 6, "weekly " + iso, new { note });
        return iso;
    }
}

/// <summary>The database connection the console uses.</summary>
public sealed record ApiConnection(string ConnectionString);

/// <summary>GET /files/reports/{job}/{name}: a report file, to signed-in users only. Only plain names inside the reports folder.</summary>
public static class ReportFiles
{
    private static readonly System.Text.RegularExpressions.Regex SafeName = new(@"^[A-Za-z0-9_.\-]{1,120}$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    public static void Map(Microsoft.AspNetCore.Builder.WebApplication app, ApiContext ctx)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(ctx);
        app.MapGet("/files/reports/{job}/{name}", (string job, string name, HttpContext http) =>
        {
            if (job is not ("daily" or "weekly") || !SafeName.IsMatch(name) || name.Contains("..", StringComparison.Ordinal))
            {
                return Results.NotFound();
            }
            var path = Path.Combine(ctx.ReportsDirectory, job, name);
            if (!File.Exists(path))
            {
                return Results.NotFound();
            }
            var type = Path.GetExtension(name).ToLowerInvariant() switch
            {
                ".html" => "text/html; charset=utf-8",
                ".csv" => "text/csv; charset=utf-8",
                _ => "text/plain; charset=utf-8",
            };
            http.Response.Headers.CacheControl = "no-store";
            return Results.File(path, type, Path.GetExtension(name) == ".html" ? null : name);
        }).RequireAuthorization(Scopes.MessagesRead);
    }
}
