using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;
using Syslog.Ops;
using Syslog.Reports;

namespace Syslog.Service;

/// <summary>
/// Runs the nightly base backup and the weekly restore test, apart from collection. Checks every
/// minute what is due (Backups.DueAsync), so a run missed while the service was stopped happens
/// as soon as it starts again. A failure is logged, audited, recorded in backup_runs (which the
/// health monitor reads and alerts on) and retried.
/// </summary>
public sealed partial class BackupScheduler(Settings settings, ILogger<BackupScheduler> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!settings.Backup.Enabled)
        {
            Log.Disabled(log);
            return;
        }
        var backups = new Backups(settings.Database.ConnectionString, settings.Backup, log);
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(45), stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        do
        {
            try
            {
                var (baseDue, testDue) = await backups.DueAsync(DateTime.Now, stoppingToken).ConfigureAwait(false);
                if (baseDue)
                {
                    var r = await backups.RunBaseAsync(stoppingToken).ConfigureAwait(false);
                    if (r.Ok)
                    {
                        Log.Done(log, r.Summary);
                    }
                }
                else if (testDue)
                {
                    var r = await backups.RestoreTestAsync(stoppingToken).ConfigureAwait(false);
                    if (r.Ok)
                    {
                        Log.Done(log, r.Summary);
                    }
                    await MailRestoreTestAsync(r, stoppingToken).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
#pragma warning disable CA1031 // the scheduler keeps going; the error is logged and the job tried again
            catch (Exception e)
#pragma warning restore CA1031
            {
                Log.SchedulerError(log, e.Message, e);
            }
        }
        while (await Wait(timer, stoppingToken).ConfigureAwait(false));
    }

    private async Task MailRestoreTestAsync(BackupResult r, CancellationToken ct)
    {
        var mailer = new Mailer(settings.Email);
        if (!mailer.Ready || (r.Ok && !settings.Backup.EmailRestoreTest))
        {
            return;
        }
        var subject = r.Ok ? "[OK] Witness: restore test passed" : "[ALERT] Witness: restore test FAILED";
        var text = r.Ok ? r.Summary : $"Restore test of {r.Name} failed: {r.Error}";
        try
        {
            await mailer.SendAsync(subject, $"<p>{WebUtility.HtmlEncode(text)}</p><p>{WebUtility.HtmlEncode(Environment.MachineName)}, {DateTime.Now:yyyy-MM-dd HH:mm}. Recorded in the audit log.</p>",
                                   text, null, null, ct).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // the result is already in the log, the audit log and backup_runs
        catch (Exception e) when (e is not OperationCanceledException)
#pragma warning restore CA1031
        {
            Log.MailFailed(log, e.Message);
        }
    }

    internal static async Task<bool> Wait(PeriodicTimer t, CancellationToken ct)
    {
        try
        {
            return await t.WaitForNextTickAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    private static partial class Log
    {
        [LoggerMessage(6101, LogLevel.Information, "Backups are disabled (Backup:Enabled is false)")]
        public static partial void Disabled(ILogger log);

        [LoggerMessage(6102, LogLevel.Information, "{Summary}")]
        public static partial void Done(ILogger log, string summary);

        [LoggerMessage(6103, LogLevel.Error, "Backup scheduler error (retrying next minute): {Error}")]
        public static partial void SchedulerError(ILogger log, string error, Exception exception);

        [LoggerMessage(6104, LogLevel.Error, "Could not e-mail the restore test result: {Error}")]
        public static partial void MailFailed(ILogger log, string error);
    }
}

/// <summary>
/// Watches Witness and what it depends on, from outside the collection path: status.json (written
/// by the collector), the database's archiver statistics and backup_runs, and free disk space.
/// Sends one e-mail per check listing what went wrong, what is still wrong (every RemindHours)
/// and what was fixed; logs the same to the service log and the event log; writes health.json.
/// </summary>
public sealed partial class HealthService(Settings settings, ILogger<HealthService> log) : BackgroundService
{
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!settings.Health.Enabled)
        {
            return;
        }
        var monitor = new HealthMonitor(settings);
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(60), stoppingToken).ConfigureAwait(false);   // let collection settle
        }
        catch (OperationCanceledException)
        {
            return;
        }
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Max(15, settings.Health.CheckSeconds)));
        do
        {
            try
            {
                var (problems, events, changes) = await monitor.CheckAsync(stoppingToken).ConfigureAwait(false);
                foreach (var p in changes.New.Concat(events))
                {
                    Log.Problem(log, p.Text);
                }
                foreach (var (p, lasted) in changes.Cleared)
                {
                    Log.Cleared(log, p.Text, HealthMonitor.Ago(lasted));
                }
                if (changes.New.Count + changes.Reminders.Count + changes.Cleared.Count + events.Count > 0)
                {
                    await monitor.MailAsync(problems, events, changes, stoppingToken).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
#pragma warning disable CA1031 // the monitor keeps going
            catch (Exception e)
#pragma warning restore CA1031
            {
                Log.MonitorError(log, e.Message);
            }
        }
        while (await BackupScheduler.Wait(timer, stoppingToken).ConfigureAwait(false));
    }

    internal static JsonSerializerOptions Json => Indented;

    private static partial class Log
    {
        [LoggerMessage(6201, LogLevel.Error, "HEALTH: {Text}")]
        public static partial void Problem(ILogger log, string text);

        [LoggerMessage(6202, LogLevel.Information, "HEALTH fixed after {Lasted}: {Text}")]
        public static partial void Cleared(ILogger log, string text, string lasted);

        [LoggerMessage(6203, LogLevel.Warning, "Health check error: {Error}")]
        public static partial void MonitorError(ILogger log, string error);
    }
}

/// <summary>
/// Runs the live alert engine every few seconds; e-mails each new alert at or above
/// Alerts:EmailMinimum (beyond MaxEmailsPerHour, gathered into a digest), logs it to the event
/// log, and keeps alerts.json up to date for Witness Notifier. A changed watchlist.json is
/// picked up within a poll.
/// </summary>
public sealed partial class AlertService(Settings settings, ILogger<AlertService> log) : BackgroundService
{
    private readonly Queue<DateTime> _sent = new();
    private readonly List<AlertInfo> _digest = [];
    private DateTime _digestSince;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!settings.Alerts.Enabled)
        {
            return;
        }
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(20), stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        var jobs = ReportScheduler.Jobs(settings, log);
        AlertEngine? engine = null;
        string loadedSha = "";
        string? badWatchlist = null;
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Max(3, settings.Alerts.PollSeconds)));
        do
        {
            try
            {
                // A watchlist.json with a mistake in it is reported once, and the last good one stays in use.
                Watchlist? w = null;
                try
                {
                    w = Watchlist.Load(jobs.WatchlistPath);
                    badWatchlist = null;
                }
                catch (Exception e) when (engine is not null && e is InvalidDataException or IOException)
                {
                    if (badWatchlist != e.Message)
                    {
                        badWatchlist = e.Message;
                        Log.Failed(log, "watchlist.json not reloaded, the previous version stays in use: " + e.Message);
                    }
                }
                if (w is not null && (engine is null || w.Sha256 != loadedSha))
                {
                    engine = new AlertEngine(settings.Database.ConnectionString, settings.Alerts, w, new HostNames(settings.Hosts), settings.AlertsStateFile);
                    loadedSha = w.Sha256;
                }
                if (engine is null)
                {
                    continue;
                }
                await engine.TickAsync(stoppingToken).ConfigureAwait(false);
                foreach (var a in engine.Raised)
                {
                    Log.Raised(log, a.Severity, a.Headline, a.Detail);
                    if (AlertSettings.Rank(a.Severity) >= AlertSettings.Rank(settings.Alerts.EmailMinimum))
                    {
                        await MailAsync(a, stoppingToken).ConfigureAwait(false);
                    }
                }
                await FlushDigestAsync(false, stoppingToken).ConfigureAwait(false);
                if (engine.Raised.Count > 0 || !File.Exists(settings.AlertsFile) || File.GetLastWriteTimeUtc(settings.AlertsFile) < DateTime.UtcNow.AddMinutes(-1))
                {
                    AlertEngine.WriteNotifierFile(settings.AlertsFile,
                        await AlertEngine.RecentAsync(settings.Database.ConnectionString, 200, false, stoppingToken).ConfigureAwait(false),
                        settings.Alerts.NotifyMinimum);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
#pragma warning disable CA1031 // keeps going; the health monitor alerts if this stays broken
            catch (Exception e)
#pragma warning restore CA1031
            {
                Log.Failed(log, Backups.Plain(e));
            }
        }
        while (await BackupScheduler.Wait(timer, stoppingToken).ConfigureAwait(false));
    }

    private async Task MailAsync(AlertInfo a, CancellationToken ct)
    {
        var mailer = new Mailer(settings.Email);
        if (!mailer.Ready)
        {
            return;
        }
        while (_sent.Count > 0 && _sent.Peek() < DateTime.UtcNow.AddHours(-1))
        {
            _sent.Dequeue();
        }
        if (_sent.Count >= Math.Max(1, settings.Alerts.MaxEmailsPerHour))
        {
            if (_digest.Count == 0)
            {
                _digestSince = DateTime.UtcNow;
            }
            _digest.Add(a);
            return;
        }
        var (subject, html, text) = AlertEngine.Email(a, Environment.MachineName);
        await SendAsync(a.Id, subject, html, text, ct).ConfigureAwait(false);
    }

    private async Task FlushDigestAsync(bool force, CancellationToken ct)
    {
        if (_digest.Count == 0 || (!force && DateTime.UtcNow - _digestSince < TimeSpan.FromMinutes(Math.Max(1, settings.Alerts.DigestMinutes))))
        {
            return;
        }
        var (subject, html, text) = AlertEngine.Digest(_digest, settings.Alerts.MaxEmailsPerHour);
        _digest.Clear();
        await SendAsync(0, subject, html, text, ct).ConfigureAwait(false);
    }

    private async Task SendAsync(long alertId, string subject, string html, string text, CancellationToken ct)
    {
        string? error = null;
        try
        {
            await new Mailer(settings.Email).SendAsync(subject, html, text, null, null, ct).ConfigureAwait(false);
            _sent.Enqueue(DateTime.UtcNow);
        }
#pragma warning disable CA1031 // the alert is stored and in the event log; the failure is recorded on it
        catch (Exception e) when (e is not OperationCanceledException)
#pragma warning restore CA1031
        {
            error = e.Message;
            Log.MailFailed(log, e.Message);
        }
        if (alertId > 0)
        {
            await using var c = new NpgsqlConnection(settings.Database.ConnectionString);
            await c.OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = new NpgsqlCommand("UPDATE syslog.alerts SET emailed_at = CASE WHEN @e IS NULL THEN now() END, email_error = @e WHERE id = @i", c);
            cmd.Parameters.AddWithValue("e", (object?)error ?? DBNull.Value);
            cmd.Parameters[0].NpgsqlDbType = NpgsqlTypes.NpgsqlDbType.Text;
            cmd.Parameters.AddWithValue("i", alertId);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private static partial class Log
    {
        [LoggerMessage(6401, LogLevel.Warning, "ALERT ({Severity}) {Headline}: {Detail}")]
        public static partial void Raised(ILogger log, string severity, string headline, string detail);

        [LoggerMessage(6402, LogLevel.Error, "Alert engine: {Error}")]
        public static partial void Failed(ILogger log, string error);

        [LoggerMessage(6403, LogLevel.Error, "Could not e-mail an alert: {Error}")]
        public static partial void MailFailed(ILogger log, string error);
    }
}

/// <summary>Writes the per-host daily log files every few minutes and seals finished days.</summary>
public sealed partial class HostLogService(Settings settings, ILogger<HostLogService> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!settings.HostLogs.Enabled)
        {
            return;
        }
        var writer = new HostLogs(settings.Database.ConnectionString, settings.HostLogs, new HostNames(settings.Hosts));
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(75), stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(Math.Max(1, settings.HostLogs.IntervalMinutes)));
        do
        {
            try
            {
                var r = await writer.TickAsync(DateTime.Now, stoppingToken).ConfigureAwait(false);
                if (r.Contains("sealed", StringComparison.Ordinal) || r.Contains("compressed", StringComparison.Ordinal))
                {
                    Log.Done(log, r);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
#pragma warning disable CA1031 // keeps going; the health monitor alerts if this stays broken
            catch (Exception e)
#pragma warning restore CA1031
            {
                Log.Failed(log, e.Message);
            }
        }
        while (await BackupScheduler.Wait(timer, stoppingToken).ConfigureAwait(false));
    }

    private static partial class Log
    {
        [LoggerMessage(6301, LogLevel.Information, "Host log files: {Summary}")]
        public static partial void Done(ILogger log, string summary);

        [LoggerMessage(6302, LogLevel.Error, "Host log files: {Error}")]
        public static partial void Failed(ILogger log, string error);
    }
}

/// <summary>One health check: gather facts, evaluate, update the alert state and health.json.</summary>
public sealed class HealthMonitor
{
    private readonly Settings _s;
    private readonly HealthEvaluator _eval;
    private readonly AlertState _state;

    public HealthMonitor(Settings s)
    {
        _s = s;
        _eval = new HealthEvaluator(s.Health, s.Backup.Enabled);
        _state = Load(s.HealthFile);
    }

    public async Task<(List<Problem> Problems, List<Problem> Events, AlertState.Changes Changes)> CheckAsync(CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        StatusFacts? st = null;
        var statusFile = _s.Status.File;
        var exists = !string.IsNullOrWhiteSpace(statusFile) && File.Exists(statusFile);
        if (exists)
        {
            try
            {
                st = StatusFacts.Parse(await File.ReadAllTextAsync(statusFile, ct).ConfigureAwait(false));
            }
            catch (IOException)
            {
                // being replaced right now; the next check reads it
                exists = true;
            }
        }
        DbFacts? db = null;
        var reachable = false;
        try
        {
            db = await HealthEvaluator.ReadDbAsync(_s.Database.ConnectionString, ct).ConfigureAwait(false);
            reachable = db is not null;
        }
        catch (Exception e) when (e is NpgsqlException or InvalidOperationException or TimeoutException)
        {
            // the collector's own db_up decides "database down"
        }
        var problems = _eval.Evaluate(now, st, exists, db, reachable, Disks(db?.DataDirectory));
        if (_s.HostLogs.Enabled)
        {
            var hl = new HostLogs(_s.Database.ConnectionString, _s.HostLogs, HostNames.None);
            var last = File.Exists(hl.StatePath) ? hl.LoadState().LastOk : DateTime.MinValue;
            var limit = TimeSpan.FromMinutes(Math.Max(15, 4 * _s.HostLogs.IntervalMinutes));
            if (last != DateTime.MinValue && now - last > limit)
            {
                problems.Add(new Problem("hostlogs_stalled", $"The per-host log files have not been updated for {Problem.Ago(now - last)} (folder {_s.HostLogs.Directory}): see the service log."));
            }
        }
        if (_s.Alerts.Enabled && File.Exists(_s.AlertsStateFile))
        {
            try
            {
                var lastOk = JsonSerializer.Deserialize<AlertEngine.State>(await File.ReadAllTextAsync(_s.AlertsStateFile, ct).ConfigureAwait(false))?.LastOk ?? DateTime.MinValue;
                if (lastOk != DateTime.MinValue && now - lastOk > TimeSpan.FromSeconds(Math.Max(120, 6 * _s.Alerts.PollSeconds)))
                {
                    problems.Add(new Problem("alerts_stalled", $"Real-time alerting has not run for {Problem.Ago(now - lastOk)}: see the service log."));
                }
            }
            catch (Exception e) when (e is IOException or JsonException)
            {
                // being rewritten; checked again next minute
            }
        }
        if (reachable && _s.Health.ReviewDueDays > 0)
        {
            var overdue = await OverdueReviewsAsync(ct).ConfigureAwait(false);
            if (overdue > 0)
            {
                problems.Add(new Problem("review_overdue", $"{overdue} weekly audit packet(s) not signed off within {_s.Health.ReviewDueDays} days (AU-6): SyslogServer.exe review"));
            }
        }
        var events = _eval.Events.ToList();
        var changes = _state.Apply(problems, now, TimeSpan.FromHours(Math.Max(1, _s.Health.RemindHours)));
        Save(problems, now);
        return (problems, events, changes);
    }

    private async Task<int> OverdueReviewsAsync(CancellationToken ct)
    {
        try
        {
            await using var c = new NpgsqlConnection(_s.Database.ConnectionString);
            await c.OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = new NpgsqlCommand("""
                SELECT count(*) FROM syslog.report_runs r
                 WHERE r.job = 'weekly' AND r.status = 'done' AND r.finished_at < now() - make_interval(days => @d)
                   AND r.period_start > now() - interval '70 days'
                   AND NOT EXISTS (SELECT 1 FROM syslog.report_reviews v WHERE v.job = 'weekly' AND v.period_start = r.period_start::date)
                """, c);
            cmd.Parameters.AddWithValue("d", _s.Health.ReviewDueDays);
            return (int)(long)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
        }
        catch (PostgresException e) when (e.SqlState == "42P01")
        {
            return 0;   // schema 004 not applied yet
        }
    }

    public async Task MailAsync(List<Problem> problems, List<Problem> events, AlertState.Changes c, CancellationToken ct)
    {
        var mailer = new Mailer(_s.Email);
        if (!mailer.Ready)
        {
            return;
        }
        var bad = c.New.Count + events.Count > 0;
        static string More(int n) => n > 1 ? $" (+{n - 1} more)" : "";
        var newOnes = c.New.Concat(events).ToList();
        var subject = bad ? $"[ALERT] Witness: {newOnes[0].Title}{More(newOnes.Count)}"
                    : c.Reminders.Count > 0 ? $"[STILL WRONG] Witness: {c.Reminders[0].Title}{More(problems.Count)}"
                    : $"[OK] Witness: fixed: {c.Cleared[0].Problem.Title}{More(c.Cleared.Count)}";
        var html = new StringBuilder($"<p><b>Witness on {WebUtility.HtmlEncode(Environment.MachineName)}</b>, {DateTime.Now:yyyy-MM-dd HH:mm}</p>");
        var text = new StringBuilder();
        void Section(string title, IEnumerable<string> lines)
        {
            var l = lines.ToList();
            if (l.Count == 0)
            {
                return;
            }
            html.Append($"<p><b>{title}</b></p><ul>");
            text.Append(title).Append('\n');
            foreach (var x in l)
            {
                html.Append("<li>").Append(WebUtility.HtmlEncode(x)).Append("</li>");
                text.Append(" - ").Append(x).Append('\n');
            }
            html.Append("</ul>");
        }
        Section("New problems", c.New.Concat(events).Select(p => p.Text));
        Section("Fixed", c.Cleared.Select(x => $"{x.Problem.Text} (lasted {Ago(x.Lasted)})"));
        Section(c.New.Count > 0 ? "Also still wrong" : "Still wrong", problems.Where(p => c.New.All(n => n.Key != p.Key)).Select(p => p.Text));
        html.Append("<p>Current state: health.json. Details: the service log and the Application event log.</p>");
        await mailer.SendAsync(subject, html.ToString(), text.ToString(), null, null, ct).ConfigureAwait(false);
    }

    internal static string Ago(TimeSpan t) => Problem.Ago(t);

    private IEnumerable<DiskFacts> Disks(string? dataDirectory)
    {
        var places = new List<(string Label, string? Path)>
        {
            ("status and logs", _s.Status.File), ("service logs", _s.Log.Directory), ("spool", _s.Database.SpoolDirectory),
            ("reports", _s.Reports.Directory), ("PostgreSQL data", dataDirectory),
        };
        if (_s.Backup.Enabled)
        {
            places.Add(("backups", _s.Backup.Directory));
        }
        var seen = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (label, path) in places.Where(p => !string.IsNullOrWhiteSpace(p.Path)))
        {
            string? root;
            try
            {
                root = Path.GetPathRoot(Path.GetFullPath(path!));
            }
            catch (ArgumentException)
            {
                continue;
            }
            if (string.IsNullOrEmpty(root))
            {
                continue;
            }
            if (!seen.TryGetValue(root, out var labels))
            {
                seen[root] = labels = [];
            }
            labels.Add(label);
        }
        foreach (var (root, labels) in seen)
        {
            DiskFacts? d = null;
            try
            {
                var di = new DriveInfo(root);
                if (di.IsReady)
                {
                    d = new DiskFacts(string.Join(", ", labels), root, di.AvailableFreeSpace, di.TotalSize);
                }
            }
            catch (Exception e) when (e is IOException or ArgumentException or UnauthorizedAccessException)
            {
                // not a local disk; skip
            }
            if (d is not null)
            {
                yield return d;
            }
        }
    }

    private sealed class HealthFile
    {
        public DateTime CheckedAt { get; set; }
        public bool Healthy { get; set; }
        public List<string> Problems { get; set; } = [];
        public Dictionary<string, AlertState.Entry> Open { get; set; } = [];
    }

    private void Save(List<Problem> problems, DateTime now)
    {
        try
        {
            var f = new HealthFile { CheckedAt = now, Healthy = problems.Count == 0, Problems = problems.Select(p => p.Text).ToList(), Open = _state.Open };
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_s.HealthFile))!);
            var tmp = _s.HealthFile + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(f, HealthService.Json));
            File.Move(tmp, _s.HealthFile, overwrite: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // the e-mail and the logs still carry it
        }
    }

    private static AlertState Load(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                var f = JsonSerializer.Deserialize<HealthFile>(File.ReadAllText(path));
                if (f is not null)
                {
                    return new AlertState { Open = new Dictionary<string, AlertState.Entry>(f.Open, StringComparer.Ordinal) };
                }
            }
        }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException)
        {
            // start fresh
        }
        return new AlertState();
    }
}
