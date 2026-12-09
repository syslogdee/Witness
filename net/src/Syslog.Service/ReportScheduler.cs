using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Syslog.Reports;

namespace Syslog.Service;

/// <summary>
/// Runs the daily report and the weekly audit packet on schedule, inside the service but apart
/// from collection: it only reads stored messages. Every minute it asks which periods should have
/// a report and do not (including any missed while the service was stopped, up to
/// Reports:CatchUpDays back), and runs them one at a time, each with a time limit. A failure is
/// logged (and so reaches the event log), e-mailed if e-mail works, and retried up to 3 times.
/// </summary>
public sealed partial class ReportScheduler(Settings settings, ILogger<ReportScheduler> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!settings.Reports.Enabled)
        {
            Log.Disabled(log);
            return;
        }
        var jobs = Jobs(settings, log);
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken).ConfigureAwait(false);   // let collection start first
        }
        catch (OperationCanceledException)
        {
            return;
        }
        var lastPrune = DateOnly.MinValue;
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        do
        {
            try
            {
                // Choices made with "report audit-day" (another process) reach the running service here.
                SiteSettingsFile.Apply(settings.Reports, settings.Email, settings.SiteSettingsFile);
                foreach (var (job, first) in await jobs.DueAsync(DateTime.Now, stoppingToken).ConfigureAwait(false))
                {
                    var r = await jobs.RunAsync(job, first, sendEmail: true, stoppingToken).ConfigureAwait(false);
                    if (!r.Ok)
                    {
                        await AlertAsync($"{job} report for {r.Period} failed", r.Error ?? "unknown error", stoppingToken).ConfigureAwait(false);
                    }
                }
                if (DateOnly.FromDateTime(DateTime.Now) != lastPrune)
                {
                    lastPrune = DateOnly.FromDateTime(DateTime.Now);
                    var removed = jobs.Prune();
                    if (removed > 0)
                    {
                        Log.Pruned(log, removed, settings.Reports.RetentionDays);
                    }
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
#pragma warning disable CA1031 // the scheduler keeps going; the error is logged and tried again next minute
            catch (Exception e)
#pragma warning restore CA1031
            {
                Log.SchedulerError(log, e.Message, e);
            }
        }
        while (await WaitAsync(timer, stoppingToken).ConfigureAwait(false));
    }

    private static async Task<bool> WaitAsync(PeriodicTimer t, CancellationToken ct)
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

    public static ReportJobs Jobs(Settings s, ILogger log)
    {
        ArgumentNullException.ThrowIfNull(s);
        return new(s.Database.ConnectionString, s.Reports, s.Email, AppContext.BaseDirectory, CollectorService.Version, log, s.Hosts);
    }

    private async Task AlertAsync(string subject, string detail, CancellationToken ct)
    {
        var mailer = new Mailer(settings.Email);
        if (!mailer.Ready)
        {
            return;
        }
        try
        {
            await mailer.SendAsync($"[ALERT] Witness: {subject}",
                $"<p><b>{System.Net.WebUtility.HtmlEncode(subject)}</b></p><p>{System.Net.WebUtility.HtmlEncode(detail)}</p><p>It will be retried. The service log and the Application event log have details.</p>",
                $"{subject}\n{detail}\nIt will be retried.", null, null, ct).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // an alert that cannot be sent is already in the log
        catch (Exception e) when (e is not OperationCanceledException)
#pragma warning restore CA1031
        {
            Log.AlertFailed(log, e.Message);
        }
    }

    private static partial class Log
    {
        [LoggerMessage(5001, LogLevel.Information, "Reports are disabled (Reports:Enabled is false)")]
        public static partial void Disabled(ILogger log);

        [LoggerMessage(5002, LogLevel.Error, "Report scheduler error (retrying next minute): {Error}")]
        public static partial void SchedulerError(ILogger log, string error, Exception exception);

        [LoggerMessage(5003, LogLevel.Information, "Removed {Count} report files older than {Days} days")]
        public static partial void Pruned(ILogger log, int count, int days);

        [LoggerMessage(5004, LogLevel.Error, "Could not e-mail an alert: {Error}")]
        public static partial void AlertFailed(ILogger log, string error);
    }
}
