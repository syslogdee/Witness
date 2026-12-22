using System.Diagnostics;
using Microsoft.Extensions.Logging;

namespace Syslog.Api;

/// <summary>Times named dashboard operations without recording database text or user data.</summary>
internal static partial class DashboardTiming
{
    internal static async Task<T> MeasureAsync<T>(ILogger logger, string stage, Func<Task<T>> operation)
    {
        var started = Stopwatch.GetTimestamp();
        var outcome = "failed";
        try
        {
            var result = await operation().ConfigureAwait(false);
            outcome = "completed";
            return result;
        }
        catch (OperationCanceledException)
        {
            outcome = "cancelled";
            throw;
        }
        finally
        {
            var elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            if (outcome != "completed" || elapsed >= 1000)
            {
                Stage(logger, stage, (long)elapsed, outcome);
            }
        }
    }

    internal static async Task WaitAsync(ILogger logger, string stage, SemaphoreSlim gate, CancellationToken ct)
    {
        await MeasureAsync(logger, stage, async () =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            return true;
        }).ConfigureAwait(false);
    }

    [LoggerMessage(4410, LogLevel.Information, "Dashboard stage {Stage} took {ElapsedMilliseconds} ms ({Outcome})")]
    private static partial void Stage(ILogger logger, string stage, long elapsedMilliseconds, string outcome);
}
