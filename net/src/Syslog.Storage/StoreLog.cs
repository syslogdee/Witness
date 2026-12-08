using Microsoft.Extensions.Logging;

namespace Syslog.Storage;

/// <summary>Every message the store logs, compiled ahead of time (no formatting cost when disabled).</summary>
internal static partial class StoreLog
{
    [LoggerMessage(1001, LogLevel.Information, "Connected to PostgreSQL")]
    public static partial void Connected(ILogger log);

    [LoggerMessage(1002, LogLevel.Error, "PostgreSQL unavailable, spooling to disk: {Error}")]
    public static partial void Unavailable(ILogger log, string error);

    [LoggerMessage(1003, LogLevel.Error, "Database rejected a batch of {Count} rows: {Error}")]
    public static partial void Rejected(ILogger log, int count, string error);

    [LoggerMessage(1004, LogLevel.Critical, "Cannot write to the spool: {Error}")]
    public static partial void SpoolError(ILogger log, string error);

    [LoggerMessage(1005, LogLevel.Critical, "Spool full or unwritable: dropped {Count} messages")]
    public static partial void Dropped(ILogger log, int count);

    [LoggerMessage(1006, LogLevel.Warning, "{Rows} rows are in a DEFAULT partition: a month partition is missing")]
    public static partial void DefaultRows(ILogger log, long rows);

    [LoggerMessage(1007, LogLevel.Error, "Partition upkeep failed: {Error}")]
    public static partial void UpkeepFailed(ILogger log, string error);
}
