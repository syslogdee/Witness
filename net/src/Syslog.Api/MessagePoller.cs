using HotChocolate.Subscriptions;

namespace Syslog.Api;

/// <summary>
/// Bridges the (separate) collector's database into GraphQL subscriptions. The API does not share
/// memory with the collector, so this polls <see cref="MessageReader"/> for rows newer than the
/// last id it has seen and publishes each to the in-memory topic <see cref="Topic"/>. Cheap because
/// it keys off the bigserial id (an index) and only runs the query when someone is actually
/// subscribed (it publishes regardless, but the query is bounded by the poll interval).
/// </summary>
public sealed class MessagePoller(
    IMessageReader reader,
    ITopicEventSender sender,
    ILogger<MessagePoller> log,
    MessagePollerOptions options) : BackgroundService
{
    public const string Topic = "MESSAGES";

    private long _lastId;
    private bool _seeded;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromMilliseconds(Math.Max(250, options.PollMilliseconds));
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await PollAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                // DB down / transient: log at debug and keep going.
                Log.PollSkipped(log, e.Message);
            }
            try
            {
                await Task.Delay(interval, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    internal async Task PollAsync(CancellationToken ct)
    {
        if (!_seeded)
        {
            // Start from the current max id so we don't replay history on startup.
            _lastId = await reader.MaxMessageIdAsync(ct).ConfigureAwait(false);
            _seeded = true;
            return;
        }
        var rows = await reader.MessagesAfterIdAsync(_lastId, options.BatchSize, ct).ConfigureAwait(false);
        foreach (var m in rows)
        {
            _lastId = Math.Max(_lastId, m.Id);
            await sender.SendAsync(Topic, m, ct).ConfigureAwait(false);
        }
    }
}

public sealed class MessagePollerOptions
{
    public int PollMilliseconds { get; set; } = 750;
    public int BatchSize { get; set; } = 500;
}

internal static partial class Log
{
    [Microsoft.Extensions.Logging.LoggerMessage(4401, Microsoft.Extensions.Logging.LogLevel.Debug,
        "subscription poll skipped: {Error}")]
    public static partial void PollSkipped(Microsoft.Extensions.Logging.ILogger logger, string error);
}
