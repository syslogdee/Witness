using HotChocolate.Subscriptions;

namespace Syslog.Api;

/// <summary>
/// Bridges the (separate) collector's database into GraphQL subscriptions. The API does not share
/// memory with the collector, so this polls <see cref="MessageReader"/> for rows after the last
/// one it has seen and publishes each to the in-memory topic <see cref="Topic"/>. Cheap because it
/// keys off the primary key (received_at, id) with a lower time bound, so each poll reads only the
/// newest partition's index, however large the table is.
/// </summary>
public sealed class MessagePoller(
    IMessageReader reader,
    ITopicEventSender sender,
    ILogger<MessagePoller> log,
    MessagePollerOptions options) : BackgroundService
{
    public const string Topic = "MESSAGES";

    private DateTimeOffset _lastAt;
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
            // Start from the newest message so history is not replayed on startup.
            (_lastAt, _lastId) = await reader.LatestPositionAsync(ct).ConfigureAwait(false);
            _seeded = true;
            return;
        }
        var rows = await reader.MessagesAfterAsync(_lastAt, _lastId, options.BatchSize, ct).ConfigureAwait(false);
        foreach (var m in rows)
        {
            (_lastAt, _lastId) = (m.ReceivedAt, m.Id);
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
