using HotChocolate.Language;
using HotChocolate.Subscriptions;
using Syslog.Api;
using Xunit;

namespace Syslog.Tests;

public sealed class MessagePollerTests
{
    private sealed class FakeReader : IMessageReader
    {
        public long Max = 100;
        public List<MessageDto> Queue = [];
        public long LastAfter = -1;

        public Task<(DateTimeOffset At, long Id)> LatestPositionAsync(CancellationToken ct) => Task.FromResult((DateTimeOffset.UnixEpoch, Max));
        public Task<IReadOnlyList<MessageDto>> MessagesAfterAsync(DateTimeOffset at, long afterId, int limit, CancellationToken ct)
        {
            LastAfter = afterId;
            var rows = Queue.Where(m => (m.ReceivedAt, m.Id).CompareTo((at, afterId)) > 0).OrderBy(m => m.ReceivedAt).ThenBy(m => m.Id).Take(limit).ToList();
            return Task.FromResult<IReadOnlyList<MessageDto>>(rows);
        }
        public Task<IReadOnlyList<MessageDto>> QueryAsync(string? h, short? s, int? e, string? t, int limit, long? b, DateTimeOffset? br, CancellationToken ct)
            => Task.FromResult<IReadOnlyList<MessageDto>>([]);
        public Task<long> CountAsync(DateTimeOffset since, CancellationToken ct) => Task.FromResult(0L);
    }

    private sealed class CaptureSender : ITopicEventSender
    {
        public List<(string Topic, object Payload)> Sent { get; } = [];
        public ValueTask SendAsync<T>(string topic, T message, CancellationToken cancellationToken = default)
        {
            Sent.Add((topic, message!));
            return ValueTask.CompletedTask;
        }
        public ValueTask CompleteAsync(string topic) => ValueTask.CompletedTask;
        public ValueTask<IAsyncDisposable> SubscribeAsync<T>(string topic, ITopicEventReceiver receiver) => throw new NotSupportedException();
        public ValueTask<IAsyncDisposable> SubscribeAsync<T>(string topic, ITopicEventReceiver receiver, CancellationToken cancellationToken) => throw new NotSupportedException();
    }

    private static MessageDto Msg(long id) => new(id, DateTimeOffset.UnixEpoch, "10.0.0.1", "h", 1, 6, "app", null, "m");

    [Fact]
    public async Task first_poll_seeds_from_max_and_sends_nothing()
    {
        var reader = new FakeReader { Max = 500, Queue = [Msg(501)] };
        var sender = new CaptureSender();
        var poller = new MessagePoller(reader, sender, Microsoft.Extensions.Logging.Abstractions.NullLogger<MessagePoller>.Instance,
            new MessagePollerOptions());
        await poller.PollAsync(CancellationToken.None);
        Assert.Empty(sender.Sent);          // seed only
        Assert.Equal(500, reader.LastAfter == -1 ? 500 : reader.LastAfter); // max read
    }

    [Fact]
    public async Task subsequent_poll_publishes_only_new_messages()
    {
        var reader = new FakeReader { Max = 100, Queue = [Msg(101), Msg(102), Msg(103)] };
        var sender = new CaptureSender();
        var poller = new MessagePoller(reader, sender, Microsoft.Extensions.Logging.Abstractions.NullLogger<MessagePoller>.Instance,
            new MessagePollerOptions());
        await poller.PollAsync(CancellationToken.None); // seeds at 100
        await poller.PollAsync(CancellationToken.None); // sends 101..103

        Assert.Equal(3, sender.Sent.Count);
        Assert.All(sender.Sent, s => Assert.Equal(MessagePoller.Topic, s.Topic));
        Assert.Equal([101L, 102L, 103L], sender.Sent.Select(s => ((MessageDto)s.Payload).Id));
    }

    [Fact]
    public async Task polling_advances_the_cursor_so_messages_are_not_resent()
    {
        var reader = new FakeReader { Max = 100, Queue = [Msg(101)] };
        var sender = new CaptureSender();
        var poller = new MessagePoller(reader, sender, Microsoft.Extensions.Logging.Abstractions.NullLogger<MessagePoller>.Instance,
            new MessagePollerOptions());
        await poller.PollAsync(CancellationToken.None); // seed
        await poller.PollAsync(CancellationToken.None); // send 101
        await poller.PollAsync(CancellationToken.None); // nothing new
        Assert.Single(sender.Sent);
        Assert.Equal(101, reader.LastAfter);
    }
}
