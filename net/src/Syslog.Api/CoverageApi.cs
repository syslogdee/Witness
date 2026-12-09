using System.Text.Json;
using HotChocolate;
using HotChocolate.Authorization;
using HotChocolate.Types;
using Npgsql;
using Syslog.Reports;

namespace Syslog.Api;

public sealed record CoverageRowDto(string Category, string Name, int EventId, string Log, string Source, IReadOnlyList<string> Rules,
                                    IReadOnlyList<string> SwitchedOffRules, long Seen, string? SeenElsewhere, string Status);
public sealed record UnwatchedEventDto(int EventId, long Seen, string? Log, string? Source);
public sealed record CoverageDto(string ListTitle, string ListUrl, string ListPublished, int Days, bool LogNamesReadable, long WindowsMessages,
                                 IReadOnlyList<CoverageRowDto> Rows, IReadOnlyList<UnwatchedEventDto> Unwatched, string? Problem);

/// <summary>
/// NSA's list of Windows events worth collecting, set against this server: which of them the watchlist
/// looks at, and which actually arrived in the last days. It answers "are the right events being forwarded,
/// and is Witness doing anything with them" from the server's own data.
/// </summary>
[ExtendObjectType(typeof(Query))]
public sealed class CoverageQueries
{
    private sealed record Listed(string Category, string Name, int Id, string Log, string Source);
    private sealed record ListFile(string Title, string Url, string Published, List<Listed> Events);

    private static readonly JsonSerializerOptions AnyCase = new() { PropertyNameCaseInsensitive = true };
    private static readonly Lazy<ListFile> List = new(() =>
    {
        using var s = typeof(CoverageQueries).Assembly.GetManifestResourceStream("nsa-recommended-events.json")
                      ?? throw new InvalidOperationException("the recommended-events list is missing from the program");
        return JsonSerializer.Deserialize<ListFile>(s, AnyCase)!;
    });

    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static (DateTimeOffset At, int Days, string Sha, CoverageDto? Value) _cached;

    [Authorize(Scopes.RulesRead)]
    public async Task<CoverageDto> EventCoverage([Service] ApiConnection db, [Service] ApiContext ctx, int days = 7, CancellationToken ct = default)
    {
        days = Math.Clamp(days, 1, 31);
        var list = List.Value;
        Watchlist w;
        try
        {
            w = Watchlist.Load(ctx.WatchlistFile);
        }
        catch (Exception e) when (e is InvalidDataException or IOException)
        {
            return new CoverageDto(list.Title, list.Url, list.Published, days, false, 0, [], [], "The watchlist could not be read: " + e.Message);
        }
        await Gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_cached.Value is { } v && _cached.Days == days && _cached.Sha == w.Sha256 && DateTimeOffset.UtcNow - _cached.At < TimeSpan.FromMinutes(10))
            {
                return v;
            }
            var (seen, samples) = await ReadSeenAsync(db.ConnectionString, days, ct).ConfigureAwait(false);
            var result = Build(list.Events.Select(e => (e.Category, e.Name, e.Id, e.Log, e.Source)).ToList(), w, seen, samples) with
            {
                ListTitle = list.Title, ListUrl = list.Url, ListPublished = list.Published, Days = days,
            };
            _cached = (DateTimeOffset.UtcNow, days, w.Sha256, result);
            return result;
        }
        finally
        {
            Gate.Release();
        }
    }

    /// <summary>How many messages carried each event ID, and the newest message of each (for its log name and source).</summary>
    private static async Task<(Dictionary<int, long>, Dictionary<int, string>)> ReadSeenAsync(string cs, int days, CancellationToken ct)
    {
        var seen = new Dictionary<int, long>();
        var samples = new Dictionary<int, string>();
        await using var c = new NpgsqlConnection(cs);
        await c.OpenAsync(ct).ConfigureAwait(false);
        await using (var cmd = new NpgsqlCommand(
            "SELECT event_id, count(*) FROM syslog.messages WHERE received_at > now() - make_interval(days => @d) AND event_id IS NOT NULL GROUP BY 1", c) { CommandTimeout = 180 })
        {
            cmd.Parameters.AddWithValue("d", days);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                seen[r.GetInt32(0)] = r.GetInt64(1);
            }
        }
        if (seen.Count > 0)
        {
            await using var cmd = new NpgsqlCommand("""
                SELECT e.id, (SELECT left(m.message, 600) FROM syslog.messages m
                               WHERE m.event_id = e.id AND m.received_at > now() - make_interval(days => @d)
                               ORDER BY m.received_at DESC LIMIT 1)
                  FROM unnest(@ids) AS e(id)
                """, c) { CommandTimeout = 180 };
            cmd.Parameters.AddWithValue("d", days);
            cmd.Parameters.AddWithValue("ids", seen.Keys.Take(5000).ToArray());
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                if (!r.IsDBNull(1))
                {
                    samples[r.GetInt32(0)] = r.GetString(1);
                }
            }
        }
        return (seen, samples);
    }

    /// <summary>The comparison itself (no database), so it can be tested.</summary>
    public static CoverageDto Build(IReadOnlyList<(string Category, string Name, int Id, string Log, string Source)> listed, Watchlist w,
                                    IReadOnlyDictionary<int, long> seen, IReadOnlyDictionary<int, string> samples)
    {
        ArgumentNullException.ThrowIfNull(listed);
        ArgumentNullException.ThrowIfNull(w);
        ArgumentNullException.ThrowIfNull(seen);
        ArgumentNullException.ThrowIfNull(samples);
        var windows = w.Rules.Where(r => r.IsWindows && r.Flag != "silence").ToList();
        var origins = samples.ToDictionary(kv => kv.Key, kv => Fields.WindowsOrigin(kv.Value));
        var readable = origins.Values.Any(o => o.Log is not null);
        static bool SameLog(string wanted, string? actual) => actual is null || string.Equals(wanted, actual, StringComparison.OrdinalIgnoreCase);

        var rows = new List<CoverageRowDto>(listed.Count);
        foreach (var e in listed)
        {
            var on = windows.Where(r => r.Enabled && Fields.WindowsMatches(r, e.Id, e.Log, e.Source)).Select(r => r.Title).ToList();
            var off = windows.Where(r => !r.Enabled && Fields.WindowsMatches(r, e.Id, e.Log, e.Source)).Select(r => r.Title).ToList();
            var count = seen.GetValueOrDefault(e.Id);
            string? elsewhere = null;
            if (count > 0 && origins.TryGetValue(e.Id, out var o) && !SameLog(e.Log, o.Log))
            {
                elsewhere = o.Log;      // this number is arriving, but from a different log: not this event
                count = 0;
            }
            var status = (on.Count > 0, count > 0) switch
            {
                (true, true) => "watched_arriving",
                (true, false) => "watched_not_arriving",
                (false, true) => "arriving_not_watched",
                _ => "neither",
            };
            rows.Add(new CoverageRowDto(e.Category, e.Name, e.Id, e.Log, e.Source, on, off, count, elsewhere, status));
        }
        // Events that arrive but that neither the list nor any rule mentions: what is forwarded and never looked at.
        var unwatched = seen.Where(kv =>
            {
                var (log, src) = origins.GetValueOrDefault(kv.Key);
                return !windows.Any(r => r.Enabled && Fields.WindowsMatches(r, kv.Key, log, src))
                       && !listed.Any(l => l.Id == kv.Key && SameLog(l.Log, log));
            })
            .OrderByDescending(kv => kv.Value).Take(40)
            .Select(kv => new UnwatchedEventDto(kv.Key, kv.Value, origins.GetValueOrDefault(kv.Key).Log, origins.GetValueOrDefault(kv.Key).Provider))
            .ToList();
        return new CoverageDto("", "", "", 0, readable, seen.Values.Sum(), rows, unwatched, null);
    }
}
