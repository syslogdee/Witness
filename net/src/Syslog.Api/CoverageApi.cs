using System.Globalization;
using System.Text.Json;
using HotChocolate;
using HotChocolate.Authorization;
using HotChocolate.Types;
using Npgsql;
using Syslog.Reports;

namespace Syslog.Api;

/// <summary>One recommended event (or one of your own rules) and how it stands on this server.</summary>
public sealed record CoverageRowDto(string Category, string Name, string Origin, int? EventId, string? Search, string? Note,
                                    IReadOnlyList<string> Rules, IReadOnlyList<string> SwitchedOffRules, long Seen, string? SeenElsewhere, string Status);
public sealed record UnwatchedEventDto(string Label, long Seen, string? Detail, int? EventId);
public sealed record QuietSenderDto(string Host, string Ip, long Messages);
public sealed record PlatformCoverageDto(string Key, string Title, long Messages, int Senders, bool LogNamesReadable, int AuditSenders, long AuditMessages,
                                         IReadOnlyList<CoverageRowDto> Rows, IReadOnlyList<UnwatchedEventDto> Unwatched,
                                         IReadOnlyList<QuietSenderDto> NoAuditRecords);
public sealed record CoverageDto(int Days, DateTimeOffset CountedAt, IReadOnlyList<PlatformCoverageDto> Platforms, string? Problem);

/// <summary>A group of messages of one shape, as the counting query returns it.</summary>
public sealed record ShapeCount(Shape Shape, long Count, DateTime Newest);
/// <summary>How many messages of one class ("audit", "cisco", "other", "windows") a sender sent.</summary>
public sealed record SenderCount(string Ip, string? Host, string Class, long Count);

/// <summary>
/// The events worth collecting from Windows, RHEL and network devices, set against this server:
/// which of them the watchlist looks at, and which actually arrived in the last days. It answers
/// "are the right events being forwarded, and is Witness doing anything with them" from the
/// server's own data.
/// </summary>
[ExtendObjectType(typeof(Query))]
public sealed class CoverageQueries
{
    private sealed record Listed(string Category, string Name, int Id, string Log, string Source);
    private sealed record ListFile(List<Listed> Events);

    private static readonly JsonSerializerOptions AnyCase = new() { PropertyNameCaseInsensitive = true };
    private static readonly Lazy<ListFile> WindowsList = new(() =>
    {
        using var s = typeof(CoverageQueries).Assembly.GetManifestResourceStream("recommended-windows-events.json")
                      ?? throw new InvalidOperationException("the recommended-events list is missing from the program");
        return JsonSerializer.Deserialize<ListFile>(s, AnyCase)!;
    });

    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static (DateTimeOffset At, int Days, string Sha, CoverageDto? Value) _cached;

    [Authorize(Scopes.RulesRead)]
    public async Task<CoverageDto> EventCoverage([Service] ApiConnection db, [Service] ApiContext ctx, int days = 7, CancellationToken ct = default)
    {
        days = Math.Clamp(days, 1, 31);
        Watchlist w;
        try
        {
            w = Watchlist.Load(ctx.WatchlistFile, ctx.WatchlistSiteFile ?? Watchlist.SiteFile);
        }
        catch (Exception e) when (e is InvalidDataException or IOException)
        {
            return new CoverageDto(days, DateTimeOffset.UtcNow, [], "The watchlist could not be read: " + e.Message);
        }
        await Gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_cached.Value is { } v && _cached.Days == days && _cached.Sha == w.Sha256 && DateTimeOffset.UtcNow - _cached.At < TimeSpan.FromMinutes(10))
            {
                return v;
            }
            var names = new HostNames(new HostSettings { Aliases = ctx.Hosts.Aliases, ReverseDns = false, StripDomain = ctx.Hosts.StripDomain });
            await using var c = new NpgsqlConnection(db.ConnectionString);
            await c.OpenAsync(ct).ConfigureAwait(false);
            var (seen, winSenders, samples) = await ReadWindowsAsync(c, days, ct).ConfigureAwait(false);
            var (shapes, senders) = await ReadShapesAsync(c, days, ct).ConfigureAwait(false);
            var newest = await ReadNewestAsync(c, PickSamples(shapes), names, ct).ConfigureAwait(false);

            var windows = BuildWindows(WindowsList.Value.Events.Select(e => (e.Category, e.Name, e.Id, e.Log, e.Source)).ToList(), w, seen, samples)
                with { Senders = winSenders.Count };
            var others = BuildOthers(w, shapes, newest, [.. senders, .. winSenders], names);
            var result = new CoverageDto(days, DateTimeOffset.UtcNow, [windows, .. others], null);
            _cached = (DateTimeOffset.UtcNow, days, w.Sha256, result);
            return result;
        }
        finally
        {
            Gate.Release();
        }
    }

    // ── reading ──────────────────────────────────────────────────────────

    /// <summary>How many messages carried each event ID, who sent them, and the newest message of each ID (for its log name and source).</summary>
    private static async Task<(Dictionary<int, long>, List<SenderCount>, Dictionary<int, string>)> ReadWindowsAsync(NpgsqlConnection c, int days, CancellationToken ct)
    {
        var seen = new Dictionary<int, long>();
        var senders = new List<SenderCount>();
        var samples = new Dictionary<int, string>();
        await using (var cmd = new NpgsqlCommand("""
            SELECT GROUPING(event_id), event_id, host(source_ip), max(hostname), count(*)
              FROM syslog.messages
             WHERE received_at > now() - make_interval(days => @d) AND event_id IS NOT NULL
             GROUP BY GROUPING SETS ((event_id), (source_ip))
            """, c) { CommandTimeout = 180 })
        {
            cmd.Parameters.AddWithValue("d", days);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                if (r.GetInt32(0) == 0)
                {
                    seen[r.GetInt32(1)] = r.GetInt64(4);
                }
                else
                {
                    senders.Add(new SenderCount(r.IsDBNull(2) ? "" : r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3), "windows", r.GetInt64(4)));
                }
            }
        }
        if (seen.Count > 0)
        {
            await using var cmd = new NpgsqlCommand("""
                SELECT e.id, (SELECT left(m.message, 1500) FROM syslog.messages m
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
        return (seen, senders, samples);
    }

    /// <summary>Every message without an event ID in the period, in one pass: counted by shape, and by sender.</summary>
    private static async Task<(List<ShapeCount>, List<SenderCount>)> ReadShapesAsync(NpgsqlConnection c, int days, CancellationToken ct)
    {
        var shapes = new List<ShapeCount>();
        var senders = new List<SenderCount>();
        await using var cmd = new NpgsqlCommand($"""
            SELECT GROUPING(source_ip), host(source_ip), max(hostname), cls, app, mid, atype, akey, res, tag, count(*), max(received_at)
              FROM ({EventKinds.ShapeSql}) s
             GROUP BY GROUPING SETS ((cls, app, mid, atype, akey, res, tag), (source_ip, cls))
            """, c) { CommandTimeout = 300 };
        cmd.Parameters.AddWithValue("d", days);
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            if (r.GetInt32(0) == 0)
            {
                senders.Add(new SenderCount(S(1) ?? "", S(2), r.GetString(3), r.GetInt64(10)));
            }
            else
            {
                var shape = new Shape(r.GetString(3), S(4), S(5), S(6), S(7), S(8), r.IsDBNull(9) ? null : r.GetInt32(9));
                shapes.Add(new ShapeCount(shape, r.GetInt64(10), r.GetDateTime(11)));
            }
        }
        return (shapes, senders);
    }

    /// <summary>The shapes whose newest message is worth fetching: the largest group of every listed kind, and the largest groups the list has no kind for.</summary>
    private static List<DateTime> PickSamples(List<ShapeCount> shapes)
    {
        var listed = shapes.Select(s => (s, Kind: EventKinds.Classify(s.Shape))).ToList();
        return listed.Where(x => x.Kind is not null).GroupBy(x => x.Kind!.Id).Select(g => g.MaxBy(x => x.s.Count).s.Newest)
            .Concat(listed.Where(x => x.Kind is null).OrderByDescending(x => x.s.Count).Take(120).Select(x => x.s.Newest))
            .Distinct().ToList();
    }

    private static async Task<Dictionary<Shape, MessageRow>> ReadNewestAsync(NpgsqlConnection c, List<DateTime> times, HostNames names, CancellationToken ct)
    {
        var found = new Dictionary<Shape, MessageRow>();
        if (times.Count == 0)
        {
            return found;
        }
        await using var cmd = new NpgsqlCommand(
            $"SELECT {RuleMatcher.Columns}, app_name, msg_id FROM syslog.messages WHERE received_at = ANY(@t) AND event_id IS NULL LIMIT 2000", c) { CommandTimeout = 120 };
        cmd.Parameters.AddWithValue("t", times.ToArray());
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            var row = RuleMatcher.Read(r, names);
            found.TryAdd(EventKinds.ShapeOf(r.IsDBNull(8) ? null : r.GetString(8), r.IsDBNull(9) ? null : r.GetString(9), row.Message), row);
        }
        return found;
    }

    // ── Windows (no database), so it can be tested ───────────────────────

    public static PlatformCoverageDto BuildWindows(IReadOnlyList<(string Category, string Name, int Id, string Log, string Source)> listed, Watchlist w,
                                                   IReadOnlyDictionary<int, long> seen, IReadOnlyDictionary<int, string> samples)
    {
        ArgumentNullException.ThrowIfNull(listed);
        ArgumentNullException.ThrowIfNull(w);
        ArgumentNullException.ThrowIfNull(seen);
        ArgumentNullException.ThrowIfNull(samples);
        var windows = w.Rules.Where(r => r.IsWindows && r.Flag != "silence").ToList();
        var origins = samples.ToDictionary(kv => kv.Key, kv => Fields.WindowsOrigin(kv.Value));
        var readable = origins.Values.Any(o => o.Log is not null);
        static bool SameLog(string? wanted, string? actual) =>
            wanted is null || actual is null
            || (wanted.EndsWith("/*", StringComparison.Ordinal) ? actual.StartsWith(wanted[..^2], StringComparison.OrdinalIgnoreCase)
                                                                 : string.Equals(wanted, actual, StringComparison.OrdinalIgnoreCase));

        // Everything on the recommended list, then whatever the watchlist looks at beyond it.
        var entries = listed.Select(e => (e.Category, e.Name, e.Id, Log: (string?)e.Log, Source: (string?)e.Source)).ToList();
        foreach (var r in windows)
        {
            IEnumerable<(int[] Ids, string? Log, string? Provider)> sets = r.Match.AnyOf.Count > 0
                ? r.Match.AnyOf.Select(a => (a.EventIds, a.Log, a.Provider))
                : [(r.Match.EventIds, r.Match.Log, r.Match.Provider)];
            foreach (var (ids, log, provider) in sets)
            {
                foreach (var id in ids.Where(id => !entries.Any(e => e.Id == id && (SameLog(log, e.Log) || SameLog(e.Log, log)))))
                {
                    entries.Add(("On the watchlist only", r.Title, id, log, provider));
                }
            }
        }

        var rows = new List<CoverageRowDto>(entries.Count);
        foreach (var e in entries)
        {
            var log = e.Log is not null && e.Log.EndsWith("/*", StringComparison.Ordinal) ? null : e.Log;      // "any sub-log": match on the number
            var on = windows.Where(r => r.Enabled && Fields.WindowsMatches(r, e.Id, log, e.Source)).Select(r => r.Title).ToList();
            var off = windows.Where(r => !r.Enabled && Fields.WindowsMatches(r, e.Id, log, e.Source)).Select(r => r.Title).ToList();
            var count = seen.GetValueOrDefault(e.Id);
            string? elsewhere = null;
            if (count > 0 && origins.TryGetValue(e.Id, out var o) && !SameLog(e.Log, o.Log))
            {
                elsewhere = o.Log;      // this number is arriving, but from a different log: not this event
                count = 0;
            }
            rows.Add(new CoverageRowDto(e.Category, e.Name, e.Log ?? "any log", e.Id, null, null, on, off, count, elsewhere, Status(on.Count > 0, count > 0)));
        }
        // Events that arrive but that neither the list nor any rule mentions: what is forwarded and never looked at.
        var unwatched = seen.Where(kv =>
            {
                var (log, src) = origins.GetValueOrDefault(kv.Key);
                return !windows.Any(r => r.Enabled && Fields.WindowsMatches(r, kv.Key, log, src))
                       && !listed.Any(l => l.Id == kv.Key && SameLog(l.Log, log));
            })
            .OrderByDescending(kv => kv.Value).Take(40)
            .Select(kv =>
            {
                var (log, src) = origins.GetValueOrDefault(kv.Key);
                return new UnwatchedEventDto(kv.Key.ToString(CultureInfo.InvariantCulture), kv.Value, (log ?? "log not readable") + (src is null ? "" : " · " + src), kv.Key);
            })
            .ToList();
        return new PlatformCoverageDto("windows", "Windows", seen.Values.Sum(), 0, readable || seen.Count == 0, 0, 0, rows, unwatched, []);
    }

    private static string Status(bool watched, bool arriving) => (watched, arriving) switch
    {
        (true, true) => "watched_arriving",
        (true, false) => "watched_not_arriving",
        (false, true) => "arriving_not_watched",
        _ => "neither",
    };

    // ── RHEL and network devices (no database), so it can be tested ──────

    /// <param name="w">The watchlist.</param>
    /// <param name="shapes">Message counts by shape.</param>
    /// <param name="newest">The newest message of the larger shapes; rules are tried against these as well as the examples.</param>
    /// <param name="senders">Message counts by sender and class, Windows included (to tell a Windows host from a Linux one).</param>
    /// <param name="names">For showing a sender by name.</param>
    public static IReadOnlyList<PlatformCoverageDto> BuildOthers(Watchlist w, IReadOnlyList<ShapeCount> shapes, IReadOnlyDictionary<Shape, MessageRow> newest,
                                                                 IReadOnlyList<SenderCount> senders, HostNames names)
    {
        ArgumentNullException.ThrowIfNull(w);
        ArgumentNullException.ThrowIfNull(shapes);
        ArgumentNullException.ThrowIfNull(newest);
        ArgumentNullException.ThrowIfNull(senders);
        ArgumentNullException.ThrowIfNull(names);
        var rules = w.Rules.Where(r => !r.IsWindows && r.Text is not null && r.Flag != "silence").ToList();
        List<WatchRule> Matching(IEnumerable<string> texts)
        {
            var t = texts.ToList();
            return rules.Where(r => t.Any(x => Try(r, x))).ToList();
        }

        var byKind = shapes.Select(s => (s, Kind: EventKinds.Classify(s.Shape))).ToList();
        var used = new HashSet<string>(StringComparer.Ordinal);       // rules that some row shows
        var result = new List<PlatformCoverageDto>();
        foreach (var (key, title) in new[] { ("rhel", "RHEL and other Linux"), ("network", "Network devices") })
        {
            var mine = byKind.Where(x => (x.s.Shape.Class == "cisco") == (key == "network")).ToList();
            var rows = new List<CoverageRowDto>();
            foreach (var k in EventKinds.All.Where(k => k.Platform == key))
            {
                var groups = mine.Where(x => x.Kind == k).Select(x => x.s).ToList();
                var real = groups.Select(g => newest.GetValueOrDefault(g.Shape)).Where(m => m is not null).Select(m => m!.Raw);
                var matched = Matching(k.Examples.Concat(real));
                used.UnionWith(matched.Select(r => r.Id));
                var count = groups.Sum(g => g.Count);
                rows.Add(new CoverageRowDto(k.Category, k.Name, k.Origin, null, k.Search, k.Note,
                    matched.Where(r => r.Enabled).Select(r => r.Title).ToList(), matched.Where(r => !r.Enabled).Select(r => r.Title).ToList(),
                    count, null, Status(matched.Any(r => r.Enabled), count > 0)));
            }
            // Shapes the list has no kind for: a row if a rule looks at them, otherwise "arriving, on neither list".
            var unwatched = new List<UnwatchedEventDto>();
            foreach (var (s, _) in mine.Where(x => x.Kind is null).OrderByDescending(x => x.s.Count))
            {
                var label = EventKinds.Label(s.Shape);
                var matched = newest.TryGetValue(s.Shape, out var m) ? Matching([m.Raw]) : [];
                used.UnionWith(matched.Select(r => r.Id));
                if (matched.Any(r => r.Enabled))
                {
                    rows.Add(new CoverageRowDto("Other messages a rule looks at", label, label, null, null, "Judged by the newest message of this kind.",
                        matched.Where(r => r.Enabled).Select(r => r.Title).ToList(), matched.Where(r => !r.Enabled).Select(r => r.Title).ToList(),
                        s.Count, null, "watched_arriving"));
                }
                else if (unwatched.Count < 40)
                {
                    unwatched.Add(new UnwatchedEventDto(label, s.Count, m is null ? null : Excerpt(m.Message), null));
                }
            }
            // Rules of your own that match none of the listed kinds: shown, but their hits cannot be counted here.
            foreach (var r in rules.Where(r => !used.Contains(r.Id) && (r.Platform == "network") == (key == "network")))
            {
                rows.Add(new CoverageRowDto("On the watchlist only", r.Title, "rule pattern", null, null,
                    "Matches none of the kinds listed here, so its hits are not counted on this page. They are in the weekly packet.",
                    r.Enabled ? [r.Title] : [], r.Enabled ? [] : [r.Title], 0, null, r.Enabled ? "watched_not_counted" : "neither"));
            }

            // Who sends what: a sender belongs here by what it mostly sends.
            var bySender = senders.GroupBy(s => s.Ip, StringComparer.Ordinal).Select(g => new
            {
                Ip = g.Key,
                Host = g.Select(x => x.Host).FirstOrDefault(h => !string.IsNullOrWhiteSpace(h)),
                Audit = g.Where(x => x.Class == "audit").Sum(x => x.Count),
                Other = g.Where(x => x.Class == "other").Sum(x => x.Count),
                Cisco = g.Where(x => x.Class == "cisco").Sum(x => x.Count),
                Windows = g.Where(x => x.Class == "windows").Sum(x => x.Count),
            }).ToList();
            var here = key == "network"
                ? bySender.Where(s => s.Cisco > 0).ToList()
                // A sender that sends any audit record is a Linux host, whatever else it also sends.
                : bySender.Where(s => s.Audit > 0 || (s.Other > 0 && s.Other >= s.Cisco && s.Other >= s.Windows)).ToList();
            var noAudit = key == "rhel"
                ? here.Where(s => s.Audit == 0).OrderByDescending(s => s.Other).Take(50)
                      .Select(s => new QuietSenderDto(names.Name(s.Ip, s.Host), s.Ip, s.Other)).ToList()
                : [];
            result.Add(new PlatformCoverageDto(key, title, mine.Sum(x => x.s.Count), here.Count, true, key == "rhel" ? here.Count(s => s.Audit > 0) : 0,
                                               key == "rhel" ? mine.Where(x => x.s.Shape.Class == "audit").Sum(x => x.s.Count) : 0, rows, unwatched, noAudit));
        }
        return result;
    }

    private static bool Try(WatchRule r, string text)
    {
        try
        {
            return r.Text!.IsMatch(text);
        }
        catch (System.Text.RegularExpressions.RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private static string Excerpt(string s) => s.Length > 160 ? s[..160] + "…" : s;
}
