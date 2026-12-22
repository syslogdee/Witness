using System.Globalization;
using Npgsql;
using Syslog.Reports;

namespace Syslog.Api;

/// <summary>One sender over the window: messages per hour (oldest first, the last entry is the current hour).</summary>
public sealed record SenderStat(string Address, string Name, string? Alias, IReadOnlyList<string> Hostnames, DateTimeOffset LastSeen,
                                long LastHour, long[] Hourly, DateTimeOffset HourlyFrom, string Status, int UsualGapHours, double SilentHours);

/// <summary>
/// Per-sender message counts by hour, shared by the Overview and Senders pages. The hourly history is
/// read at most every five minutes (and again when the hour changes); the last two hours, which is
/// what "is it still sending" depends on, are read fresh (cached 30 seconds).
/// </summary>
public static class SenderData
{
    private sealed record Baseline(DateTimeOffset At, int Days, long FromHour, Dictionary<string, (long[] Hourly, Dictionary<string, long> Hosts, DateTimeOffset Last)> Per);

    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static readonly Dictionary<int, Baseline> Baselines = [];
    private static (DateTimeOffset At, long Hour, Dictionary<string, (long ThisHour, long PrevHour, long Last60, DateTimeOffset Last)>? Value) _recent;

    /// <summary>Forget the cached history (after a sender is renamed).</summary>
    public static void Invalidate()
    {
        lock (Baselines)
        {
            Baselines.Clear();
        }
    }

    public static async Task<IReadOnlyList<SenderStat>> GetAsync(string cs, ApiContext ctx, int days, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(ctx);
        days = Math.Clamp(days, 7, 31);
        await DashboardTiming.WaitAsync(ctx.PerformanceLogger, "senders.cache_wait", Gate, ct).ConfigureAwait(false);
        try
        {
            var now = DateTimeOffset.UtcNow;
            var thisHour = now.ToUnixTimeSeconds() / 3600;
            var fromHour = thisHour - (days * 24) + 1;
            Baseline? b;
            lock (Baselines)
            {
                Baselines.TryGetValue(days, out b);
            }
            await using var c = new NpgsqlConnection(cs);
            await c.OpenAsync(ct).ConfigureAwait(false);
            if (b is null || b.FromHour != fromHour || now - b.At > TimeSpan.FromMinutes(5))
            {
                b = await DashboardTiming.MeasureAsync(ctx.PerformanceLogger, "senders.history",
                    () => ReadBaselineAsync(c, days, fromHour, ct)).ConfigureAwait(false);
                lock (Baselines)
                {
                    Baselines[days] = b;
                }
            }
            // A long history scan must not make the recent-query timestamp stale before it starts.
            // Keep the buckets aligned with the baseline hour, and never reuse the previous hour's buckets.
            var recentAt = DateTimeOffset.UtcNow;
            if (_recent.Value is null || _recent.Hour != thisHour || recentAt - _recent.At > TimeSpan.FromSeconds(30))
            {
                _recent = (recentAt, thisHour, await DashboardTiming.MeasureAsync(ctx.PerformanceLogger,
                    "senders.recent", () => ReadRecentAsync(c, thisHour, ct)).ConfigureAwait(false));
            }
            var recent = _recent.Value!;
            var names = new HostNames(new HostSettings { Aliases = ctx.Hosts.Aliases, ReverseDns = false, StripDomain = ctx.Hosts.StripDomain });
            var from = DateTimeOffset.FromUnixTimeSeconds(fromHour * 3600);
            var list = new List<SenderStat>(b.Per.Count);
            foreach (var (ip, v) in b.Per)
            {
                var hourly = (long[])v.Hourly.Clone();
                var last = v.Last;
                long last60 = 0;
                if (recent.TryGetValue(ip, out var r))
                {
                    hourly[^1] = r.ThisHour;
                    hourly[^2] = r.PrevHour;
                    last60 = r.Last60;
                    last = r.Last > last ? r.Last : last;
                }
                else
                {
                    hourly[^1] = 0;      // nothing in the last two hours
                    hourly[^2] = 0;
                }
                var hosts = v.Hosts.OrderByDescending(h => h.Value).Select(h => h.Key).Take(5).ToList();
                var (status, gap, silent) = Status(hourly, last, now);
                list.Add(new SenderStat(ip, names.Name(ip, hosts.FirstOrDefault()), names.Alias(ip), hosts, last, last60, hourly, from, status, gap, silent));
            }
            // Senders first seen in the last few minutes (after the history was read).
            foreach (var (ip, r) in recent.Where(kv => !b.Per.ContainsKey(kv.Key)))
            {
                var hourly = new long[days * 24];
                hourly[^1] = r.ThisHour;
                hourly[^2] = r.PrevHour;
                list.Add(new SenderStat(ip, names.Name(ip, null), names.Alias(ip), [], r.Last, r.Last60, hourly, from, "ok", 0, (now - r.Last).TotalHours));
            }
            return list;
        }
        finally
        {
            Gate.Release();
        }
    }

    /// <summary>
    /// Whether a sender is overdue, judged against its own habit: "overdue" when it has been silent for
    /// more than three times its longest normal gap (and at least two hours); "stopped" after seven days
    /// of nothing; otherwise "ok". A sender seen in fewer than three hours of the window has no habit
    /// to judge by and is "ok" until it counts as stopped. Returns the usual gap in hours too.
    /// </summary>
    public static (string Status, int UsualGapHours, double SilentHours) Status(long[] hourly, DateTimeOffset lastSeen, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(hourly);
        var silent = Math.Max(0, (now - lastSeen).TotalHours);
        int first = Array.FindIndex(hourly, x => x > 0), lastActive = Array.FindLastIndex(hourly, x => x > 0);
        var active = hourly.Count(x => x > 0);
        int longest = 0, run = 0;
        for (var i = first; i >= 0 && i <= lastActive; i++)
        {
            run = hourly[i] > 0 ? 0 : run + 1;
            longest = Math.Max(longest, run);
        }
        var usual = longest + 1;      // hours from one message-hour to the next, at worst
        if (silent >= 7 * 24)
        {
            return ("stopped", usual, silent);
        }
        if (active < 3)
        {
            return ("ok", 0, silent);
        }
        return (silent > Math.Max(2, 3 * usual) ? "overdue" : "ok", usual, silent);
    }

    private static async Task<Baseline> ReadBaselineAsync(NpgsqlConnection c, int days, long fromHour, CancellationToken ct)
    {
        var per = new Dictionary<string, (long[] Hourly, Dictionary<string, long> Hosts, DateTimeOffset Last)>();
        await using var cmd = new NpgsqlCommand("""
            SELECT host(source_ip), coalesce(hostname, ''), date_trunc('hour', received_at), count(*), max(received_at)
              FROM syslog.messages
             WHERE received_at >= @since AND received_at < @until AND source_ip IS NOT NULL
             GROUP BY 1, 2, 3
            """, c) { CommandTimeout = 180 };
        cmd.Parameters.AddWithValue("since", DateTimeOffset.FromUnixTimeSeconds(fromHour * 3600).UtcDateTime);
        cmd.Parameters.AddWithValue("until", DateTimeOffset.FromUnixTimeSeconds((fromHour + days * 24) * 3600).UtcDateTime);
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            var ip = r.GetString(0);
            var host = r.GetString(1);
            var i = new DateTimeOffset(r.GetDateTime(2), TimeSpan.Zero).ToUnixTimeSeconds() / 3600 - fromHour;
            var n = r.GetInt64(3);
            var last = new DateTimeOffset(r.GetDateTime(4), TimeSpan.Zero);
            if (!per.TryGetValue(ip, out var s))
            {
                s = (new long[days * 24], new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase), DateTimeOffset.MinValue);
            }
            if (i >= 0 && i < s.Hourly.Length)
            {
                s.Hourly[i] += n;
            }
            if (host.Length > 0)
            {
                s.Hosts[host] = s.Hosts.GetValueOrDefault(host) + n;
            }
            per[ip] = (s.Hourly, s.Hosts, last > s.Last ? last : s.Last);
        }
        return new Baseline(DateTimeOffset.UtcNow, days, fromHour, per);
    }

    private static async Task<Dictionary<string, (long, long, long, DateTimeOffset)>> ReadRecentAsync(NpgsqlConnection c, long thisHour, CancellationToken ct)
    {
        var d = new Dictionary<string, (long, long, long, DateTimeOffset)>();
        await using var cmd = new NpgsqlCommand("""
            SELECT host(source_ip),
                   count(*) FILTER (WHERE received_at >= @this),
                   count(*) FILTER (WHERE received_at < @this),
                   count(*) FILTER (WHERE received_at > now() - interval '1 hour'),
                   max(received_at)
              FROM syslog.messages
             WHERE received_at >= @prev AND received_at < @until AND source_ip IS NOT NULL
             GROUP BY 1
            """, c) { CommandTimeout = 60 };
        cmd.Parameters.AddWithValue("this", DateTimeOffset.FromUnixTimeSeconds(thisHour * 3600).UtcDateTime);
        cmd.Parameters.AddWithValue("prev", DateTimeOffset.FromUnixTimeSeconds((thisHour - 1) * 3600).UtcDateTime);
        cmd.Parameters.AddWithValue("until", DateTimeOffset.FromUnixTimeSeconds((thisHour + 1) * 3600).UtcDateTime);
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            d[r.GetString(0)] = (r.GetInt64(1), r.GetInt64(2), r.GetInt64(3), new DateTimeOffset(r.GetDateTime(4), TimeSpan.Zero));
        }
        return d;
    }

    /// <summary>Messages per local day for the last <paramref name="days"/> days, oldest first, with the day labels.</summary>
    public static (long[] Daily, List<string> Days) Daily(SenderStat s, int days)
    {
        ArgumentNullException.ThrowIfNull(s);
        var today = DateOnly.FromDateTime(DateTime.Now);
        var first = today.AddDays(-(days - 1));
        var daily = new long[days];
        for (var i = 0; i < s.Hourly.Length; i++)
        {
            if (s.Hourly[i] == 0)
            {
                continue;
            }
            var d = DateOnly.FromDateTime(s.HourlyFrom.AddHours(i).ToLocalTime().DateTime).DayNumber - first.DayNumber;
            if (d >= 0 && d < days)
            {
                daily[d] += s.Hourly[i];
            }
        }
        return (daily, Enumerable.Range(0, days).Select(i => first.AddDays(i).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)).ToList());
    }
}
