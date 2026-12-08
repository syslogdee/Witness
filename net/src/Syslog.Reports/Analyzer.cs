using System.Globalization;
using Npgsql;

namespace Syslog.Reports;

/// <summary>One matching message, kept as an example.</summary>
public sealed record Hit(long Id, DateTimeOffset At, string Host, string? User, string? Ip, int? EventId, string Excerpt);

/// <summary>Something that needs an auditor's attention.</summary>
public sealed record Finding(WatchRule Rule, string Kind, string Host, string? User, string? Ip,
                             DateTimeOffset First, DateTimeOffset Last, long Count, string Detail, string? Example);

/// <summary>Everything one rule produced over the period.</summary>
public sealed class RuleResult(WatchRule rule)
{
    public WatchRule Rule { get; } = rule;
    public long Total { get; set; }
    public Dictionary<string, long> ByHost { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<Hit> Hits { get; } = [];           // every hit for threshold/after-hours/always; capped for baseline
    public List<Finding> Findings { get; } = [];
    public string? BaselineNote { get; set; }
}

/// <summary>Per-sender coverage: messages per local day and the longest silence.</summary>
public sealed class SenderCoverage
{
    public string Ip { get; init; } = "";
    public string Host { get; set; } = "";
    public SortedDictionary<DateOnly, long> PerDay { get; } = [];
    public HashSet<long> HoursWithMessages { get; } = [];
    public long Total { get; set; }
    public TimeSpan LongestGap { get; set; }
    public DateTimeOffset? GapStart { get; set; }
    public double ActiveShare { get; set; }
}

/// <summary>The whole analysis of one period.</summary>
public sealed class Analysis
{
    public DateTimeOffset From { get; init; }
    public DateTimeOffset To { get; init; }
    public long Messages { get; set; }
    public Dictionary<string, RuleResult> Rules { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, SenderCoverage> Senders { get; } = new(StringComparer.Ordinal);
    public long[] BySeverity { get; } = new long[8];
    public SortedDictionary<DateTimeOffset, long> PerHour { get; } = [];
    public Dictionary<string, long> ByHost { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<(string Host, int EventId), long> EventIds { get; } = [];
    public List<string> IntegrityProblems { get; } = [];
    public long Batches { get; set; }
    public long BatchRows { get; set; }
    public List<Finding> Silences { get; } = [];
    public TimeSpan Took { get; set; }

    public IEnumerable<Finding> AllFindings => Rules.Values.SelectMany(r => r.Findings).Concat(Silences)
        .OrderBy(f => f.Rule.Rank).ThenBy(f => f.Rule.Title, StringComparer.Ordinal).ThenByDescending(f => f.Count);
}

/// <summary>
/// Reads every message in a period once (read-only) and evaluates the watchlist, coverage and
/// statistics. Collection is never touched: this only reads what is already stored.
/// </summary>
public sealed class Analyzer(string connectionString, Watchlist watchlist, HostNames? names = null)
{
    private readonly HostNames _names = names ?? HostNames.None;
    private const int MaxHitsPerRule = 20_000;
    private const int MaxHitsContext = 200_000;     // "context" rules (successful logons) feed correlations
    private readonly TimeZoneInfo _zone = TimeZoneInfo.Local;

    public async Task<Analysis> RunAsync(DateTimeOffset from, DateTimeOffset to, bool baseline, bool integrity, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var a = new Analysis { From = from, To = to };
        var rules = watchlist.Enabled.ToList();
        var winRules = rules.Where(r => r.IsWindows && r.Flag != "silence").ToList();
        var textRules = rules.Where(r => !r.IsWindows && r.Text is not null && r.Flag != "silence").ToList();
        foreach (var r in rules)
        {
            a.Rules[r.Id] = new RuleResult(r);
        }
        var byEvent = new Dictionary<int, List<WatchRule>>();
        foreach (var r in winRules)
        {
            foreach (var id in r.AllEventIds)
            {
                (byEvent.TryGetValue(id, out var l) ? l : byEvent[id] = []).Add(r);
            }
        }

        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using (var cmd = new NpgsqlCommand(
            "SELECT id, received_at, host(source_ip), hostname, severity, event_id, message, convert_from(raw, 'UTF8') " +
            "FROM syslog.messages WHERE received_at >= @f AND received_at < @t", conn))
        {
            cmd.Parameters.AddWithValue("f", from.UtcDateTime);
            cmd.Parameters.AddWithValue("t", to.UtcDateTime);
            cmd.CommandTimeout = 0;
            await using var rd = await cmd.ExecuteReaderAsync(System.Data.CommandBehavior.SequentialAccess, ct).ConfigureAwait(false);
            while (await rd.ReadAsync(ct).ConfigureAwait(false))
            {
                var id = rd.GetInt64(0);
                var at = new DateTimeOffset(rd.GetDateTime(1), TimeSpan.Zero);
                var ip = rd.IsDBNull(2) ? "" : rd.GetString(2);
                var host = _names.Name(ip, rd.IsDBNull(3) ? null : rd.GetString(3));
                var sev = rd.IsDBNull(4) ? (short)-1 : rd.GetInt16(4);
                int? ev = rd.IsDBNull(5) ? null : rd.GetInt32(5);
                var message = rd.IsDBNull(6) ? "" : rd.GetString(6);
                string raw;
                try
                {
                    raw = rd.IsDBNull(7) ? message : rd.GetString(7);
                }
                catch (PostgresException)
                {
                    raw = message;           // raw bytes that are not valid UTF-8: match the parsed text
                }
                raw = raw.Replace('\r', ' ').Replace('\n', ' ');

                a.Messages++;
                if (sev is >= 0 and < 8)
                {
                    a.BySeverity[sev]++;
                }
                var hour = new DateTimeOffset(at.Year, at.Month, at.Day, at.Hour, 0, 0, TimeSpan.Zero);
                a.PerHour[hour] = a.PerHour.GetValueOrDefault(hour) + 1;
                a.ByHost[host] = a.ByHost.GetValueOrDefault(host) + 1;
                if (ip.Length > 0)
                {
                    var sc = a.Senders.TryGetValue(ip, out var s) ? s : a.Senders[ip] = new SenderCoverage { Ip = ip, Host = host };
                    sc.Total++;
                    var localDay = DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(at, _zone).DateTime);
                    sc.PerDay[localDay] = sc.PerDay.GetValueOrDefault(localDay) + 1;
                    sc.HoursWithMessages.Add(hour.ToUnixTimeSeconds() / 3600);
                    if (!string.Equals(sc.Host, host, StringComparison.OrdinalIgnoreCase) && host != ip)
                    {
                        sc.Host = host;
                    }
                }

                if (ev is int e)
                {
                    a.EventIds[(host, e)] = a.EventIds.GetValueOrDefault((host, e)) + 1;
                    if (byEvent.TryGetValue(e, out var candidates))
                    {
                        var (log, provider) = Fields.WindowsOrigin(message);
                        foreach (var r in candidates)
                        {
                            if (!Fields.WindowsMatches(r, e, log, provider))
                            {
                                continue;
                            }
                            if (r.Match.LogonTypes.Length > 0 && Fields.LogonType(message) is int lt && !r.Match.LogonTypes.Contains(lt))
                            {
                                continue;
                            }
                            Record(a.Rules[r.Id], id, at, host, message, true, e);
                        }
                    }
                }
                else
                {
                    foreach (var r in textRules)
                    {
                        bool matched;
                        try
                        {
                            matched = r.Text!.IsMatch(raw);
                        }
                        catch (System.Text.RegularExpressions.RegexMatchTimeoutException)
                        {
                            matched = false;
                        }
                        if (matched)
                        {
                            Record(a.Rules[r.Id], id, at, host, raw, false, null);
                        }
                    }
                }
            }
        }

        foreach (var res in a.Rules.Values)
        {
            Evaluate(res);
        }
        foreach (var c in watchlist.Correlations.Where(c => c.Enabled))
        {
            a.Rules[c.Id] = Correlate(c, a);
        }
        Coverage(a);
        if (baseline)
        {
            await BaselineAsync(conn, a, ct).ConfigureAwait(false);
        }
        if (integrity)
        {
            await IntegrityAsync(conn, a, ct).ConfigureAwait(false);
        }
        a.Took = sw.Elapsed;
        return a;
    }

    private static void Record(RuleResult res, long id, DateTimeOffset at, string host, string text, bool windows, int? ev)
    {
        res.Total++;
        res.ByHost[host] = res.ByHost.GetValueOrDefault(host) + 1;
        if (res.Rule.Flag == "baseline" && res.Hits.Count >= 200)
        {
            return;                                     // counted; a few examples are enough
        }
        if (res.Hits.Count >= (res.Rule.Flag == "context" ? MaxHitsContext : MaxHitsPerRule))
        {
            return;
        }
        var excerpt = text.Length > (res.Rule.Flag == "context" ? 160 : 300) ? text[..(res.Rule.Flag == "context" ? 160 : 300)] : text;
        res.Hits.Add(new Hit(id, at, host, CleanUser(Fields.User(text, windows)), Fields.SourceIp(text, windows), ev, excerpt));
    }

    /// <summary>"CN=tempsvc,OU=Users,DC=corp,DC=local" is shown as "tempsvc".</summary>
    internal static string? CleanUser(string? u)
    {
        if (u is null || !u.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
        {
            return u;
        }
        var comma = u.IndexOf(',', StringComparison.Ordinal);
        return comma > 3 ? u[3..comma] : u[3..];
    }

    private bool Excluded(WatchRule r, string? user)
    {
        if (user is null)
        {
            return false;
        }
        if (r.Flag is "after_hours" or "threshold" or "baseline" && watchlist.IsIgnoredAccount(user))
        {
            return true;
        }
        if (r.Flag is "after_hours" or "baseline" && watchlist.Site.ServiceAccounts.Contains(user, StringComparer.OrdinalIgnoreCase))
        {
            return true;
        }
        return r.Flag == "baseline" && watchlist.Site.PrivilegedAccounts.Contains(user, StringComparer.OrdinalIgnoreCase);
    }

    private void Evaluate(RuleResult res)
    {
        var r = res.Rule;
        switch (r.Flag)
        {
            case "always":
                foreach (var g in res.Hits.GroupBy(h => (h.Host.ToUpperInvariant(), (h.User ?? "").ToUpperInvariant())))
                {
                    var hs = g.OrderBy(h => h.At).ToList();
                    res.Findings.Add(new Finding(r, "occurred", hs[0].Host, hs[0].User, hs[0].Ip, hs[0].At, hs[^1].At, hs.Count,
                                                 hs.Count == 1 ? "once" : $"{hs.Count} times", hs[0].Excerpt));
                }
                break;

            case "after_hours":
                foreach (var g in res.Hits.Where(h => !watchlist.IsBusinessHours(TimeZoneInfo.ConvertTime(h.At, _zone).DateTime) && !Excluded(r, h.User))
                                          .GroupBy(h => (h.Host.ToUpperInvariant(), (h.User ?? "").ToUpperInvariant())))
                {
                    var hs = g.OrderBy(h => h.At).ToList();
                    res.Findings.Add(new Finding(r, "after hours", hs[0].Host, hs[0].User, hs[0].Ip, hs[0].At, hs[^1].At, hs.Count,
                                                 hs.Count == 1 ? "once" : $"{hs.Count} times", hs[0].Excerpt));
                }
                break;

            case "threshold":
                var t = r.Threshold!;
                var window = TimeSpan.FromMinutes(t.WindowMinutes);
                foreach (var g in res.Hits.Where(h => !Excluded(r, h.User)).GroupBy(h => Key(h, t.GroupBy)))
                {
                    if (g.Key.Length == 0)
                    {
                        continue;                        // the grouping field could not be found
                    }
                    var hs = g.OrderBy(h => h.At).ToList();
                    int i = 0;
                    while (i < hs.Count)
                    {
                        // grow a burst while each next hit is within the window of the burst's start
                        var j = i;
                        while (j + 1 < hs.Count && hs[j + 1].At - hs[i].At <= window)
                        {
                            j++;
                        }
                        var n = j - i + 1;
                        if (n >= t.Count)
                        {
                            // extend while hits keep arriving within one window of the last
                            while (j + 1 < hs.Count && hs[j + 1].At - hs[j].At <= window)
                            {
                                j++;
                            }
                            n = j - i + 1;
                            res.Findings.Add(new Finding(r, "burst", hs[i].Host, hs[i].User, hs[i].Ip, hs[i].At, hs[j].At, n,
                                $"{n} within {Span(hs[j].At - hs[i].At)} (limit {t.Count} in {t.WindowMinutes} min)", hs[i].Excerpt));
                            i = j + 1;
                        }
                        else
                        {
                            i++;
                        }
                    }
                }
                break;
        }
    }

    /// <summary>Evaluates one correlation over the hits the rules collected.</summary>
    private RuleResult Correlate(Correlation c, Analysis a)
    {
        var res = new RuleResult(c.AsRule());
        var window = TimeSpan.FromMinutes(c.WithinMinutes);
        var origin = new Dictionary<long, string>();
        List<Hit> HitsOf(IEnumerable<string> ids, IEnumerable<string>? exclude = null)
        {
            var ex = new HashSet<string>(exclude ?? [], StringComparer.Ordinal);
            var rules = ids.SelectMany(id => id == "*high"
                    ? a.Rules.Values.Where(r => r.Rule.Severity == "high" && r.Rule.Flag is not ("context" or "correlation") && !ex.Contains(r.Rule.Id))
                    : a.Rules.TryGetValue(id, out var r) ? [r] : [])
                .DistinctBy(r => r.Rule.Id);
            foreach (var r in rules)
            {
                foreach (var h in r.Hits)
                {
                    origin.TryAdd(h.Id, r.Rule.Title);
                }
            }
            return rules.SelectMany(r => r.Hits).Where(h => !watchlist.IsIgnoredAccount(h.User)).DistinctBy(h => h.Id).OrderBy(h => h.At).ToList();
        }
        var first = HitsOf(c.First).GroupBy(h => Key(h, c.Same)).Where(g => g.Key.Length > 0).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);
        if (c.Kind == "sequence")
        {
            var then = HitsOf(c.Then, c.First).Where(h => first.ContainsKey(Key(h, c.Same)));
            var lastFinding = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
            foreach (var t in then)
            {
                var key = Key(t, c.Same);
                if (lastFinding.TryGetValue(key, out var lf) && t.At - lf <= window)
                {
                    continue;                                   // already reported for this burst
                }
                var before = first[key].Where(h => h.At <= t.At && t.At - h.At <= window && h.Id != t.Id).ToList();
                if (before.Count < c.FirstCount)
                {
                    continue;
                }
                lastFinding[key] = t.At;
                res.Total++;
                res.Hits.Add(t);
                res.ByHost[t.Host] = res.ByHost.GetValueOrDefault(t.Host) + 1;
                res.Findings.Add(new Finding(res.Rule, "pattern", t.Host, t.User ?? before[^1].User, t.Ip ?? before[^1].Ip, before[0].At, t.At,
                    before.Count + 1, $"{before.Count} x {Titles(origin, before)}, then {Titles(origin, [t])} at {Html.Local(t.At)}", t.Excerpt));
            }
        }
        else
        {
            foreach (var (_, hs) in first)
            {
                var i = 0;
                while (i < hs.Count)
                {
                    var j = i;
                    while (j + 1 < hs.Count && hs[j + 1].At - hs[i].At <= window)
                    {
                        j++;
                    }
                    var span = hs.GetRange(i, j - i + 1);
                    var values = span.Select(h => Key(h, [c.Distinct!])).Where(v => v.Length > 0).Distinct(StringComparer.Ordinal).ToList();
                    if (values.Count >= c.DistinctCount)
                    {
                        res.Total++;
                        res.Hits.Add(span[0]);
                        res.ByHost[span[0].Host] = res.ByHost.GetValueOrDefault(span[0].Host) + 1;
                        res.Findings.Add(new Finding(res.Rule, "pattern", span[0].Host, null, span[0].Ip, span[0].At, span[^1].At, span.Count,
                            $"{values.Count} different {(c.Distinct == "user" ? "accounts" : c.Distinct == "host" ? "systems" : "addresses")} in {Span(span[^1].At - span[0].At)}: " +
                            string.Join(", ", values.Take(8).Select(v => v.ToLowerInvariant())) + (values.Count > 8 ? ", ..." : ""), span[0].Excerpt));
                        i = j + 1;
                    }
                    else
                    {
                        i++;
                    }
                }
            }
        }
        return res;
    }

    private static string Titles(Dictionary<long, string> origin, List<Hit> hits)
    {
        var titles = hits.Select(h => origin.GetValueOrDefault(h.Id)).OfType<string>().Distinct().Take(2).ToList();
        return titles.Count == 0 ? "event" : string.Join(" / ", titles).ToLowerInvariant();
    }

    /// <summary>The grouping key, or "" when a grouping field could not be found in the message.</summary>
    private static string Key(Hit h, string[] groupBy)
    {
        var parts = groupBy.Select(g => g switch
        {
            "user" => h.User?.ToUpperInvariant() ?? "",
            "source_ip" => h.Ip ?? "",
            "host" => h.Host.ToUpperInvariant(),
            _ => "",
        }).ToList();
        return parts.Any(p => p.Length == 0) ? "" : string.Join("|", parts);
    }

    internal static string Span(TimeSpan s) => s.TotalMinutes < 1 ? $"{s.TotalSeconds:N0} s"
        : s.TotalHours < 1 ? $"{s.TotalMinutes:N0} min" : $"{s.TotalHours:N1} h";

    /// <summary>Silence: a sender that normally sends most hours, quiet for 12 hours or more.</summary>
    private void Coverage(Analysis a)
    {
        var silenceRule = watchlist.Enabled.FirstOrDefault(r => r.Flag == "silence");
        var firstHour = a.From.ToUnixTimeSeconds() / 3600;
        var lastHour = (a.To.ToUnixTimeSeconds() - 1) / 3600;
        var hours = lastHour - firstHour + 1;
        foreach (var s in a.Senders.Values)
        {
            s.ActiveShare = (double)s.HoursWithMessages.Count / hours;
            long run = 0, best = 0, bestStart = 0;
            for (var h = firstHour; h <= lastHour; h++)
            {
                if (s.HoursWithMessages.Contains(h))
                {
                    run = 0;
                    continue;
                }
                run++;
                if (run > best)
                {
                    best = run;
                    bestStart = h - run + 1;
                }
            }
            s.LongestGap = TimeSpan.FromHours(best);
            s.GapStart = best > 0 ? DateTimeOffset.FromUnixTimeSeconds(bestStart * 3600) : null;
            if (silenceRule is not null && best >= 12 && s.ActiveShare >= 0.5)
            {
                var start = s.GapStart!.Value;
                a.Silences.Add(new Finding(silenceRule, "silent", s.Host, null, s.Ip, start, start + s.LongestGap, best,
                    $"no messages for {best} hours (normally sends in {s.ActiveShare:P0} of hours)", null));
            }
        }
    }

    /// <summary>"Unusual for this host": this period's count against the weekly history in watch_counts.</summary>
    private async Task BaselineAsync(NpgsqlConnection conn, Analysis a, CancellationToken ct)
    {
        var weeks = Math.Max(2, watchlist.Site.BaselineWeeks);
        var periodStart = DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(a.From, _zone).DateTime);
        var history = new Dictionary<(string Rule, string Host), List<long>>();
        var weeksSeen = new HashSet<DateOnly>();
        await using (var cmd = new NpgsqlCommand(
            "SELECT week_start, rule_id, host, count FROM syslog.watch_counts WHERE week_start < @w AND week_start >= @from", conn))
        {
            cmd.Parameters.AddWithValue("w", periodStart);
            cmd.Parameters.AddWithValue("from", periodStart.AddDays(-7 * weeks));
            await using var rd = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await rd.ReadAsync(ct).ConfigureAwait(false))
            {
                var wk = DateOnly.FromDateTime(rd.GetDateTime(0));
                weeksSeen.Add(wk);
                var key = (rd.GetString(1), rd.GetString(2).ToUpperInvariant());
                (history.TryGetValue(key, out var l) ? l : history[key] = []).Add(rd.GetInt64(3));
            }
        }
        foreach (var res in a.Rules.Values.Where(r => r.Rule.Flag == "baseline"))
        {
            if (weeksSeen.Count < 2)
            {
                res.BaselineNote = $"building the baseline ({weeksSeen.Count} of {weeks} weeks recorded); listed, not judged";
                continue;
            }
            foreach (var (host, count) in res.ByHost)
            {
                var past = history.GetValueOrDefault((res.Rule.Id, host.ToUpperInvariant())) ?? [];
                var mean = past.Sum() / (double)weeksSeen.Count;
                var hit = res.Hits.Where(h => string.Equals(h.Host, host, StringComparison.OrdinalIgnoreCase) && !Excluded(res.Rule, h.User))
                                  .OrderBy(h => h.At).ToList();
                if (hit.Count == 0)
                {
                    continue;
                }
                if (past.Count == 0 || past.All(x => x == 0))
                {
                    res.Findings.Add(new Finding(res.Rule, "new", host, hit[0].User, hit[0].Ip, hit[0].At, hit[^1].At, count,
                        $"first time in {weeksSeen.Count} weeks on this host", hit[0].Excerpt));
                }
                else if (count > Math.Max(5, 3 * mean))
                {
                    res.Findings.Add(new Finding(res.Rule, "unusual", host, hit[0].User, hit[0].Ip, hit[0].At, hit[^1].At, count,
                        $"{count:N0} against a usual {mean:N1} per week ({count / Math.Max(mean, 1):N1}x)", hit[0].Excerpt));
                }
            }
        }
    }

    /// <summary>Records this period's counts per rule and host, the history later baselines use.</summary>
    public static async Task SaveWeeklyCountsAsync(string connectionString, DateOnly weekStart, Analysis a, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(a);
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        foreach (var res in a.Rules.Values)
        {
            foreach (var (host, count) in res.ByHost)
            {
                await using var cmd = new NpgsqlCommand(
                    "INSERT INTO syslog.watch_counts (week_start, rule_id, host, count) VALUES (@w, @r, @h, @c) " +
                    "ON CONFLICT (week_start, rule_id, host) DO UPDATE SET count = EXCLUDED.count", conn, tx);
                cmd.Parameters.AddWithValue("w", weekStart);
                cmd.Parameters.AddWithValue("r", res.Rule.Id);
                cmd.Parameters.AddWithValue("h", host);
                cmd.Parameters.AddWithValue("c", count);
                await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }
        }
        await tx.CommitAsync(ct).ConfigureAwait(false);
    }

    private static async Task IntegrityAsync(NpgsqlConnection conn, Analysis a, CancellationToken ct)
    {
        await using (var cmd = new NpgsqlCommand(
            "SELECT count(*), coalesce(sum(row_count), 0) FROM syslog.ingest_batches WHERE last_received >= @f AND first_received < @t", conn))
        {
            cmd.Parameters.AddWithValue("f", a.From.UtcDateTime);
            cmd.Parameters.AddWithValue("t", a.To.UtcDateTime);
            await using var rd = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            await rd.ReadAsync(ct).ConfigureAwait(false);
            a.Batches = rd.GetInt64(0);
            a.BatchRows = Convert.ToInt64(rd.GetValue(1), CultureInfo.InvariantCulture);
        }
        await using (var cmd = new NpgsqlCommand("SELECT chain_seq, batch_id, problem FROM syslog.verify_integrity(@f, @t)", conn))
        {
            cmd.Parameters.AddWithValue("f", a.From.UtcDateTime);
            cmd.Parameters.AddWithValue("t", a.To.UtcDateTime);
            cmd.CommandTimeout = 0;
            await using var rd = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await rd.ReadAsync(ct).ConfigureAwait(false))
            {
                a.IntegrityProblems.Add($"batch {rd.GetInt64(1)} (chain position {rd.GetInt64(0)}): {rd.GetString(2)}");
            }
        }
    }
}
