using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using HotChocolate;
using HotChocolate.Authorization;
using HotChocolate.Types;
using Npgsql;
using Syslog.Core;
using Syslog.Reports;
using Path = System.IO.Path;

namespace Syslog.Api;

public sealed record SenderSummaryDto(string Address, string Name, IReadOnlyList<string> Hostnames, DateTimeOffset LastSeen,
                                      long LastHour, long Last24h, long Total, IReadOnlyList<long> Daily, IReadOnlyList<string> Days, bool Silent);
public sealed record CountDto(string Label, long Count);
public sealed record SenderDetailDto(string Address, string Name, IReadOnlyList<long> Hourly, DateTimeOffset HourlyFrom,
                                     IReadOnlyList<CountDto> Severities, IReadOnlyList<CountDto> Apps, IReadOnlyList<CountDto> EventIds);

public sealed record WatchRuleDto(string Id, string Platform, string Title, string Severity, string Flag, bool Enabled, string Matches,
                                  string? Threshold, IReadOnlyList<string> Nist, IReadOnlyList<string> Sources, string? Note);
public sealed record CorrelationDto(string Id, string Title, string Kind, string Severity, bool Enabled, string Pattern,
                                    IReadOnlyList<string> Nist, string? Note);
public sealed record WatchlistDto(string Path, string? Sha256, DateTimeOffset? Modified, string? Problem, string BusinessHours,
                                  IReadOnlyList<string> IgnoreAccounts, IReadOnlyList<string> ServiceAccounts, IReadOnlyList<string> PrivilegedAccounts,
                                  IReadOnlyList<WatchRuleDto> Rules, IReadOnlyList<CorrelationDto> Correlations);
public sealed record ParsedDto(string? Hostname, short? Severity, string? AppName, int? EventId, string Message);
public sealed record RuleHitDto(string RuleId, string Title, string Severity, string Flag, string? User, string? SourceIp, string? Note, IReadOnlyList<string> Nist);
public sealed record TestResultDto(ParsedDto Parsed, IReadOnlyList<RuleHitDto> Hits);
public sealed record TryHitDto(long Id, DateTimeOffset At, string Host, string? User, string? SourceIp, int? EventId, string Excerpt);
public sealed record TryResultDto(string What, int Hours, long Scanned, long Matched, bool Capped, IReadOnlyList<TryHitDto> Hits, string? Problem);

public sealed record SettingsDto(string Version, string Machine, string SettingsFile, string Json, DateTimeOffset? CertificateExpires, string? CertificateSubject);

/// <summary>Senders, the watchlist and its tester, and the settings in effect.</summary>
[ExtendObjectType(typeof(Query))]
public sealed class ConsoleQueries2
{
    private static readonly SemaphoreSlim SendersGate = new(1, 1);
    private static (DateTimeOffset At, int Days, IReadOnlyList<SenderSummaryDto>? Value) _senders;

    /// <summary>Host names from the aliases and the messages only: the console never waits on DNS.</summary>
    private static HostNames NoDns(ApiContext ctx) =>
        new(new HostSettings { Aliases = ctx.Hosts.Aliases, ReverseDns = false, StripDomain = ctx.Hosts.StripDomain });

    [Authorize(Scopes.MessagesRead)]
    public async Task<IReadOnlyList<SenderSummaryDto>> Senders([Service] ApiConnection db, [Service] ApiContext ctx, int days = 7, CancellationToken ct = default)
    {
        days = Math.Clamp(days, 1, 31);
        if (_senders.Value is { } v && _senders.Days == days && DateTimeOffset.UtcNow - _senders.At < TimeSpan.FromSeconds(60))
        {
            return v;
        }
        await SendersGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_senders.Value is { } v2 && _senders.Days == days && DateTimeOffset.UtcNow - _senders.At < TimeSpan.FromSeconds(60))
            {
                return v2;
            }
            var list = await BuildSendersAsync(db.ConnectionString, ctx, days, ct).ConfigureAwait(false);
            _senders = (DateTimeOffset.UtcNow, days, list);
            return list;
        }
        finally
        {
            SendersGate.Release();
        }
    }

    private static async Task<IReadOnlyList<SenderSummaryDto>> BuildSendersAsync(string cs, ApiContext ctx, int days, CancellationToken ct)
    {
        var names = NoDns(ctx);
        var todayLocal = DateOnly.FromDateTime(DateTime.Now);
        var firstDay = todayLocal.AddDays(-(days - 1));
        var since = new DateTimeOffset(firstDay.ToDateTime(TimeOnly.MinValue), TimeZoneInfo.Local.GetUtcOffset(firstDay.ToDateTime(TimeOnly.MinValue)));
        var now = DateTimeOffset.UtcNow;
        var per = new Dictionary<string, (long[] Daily, long Day, DateTimeOffset Last, Dictionary<string, long> Hosts)>();

        await using var c = new NpgsqlConnection(cs);
        await c.OpenAsync(ct).ConfigureAwait(false);
        // Hourly buckets per sender and hostname: small, and turned into local days here (the database's time zone
        // names differ from Windows' on the server).
        await using (var cmd = new NpgsqlCommand("""
            SELECT host(source_ip), coalesce(hostname, ''), date_trunc('hour', received_at), count(*), max(received_at)
              FROM syslog.messages
             WHERE received_at >= @since AND source_ip IS NOT NULL
             GROUP BY 1, 2, 3
            """, c) { CommandTimeout = 120 })
        {
            cmd.Parameters.AddWithValue("since", since.UtcDateTime);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                var ip = r.GetString(0);
                var host = r.GetString(1);
                var hour = new DateTimeOffset(r.GetDateTime(2), TimeSpan.Zero);
                var n = r.GetInt64(3);
                var last = new DateTimeOffset(r.GetDateTime(4), TimeSpan.Zero);
                if (!per.TryGetValue(ip, out var s))
                {
                    s = (new long[days], 0, DateTimeOffset.MinValue, new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase));
                }
                var day = DateOnly.FromDateTime(hour.ToLocalTime().DateTime).DayNumber - firstDay.DayNumber;
                if (day >= 0 && day < days)
                {
                    s.Daily[day] += n;
                }
                if (hour >= now.AddHours(-24))
                {
                    s.Day += n;
                }
                if (last > s.Last)
                {
                    s.Last = last;
                }
                if (host.Length > 0)
                {
                    s.Hosts[host] = s.Hosts.GetValueOrDefault(host) + n;
                }
                per[ip] = s;
            }
        }
        // The last hour exactly (hour buckets are too coarse for "silent").
        var lastHour = new Dictionary<string, long>();
        await using (var cmd = new NpgsqlCommand(
            "SELECT host(source_ip), count(*) FROM syslog.messages WHERE received_at > now() - interval '1 hour' AND source_ip IS NOT NULL GROUP BY 1", c))
        await using (var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                lastHour[r.GetString(0)] = r.GetInt64(1);
            }
        }
        var dayLabels = Enumerable.Range(0, days).Select(i => firstDay.AddDays(i).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)).ToList();
        return per.Select(kv =>
            {
                var hosts = kv.Value.Hosts.OrderByDescending(h => h.Value).Select(h => h.Key).Take(5).ToList();
                var hourCount = lastHour.GetValueOrDefault(kv.Key);
                return new SenderSummaryDto(kv.Key, names.Name(kv.Key, hosts.FirstOrDefault()), hosts, kv.Value.Last, hourCount, kv.Value.Day,
                                            kv.Value.Daily.Sum(), kv.Value.Daily, dayLabels, hourCount == 0);
            })
            .OrderBy(s => s.Silent ? 0 : 1).ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    [Authorize(Scopes.MessagesRead)]
    public async Task<SenderDetailDto?> Sender([Service] ApiConnection db, [Service] ApiContext ctx, string address, CancellationToken ct = default)
    {
        if (!System.Net.IPAddress.TryParse(address, out var ip))
        {
            return null;
        }
        var names = NoDns(ctx);
        await using var c = new NpgsqlConnection(db.ConnectionString);
        await c.OpenAsync(ct).ConfigureAwait(false);
        var from = DateTimeOffset.UtcNow.AddHours(-47);
        from = new DateTimeOffset(from.Year, from.Month, from.Day, from.Hour, 0, 0, TimeSpan.Zero);
        var hourly = new long[48];
        string? hostname = null;
        await using (var cmd = new NpgsqlCommand("""
            SELECT date_trunc('hour', received_at), count(*), max(hostname)
              FROM syslog.messages WHERE source_ip = @ip AND received_at >= @from GROUP BY 1
            """, c) { CommandTimeout = 60 })
        {
            cmd.Parameters.AddWithValue("ip", ip);
            cmd.Parameters.AddWithValue("from", from.UtcDateTime);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                var i = (int)(new DateTimeOffset(r.GetDateTime(0), TimeSpan.Zero) - from).TotalHours;
                if (i is >= 0 and < 48)
                {
                    hourly[i] = r.GetInt64(1);
                }
                hostname ??= r.IsDBNull(2) ? null : r.GetString(2);
            }
        }
        async Task<List<CountDto>> Top(string expr)
        {
            var list = new List<CountDto>();
            await using var cmd = new NpgsqlCommand($"""
                SELECT {expr}::text, count(*) FROM syslog.messages
                 WHERE source_ip = @ip AND received_at > now() - interval '24 hours'
                 GROUP BY 1 ORDER BY 2 DESC LIMIT 10
                """, c) { CommandTimeout = 60 };
            cmd.Parameters.AddWithValue("ip", ip);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                list.Add(new CountDto(r.IsDBNull(0) ? "" : r.GetString(0), r.GetInt64(1)));
            }
            return list;
        }
        var sev = await Top("severity").ConfigureAwait(false);
        var apps = await Top("app_name").ConfigureAwait(false);
        var events = await Top("event_id").ConfigureAwait(false);
        return new SenderDetailDto(address, names.Name(address, hostname), hourly, from, sev, apps, events);
    }

    [Authorize(Scopes.RulesRead)]
    public WatchlistDto Watchlist([Service] ApiContext ctx)
    {
        var path = ctx.WatchlistFile;
        if (!File.Exists(path))
        {
            return new WatchlistDto(path, null, null, "The watchlist file is missing.", "", [], [], [], [], []);
        }
        var modified = new DateTimeOffset(File.GetLastWriteTimeUtc(path), TimeSpan.Zero);
        Reports.Watchlist w;
        try
        {
            w = Reports.Watchlist.Load(path);
        }
        catch (Exception e) when (e is InvalidDataException or IOException or ArgumentException)
        {
            return new WatchlistDto(path, null, modified, e.Message, "", [], [], [], [], []);
        }
        var bh = w.Site.BusinessHours;
        return new WatchlistDto(path, w.Sha256, modified, null, $"{bh.Start} to {bh.End}, {string.Join(" ", bh.Days)}",
            w.Site.IgnoreAccounts, w.Site.ServiceAccounts, w.Site.PrivilegedAccounts,
            w.Rules.Select(r => new WatchRuleDto(r.Id, r.Platform, r.Title, r.Severity, r.Flag, r.Enabled, Describe(r),
                r.Threshold is { } t ? $"{t.Count} within {t.WindowMinutes} min" + (t.GroupBy.Length > 0 ? $", per {string.Join(" + ", t.GroupBy)}" : "") : null,
                r.Nist, r.Sources, r.Note)).ToList(),
            w.Correlations.Select(c => new CorrelationDto(c.Id, c.Title, c.Kind, c.Severity, c.Enabled, Describe(c), c.Nist, c.Note)).ToList());
    }

    internal static string Describe(WatchRule r)
    {
        static string Set(int[] ids, string? log, string? provider) =>
            "event " + string.Join(", ", ids) + (log is null ? "" : $" in {log}") + (provider is null ? "" : $" from {provider}");
        var parts = new List<string>();
        if (r.Match.EventIds.Length > 0) parts.Add(Set(r.Match.EventIds, r.Match.Log, r.Match.Provider));
        parts.AddRange(r.Match.AnyOf.Select(a => Set(a.EventIds, a.Log, a.Provider)));
        var s = string.Join("; or ", parts);
        if (r.Match.LogonTypes.Length > 0) s += $" (logon type {string.Join(", ", r.Match.LogonTypes)})";
        if (r.Match.Text is { } t) s = (s.Length > 0 ? s + "; " : "") + "text matching " + t;
        return s.Length > 0 ? s : "(expected senders)";
    }

    internal static string Describe(Correlation c) => c.Kind == "distinct"
        ? $"{string.Join(" / ", c.First)} for {c.DistinctCount}+ different {c.Distinct} from one {string.Join(" + ", c.Same)} within {c.WithinMinutes} min"
        : $"{c.FirstCount}+ of {string.Join(" / ", c.First)}, then {string.Join(" / ", c.Then)}, same {string.Join(" + ", c.Same)}, within {c.WithinMinutes} min";

    /// <summary>
    /// Which watchlist rules a message matches. The message can be a whole syslog line ("&lt;13&gt;Dec 9 ...") or
    /// the message text as the console shows it (then give the event ID for a Windows event).
    /// </summary>
    [Authorize(Scopes.RulesRead)]
    public TestResultDto TestWatchlist([Service] ApiContext ctx, string message, int? eventId = null, string? sourceIp = null)
    {
        ArgumentNullException.ThrowIfNull(message);
        message = message.Length > 16384 ? message[..16384] : message;
        var w = Reports.Watchlist.Load(ctx.WatchlistFile);
        SyslogRecord rec;
        var trimmed = message.TrimStart();
        if (trimmed.StartsWith('<'))
        {
            rec = SyslogParser.Parse(Encoding.UTF8.GetBytes(trimmed.TrimEnd('\r', '\n')), sourceIp ?? "10.0.0.1").Normalized();
        }
        else
        {
            rec = new SyslogRecord { ReceivedAt = DateTimeOffset.UtcNow, Raw = Encoding.UTF8.GetBytes(message), SourceIp = sourceIp, Message = message };
        }
        if (eventId is not null)
        {
            rec.EventId = eventId;
        }
        var text = rec.Message ?? message;
        var row = new MessageRow(0, DateTimeOffset.UtcNow, sourceIp ?? "", rec.Hostname ?? "", rec.Severity ?? -1, rec.EventId, text,
                                 Encoding.UTF8.GetString(rec.Raw).Replace('\r', ' ').Replace('\n', ' ').Replace('\0', ' '));
        var hits = new List<RuleHitDto>();
        foreach (var (rule, matched) in new RuleMatcher(w).Match(row))
        {
            var h = RuleMatcher.ToHit(row, rule, matched);
            string? note = null;
            if (w.Excludes(rule, h.User))
            {
                note = $"Matches, but {h.User} is an excluded account for this rule, so it is not counted.";
            }
            else if (rule.Flag == "threshold" && rule.Threshold is { } t)
            {
                note = $"Counts toward an alert: {t.Count} within {t.WindowMinutes} minutes" + (t.GroupBy.Length > 0 ? $" for the same {string.Join(" and ", t.GroupBy)}." : ".");
            }
            else if (rule.Flag == "after_hours")
            {
                note = $"Reported only outside business hours ({w.Site.BusinessHours.Start} to {w.Site.BusinessHours.End}).";
            }
            else if (rule.Flag == "baseline")
            {
                note = "Reported when unusual for that host compared with the last weeks.";
            }
            else if (rule.Flag == "context")
            {
                note = "Not reported on its own; used by the correlations.";
            }
            hits.Add(new RuleHitDto(rule.Id, rule.Title, rule.Severity, rule.Flag, h.User, h.Ip, note, rule.Nist));
        }
        // Rules that are switched off, so a "why no alert?" question gets its answer.
        var off = new Reports.Watchlist { Rules = w.Rules.Where(r => !r.Enabled).ToList(), Site = w.Site };
        foreach (var r in off.Rules) r.Enabled = true;
        foreach (var (rule, matched) in new RuleMatcher(off).Match(row))
        {
            var h = RuleMatcher.ToHit(row, rule, matched);
            hits.Add(new RuleHitDto(rule.Id, rule.Title, rule.Severity, rule.Flag, h.User, h.Ip, "This rule is switched off (enabled: false).", rule.Nist));
        }
        return new TestResultDto(new ParsedDto(rec.Hostname, rec.Severity, rec.AppName, rec.EventId, text), hits);
    }

    /// <summary>
    /// Runs one rule, or a draft (a pattern and/or event IDs), over recent stored messages: how often it would
    /// have matched, and the newest matches. At most 48 hours and 500,000 messages.
    /// </summary>
    [Authorize(Scopes.RulesRead)]
    public async Task<TryResultDto> TryRule([Service] ApiConnection db, [Service] ApiContext ctx,
        string? ruleId = null, string? pattern = null, IReadOnlyList<int>? eventIds = null, int hours = 24, CancellationToken ct = default)
    {
        hours = Math.Clamp(hours, 1, 48);
        const int Cap = 500_000;
        var w = Reports.Watchlist.Load(ctx.WatchlistFile);
        WatchRule rule;
        string what;
        if (!string.IsNullOrWhiteSpace(ruleId))
        {
            rule = w.Rules.FirstOrDefault(r => r.Id == ruleId) ?? throw new GraphQLException($"No rule \"{ruleId}\" in the watchlist.");
            rule.Enabled = true;
            what = rule.Title;
        }
        else
        {
            var ids = eventIds?.Where(i => i > 0).Distinct().ToArray() ?? [];
            if (ids.Length == 0 && string.IsNullOrWhiteSpace(pattern))
            {
                return new TryResultDto("", hours, 0, 0, false, [], "Give a text pattern or event IDs.");
            }
            if (!string.IsNullOrWhiteSpace(pattern))
            {
                try
                {
                    _ = new Regex(pattern, RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));
                }
                catch (ArgumentException e)
                {
                    return new TryResultDto("", hours, 0, 0, false, [], "That pattern is not a valid regular expression: " + e.Message);
                }
            }
            var draft = new { id = "draft", platform = ids.Length > 0 ? "windows" : "linux", title = "Draft", severity = "low", flag = "always",
                              match = new { event_ids = ids, text = ids.Length > 0 ? null : pattern } };
            var json = JsonSerializer.Serialize(new { catalog_version = 2, rules = new[] { draft } });
            var tmp = Path.Combine(Path.GetTempPath(), $"witness-draft-{Guid.NewGuid():N}.json");
            await File.WriteAllTextAsync(tmp, json, ct).ConfigureAwait(false);
            try
            {
                rule = Reports.Watchlist.Load(tmp).Rules[0];
            }
            catch (InvalidDataException e)
            {
                return new TryResultDto("", hours, 0, 0, false, [], e.Message);
            }
            finally
            {
                File.Delete(tmp);
            }
            what = ids.Length > 0 ? $"event {string.Join(", ", ids)}" + (string.IsNullOrWhiteSpace(pattern) ? "" : " with text " + pattern) : "text " + pattern;
            if (ids.Length > 0 && !string.IsNullOrWhiteSpace(pattern))
            {
                rule.Match.Text = pattern;     // Windows events filtered further by the pattern below
            }
        }
        var only = new Reports.Watchlist { Rules = [rule], Site = w.Site };
        var matcher = new RuleMatcher(only);
        Regex? extra = rule.IsWindows && !string.IsNullOrWhiteSpace(rule.Match.Text)
            ? new Regex(rule.Match.Text, RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(250)) : null;
        var names = NoDns(ctx);

        await using var c = new NpgsqlConnection(db.ConnectionString);
        await c.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = c.CreateCommand();
        var ev = rule.AllEventIds.ToArray();
        cmd.CommandText = $"SELECT {RuleMatcher.Columns} FROM syslog.messages WHERE received_at > now() - make_interval(hours => @h) " +
                          (rule.IsWindows ? "AND event_id = ANY(@ev) " : "AND event_id IS NULL ") +
                          "ORDER BY received_at DESC, id DESC LIMIT @cap";
        cmd.Parameters.AddWithValue("h", hours);
        cmd.Parameters.AddWithValue("ev", ev);
        cmd.Parameters.AddWithValue("cap", Cap);
        cmd.CommandTimeout = 120;
        long scanned = 0, matched = 0;
        var hits = new List<TryHitDto>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            scanned++;
            var m = RuleMatcher.Read(r, names);
            foreach (var (rr, text) in matcher.Match(m))
            {
                if (extra is not null && !SafeMatch(extra, text))
                {
                    continue;
                }
                matched++;
                if (hits.Count < 50)
                {
                    var h = RuleMatcher.ToHit(m, rr, text);
                    hits.Add(new TryHitDto(h.Id, h.At, h.Host, h.User, h.Ip, h.EventId, h.Excerpt));
                }
            }
        }
        return new TryResultDto(what, hours, scanned, matched, scanned >= Cap, hits, null);
    }

    private static bool SafeMatch(Regex re, string s)
    {
        try
        {
            return re.IsMatch(s);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    /// <summary>The settings in effect (passwords and secrets masked), for admins.</summary>
    [Authorize(Scopes.SettingsRead)]
    public SettingsDto Settings([Service] ApiContext ctx)
    {
        var json = ctx.SettingsJson?.Invoke() ?? "{}";
        X509Info? cert = ctx.Certificate is { } c ? new X509Info(c.NotAfter, c.Subject) : null;
        return new SettingsDto(ctx.Version, ctx.Machine, ctx.SettingsFile, Mask(json), cert?.NotAfter, cert?.Subject);
    }

    private sealed record X509Info(DateTime NotAfterLocal, string Subject)
    {
        public DateTimeOffset NotAfter => new(NotAfterLocal.ToUniversalTime(), TimeSpan.Zero);
    }

    private static readonly Regex SecretName = new("(password|secret|pwd|apikey|token|communities|community)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex ConnPassword = new(@"(?i)\b(password|pwd)\s*=\s*[^;]*", RegexOptions.CultureInvariant);

    /// <summary>Masks secrets: values of keys ending in Password/Secret/Token, and passwords inside connection strings.</summary>
    public static string Mask(string json)
    {
        var node = JsonNode.Parse(json);
        void Walk(JsonNode? n)
        {
            switch (n)
            {
                case JsonObject o:
                    foreach (var key in o.Select(p => p.Key).ToList())
                    {
                        var v = o[key];
                        if (v is JsonArray arr && SecretName.IsMatch(key))
                        {
                            o[key] = arr.Count == 0 ? "" : $"({arr.Count} set)";
                        }
                        else if (v is JsonValue val && val.TryGetValue<string>(out var s))
                        {
                            if (SecretName.IsMatch(key))
                            {
                                o[key] = s.Length == 0 ? "" : "(set)";
                            }
                            else if (ConnPassword.IsMatch(s))
                            {
                                o[key] = ConnPassword.Replace(s, "$1=(set)");
                            }
                        }
                        else
                        {
                            Walk(v);
                        }
                    }
                    break;
                case JsonArray a:
                    foreach (var x in a) Walk(x);
                    break;
            }
        }
        Walk(node);
        return node?.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) ?? "{}";
    }
}
