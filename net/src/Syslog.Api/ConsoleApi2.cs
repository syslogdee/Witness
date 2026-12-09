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

public sealed record SenderSummaryDto(string Address, string Name, string? Alias, IReadOnlyList<string> Hostnames, DateTimeOffset LastSeen,
                                      long LastHour, long Last24h, long Total, IReadOnlyList<long> Daily, IReadOnlyList<string> Days,
                                      string Status, int UsualGapHours, double SilentHours)
{
    internal static SenderSummaryDto From(SenderStat s, int days)
    {
        var (daily, labels) = SenderData.Daily(s, days);
        return new SenderSummaryDto(s.Address, s.Name, s.Alias, s.Hostnames, s.LastSeen, s.LastHour, s.Hourly[^24..].Sum(), daily.Sum(), daily, labels,
                                    s.Status, s.UsualGapHours, Math.Round(s.SilentHours, 1));
    }

    /// <summary>Overdue first (longest silence first), then sending, then stopped.</summary>
    internal static int Order(string status) => status switch { "overdue" => 0, "ok" => 1, _ => 2 };
}
public sealed record HostAliasDto(string Address, string Name);
public sealed record CountDto(string Label, long Count);
public sealed record SenderDetailDto(string Address, string Name, IReadOnlyList<long> Hourly, DateTimeOffset HourlyFrom,
                                     IReadOnlyList<CountDto> Severities, IReadOnlyList<CountDto> Apps, IReadOnlyList<CountDto> EventIds);

public sealed record WatchRuleDto(string Id, string Platform, string Title, string Severity, string Flag, bool Enabled, string Matches,
                                  string? Threshold, IReadOnlyList<string> Nist, IReadOnlyList<string> Sources, string? Note)
{
    /// <summary>The count and window of a threshold rule, for editing.</summary>
    public int? ThresholdCount { get; init; }
    public int? ThresholdWindowMinutes { get; init; }
    /// <summary>True when the console changed this rule from what watchlist.json says.</summary>
    public bool ChangedHere { get; init; }
}
public sealed record CorrelationDto(string Id, string Title, string Kind, string Severity, bool Enabled, string Pattern,
                                    IReadOnlyList<string> Nist, string? Note)
{
    public int WithinMinutes { get; init; }
    public bool ChangedHere { get; init; }
}
public sealed record WatchlistDto(string Path, string? Sha256, DateTimeOffset? Modified, string? Problem, string BusinessHours,
                                  IReadOnlyList<string> IgnoreAccounts, IReadOnlyList<string> ServiceAccounts, IReadOnlyList<string> PrivilegedAccounts,
                                  IReadOnlyList<WatchRuleDto> Rules, IReadOnlyList<CorrelationDto> Correlations)
{
    public string BusinessStart { get; init; } = "";
    public string BusinessEnd { get; init; } = "";
    public IReadOnlyList<string> BusinessDays { get; init; } = [];
    public IReadOnlyList<string> CriticalHosts { get; init; } = [];
    /// <summary>True when the console can change the watchlist on this server.</summary>
    public bool Editable { get; init; }
    /// <summary>True when business hours or an account list was changed in the console.</summary>
    public bool SiteChangedHere { get; init; }
}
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
    /// <summary>Host names from the aliases and the messages only: the console never waits on DNS.</summary>
    private static HostNames NoDns(ApiContext ctx) =>
        new(new HostSettings { Aliases = ctx.Hosts.Aliases, ReverseDns = false, StripDomain = ctx.Hosts.StripDomain });

    /// <summary>
    /// Every sender seen in the window (at least the last 7 days, so one that has just stopped still shows),
    /// with whether it is overdue by its own habit.
    /// </summary>
    [Authorize(Scopes.MessagesRead)]
    public async Task<IReadOnlyList<SenderSummaryDto>> Senders([Service] ApiConnection db, [Service] ApiContext ctx, int days = 7, CancellationToken ct = default)
    {
        days = Math.Clamp(days, 1, 31);
        var stats = await SenderData.GetAsync(db.ConnectionString, ctx, days, ct).ConfigureAwait(false);
        return stats.Select(s => SenderSummaryDto.From(s, days))
            .OrderBy(s => SenderSummaryDto.Order(s.Status)).ThenByDescending(s => s.Status == "overdue" ? s.SilentHours : 0)
            .ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ThenBy(s => s.Address, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>The names set for sender addresses (appsettings.json Hosts:Aliases and the console).</summary>
    [Authorize(Scopes.MessagesRead)]
    public IReadOnlyList<HostAliasDto> HostAliases([Service] ApiContext ctx) =>
        ctx.Hosts.Aliases.Where(a => !string.IsNullOrWhiteSpace(a.Value)).Select(a => new HostAliasDto(a.Key, a.Value)).OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList();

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
            w = Reports.Watchlist.Load(path, ctx.WatchlistSiteFile ?? Reports.Watchlist.SiteFile);
        }
        catch (Exception e) when (e is InvalidDataException or IOException or ArgumentException)
        {
            return new WatchlistDto(path, null, modified, e.Message, "", [], [], [], [], []);
        }
        var bh = w.Site.BusinessHours;
        var site = w.Choices.Site;
        // "Modified" is the newer of the file and the choices made here.
        if (ctx.WatchlistSiteFile is { } sf && File.Exists(sf) && File.GetLastWriteTimeUtc(sf) > modified.UtcDateTime)
        {
            modified = new DateTimeOffset(File.GetLastWriteTimeUtc(sf), TimeSpan.Zero);
        }
        return new WatchlistDto(path, w.Sha256, modified, null, $"{bh.Start} to {bh.End}, {string.Join(" ", bh.Days)}",
            w.Site.IgnoreAccounts, w.Site.ServiceAccounts, w.Site.PrivilegedAccounts,
            w.Rules.Select(r => new WatchRuleDto(r.Id, r.Platform, r.Title, r.Severity, r.Flag, r.Enabled, Describe(r),
                r.Threshold is { } t ? $"{t.Count} within {t.WindowMinutes} min" + (t.GroupBy.Length > 0 ? $", per {string.Join(" + ", t.GroupBy)}" : "") : null,
                r.Nist, r.Sources, r.Note)
            {
                ThresholdCount = r.Flag == "threshold" ? r.Threshold?.Count : null,
                ThresholdWindowMinutes = r.Flag == "threshold" ? r.Threshold?.WindowMinutes : null,
                ChangedHere = w.Choices.Rules.ContainsKey(r.Id),
            }).ToList(),
            w.Correlations.Select(c => new CorrelationDto(c.Id, c.Title, c.Kind, c.Severity, c.Enabled, Describe(c), c.Nist, c.Note)
            {
                WithinMinutes = c.WithinMinutes, ChangedHere = w.Choices.Correlations.ContainsKey(c.Id),
            }).ToList())
        {
            BusinessStart = bh.Start, BusinessEnd = bh.End, BusinessDays = bh.Days, CriticalHosts = w.Site.CriticalHosts,
            Editable = ctx.WatchlistSiteFile is not null,
            SiteChangedHere = site.BusinessHours is not null || site.PrivilegedAccounts is not null || site.ServiceAccounts is not null
                              || site.CriticalHosts is not null || site.IgnoreAccounts is not null,
        };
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
        var w = Reports.Watchlist.Load(ctx.WatchlistFile, ctx.WatchlistSiteFile ?? Reports.Watchlist.SiteFile);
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
        var w = Reports.Watchlist.Load(ctx.WatchlistFile, ctx.WatchlistSiteFile ?? Reports.Watchlist.SiteFile);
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
                rule = Reports.Watchlist.Load(tmp, null).Rules[0];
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

/// <summary>Naming senders from the console.</summary>
[ExtendObjectType(typeof(Mutation))]
public sealed class ConsoleMutations2
{
    /// <summary>Sets the name shown for a sender address; an empty name removes it. Recorded in the system log.</summary>
    [Authorize(Scopes.HostsWrite)]
    public bool SetHostAlias([Service] ApiContext ctx, [Service] SystemEventWriter sys, [Service] Microsoft.AspNetCore.Http.IHttpContextAccessor http,
        string address, string? name)
    {
        if (!System.Net.IPAddress.TryParse(address, out var ip))
        {
            throw new GraphQLException("That is not an address.");
        }
        name = (name ?? "").Trim();
        if (name.Length > 0 && !HostAliasFile.IsValidName(name))
        {
            throw new GraphQLException("A name can have letters, digits, dots, dashes and underscores (up to 63), starting with a letter or digit.");
        }
        var key = ip.ToString();
        var before = ctx.Hosts.Aliases.GetValueOrDefault(key);
        try
        {
            HostAliasFile.Set(ctx.Hosts, ctx.AliasFile, key, name);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new GraphQLException("The name could not be saved: " + e.Message);
        }
        SenderData.Invalidate();
        sys.Write("hosts", name.Length == 0 ? "alias_removed" : "alias_set", Actor.From(http), 6, key, new { name, before });
        return true;
    }
}
