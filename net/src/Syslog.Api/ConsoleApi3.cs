using System.Globalization;
using HotChocolate;
using HotChocolate.Authorization;
using HotChocolate.Types;
using Microsoft.AspNetCore.Http;
using Npgsql;
using Syslog.Reports;

namespace Syslog.Api;

public sealed record SavedSearchDto(string Name, string Filters);
public sealed record MyConsoleDto(DateTimeOffset? LastSeen, IReadOnlyList<SavedSearchDto> SavedSearches);
public sealed record SenderInfoDto(string Address, string Group, string Owner, string Location, string Note);
public sealed record ReviewProgressDto(string By, DateTimeOffset Updated, string State);
public sealed record ChangedDto(string Kind, string Text, string? Detail);
public sealed record SinceDto(DateTimeOffset Since, int NewAlerts, int NewHighAlerts, IReadOnlyList<ChangedDto> Items);
public sealed record AlertEventDto(long Id, DateTimeOffset At, string RuleId, string Title, string Part, string Host, string? User, string? SourceIp, int? EventId, string Excerpt);
public sealed record AlertEventsDto(IReadOnlyList<AlertEventDto> Events, bool Capped, string? Problem);
public sealed record HistogramDto(DateTimeOffset From, int BucketSeconds, IReadOnlyList<long> Counts, long Total);

/// <summary>What the console remembers for each user, what changed since their last visit, an alert's events, and search over time.</summary>
[ExtendObjectType(typeof(Query))]
public sealed class ConsoleQueries3
{
    [Authorize]
    public MyConsoleDto MyConsole([Service] ConsoleStore store, [Service] IHttpContextAccessor http)
    {
        var u = store.User(Actor.From(http));
        return new MyConsoleDto(u.LastSeen, u.SavedSearches.Select(s => new SavedSearchDto(s.Name, s.Filters)).ToList());
    }

    [Authorize(Scopes.MessagesRead)]
    public IReadOnlyList<SenderInfoDto> SenderInfo([Service] ConsoleStore store) =>
        store.Senders.Select(kv => new SenderInfoDto(kv.Key, kv.Value.Group, kv.Value.Owner, kv.Value.Location, kv.Value.Note)).ToList();

    [Authorize(Scopes.MessagesRead)]
    public ReviewProgressDto? ReviewProgress([Service] ConsoleStore store, DateOnly periodStart) =>
        store.Review(periodStart.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)) is { } r ? new ReviewProgressDto(r.By, r.Updated, r.State) : null;

    /// <summary>
    /// What happened since this user last marked the console as seen: new alerts, senders that went quiet,
    /// reports that became ready, backups or restore tests that failed, and failed console sign-ins.
    /// Null on a first visit.
    /// </summary>
    [Authorize(Scopes.MessagesRead)]
    public async Task<SinceDto?> SinceLastVisit([Service] ConsoleStore store, [Service] IHttpContextAccessor http, [Service] ApiConnection db,
        [Service] ApiContext ctx, CancellationToken ct)
    {
        if (store.User(Actor.From(http)).LastSeen is not { } since)
        {
            return null;
        }
        var items = new List<ChangedDto>();
        int newAlerts = 0, newHigh = 0;
        await using var c = new NpgsqlConnection(db.ConnectionString);
        await c.OpenAsync(ct).ConfigureAwait(false);
        async Task Read(string sql, Action<NpgsqlDataReader> row)
        {
            try
            {
                await using var cmd = new NpgsqlCommand(sql, c) { CommandTimeout = 30 };
                cmd.Parameters.AddWithValue("since", since.UtcDateTime);
                await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
                while (await r.ReadAsync(ct).ConfigureAwait(false))
                {
                    row(r);
                }
            }
            catch (PostgresException e) when (e.SqlState == "42P01")
            {
                // that part of the schema is not applied yet
            }
        }
        await Read("SELECT title, severity, host, account FROM syslog.alerts WHERE raised_at > @since ORDER BY (severity = 'high') DESC, id DESC", r =>
        {
            newAlerts++;
            var high = r.GetString(1) == "high";
            newHigh += high ? 1 : 0;
            if (newAlerts <= 5)
            {
                var who = string.Join(", ", new[] { r.IsDBNull(2) ? null : r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3) }.Where(x => !string.IsNullOrEmpty(x)));
                items.Add(new ChangedDto(high ? "alert_high" : "alert", r.GetString(0), who.Length > 0 ? who : null));
            }
        }).ConfigureAwait(false);
        if (newAlerts > 5)
        {
            items.Add(new ChangedDto("alert", $"and {newAlerts - 5} more alerts", null));
        }
        var stats = await SenderData.GetAsync(db.ConnectionString, ctx, 7, ct).ConfigureAwait(false);
        foreach (var s in stats.Where(s => s.Status == "overdue" && s.LastSeen > since).OrderByDescending(s => s.SilentHours).Take(5))
        {
            items.Add(new ChangedDto("sender", $"{s.Name} went quiet", $"{s.Address}, last message {s.SilentHours:N0} h ago"));
        }
        await Read("SELECT job, period_start, status, error FROM syslog.report_runs WHERE finished_at > @since ORDER BY finished_at DESC LIMIT 6", r =>
        {
            var day = ConsoleQueries.LocalDate(r.GetDateTime(1)).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            var ok = r.GetString(2) == "done";
            items.Add(new ChangedDto(ok ? "report" : "report_failed",
                (r.GetString(0) == "weekly" ? $"Weekly packet for the week of {day}" : $"Daily report for {day}") + (ok ? " is ready" : " failed"),
                ok || r.IsDBNull(3) ? null : r.GetString(3)));
        }).ConfigureAwait(false);
        await Read("SELECT kind, started_at, error FROM syslog.backup_runs WHERE status = 'failed' AND started_at > @since ORDER BY id DESC LIMIT 3", r =>
            items.Add(new ChangedDto("backup_failed", r.GetString(0) == "restore_test" ? "A restore test failed" : "A backup failed", r.IsDBNull(2) ? null : r.GetString(2)))).ConfigureAwait(false);
        await Read("SELECT count(*), count(DISTINCT actor) FROM syslog.system_event WHERE category = 'auth' AND action IN ('login_failed', 'locked_out') AND occurred_at > @since", r =>
        {
            if (r.GetInt64(0) > 0)
            {
                items.Add(new ChangedDto("signin_failed", $"{r.GetInt64(0)} failed console sign-in{(r.GetInt64(0) == 1 ? "" : "s")}", $"{r.GetInt64(1)} account name{(r.GetInt64(1) == 1 ? "" : "s")} tried"));
            }
        }).ConfigureAwait(false);
        return new SinceDto(since, newAlerts, newHigh, items);
    }

    /// <summary>
    /// The messages behind an alert, oldest first: its rule (for a correlation, its first and then rules) run again
    /// over the alert's time span, for the alert's account, source address or host.
    /// </summary>
    [Authorize(Scopes.MessagesRead)]
    public async Task<AlertEventsDto> AlertEvents([Service] ApiConnection db, [Service] ApiContext ctx, long id, CancellationToken ct)
    {
        const int RowCap = 300_000, HitCap = 300;
        await using var c = new NpgsqlConnection(db.ConnectionString);
        await c.OpenAsync(ct).ConfigureAwait(false);
        string ruleId;
        string? host, account, source;
        DateTime first, last;
        await using (var cmd = new NpgsqlCommand("SELECT rule_id, host, account, source, first_at, last_at FROM syslog.alerts WHERE id = @i", c))
        {
            cmd.Parameters.AddWithValue("i", id);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            if (!await r.ReadAsync(ct).ConfigureAwait(false))
            {
                return new AlertEventsDto([], false, "That alert no longer exists.");
            }
            ruleId = r.GetString(0);
            host = r.IsDBNull(1) ? null : r.GetString(1);
            account = r.IsDBNull(2) ? null : r.GetString(2);
            source = r.IsDBNull(3) ? null : r.GetString(3);
            first = r.GetDateTime(4);
            last = r.GetDateTime(5);
        }
        Watchlist w;
        try
        {
            w = Watchlist.Load(ctx.WatchlistFile, ctx.WatchlistSiteFile ?? Watchlist.SiteFile);
        }
        catch (Exception e) when (e is InvalidDataException or IOException)
        {
            return new AlertEventsDto([], false, "The watchlist could not be read: " + e.Message);
        }
        // Which rules, and which part of the pattern each plays.
        var part = new Dictionary<string, string>(StringComparer.Ordinal);
        string[] keys = [];      // what ties the alert's messages together: user, source_ip and/or host
        if (w.Correlations.FirstOrDefault(x => x.Id == ruleId) is { } corr)
        {
            keys = corr.Same;
            foreach (var f in corr.First) part[f] = "first";
            foreach (var t in corr.Then)
            {
                if (t == "*high")
                {
                    foreach (var h in w.Rules.Where(x => x.Severity == "high" && !part.ContainsKey(x.Id))) part[h.Id] = "then";
                }
                else if (!part.ContainsKey(t))
                {
                    part[t] = "then";
                }
            }
        }
        else if (w.Rules.FirstOrDefault(x => x.Id == ruleId) is { } own)
        {
            part[ruleId] = "rule";
            keys = own.Threshold?.GroupBy ?? [];
        }
        var rules = w.Rules.Where(x => part.ContainsKey(x.Id) && x.Flag != "silence").ToList();
        if (rules.Count == 0)
        {
            return new AlertEventsDto([], false, "This alert's rule is no longer in the watchlist, so its messages cannot be listed. Use \"Show the messages in Search\".");
        }
        foreach (var r in rules) r.Enabled = true;
        var matcher = new RuleMatcher(new Watchlist { Rules = rules, Site = w.Site });
        var names = new HostNames(new HostSettings { Aliases = ctx.Hosts.Aliases, ReverseDns = false, StripDomain = ctx.Hosts.StripDomain });
        var allWindows = rules.All(x => x.IsWindows);
        var allText = rules.All(x => !x.IsWindows);
        await using var q = c.CreateCommand();
        q.CommandText = $"SELECT {RuleMatcher.Columns} FROM syslog.messages WHERE received_at >= @a AND received_at <= @b " +
                        (allWindows ? "AND event_id = ANY(@ev) " : allText ? "AND event_id IS NULL " : "") + "ORDER BY received_at, id LIMIT @cap";
        q.Parameters.AddWithValue("a", first.AddMinutes(-2));
        q.Parameters.AddWithValue("b", last.AddMinutes(2));
        q.Parameters.AddWithValue("ev", rules.SelectMany(x => x.AllEventIds).Distinct().ToArray());
        q.Parameters.AddWithValue("cap", RowCap);
        q.CommandTimeout = 60;
        var events = new List<AlertEventDto>();
        long scanned = 0;
        bool Same(string? a, string? b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        await using var rd = await q.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await rd.ReadAsync(ct).ConfigureAwait(false) && events.Count < HitCap)
        {
            scanned++;
            var m = RuleMatcher.Read(rd, names);
            foreach (var (rule, text) in matcher.Match(m))
            {
                var h = RuleMatcher.ToHit(m, rule, text, 400);
                // The rule's own grouping decides which matches belong to this alert (a password-spraying alert is
                // tied by the source address, not by one account). Without a grouping: its account, else its
                // source address, else its host.
                var mine = keys.Length > 0
                    ? keys.All(k => k switch
                    {
                        "user" => string.IsNullOrEmpty(account) || Same(h.User, account),
                        "source_ip" => string.IsNullOrEmpty(source) || Same(h.Ip, source),
                        "host" => string.IsNullOrEmpty(host) || Same(h.Host, host),
                        _ => true,
                    })
                    : !string.IsNullOrEmpty(account) ? Same(h.User, account)
                    : !string.IsNullOrEmpty(source) ? Same(h.Ip, source)
                    : string.IsNullOrEmpty(host) || Same(h.Host, host);
                if (mine)
                {
                    events.Add(new AlertEventDto(h.Id, h.At, rule.Id, rule.Title, part[rule.Id], h.Host, h.User, h.Ip, h.EventId, h.Excerpt));
                    break;
                }
            }
        }
        return new AlertEventsDto(events, scanned >= RowCap || events.Count >= HitCap, null);
    }

    /// <summary>Matches over time for a search (about 60 bars); null when it took longer than 8 seconds.</summary>
    [Authorize(Scopes.MessagesRead)]
    public async Task<HistogramDto?> SearchHistogram([Service] MessageReader reader, DateTimeOffset since, CancellationToken ct,
        string? hostname = null, string? sourceIp = null, short? minSeverity = null, int? eventId = null, string? text = null, DateTimeOffset? until = null,
        IReadOnlyList<long>? ids = null)
    {
        var h = await reader.SearchHistogramAsync(hostname, sourceIp, minSeverity, eventId, text, since, until ?? DateTimeOffset.UtcNow, 8, ct, ids).ConfigureAwait(false);
        return h is { } x ? new HistogramDto(x.From, x.BucketSeconds, x.Counts, x.Counts.Sum()) : null;
    }
}

[ExtendObjectType(typeof(Mutation))]
public sealed class ConsoleMutations3
{
    /// <summary>"Got it": from now on, "since you last looked" counts from this moment.</summary>
    [Authorize]
    public DateTimeOffset MarkSeen([Service] ConsoleStore store, [Service] IHttpContextAccessor http) => store.MarkSeen(Actor.From(http));

    [Authorize]
    public bool SaveSearch([Service] ConsoleStore store, [Service] IHttpContextAccessor http, string name, string filters)
    {
        if (store.SaveSearch(Actor.From(http), name, filters) is { } why)
        {
            throw new GraphQLException(char.ToUpperInvariant(why[0]) + why[1..] + ".");
        }
        return true;
    }

    [Authorize]
    public bool DeleteSavedSearch([Service] ConsoleStore store, [Service] IHttpContextAccessor http, string name) =>
        store.DeleteSearch(Actor.From(http), name);

    /// <summary>What a sender is: its group, owner, location and a note. Recorded in the system log.</summary>
    [Authorize(Scopes.HostsWrite)]
    public bool SetSenderInfo([Service] ConsoleStore store, [Service] SystemEventWriter sys, [Service] IHttpContextAccessor http,
        string address, string? group, string? owner, string? location, string? note)
    {
        if (!System.Net.IPAddress.TryParse(address, out var ip))
        {
            throw new GraphQLException("That is not an address.");
        }
        store.SetSender(ip.ToString(), group, owner, location, note);
        sys.Write("hosts", "info_set", Actor.From(http), 6, ip.ToString(), new { group, owner, location });
        return true;
    }

    [Authorize(Scopes.ReportsSign)]
    public bool SaveReviewProgress([Service] ConsoleStore store, [Service] IHttpContextAccessor http, DateOnly periodStart, string state)
    {
        if (store.SaveReview(periodStart.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), Actor.From(http), state) is { } why)
        {
            throw new GraphQLException(char.ToUpperInvariant(why[0]) + why[1..] + ".");
        }
        return true;
    }

    /// <summary>
    /// Undo: reopens alerts this user acknowledged in the last 10 minutes. Recorded in the audit log and the
    /// system log, like the acknowledgement itself.
    /// </summary>
    [Authorize(Scopes.AlertsWrite)]
    public async Task<int> UnacknowledgeAlerts([Service] ApiConnection db, [Service] IHttpContextAccessor http, [Service] SystemEventWriter sys,
        IReadOnlyList<long> ids, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(ids);
        var by = Actor.From(http);
        var list = ids.Where(i => i > 0).Distinct().Take(500).ToArray();
        if (list.Length == 0)
        {
            return 0;
        }
        await using var c = new NpgsqlConnection(db.ConnectionString);
        await c.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(
            "UPDATE syslog.alerts SET acknowledged_at = NULL, acknowledged_by = NULL, ack_note = NULL, updated_at = now() " +
            "WHERE id = ANY(@ids) AND acknowledged_by = @b AND acknowledged_at > now() - interval '10 minutes'", c);
        cmd.Parameters.AddWithValue("ids", list);
        cmd.Parameters.AddWithValue("b", by);
        var n = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        if (n > 0)
        {
            await using var audit = new NpgsqlCommand("INSERT INTO syslog.audit_log (event_type, detail) VALUES ('alert_reopened', @d)", c);
            audit.Parameters.AddWithValue("d", $"{n} alert(s) reopened by {by} (acknowledgement undone): {string.Join(", ", list.Take(50))}");
            await audit.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            sys.Write("alert", "reopened", by, 5, string.Join(",", list.Take(20)), new { count = n });
        }
        return n;
    }
}
