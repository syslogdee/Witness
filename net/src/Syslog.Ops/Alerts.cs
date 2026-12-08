using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using Npgsql;
using Syslog.Reports;

namespace Syslog.Ops;

/// <summary>Real-time alert settings (appsettings.json "Alerts").</summary>
public sealed class AlertSettings
{
    public bool Enabled { get; set; } = true;
    /// <summary>How often new messages are checked.</summary>
    public int PollSeconds { get; set; } = 10;
    /// <summary>Lowest severity that is e-mailed: high, medium, low or none.</summary>
    public string EmailMinimum { get; set; } = "high";
    /// <summary>Lowest severity shown by Witness Notifier: high, medium, low or none.</summary>
    public string NotifyMinimum { get; set; } = "medium";
    /// <summary>A repeat of the same incident (rule, system, account) within this many minutes updates the alert instead of raising a new one.</summary>
    public int DedupMinutes { get; set; } = 60;
    /// <summary>At most this many alert e-mails an hour; beyond it they are gathered into a digest.</summary>
    public int MaxEmailsPerHour { get; set; } = 30;
    public int DigestMinutes { get; set; } = 15;
    /// <summary>After a long stop, alerting resumes this far back (the reports cover the rest).</summary>
    public int StartBackMinutes { get; set; } = 10;
    /// <summary>The file Witness Notifier reads; empty = alerts.json beside status.json.</summary>
    public string File { get; set; } = "";

    public static int Rank(string severity) => severity switch { "high" => 3, "medium" => 2, "low" => 1, _ => 0 };
}

/// <summary>An alert as stored and shown.</summary>
public sealed record AlertInfo(long Id, DateTimeOffset RaisedAt, string RuleId, string Title, string Severity, string? Host, string? Account,
                               string? Source, DateTimeOffset FirstAt, DateTimeOffset LastAt, long Count, string Detail, string? Example,
                               string Nist, DateTimeOffset? AcknowledgedAt, string? AcknowledgedBy)
{
    public string Who => string.Join(" ", new[]
    {
        Account is { Length: > 0 } a ? a : null,
        Host is { Length: > 0 } h ? (Account is { Length: > 0 } ? "on " : "") + h : null,
        Source is { Length: > 0 } s && s != Host ? "from " + s : null,
    }.Where(x => x is not null));

    public string Headline => Who.Length > 0 ? $"{Title}: {Who}" : Title;
}

/// <summary>
/// Evaluates the watchlist on every new message, a few seconds after it is stored, and raises an
/// alert per incident: always-rules at once, after-hours rules outside business hours, threshold
/// rules when the count within the window is reached (then the same alert is updated while the
/// burst lasts), and correlations when their pattern completes. Reads the database only:
/// collection is not touched. Baseline and silence rules stay in the reports.
/// </summary>
public sealed class AlertEngine
{
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };
    private readonly string _cs;
    private readonly AlertSettings _s;
    private readonly Watchlist _w;
    private readonly RuleMatcher _matcher;
    private readonly HostNames _names;
    private readonly string _statePath;
    private readonly TimeSpan _keep;
    private readonly Dictionary<string, List<Hit>> _recent = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Open> _open = new(StringComparer.Ordinal);

    private sealed class Open
    {
        public long Id { get; set; }
        public DateTimeOffset LastAt { get; set; }
        public long Count { get; set; }
    }

    public sealed class State
    {
        public DateTime CursorAt { get; set; }
        public long CursorId { get; set; }
        public DateTime LastOk { get; set; }
    }

    /// <summary>Alerts raised by the last <see cref="TickAsync"/> (new ones only, not updates).</summary>
    public List<AlertInfo> Raised { get; } = [];

    public AlertEngine(string connectionString, AlertSettings settings, Watchlist watchlist, HostNames names, string statePath)
    {
        ArgumentNullException.ThrowIfNull(watchlist);
        _cs = connectionString;
        _s = settings;
        _w = watchlist;
        _matcher = new RuleMatcher(watchlist);
        _names = names;
        _statePath = statePath;
        var longest = watchlist.Enabled.Where(r => r.Threshold is not null).Select(r => r.Threshold!.WindowMinutes)
            .Concat(watchlist.Correlations.Where(c => c.Enabled).Select(c => c.WithinMinutes)).DefaultIfEmpty(60).Max();
        _keep = TimeSpan.FromMinutes(Math.Max(longest, 30) + 5);
    }

    public State LoadState()
    {
        try
        {
            if (System.IO.File.Exists(_statePath))
            {
                return JsonSerializer.Deserialize<State>(System.IO.File.ReadAllText(_statePath)) ?? new State();
            }
        }
        catch (Exception e) when (e is IOException or JsonException)
        {
            // start from StartBackMinutes ago
        }
        return new State();
    }

    private void SaveState(State st)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_statePath))!);
        var tmp = _statePath + ".tmp";
        System.IO.File.WriteAllText(tmp, JsonSerializer.Serialize(st, Indented));
        System.IO.File.Move(tmp, _statePath, overwrite: true);
    }

    /// <summary>Checks the messages stored since the last call. Returns how many were checked.</summary>
    public async Task<long> TickAsync(CancellationToken ct)
    {
        Raised.Clear();
        var st = LoadState();
        var now = DateTime.UtcNow;
        var earliest = now.AddMinutes(-Math.Max(1, _s.StartBackMinutes));
        if (st.CursorAt < now.AddHours(-6))
        {
            st.CursorAt = earliest;      // first start, or a long stop: the reports cover the gap
            st.CursorId = 0;
        }
        await using var c = new NpgsqlConnection(_cs);
        await c.OpenAsync(ct).ConfigureAwait(false);
        long n = 0;
        await using (var cmd = new NpgsqlCommand(
            $"SELECT {RuleMatcher.Columns} FROM syslog.messages WHERE received_at >= @f AND received_at < @t AND (received_at, id) > (@f, @i) " +
            "ORDER BY received_at, id LIMIT 50000", c))
        {
            cmd.Parameters.AddWithValue("f", DateTime.SpecifyKind(st.CursorAt, DateTimeKind.Utc));
            cmd.Parameters.AddWithValue("t", now.AddSeconds(-5));
            cmd.Parameters.AddWithValue("i", st.CursorId);
            cmd.CommandTimeout = 120;
            var rows = new List<MessageRow>();
            await using (var rd = await cmd.ExecuteReaderAsync(System.Data.CommandBehavior.SequentialAccess, ct).ConfigureAwait(false))
            {
                while (await rd.ReadAsync(ct).ConfigureAwait(false))
                {
                    rows.Add(RuleMatcher.Read(rd, _names));
                }
            }
            foreach (var m in rows)
            {
                foreach (var (rule, text) in _matcher.Match(m))
                {
                    await OnHitAsync(c, rule, RuleMatcher.ToHit(m, rule, text, 400), ct).ConfigureAwait(false);
                }
                st.CursorAt = m.At.UtcDateTime;
                st.CursorId = m.Id;
                n++;
            }
        }
        Prune(DateTimeOffset.UtcNow);
        st.LastOk = DateTime.UtcNow;
        SaveState(st);
        return n;
    }

    private async Task OnHitAsync(NpgsqlConnection c, WatchRule r, Hit h, CancellationToken ct)
    {
        if (r.Flag is "baseline" or "silence")
        {
            return;
        }
        (_recent.TryGetValue(r.Id, out var list) ? list : _recent[r.Id] = []).Add(h);
        if (list is { Count: > 300_000 })
        {
            list.RemoveRange(0, 100_000);
        }
        if (!_w.Excludes(r, h.User))
        {
            switch (r.Flag)
            {
                case "always":
                    await RaiseAsync(c, r, $"{h.Host}|{h.User}".ToUpperInvariant(), h, h.At, 1, "once", ct).ConfigureAwait(false);
                    break;
                case "after_hours":
                    if (!_w.IsBusinessHours(TimeZoneInfo.ConvertTime(h.At, TimeZoneInfo.Local).DateTime))
                    {
                        await RaiseAsync(c, r, $"{h.Host}|{h.User}".ToUpperInvariant(), h, h.At, 1, "outside business hours", ct).ConfigureAwait(false);
                    }
                    break;
                case "threshold":
                    var t = r.Threshold!;
                    var key = Analyzer.Key(h, t.GroupBy);
                    if (key.Length > 0)
                    {
                        var window = TimeSpan.FromMinutes(t.WindowMinutes);
                        var inWindow = _recent[r.Id].Where(x => !_w.Excludes(r, x.User) && h.At - x.At <= window && x.At <= h.At && Analyzer.Key(x, t.GroupBy) == key).ToList();
                        if (inWindow.Count >= t.Count)
                        {
                            await RaiseAsync(c, r, key, inWindow[0], h.At, inWindow.Count,
                                $"{inWindow.Count} within {Analyzer.Span(h.At - inWindow[0].At)} (limit {t.Count} in {t.WindowMinutes} min)", ct, window).ConfigureAwait(false);
                        }
                    }
                    break;
            }
        }
        foreach (var corr in _w.Correlations.Where(x => x.Enabled))
        {
            await CorrelateAsync(c, corr, r, h, ct).ConfigureAwait(false);
        }
    }

    private async Task CorrelateAsync(NpgsqlConnection c, Correlation corr, WatchRule r, Hit h, CancellationToken ct)
    {
        var window = TimeSpan.FromMinutes(corr.WithinMinutes);
        var key = Analyzer.Key(h, corr.Same);
        if (key.Length == 0 || _w.IsIgnoredAccount(h.User))
        {
            return;
        }
        List<Hit> FirstHits() => corr.First.SelectMany(id => _recent.TryGetValue(id, out var l) ? l : [])
            .Where(x => x.At <= h.At && h.At - x.At <= window && !_w.IsIgnoredAccount(x.User) && Analyzer.Key(x, corr.Same) == key)
            .DistinctBy(x => x.Id).OrderBy(x => x.At).ToList();
        var rule = corr.AsRule();
        if (corr.Kind == "sequence")
        {
            var isThen = corr.Then.Contains(r.Id)
                         || (corr.Then.Contains("*high") && r.Severity == "high" && r.Flag is not ("context" or "correlation") && !corr.First.Contains(r.Id));
            if (!isThen)
            {
                return;
            }
            var before = FirstHits().Where(x => x.Id != h.Id).ToList();
            if (before.Count >= corr.FirstCount)
            {
                await RaiseAsync(c, rule, key, before[0], h.At, before.Count + 1,
                    $"{before.Count} x {Title(corr.First, before)}, then {r.Title.ToLowerInvariant()} at {Html.Local(h.At)}", ct, window, h).ConfigureAwait(false);
            }
        }
        else if (corr.First.Contains(r.Id))
        {
            var span = FirstHits();
            var values = span.Select(x => Analyzer.Key(x, [corr.Distinct!])).Where(v => v.Length > 0).Distinct(StringComparer.Ordinal).ToList();
            if (values.Count >= corr.DistinctCount)
            {
                var noun = corr.Distinct == "user" ? "accounts" : corr.Distinct == "host" ? "systems" : "addresses";
                await RaiseAsync(c, rule, key, span[0] with { User = null }, h.At, span.Count,
                    $"{values.Count} different {noun} in {Analyzer.Span(h.At - span[0].At)}: {string.Join(", ", values.Take(8).Select(v => v.ToLowerInvariant()))}",
                    ct, window, h with { User = null }).ConfigureAwait(false);
            }
        }
    }

    private string Title(string[] ids, List<Hit> hits)
    {
        var titles = ids.Where(id => _recent.TryGetValue(id, out var l) && hits.Any(x => l.Contains(x)))
                        .Select(id => _w.Rules.First(r => r.Id == id).Title.ToLowerInvariant()).Distinct().Take(2).ToList();
        return titles.Count == 0 ? "event" : string.Join(" / ", titles);
    }

    /// <summary>
    /// Raises a new alert, or updates the open one for the same rule and key: while hits keep coming
    /// within the dedup window (or, for a burst, within its rule window) it is the same incident.
    /// </summary>
    private async Task RaiseAsync(NpgsqlConnection c, WatchRule r, string key, Hit first, DateTimeOffset last, long count, string detail,
                                  CancellationToken ct, TimeSpan? window = null, Hit? latest = null)
    {
        var id = r.Id + "|" + key;
        var dedup = TimeSpan.FromMinutes(Math.Max(1, _s.DedupMinutes));
        if (window is { } w && w > dedup)
        {
            dedup = w;
        }
        var shown = latest ?? first;
        if (_open.TryGetValue(id, out var o) && last - o.LastAt <= dedup)
        {
            o.Count = r.Flag is "always" or "after_hours" or "threshold" ? o.Count + 1 : Math.Max(o.Count, count);
            o.LastAt = last;
            detail = r.Flag switch
            {
                "always" or "after_hours" => $"{o.Count} times",
                "threshold" => $"{o.Count} in this run so far (limit {r.Threshold!.Count} in {r.Threshold.WindowMinutes} min)",
                _ => detail,
            };
            await using var up = new NpgsqlCommand(
                "UPDATE syslog.alerts SET last_at = @l, count = @n, detail = @d, updated_at = now() WHERE id = @i", c);
            up.Parameters.AddWithValue("l", last.UtcDateTime);
            up.Parameters.AddWithValue("n", o.Count);
            up.Parameters.AddWithValue("d", detail);
            up.Parameters.AddWithValue("i", o.Id);
            await up.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            return;
        }
        await using var ins = new NpgsqlCommand("""
            INSERT INTO syslog.alerts (rule_id, title, severity, host, account, source, first_at, last_at, count, detail, example, nist, first_message_id)
            VALUES (@r, @t, @s, @h, @a, @src, @f, @l, @n, @d, @x, @nist, @m)
            RETURNING id, raised_at
            """, c);
        ins.Parameters.AddWithValue("r", r.Id);
        ins.Parameters.AddWithValue("t", r.Title);
        ins.Parameters.AddWithValue("s", r.Severity);
        ins.Parameters.AddWithValue("h", (object?)shown.Host ?? DBNull.Value);
        ins.Parameters.AddWithValue("a", (object?)(shown.User ?? first.User) ?? DBNull.Value);
        ins.Parameters.AddWithValue("src", (object?)(shown.Ip ?? first.Ip) ?? DBNull.Value);
        ins.Parameters.AddWithValue("f", first.At.UtcDateTime);
        ins.Parameters.AddWithValue("l", last.UtcDateTime);
        ins.Parameters.AddWithValue("n", count);
        ins.Parameters.AddWithValue("d", detail);
        ins.Parameters.AddWithValue("x", (object?)shown.Excerpt ?? DBNull.Value);
        ins.Parameters.AddWithValue("nist", string.Join(", ", r.Nist));
        ins.Parameters.AddWithValue("m", first.Id);
        await using var rd = await ins.ExecuteReaderAsync(ct).ConfigureAwait(false);
        await rd.ReadAsync(ct).ConfigureAwait(false);
        var newId = rd.GetInt64(0);
        var raisedAt = new DateTimeOffset(rd.GetDateTime(1), TimeSpan.Zero);
        _open[id] = new Open { Id = newId, LastAt = last, Count = count };
        Raised.Add(new AlertInfo(newId, raisedAt, r.Id, r.Title, r.Severity, shown.Host, shown.User ?? first.User, shown.Ip ?? first.Ip,
                                 first.At, last, count, detail, shown.Excerpt, string.Join(", ", r.Nist), null, null));
    }

    private void Prune(DateTimeOffset now)
    {
        foreach (var l in _recent.Values)
        {
            l.RemoveAll(x => now - x.At > _keep);
        }
        foreach (var k in _open.Where(kv => now - kv.Value.LastAt > _keep + TimeSpan.FromMinutes(_s.DedupMinutes)).Select(kv => kv.Key).ToList())
        {
            _open.Remove(k);
        }
    }

    // ── reading, acknowledging, the notifier file ───────────────────────

    public static async Task<List<AlertInfo>> RecentAsync(string cs, int limit, bool openOnly, CancellationToken ct)
    {
        await using var c = new NpgsqlConnection(cs);
        await c.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(
            "SELECT id, raised_at, rule_id, title, severity, host, account, source, first_at, last_at, count, detail, example, nist, acknowledged_at, acknowledged_by " +
            $"FROM syslog.alerts {(openOnly ? "WHERE acknowledged_at IS NULL" : "")} ORDER BY id DESC LIMIT @n", c);
        cmd.Parameters.AddWithValue("n", limit);
        var list = new List<AlertInfo>();
        await using var rd = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await rd.ReadAsync(ct).ConfigureAwait(false))
        {
            DateTimeOffset T(int i) => new(rd.GetDateTime(i), TimeSpan.Zero);
            string? S(int i) => rd.IsDBNull(i) ? null : rd.GetString(i);
            list.Add(new AlertInfo(rd.GetInt64(0), T(1), rd.GetString(2), rd.GetString(3), rd.GetString(4), S(5), S(6), S(7), T(8), T(9),
                                   rd.GetInt64(10), rd.GetString(11), S(12), rd.GetString(13), rd.IsDBNull(14) ? null : T(14), S(15)));
        }
        return list;
    }

    /// <summary>Acknowledges one alert (or every open one with id 0). Returns how many.</summary>
    public static async Task<int> AcknowledgeAsync(string cs, long id, string by, string note, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(by);
        await using var c = new NpgsqlConnection(cs);
        await c.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(
            "UPDATE syslog.alerts SET acknowledged_at = now(), acknowledged_by = @b, ack_note = @n, updated_at = now() " +
            $"WHERE acknowledged_at IS NULL {(id > 0 ? "AND id = @i" : "")}", c);
        cmd.Parameters.AddWithValue("b", by.Trim());
        cmd.Parameters.AddWithValue("n", note ?? "");
        cmd.Parameters.AddWithValue("i", id);
        var n = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        if (n > 0)
        {
            await using var audit = new NpgsqlCommand("INSERT INTO syslog.audit_log (event_type, detail) VALUES ('alert_acknowledged', @d)", c);
            audit.Parameters.AddWithValue("d", $"{(id > 0 ? $"alert {id}" : $"{n} open alert(s)")} acknowledged by {by.Trim()}{(string.IsNullOrWhiteSpace(note) ? "" : ": " + note)}");
            await audit.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        return n;
    }

    /// <summary>Writes the file Witness Notifier reads: the newest alerts, newest first.</summary>
    public static void WriteNotifierFile(string path, IEnumerable<AlertInfo> alerts, string minimum)
    {
        ArgumentNullException.ThrowIfNull(path);
        var min = AlertSettings.Rank(minimum);
        var doc = new
        {
            written = DateTimeOffset.UtcNow,
            alerts = alerts.Where(a => AlertSettings.Rank(a.Severity) >= min).Take(200).Select(a => new
            {
                id = a.Id, raised = a.RaisedAt, severity = a.Severity, title = a.Title, headline = a.Headline, host = a.Host, account = a.Account,
                source = a.Source, first = a.FirstAt, last = a.LastAt, count = a.Count, detail = a.Detail, nist = a.Nist,
                acknowledged = a.AcknowledgedAt is not null,
            }),
        };
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var tmp = path + ".tmp";
        System.IO.File.WriteAllText(tmp, JsonSerializer.Serialize(doc, Indented));
        System.IO.File.Move(tmp, path, overwrite: true);
    }

    // ── e-mail ───────────────────────────────────────────────────────────

    public static (string Subject, string Html, string Text) Email(AlertInfo a, string machine)
    {
        ArgumentNullException.ThrowIfNull(a);
        var subject = $"[ALERT {a.Severity}] Witness: {a.Headline}";
        if (subject.Length > 150)
        {
            subject = subject[..147] + "...";
        }
        var rows = new (string, string?)[]
        {
            ("What", a.Title), ("Detail", a.Detail), ("System", a.Host), ("Account", a.Account), ("Source", a.Source),
            ("When (local)", Html.Local(a.FirstAt) == Html.Local(a.LastAt) ? Html.Local(a.FirstAt) : $"{Html.Local(a.FirstAt)} to {Html.Local(a.LastAt)}"),
            ("Severity", a.Severity), ("NIST SP 800-53", a.Nist), ("Alert", $"#{a.Id}, raised {Html.Local(a.RaisedAt)} on {machine}"),
        };
        var h = new StringBuilder("<table style=\"border-collapse:collapse;font:14px Segoe UI,Arial,sans-serif\">");
        var t = new StringBuilder();
        foreach (var (k, v) in rows.Where(r => !string.IsNullOrWhiteSpace(r.Item2)))
        {
            h.Append("<tr><th style=\"text-align:left;padding:4px 10px;background:#f6f8fa;border:1px solid #d0d7de\">").Append(WebUtility.HtmlEncode(k))
             .Append("</th><td style=\"padding:4px 10px;border:1px solid #d0d7de\">").Append(WebUtility.HtmlEncode(v)).Append("</td></tr>");
            t.Append(k).Append(": ").Append(v).Append('\n');
        }
        h.Append("</table>");
        if (!string.IsNullOrWhiteSpace(a.Example))
        {
            h.Append("<p style=\"font:12px Consolas,monospace;color:#59636e\">").Append(WebUtility.HtmlEncode(a.Example)).Append("</p>");
            t.Append('\n').Append(a.Example).Append('\n');
        }
        h.Append("<p style=\"font:12px Segoe UI,Arial,sans-serif;color:#59636e\">Repeats of this incident update the alert without another e-mail. " +
                 "It will be in the next daily report. Acknowledge: SyslogServer.exe alerts ack ")
         .Append(CultureInfo.InvariantCulture, $"{a.Id}").Append(" --by \"Name\"</p>");
        return (subject, h.ToString(), t.ToString());
    }

    public static (string Subject, string Html, string Text) Digest(IReadOnlyList<AlertInfo> alerts, int perHour)
    {
        ArgumentNullException.ThrowIfNull(alerts);
        var high = alerts.Count(a => a.Severity == "high");
        var subject = $"[ALERT digest] Witness: {alerts.Count} more alert(s){(high > 0 ? $", {high} high" : "")}";
        var h = new StringBuilder($"<p>More than {perHour} alerts in the last hour, so these are gathered here:</p><ul>");
        var t = new StringBuilder();
        foreach (var a in alerts)
        {
            var line = $"#{a.Id} {Html.Local(a.RaisedAt)} [{a.Severity}] {a.Headline} - {a.Detail}";
            h.Append("<li>").Append(WebUtility.HtmlEncode(line)).Append("</li>");
            t.Append(line).Append('\n');
        }
        h.Append("</ul>");
        return (subject, h.ToString(), t.ToString());
    }
}
