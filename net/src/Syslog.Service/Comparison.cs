using System.Globalization;
using System.Net;
using System.Text;
using Npgsql;
using Syslog.Core;

namespace Syslog.Service;

/// <summary>
/// The daily old-versus-new comparison (the 30-day cutover gate) and the parser replay.
/// Both read the old server's database read-only; reports go under Compare:Directory.
/// </summary>
public static class Comparison
{
    private static readonly HashSet<string> Ignore = new(StringComparer.Ordinal) { "127.0.0.1", "::1", "" };
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    // ── compare ──────────────────────────────────────────────────────────

    /// <summary>compare [YYYY-MM-DD | N]: yesterday, one day, or each of the last N days.</summary>
    public static async Task<int> CompareAsync(Settings s, string? arg)
    {
        ArgumentNullException.ThrowIfNull(s);
        var today = DateOnly.FromDateTime(DateTime.Now);
        List<DateOnly> days = arg switch
        {
            null or "" => [today.AddDays(-1)],
            _ when int.TryParse(arg, NumberStyles.None, Inv, out var n) && n is > 0 and < 400 =>
                Enumerable.Range(1, n).Select(i => today.AddDays(-i)).Reverse().ToList(),
            _ => [DateOnly.ParseExact(arg, "yyyy-MM-dd", Inv)],
        };
        var reports = Path.Combine(s.Compare.Directory, "reports");
        Directory.CreateDirectory(reports);
        using var old = new OldServer(s.Compare.OldDatabase);
        await using var db = new NpgsqlConnection(s.Database.ConnectionString);
        await db.OpenAsync().ConfigureAwait(false);
        var worst = 0;
        foreach (var day in days)
        {
            var verdict = await CompareDayAsync(old, db, day, reports, s.Compare).ConfigureAwait(false);
            worst = Math.Max(worst, verdict == "DIFFERENCES" ? 1 : 0);
        }
        return worst;
    }

    private sealed class Sender
    {
        public string Host { get; set; } = "";
        public Dictionary<string, long> Old { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, long> New { get; } = new(StringComparer.Ordinal);
    }

    private static long Tolerance(long old) => Math.Max(2, (long)Math.Round(old * 0.001));

    /// <summary>
    /// The condition (on syslog.messages) for "the old server is sent this message too". The old server's
    /// Windows forwarder sends only some event logs and drops some event numbers; this server may be
    /// sent more, and what only it receives must not be counted as if the old server could have had it.
    /// Applies to Windows events in the tab layout, where the log name is the third field.
    /// </summary>
    internal const string SharedSql =
        "(@all OR event_id IS NULL OR left(message, 14) <> E'MSWinEventLog\\t' " +
        "OR (lower(split_part(message, E'\\t', 3)) = ANY(@logs) AND NOT (event_id = ANY(@dropped))))";

    private static async Task<string> CompareDayAsync(OldServer old, NpgsqlConnection db, DateOnly day, string outDir, CompareSettings compare)
    {
        var dayText = day.ToString("yyyy-MM-dd", Inv);
        Console.WriteLine($"Comparing {dayText}...");
        var lo = TimeZoneInfo.ConvertTimeToUtc(day.ToDateTime(TimeOnly.MinValue), TimeZoneInfo.Local);
        var hi = TimeZoneInfo.ConvertTimeToUtc(day.AddDays(1).ToDateTime(TimeOnly.MinValue), TimeZoneInfo.Local);
        var complete = string.CompareOrdinal(old.Newest()[..Math.Min(10, old.Newest().Length)], dayText) > 0;

        var senders = new Dictionary<string, Sender>(StringComparer.Ordinal);
        Sender S(string ip) => senders.TryGetValue(ip, out var x) ? x : senders[ip] = new Sender();
        foreach (var (hr, ip, host, n) in old.CountsForDay(day))
        {
            if (Ignore.Contains(ip))
            {
                continue;
            }
            var e = S(ip);
            e.Host = e.Host.Length > 0 ? e.Host : host;
            e.Old[hr] = e.Old.GetValueOrDefault(hr) + n;
        }
        long notShared = 0;
        await using (var cmd = new NpgsqlCommand(
            "SELECT to_char(date_trunc('hour', received_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD\"T\"HH24'), host(source_ip), min(hostname), " +
            $"count(*) FILTER (WHERE {SharedSql}), count(*) FILTER (WHERE NOT {SharedSql}) " +
            "FROM syslog.messages WHERE received_at >= @lo AND received_at < @hi GROUP BY 1, 2", db))
        {
            cmd.Parameters.AddWithValue("lo", lo);
            cmd.Parameters.AddWithValue("hi", hi);
            cmd.Parameters.AddWithValue("all", compare.OldWindowsLogs.Length == 0);
            cmd.Parameters.AddWithValue("logs", compare.OldWindowsLogs.Select(l => l.ToLowerInvariant()).ToArray());
            cmd.Parameters.AddWithValue("dropped", compare.OldWindowsDroppedEvents);
            cmd.CommandTimeout = 1800;
            await using var rd = await cmd.ExecuteReaderAsync().ConfigureAwait(false);
            while (await rd.ReadAsync().ConfigureAwait(false))
            {
                var ip = rd.IsDBNull(1) ? "" : rd.GetString(1);
                if (Ignore.Contains(ip))
                {
                    continue;
                }
                notShared += rd.GetInt64(4);
                if (rd.GetInt64(3) == 0)
                {
                    continue;           // only messages the old server is not sent: nothing to compare
                }
                var e = S(ip);
                e.Host = e.Host.Length > 0 ? e.Host : (rd.IsDBNull(2) ? "" : rd.GetString(2));
                e.New[rd.GetString(0)] = e.New.GetValueOrDefault(rd.GetString(0)) + rd.GetInt64(3);
            }
        }

        var results = new List<(string Ip, string Host, long Old, long New, long OldAll, bool Partial, string Verdict, List<(string H, long O, long N)> Bad)>();
        foreach (var (ip, e) in senders.OrderBy(kv => kv.Value.Host.Length > 0 ? kv.Value.Host : kv.Key, StringComparer.OrdinalIgnoreCase))
        {
            DateTime? first = null;
            if (IPAddress.TryParse(ip, out var addr))
            {
                await using var cmd = new NpgsqlCommand("SELECT min(received_at) FROM syslog.messages WHERE source_ip = @ip", db);
                cmd.Parameters.AddWithValue("ip", addr);
                var r = await cmd.ExecuteScalarAsync().ConfigureAwait(false);
                first = r is DateTime d ? d : null;
            }
            var startHour = first?.ToUniversalTime().ToString("yyyy-MM-dd'T'HH", Inv);
            var hours = e.Old.Keys.Union(e.New.Keys).Order(StringComparer.Ordinal).ToList();
            var counted = startHour is null ? [] : hours.Where(h => string.CompareOrdinal(h, startHour) >= 0).ToList();
            long o = counted.Sum(h => e.Old.GetValueOrDefault(h)), n = counted.Sum(h => e.New.GetValueOrDefault(h));
            var verdict = first is null ? "NOT SENDING TO NEW"
                : o == 0 && n > 0 ? "NEW ONLY"
                : Math.Abs(n - o) <= Tolerance(o) ? "MATCH"
                : n < o ? "MISSING ON NEW" : "EXTRA ON NEW";
            var bad = counted.Select(h => (h, e.Old.GetValueOrDefault(h), e.New.GetValueOrDefault(h)))
                             .Where(x => Math.Abs(x.Item3 - x.Item2) > Math.Max(5, (long)Math.Round(x.Item2 * 0.01))).ToList();
            results.Add((ip, e.Host, o, n, e.Old.Values.Sum(), startHour is not null && counted.Count != hours.Count, verdict, bad));
        }

        var stem = Path.Combine(outDir, $"compare_{dayText}");
        var csv = new StringBuilder("source_ip,hostname,old,new,difference,verdict,partial_day\n");
        foreach (var r in results)
        {
            csv.Append(string.Create(Inv, $"{r.Ip},{Csv(r.Host)},{r.Old},{r.New},{r.New - r.Old},{r.Verdict},{(r.Partial ? "yes" : "")}\n"));
        }
        await File.WriteAllTextAsync(stem + ".csv", csv.ToString()).ConfigureAwait(false);

        var problems = results.Where(r => r.Verdict is "MISSING ON NEW" or "NOT SENDING TO NEW").ToList();
        var notes = results.Where(r => r.Verdict is "EXTRA ON NEW" or "NEW ONLY").ToList();
        long oldT = results.Sum(r => r.Old), newT = results.Sum(r => r.New);
        var overall = !complete ? "PARTIAL DAY" : problems.Count > 0 ? "DIFFERENCES" : "MATCH";
        var t = new StringBuilder();
        t.AppendLine(Inv, $"Old versus new, {dayText} (local day)    verdict: {overall}");
        t.AppendLine(Inv, $"Old server: {oldT:N0}   New server: {newT:N0}   Difference: {newT - oldT:+#,0;-#,0;0}");
        t.AppendLine(Inv, $"Senders: {results.Count}  match {results.Count(r => r.Verdict == "MATCH")}, " +
                          $"missing on new {results.Count(r => r.Verdict == "MISSING ON NEW")}, " +
                          $"extra on new {results.Count(r => r.Verdict == "EXTRA ON NEW")}, " +
                          $"new only {results.Count(r => r.Verdict == "NEW ONLY")}, " +
                          $"not sending to new {results.Count(r => r.Verdict == "NOT SENDING TO NEW")}");
        if (notShared > 0)
        {
            t.AppendLine(string.Create(Inv, $"Left out of the comparison: {notShared:N0} Windows events from logs or event numbers the old server is not sent ") +
                         "(Compare:OldWindowsLogs and Compare:OldWindowsDroppedEvents in appsettings.json).");
        }
        if (!complete)
        {
            t.AppendLine("The old server has not finished this day yet; run compare again tomorrow.");
        }
        if (hi - lo != TimeSpan.FromHours(24))
        {
            t.AppendLine("Clocks changed this day. The old server stores local time without the offset, so its hour around " +
                         "the change can be off by one; hour-level differences there are expected, day totals are not affected.");
        }
        t.AppendLine();
        t.AppendLine(Inv, $"{"VERDICT",-20}{"SENDER",-34}{"OLD",12}{"NEW",12}{"DIFF",10}");
        foreach (var r in results.OrderBy(r => r.Verdict == "MATCH").ThenBy(r => r.Host, StringComparer.OrdinalIgnoreCase))
        {
            var name = r.Host.Length > 0 && r.Host != r.Ip ? $"{r.Host} ({r.Ip})" : r.Ip;
            var o = r.Verdict == "NOT SENDING TO NEW" ? r.OldAll : r.Old;
            t.AppendLine(string.Create(Inv, $"{r.Verdict,-20}{(name.Length > 33 ? name[..33] : name),-34}{o,12:N0}{r.New,12:N0}{r.New - o,10:+#,0;-#,0;0}")
                         + (r.Partial ? "  (part of day)" : ""));
        }
        foreach (var r in problems.Concat(notes).Where(r => r.Bad.Count > 0))
        {
            t.AppendLine();
            t.AppendLine(Inv, $"Hours that differ for {(r.Host.Length > 0 ? r.Host : r.Ip)} (UTC hour, old, new):");
            foreach (var (h, o, n) in r.Bad.Take(24))
            {
                t.AppendLine(Inv, $"    {h}:00   {o,10:N0} {n,10:N0}   {n - o:+#,0;-#,0;0}");
            }
        }
        t.AppendLine();
        t.AppendLine("MISSING ON NEW is the one to chase: the old server stored messages the new one did not.");
        t.AppendLine("EXTRA ON NEW usually means the old server dropped UDP messages; worth a look if large.");
        await File.WriteAllTextAsync(stem + ".txt", t.ToString()).ConfigureAwait(false);

        // history: one line per day, the evidence for cutover
        var hist = Path.Combine(outDir, "history.csv");
        var lines = File.Exists(hist) ? (await File.ReadAllLinesAsync(hist).ConfigureAwait(false)).Skip(1).Where(l => !l.StartsWith(dayText, StringComparison.Ordinal)).ToList() : [];
        lines.Add(string.Create(Inv, $"{dayText},{overall},{results.Count},{oldT},{newT},{newT - oldT},{problems.Count},{DateTime.Now:yyyy-MM-ddTHH:mm:ss}"));
        lines.Sort(StringComparer.Ordinal);
        await File.WriteAllLinesAsync(hist, ["day,verdict,senders,old_total,new_total,difference,senders_with_problems,compared_at", .. lines]).ConfigureAwait(false);
        var streak = 0;
        for (var i = lines.Count - 1; i >= 0 && lines[i].Split(',')[1] == "MATCH"; i--)
        {
            streak++;
        }
        Console.Write(t.ToString());
        Console.WriteLine(string.Create(Inv, $"Matching days in a row: {streak} of 30 needed for cutover.  Report: {stem}.txt\n"));
        return overall;
    }

    private static string Csv(string v) => v.Contains(',', StringComparison.Ordinal) || v.Contains('"', StringComparison.Ordinal)
        ? "\"" + v.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" : v;

    // ── replay ───────────────────────────────────────────────────────────

    private static readonly string[] ProblemCats = ["severity/facility differ", "event ID differs", "event ID missed", "host differs", "parser error"];
    private static readonly string[] NoteCats = ["old used DNS/alias name", "new found event ID", "no syslog header", "no PRI: RFC default"];

    /// <summary>replay [days] [--show-real]: real production messages through the new parser, compared with the old results.</summary>
    public static int Replay(Settings s, string[] args)
    {
        ArgumentNullException.ThrowIfNull(s);
        ArgumentNullException.ThrowIfNull(args);
        var showReal = args.Contains("--show-real", StringComparer.OrdinalIgnoreCase);
        var days = args.Select(a => int.TryParse(a, NumberStyles.None, Inv, out var d) ? d : 0).FirstOrDefault(d => d > 0, 3);
        using var old = new OldServer(s.Compare.OldDatabase);
        Console.WriteLine($"Reading a spread of messages from the last {days} days of the old server (read-only)...");
        var sample = old.Sample(days, (scanned, kept, senders) =>
            Console.Write(string.Create(Inv, $"\r{scanned:N0} read, {kept:N0} kept from {senders} senders   ")));
        Console.WriteLine();
        var red = showReal ? null : new Redactor(sample.Select(m => m.Hostname));
        string Mask(string? v) => v is null ? "" : red is null ? v : IPAddress.TryParse(v, out _) ? red.Ip(v) : red.Text(v);

        var perSender = new Dictionary<string, Dictionary<string, int>>(StringComparer.Ordinal);
        var examples = new Dictionary<(string, string), List<(string, string)>>();
        var total = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var m in sample)
        {
            var c = perSender.TryGetValue(m.Ip, out var x) ? x : perSender[m.Ip] = new(StringComparer.Ordinal);
            c["messages"] = c.GetValueOrDefault("messages") + 1;
            var found = new List<(string Cat, string Detail)>();
            SyslogRecord? r = null;
            try
            {
                r = SyslogParser.Parse(m.Raw, m.Ip.Length > 0 ? m.Ip : null, m.ReceivedAt);
            }
#pragma warning disable CA1031 // a parser error is exactly what this report exists to find
            catch (Exception e)
#pragma warning restore CA1031
            {
                found.Add(("parser error", $"{e.GetType().Name}: {e.Message}"));
            }
            if (r is not null)
            {
                var noPri = !System.Text.RegularExpressions.Regex.IsMatch(Encoding.UTF8.GetString(m.Raw), @"^\s*<\d{1,3}>");
                if (m.Facility is not null && (m.Facility, m.Severity) != (r.Facility, r.Severity))
                {
                    found.Add((noPri ? "no PRI: RFC default" : "severity/facility differ",
                               $"old {m.Facility}/{m.Severity}, new {r.Facility}/{r.Severity}"));
                }
                if (m.EventId is not null && r.EventId is null)
                {
                    found.Add(("event ID missed", $"old {m.EventId}, new none"));
                }
                else if (m.EventId is not null && r.EventId != m.EventId)
                {
                    found.Add(("event ID differs", $"old {m.EventId}, new {r.EventId}"));
                }
                else if (m.EventId is null && r.EventId is not null)
                {
                    found.Add(("new found event ID", $"new {r.EventId}"));
                }
                string oh = NormHost(m.Hostname), nh = NormHost(r.Hostname);
                if (oh.Length > 0 && oh != nh && oh != "unknown")
                {
                    found.Add(nh == NormHost(m.Ip) && !IPAddress.TryParse(oh, out _)
                        ? ("old used DNS/alias name", $"old {Mask(oh)}, new {Mask(nh)}")
                        : ("host differs", $"old {Mask(oh)}, new {Mask(nh)}"));
                }
                if (r.SourceTimestamp is null && r.AppName is null)
                {
                    found.Add(("no syslog header", ""));
                }
            }
            foreach (var (cat, detail) in found)
            {
                c[cat] = c.GetValueOrDefault(cat) + 1;
                total[cat] = total.GetValueOrDefault(cat) + 1;
                var key = (m.Ip, cat);
                var list = examples.TryGetValue(key, out var l) ? l : examples[key] = [];
                if (list.Count < 3)
                {
                    var text = Encoding.UTF8.GetString(m.Raw).Replace('\r', ' ').Replace('\n', ' ');
                    text = Mask(text);
                    list.Add((detail, text.Length > 400 ? text[..400] : text));
                }
            }
        }
        var hosts = sample.GroupBy(m => m.Ip).ToDictionary(g => g.Key, g => g.First().Hostname ?? "", StringComparer.Ordinal);
        var problems = ProblemCats.Sum(cat => total.GetValueOrDefault(cat));
        var o = new StringBuilder();
        o.AppendLine(Inv, $"Replay of {sample.Count:N0} production messages from {perSender.Count} senders, last {days} days");
        o.AppendLine(string.Create(Inv, $"Problems: {problems:N0}   ") + string.Join(", ", ProblemCats.Where(total.ContainsKey).Select(cat => string.Create(Inv, $"{cat} {total[cat]:N0}"))));
        o.AppendLine("Notes: " + (NoteCats.Any(total.ContainsKey) ? string.Join(", ", NoteCats.Where(total.ContainsKey).Select(cat => string.Create(Inv, $"{cat} {total[cat]:N0}"))) : "none"));
        o.AppendLine(showReal ? "Examples are NOT masked (--show-real): do not send this report outside your network."
                              : "Names, users and addresses in the examples are masked.");
        o.AppendLine();
        o.Append(string.Create(Inv, $"{"SENDER",-34}{"MSGS",7}  "));
        o.AppendLine(string.Join("  ", ProblemCats.Concat(NoteCats).Select(cat => (cat.Length > 14 ? cat[..14] : cat).PadLeft(14))));
        foreach (var (ip, c) in perSender.OrderByDescending(kv => ProblemCats.Sum(cat => kv.Value.GetValueOrDefault(cat))))
        {
            var name = $"{Mask(hosts.GetValueOrDefault(ip))} ({(ip.Length > 0 ? Mask(ip) : "no IP")})";
            o.Append(string.Create(Inv, $"{(name.Length > 33 ? name[..33] : name),-34}{c["messages"],7}  "));
            o.AppendLine(string.Join("  ", ProblemCats.Concat(NoteCats).Select(cat => c.GetValueOrDefault(cat).ToString(Inv).PadLeft(14))));
        }
        foreach (var ((ip, cat), list) in examples.OrderBy(kv => !ProblemCats.Contains(kv.Key.Item2)).ThenBy(kv => kv.Key.Item1, StringComparer.Ordinal))
        {
            o.AppendLine();
            o.AppendLine(Inv, $"[{(ProblemCats.Contains(cat) ? "PROBLEM" : "note")}] {cat}: {Mask(hosts.GetValueOrDefault(ip))} ({Mask(ip)})");
            foreach (var (detail, text) in list)
            {
                o.AppendLine("    " + (detail.Length > 0 ? detail : "-"));
                o.AppendLine("      " + text);
            }
        }
        Directory.CreateDirectory(s.Compare.Directory);
        var path = Path.Combine(s.Compare.Directory, $"replay_{DateTime.Now:yyyyMMdd_HHmm}.txt");
        File.WriteAllText(path, o.ToString());
        Console.Write(o.ToString());
        Console.WriteLine($"\nReport written to {path}");
        return problems > 0 ? 1 : 0;
    }

    /// <summary>The old server's rules: lower case, FQDN cut to its first label.</summary>
    private static string NormHost(string? h)
    {
        if (string.IsNullOrWhiteSpace(h))
        {
            return "";
        }
        h = h.Trim().ToLowerInvariant();
        if (h.Contains('.', StringComparison.Ordinal) && !IPAddress.TryParse(h, out _))
        {
            var parts = h.Split('.');
            if (parts.Length >= 3 || (parts.Length == 2 && parts[^1].Length > 3))
            {
                h = parts[0];
            }
        }
        return h;
    }
}
