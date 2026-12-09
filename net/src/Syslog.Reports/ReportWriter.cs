using System.Globalization;
using System.Text;
using static Syslog.Reports.Html;

namespace Syslog.Reports;

/// <summary>Integrity result of one day, as recorded by that day's report.</summary>
public sealed record DayIntegrity(DateOnly Day, long Batches, long Rows, int Problems, string Source);

/// <summary>One generated report: the HTML page plus its CSV files.</summary>
public sealed class ReportOutput
{
    public string Title { get; init; } = "";
    public string FileStem { get; init; } = "";
    public string Html { get; init; } = "";
    public Dictionary<string, string> Csv { get; } = new(StringComparer.Ordinal);
    public string Summary { get; init; } = "";
    public int High { get; init; }
    /// <summary>The weekly packet's logbook entry (empty for the daily report).</summary>
    public List<(string Label, string Value)> Logbook { get; init; } = [];
}

/// <summary>Builds the daily report and the weekly audit packet from an <see cref="Analysis"/>.</summary>
public static class ReportWriter
{
    private static readonly string[] SevNames = ["Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug"];
    private static readonly string[] FailedLoginRules = ["win-logon-failures-burst", "win-dc-auth-failures", "rhel-ssh-failures", "net-login-failed"];
    private static readonly string[] MalwareRules = ["rhel-aide", "rhel-av", "rhel-av-disabled", "win-defender-detection", "win-defender-disabled", "win-code-integrity", "win-code-integrity-log"];

    // ── daily ────────────────────────────────────────────────────────────

    public static ReportOutput Daily(DateOnly day, Analysis a, Watchlist w, string version)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(w);
        var dayText = day.ToString("yyyy-MM-dd", Inv);
        var findings = a.AllFindings.ToList();
        int high = findings.Count(f => f.Rule.Severity == "high"), med = findings.Count(f => f.Rule.Severity == "medium");
        var b = new StringBuilder();
        Head(b, $"Daily security report, {day.ToString("dddd MMMM d, yyyy", Inv)}",
             $"{N(a.Messages)} messages from {a.Senders.Count} senders. Generated {DateTime.Now.ToString("yyyy-MM-dd HH:mm", Inv)} by Witness {E(version)}.");

        b.Append("<h2>Summary</h2>");
        IntegrityBox(b, a.Batches, a.BatchRows, a.IntegrityProblems.Count, a.IntegrityProblems);
        CoverageBox(b, a);
        Status(b, high > 0 ? "bad" : med > 0 ? "warn" : "ok", "Watchlist",
               high + med == 0 ? "nothing at high or medium severity" : $"{high} high and {med} medium items need attention (below)");

        var items = Logbook_.Items(findings);
        Logbook_.ItemsTable(b, items, watchlist: w);
        Auth(b, a);
        b.Append("<h2>Needs attention</h2>");
        FindingsTables(b, findings.Where(f => f.Rule.Severity != "low").ToList(), "Nothing at high or medium severity today.");
        var lows = findings.Where(f => f.Rule.Severity == "low").ToList();
        if (lows.Count > 0)
        {
            b.Append("<h3>Low severity</h3>");
            FindingsTables(b, lows, "");
        }
        EventIdSection(b, a, w, 40);
        CoverageTable(b, a, [day]);
        About(b, a, w, "daily", dayText);
        b.Append("</body></html>");

        var o = new ReportOutput
        {
            Title = $"Daily security report {dayText}",
            FileStem = $"daily_{dayText}",
            Html = b.ToString(),
            High = high,
            Summary = $"{dayText}: {N(a.Messages)} messages; {high} high, {med} medium; integrity " +
                      (a.IntegrityProblems.Count == 0 ? "verified" : $"{a.IntegrityProblems.Count} PROBLEMS"),
        };
        o.Csv[$"failed_logins_{dayText}.csv"] = FailedLoginsCsv(a);
        o.Csv[$"event_ids_{dayText}.csv"] = EventIdsCsv(a, w);
        o.Csv[$"findings_{dayText}.csv"] = FindingsCsv(findings);
        o.Csv[$"logbook_items_{dayText}.csv"] = Logbook_.ItemsCsv(items);
        return o;
    }

    // ── weekly ───────────────────────────────────────────────────────────

    public static ReportOutput Weekly(DateOnly weekStart, Analysis a, Watchlist w, IReadOnlyList<DayIntegrity> integrity, string version, WeeklyExtras? extras = null)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(w);
        ArgumentNullException.ThrowIfNull(integrity);
        var weekEnd = weekStart.AddDays(6);
        var iso = ReportJobs.WeekLabel(weekStart);
        var findings = a.AllFindings.ToList();
        int high = findings.Count(f => f.Rule.Severity == "high"), med = findings.Count(f => f.Rule.Severity == "medium"),
            low = findings.Count(f => f.Rule.Severity == "low");
        var problems = integrity.Sum(i => i.Problems);
        var b = new StringBuilder();
        Head(b, $"Weekly audit packet, {iso}",
             $"{weekStart.ToString("ddd MMM d", Inv)} to {weekEnd.ToString("ddd MMM d, yyyy", Inv)} (local time). {N(a.Messages)} messages from {a.Senders.Count} senders. " +
             $"Generated {DateTime.Now.ToString("yyyy-MM-dd HH:mm", Inv)} by Witness {E(version)}.");

        extras ??= new WeeklyExtras();
        var logbook = Logbook_.Fill(extras.Logbook, weekStart, iso, a, integrity, findings, $"weekly_{iso}", version);
        Logbook_.Box(b, logbook);
        var items = Logbook_.Items(findings);
        Logbook_.ItemsTable(b, items, watchlist: w);

        b.Append("<h2>Summary</h2>");
        IntegrityBox(b, integrity.Sum(i => i.Batches), integrity.Sum(i => i.Rows), problems,
                     integrity.Where(i => i.Problems > 0).Select(i => $"{i.Day.ToString("ddd MMM d", Inv)}: {i.Problems} problem(s)").ToList());
        var unchecked_ = integrity.Count(i => i.Source == "not checked");
        if (unchecked_ > 0)
        {
            Status(b, "warn", "Integrity", $"{unchecked_} day(s) could not be verified");
        }
        CoverageBox(b, a);
        Status(b, high > 0 ? "bad" : med > 0 ? "warn" : "ok", "Watchlist",
               $"{high} high, {med} medium and {low} low items to review, from {w.Enabled.Count()} active rules");
        b.Append("<p class=\"small\">Each item names the NIST SP 800-53 Rev 5 controls its rule serves. Rule definitions, thresholds and sources: watchlist.json (and WATCHLIST.md).</p>");

        b.Append("<h2>Needs attention</h2>");
        FindingsTables(b, findings, "Nothing on the watchlist this week.");

        b.Append("<h2>Malware and file integrity</h2>");
        var mal = findings.Where(f => MalwareRules.Contains(f.Rule.Id)).ToList();
        b.Append(mal.Count == 0
            ? "<p>No antivirus detections, AIDE changes, Defender changes or code-integrity failures this week.</p>"
            : "<p>See the matching items above: " + string.Join(", ", mal.Select(f => E(f.Rule.Title)).Distinct()) + ".</p>");

        Auth(b, a);
        WatchlistOverview(b, a, w);
        CoverageTable(b, a, Enumerable.Range(0, 7).Select(i => weekStart.AddDays(i)).ToList());

        b.Append("<h2>Integrity by day</h2><table><tr><th>Day</th><th>Batches</th><th>Messages</th><th>Result</th><th>Checked by</th></tr>");
        foreach (var i in integrity)
        {
            b.Append(Inv, $"<tr><td>{i.Day.ToString("ddd MMM d", Inv)}</td><td class=\"n\">{N(i.Batches)}</td><td class=\"n\">{N(i.Rows)}</td>" +
                          $"<td>{(i.Source == "not checked" ? "not checked" : i.Problems == 0 ? "intact" : $"<b>{i.Problems} problem(s)</b>")}</td><td>{E(i.Source)}</td></tr>");
        }
        b.Append("</table>");

        Statistics(b, a);
        EventIdSection(b, a, w, 30);

        b.Append("<h2>Review</h2><p>NIST AU-6: the review is documented in the logbook (entry at the top of this packet) and recorded in Witness " +
                 "with <code>SyslogServer.exe review sign --by \"Name\"</code>, which writes it to the tamper-evident audit log.</p>");
        Logbook_.Earlier(b, extras.Earlier);
        About(b, a, w, "weekly", iso);
        b.Append("</body></html>");

        var o = new ReportOutput
        {
            Title = $"Weekly audit packet {iso}",
            Logbook = logbook,
            FileStem = $"weekly_{iso}",
            Html = b.ToString(),
            High = high,
            Summary = $"{iso}: {high} high, {med} medium, {low} low; integrity " + (problems == 0 && unchecked_ == 0 ? "verified" : "SEE REPORT") +
                      $"; {a.Silences.Count} silent sender(s)",
        };
        o.Csv[$"findings_{iso}.csv"] = FindingsCsv(findings);
        o.Csv[$"logbook_items_{iso}.csv"] = Logbook_.ItemsCsv(items);
        o.Csv[$"coverage_{iso}.csv"] = CoverageCsv(a, Enumerable.Range(0, 7).Select(i => weekStart.AddDays(i)).ToList());
        o.Csv[$"watchlist_{iso}.csv"] = WatchlistCsv(a, w);
        o.Csv[$"failed_logins_{iso}.csv"] = FailedLoginsCsv(a);
        return o;
    }

    // ── sections ─────────────────────────────────────────────────────────

    private static void Head(StringBuilder b, string title, string sub) =>
        b.Append(Inv, $"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">" +
                      $"<title>{E(title)}</title>{Style}</head><body><h1>{E(title)}</h1><p class=\"sub\">{E(sub)}</p>");

    private static void IntegrityBox(StringBuilder b, long batches, long rows, int problems, IReadOnlyList<string> details)
    {
        if (problems == 0)
        {
            Status(b, "ok", "Integrity", $"verified: {N(batches)} batches, {N(rows)} messages, hash chain and contents intact (AU-9)");
        }
        else
        {
            Status(b, "bad", "Integrity", $"{problems} problem(s) found (AU-9): " + E(string.Join("; ", details.Take(10))));
        }
    }

    private static void CoverageBox(StringBuilder b, Analysis a)
    {
        if (a.Silences.Count == 0)
        {
            Status(b, "ok", "Coverage", $"all {a.Senders.Count} senders reported with no gap of 12 hours or more");
        }
        else
        {
            Status(b, "bad", "Coverage", string.Join("; ", a.Silences.Select(s => $"{E(s.Host)} ({E(s.Ip)}) {E(s.Detail)}, from {Local(s.First)}")));
        }
    }

    private static void FindingsTables(StringBuilder b, List<Finding> findings, string empty)
    {
        if (findings.Count == 0)
        {
            b.Append(Inv, $"<p>{E(empty)}</p>");
            return;
        }
        foreach (var g in findings.GroupBy(f => f.Rule).OrderBy(g => g.Key.Rank).ThenBy(g => g.Key.Title, StringComparer.Ordinal))
        {
            var r = g.Key;
            b.Append(Inv, $"<h3>{Sev(r.Severity)} {E(r.Title)} <span class=\"nist\">{E(string.Join(", ", r.Nist))}</span></h3>");
            if (r.Note is not null)
            {
                b.Append(Inv, $"<p class=\"small\">{E(r.Note)}</p>");
            }
            b.Append("<table><tr><th>Host</th><th>Account</th><th>Source</th><th>When (local)</th><th>Count</th><th>What</th></tr>");
            foreach (var f in g.OrderBy(f => f.First).Take(50))
            {
                var when = f.First == f.Last ? Local(f.First) : $"{Local(f.First)} to {Local(f.Last)}";
                b.Append(Inv, $"<tr><td>{E(f.Host)}</td><td>{E(f.User ?? "")}</td><td>{E(f.Ip ?? "")}</td><td>{E(when)}</td><td class=\"n\">{N(f.Count)}</td>" +
                              $"<td>{E(f.Detail)}{(f.Example is null ? "" : $"<div class=\"ex\">{E(f.Example)}</div>")}</td></tr>");
            }
            if (g.Count() > 50)
            {
                b.Append(Inv, $"<tr><td colspan=\"6\" class=\"small\">and {g.Count() - 50} more (all in the findings CSV)</td></tr>");
            }
            b.Append("</table>");
        }
    }

    private static void Auth(StringBuilder b, Analysis a)
    {
        long winOk = a.EventIds.Where(kv => kv.Key.EventId == 4624).Sum(kv => kv.Value);
        long winFail = a.EventIds.Where(kv => kv.Key.EventId == 4625).Sum(kv => kv.Value);
        long dcFail = a.Rules.GetValueOrDefault("win-dc-auth-failures")?.Total ?? 0;
        long lxOk = a.Rules.GetValueOrDefault("rhel-login-after-hours")?.Total ?? 0;
        long lxFail = a.Rules.GetValueOrDefault("rhel-ssh-failures")?.Total ?? 0;
        long netFail = a.Rules.GetValueOrDefault("net-login-failed")?.Total ?? 0;
        long netOk = a.Rules.GetValueOrDefault("net-login-success")?.Total ?? 0;
        b.Append("<h2>Authentication</h2><table><tr><th>Platform</th><th>Successful</th><th>Failed</th><th>Failure rate</th></tr>");
        foreach (var (p, ok, fail) in new[] { ("Windows (4624 / 4625)", winOk, winFail), ("RHEL (ssh, PAM)", lxOk, lxFail), ("Network devices", netOk, netFail) })
        {
            b.Append(Inv, $"<tr><td>{p}</td><td class=\"n\">{N(ok)}</td><td class=\"n\">{N(fail)}</td><td class=\"n\">{(ok + fail == 0 ? "" : (fail / (double)(ok + fail)).ToString("P1", Inv))}</td></tr>");
        }
        if (dcFail > 0)
        {
            b.Append(Inv, $"<tr><td>Windows domain logons, at the domain controller (4771 / 4776 / 4768)</td><td class=\"n\"></td><td class=\"n\">{N(dcFail)}</td><td class=\"n\"></td></tr>");
        }
        b.Append("</table>");
        var failed = FailedHits(a).ToList();
        if (failed.Count == 0)
        {
            return;
        }
        b.Append("<table><tr><th style=\"width:50%\">Most failed accounts</th><th>Most failing sources</th></tr><tr><td>");
        foreach (var g in failed.Where(h => h.User is not null).GroupBy(h => h.User!, StringComparer.OrdinalIgnoreCase).OrderByDescending(g => g.Count()).Take(10))
        {
            b.Append(Inv, $"{E(g.Key)}: {N(g.Count())}<br>");
        }
        b.Append("</td><td>");
        foreach (var g in failed.Where(h => h.Ip is not null).GroupBy(h => h.Ip!, StringComparer.Ordinal).OrderByDescending(g => g.Count()).Take(10))
        {
            b.Append(Inv, $"{E(g.Key)}: {N(g.Count())}<br>");
        }
        b.Append("</td></tr></table>");
    }

    private static IEnumerable<Hit> FailedHits(Analysis a) =>
        FailedLoginRules.SelectMany(id => a.Rules.GetValueOrDefault(id)?.Hits ?? []);

    private static void WatchlistOverview(StringBuilder b, Analysis a, Watchlist w)
    {
        b.Append("<h2>Watchlist: every rule this week</h2><table><tr><th>Rule</th><th>Severity</th><th>Flag</th><th>Matches</th><th>Items</th><th>NIST 800-53 Rev 5</th></tr>");
        foreach (var r in w.Enabled.OrderBy(r => r.Platform, StringComparer.Ordinal).ThenBy(r => r.Rank).ThenBy(r => r.Title, StringComparer.Ordinal))
        {
            var res = a.Rules.GetValueOrDefault(r.Id);
            long total = r.Flag == "silence" ? a.Silences.Count : res?.Total ?? 0;
            var items = r.Flag == "silence" ? a.Silences.Count : res?.Findings.Count ?? 0;
            var note = res?.BaselineNote is null ? "" : $"<div class=\"small\">{E(res.BaselineNote)}</div>";
            b.Append(Inv, $"<tr{(total == 0 ? " class=\"zero\"" : "")}><td>{E(r.Title)}{note}</td><td>{Sev(r.Severity)}</td><td>{E(r.Flag.Replace('_', ' '))}</td>" +
                          $"<td class=\"n\">{N(total)}</td><td class=\"n\">{N(items)}</td><td class=\"nist\">{E(string.Join(", ", r.Nist))}</td></tr>");
        }
        b.Append("</table>");
    }

    private static void CoverageTable(StringBuilder b, Analysis a, IReadOnlyList<DateOnly> days)
    {
        b.Append("<h2>Coverage: messages per sender per day</h2><table><tr><th>Sender</th>");
        foreach (var d in days)
        {
            b.Append(Inv, $"<th>{d.ToString("ddd d", Inv)}</th>");
        }
        b.Append("<th>Longest gap</th></tr>");
        foreach (var s in a.Senders.Values.OrderBy(s => s.Host, StringComparer.OrdinalIgnoreCase))
        {
            b.Append(Inv, $"<tr><td>{E(s.Host)}{(s.Host != s.Ip ? $" <span class=\"small\">{E(s.Ip)}</span>" : "")}</td>");
            foreach (var d in days)
            {
                var n = s.PerDay.GetValueOrDefault(d);
                b.Append(Inv, $"<td class=\"n\"{(n == 0 ? " style=\"background:#ffebe9\"" : "")}>{N(n)}</td>");
            }
            b.Append(Inv, $"<td class=\"n\">{(s.LongestGap.TotalHours >= 12 ? "<b>" : "")}{s.LongestGap.TotalHours:N0} h{(s.LongestGap.TotalHours >= 12 ? "</b>" : "")}</td></tr>");
        }
        b.Append("</table>");
    }

    private static void EventIdSection(StringBuilder b, Analysis a, Watchlist w, int top)
    {
        if (a.EventIds.Count == 0)
        {
            return;
        }
        var titles = new Dictionary<int, string>();
        foreach (var r in w.Enabled.Where(r => r.IsWindows))
        {
            foreach (var id in r.AllEventIds)
            {
                titles.TryAdd(id, r.Title);
            }
        }
        b.Append(Inv, $"<h2>Windows event IDs (top {top})</h2><table><tr><th>Event ID</th><th>Watchlist meaning</th><th>Hosts</th><th>Count</th></tr>");
        foreach (var g in a.EventIds.GroupBy(kv => kv.Key.EventId).OrderByDescending(g => g.Sum(x => x.Value)).Take(top))
        {
            b.Append(Inv, $"<tr><td>{g.Key}</td><td>{E(titles.GetValueOrDefault(g.Key, ""))}</td><td>{E(string.Join(", ", g.Select(x => x.Key.Host).Distinct().Order()))}</td><td class=\"n\">{N(g.Sum(x => x.Value))}</td></tr>");
        }
        b.Append("</table><p class=\"small\">Every event ID, per host: event_ids CSV.</p>");
    }

    private static void Statistics(StringBuilder b, Analysis a)
    {
        b.Append("<h2>Statistics</h2>");
        var perDay = a.PerHour.GroupBy(kv => DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(kv.Key, TimeZoneInfo.Local).DateTime))
                              .OrderBy(g => g.Key).Select(g => (g.Key.ToString("ddd d", Inv), g.Sum(x => x.Value))).ToList();
        b.Append("<h3>Messages per day</h3>").Append(Bars(perDay));
        var perHour = a.PerHour.Select(kv => (TimeZoneInfo.ConvertTime(kv.Key, TimeZoneInfo.Local).ToString("ddd HH", Inv), kv.Value)).ToList();
        b.Append("<h3>Messages per hour</h3>").Append(Bars(perHour, 720, 90));
        b.Append("<table><tr><th style=\"width:50%\">By severity</th><th>Top senders</th></tr><tr><td><table>");
        for (var i = 0; i < 8; i++)
        {
            b.Append(Inv, $"<tr{(a.BySeverity[i] == 0 ? " class=\"zero\"" : "")}><td>{i} {SevNames[i]}</td><td class=\"n\">{N(a.BySeverity[i])}</td><td class=\"n\">{(a.Messages == 0 ? "" : (a.BySeverity[i] / (double)a.Messages).ToString("P1", Inv))}</td></tr>");
        }
        b.Append("</table></td><td><table>");
        foreach (var (host, n) in a.ByHost.OrderByDescending(kv => kv.Value).Take(10))
        {
            b.Append(Inv, $"<tr><td>{E(host)}</td><td class=\"n\">{N(n)}</td><td class=\"n\">{(n / (double)Math.Max(1, a.Messages)).ToString("P1", Inv)}</td></tr>");
        }
        b.Append("</table></td></tr></table>");
    }

    private static void About(StringBuilder b, Analysis a, Watchlist w, string kind, string period)
    {
        b.Append("<h2>About this report</h2><p class=\"small\">");
        b.Append(string.Create(Inv, $"Report: {kind} {E(period)}. Period (UTC): {a.From.UtcDateTime:yyyy-MM-dd HH:mm} to {a.To.UtcDateTime:yyyy-MM-dd HH:mm}. "));
        b.Append(string.Create(Inv, $"Every stored message in the period was read once, read-only ({N(a.Messages)} messages in {a.Took.TotalSeconds:N1} s). "));
        b.Append(string.Create(Inv, $"Watchlist: catalog version {w.CatalogVersion}, {w.Enabled.Count()} of {w.Rules.Count} rules active, SHA-256 {w.Sha256}. "));
        b.Append("This file's own SHA-256 is recorded in the server's report_runs table and its tamper-evident audit log, and in the .sha256 file beside it.</p>");
    }

    // ── CSV ──────────────────────────────────────────────────────────────

    private static string FindingsCsv(List<Finding> fs)
    {
        var s = new StringBuilder("severity,rule,title,kind,host,account,source,first_local,last_local,count,detail,nist,example\n");
        foreach (var f in fs)
        {
            s.Append(Csv([f.Rule.Severity, f.Rule.Id, f.Rule.Title, f.Kind, f.Host, f.User, f.Ip, Local(f.First), Local(f.Last),
                          f.Count.ToString(Inv), f.Detail, string.Join(" ", f.Rule.Nist), f.Example])).Append('\n');
        }
        return s.ToString();
    }

    private static string FailedLoginsCsv(Analysis a)
    {
        var s = new StringBuilder("time_local,host,account,source,event_id,message\n");
        foreach (var h in FailedHits(a).OrderBy(h => h.At))
        {
            s.Append(Csv([Local(h.At), h.Host, h.User, h.Ip, h.EventId?.ToString(Inv), h.Excerpt])).Append('\n');
        }
        return s.ToString();
    }

    private static string EventIdsCsv(Analysis a, Watchlist w)
    {
        var titles = w.Enabled.Where(r => r.IsWindows).SelectMany(r => r.AllEventIds.Select(id => (id, r.Title)))
                      .GroupBy(x => x.id).ToDictionary(g => g.Key, g => g.First().Title);
        var s = new StringBuilder("event_id,host,count,watchlist_meaning\n");
        foreach (var ((host, id), n) in a.EventIds.OrderBy(kv => kv.Key.EventId).ThenBy(kv => kv.Key.Host, StringComparer.Ordinal))
        {
            s.Append(Csv([id.ToString(Inv), host, n.ToString(Inv), titles.GetValueOrDefault(id)])).Append('\n');
        }
        return s.ToString();
    }

    private static string CoverageCsv(Analysis a, IReadOnlyList<DateOnly> days)
    {
        var s = new StringBuilder("source_ip,host," + string.Join(",", days.Select(d => d.ToString("yyyy-MM-dd", Inv))) + ",longest_gap_hours\n");
        foreach (var x in a.Senders.Values.OrderBy(x => x.Host, StringComparer.OrdinalIgnoreCase))
        {
            s.Append(Csv([x.Ip, x.Host, .. days.Select(d => x.PerDay.GetValueOrDefault(d).ToString(Inv)), x.LongestGap.TotalHours.ToString("F0", Inv)])).Append('\n');
        }
        return s.ToString();
    }

    private static string WatchlistCsv(Analysis a, Watchlist w)
    {
        var s = new StringBuilder("rule,title,platform,severity,flag,matches,items,nist,sources\n");
        foreach (var r in w.Enabled)
        {
            var res = a.Rules.GetValueOrDefault(r.Id);
            s.Append(Csv([r.Id, r.Title, r.Platform, r.Severity, r.Flag,
                          (r.Flag == "silence" ? a.Silences.Count : res?.Total ?? 0).ToString(Inv),
                          (r.Flag == "silence" ? a.Silences.Count : res?.Findings.Count ?? 0).ToString(Inv),
                          string.Join(" ", r.Nist), string.Join("; ", r.Sources)])).Append('\n');
        }
        return s.ToString();
    }
}
