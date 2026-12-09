using System.Globalization;
using System.Text;
using static Syslog.Reports.Html;

namespace Syslog.Reports;

/// <summary>
/// One line of the "Logbook entry" box (appsettings.json Reports:Logbook): the label as it is
/// in the site's logbook, and which value goes there. Values: period, week, systems,
/// system_count, events, integrity, gaps, findings, action_items, report, generated, controls,
/// or blank (a line for the reviewer to fill in, such as reviewer, date, signature, actions).
/// </summary>
public sealed class LogbookField
{
    public string Label { get; set; } = "";
    public string Value { get; set; } = "";
}

/// <summary>A sign-off of a weekly packet (table report_reviews).</summary>
public sealed record ReviewRecord(DateOnly PeriodStart, DateTimeOffset ReviewedAt, string ReviewedBy, string Note);

/// <summary>What the weekly packet needs beyond the analysis.</summary>
public sealed class WeeklyExtras
{
    public IReadOnlyList<LogbookField> Logbook { get; init; } = Logbook_.Defaults;
    /// <summary>Earlier weekly packets (newest first) and their sign-off, if any.</summary>
    public IReadOnlyList<(DateOnly Start, ReviewRecord? Review)> Earlier { get; init; } = [];
}

#pragma warning disable CA1707 // the trailing underscore keeps the type apart from the property above
public static class Logbook_
#pragma warning restore CA1707
{
    public static IReadOnlyList<LogbookField> Defaults { get; } =
    [
        new() { Label = "Review period", Value = "period" },
        new() { Label = "Systems covered", Value = "systems" },
        new() { Label = "Events reviewed", Value = "events" },
        new() { Label = "Log integrity", Value = "integrity" },
        new() { Label = "Collection gaps", Value = "gaps" },
        new() { Label = "Findings", Value = "findings" },
        new() { Label = "Items needing action", Value = "action_items" },
        new() { Label = "Report", Value = "report" },
        new() { Label = "Reviewed by", Value = "" },
        new() { Label = "Date reviewed", Value = "" },
        new() { Label = "Actions taken", Value = "" },
        new() { Label = "Signature / initials", Value = "" },
    ];

    /// <summary>Fills the fields from the week's results. Blank ones stay blank for the reviewer.</summary>
    public static List<(string Label, string Value)> Fill(IReadOnlyList<LogbookField> fields, DateOnly weekStart, string iso, Analysis a,
                                                         IReadOnlyList<DayIntegrity> integrity, List<Finding> findings, string fileStem, string version)
    {
        ArgumentNullException.ThrowIfNull(fields);
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(integrity);
        ArgumentNullException.ThrowIfNull(findings);
        var inv = CultureInfo.InvariantCulture;
        var problems = integrity.Sum(i => i.Problems);
        var notChecked = integrity.Count(i => i.Source == "not checked");
        int high = findings.Count(f => f.Rule.Severity == "high"), med = findings.Count(f => f.Rule.Severity == "medium"),
            low = findings.Count(f => f.Rule.Severity == "low");
        var names = a.Senders.Values.Select(s => s.Host).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
        string Value(string key) => key.ToLowerInvariant() switch
        {
            "period" => $"{weekStart.ToString("ddd MMM d", inv)} to {weekStart.AddDays(6).ToString("ddd MMM d, yyyy", inv)} ({iso})",
            "week" => iso,
            "systems" => $"{names.Count}: {string.Join(", ", names)}",
            "system_count" => names.Count.ToString(inv),
            "events" => $"{N(a.Messages)} messages",
            "integrity" => problems > 0 ? $"PROBLEMS: {problems} (see the packet, Integrity by day)"
                         : notChecked > 0 ? $"Verified except {notChecked} day(s) not checked"
                         : $"Verified: {N(integrity.Sum(i => i.Batches))} batches, {N(integrity.Sum(i => i.Rows))} messages, hash chain intact",
            "gaps" => a.Silences.Count == 0 ? "None (no sender silent 12 hours or more)"
                    : string.Join("; ", a.Silences.Select(s => $"{s.Host}: {s.Detail}")),
            "findings" => $"{high} high, {med} medium, {low} low",
            "action_items" => high == 0 ? "None high" : string.Join("; ", findings.Where(f => f.Rule.Severity == "high")
                                  .GroupBy(f => f.Rule.Title).Select(g => $"{g.Key} ({string.Join(", ", g.Select(f => f.Host).Distinct(StringComparer.OrdinalIgnoreCase).Take(4))})").Take(12)),
            "report" => $"{fileStem}.html (SHA-256 in {fileStem}.sha256)",
            "generated" => $"{DateTime.Now.ToString("yyyy-MM-dd HH:mm", inv)}, Witness {version}",
            "controls" => "AU-6 audit review, AU-9 integrity, SI-4 monitoring, AU-5 coverage",
            _ => "",
        };
        return fields.Select(f => (f.Label, Value(f.Value))).ToList();
    }

    /// <summary>The copy-ready box at the top of the weekly packet.</summary>
    public static void Box(StringBuilder b, List<(string Label, string Value)> entry)
    {
        ArgumentNullException.ThrowIfNull(b);
        ArgumentNullException.ThrowIfNull(entry);
        b.Append("<h2>Logbook entry</h2><p class=\"small\">Everything the logbook needs for this week, in its order. Blank lines are for the reviewer. " +
                 "After review, record it: <code>SyslogServer.exe review sign --by \"Name\"</code>.</p><table class=\"sign\">");
        foreach (var (label, value) in entry)
        {
            b.Append("<tr><th style=\"width:22%\">").Append(E(label)).Append("</th><td>").Append(E(value)).Append("</td></tr>");
        }
        b.Append("</table>");
    }

    /// <summary>One line for the e-mail body: the filled fields only.</summary>
    public static string Line(List<(string Label, string Value)> entry) =>
        string.Join("\n", (entry ?? throw new ArgumentNullException(nameof(entry))).Where(e => e.Value.Length > 0).Select(e => $"{e.Label}: {e.Value}"));

    /// <summary>logbook.csv: a header (once) and a row per week; the SHA-256 is added as the last column.</summary>
    public static void AppendCsv(string path, List<(string Label, string Value)> entry, string sha256)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var header = Csv(entry.Select(e => e.Label).Append("Report SHA-256"));
        var row = Csv(entry.Select(e => e.Value).Append(sha256));
        var sb = new StringBuilder();
        if (!File.Exists(path))
        {
            sb.Append('﻿').Append(header).Append('\n');
        }
        else
        {
            var first = File.ReadLines(path).FirstOrDefault()?.TrimStart('﻿');
            if (first != header)
            {
                sb.Append(header).Append('\n');     // the fields were changed: a new header marks it
            }
        }
        sb.Append(row).Append('\n');
        File.AppendAllText(path, sb.ToString(), new UTF8Encoding(false));
    }

    // ── itemized logbook entries ─────────────────────────────────────────

    private static readonly string[] FailureRules = ["win-logon-failures-burst", "win-dc-auth-failures", "rhel-ssh-failures", "net-login-failed", "win-logon-failures-source", "rhel-ssh-failures-source"];
    private static readonly string[] LockoutRules = ["win-lockout", "rhel-faillock"];

    /// <summary>One logbook line per incident: every high and medium finding, in time order.</summary>
    public sealed record Item(DateTimeOffset First, DateTimeOffset Last, string System, string Account, string Source, string What, long Count, string Severity, string Nist);

    public static List<Item> Items(IEnumerable<Finding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);
        var all = findings.ToList();
        var lockouts = all.Where(f => LockoutRules.Contains(f.Rule.Id)).ToList();
        var successAfter = all.Where(f => f.Rule.Id == "corr-failures-then-success-account").ToList();
        var items = new List<Item>();
        var merged = new HashSet<Finding>();
        foreach (var f in all.Where(f => f.Rule.Severity is "high" or "medium").OrderBy(f => f.Rule.Flag == "correlation" ? 1 : 0))
        {
            if (merged.Contains(f))
            {
                continue;
            }
            var what = f.Rule.Title + (f.Detail is "once" or "" ? "" : ": " + f.Detail);
            if (FailureRules.Contains(f.Rule.Id) && f.User is { Length: > 0 } u)
            {
                var lo = lockouts.FirstOrDefault(l => string.Equals(l.User, u, StringComparison.OrdinalIgnoreCase)
                                                      && l.First >= f.First.AddMinutes(-5) && l.First <= f.Last.AddMinutes(30));
                if (lo is not null)
                {
                    what += $"; account LOCKED OUT {Local(lo.First)}";
                }
                var ok = successAfter.FirstOrDefault(c => string.Equals(c.User, u, StringComparison.OrdinalIgnoreCase)
                                                          && c.Last >= f.First && c.Last <= f.Last.AddMinutes(30));
                if (ok is not null)
                {
                    what += $"; then a SUCCESSFUL logon {Local(ok.Last)}";
                    merged.Add(ok);
                }
            }
            items.Add(new Item(f.First, f.Last, f.Host, f.User ?? "", f.Ip ?? "", what, f.Count, f.Rule.Severity, string.Join(", ", f.Rule.Nist)));
        }
        return items.OrderBy(i => i.First).ThenBy(i => i.System, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static string When(Item i)
    {
        var a = Local(i.First);
        if (i.Last - i.First < TimeSpan.FromMinutes(1))
        {
            return a;
        }
        var sameDay = TimeZoneInfo.ConvertTime(i.First, TimeZoneInfo.Local).Date == TimeZoneInfo.ConvertTime(i.Last, TimeZoneInfo.Local).Date;
        return a + " to " + (sameDay ? TimeZoneInfo.ConvertTime(i.Last, TimeZoneInfo.Local).ToString("HH:mm", CultureInfo.InvariantCulture) : Local(i.Last));
    }

    /// <summary>How failed logons are grouped, with the count and window the watchlist actually uses.</summary>
    internal static string FailedLogonGrouping(Watchlist? w)
    {
        var t = w?.Enabled.FirstOrDefault(r => r.Id == "win-logon-failures-burst")?.Threshold
                ?? w?.Enabled.FirstOrDefault(r => r.Flag == "threshold" && r.Threshold is { GroupBy: ["user"] })?.Threshold;
        return t is null
            ? "Failed logons are grouped: a run for one account makes one item, however long it lasts."
            : string.Create(CultureInfo.InvariantCulture, $"Failed logons are grouped: {t.Count} or more for one account within {t.WindowMinutes} minutes make one item, however long the run lasts.");
    }

    /// <summary>The "Logbook items" table: one row per incident, ready to copy.</summary>
    public static void ItemsTable(StringBuilder b, List<Item> items, int max = 400, Watchlist? watchlist = null)
    {
        ArgumentNullException.ThrowIfNull(b);
        ArgumentNullException.ThrowIfNull(items);
        b.Append("<h2>Logbook items</h2>");
        if (items.Count == 0)
        {
            b.Append("<p>No high or medium items: nothing to enter beyond the summary.</p>");
            return;
        }
        b.Append(CultureInfo.InvariantCulture, $"<p class=\"small\">{items.Count} item(s), one per incident, in time order (local time). ")
         .Append(FailedLogonGrouping(watchlist)).Append(" Also in the attached logbook_items CSV.</p>");
        b.Append("<table><tr><th>When</th><th>System</th><th>Account</th><th>Source</th><th>What happened</th><th>Count</th><th>NIST</th><th style=\"width:14%\">Action taken</th></tr>");
        foreach (var i in items.Take(max))
        {
            b.Append("<tr><td style=\"white-space:nowrap\">").Append(E(When(i))).Append("</td><td style=\"white-space:nowrap\">").Append(E(i.System)).Append("</td><td>").Append(E(i.Account))
             .Append("</td><td>").Append(E(i.Source)).Append("</td><td>").Append(Sev(i.Severity)).Append(' ').Append(E(i.What))
             .Append("</td><td class=\"n\">").Append(N(i.Count)).Append("</td><td class=\"nist\">").Append(E(i.Nist)).Append("</td><td></td></tr>");
        }
        b.Append("</table>");
        if (items.Count > max)
        {
            b.Append(CultureInfo.InvariantCulture, $"<p class=\"small\">{items.Count - max} more in the CSV.</p>");
        }
    }

    public static string ItemsCsv(List<Item> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        var s = new StringBuilder("when_local,system,account,source,what_happened,count,severity,nist,action_taken\n");
        foreach (var i in items)
        {
            s.Append(Csv([When(i), i.System, i.Account, i.Source, i.What, i.Count.ToString(CultureInfo.InvariantCulture), i.Severity, i.Nist, ""])).Append('\n');
        }
        return s.ToString();
    }

    /// <summary>Review status of earlier packets.</summary>
    public static void Earlier(StringBuilder b, IReadOnlyList<(DateOnly Start, ReviewRecord? Review)> earlier)
    {
        ArgumentNullException.ThrowIfNull(b);
        ArgumentNullException.ThrowIfNull(earlier);
        if (earlier.Count == 0)
        {
            return;
        }
        var unsigned = earlier.Count(e => e.Review is null);
        Status(b, unsigned == 0 ? "ok" : "warn", "Earlier packets",
               unsigned == 0 ? $"all of the last {earlier.Count} have been signed off" : $"{unsigned} of the last {earlier.Count} not signed off yet (AU-6)");
        b.Append("<table><tr><th>Week</th><th>Signed off</th><th>By</th><th>Note</th></tr>");
        foreach (var (start, r) in earlier)
        {
            var iso = ReportJobs.WeekLabel(start);
            b.Append("<tr><td>").Append(iso).Append("</td><td>")
             .Append(r is null ? "<b>not yet</b>" : E(TimeZoneInfo.ConvertTime(r.ReviewedAt, TimeZoneInfo.Local).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)))
             .Append("</td><td>").Append(E(r?.ReviewedBy)).Append("</td><td>").Append(E(r?.Note)).Append("</td></tr>");
        }
        b.Append("</table>");
    }
}
