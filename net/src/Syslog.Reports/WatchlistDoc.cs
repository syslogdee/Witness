using System.Text;
using System.Text.RegularExpressions;

namespace Syslog.Reports;

/// <summary>Writes WATCHLIST.md, the readable version of watchlist.json, so the two never disagree.</summary>
public static partial class WatchlistDoc
{
    [GeneratedRegex(@"([A-Z]+)-(\d+)")] private static partial Regex Control();

    public static string Build(Watchlist w)
    {
        ArgumentNullException.ThrowIfNull(w);
        var b = new StringBuilder();
        var bh = w.Site.BusinessHours;
        b.AppendLine("# Audit watchlist").AppendLine()
         .AppendLine("Generated from `watchlist.json` by `SyslogServer.exe watchlist`. It lists the events the weekly audit packet and the daily report look for. Each rule names the NIST SP 800-53 Rev 5 controls it serves and the guidance it comes from. Rules can be switched off, retuned or added in the file; every change to it is recorded in the server's audit log.").AppendLine()
         .AppendLine("NIST 800-53 sets *which kinds* of events to log and review (AU-2, AU-6, AC-2 and others), not event numbers. The concrete events come from guidance that maps those controls onto each platform: Microsoft's *Appendix L: Events to Monitor*, the NSA's *Spotting the Adversary*, and the DISA STIGs for Windows Server and RHEL 8.").AppendLine()
         .AppendLine("**Flag column:** *always* = every occurrence is listed; *threshold* = listed when the count in the window reaches the limit; *after hours* = outside business hours; *baseline* = unusual compared with that host's history; *silence* = an expected sender stops sending.").AppendLine()
         .AppendLine(System.Globalization.CultureInfo.InvariantCulture,
             $"**Site settings:** business hours {bh.Start}–{bh.End}, {string.Join(", ", bh.Days)}; baseline {w.Site.BaselineWeeks} weeks; " +
             $"privileged accounts: {List(w.Site.PrivilegedAccounts)}; service accounts: {List(w.Site.ServiceAccounts)}; critical hosts: {List(w.Site.CriticalHosts)}.")
         .AppendLine()
         .AppendLine(System.Globalization.CultureInfo.InvariantCulture, $"Catalog version {w.CatalogVersion}; {w.Enabled.Count()} of {w.Rules.Count} rules active; file SHA-256 `{w.Sha256}`.").AppendLine();
        foreach (var (plat, name) in new[] { ("windows", "Windows"), ("rhel", "RHEL 8"), ("network", "Network devices"), ("any", "All senders") })
        {
            var rs = w.Rules.Where(r => r.Platform == plat).OrderBy(r => r.Rank).ThenBy(r => r.Title, StringComparer.Ordinal).ToList();
            if (rs.Count == 0)
            {
                continue;
            }
            b.AppendLine(System.Globalization.CultureInfo.InvariantCulture, $"## {name} ({rs.Count} rules)").AppendLine()
             .AppendLine("| Rule | Matches | Severity | Flag | NIST 800-53 Rev 5 | Source | On |")
             .AppendLine("|---|---|---|---|---|---|---|");
            foreach (var r in rs)
            {
                b.AppendLine(System.Globalization.CultureInfo.InvariantCulture,
                    $"| {Esc(r.Title)} | {Esc(Matches(r))} | {r.Severity} | {Esc(Flag(r))} | {string.Join(", ", r.Nist)} | {Esc(string.Join("; ", r.Sources))} | {(r.Enabled ? "yes" : "no")} |");
            }
            b.AppendLine();
        }
        b.AppendLine("## Controls covered").AppendLine().AppendLine("| Control | Active rules |").AppendLine("|---|---|");
        foreach (var g in w.Enabled.SelectMany(r => r.Nist.Select(n => (n, r))).GroupBy(x => x.n)
                     .OrderBy(g => Control().Match(g.Key).Groups[1].Value, StringComparer.Ordinal)
                     .ThenBy(g => int.Parse(Control().Match(g.Key).Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture))
                     .ThenBy(g => g.Key, StringComparer.Ordinal))
        {
            b.AppendLine(System.Globalization.CultureInfo.InvariantCulture, $"| {g.Key} | {g.Count()} |");
        }
        b.AppendLine().AppendLine("## What the hosts must send").AppendLine()
         .AppendLine("- **Windows:** the audit policy required by the Windows Server STIG, and the forwarder sending the Security, System and Application logs (plus Defender, Firewall and AppLocker logs for those rules).")
         .AppendLine("- **RHEL 8:** the auditd rules required by the RHEL 8 STIG, with audit records reaching syslog (`active = yes` in `/etc/audit/plugins.d/syslog.conf`); otherwise rules that match `type=` or `key=` see nothing. sshd, sudo and PAM messages arrive through normal syslog either way.")
         .AppendLine("- **Network devices:** login and configuration-change logging enabled (Cisco: `login on-failure log`, `login on-success log`, `archive log config`).");
        var corr = w.Correlations.Where(c => c.Enabled).ToList();
        if (corr.Count > 0)
        {
            b.AppendLine().AppendLine("## Correlations").AppendLine()
             .AppendLine("Patterns across rules, each reported as its own item.").AppendLine()
             .AppendLine("| Id | Severity | Pattern | Window | NIST |").AppendLine("| --- | --- | --- | --- | --- |");
            foreach (var c in corr)
            {
                var pattern = c.Kind == "sequence"
                    ? $"{c.FirstCount}+ of {string.Join(", ", c.First)}, then {string.Join(", ", c.Then)}, same {string.Join(" + ", c.Same)}"
                    : $"{string.Join(", ", c.First)} from one {string.Join(" + ", c.Same)} for {c.DistinctCount}+ different {c.Distinct}";
                b.AppendLine(System.Globalization.CultureInfo.InvariantCulture, $"| {c.Id} | {c.Severity} | **{c.Title}**: {pattern} | {c.WithinMinutes} min | {string.Join(", ", c.Nist)} |");
            }
        }
        return b.ToString();
    }

    private static string List(string[] xs) => xs.Length == 0 ? "none yet" : string.Join(", ", xs);

    private static string Esc(string s) => s.Replace("|", "\\|", StringComparison.Ordinal);

    private static string Flag(WatchRule r)
    {
        var f = r.Flag.Replace('_', ' ');
        if (r.Threshold is { } t && r.Flag == "threshold")
        {
            f += string.Create(System.Globalization.CultureInfo.InvariantCulture,
                $": {t.Count} in {t.WindowMinutes} min per {string.Join(" + ", t.GroupBy.Select(g => g.Replace('_', ' ')))}");
        }
        return f;
    }

    private static string Matches(WatchRule r)
    {
        var m = r.Match;
        static string Set(int[] ids, string? log, string? provider) =>
            string.Join(", ", ids) + (log is null ? "" : $" ({log}{(provider is null ? "" : ", " + provider)})");
        if (m.AnyOf.Count > 0)
        {
            return string.Join("; ", m.AnyOf.Select(s => Set(s.EventIds, s.Log, s.Provider)));
        }
        if (m.EventIds.Length > 0)
        {
            return Set(m.EventIds, m.Log, m.Provider) + (m.LogonTypes.Length > 0 ? " logon types " + string.Join(",", m.LogonTypes) : "");
        }
        return m.Text is null ? "coverage check" : "message pattern";
    }
}
