using System.Globalization;
using System.Text.RegularExpressions;

namespace Syslog.Core;

/// <summary>
/// Masks names and addresses in log text, keeping its shape. Within one instance the
/// same real value always becomes the same stand-in (10.20.30.40 -> 10.0.0.7 every time,
/// jdoe -> user0003), so a parser sees exactly the structure of the real message.
/// <para>The old server's export tool (tools/export_sample.py) carries the same rules in
/// Python; keep the two in step.</para>
/// </summary>
public sealed partial class Redactor
{
    private const RegexOptions Opt = RegexOptions.CultureInvariant;

    [GeneratedRegex(@"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", Opt)]
    private static partial Regex Ipv4Re();

    [GeneratedRegex(@"(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}" +
                    @"|(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}" +
                    @"|(?:[0-9A-Fa-f]{1,4}:){1,7}:|::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})(?![0-9A-Fa-f:])", Opt)]
    private static partial Regex Ipv6Re();

    [GeneratedRegex(@"\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b", Opt)]
    private static partial Regex MacRe();

    [GeneratedRegex(@"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", Opt)]
    private static partial Regex EmailRe();

    [GeneratedRegex(@"S-1-5-21(?:-\d+){3,4}", Opt)]
    private static partial Regex SidRe();

    [GeneratedRegex(@"\b([A-Za-z][\w-]{0,30})\\([\w.$-]{1,64})", Opt)]
    private static partial Regex DomainUserRe();

    [GeneratedRegex(@"((?:Account Name|Account Domain|User Name|Target User Name|Subject User Name|TargetUserName|" +
                    @"SubjectUserName|Workstation Name|Source Workstation|Client Name|Computer|ComputerName|" +
                    @"Logon Account|Caller Computer Name|Service Name|Network Address|Source Network Address|" +
                    @"password for invalid user|password for|publickey for|keyboard-interactive/pam for|for invalid user|" +
                    @"for user|invalid user|user|USER|by|rhost|ruser|acct)[=:\s""]{1,4})([^\s""',;\]\)\(]{1,128})", Opt)]
    private static partial Regex LabelledRe();

    [GeneratedRegex(@"(sudo(?:\[\d+\])?:\s+)([^\s:]{1,64})(\s+:)", Opt)]
    private static partial Regex SudoRe();

    [GeneratedRegex(@"\b(?:[A-Za-z0-9-]{1,63}\.){2,}[A-Za-z]{2,24}\b", Opt)]
    private static partial Regex FqdnRe();

    private static readonly HashSet<string> Keep = new(StringComparer.Ordinal)
    {
        "-", "N/A", "n/a", "NULL", "null", "SYSTEM", "LOCAL", "NT", "AUTHORITY", "root", "0", "0x0",
        "unknown", "Unknown", "%%1833", "%%1842", "%%1843",
    };

    private static readonly string[] HostLabels = ["workstation", "computer", "client", "rhost"];
    private static readonly string[] StandInPrefixes = ["host0", "HOST0", "fqdn0", "user0", "10.", "fd00", "DOM", "S-1-5-21-1-2-3"];

    private readonly Dictionary<string, Dictionary<string, string>> _maps = new(StringComparer.Ordinal);
    private readonly HashSet<string> _hostSet;
    private readonly Regex? _hostRe;

    /// <param name="hosts">Known host names to mask wherever they appear.</param>
    public Redactor(IEnumerable<string?>? hosts = null)
    {
        var list = (hosts ?? []).Where(h => h is { Length: > 2 }).Select(h => h!).Distinct(StringComparer.Ordinal)
                                .OrderByDescending(h => h.Length).ToList();
        _hostSet = new HashSet<string>(list.Select(h => h.ToLowerInvariant()), StringComparer.Ordinal);
        _hostRe = list.Count == 0 ? null
            : new Regex(@"\b(" + string.Join('|', list.Select(Regex.Escape)) + @")\b",
                        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    private string StandIn(string kind, string value)
    {
        if (!_maps.TryGetValue(kind, out var map))
        {
            _maps[kind] = map = new Dictionary<string, string>(StringComparer.Ordinal);
        }
        var key = value.ToLowerInvariant();
        if (!map.TryGetValue(key, out var output))
        {
            var n = map.Count + 1;
            var ci = CultureInfo.InvariantCulture;
            output = kind switch
            {
                "ip" => string.Create(ci, $"10.{(n >> 16) & 255}.{(n >> 8) & 255}.{n & 255}"),
                "ip6" => string.Create(ci, $"fd00::{n:x}"),
                "user" => string.Create(ci, $"user{n:0000}"),
                "host" => string.Create(ci, $"host{n:0000}"),
                "mail" => string.Create(ci, $"user{n:0000}@example.test"),
                "sid" => string.Create(ci, $"S-1-5-21-1-2-3-{1000 + n}"),
                "dom" => string.Create(ci, $"DOM{n:00}"),
                "fqdn" => string.Create(ci, $"fqdn{n:0000}.example.test"),
                "mac" => string.Create(ci, $"02:00:00:{(n >> 16) & 255:x2}:{(n >> 8) & 255:x2}:{n & 255:x2}"),
                _ => throw new ArgumentOutOfRangeException(nameof(kind)),
            };
            map[key] = output;
        }
        return kind is "host" or "dom" && IsUpper(value) ? output.ToUpperInvariant() : output;
    }

    private static bool IsUpper(string s) => s.Any(char.IsLetter) && !s.Any(char.IsLower);

    /// <summary>The text with names, users and addresses replaced by stand-ins.</summary>
    public string Text(string? s)
    {
        if (string.IsNullOrEmpty(s))
        {
            return s ?? string.Empty;
        }
        s = EmailRe().Replace(s, m => StandIn("mail", m.Value));
        s = SidRe().Replace(s, m => StandIn("sid", m.Value));
        s = MacRe().Replace(s, m => StandIn("mac", m.Value));
        s = Ipv4Re().Replace(s, m => StandIn("ip", m.Value));
        s = Ipv6Re().Replace(s, m => StandIn("ip6", m.Value));
        s = FqdnRe().Replace(s, Fqdn);
        if (_hostRe is not null)
        {
            s = _hostRe.Replace(s, m => StandIn("host", m.Value));
        }
        s = DomainUserRe().Replace(s, m => StandIn("dom", m.Groups[1].Value) + "\\" +
            (Keep.Contains(m.Groups[2].Value) ? m.Groups[2].Value : StandIn("user", m.Groups[2].Value)));
        s = SudoRe().Replace(s, m => m.Groups[1].Value +
            (Keep.Contains(m.Groups[2].Value) ? m.Groups[2].Value : StandIn("user", m.Groups[2].Value)) + m.Groups[3].Value);
        return LabelledRe().Replace(s, m =>
        {
            var v = m.Groups[2].Value;
            if (Keep.Contains(v) || StandInPrefixes.Any(p => v.StartsWith(p, StringComparison.Ordinal)))
            {
                return m.Value;
            }
            var label = m.Groups[1].Value.ToLowerInvariant();
            var kind = label.Contains("domain", StringComparison.Ordinal) ? "dom"
                : label.Contains("address", StringComparison.Ordinal) ? "ip"
                : HostLabels.Any(k => label.Contains(k, StringComparison.Ordinal)) ? "host"
                : "user";
            return m.Groups[1].Value + StandIn(kind, v);
        });
    }

    /// <summary>A known host keeps its own stand-in inside a domain name, so
    /// rhel01.corp.example.com and rhel01 still read as the same machine.</summary>
    private string Fqdn(Match m)
    {
        var first = m.Value.Split('.', 2)[0];
        return _hostSet.Contains(first.ToLowerInvariant())
            ? StandIn("host", first) + ".example.test"
            : StandIn("fqdn", m.Value);
    }

    /// <summary>A stand-in for one address.</summary>
    public string Ip(string? value) =>
        string.IsNullOrEmpty(value) ? value ?? string.Empty
            : StandIn(value.Contains(':', StringComparison.Ordinal) ? "ip6" : "ip", value);
}
