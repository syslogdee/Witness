using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Syslog.Core;

/// <summary>
/// Turns one received syslog frame into a <see cref="SyslogRecord"/>.
/// Handles, in this order:
/// <list type="bullet">
/// <item>RFC 5424: &lt;PRI&gt;1 TIMESTAMP HOST APP PROCID MSGID [SD] MSG</item>
/// <item>RFC 3164: &lt;PRI&gt;Mmm dd hh:mm:ss HOST TAG[pid]: MSG, and the common variants
/// (year in the stamp, fractional seconds, ISO stamp, no hostname)</item>
/// <item>Cisco IOS: &lt;PRI&gt;seq: *Mmm dd hh:mm:ss.mmm: %FAC-SEV-MNEMONIC: MSG</item>
/// <item>anything else: kept whole as the message, with the PRI if there is one.</item>
/// </list>
/// Windows events (SolarWinds Event Log Forwarder, Snare, NXLog) also get their event ID
/// and the real computer name pulled out of the message text.
/// <para><see cref="Parse"/> never throws: a frame it cannot make sense of is still
/// stored, with its original bytes in <see cref="SyslogRecord.Raw"/>.</para>
/// </summary>
public static partial class SyslogParser
{
    private const RegexOptions Opt = RegexOptions.CultureInvariant;
    private const RegexOptions OptI = RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;

    [GeneratedRegex(@"^<([0-9]{1,3})>", Opt)]
    private static partial Regex PriRe();

    // Mmm dd [yyyy] hh:mm:ss[.frac] [TZ]
    [GeneratedRegex(@"^\*?(?<mon>[A-Za-z]{3})\s+(?<day>[0-9]{1,2})\s+(?:(?<year>[0-9]{4})\s+)?" +
                    @"(?<h>[0-9]{1,2}):(?<m>[0-9]{2}):(?<s>[0-9]{2})(?:\.(?<frac>[0-9]{1,9}))?" +
                    @"(?:\s+(?<tz>[A-Z]{3,4}|[+-][0-9]{2}:?[0-9]{2}))?:?\s+", Opt)]
    private static partial Regex BsdTsRe();

    [GeneratedRegex(@"^(?<ts>[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)\s+", Opt)]
    private static partial Regex IsoTsRe();

    [GeneratedRegex(@"^[0-9]+:\s+", Opt)]
    private static partial Regex CiscoSeqRe();

    [GeneratedRegex(@"^%(?<fac>[A-Z0-9_]+(?:-[A-Z0-9_]+)*)-(?<sev>[0-9])-(?<mn>[A-Z0-9_]+):\s*", Opt)]
    private static partial Regex CiscoTagRe();

    [GeneratedRegex(@"^(?<tag>[^\s:\[\]]{1,128})(?:\[(?<pid>[^\]\s]{0,128})\])?:\s?", Opt)]
    private static partial Regex TagRe();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._\-:%]{0,254}\z", Opt)]
    private static partial Regex HostRe();

    [GeneratedRegex(@"MSWinEventLog|Microsoft-Windows|EventID|Event ID|Security-Auditing|AgentDevice=WindowsLog", OptI)]
    private static partial Regex WindowsHintRe();

    [GeneratedRegex(@"\b20[0-9]{2}\s+([0-9]{1,5})\s+Microsoft-Windows", OptI)]
    private static partial Regex EventIdTabRe();

    [GeneratedRegex(@"\bEventID[=:\s""]+([0-9]{1,5})\b", OptI)]
    private static partial Regex EventIdKvRe();

    [GeneratedRegex(@"\bEvent\s+ID[=:\s]+([0-9]{1,5})\b", OptI)]
    private static partial Regex EventIdTextRe();

    [GeneratedRegex(@"<EventID[^>]*>([0-9]{1,5})</EventID>", OptI)]
    private static partial Regex EventIdXmlRe();

    [GeneratedRegex(@"\s(\S+)\s+MSWinEventLog", OptI)]
    private static partial Regex WinHostHeaderRe();

    [GeneratedRegex(@"Audit (?:Failure|Success)\s+(\S+)\s+[0-9]+\s", OptI)]
    private static partial Regex WinHostAuditRe();

    [GeneratedRegex(@"\bComputer(?:Name)?[=:]\s*""?([^\s\\"",;]+)", OptI)]
    private static partial Regex WinHostComputerRe();

    [GeneratedRegex(@"\bWorkstation Name:\s*([^\s\\]+)", OptI)]
    private static partial Regex WinHostWorkstationRe();

    [GeneratedRegex(@"^[0-9]{1,3}(?:\.[0-9]{1,3}){3}\z", Opt)]
    private static partial Regex Ipv4Re();

    [GeneratedRegex(@"[\r\n]+", Opt)]
    private static partial Regex NewlinesRe();

    private static readonly Regex[] EventIdPatterns = [EventIdTabRe(), EventIdKvRe(), EventIdTextRe(), EventIdXmlRe()];
    private static readonly Regex[] WindowsHostPatterns = [WinHostHeaderRe(), WinHostAuditRe(), WinHostComputerRe(), WinHostWorkstationRe()];

    private static readonly HashSet<string> EventTypes = new(StringComparer.Ordinal)
    {
        "audit success", "audit failure", "success", "failure", "information", "warning",
        "error", "critical", "verbose", "success audit", "failure audit",
    };

    private static readonly string[] Months = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];

    /// <summary>Parses one frame. Never throws.</summary>
    /// <param name="data">The frame exactly as received.</param>
    /// <param name="sourceIp">The sender's address, or null.</param>
    /// <param name="receivedAt">When it arrived; now if null.</param>
    /// <param name="zone">The time zone for stamps without an offset; the machine's if null.</param>
    /// <param name="nowLocal">"Now" in that zone, for working out the year of RFC 3164 stamps; for tests.</param>
    public static SyslogRecord Parse(byte[] data, string? sourceIp, DateTimeOffset? receivedAt = null,
                                     TimeZoneInfo? zone = null, DateTime? nowLocal = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        var received = receivedAt ?? DateTimeOffset.UtcNow;
        zone ??= TimeZoneInfo.Local;
        var now = nowLocal ?? TimeZoneInfo.ConvertTime(received, zone).DateTime;
        var rec = new SyslogRecord { ReceivedAt = received, Raw = data, SourceIp = sourceIp };
        try
        {
            ParseInto(rec, Decode(data), zone, now);
        }
#pragma warning disable CA1031 // never lose a frame to a parser bug
        catch (Exception)
#pragma warning restore CA1031
        {
            rec.Message = OneLine(Decode(data));
        }
        if (string.IsNullOrEmpty(rec.Hostname))
        {
            rec.Hostname = sourceIp;
        }
        return rec;
    }

    private static string Decode(byte[] data) =>
        Encoding.UTF8.GetString(data).Replace("\0", string.Empty, StringComparison.Ordinal).Trim('\r', '\n', ' ', '\t');

    /// <summary>Multi-line messages (Windows forwarders) become one line; Raw keeps the original.</summary>
    private static string OneLine(string text) =>
        (text.Contains('\n', StringComparison.Ordinal) || text.Contains('\r', StringComparison.Ordinal)
            ? NewlinesRe().Replace(text, " ")
            : text).Trim();

    private static string? Nil(string value) => value is "-" or "" ? null : value;

    private static void ParseInto(SyslogRecord rec, string text, TimeZoneInfo zone, DateTime now)
    {
        string body;
        var m = PriRe().Match(text);
        if (m.Success && int.Parse(m.Groups[1].ValueSpan, CultureInfo.InvariantCulture) <= 191)
        {
            var pri = int.Parse(m.Groups[1].ValueSpan, CultureInfo.InvariantCulture);
            rec.Facility = (short)(pri >> 3);
            rec.Severity = (short)(pri & 7);
            body = text[m.Length..];
        }
        else
        {
            rec.Facility = 1;                 // RFC 3164 default: user.notice
            rec.Severity = 5;
            body = text;
        }

        // ── RFC 5424 ──
        if (body.StartsWith("1 ", StringComparison.Ordinal))
        {
            var parts = body[2..].Split(' ', 6);
            if (parts.Length == 6)
            {
                rec.SourceTimestamp = parts[0] == "-" ? null : ParseIso(parts[0], zone);
                rec.Hostname = Nil(parts[1]);
                rec.AppName = Nil(parts[2]);
                rec.ProcId = Nil(parts[3]);
                rec.MsgId = Nil(parts[4]);
                (rec.StructuredData, var msg) = ParseStructuredData(parts[5]);
                if (msg.StartsWith('\uFEFF'))
                {
                    msg = msg[1..];
                }
                rec.Message = OneLine(msg);
                Windows(rec);
                return;
            }
        }

        // ── Cisco sequence number prefix ──
        var seq = CiscoSeqRe().Match(body);
        if (seq.Success)
        {
            body = body[seq.Length..];
        }

        // ── timestamp (BSD or ISO) ──
        m = BsdTsRe().Match(body);
        if (m.Success)
        {
            rec.SourceTimestamp = BsdTime(m, zone, now);
            body = body[m.Length..];
        }
        else
        {
            m = IsoTsRe().Match(body);
            if (m.Success)
            {
                rec.SourceTimestamp = ParseIso(m.Groups["ts"].Value, zone);
                body = body[m.Length..];
            }
        }

        // ── Cisco %FAC-SEV-MNEMONIC (no hostname in the frame) ──
        if (TryCisco(rec, body))
        {
            return;
        }

        // ── hostname, unless the next token is already the tag ──
        if (rec.SourceTimestamp is not null)
        {
            var space = body.IndexOf(' ', StringComparison.Ordinal);
            if (space > 0 && space < body.Length - 1)
            {
                var first = body[..space];
                if (HostRe().IsMatch(first) && !first.EndsWith(':') && !first.Contains('[', StringComparison.Ordinal))
                {
                    rec.Hostname = first;
                    body = body[(space + 1)..];
                    if (TryCisco(rec, body))        // Cisco with "logging origin-id"
                    {
                        return;
                    }
                }
            }
        }

        var isWin = body.StartsWith("MSWinEventLog", StringComparison.Ordinal);
        var t = TagRe().Match(body);
        if (t.Success && !isWin)
        {
            rec.AppName = t.Groups["tag"].Value;
            rec.ProcId = t.Groups["pid"].Success ? Nil(t.Groups["pid"].Value) : null;
            body = body[t.Length..];
        }
        else if (isWin)
        {
            rec.AppName = "MSWinEventLog";
        }
        rec.Message = OneLine(body);
        Windows(rec);
    }

    private static bool TryCisco(SyslogRecord rec, string body)
    {
        var c = CiscoTagRe().Match(body);
        if (!c.Success)
        {
            return false;
        }
        rec.AppName = c.Groups["fac"].Value;
        rec.MsgId = c.Groups["mn"].Value;
        rec.Message = OneLine(body[c.Length..]);
        return true;
    }

    [GeneratedRegex(@"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?(?<off>Z|[+-][0-9]{2}:[0-9]{2})?\z", Opt)]
    private static partial Regex StrictIsoRe();

    private static readonly string[] IsoFormats =
        ["yyyy-MM-ddTHH:mm:ssK", "yyyy-MM-ddTHH:mm:ss.FFFFFFFK"];

    /// <summary>ISO 8601 / RFC 3339 stamp, strictly: up to 9 fractional digits (7 kept),
    /// offset Z, +hh:mm or +hhmm; no offset means local time in <paramref name="zone"/>.</summary>
    internal static DateTimeOffset? ParseIso(string ts, TimeZoneInfo zone)
    {
        var s = ts.Replace(' ', 'T');
        var dot = s.IndexOf('.', StringComparison.Ordinal);
        if (dot > 0)
        {
            var end = dot + 1;
            while (end < s.Length && char.IsAsciiDigit(s[end]))
            {
                end++;
            }
            if (end - dot - 1 > 7)
            {
                s = s[..(dot + 8)] + s[end..];
            }
        }
        if (s.Length > 5 && s[^5] is '+' or '-' && s[^4..].All(char.IsAsciiDigit))
        {
            s = s[..^2] + ":" + s[^2..];                       // +0500 -> +05:00
        }
        var m = StrictIsoRe().Match(s);
        if (!m.Success)
        {
            return null;
        }
        if (m.Groups["off"].Success)
        {
            return DateTimeOffset.TryParseExact(s, IsoFormats, CultureInfo.InvariantCulture,
                                                DateTimeStyles.None, out var dto) ? dto : null;
        }
        if (!DateTime.TryParseExact(s, IsoFormats, CultureInfo.InvariantCulture, DateTimeStyles.None, out var local))
        {
            return null;
        }
        return Localize(DateTime.SpecifyKind(local, DateTimeKind.Unspecified), zone);
    }

    private static DateTimeOffset Localize(DateTime unspecified, TimeZoneInfo zone) =>
        new(unspecified, zone.GetUtcOffset(unspecified));

    /// <summary>RFC 3164 stamps are local time with no year. Pick the year that puts the stamp
    /// nearest to now: a December stamp arriving in early January is last year.</summary>
    private static DateTimeOffset? BsdTime(Match m, TimeZoneInfo zone, DateTime now)
    {
        var mon = Array.IndexOf(Months, m.Groups["mon"].Value.ToLowerInvariant()) + 1;
        if (mon == 0)
        {
            return null;
        }
        try
        {
            int I(string g) => int.Parse(m.Groups[g].ValueSpan, CultureInfo.InvariantCulture);
            var frac = m.Groups["frac"].Success ? m.Groups["frac"].Value : "0";
            var ticks = long.Parse(frac.Length > 7 ? frac[..7] : frac.PadRight(7, '0'), CultureInfo.InvariantCulture);
            var year = m.Groups["year"].Success ? I("year") : now.Year;
            var ts = new DateTime(year, mon, I("day"), I("h"), I("m"), I("s"), DateTimeKind.Unspecified).AddTicks(ticks);
            if (!m.Groups["year"].Success && ts - now > TimeSpan.FromDays(2))
            {
                ts = ts.AddYears(-1);
            }
            var tz = m.Groups["tz"].Success ? m.Groups["tz"].Value : null;
            if (tz is not null && tz[0] is '+' or '-')
            {
                tz = tz.Replace(":", string.Empty, StringComparison.Ordinal);
                var off = new TimeSpan(int.Parse(tz.AsSpan(1, 2), CultureInfo.InvariantCulture),
                                       int.Parse(tz.AsSpan(3, 2), CultureInfo.InvariantCulture), 0);
                return new DateTimeOffset(ts, tz[0] == '+' ? off : -off);
            }
            if (tz is "UTC" or "GMT")
            {
                return new DateTimeOffset(ts, TimeSpan.Zero);
            }
            return Localize(ts, zone);                         // sender's local time = ours, with DST rules
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    /// <summary>RFC 5424 STRUCTURED-DATA. Returns the parsed elements (or null) and the rest of the text.</summary>
    internal static (Dictionary<string, Dictionary<string, object>>? Sd, string Remainder) ParseStructuredData(string text)
    {
        if (text.StartsWith('-'))
        {
            return (null, text[1..].TrimStart(' '));
        }
        if (!text.StartsWith('['))
        {
            return (null, text);
        }
        var output = new Dictionary<string, Dictionary<string, object>>(StringComparer.Ordinal);
        int i = 0, n = text.Length;
        var sb = new StringBuilder();
        while (i < n && text[i] == '[')
        {
            var j = i + 1;
            while (j < n && text[j] != ' ' && text[j] != ']')
            {
                j++;
            }
            var sdId = text[(i + 1)..j];
            var parameters = new Dictionary<string, object>(StringComparer.Ordinal);
            while (j < n && text[j] == ' ')
            {
                j++;
                var k = j;
                while (k < n && text[k] != '=')
                {
                    k++;
                }
                var name = text[j..k];
                if (k + 1 >= n || text[k + 1] != '"')
                {
                    return (output.Count > 0 ? output : null, text);       // malformed: keep it all as message
                }
                k += 2;
                sb.Clear();
                while (k < n && text[k] != '"')
                {
                    if (text[k] == '\\' && k + 1 < n && text[k + 1] is '"' or '\\' or ']')
                    {
                        k++;
                    }
                    sb.Append(text[k]);
                    k++;
                }
                var value = sb.ToString();
                if (parameters.TryGetValue(name, out var prev))
                {
                    var list = prev as List<string> ?? [(string)prev];
                    list.Add(value);
                    parameters[name] = list;
                }
                else
                {
                    parameters[name] = value;
                }
                j = k + 1;
            }
            if (j >= n || text[j] != ']')
            {
                return (output.Count > 0 ? output : null, text);
            }
            output[sdId] = parameters;
            i = j + 1;
        }
        return (output.Count > 0 ? output : null, text[i..].TrimStart(' '));
    }

    private static bool LooksLikeAddress(string? host) =>
        string.IsNullOrEmpty(host) || Ipv4Re().IsMatch(host) || host.Contains(':', StringComparison.Ordinal);

    private static void Windows(SyslogRecord rec)
    {
        var msg = rec.Message ?? string.Empty;
        if (!WindowsHintRe().IsMatch(msg))
        {
            return;
        }
        if (msg.StartsWith("MSWinEventLog\t", StringComparison.Ordinal))
        {
            // Snare / SolarWinds forwarder layout: MSWinEventLog, criticality, log,
            // counter, time, EVENT ID, source, user, [SID type,] event type, COMPUTER, ...
            var f = msg.Split('\t');
            if (f.Length > 5 && int.TryParse(f[5].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var ev))
            {
                rec.EventId = ev;
            }
            if (LooksLikeAddress(rec.Hostname))
            {
                // The computer name follows the event type: field 9 in the SolarWinds
                // layout (no SID-type field), field 10 in Snare's.
                foreach (var i in (int[])[8, 9])
                {
                    if (f.Length > i + 1 && EventTypes.Contains(f[i].Trim().ToLowerInvariant()))
                    {
                        var h = f[i + 1].Trim();
                        if (h.Length > 0 && h is not "-" and not "N/A" && !Ipv4Re().IsMatch(h))
                        {
                            rec.Hostname = h;
                        }
                        break;
                    }
                }
            }
            if (rec.EventId is not null)
            {
                return;
            }
        }
        foreach (var p in EventIdPatterns)
        {
            var m = p.Match(msg);
            if (m.Success)
            {
                rec.EventId = int.Parse(m.Groups[1].ValueSpan, CultureInfo.InvariantCulture);
                break;
            }
        }
        if (LooksLikeAddress(rec.Hostname))
        {
            foreach (var p in WindowsHostPatterns)
            {
                var m = p.Match(msg);
                if (m.Success)
                {
                    var h = m.Groups[1].Value.Trim();
                    if (h.Length > 0 && h is not "-" and not "N/A" && !Ipv4Re().IsMatch(h))
                    {
                        rec.Hostname = h;
                        break;
                    }
                }
            }
        }
    }
}
