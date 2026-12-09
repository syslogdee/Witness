using System.Text.RegularExpressions;
using Npgsql;

namespace Syslog.Reports;

/// <summary>One stored message, as the rules see it.</summary>
public sealed record MessageRow(long Id, DateTimeOffset At, string Ip, string Host, short Severity, int? EventId, string Message, string Raw);

/// <summary>
/// Which watchlist rules a message matches: Windows rules by event ID, event log, provider and
/// logon type (and, when the rule has a pattern, by that too); text rules by their pattern on
/// the raw message (only for messages without an event ID). Shared by the reports and the live alert engine, so both always agree.
/// </summary>
public sealed class RuleMatcher
{
    /// <summary>The columns <see cref="Read"/> expects, in order.</summary>
    /// <remarks>
    /// raw is fetched as bytes and decoded here: PostgreSQL's convert_from refuses a NUL byte, and
    /// one such message (some senders send them) would fail the whole query.
    /// </remarks>
    public const string Columns = "id, received_at, host(source_ip), hostname, severity, event_id, message, raw";

    private static readonly System.Text.UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly Dictionary<int, List<WatchRule>> _byEvent = [];
    private readonly List<WatchRule> _text;

    public RuleMatcher(Watchlist w)
    {
        ArgumentNullException.ThrowIfNull(w);
        var rules = w.Enabled.ToList();
        foreach (var r in rules.Where(r => r.IsWindows && r.Flag != "silence"))
        {
            foreach (var id in r.AllEventIds)
            {
                (_byEvent.TryGetValue(id, out var l) ? l : _byEvent[id] = []).Add(r);
            }
        }
        _text = rules.Where(r => !r.IsWindows && r.Text is not null && r.Flag != "silence").ToList();
    }

    /// <summary>Reads one row selected with <see cref="Columns"/>; host names come from <paramref name="names"/>.</summary>
    public static MessageRow Read(NpgsqlDataReader rd, HostNames names)
    {
        ArgumentNullException.ThrowIfNull(rd);
        ArgumentNullException.ThrowIfNull(names);
        var id = rd.GetInt64(0);
        var at = new DateTimeOffset(rd.GetDateTime(1), TimeSpan.Zero);
        var ip = rd.IsDBNull(2) ? "" : rd.GetString(2);
        var host = names.Name(ip, rd.IsDBNull(3) ? null : rd.GetString(3));
        var sev = rd.IsDBNull(4) ? (short)-1 : rd.GetInt16(4);
        int? ev = rd.IsDBNull(5) ? null : rd.GetInt32(5);
        var message = rd.IsDBNull(6) ? "" : rd.GetString(6);
        string raw;
        try
        {
            raw = rd.IsDBNull(7) ? message : StrictUtf8.GetString((byte[])rd[7]);
        }
        catch (System.Text.DecoderFallbackException)
        {
            raw = message;           // raw bytes that are not valid UTF-8: match the parsed text
        }
        return new MessageRow(id, at, ip, host, sev, ev, message, raw.Replace('\r', ' ').Replace('\n', ' ').Replace('\0', ' '));
    }

    /// <summary>The rules this message matches, with the text each one is evaluated on.</summary>
    public IEnumerable<(WatchRule Rule, string Text)> Match(MessageRow m)
    {
        ArgumentNullException.ThrowIfNull(m);
        if (m.EventId is int e)
        {
            if (!_byEvent.TryGetValue(e, out var candidates))
            {
                yield break;
            }
            var (log, provider) = Fields.WindowsOrigin(m.Message);
            var text = Fields.WindowsText(m.Message);
            foreach (var r in candidates)
            {
                if (!Fields.WindowsMatches(r, e, log, provider))
                {
                    continue;
                }
                if (r.Match.LogonTypes.Length > 0 && Fields.LogonType(text) is int lt && !r.Match.LogonTypes.Contains(lt))
                {
                    continue;
                }
                // A pattern on a Windows rule is an extra condition (for example, only the events with a failure code).
                if (r.Text is not null && !Matches(r.Text, text))
                {
                    continue;
                }
                yield return (r, text);
            }
            yield break;
        }
        foreach (var r in _text)
        {
            if (Matches(r.Text!, m.Raw))
            {
                yield return (r, m.Raw);
            }
        }
    }

    private static bool Matches(Regex re, string text)
    {
        try
        {
            return re.IsMatch(text);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    /// <summary>The hit for a matched message: who, from where, and an excerpt.</summary>
    public static Hit ToHit(MessageRow m, WatchRule r, string text, int excerpt = 300)
    {
        ArgumentNullException.ThrowIfNull(m);
        ArgumentNullException.ThrowIfNull(r);
        ArgumentNullException.ThrowIfNull(text);
        var x = text.Length > excerpt ? text[..excerpt] : text;
        return new Hit(m.Id, m.At, m.Host, Analyzer.CleanUser(Fields.User(text, r.IsWindows)), Fields.SourceIp(text, r.IsWindows), m.EventId, x);
    }
}
