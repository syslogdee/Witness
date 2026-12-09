using System.Text.RegularExpressions;

namespace Syslog.Reports;

/// <summary>
/// Pulls the account, source address and logon type out of message text, and works out
/// whether a Windows event matches a rule's log and source. Text is matched as received
/// (the raw message), so patterns written against real log lines work as written.
/// </summary>
public static partial class Fields
{
    private const RegexOptions O = RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;

    // Windows: the account the event is ABOUT is in a named section; the "Subject" is who did it.
    [GeneratedRegex(@"Account For Which Logon Failed:.*?Account Name:\s*([^\s]+)", O)] private static partial Regex WinFailed();
    [GeneratedRegex(@"New Logon:.*?Account Name:\s*([^\s]+)", O)] private static partial Regex WinNewLogon();
    [GeneratedRegex(@"Account That Was Locked Out:.*?Account Name:\s*([^\s]+)", O)] private static partial Regex WinLocked();
    [GeneratedRegex(@"(?:Target Account|New Account|Member):.*?Account Name:\s*([^\s]+)", O)] private static partial Regex WinTarget();
    [GeneratedRegex(@"Account Name:\s*([^\s]+)", O)] private static partial Regex WinAnyAccount();
    // 4776 (NTLM credential validation) names the account as "Logon Account".
    [GeneratedRegex(@"Logon Account:\s*([^\s]+)", O)] private static partial Regex WinLogonAccount();
    [GeneratedRegex(@"Logon Type:\s*(\d+)", O)] private static partial Regex WinLogonType();
    [GeneratedRegex(@"(?:Source Network Address|Client Address|Source Address):\s*(?:::ffff:)?([0-9a-fA-F:.]{3,})", O)] private static partial Regex WinIp();

    // RHEL / PAM / sudo / auditd
    [GeneratedRegex(@"for invalid user (\S+)", O)] private static partial Regex LxInvalid();
    [GeneratedRegex(@"(?:Failed|Accepted) \S+ for (\S+) from", O)] private static partial Regex LxSsh();
    [GeneratedRegex(@"sudo(?:\[\d+\])?:\s+(\S+) :", O)] private static partial Regex LxSudo();
    [GeneratedRegex(@"\bacct=""?([^\s""]+)", O)] private static partial Regex LxAcct();
    [GeneratedRegex(@"\buser=([^\s;]+)", O)] private static partial Regex LxUser();
    [GeneratedRegex(@"session opened for user (\S+)", O)] private static partial Regex LxSession();
    [GeneratedRegex(@"(?:new user|new group|delete user|change user)[^:]*:\s*name=([^\s,]+)|\bname='?([^\s,']+)'?,", O)] private static partial Regex LxAccountMgmt();
    [GeneratedRegex(@"(?:from|rhost=|addr=)\s*(?:::ffff:)?([0-9a-fA-F:.]{3,}[0-9a-fA-F])", O)] private static partial Regex LxIp();

    // Cisco
    [GeneratedRegex(@"\[user: ([^\]]+)\]", O)] private static partial Regex NetUser();
    [GeneratedRegex(@"\[Source: ([^\]]+)\]", O)] private static partial Regex NetIp();

    public static string? User(string text, bool windows)
    {
        if (windows)
        {
            foreach (var re in (Regex[])[WinFailed(), WinNewLogon(), WinLocked(), WinTarget(), WinAnyAccount(), WinLogonAccount()])
            {
                var m = re.Match(text);
                if (m.Success && m.Groups[1].Value is not ("-" or ""))
                {
                    return m.Groups[1].Value;
                }
            }
            return null;
        }
        foreach (var re in (Regex[])[LxInvalid(), LxSsh(), LxSudo(), LxAcct(), LxSession(), LxUser(), NetUser(), LxAccountMgmt()])
        {
            var m = re.Match(text);
            var v = m.Success ? (m.Groups[1].Success ? m.Groups[1].Value : m.Groups.Count > 2 ? m.Groups[2].Value : "") : "";
            if (v is not ("?" or "(unknown)" or ""))
            {
                return v.Trim('"', '\'');
            }
        }
        return null;
    }

    public static string? SourceIp(string text, bool windows)
    {
        foreach (var re in windows ? (Regex[])[WinIp()] : [LxIp(), NetIp()])
        {
            var m = re.Match(text);
            if (m.Success && m.Groups[1].Value is not ("-" or "127.0.0.1" or "::1") && System.Net.IPAddress.TryParse(m.Groups[1].Value, out _))
            {
                return m.Groups[1].Value;
            }
        }
        return null;
    }

    public static int? LogonType(string text)
    {
        var m = WinLogonType().Match(text);
        return m.Success && int.TryParse(m.Groups[1].ValueSpan, System.Globalization.CultureInfo.InvariantCulture, out var t) ? t : null;
    }

    /// <summary>
    /// The Windows log name and event source, from the forwarder's tab layout
    /// ("MSWinEventLog, criticality, LOG, counter, time, id, SOURCE, ..."), or nulls if the
    /// message is in another format.
    /// </summary>
    public static (string? Log, string? Provider) WindowsOrigin(string message)
    {
        var i = message.IndexOf("MSWinEventLog\t", StringComparison.Ordinal);
        if (i < 0)
        {
            return (null, null);
        }
        var f = message[i..].Split('\t', 8);
        return f.Length >= 7 ? (f[2].Trim(), f[6].Trim()) : (null, null);
    }

    /// <summary>Does this Windows event match the rule? Unknown log or source counts as a match
    /// (forwarders that do not send them), so nothing is silently missed.</summary>
    public static bool WindowsMatches(WatchRule r, int eventId, string? log, string? provider)
    {
        ArgumentNullException.ThrowIfNull(r);
        if (r.Match.AnyOf.Count > 0)
        {
            return r.Match.AnyOf.Any(s => s.EventIds.Contains(eventId) && Same(s.Log, log) && Same(s.Provider, provider));
        }
        return r.Match.EventIds.Contains(eventId) && Same(r.Match.Log, log) && Same(r.Match.Provider, provider);
    }

    /// <summary>Exact name (any case), or "Prefix/*" for any sub-log.</summary>
    private static bool Same(string? wanted, string? actual)
    {
        if (string.IsNullOrEmpty(wanted) || string.IsNullOrEmpty(actual))
        {
            return true;
        }
        return wanted.EndsWith("/*", StringComparison.Ordinal)
            ? actual.StartsWith(wanted[..^2], StringComparison.OrdinalIgnoreCase)
            : string.Equals(wanted, actual, StringComparison.OrdinalIgnoreCase);
    }
}
