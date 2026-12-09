using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Syslog.Reports;

#pragma warning disable CA1819 // arrays bound from JSON
#pragma warning disable CA2227 // settable collections bound from JSON

/// <summary>Changes to one watchlist rule made in the console. Only what was changed is set.</summary>
public sealed class RuleChoice
{
    [JsonPropertyName("enabled")] public bool? Enabled { get; set; }
    [JsonPropertyName("count")] public int? Count { get; set; }
    [JsonPropertyName("window_minutes")] public int? WindowMinutes { get; set; }
    [JsonIgnore] public bool IsEmpty => Enabled is null && Count is null && WindowMinutes is null;
}

public sealed class CorrelationChoice
{
    [JsonPropertyName("enabled")] public bool? Enabled { get; set; }
    [JsonPropertyName("within_minutes")] public int? WithinMinutes { get; set; }
    [JsonIgnore] public bool IsEmpty => Enabled is null && WithinMinutes is null;
}

public sealed class SiteChoice
{
    [JsonPropertyName("business_hours")] public BusinessHours? BusinessHours { get; set; }
    [JsonPropertyName("privileged_accounts")] public string[]? PrivilegedAccounts { get; set; }
    [JsonPropertyName("service_accounts")] public string[]? ServiceAccounts { get; set; }
    [JsonPropertyName("critical_hosts")] public string[]? CriticalHosts { get; set; }
    [JsonPropertyName("ignore_accounts")] public string[]? IgnoreAccounts { get; set; }
}

/// <summary>
/// The site's own choices for the watchlist, made in the console and kept in watchlist-site.json in
/// the data folder: business hours, the account lists, which rules are on, and their counts and
/// windows. They are laid over watchlist.json whenever it is loaded. watchlist.json itself is never
/// written by the console, so an upgrade can replace it and the site's choices carry over.
/// </summary>
public sealed class WatchlistSite
{
    [JsonPropertyName("site")] public SiteChoice Site { get; set; } = new();
    [JsonPropertyName("rules")] public Dictionary<string, RuleChoice> Rules { get; set; } = new(StringComparer.Ordinal);
    [JsonPropertyName("correlations")] public Dictionary<string, CorrelationChoice> Correlations { get; set; } = new(StringComparer.Ordinal);

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        ReadCommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true,
    };

    public static WatchlistSite Parse(ReadOnlySpan<byte> bytes)
    {
        try
        {
            return JsonSerializer.Deserialize<WatchlistSite>(bytes, Json) ?? new WatchlistSite();
        }
        catch (JsonException e)
        {
            throw new InvalidDataException("watchlist-site.json is not valid JSON: " + e.Message, e);
        }
    }

    /// <summary>The choices in a file; none if there is no file.</summary>
    public static WatchlistSite Read(string path) => File.Exists(path) ? Parse(File.ReadAllBytes(path)) : new WatchlistSite();

    public byte[] ToBytes()
    {
        foreach (var k in Rules.Where(kv => kv.Value.IsEmpty).Select(kv => kv.Key).ToList())
        {
            Rules.Remove(k);
        }
        foreach (var k in Correlations.Where(kv => kv.Value.IsEmpty).Select(kv => kv.Key).ToList())
        {
            Correlations.Remove(k);
        }
        return JsonSerializer.SerializeToUtf8Bytes(this, Json);
    }

    /// <summary>Lays the choices over a loaded watchlist. A choice for a rule that no longer exists is ignored.</summary>
    public void Apply(Watchlist w)
    {
        ArgumentNullException.ThrowIfNull(w);
        if (Site.BusinessHours is { } bh)
        {
            w.Site.BusinessHours = bh;
        }
        w.Site.PrivilegedAccounts = Site.PrivilegedAccounts ?? w.Site.PrivilegedAccounts;
        w.Site.ServiceAccounts = Site.ServiceAccounts ?? w.Site.ServiceAccounts;
        w.Site.CriticalHosts = Site.CriticalHosts ?? w.Site.CriticalHosts;
        w.Site.IgnoreAccounts = Site.IgnoreAccounts ?? w.Site.IgnoreAccounts;
        foreach (var r in w.Rules)
        {
            if (!Rules.TryGetValue(r.Id, out var c))
            {
                continue;
            }
            r.Enabled = c.Enabled ?? r.Enabled;
            if (r.Threshold is { } t)
            {
                t.Count = c.Count ?? t.Count;
                t.WindowMinutes = c.WindowMinutes ?? t.WindowMinutes;
            }
        }
        foreach (var x in w.Correlations)
        {
            if (Correlations.TryGetValue(x.Id, out var c))
            {
                x.Enabled = c.Enabled ?? x.Enabled;
                x.WithinMinutes = c.WithinMinutes ?? x.WithinMinutes;
            }
        }
    }
}

/// <summary>Report schedule and e-mail choices made in the console. Only what was changed is set.</summary>
public sealed class ScheduleChoices
{
    public string? WeeklyDay { get; set; }
    public string? WeeklyAt { get; set; }
    public string? DailyAt { get; set; }
    public bool? EmailDaily { get; set; }
    public bool? EmailWeekly { get; set; }
    public string[]? Recipients { get; set; }
}

/// <summary>
/// The site's choices for when reports are made and who is e-mailed, made in the console (or with
/// "report audit-day") and kept in site-settings.json in the data folder. They are laid over the
/// Reports and Email sections of appsettings.json, at start and whenever the file changes, so no
/// restart is needed. appsettings.json itself is not written.
/// </summary>
public static class SiteSettingsFile
{
    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull, PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true,
    };
    private static readonly Lock Gate = new();

    public static ScheduleChoices Read(string path)
    {
        try
        {
            return File.Exists(path) ? JsonSerializer.Deserialize<ScheduleChoices>(File.ReadAllBytes(path), Json) ?? new() : new();
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
        {
            return new();           // an unreadable file changes nothing; appsettings.json stays in force
        }
    }

    /// <summary>What is wrong with a set of choices, in plain words; empty if nothing is.</summary>
    public static List<string> Problems(ScheduleChoices c, bool emailEnabled)
    {
        ArgumentNullException.ThrowIfNull(c);
        var p = new List<string>();
        if (c.WeeklyDay is { } d && !(d.Trim().Length >= 3 && Enum.GetNames<DayOfWeek>().Any(n => n.StartsWith(d.Trim(), StringComparison.OrdinalIgnoreCase))))
        {
            p.Add("The audit day must be a day of the week.");
        }
        foreach (var (name, value) in new[] { ("weekly packet", c.WeeklyAt), ("daily report", c.DailyAt) })
        {
            if (value is not null && !TimeOnly.TryParseExact(value, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
            {
                p.Add($"The time of the {name} must look like 06:30.");
            }
        }
        if (c.Recipients is { } to)
        {
            if (to.Length > 50)
            {
                p.Add("At most 50 recipients.");
            }
            foreach (var bad in to.Where(a => !LooksLikeAddress(a)).Take(3))
            {
                p.Add($"\"{bad}\" is not an e-mail address.");
            }
            if (to.Length == 0 && emailEnabled)
            {
                p.Add("E-mail is switched on, so there must be at least one recipient.");
            }
        }
        return p;
    }

    private static bool LooksLikeAddress(string a)
    {
        var at = a.IndexOf('@', StringComparison.Ordinal);
        return a.Length <= 254 && at > 0 && at == a.LastIndexOf('@') && a.IndexOf('.', at) > at + 1 && !a.EndsWith('.')
               && !a.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch) || ch is ',' or ';' or '<' or '>' or '"');
    }

    /// <summary>Lays the choices in the file over the settings in use. Returns true if anything changed.</summary>
    public static bool Apply(ReportSettings reports, EmailSettings email, string path)
    {
        ArgumentNullException.ThrowIfNull(reports);
        ArgumentNullException.ThrowIfNull(email);
        var c = Read(path);
        if (Problems(c, email.Enabled).Count > 0)
        {
            return false;           // a hand-edited file with a mistake in it changes nothing
        }
        var before = (reports.WeeklyDay, reports.WeeklyAt, reports.DailyAt, reports.EmailDaily, reports.EmailWeekly, string.Join(",", email.To));
        reports.WeeklyDay = c.WeeklyDay ?? reports.WeeklyDay;
        reports.WeeklyAt = c.WeeklyAt ?? reports.WeeklyAt;
        reports.DailyAt = c.DailyAt ?? reports.DailyAt;
        reports.EmailDaily = c.EmailDaily ?? reports.EmailDaily;
        reports.EmailWeekly = c.EmailWeekly ?? reports.EmailWeekly;
        email.To = c.Recipients ?? email.To;
        return before != (reports.WeeklyDay, reports.WeeklyAt, reports.DailyAt, reports.EmailDaily, reports.EmailWeekly, string.Join(",", email.To));
    }

    /// <summary>Merges new choices into the file (what is null is left as it was) and writes it in one step.</summary>
    public static void Save(string path, ScheduleChoices changes)
    {
        ArgumentNullException.ThrowIfNull(changes);
        lock (Gate)
        {
            var c = Read(path);
            c.WeeklyDay = changes.WeeklyDay ?? c.WeeklyDay;
            c.WeeklyAt = changes.WeeklyAt ?? c.WeeklyAt;
            c.DailyAt = changes.DailyAt ?? c.DailyAt;
            c.EmailDaily = changes.EmailDaily ?? c.EmailDaily;
            c.EmailWeekly = changes.EmailWeekly ?? c.EmailWeekly;
            c.Recipients = changes.Recipients ?? c.Recipients;
            var tmp = path + ".tmp";
            File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(c, Json));
            File.Move(tmp, path, overwrite: true);
        }
    }
}
