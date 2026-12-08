using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Syslog.Reports;

#pragma warning disable CA1819 // arrays bound from watchlist.json
#pragma warning disable CA2227 // settable collections bound from watchlist.json

/// <summary>The watchlist catalog (watchlist.json): site settings and rules.</summary>
public sealed class Watchlist
{
    [JsonPropertyName("catalog_version")] public int CatalogVersion { get; set; }
    [JsonPropertyName("site")] public SiteSettings Site { get; set; } = new();
    [JsonPropertyName("rules")] public List<WatchRule> Rules { get; set; } = [];

    /// <summary>SHA-256 of the file as loaded, recorded in the audit log when it changes.</summary>
    [JsonIgnore] public string Sha256 { get; private set; } = "";
    [JsonIgnore] public string Path { get; private set; } = "";

    private static readonly JsonSerializerOptions Options = new() { ReadCommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    /// <summary>Loads and checks the catalog; throws with a plain message on any mistake in it.</summary>
    public static Watchlist Load(string path)
    {
        var bytes = File.ReadAllBytes(path);
        Watchlist w;
        try
        {
            w = JsonSerializer.Deserialize<Watchlist>(bytes, Options) ?? throw new InvalidDataException("empty file");
        }
        catch (JsonException e)
        {
            throw new InvalidDataException($"{path} is not valid JSON: {e.Message}", e);
        }
        w.Sha256 = Convert.ToHexStringLower(SHA256.HashData(bytes));
        w.Path = path;
        var problems = w.Validate();
        if (problems.Count > 0)
        {
            throw new InvalidDataException($"{path}: " + string.Join("; ", problems));
        }
        return w;
    }

    public List<string> Validate()
    {
        var p = new List<string>();
        foreach (var dup in Rules.GroupBy(r => r.Id, StringComparer.Ordinal).Where(g => g.Count() > 1))
        {
            p.Add($"rule id \"{dup.Key}\" is used twice");
        }
        foreach (var r in Rules)
        {
            if (string.IsNullOrWhiteSpace(r.Id))
            {
                p.Add("a rule has no id");
                continue;
            }
            if (r.Severity is not ("high" or "medium" or "low"))
            {
                p.Add($"rule {r.Id}: severity must be high, medium or low");
            }
            if (r.Flag is not ("always" or "threshold" or "after_hours" or "baseline" or "silence"))
            {
                p.Add($"rule {r.Id}: flag must be always, threshold, after_hours, baseline or silence");
            }
            if (r.Flag == "threshold" && (r.Threshold is null || r.Threshold.Count < 1 || r.Threshold.WindowMinutes < 1))
            {
                p.Add($"rule {r.Id}: a threshold rule needs threshold.count and threshold.window_minutes");
            }
            try
            {
                r.Compile();
            }
            catch (ArgumentException e)
            {
                p.Add($"rule {r.Id}: the text pattern is not a valid regular expression ({e.Message})");
            }
        }
        if (!TimeOnly.TryParse(Site.BusinessHours.Start, System.Globalization.CultureInfo.InvariantCulture, out _)
            || !TimeOnly.TryParse(Site.BusinessHours.End, System.Globalization.CultureInfo.InvariantCulture, out _))
        {
            p.Add("site.business_hours start and end must be times like 06:00");
        }
        return p;
    }

    public IEnumerable<WatchRule> Enabled => Rules.Where(r => r.Enabled);

    public bool IsBusinessHours(DateTime local)
    {
        var start = TimeOnly.Parse(Site.BusinessHours.Start, System.Globalization.CultureInfo.InvariantCulture);
        var end = TimeOnly.Parse(Site.BusinessHours.End, System.Globalization.CultureInfo.InvariantCulture);
        var day = local.DayOfWeek.ToString()[..3];
        var t = TimeOnly.FromDateTime(local);
        return Site.BusinessHours.Days.Contains(day, StringComparer.OrdinalIgnoreCase) && t >= start && t < end;
    }

    public bool IsIgnoredAccount(string? user) =>
        user is not null && Site.IgnoreAccounts.Contains(user, StringComparer.OrdinalIgnoreCase);
}

public sealed class SiteSettings
{
    [JsonPropertyName("business_hours")] public BusinessHours BusinessHours { get; set; } = new();
    [JsonPropertyName("baseline_weeks")] public int BaselineWeeks { get; set; } = 6;
    [JsonPropertyName("privileged_accounts")] public string[] PrivilegedAccounts { get; set; } = [];
    [JsonPropertyName("service_accounts")] public string[] ServiceAccounts { get; set; } = [];
    [JsonPropertyName("critical_hosts")] public string[] CriticalHosts { get; set; } = [];
    [JsonPropertyName("ignore_accounts")] public string[] IgnoreAccounts { get; set; } = [];
}

public sealed class BusinessHours
{
    [JsonPropertyName("start")] public string Start { get; set; } = "06:00";
    [JsonPropertyName("end")] public string End { get; set; } = "18:00";
    [JsonPropertyName("days")] public string[] Days { get; set; } = ["Mon", "Tue", "Wed", "Thu", "Fri"];
}

public sealed class WatchRule
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("platform")] public string Platform { get; set; } = "";
    [JsonPropertyName("title")] public string Title { get; set; } = "";
    [JsonPropertyName("match")] public RuleMatch Match { get; set; } = new();
    [JsonPropertyName("severity")] public string Severity { get; set; } = "low";
    [JsonPropertyName("flag")] public string Flag { get; set; } = "always";
    [JsonPropertyName("threshold")] public RuleThreshold? Threshold { get; set; }
    [JsonPropertyName("nist")] public string[] Nist { get; set; } = [];
    [JsonPropertyName("sources")] public string[] Sources { get; set; } = [];
    [JsonPropertyName("enabled")] public bool Enabled { get; set; } = true;
    [JsonPropertyName("note")] public string? Note { get; set; }

    [JsonIgnore] public Regex? Text { get; private set; }
    [JsonIgnore] public HashSet<int> AllEventIds { get; private set; } = [];

    public bool IsWindows => Platform == "windows";

    internal void Compile()
    {
        Text = string.IsNullOrEmpty(Match.Text) ? null
            : new Regex(Match.Text, RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(250));
        AllEventIds = [.. Match.EventIds, .. Match.AnyOf.SelectMany(a => a.EventIds)];
    }

    public int Rank => Severity switch { "high" => 0, "medium" => 1, _ => 2 };
}

public sealed class RuleMatch
{
    [JsonPropertyName("event_ids")] public int[] EventIds { get; set; } = [];
    [JsonPropertyName("log")] public string? Log { get; set; }
    [JsonPropertyName("provider")] public string? Provider { get; set; }
    [JsonPropertyName("any_of")] public List<MatchSet> AnyOf { get; set; } = [];
    [JsonPropertyName("logon_types")] public int[] LogonTypes { get; set; } = [];
    [JsonPropertyName("text")] public string? Text { get; set; }
}

public sealed class MatchSet
{
    [JsonPropertyName("event_ids")] public int[] EventIds { get; set; } = [];
    [JsonPropertyName("log")] public string? Log { get; set; }
    [JsonPropertyName("provider")] public string? Provider { get; set; }
}

public sealed class RuleThreshold
{
    [JsonPropertyName("count")] public int Count { get; set; }
    [JsonPropertyName("window_minutes")] public int WindowMinutes { get; set; }
    [JsonPropertyName("group_by")] public string[] GroupBy { get; set; } = [];
}
