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
    [JsonPropertyName("correlations")] public List<Correlation> Correlations { get; set; } = [];

    /// <summary>SHA-256 of the file as loaded, recorded in the audit log when it changes.</summary>
    [JsonIgnore] public string Sha256 { get; private set; } = "";
    [JsonIgnore] public string Path { get; private set; } = "";

    private static readonly JsonSerializerOptions Options = new() { ReadCommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    /// <summary>
    /// The site's own choices (watchlist-site.json in the data folder), laid over every watchlist that
    /// is loaded. Set once when the program starts; null means there are none.
    /// </summary>
    public static string? SiteFile { get; set; }

    /// <summary>The site's choices that were laid over this watchlist (empty if none).</summary>
    [JsonIgnore] public WatchlistSite Choices { get; private set; } = new();

    /// <summary>Loads and checks the catalog, with the site's choices laid over it; throws with a plain message on any mistake.</summary>
    public static Watchlist Load(string path) => Load(path, SiteFile);

    /// <summary>The same, with the site's choices taken from a given file (null: none).</summary>
    public static Watchlist Load(string path, string? siteFile)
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
        var site = siteFile is not null && File.Exists(siteFile) ? File.ReadAllBytes(siteFile) : [];
        if (site.Length > 0)
        {
            w.Choices = WatchlistSite.Parse(site);
            w.Choices.Apply(w);
        }
        // The fingerprint covers the site's choices too, so a change made in the console is noticed and recorded like an edit of the file.
        w.Sha256 = Convert.ToHexStringLower(SHA256.HashData(site.Length == 0 ? bytes : [.. bytes, .. site]));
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
            if (r.Flag is not ("always" or "threshold" or "after_hours" or "baseline" or "silence" or "context"))
            {
                p.Add($"rule {r.Id}: flag must be always, threshold, after_hours, baseline, silence or context");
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
        var ids = Rules.Select(r => r.Id).ToHashSet(StringComparer.Ordinal);
        foreach (var c in Correlations)
        {
            var where = $"correlation {c.Id}";
            if (string.IsNullOrWhiteSpace(c.Id) || ids.Contains(c.Id) || Correlations.Count(x => x.Id == c.Id) > 1)
            {
                p.Add($"{where}: the id must be set and differ from every rule and other correlation");
            }
            if (c.Kind is not ("sequence" or "distinct"))
            {
                p.Add($"{where}: kind must be sequence or distinct");
            }
            if (c.Severity is not ("high" or "medium" or "low"))
            {
                p.Add($"{where}: severity must be high, medium or low");
            }
            foreach (var id in c.First.Concat(c.Then).Where(x => !x.StartsWith('*') && !ids.Contains(x)))
            {
                p.Add($"{where}: no rule called {id}");
            }
            if (c.First.Length == 0 || (c.Kind == "sequence" && c.Then.Length == 0))
            {
                p.Add($"{where}: first (and, for a sequence, then) must name rules");
            }
            if (c.WithinMinutes < 1 || c.FirstCount < 1 || (c.Kind == "distinct" && (c.DistinctCount < 2 || c.Distinct is not ("user" or "host" or "source_ip"))))
            {
                p.Add($"{where}: within_minutes and first_count must be at least 1; a distinct correlation needs distinct (user, host or source_ip) and distinct_count of 2 or more");
            }
            if (c.Same.Any(f => f is not ("user" or "host" or "source_ip")))
            {
                p.Add($"{where}: same may only list user, host and source_ip");
            }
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

    /// <summary>
    /// Whether an account is left out of a rule: ignored accounts (SYSTEM and the like) for
    /// threshold, after-hours and baseline rules; service accounts for after-hours and baseline;
    /// privileged accounts for baseline.
    /// </summary>
    public bool Excludes(WatchRule r, string? user)
    {
        ArgumentNullException.ThrowIfNull(r);
        if (user is null)
        {
            return false;
        }
        if (r.Flag is "after_hours" or "threshold" or "baseline" && IsIgnoredAccount(user))
        {
            return true;
        }
        if (r.Flag is "after_hours" or "baseline" && Site.ServiceAccounts.Contains(user, StringComparer.OrdinalIgnoreCase))
        {
            return true;
        }
        return r.Flag == "baseline" && Site.PrivilegedAccounts.Contains(user, StringComparer.OrdinalIgnoreCase);
    }

    public bool IsIgnoredAccount(string? user) =>
        user is not null && Site.IgnoreAccounts.Contains(user, StringComparer.OrdinalIgnoreCase);
}

/// <summary>
/// A pattern across rules. sequence: at least first_count hits of the "first" rules, then a hit of
/// a "then" rule, within within_minutes, with the same values for the "same" fields ("*high" in
/// then = any other high-severity rule). distinct: hits of the "first" rules from one "same" key
/// for at least distinct_count different values of "distinct" within within_minutes.
/// </summary>
public sealed class Correlation
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("title")] public string Title { get; set; } = "";
    [JsonPropertyName("kind")] public string Kind { get; set; } = "sequence";
    [JsonPropertyName("first")] public string[] First { get; set; } = [];
    [JsonPropertyName("first_count")] public int FirstCount { get; set; } = 1;
    [JsonPropertyName("then")] public string[] Then { get; set; } = [];
    [JsonPropertyName("within_minutes")] public int WithinMinutes { get; set; } = 30;
    [JsonPropertyName("same")] public string[] Same { get; set; } = [];
    [JsonPropertyName("distinct")] public string? Distinct { get; set; }
    [JsonPropertyName("distinct_count")] public int DistinctCount { get; set; }
    [JsonPropertyName("severity")] public string Severity { get; set; } = "high";
    [JsonPropertyName("nist")] public string[] Nist { get; set; } = [];
    [JsonPropertyName("sources")] public string[] Sources { get; set; } = [];
    [JsonPropertyName("enabled")] public bool Enabled { get; set; } = true;
    [JsonPropertyName("note")] public string? Note { get; set; }

    /// <summary>The rule a correlation's findings are reported under.</summary>
    public WatchRule AsRule() => new()
    {
        Id = Id, Title = Title, Severity = Severity, Flag = "correlation", Platform = "any", Nist = Nist, Sources = Sources, Note = Note,
    };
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
