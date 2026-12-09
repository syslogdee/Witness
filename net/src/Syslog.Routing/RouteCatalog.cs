using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Syslog.Core;

namespace Syslog.Routing;

#pragma warning disable CA1819 // collections bound from routes.json
#pragma warning disable CA2227

/// <summary>
/// The routing catalog (routes.json): an ordered list of rules. Each enabled rule whose
/// conditions all match runs its actions in order; a Stop action halts later rules for that
/// message. Loaded once and swapped atomically by <see cref="Router"/> when the file changes.
/// </summary>
public sealed class RouteCatalog
{
    [JsonPropertyName("catalog_version")] public int CatalogVersion { get; set; }
    [JsonPropertyName("rules")] public List<RouteRule> Rules { get; set; } = [];

    /// <summary>SHA-256 of the file as loaded, so the router can tell when it changed.</summary>
    [JsonIgnore] public string Sha256 { get; private set; } = "";
    [JsonIgnore] public string Path { get; private set; } = "";

    private static readonly JsonSerializerOptions Options = new()
    {
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        PropertyNameCaseInsensitive = true,
    };

    /// <summary>Loads and checks the catalog; throws with a plain message on any mistake.</summary>
    public static RouteCatalog Load(string path)
    {
        var bytes = File.ReadAllBytes(path);
        RouteCatalog c;
        try
        {
            c = JsonSerializer.Deserialize<RouteCatalog>(bytes, Options) ?? throw new InvalidDataException("empty file");
        }
        catch (JsonException e)
        {
            throw new InvalidDataException($"{path} is not valid JSON: {e.Message}", e);
        }
        c.Sha256 = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(bytes));
        c.Path = path;
        var problems = c.Validate();
        if (problems.Count > 0)
        {
            throw new InvalidDataException($"{path}: " + string.Join("; ", problems));
        }
        return c;
    }

    public List<string> Validate()
    {
        var problems = new List<string>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < Rules.Count; i++)
        {
            var r = Rules[i];
            if (string.IsNullOrWhiteSpace(r.Id))
            {
                problems.Add($"rule #{i} has no id");
                continue;
            }
            if (!ids.Add(r.Id))
            {
                problems.Add($"rule id \"{r.Id}\" is used twice");
            }
            foreach (var cond in r.Conditions)
            {
                try
                {
                    cond.Compile();
                }
                catch (ArgumentException e)
                {
                    problems.Add($"rule {r.Id}: {e.Message}");
                }
            }
            if (r.Actions.Count == 0)
            {
                // Not an error: a draft rule may be saved before any action is added.
                // Surfaced separately by Warnings() so the UI can hint without blocking.
                continue;
            }
            for (var a = 0; a < r.Actions.Count; a++)
            {
                var type = r.Actions[a].Type;
                if (string.IsNullOrWhiteSpace(type))
                {
                    problems.Add($"rule {r.Id} action #{a}: no type");
                }
                else if (!RouteRule.KnownActionTypes.Contains(type))
                {
                    problems.Add($"rule {r.Id} action #{a}: unknown type \"{type}\"");
                }
            }
        }
        return problems;
    }

    /// <summary>Non-blocking advisories (not errors). Currently: rules with no actions, which
    /// are valid to save as drafts but do nothing until an action is attached.</summary>
    public List<string> Warnings()
    {
        var warnings = new List<string>();
        foreach (var r in Rules)
        {
            if (r.Actions.Count == 0)
            {
                warnings.Add($"rule {(string.IsNullOrWhiteSpace(r.Id) ? r.Name : r.Id)} has no actions yet (draft)");
            }
        }
        return warnings;
    }

    /// <summary>Enabled rules in rank order (rank ascending; ties keep file order).</summary>
    public IReadOnlyList<RouteRule> EnabledInRankOrder() =>
        Rules.Where(r => r.Enabled).OrderBy(r => r.Rank).ToList();
}

/// <summary>One routing rule: conditions gate the actions.</summary>
public sealed class RouteRule
{
    public static readonly HashSet<string> KnownActionTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "forward", "logfile", "email", "webhook", "runprogram", "collect", "stop",
    };

    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("enabled")] public bool Enabled { get; set; } = true;
    [JsonPropertyName("rank")] public int Rank { get; set; }

    /// <summary>Optimistic-concurrency version. Inert for file-based catalogs (0); the DB store
    /// sets it so an editor can detect that the rule changed underneath it.</summary>
    [JsonPropertyName("version")] public long Version { get; set; }

    /// <summary>Kiwi-style flood protection. Recorded for parity/inspection; the stateless
    /// router does not enforce it (that needs per-rule counters, a later phase).</summary>
    [JsonPropertyName("flood")] public FloodProtection? Flood { get; set; }

    public List<RouteCondition> Conditions { get; set; } = [];
    public List<RouteAction> Actions { get; set; } = [];

    /// <summary>True when every condition matches the record, in order, short-circuiting.</summary>
    public bool Matches(in RouteRecordContext ctx)
    {
        foreach (var c in Conditions)
        {
            if (!c.Matches(ctx))
            {
                return false;
            }
        }
        return true;
    }
}

/// <summary>Kiwi-style condition: a field, an operator, and one or more values.</summary>
public sealed class RouteCondition
{
    [JsonPropertyName("field")] public string Field { get; set; } = "";
    [JsonPropertyName("op")] public string Operator { get; set; } = "=";
    public List<string> Values { get; set; } = [];

    [JsonIgnore] private Func<RouteRecordContext, bool>? _predicate;

    public void Compile()
    {
        if (string.IsNullOrWhiteSpace(Field))
        {
            throw new ArgumentException("condition has no field");
        }
        if (Values.Count == 0)
        {
            throw new ArgumentException($"condition on \"{Field}\" has no values");
        }
        _predicate = Operator.ToLowerInvariant() switch
        {
            "=" or "==" or "equals" => ctx => Equal(ctx, Field, Values),
            "!=" or "notequals" => ctx => !Equal(ctx, Field, Values),
            "contains" => ctx => Text(ctx, Field) is { } v && Values.Exists(x => v.Contains(x, StringComparison.OrdinalIgnoreCase)),
            "!contains" => ctx => Text(ctx, Field) is { } v && !Values.Exists(x => v.Contains(x, StringComparison.OrdinalIgnoreCase)),
            "startswith" or "starts_with" => ctx => Text(ctx, Field) is { } v && Values.Exists(x => v.StartsWith(x, StringComparison.OrdinalIgnoreCase)),
            "endswith" or "ends_with" => ctx => Text(ctx, Field) is { } v && Values.Exists(x => v.EndsWith(x, StringComparison.OrdinalIgnoreCase)),
            "in" or "anyof" or "any_of" => ctx => Equal(ctx, Field, Values),
            "regex" or "matches" => ctx => RegexMatch(ctx, Field, Values),
            "gt" or ">" => ctx => Numeric(ctx, Field, Values, static c => c > 0),
            "lt" or "<" => ctx => Numeric(ctx, Field, Values, static c => c < 0),
            "ge" or ">=" => ctx => Numeric(ctx, Field, Values, static c => c >= 0),
            "le" or "<=" => ctx => Numeric(ctx, Field, Values, static c => c <= 0),
            _ => throw new ArgumentException($"condition on \"{Field}\" uses unknown operator \"{Operator}\""),
        };
    }

    internal bool Matches(in RouteRecordContext ctx) => _predicate?.Invoke(ctx) ?? true;

    private static string? Text(in RouteRecordContext ctx, string field) => ctx.Get(field);

    private static bool Equal(in RouteRecordContext ctx, string field, List<string> values) =>
        Text(ctx, field) is { } v && values.Exists(x => string.Equals(v, x, StringComparison.OrdinalIgnoreCase));

    private static bool RegexMatch(in RouteRecordContext ctx, string field, List<string> patterns)
    {
        if (Text(ctx, field) is not { } v)
        {
            return false;
        }
        foreach (var p in patterns)
        {
            if (Regex.IsMatch(v, p, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)))
            {
                return true;
            }
        }
        return false;
    }

    private static bool Numeric(in RouteRecordContext ctx, string field, List<string> values, Func<int, bool> cmp)
    {
        if (Text(ctx, field) is not { } v)
        {
            return false;
        }
        if (double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out var left)
            && double.TryParse(values[0], NumberStyles.Float, CultureInfo.InvariantCulture, out var right))
        {
            return cmp(left.CompareTo(right));
        }
        return cmp(string.Compare(v, values[0], StringComparison.OrdinalIgnoreCase));
    }
}

/// <summary>One action executed when a rule matches.</summary>
public sealed class RouteAction
{
    [JsonPropertyName("type")] public string Type { get; set; } = "";

    [JsonPropertyName("host")] public string? Host { get; set; }
    [JsonPropertyName("port")] public int? Port { get; set; }
    [JsonPropertyName("protocol")] public string? Protocol { get; set; }
    [JsonPropertyName("format")] public string? Format { get; set; }
    [JsonPropertyName("path")] public string? Path { get; set; }
    [JsonPropertyName("to")] public string? To { get; set; }
    [JsonPropertyName("subject")] public string? Subject { get; set; }
    [JsonPropertyName("url")] public string? Url { get; set; }
    [JsonPropertyName("program")] public string? Program { get; set; }
    [JsonPropertyName("arguments")] public string? Arguments { get; set; }
}

/// <summary>Kiwi's flood protection (recorded; not enforced by this stateless phase).</summary>
public sealed class FloodProtection
{
    [JsonPropertyName("count")] public int Count { get; set; }
    [JsonPropertyName("window_minutes")] public int WindowMinutes { get; set; }
}

/// <summary>Read-only view over one message for condition evaluation.</summary>
public readonly struct RouteRecordContext
{
    private readonly SyslogRecord _r;

    public RouteRecordContext(SyslogRecord record) => _r = record;

    public SyslogRecord Record => _r;

    public string? Get(string field) => field.ToLowerInvariant() switch
    {
        "hostname" or "host" => _r.Hostname,
        "sourceip" or "source_ip" or "ip" => _r.SourceIp,
        "appname" or "app_name" or "application" => _r.AppName,
        "procid" or "proc_id" => _r.ProcId,
        "msgid" or "msg_id" => _r.MsgId,
        "facility" => _r.Facility?.ToString(CultureInfo.InvariantCulture),
        "severity" => _r.Severity?.ToString(CultureInfo.InvariantCulture),
        "eventid" or "event_id" => _r.EventId?.ToString(CultureInfo.InvariantCulture),
        "message" or "text" => _r.Message,
        "raw" => Encoding.UTF8.GetString(_r.Raw),
        _ => null,
    };
}
