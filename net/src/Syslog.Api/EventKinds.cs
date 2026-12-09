using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Syslog.Api;

#pragma warning disable CA1819 // arrays bound from the embedded list

/// <summary>How one kind of event is recognised in a stored message.</summary>
public sealed class KindWhere
{
    /// <summary>Program names (lower case). Empty means any program.</summary>
    [JsonPropertyName("program")] public string[] Program { get; set; } = [];
    /// <summary>The message contains any one of these, exactly as written. Empty means any message of the program.</summary>
    [JsonPropertyName("contains")] public string[] Contains { get; set; } = [];
    [JsonPropertyName("audit_type")] public string[] AuditType { get; set; } = [];
    [JsonPropertyName("audit_key")] public string[] AuditKey { get; set; } = [];
    /// <summary>"failed" or "success": the audit record's result, when the kind is only one of them.</summary>
    [JsonPropertyName("res")] public string? Res { get; set; }
    /// <summary>Cisco "FACILITY-MNEMONIC" pairs; "FACILITY-*" is every message of the facility.</summary>
    [JsonPropertyName("cisco")] public string[] Cisco { get; set; } = [];

    [JsonIgnore] public bool IsAudit => AuditType.Length > 0 || AuditKey.Length > 0;
    [JsonIgnore] public bool IsCisco => Cisco.Length > 0;
    [JsonIgnore] public bool IsText => !IsAudit && !IsCisco;
}

/// <summary>One kind of event worth collecting from a RHEL host or a network device.</summary>
public sealed class EventKind
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("platform")] public string Platform { get; set; } = "";
    [JsonPropertyName("category")] public string Category { get; set; } = "";
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("note")] public string? Note { get; set; }
    [JsonPropertyName("search")] public string? Search { get; set; }
    [JsonPropertyName("where")] public KindWhere Where { get; set; } = new();
    /// <summary>Whole frames as a host would send them; the rules are tried against these.</summary>
    [JsonPropertyName("examples")] public string[] Examples { get; set; } = [];

    /// <summary>Where it comes from, in a few words, for the console.</summary>
    [JsonIgnore] public string Origin =>
        Where.AuditKey.Length > 0 ? "audit key " + Where.AuditKey[0] + (Where.AuditKey.Length > 1 ? ", ..." : "")
        : Where.AuditType.Length > 0 ? "audit " + Where.AuditType[0] + (Where.AuditType.Length > 1 ? ", ..." : "")
        : Where.IsCisco ? "%" + Where.Cisco[0] + (Where.Cisco.Length > 1 ? ", ..." : "")
        : Where.Program.Length > 0 ? string.Join(", ", Where.Program.Take(3)) + (Where.Program.Length > 3 ? ", ..." : "")
        : "any program";
}

/// <summary>What the counting query reduces a message to. <see cref="EventKinds.ShapeOf"/> and
/// <see cref="EventKinds.ShapeSql"/> must always agree: one runs on a single message, the other in the database.</summary>
public readonly record struct Shape(string Class, string? App, string? MsgId, string? AuditType, string? AuditKey, string? Res, int? Tag);

/// <summary>
/// The list of RHEL and network-device event kinds, and the two ways of recognising them: in
/// PostgreSQL (one pass over the period, grouped) and here (for the newest message of each group
/// and for the examples).
/// </summary>
public static partial class EventKinds
{
    private sealed class ListFile
    {
        [JsonPropertyName("kinds")] public List<EventKind> Kinds { get; set; } = [];
    }

    private static readonly Lazy<IReadOnlyList<EventKind>> Loaded = new(() =>
    {
        using var s = typeof(EventKinds).Assembly.GetManifestResourceStream("recommended-other-events.json")
                      ?? throw new InvalidOperationException("the list of event kinds is missing from the program");
        var kinds = JsonSerializer.Deserialize<ListFile>(s)!.Kinds;
        foreach (var k in kinds)
        {
            if (k.Where.IsText && k.Where.Program.Length == 0 && k.Where.Contains.Length == 0)
            {
                throw new InvalidOperationException($"event kind {k.Id} would match every message");
            }
        }
        return kinds;
    });

    public static IReadOnlyList<EventKind> All => Loaded.Value;

    private static readonly Lazy<EventKind[]> Text = new(() => All.Where(k => k.Where.IsText).ToArray());

    [GeneratedRegex(@" key=""?([A-Za-z0-9_.-]+)", RegexOptions.CultureInvariant)]
    private static partial Regex KeyRe();

    /// <summary>Reduces one stored message to its shape, exactly as <see cref="ShapeSql"/> does.</summary>
    public static Shape ShapeOf(string? appName, string? msgId, string? message)
    {
        message ??= "";
        if (message.Contains("msg=audit(", StringComparison.Ordinal))
        {
            string? type = null;
            var i = message.IndexOf("type=", StringComparison.Ordinal);
            if (i >= 0)
            {
                var rest = message.AsSpan(i + 5, Math.Min(40, message.Length - i - 5));
                var sp = rest.IndexOf(' ');
                type = (sp >= 0 ? rest[..sp] : rest).ToString();
            }
            var key = message.Contains(" key=", StringComparison.Ordinal) && KeyRe().Match(message) is { Success: true } m ? m.Groups[1].Value : null;
            var res = message.Contains("res=failed", StringComparison.Ordinal) ? "failed"
                    : message.Contains("res=success", StringComparison.Ordinal) ? "success" : null;
            return new Shape("audit", null, null, type, key, res, null);
        }
        if (msgId is not null && appName is not null && IsUpper(appName) && IsUpper(msgId))
        {
            return new Shape("cisco", appName, msgId, null, null, null, null);
        }
        var app = appName is null ? "" : appName.Length <= 40 ? appName.ToLowerInvariant() : "(other)";
        return new Shape("other", app, null, null, null, null, TextTag(app, message));
    }

    // PostgreSQL's upper() leaves digits and punctuation alone, as this does.
    private static bool IsUpper(string s) => string.Equals(s, s.ToUpperInvariant(), StringComparison.Ordinal);

    private static int? TextTag(string app, string message)
    {
        var kinds = Text.Value;
        for (var i = 0; i < kinds.Length; i++)
        {
            var w = kinds[i].Where;
            if ((w.Program.Length == 0 || Array.IndexOf(w.Program, app) >= 0)
                && (w.Contains.Length == 0 || w.Contains.Any(n => message.Contains(n, StringComparison.Ordinal))))
            {
                return i;
            }
        }
        return null;
    }

    /// <summary>The kind a shape belongs to, or null if the list has none for it.</summary>
    public static EventKind? Classify(Shape s)
    {
        switch (s.Class)
        {
            case "audit":
                // A keyed record is the event the audit rule was written for; everything else goes by its type.
                if (s.AuditType == "SYSCALL" && s.AuditKey is { } key)
                {
                    return All.FirstOrDefault(k => k.Where.AuditKey.Contains(key, StringComparer.Ordinal))
                        ?? All.FirstOrDefault(k => k.Where.AuditKey.Any(p => key.StartsWith(p + "-", StringComparison.Ordinal) || key.StartsWith(p + "_", StringComparison.Ordinal)));
                }
                return s.AuditType is null ? null
                    : All.FirstOrDefault(k => k.Where.AuditType.Contains(s.AuditType, StringComparer.Ordinal) && (k.Where.Res is null || k.Where.Res == s.Res));
            case "cisco":
                return All.FirstOrDefault(k => k.Where.Cisco.Contains(s.App + "-" + s.MsgId, StringComparer.Ordinal))
                    ?? All.FirstOrDefault(k => k.Where.Cisco.Contains(s.App + "-*", StringComparer.Ordinal));
            default:
                return s.Tag is int t && t >= 0 && t < Text.Value.Length ? Text.Value[t] : null;
        }
    }

    /// <summary>What to call a shape the list has no kind for.</summary>
    public static string Label(Shape s) => s.Class switch
    {
        "audit" when s.AuditType == "SYSCALL" && s.AuditKey is not null => $"audit key \"{s.AuditKey}\"",
        "audit" => "audit record " + (s.AuditType ?? "(no type)"),
        "cisco" => $"%{s.App}-{s.MsgId}",
        _ => string.IsNullOrEmpty(s.App) ? "(no program name)" : s.App,
    };

    private static string Lit(string s)
    {
        if (s.Any(char.IsControl))
        {
            throw new InvalidOperationException("control character in the list of event kinds");
        }
        return "'" + s.Replace("'", "''", StringComparison.Ordinal) + "'";
    }

    private static string TagCase(IEnumerable<int> kinds)
    {
        var sb = new StringBuilder("CASE");
        var any = false;
        foreach (var i in kinds)
        {
            any = true;
            var needles = Text.Value[i].Where.Contains;
            if (needles.Length == 0)
            {
                sb.Append(CultureInfo.InvariantCulture, $" WHEN TRUE THEN {i}");
                break;                  // every message of the program: nothing after this can be reached
            }
            sb.Append(" WHEN ").AppendJoin(" OR ", needles.Select(n => $"strpos(message, {Lit(n)}) > 0")).Append(CultureInfo.InvariantCulture, $" THEN {i}");
        }
        return any ? sb.Append(" END").ToString() : "NULL::int";
    }

    private static readonly Lazy<string> Sql = new(() =>
    {
        var text = Text.Value;
        var all = Enumerable.Range(0, text.Length).ToList();
        var tag = new StringBuilder("CASE CASE WHEN app_name IS NULL THEN '' WHEN length(app_name) <= 40 THEN lower(app_name) ELSE '(other)' END");
        foreach (var p in text.SelectMany(k => k.Where.Program).Distinct(StringComparer.Ordinal))
        {
            tag.Append(" WHEN ").Append(Lit(p)).Append(" THEN ")
               .Append(TagCase(all.Where(i => text[i].Where.Program.Length == 0 || Array.IndexOf(text[i].Where.Program, p) >= 0)));
        }
        tag.Append(" ELSE ").Append(TagCase(all.Where(i => text[i].Where.Program.Length == 0))).Append(" END");
        return $"""
            SELECT received_at, hostname, source_ip,
                   CASE WHEN a THEN 'audit' WHEN c THEN 'cisco' ELSE 'other' END AS cls,
                   CASE WHEN a THEN NULL WHEN c THEN app_name WHEN app_name IS NULL THEN '' WHEN length(app_name) <= 40 THEN lower(app_name) ELSE '(other)' END AS app,
                   CASE WHEN c THEN msg_id END AS mid,
                   CASE WHEN a AND strpos(message, 'type=') > 0 THEN split_part(substr(message, strpos(message, 'type=') + 5, 40), ' ', 1) END AS atype,
                   CASE WHEN a AND strpos(message, ' key=') > 0 THEN substring(message from ' key="?([A-Za-z0-9_.-]+)') END AS akey,
                   CASE WHEN a THEN CASE WHEN strpos(message, 'res=failed') > 0 THEN 'failed' WHEN strpos(message, 'res=success') > 0 THEN 'success' END END AS res,
                   CASE WHEN NOT a AND NOT c THEN {tag} END AS tag
              FROM (SELECT m.*, NOT a AND msg_id IS NOT NULL AND app_name IS NOT NULL AND app_name = upper(app_name) AND msg_id = upper(msg_id) AS c
                      FROM (SELECT received_at, hostname, source_ip, app_name, msg_id, coalesce(message, '') AS message,
                                   strpos(coalesce(message, ''), 'msg=audit(') > 0 AS a
                              FROM syslog.messages
                             WHERE received_at > now() - make_interval(days => @d) AND event_id IS NULL) m) q
            """;
    });

    /// <summary>
    /// A SELECT giving received_at, hostname, source_ip and the shape columns (cls, app, mid, atype,
    /// akey, res, tag) of every message without a Windows event ID in the last @d days.
    /// The text in it comes only from the list built into the program.
    /// </summary>
    public static string ShapeSql => Sql.Value;
}
