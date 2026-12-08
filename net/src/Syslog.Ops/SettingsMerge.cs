using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Syslog.Ops;

/// <summary>
/// Upgrades appsettings.json without losing anything: sections and keys that are new in this
/// release are added with their shipped defaults; everything already there keeps its value.
/// Also imports what the old server's config.ini already knows (e-mail, host names), once.
/// </summary>
public static class SettingsMerge
{
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };
    private static readonly JsonDocumentOptions Lenient = new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    public sealed record Result(string Json, List<string> Changes);

    /// <summary>Adds to <paramref name="installed"/> every section and key of <paramref name="shipped"/> it lacks.</summary>
    public static Result Merge(string installed, string shipped)
    {
        var mine = JsonNode.Parse(installed, documentOptions: Lenient)?.AsObject() ?? throw new InvalidDataException("appsettings.json is empty");
        var theirs = JsonNode.Parse(shipped, documentOptions: Lenient)?.AsObject() ?? throw new InvalidDataException("the new appsettings.json is empty");
        var changes = new List<string>();
        Add(mine, theirs, "", changes);
        return new Result(mine.ToJsonString(Indented), changes);
    }

    private static void Add(JsonObject mine, JsonObject theirs, string path, List<string> changes)
    {
        foreach (var (key, value) in theirs)
        {
            var name = path.Length == 0 ? key : path + ":" + key;
            var existing = mine.FirstOrDefault(p => string.Equals(p.Key, key, StringComparison.OrdinalIgnoreCase));
            if (existing.Key is null)
            {
                mine[key] = value?.DeepClone();
                changes.Add($"added {name}");
            }
            else if (existing.Value is JsonObject a && value is JsonObject b)
            {
                Add(a, b, name, changes);
            }
        }
    }

    // ── the old server's config.ini ──────────────────────────────────────

    /// <summary>Reads an INI file: section → key → value (keys lower case; ; and # start comments).</summary>
    public static Dictionary<string, Dictionary<string, string>> ReadIni(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var ini = new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, string>? section = null;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] is ';' or '#')
            {
                continue;
            }
            if (line[0] == '[' && line.EndsWith(']'))
            {
                section = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                ini[line[1..^1].Trim()] = section;
                continue;
            }
            var eq = line.IndexOf('=', StringComparison.Ordinal);
            if (section is null || eq <= 0)
            {
                continue;
            }
            section[line[..eq].Trim()] = line[(eq + 1)..].Trim();
        }
        return ini;
    }

    /// <summary>Where the old server keeps config.ini, most likely first.</summary>
    public static IEnumerable<string> OldConfigCandidates(string? oldDatabase)
    {
        yield return @"C:\ProgramData\SyslogServer\config.ini";
        if (!string.IsNullOrWhiteSpace(oldDatabase))
        {
            var d = Path.GetDirectoryName(oldDatabase);
            if (d is not null)
            {
                yield return Path.Combine(d, "config.ini");
            }
        }
        yield return @"C:\Syslog_Server\syslogServer_Standalone\config.ini";
        yield return @"C:\Syslog_Server\syslogServer_Standalone\app\config.ini";
        yield return @"C:\Syslog_Server\syslogServer_Standalone\app\syslog_server\config.ini";
    }

    /// <summary>
    /// Fills the Email section from config.ini [email], only when Witness has no sender address
    /// yet (so a later upgrade never overwrites what was set by hand). Returns what it did.
    /// </summary>
    public static List<string> ImportEmail(JsonObject settings, Dictionary<string, Dictionary<string, string>> ini)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(ini);
        var done = new List<string>();
        if (!ini.TryGetValue("email", out var e))
        {
            return done;
        }
        var email = settings["Email"] as JsonObject;
        if (email is null)
        {
            settings["Email"] = email = new JsonObject();
        }
        if (!string.IsNullOrWhiteSpace(email["From"]?.GetValue<string>()))
        {
            return done;
        }
        string Get(string k) => e.TryGetValue(k, out var v) ? v : "";
        var server = Get("smtp_server");
        var from = Get("from_address");
        var to = Get("to_addresses").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (server.Length == 0 || from.Length == 0 || to.Length == 0)
        {
            return done;
        }
        var tls = Get("smtp_tls").ToUpperInvariant() is "TRUE" or "YES" or "1" or "ON";
        email["Enabled"] = Get("enabled").ToUpperInvariant() is "TRUE" or "YES" or "1" or "ON";
        email["Server"] = server;
        email["Port"] = int.TryParse(Get("smtp_port"), NumberStyles.None, CultureInfo.InvariantCulture, out var port) ? port : 25;
        email["Security"] = tls ? "StartTls" : "None";
        email["Username"] = Get("username");
        email["Password"] = Get("password");
        email["From"] = from;
        email["To"] = new JsonArray(to.Select(t => (JsonNode?)JsonValue.Create(t)).ToArray());
        done.Add($"e-mail settings from config.ini: {server}:{email["Port"]}, from {from} to {string.Join(", ", to)}" +
                 (Get("username").Length > 0 ? $", signing in as {Get("username")}" : ", no sign-in") +
                 ((bool)email["Enabled"]! ? "" : " (e-mail was disabled there, so it stays disabled here)"));
        return done;
    }

    /// <summary>Copies config.ini [hostname] "address = name" lines into Hosts:Aliases when Witness has none yet.</summary>
    public static List<string> ImportAliases(JsonObject settings, Dictionary<string, Dictionary<string, string>> ini)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(ini);
        var done = new List<string>();
        if (!ini.TryGetValue("hostname", out var h))
        {
            return done;
        }
        var pairs = h.Where(kv => IPAddress.TryParse(kv.Key, out _) && kv.Value.Length > 0).ToList();
        if (pairs.Count == 0)
        {
            return done;
        }
        var hosts = settings["Hosts"] as JsonObject;
        if (hosts is null)
        {
            settings["Hosts"] = hosts = new JsonObject();
        }
        if (hosts["Aliases"] is JsonObject existing && existing.Count > 0)
        {
            return done;
        }
        var aliases = new JsonObject();
        foreach (var (ip, name) in pairs)
        {
            aliases[ip] = name;
        }
        hosts["Aliases"] = aliases;
        done.Add($"{pairs.Count} host name(s) from config.ini: {string.Join(", ", pairs.Take(5).Select(p => $"{p.Key} = {p.Value}"))}{(pairs.Count > 5 ? ", ..." : "")}");
        return done;
    }

    public static string Format(JsonObject o) => (o ?? throw new ArgumentNullException(nameof(o))).ToJsonString(Indented);
}
