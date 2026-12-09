using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Syslog.Routing;

/// <summary>
/// Imports a Kiwi Syslog Server NG configuration backup into a <see cref="RouteCatalog"/>.
///
/// The backup container (reverse-engineered, see the project's migration notes) is:
///   u16 BE version(=1) | salt[16] | iv[16] | AES-256-CBC-PKCS7 ciphertext | HMAC-SHA256[32]
/// Keys: PBKDF2-HMAC-SHA512(password, salt, 100k, 64) -> AES key[0..32] | HMAC key[32..64].
/// HMAC covers version||salt||iv||ciphertext. The plaintext is a ZIP of JSON settings.
///
/// The inner JSON is a serialized object graph whose exact shape varies by version, so mapping is
/// deliberately tolerant: rules are recognized by shape, comparisons/fields/actions are matched by
/// name (case-insensitive) with numeric-enum fallback, and anything not understood is reported in
/// <see cref="ImportResult.Warnings"/> instead of aborting. This imports the common 80% and tells
/// the operator exactly what needs manual attention.
/// </summary>
public static class KiwiConfigImporter
{
    private const int SaltLen = 16;
    private const int IvLen = 16;
    private const int HmacLen = 32;
    private const int Iterations = 100_000;

    /// <summary>Decrypts a backup (raw bytes or Base64 text) to the inner ZIP bytes.
    /// Throws <see cref="InvalidDataException"/> on wrong password / tampering / bad container.</summary>
    public static byte[] Decrypt(byte[] container, string password)
    {
        var blob = MaybeBase64(container);
        if (blob.Length < 2 + SaltLen + IvLen + 16 + HmacLen)
        {
            throw new InvalidDataException("backup is too short to be a valid container");
        }
        var version = (blob[0] << 8) | blob[1];
        if (version != 1)
        {
            throw new InvalidDataException($"unsupported backup container version {version}");
        }
        var salt = blob.AsSpan(2, SaltLen).ToArray();
        var iv = blob.AsSpan(2 + SaltLen, IvLen).ToArray();
        var cipherLen = blob.Length - (2 + SaltLen + IvLen) - HmacLen;
        var cipher = blob.AsSpan(2 + SaltLen + IvLen, cipherLen).ToArray();
        var tag = blob.AsSpan(blob.Length - HmacLen, HmacLen).ToArray();

        var keyMaterial = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password), salt, Iterations, HashAlgorithmName.SHA512, 64);
        var aesKey = keyMaterial.AsSpan(0, 32).ToArray();
        var hmacKey = keyMaterial.AsSpan(32, 32).ToArray();

        var header = blob.AsSpan(0, blob.Length - HmacLen).ToArray();
        var mac = HMACSHA256.HashData(hmacKey, header);
        if (!CryptographicOperations.FixedTimeEquals(mac, tag))
        {
            throw new InvalidDataException("backup integrity check failed: wrong password or tampered file");
        }

        using var aes = Aes.Create();
        aes.Key = aesKey;
        aes.IV = iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        using var dec = aes.CreateDecryptor();
        return dec.TransformFinalBlock(cipher, 0, cipher.Length);
    }

    /// <summary>Decrypts and maps a backup to a routing catalog plus a report.</summary>
    public static ImportResult Import(byte[] container, string password)
    {
        var zip = Decrypt(container, password);
        return ParseZip(zip);
    }

    /// <summary>Maps an already-decrypted ZIP (or raw JSON) to rules. Used by tests directly.</summary>
    public static ImportResult ParseZip(byte[] zipOrJson)
    {
        var result = new ImportResult();
        var docs = ReadDocuments(zipOrJson, result);
        foreach (var (name, root) in docs)
        {
            var n = 0;
            foreach (var candidate in FindRuleObjects(root))
            {
                var rule = MapRule(candidate, result, $"{name}#{++n}");
                if (rule is not null)
                {
                    result.Rules.Add(rule);
                }
            }
        }
        // Assign ranks if the source didn't give usable ones, preserving document order.
        var rank = 0;
        foreach (var rule in result.Rules)
        {
            if (rule.Rank == 0)
            {
                rule.Rank = ++rank;
            }
        }
        return result;
    }

    private static List<(string Name, JsonElement Root)> ReadDocuments(byte[] data, ImportResult result)
    {
        var docs = new List<(string, JsonElement)>();
        if (data.Length >= 2 && data[0] == (byte)'P' && data[1] == (byte)'K')
        {
            using var zip = new ZipArchive(new MemoryStream(data), ZipArchiveMode.Read);
            foreach (var entry in zip.Entries)
            {
                if (!entry.Name.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                using var s = entry.Open();
                using var r = new StreamReader(s, Encoding.UTF8);
                var text = r.ReadToEnd();
                TryAddDoc(text, entry.FullName, docs, result);
            }
        }
        else
        {
            TryAddDoc(Encoding.UTF8.GetString(data), "payload", docs, result);
        }
        return docs;
    }

    private static void TryAddDoc(string text, string name, List<(string, JsonElement)> docs, ImportResult result)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            docs.Add((name, doc.RootElement.Clone()));
        }
        catch (JsonException e)
        {
            result.Warnings.Add($"{name}: not valid JSON ({e.Message})");
        }
    }

    /// <summary>Walks the JSON tree collecting objects that look like a rule
    /// (a name plus a non-empty conditions array and/or actions array).</summary>
    private static IEnumerable<JsonElement> FindRuleObjects(JsonElement root)
    {
        var stack = new Stack<JsonElement>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            var el = stack.Pop();
            switch (el.ValueKind)
            {
                case JsonValueKind.Object:
                    if (LooksLikeRule(el))
                    {
                        yield return el;
                        // don't descend into a rule's children looking for nested rules
                        continue;
                    }
                    foreach (var p in el.EnumerateObject())
                    {
                        stack.Push(p.Value);
                    }
                    break;
                case JsonValueKind.Array:
                    foreach (var item in el.EnumerateArray())
                    {
                        stack.Push(item);
                    }
                    break;
            }
        }
    }

    private static bool LooksLikeRule(JsonElement el)
    {
        var hasName = Prop(el, "Name", "RuleName", "logRuleName") is not null;
        var hasCond = Prop(el, "Conditions", "LogRuleConditions", "RuleConditions") is { ValueKind: JsonValueKind.Array };
        var hasActs = Prop(el, "Actions", "LogRuleActions", "RuleActions") is { ValueKind: JsonValueKind.Array };
        return hasName && (hasCond || hasActs);
    }

    private static RouteRule? MapRule(JsonElement el, ImportResult result, string where)
    {
        var rule = new RouteRule
        {
            Id = "kiwi-" + ToId(where),
            Name = (Str(Prop(el, "Name", "RuleName", "logRuleName")) ?? where).Trim(),
            Enabled = Bool(Prop(el, "IsEnabled", "Enabled")) ?? true,
            Rank = Int(Prop(el, "Rank")) ?? 0,
        };

        var conds = Prop(el, "Conditions", "LogRuleConditions", "RuleConditions");
        if (conds is { ValueKind: JsonValueKind.Array })
        {
            foreach (var c in conds.Value.EnumerateArray())
            {
                var cond = MapCondition(c, result, rule.Name);
                if (cond is not null)
                {
                    rule.Conditions.Add(cond);
                }
            }
        }

        var acts = Prop(el, "Actions", "LogRuleActions", "RuleActions");
        if (acts is { ValueKind: JsonValueKind.Array })
        {
            foreach (var a in acts.Value.EnumerateArray())
            {
                var act = MapAction(a, result, rule.Name);
                if (act is not null)
                {
                    rule.Actions.Add(act);
                }
            }
        }

        if (rule.Actions.Count == 0)
        {
            result.Warnings.Add($"rule \"{rule.Name}\": has no importable actions; saved as a draft until edited");
        }
        return rule;
    }

    private static RouteCondition? MapCondition(JsonElement c, ImportResult result, string ruleName)
    {
        var field = Str(Prop(c, "FieldName", "Field", "SubFieldName")) ?? "";
        var opName = Str(Prop(c, "Comparison", "Operator", "Compare")) ?? "";
        var values = new List<string>();
        var cv = Prop(c, "ComparisonValues", "Values", "Value");
        if (cv is { ValueKind: JsonValueKind.Array })
        {
            foreach (var v in cv.Value.EnumerateArray())
            {
                values.Add(ValueText(v));
            }
        }
        else if (cv is not null && cv.Value.ValueKind != JsonValueKind.Undefined && cv.Value.ValueKind != JsonValueKind.Null)
        {
            values.Add(ValueText(cv.Value));
        }

        var op = MapComparison(opName);
        var mappedField = MapField(field);
        if (op is null)
        {
            result.Warnings.Add($"rule \"{ruleName}\": condition uses unsupported comparison \"{opName}\"; skipped");
            return null;
        }
        if (mappedField is null)
        {
            result.Warnings.Add($"rule \"{ruleName}\": condition field \"{field}\" has no equivalent; skipped");
            return null;
        }
        if (values.Count == 0)
        {
            result.Warnings.Add($"rule \"{ruleName}\": condition on \"{field}\" has no value; skipped");
            return null;
        }

        var rc = new RouteCondition { Field = mappedField, Operator = op };
        rc.Values.AddRange(values);
        try
        {
            rc.Compile();
        }
        catch (ArgumentException e)
        {
            result.Warnings.Add($"rule \"{ruleName}\": condition did not compile ({e.Message}); skipped");
            return null;
        }
        return rc;
    }

    private static RouteAction? MapAction(JsonElement a, ImportResult result, string ruleName)
    {
        var type = Str(Prop(a, "Type", "ActionType", "Name", "ClassName")) ?? "";
        var mapped = MapActionType(type);
        if (mapped is null)
        {
            result.Warnings.Add($"rule \"{ruleName}\": action \"{type}\" not supported; skipped");
            return null;
        }
        var act = new RouteAction { Type = mapped };
        switch (mapped)
        {
            case "forward":
                act.Host = Str(Prop(a, "Host", "HostName", "Server", "ServerAddress")) ?? "";
                act.Port = Int(Prop(a, "Port", "ServerPort")) ?? 514;
                act.Protocol = (Str(Prop(a, "Protocol")) ?? "udp").ToLowerInvariant();
                act.Format = "raw";
                break;
            case "logfile":
                act.Path = Str(Prop(a, "Path", "FilePath", "Directory", "FileName")) ?? "";
                act.Format = "raw";
                break;
            case "email":
                act.To = Str(Prop(a, "To", "Recipients", "EmailAddress")) ?? "";
                act.Subject = Str(Prop(a, "Subject")) ?? "Kiwi routed alert";
                act.Format = "json";
                break;
            case "webhook":
                act.Url = Str(Prop(a, "Url", "URL", "Endpoint")) ?? "";
                act.Format = "json";
                break;
            case "runprogram":
                act.Program = Str(Prop(a, "Program", "Command", "FileName")) ?? "";
                act.Arguments = Str(Prop(a, "Arguments", "Args")) ?? "";
                break;
            case "stop":
                break;
        }
        return act;
    }

    private static string? MapComparison(string name)
    {
        var n = name.Trim().ToLowerInvariant().Replace("-", "", StringComparison.Ordinal).Replace("_", "", StringComparison.Ordinal);
        return n switch
        {
            "isequalto" or "equals" or "=" or "==" => "=",
            "isnotequalto" or "notequals" or "!=" => "!=",
            "contains" => "contains",
            "doesnotcontain" => "!contains",
            "startswith" => "startswith",
            "endswith" => "endswith",
            "matchesregex" or "regex" => "regex",
            "isgreaterthan" or ">" => ">",
            "isgreaterthanorequalto" or ">=" => ">=",
            "islessthan" or "<" => "<",
            "islessthanorequalto" or "<=" => "<=",
            _ => null, // includes doesNotStartWith/EndWith/MatchRegex, isEmpty, subnet: no faithful equivalent yet
        };
    }

    private static string? MapField(string field)
    {
        var f = field.Trim().ToLowerInvariant();
        return f switch
        {
            "message" or "messagetext" or "msg" or "text" => "message",
            "hostname" or "host" or "sourcehost" or "device" => "hostname",
            "sourceip" or "sourceaddress" or "ipaddress" or "ip" => "sourceip",
            "facility" => "facility",
            "severity" or "level" or "priority" => "severity",
            "appname" or "application" or "program" => "appname",
            "eventid" or "event" => "eventid",
            "msgid" or "messageid" => "msgid",
            "procid" or "processid" => "procid",
            "raw" => "raw",
            _ => null,
        };
    }

    private static string? MapActionType(string type)
    {
        var t = type.Trim().ToLowerInvariant();
        if (t.Contains("forward", StringComparison.Ordinal) && t.Contains("loggly", StringComparison.Ordinal)) return null;
        if (t.Contains("forward", StringComparison.Ordinal) && t.Contains("papertrail", StringComparison.Ordinal)) return null;
        if (t.Contains("forward", StringComparison.Ordinal) || t.Contains("sendsyslog", StringComparison.Ordinal)) return "forward";
        if (t.Contains("logtofile", StringComparison.Ordinal) || t.Contains("logtoeventlog", StringComparison.Ordinal)) return "logfile";
        if (t.Contains("email", StringComparison.Ordinal) || t.Contains("mail", StringComparison.Ordinal)) return "email";
        if (t.Contains("webhook", StringComparison.Ordinal) || t.Contains("http", StringComparison.Ordinal)) return "webhook";
        if (t.Contains("runprogram", StringComparison.Ordinal)) return "runprogram";
        if (t.Contains("stop", StringComparison.Ordinal)) return "stop";
        return null;
    }

    // ---- small JSON helpers ----

    private static JsonElement? Prop(JsonElement el, params string[] names)
    {
        if (el.ValueKind != JsonValueKind.Object)
        {
            return null;
        }
        foreach (var name in names)
        {
            if (el.TryGetProperty(name, out var v))
            {
                return v;
            }
        }
        // case-insensitive fallback
        foreach (var p in el.EnumerateObject())
        {
            foreach (var name in names)
            {
                if (string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    return p.Value;
                }
            }
        }
        return null;
    }

    private static string? Str(JsonElement? e) =>
        e is { ValueKind: JsonValueKind.String } ? e.Value.GetString() : null;

    private static bool? Bool(JsonElement? e) => e?.ValueKind switch
    {
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => null,
    };

    private static int? Int(JsonElement? e) => e?.ValueKind switch
    {
        JsonValueKind.Number when e.Value.TryGetInt32(out var i) => i,
        JsonValueKind.String when int.TryParse(e.Value.GetString(), out var i2) => i2,
        _ => null,
    };

    private static string ValueText(JsonElement v) => v.ValueKind switch
    {
        JsonValueKind.String => v.GetString() ?? "",
        JsonValueKind.Number => v.GetRawText(),
        JsonValueKind.True => "true",
        JsonValueKind.False => "false",
        _ => v.GetRawText(),
    };

    private static string ToId(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var ch in s)
        {
            sb.Append(char.IsLetterOrDigit(ch) ? char.ToLowerInvariant(ch) : '-');
        }
        return sb.ToString();
    }

    private static byte[] MaybeBase64(byte[] raw)
    {
        // A backup on disk may be raw binary or Base64 text. Detect Base64 by charset + decode.
        var allB64 = raw.Length > 0 && raw.All(c =>
            c is >= (byte)'A' and <= (byte)'Z' or >= (byte)'a' and <= (byte)'z'
              or >= (byte)'0' and <= (byte)'9' or (byte)'+' or (byte)'/' or (byte)'=' or (byte)'\r' or (byte)'\n');
        if (!allB64)
        {
            return raw;
        }
        try
        {
            var text = Encoding.ASCII.GetString(raw).Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal);
            return Convert.FromBase64String(text);
        }
        catch (FormatException)
        {
            return raw;
        }
    }
}

/// <summary>Outcome of an import: the rules that were recognized plus warnings for anything that
/// could not be mapped (unsupported actions/comparisons/fields, unreadable documents).</summary>
public sealed class ImportResult
{
    public List<RouteRule> Rules { get; } = [];
    public List<string> Warnings { get; } = [];
    public bool Ok => Rules.Count > 0;

    public RouteCatalog ToCatalog()
    {
        var c = new RouteCatalog { CatalogVersion = 1, Rules = [.. Rules] };
        return c;
    }
}
