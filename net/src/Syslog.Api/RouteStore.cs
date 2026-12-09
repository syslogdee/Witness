using System.Text.Json;
using Syslog.Routing;

namespace Syslog.Api;

/// <summary>
/// CRUD over the routing catalog file (routes.json). Each edit is validated with
/// <see cref="RouteCatalog.Validate"/> before it is written, so a bad rule can never be saved.
/// Writes are atomic (temp + rename). The collector service hot-reloads the file within its
/// reload interval, so an edit here takes effect without a restart and without IPC.
/// </summary>
public sealed class RouteStore(string path)
{
    private readonly string _path = path;
    private readonly Lock _gate = new();

    private static readonly JsonSerializerOptions WriteOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    public RouteCatalog Snapshot()
    {
        lock (_gate)
        {
            return LoadOrEmpty();
        }
    }

    /// <summary>Loads the catalog, treating a missing file as an empty catalog so a fresh
    /// install or an import-before-config works without a pre-existing routes.json.</summary>
    private RouteCatalog LoadOrEmpty() =>
        File.Exists(_path) ? RouteCatalog.Load(_path) : new RouteCatalog { CatalogVersion = 1 };

    /// <summary>Adds a rule, or replaces the rule with the same id. Throws InvalidDataException
    /// with the validation problems on failure.</summary>
    public RouteRule Upsert(RouteRule rule)
    {
        lock (_gate)
        {
            var catalog = LoadOrEmpty();
            var idx = catalog.Rules.FindIndex(r => string.Equals(r.Id, rule.Id, StringComparison.Ordinal));
            if (idx >= 0)
            {
                catalog.Rules[idx] = rule;
            }
            else
            {
                catalog.Rules.Add(rule);
            }
            SaveValidated(catalog);
            return rule;
        }
    }

    public bool Delete(string id)
    {
        lock (_gate)
        {
            var catalog = LoadOrEmpty();
            var removed = catalog.Rules.RemoveAll(r => string.Equals(r.Id, id, StringComparison.Ordinal));
            if (removed == 0)
            {
                return false;
            }            SaveValidated(catalog);
            return true;
        }
    }

    public bool SetEnabled(string id, bool enabled)
    {
        lock (_gate)
        {
            var catalog = LoadOrEmpty();
            var rule = catalog.Rules.FirstOrDefault(r => string.Equals(r.Id, id, StringComparison.Ordinal));
            if (rule is null)
            {
                return false;
            }
            rule.Enabled = enabled;
            SaveValidated(catalog);
            return true;
        }
    }

    /// <summary>Imports rules from a Kiwi backup and adds them to the catalog. Rules are added
    /// with their imported ids; conflicting ids are suffixed. Returns the import report.</summary>
    public ImportResult ImportKiwi(byte[] backup, string password, bool replaceExisting)
    {
        var result = KiwiConfigImporter.Import(backup, password);
        lock (_gate)
        {
            var catalog = LoadOrEmpty();
            if (replaceExisting)
            {
                catalog.Rules.RemoveAll(r => r.Id.StartsWith("kiwi-", StringComparison.Ordinal));
            }
            foreach (var rule in result.Rules)
            {
                var id = rule.Id;
                var n = 1;
                while (catalog.Rules.Any(r => string.Equals(r.Id, id, StringComparison.Ordinal)))
                {
                    id = rule.Id + "-" + n++.ToString(System.Globalization.CultureInfo.InvariantCulture);
                }
                rule.Id = id;
                catalog.Rules.Add(rule);
            }
            // Imported rules can be imperfect (missing actions), so we persist even if validation
            // flags them; the operator edits them in the UI. Report validation separately.
            var problems = catalog.Validate();
            result.Warnings.AddRange(problems);
            var tmp = _path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(catalog, WriteOptions));
            File.Move(tmp, _path, overwrite: true);
        }
        return result;
    }

    private void SaveValidated(RouteCatalog catalog)
    {
        var problems = catalog.Validate();
        if (problems.Count > 0)
        {
            throw new InvalidDataException("rule is invalid: " + string.Join("; ", problems));
        }
        var tmp = _path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(catalog, WriteOptions));
        File.Move(tmp, _path, overwrite: true);
    }
}
