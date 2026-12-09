using System.Text.Json;
using Npgsql;
using Syslog.Routing;

namespace Syslog.Storage;

/// <summary>
/// Reads the routing catalog from the database (syslog.routing_rule) for the collector's router.
/// Synchronous because the Router's catalog provider is sync; the query is small and indexed.
/// Returns null (so the router falls back to routes.json) if the table is missing or the DB is
/// unreachable — the collector must keep running regardless.
/// </summary>
public sealed class PgRoutingCatalog(string connectionString)
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true };

    public RouteCatalog? Load()
    {
        try
        {
            // Short limits: this runs on the router's reload timer, and a database that is down
            // should mean "keep the current rules", quickly.
            using var conn = new NpgsqlConnection(new NpgsqlConnectionStringBuilder(connectionString) { Timeout = 5, CommandTimeout = 10, Pooling = false }.ConnectionString);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT id, name, enabled, rank, conditions, actions, flood, version FROM syslog.routing_rule ORDER BY rank, id";
            var catalog = new RouteCatalog { CatalogVersion = 1 };
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                catalog.Rules.Add(new RouteRule
                {
                    Id = r.GetString(0),
                    Name = r.GetString(1),
                    Enabled = r.GetBoolean(2),
                    Rank = r.GetInt32(3),
                    Conditions = JsonSerializer.Deserialize<List<RouteCondition>>(r.GetString(4), Json) ?? [],
                    Actions = JsonSerializer.Deserialize<List<RouteAction>>(r.GetString(5), Json) ?? [],
                    Flood = r.IsDBNull(6) ? null : JsonSerializer.Deserialize<FloodProtection>(r.GetString(6), Json),
                    Version = r.GetInt64(7),
                });
            }
            return catalog;
        }
        catch (Exception e) when (e is NpgsqlException or InvalidOperationException or JsonException)
        {
            return null; // fall back to file
        }
    }
}
