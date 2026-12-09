using System.Text.Json;
using Npgsql;
using NpgsqlTypes;
using Syslog.Routing;

namespace Syslog.Api;

/// <summary>Thrown when an update targets a rule version that is no longer current — i.e. someone
/// else changed the rule since the editor loaded it.</summary>
public sealed class RuleConflictException(string id) : Exception($"rule \"{id}\" was changed by someone else; reload and retry")
{
    public string RuleId { get; } = id;
}

/// <summary>
/// Database-backed rule storage (syslog.routing_rule). Same surface as the old file store, plus
/// optimistic concurrency: each rule carries a version, and an update must present the version it
/// was based on. Every insert/update/delete is written to the tamper-evident audit log by a
/// database trigger (event_type rule.created/updated/deleted) with the acting principal.
/// The collector polls this store, so edits take effect without a restart.
/// </summary>
public sealed class PgRouteStore(string connectionString)
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true };

    /// <summary>Loads the whole catalog (used by the API query and by the collector's refresh).</summary>
    public async Task<RouteCatalog> SnapshotAsync(CancellationToken ct)
    {
        var catalog = new RouteCatalog { CatalogVersion = 1 };
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, name, enabled, rank, conditions, actions, flood, version FROM syslog.routing_rule ORDER BY rank, id";
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            catalog.Rules.Add(ReadRule(r));
        }
        return catalog;
    }

    public async Task<RouteRule> UpsertAsync(RouteRule rule, long? expectedVersion, string actor, CancellationToken ct)
    {
        Validate(rule);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        await SetActor(conn, tx, actor, ct).ConfigureAwait(false);

        var exists = await ExistsAsync(conn, tx, rule.Id, ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        if (!exists)
        {
            if (expectedVersion is not null and not 0)
            {
                throw new RuleConflictException(rule.Id);
            }
            cmd.CommandText = """
                INSERT INTO syslog.routing_rule (id, name, enabled, rank, conditions, actions, flood, updated_by)
                VALUES (@id,@name,@enabled,@rank,@conditions::jsonb,@actions::jsonb,@flood::jsonb,@actor)
                """;
        }
        else
        {
            // Optimistic concurrency: only update if the stored version matches what the editor had.
            cmd.CommandText = """
                UPDATE syslog.routing_rule
                   SET name=@name, enabled=@enabled, rank=@rank, conditions=@conditions::jsonb,
                       actions=@actions::jsonb, flood=@flood::jsonb, version=version+1,
                       updated_at=now(), updated_by=@actor
                 WHERE id=@id AND version=@expected
                """;
            cmd.Parameters.AddWithValue("expected", expectedVersion ?? -1L);
        }
        AddParams(cmd, rule, actor);
        var affected = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        if (exists && affected == 0)
        {
            throw new RuleConflictException(rule.Id);
        }
        await tx.CommitAsync(ct).ConfigureAwait(false);
        // Re-read so the caller gets the stored version (the input carries the editor's old one).
        return await ReadOneAsync(conn, rule.Id, ct).ConfigureAwait(false) ?? rule;
    }

    private static async Task<RouteRule?> ReadOneAsync(NpgsqlConnection conn, string id, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, name, enabled, rank, conditions, actions, flood, version FROM syslog.routing_rule WHERE id=@id";
        cmd.Parameters.AddWithValue("id", id);
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await r.ReadAsync(ct).ConfigureAwait(false) ? ReadRule(r) : null;
    }

    public async Task<bool> DeleteAsync(string id, string actor, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        await SetActor(conn, tx, actor, ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "DELETE FROM syslog.routing_rule WHERE id=@id";
        cmd.Parameters.AddWithValue("id", id);
        var n = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
        return n > 0;
    }

    public async Task<bool> SetEnabledAsync(string id, bool enabled, string actor, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        await SetActor(conn, tx, actor, ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "UPDATE syslog.routing_rule SET enabled=@e, version=version+1, updated_at=now(), updated_by=@actor WHERE id=@id";
        cmd.Parameters.AddWithValue("e", enabled);
        cmd.Parameters.AddWithValue("actor", actor);
        cmd.Parameters.AddWithValue("id", id);
        var n = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
        return n > 0;
    }

    /// <summary>Bulk insert imported rules in one transaction (each is audited individually).</summary>
    public async Task<int> ImportAsync(IReadOnlyList<RouteRule> rules, bool replaceKiwi, string actor, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        await SetActor(conn, tx, actor, ct).ConfigureAwait(false);
        if (replaceKiwi)
        {
            await using var del = conn.CreateCommand();
            del.Transaction = tx;
            del.CommandText = "DELETE FROM syslog.routing_rule WHERE id LIKE 'kiwi-%' OR id LIKE 'wl-%'";
            await del.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        var count = 0;
        foreach (var rule in rules)
        {
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO syslog.routing_rule (id, name, enabled, rank, conditions, actions, flood, updated_by)
                VALUES (@id,@name,@enabled,@rank,@conditions::jsonb,@actions::jsonb,@flood::jsonb,@actor)
                ON CONFLICT (id) DO UPDATE SET
                    name=excluded.name, enabled=excluded.enabled, rank=excluded.rank,
                    conditions=excluded.conditions, actions=excluded.actions, flood=excluded.flood,
                    version=syslog.routing_rule.version+1, updated_at=now(), updated_by=excluded.updated_by
                """;
            AddParams(cmd, rule, actor);
            count += await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        await tx.CommitAsync(ct).ConfigureAwait(false);
        return count;
    }

    private static void Validate(RouteRule rule)
    {
        var cat = new RouteCatalog { Rules = [rule] };
        var problems = cat.Validate();
        if (problems.Count > 0)
        {
            throw new InvalidDataException(string.Join("; ", problems));
        }
    }

    private static void AddParams(NpgsqlCommand cmd, RouteRule rule, string actor)
    {
        cmd.Parameters.AddWithValue("id", rule.Id);
        cmd.Parameters.AddWithValue("name", rule.Name);
        cmd.Parameters.AddWithValue("enabled", rule.Enabled);
        cmd.Parameters.AddWithValue("rank", rule.Rank);
        cmd.Parameters.AddWithValue("conditions", JsonSerializer.Serialize(rule.Conditions, Json));
        cmd.Parameters.AddWithValue("actions", JsonSerializer.Serialize(rule.Actions, Json));
        cmd.Parameters.Add(new NpgsqlParameter("flood", NpgsqlDbType.Jsonb)
        {
            Value = rule.Flood is null ? DBNull.Value : JsonSerializer.Serialize(rule.Flood, Json),
        });
        cmd.Parameters.AddWithValue("actor", actor);
    }

    private async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
    {
        var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        return conn;
    }

    private static async Task SetActor(NpgsqlConnection conn, NpgsqlTransaction tx, string actor, CancellationToken ct)
    {
        // Sets the principal the audit trigger records; SET LOCAL is transaction-scoped.
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "SELECT set_config('witness.actor', @a, true)";
        cmd.Parameters.AddWithValue("a", actor);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static async Task<bool> ExistsAsync(NpgsqlConnection conn, NpgsqlTransaction tx, string id, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "SELECT 1 FROM syslog.routing_rule WHERE id=@id";
        cmd.Parameters.AddWithValue("id", id);
        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) is not null;
    }

    private static RouteRule ReadRule(NpgsqlDataReader r) => new()
    {
        Id = r.GetString(0),
        Name = r.GetString(1),
        Enabled = r.GetBoolean(2),
        Rank = r.GetInt32(3),
        Conditions = JsonSerializer.Deserialize<List<RouteCondition>>(r.GetString(4), Json) ?? [],
        Actions = JsonSerializer.Deserialize<List<RouteAction>>(r.GetString(5), Json) ?? [],
        Flood = r.IsDBNull(6) ? null : JsonSerializer.Deserialize<FloodProtection>(r.GetString(6), Json),
        Version = r.GetInt64(7),
    };
}

