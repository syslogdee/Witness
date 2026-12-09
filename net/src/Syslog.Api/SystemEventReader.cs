using Npgsql;

namespace Syslog.Api;

public sealed record SystemEvent(
    DateTime OccurredAt, short Severity, string Source, string Category,
    string Action, string Actor, string? Subject, string Detail);

public interface ISystemEventReader
{
    Task<IReadOnlyList<SystemEvent>> RecentAsync(int limit, string? category, CancellationToken ct);
}

/// <summary>Reads the administrative system log (syslog.system_event). Separate from ingested
/// messages so rule/user/service changes never pollute the hash-chained message stream.</summary>
public sealed class SystemEventReader(string connectionString) : ISystemEventReader
{
    public async Task<IReadOnlyList<SystemEvent>> RecentAsync(int limit, string? category, CancellationToken ct)
    {
        limit = Math.Clamp(limit, 1, 1000);
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        var filter = string.IsNullOrWhiteSpace(category) ? "" : "WHERE category = @cat";
        cmd.CommandText = $"""
            SELECT occurred_at, severity, source, category, action, actor, subject, detail::text
              FROM syslog.system_event
              {filter}
             ORDER BY occurred_at DESC, id DESC
             LIMIT @n
            """;
        if (!string.IsNullOrWhiteSpace(category))
        {
            cmd.Parameters.AddWithValue("cat", category);
        }
        cmd.Parameters.AddWithValue("n", limit);

        var rows = new List<SystemEvent>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(new SystemEvent(
                r.GetDateTime(0), r.GetInt16(1), r.GetString(2), r.GetString(3),
                r.GetString(4), r.GetString(5), r.IsDBNull(6) ? null : r.GetString(6), r.GetString(7)));
        }
        return rows;
    }
}
