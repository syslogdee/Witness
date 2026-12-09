using Npgsql;

namespace Syslog.Api;

public sealed record SystemEvent(
    DateTime OccurredAt, short Severity, string Source, string Category,
    string Action, string Actor, string? Subject, string Detail);

public interface ISystemEventReader
{
    Task<IReadOnlyList<SystemEvent>> RecentAsync(int limit, string? category, CancellationToken ct, bool hideSignIns = false, string? text = null);
}

/// <summary>Reads the administrative system log (syslog.system_event). Separate from ingested
/// messages so rule/user/service changes never pollute the hash-chained message stream.</summary>
public sealed class SystemEventReader(string connectionString) : ISystemEventReader
{
    public async Task<IReadOnlyList<SystemEvent>> RecentAsync(int limit, string? category, CancellationToken ct, bool hideSignIns = false, string? text = null)
    {
        limit = Math.Clamp(limit, 1, 1000);
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        var where = new List<string>();
        if (!string.IsNullOrWhiteSpace(category))
        {
            where.Add("category = @cat");
        }
        if (hideSignIns)
        {
            where.Add("NOT (category = 'auth' AND action = 'login')");     // successful sign-ins only: failures stay
        }
        if (!string.IsNullOrWhiteSpace(text))
        {
            where.Add(@"(actor ILIKE @t ESCAPE '\' OR subject ILIKE @t ESCAPE '\' OR action ILIKE @t ESCAPE '\' OR detail::text ILIKE @t ESCAPE '\')");
            cmd.Parameters.AddWithValue("t", "%" + MessageReader.LikeEscape(text.Trim()) + "%");
        }
        var filter = where.Count == 0 ? "" : "WHERE " + string.Join(" AND ", where);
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
