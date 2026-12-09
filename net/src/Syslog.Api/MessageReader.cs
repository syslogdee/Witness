using System.Globalization;
using Npgsql;

namespace Syslog.Api;

/// <summary>A message as exposed over the API.</summary>
public sealed record MessageDto(
    long Id,
    DateTimeOffset ReceivedAt,
    string? SourceIp,
    string? Hostname,
    short? Facility,
    short? Severity,
    string? AppName,
    int? EventId,
    string? Message);

/// <summary>Read access to stored messages. Abstracted so the subscription poller can be
/// tested without a live database.</summary>
public interface IMessageReader
{
    Task<IReadOnlyList<MessageDto>> QueryAsync(
        string? hostname, short? minSeverity, int? eventId, string? textContains,
        int limit, long? beforeId, DateTimeOffset? beforeReceived, CancellationToken ct);
    Task<long> CountAsync(DateTimeOffset since, CancellationToken ct);
    Task<long> MaxMessageIdAsync(CancellationToken ct);
    Task<IReadOnlyList<MessageDto>> MessagesAfterIdAsync(long afterId, int limit, CancellationToken ct);
}

/// <summary>Read-only queries over the syslog messages table. One short-lived connection per
/// call (the same pattern the reports use), so the API never competes with ingest for a pooled
/// long-lived connection. All user input is passed as parameters — never string-concatenated.</summary>
public sealed class MessageReader(string connectionString) : IMessageReader
{
    public static string BuildFilter(string? hostname, short? minSeverity, int? eventId, string? textContains)
    {
        // Returns a WHERE clause (without the leading WHERE) and fills parameters.
        // Kept pure so it can be unit-tested without a database.
        var clauses = new List<string>();
        if (!string.IsNullOrWhiteSpace(hostname))
        {
            clauses.Add("hostname = @hostname");
        }
        if (minSeverity is not null)
        {
            clauses.Add("severity <= @minseverity"); // lower number = more severe
        }
        if (eventId is not null)
        {
            clauses.Add("event_id = @eventid");
        }
        if (!string.IsNullOrWhiteSpace(textContains))
        {
            clauses.Add("message ILIKE @textlike");
        }
        return clauses.Count == 0 ? "" : "WHERE " + string.Join(" AND ", clauses);
    }

    public async Task<IReadOnlyList<MessageDto>> QueryAsync(
        string? hostname, short? minSeverity, int? eventId, string? textContains,
        int limit, long? beforeId, DateTimeOffset? beforeReceived, CancellationToken ct)
    {
        limit = Math.Clamp(limit, 1, 5000);
        var where = BuildFilter(hostname, minSeverity, eventId, textContains);

        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();

        // Keyset pagination on the PK (received_at, id) so pages are stable under ingest.
        var keyset = "";
        if (beforeReceived is not null && beforeId is not null)
        {
            keyset = (where.Length == 0 ? "WHERE " : "AND ") + "(received_at, id) < (@brt, @bid)";
            cmd.Parameters.AddWithValue("brt", beforeReceived.Value.UtcDateTime);
            cmd.Parameters.AddWithValue("bid", beforeId.Value);
        }
        cmd.CommandText = $"""
            SELECT id, received_at, host(source_ip) AS source_ip, hostname, facility, severity,
                   app_name, event_id, message
              FROM syslog.messages
              {where} {keyset}
             ORDER BY received_at DESC, id DESC
             LIMIT @limit
            """;
        if (!string.IsNullOrWhiteSpace(hostname)) cmd.Parameters.AddWithValue("hostname", hostname);
        if (minSeverity is not null) cmd.Parameters.AddWithValue("minseverity", minSeverity.Value);
        if (eventId is not null) cmd.Parameters.AddWithValue("eventid", eventId.Value);
        if (!string.IsNullOrWhiteSpace(textContains)) cmd.Parameters.AddWithValue("textlike", "%" + textContains + "%");
        cmd.Parameters.AddWithValue("limit", limit);

        var rows = new List<MessageDto>(limit);
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(new MessageDto(
                r.GetInt64(0),
                new DateTimeOffset(r.GetDateTime(1), TimeSpan.Zero),
                r.IsDBNull(2) ? null : r.GetString(2),
                r.IsDBNull(3) ? null : r.GetString(3),
                r.IsDBNull(4) ? null : r.GetInt16(4),
                r.IsDBNull(5) ? null : r.GetInt16(5),
                r.IsDBNull(6) ? null : r.GetString(6),
                r.IsDBNull(7) ? null : r.GetInt32(7),
                r.IsDBNull(8) ? null : r.GetString(8)));
        }
        return rows;
    }

    public async Task<long> CountAsync(DateTimeOffset since, CancellationToken ct)
    {
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT count(*) FROM syslog.messages WHERE received_at >= @since";
        cmd.Parameters.AddWithValue("since", since.UtcDateTime);
        var o = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        return Convert.ToInt64(o, CultureInfo.InvariantCulture);
    }

    /// <summary>Current maximum message id (0 when the table is empty). Used to seed the poller.</summary>
    public async Task<long> MaxMessageIdAsync(CancellationToken ct)
    {
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COALESCE(max(id), 0) FROM syslog.messages";
        var o = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        return Convert.ToInt64(o, CultureInfo.InvariantCulture);
    }

    /// <summary>Rows newer than <paramref name="afterId"/>, oldest first, capped at <paramref name="limit"/>.</summary>
    public async Task<IReadOnlyList<MessageDto>> MessagesAfterIdAsync(long afterId, int limit, CancellationToken ct)
    {
        limit = Math.Clamp(limit, 1, 5000);
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, received_at, host(source_ip) AS source_ip, hostname, facility, severity,
                   app_name, event_id, message
              FROM syslog.messages
             WHERE id > @after
             ORDER BY id ASC
             LIMIT @limit
            """;
        cmd.Parameters.AddWithValue("after", afterId);
        cmd.Parameters.AddWithValue("limit", limit);
        var rows = new List<MessageDto>(limit);
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(ReadDto(r));
        }
        return rows;
    }

    private static MessageDto ReadDto(NpgsqlDataReader r) => new(
        r.GetInt64(0),
        new DateTimeOffset(r.GetDateTime(1), TimeSpan.Zero),
        r.IsDBNull(2) ? null : r.GetString(2),
        r.IsDBNull(3) ? null : r.GetString(3),
        r.IsDBNull(4) ? null : r.GetInt16(4),
        r.IsDBNull(5) ? null : r.GetInt16(5),
        r.IsDBNull(6) ? null : r.GetString(6),
        r.IsDBNull(7) ? null : r.GetInt32(7),
        r.IsDBNull(8) ? null : r.GetString(8));
}
