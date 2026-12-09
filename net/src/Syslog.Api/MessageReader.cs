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
    /// <summary>The newest stored message's position (receive time, id), or (now, 0) when none is recent.</summary>
    Task<(DateTimeOffset At, long Id)> LatestPositionAsync(CancellationToken ct);
    /// <summary>Messages after a position, oldest first: keyed on the table's primary key (received_at, id).</summary>
    Task<IReadOnlyList<MessageDto>> MessagesAfterAsync(DateTimeOffset at, long afterId, int limit, CancellationToken ct);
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
            // The full-text index (messages_text) finds candidate rows: PostgreSQL splits the search
            // text into words exactly as it indexed the messages (an address stays one word), each
            // word matched as a word or the start of one; ILIKE then keeps the exact phrase. So
            // "4625" finds event 4625 but not record number 94625. Text with no letters or digits
            // cannot use the index and is matched by ILIKE alone.
            if (HasWords(textContains))
            {
                clauses.Add("to_tsvector('simple', coalesce(message, '')) @@ " +
                            "(SELECT to_tsquery('simple', string_agg(quote_literal(lexeme) || ':*', ' & ')) FROM unnest(to_tsvector('simple', @textq)))");
            }
            clauses.Add("message ILIKE @textlike ESCAPE '\\'");
        }
        return clauses.Count == 0 ? "" : "WHERE " + string.Join(" AND ", clauses);
    }

    /// <summary>Whether the search text has a letter or digit (and so can use the full-text index).</summary>
    public static bool HasWords(string? text) => (text ?? "").Any(char.IsLetterOrDigit);

    /// <summary>Makes % and _ in the search text literal.</summary>
    public static string LikeEscape(string text) =>
        (text ?? "").Replace("\\", "\\\\", StringComparison.Ordinal).Replace("%", "\\%", StringComparison.Ordinal).Replace("_", "\\_", StringComparison.Ordinal);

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
        if (!string.IsNullOrWhiteSpace(textContains))
        {
            cmd.Parameters.AddWithValue("textlike", "%" + LikeEscape(textContains) + "%");
            if (HasWords(textContains))
            {
                cmd.Parameters.AddWithValue("textq", textContains);
            }
        }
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

    public async Task<(DateTimeOffset At, long Id)> LatestPositionAsync(CancellationToken ct)
    {
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        // Bounded in time so only the newest partitions are touched (the primary key serves it).
        cmd.CommandText = """
            SELECT received_at, id FROM syslog.messages
             WHERE received_at > now() - interval '2 days'
             ORDER BY received_at DESC, id DESC
             LIMIT 1
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await r.ReadAsync(ct).ConfigureAwait(false)
            ? (new DateTimeOffset(r.GetDateTime(0), TimeSpan.Zero), r.GetInt64(1))
            : (DateTimeOffset.UtcNow, 0);
    }

    public async Task<IReadOnlyList<MessageDto>> MessagesAfterAsync(DateTimeOffset at, long afterId, int limit, CancellationToken ct)
    {
        limit = Math.Clamp(limit, 1, 5000);
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        // The lower bound on received_at limits the scan to the newest partition(s); the row
        // comparison then continues exactly after the last row shown, using the primary key.
        cmd.CommandText = """
            SELECT id, received_at, host(source_ip) AS source_ip, hostname, facility, severity,
                   app_name, event_id, message
              FROM syslog.messages
             WHERE received_at >= @at AND (received_at, id) > (@at, @after)
             ORDER BY received_at, id
             LIMIT @limit
            """;
        cmd.Parameters.AddWithValue("at", at.UtcDateTime);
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
