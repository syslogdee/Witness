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
            keyset = (where.Length == 0 ? "WHERE " : "AND ") +
                "(received_at, id) < ((SELECT b.received_at FROM syslog.messages b WHERE b.id = @bid AND b.received_at BETWEEN @brt - interval '1 second' AND @brt + interval '1 second' LIMIT 1), @bid)";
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

    /// <summary>
    /// Search: the filters of <see cref="QueryAsync"/> plus a time range and a sender address,
    /// newest first, keyset-paged on (received_at, id). The time range keeps the scan to the
    /// partitions it covers.
    /// </summary>
    public async Task<IReadOnlyList<MessageDto>> SearchAsync(
        string? hostname, string? sourceIp, short? minSeverity, int? eventId, string? text,
        DateTimeOffset? since, DateTimeOffset? until, int limit, long? beforeId, DateTimeOffset? beforeReceived, CancellationToken ct,
        IReadOnlyList<long>? ids = null)
    {
        limit = Math.Clamp(limit, 1, 5000);
        var where = BuildFilter(hostname, minSeverity, eventId, text);
        var extra = new List<string>();
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        if (!string.IsNullOrWhiteSpace(sourceIp) && System.Net.IPAddress.TryParse(sourceIp.Trim(), out var ip))
        {
            extra.Add("source_ip = @sip");
            cmd.Parameters.AddWithValue("sip", ip);
        }
        if (since is not null)
        {
            extra.Add("received_at >= @since");
            cmd.Parameters.AddWithValue("since", since.Value.UtcDateTime);
        }
        if (until is not null)
        {
            extra.Add("received_at < @until");
            cmd.Parameters.AddWithValue("until", until.Value.UtcDateTime);
        }
        AddIds(cmd, extra, ids);
        if (beforeReceived is not null && beforeId is not null)
        {
            // The console only has the time to the millisecond; the database keeps microseconds, so the
            // exact time of the boundary row is looked up by its id (near the given time, so one partition).
            extra.Add("(received_at, id) < ((SELECT b.received_at FROM syslog.messages b WHERE b.id = @bid AND b.received_at BETWEEN @brt - interval '1 second' AND @brt + interval '1 second' LIMIT 1), @bid)");
            cmd.Parameters.AddWithValue("brt", beforeReceived.Value.UtcDateTime);
            cmd.Parameters.AddWithValue("bid", beforeId.Value);
        }
        if (extra.Count > 0)
        {
            where = (where.Length == 0 ? "WHERE " : where + " AND ") + string.Join(" AND ", extra);
        }
        cmd.CommandText = $"""
            SELECT id, received_at, host(source_ip) AS source_ip, hostname, facility, severity,
                   app_name, event_id, message
              FROM syslog.messages
              {where}
             ORDER BY received_at DESC, id DESC
             LIMIT @limit
            """;
        if (!string.IsNullOrWhiteSpace(hostname)) cmd.Parameters.AddWithValue("hostname", hostname);
        if (minSeverity is not null) cmd.Parameters.AddWithValue("minseverity", minSeverity.Value);
        if (eventId is not null) cmd.Parameters.AddWithValue("eventid", eventId.Value);
        if (!string.IsNullOrWhiteSpace(text))
        {
            cmd.Parameters.AddWithValue("textlike", "%" + LikeEscape(text) + "%");
            if (HasWords(text))
            {
                cmd.Parameters.AddWithValue("textq", text);
            }
        }
        cmd.Parameters.AddWithValue("limit", limit);
        cmd.CommandTimeout = 60;
        var rows = new List<MessageDto>(Math.Min(limit, 1000));
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(ReadDto(r));
        }
        return rows;
    }

    /// <summary>
    /// How many messages a search matches in all (the same filters as <see cref="SearchAsync"/>). Counting
    /// can take long over many days, so it gives up after <paramref name="seconds"/> and returns null.
    /// </summary>
    public async Task<long?> SearchCountAsync(
        string? hostname, string? sourceIp, short? minSeverity, int? eventId, string? text,
        DateTimeOffset? since, DateTimeOffset? until, int seconds, CancellationToken ct, IReadOnlyList<long>? ids = null)
    {
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        var where = SearchWhere(cmd, hostname, sourceIp, minSeverity, eventId, text, since, until, ids);
        cmd.CommandText = $"SELECT count(*) FROM syslog.messages {where}";
        cmd.CommandTimeout = Math.Clamp(seconds, 1, 60);
        try
        {
            return Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) ?? 0L, System.Globalization.CultureInfo.InvariantCulture);
        }
        catch (NpgsqlException e) when (e.InnerException is TimeoutException || e.SqlState == "57014")
        {
            return null;
        }
    }

    /// <summary>The WHERE clause of a search (no paging), with its parameters added to <paramref name="cmd"/>.</summary>
    /// <summary>Limits a search to given messages (the ones behind an alert). At most 2000 are used.</summary>
    private static void AddIds(NpgsqlCommand cmd, List<string> extra, IReadOnlyList<long>? ids)
    {
        if (ids is { Count: > 0 })
        {
            extra.Add("id = ANY(@ids)");
            cmd.Parameters.AddWithValue("ids", ids.Take(2000).ToArray());
        }
    }

    private static string SearchWhere(NpgsqlCommand cmd, string? hostname, string? sourceIp, short? minSeverity, int? eventId, string? text,
                                      DateTimeOffset? since, DateTimeOffset? until, IReadOnlyList<long>? ids = null)
    {
        var where = BuildFilter(hostname, minSeverity, eventId, text);
        var extra = new List<string>();
        AddIds(cmd, extra, ids);
        if (!string.IsNullOrWhiteSpace(sourceIp) && System.Net.IPAddress.TryParse(sourceIp.Trim(), out var ip))
        {
            extra.Add("source_ip = @sip");
            cmd.Parameters.AddWithValue("sip", ip);
        }
        if (since is not null)
        {
            extra.Add("received_at >= @since");
            cmd.Parameters.AddWithValue("since", since.Value.UtcDateTime);
        }
        if (until is not null)
        {
            extra.Add("received_at < @until");
            cmd.Parameters.AddWithValue("until", until.Value.UtcDateTime);
        }
        if (extra.Count > 0)
        {
            where = (where.Length == 0 ? "WHERE " : where + " AND ") + string.Join(" AND ", extra);
        }
        if (!string.IsNullOrWhiteSpace(hostname)) cmd.Parameters.AddWithValue("hostname", hostname);
        if (minSeverity is not null) cmd.Parameters.AddWithValue("minseverity", minSeverity.Value);
        if (eventId is not null) cmd.Parameters.AddWithValue("eventid", eventId.Value);
        if (!string.IsNullOrWhiteSpace(text))
        {
            cmd.Parameters.AddWithValue("textlike", "%" + LikeEscape(text) + "%");
            if (HasWords(text))
            {
                cmd.Parameters.AddWithValue("textq", text);
            }
        }
        return where;
    }

    /// <summary>A bucket width that gives about 60 bars for the range: 1, 5 or 15 minutes, 1, 3, 6 or 12 hours, or a day.</summary>
    public static int BucketSeconds(TimeSpan range)
    {
        int[] nice = [60, 300, 900, 3600, 10800, 21600, 43200, 86400];
        var want = range.TotalSeconds / 60;
        return nice.FirstOrDefault(n => n >= want, 86400);
    }

    /// <summary>
    /// Matches over time for a search: counts per bucket from <paramref name="since"/> to <paramref name="until"/>.
    /// Gives up after <paramref name="seconds"/> and returns null (counting over many days can take long).
    /// </summary>
    public async Task<(DateTimeOffset From, int BucketSeconds, long[] Counts)?> SearchHistogramAsync(
        string? hostname, string? sourceIp, short? minSeverity, int? eventId, string? text,
        DateTimeOffset since, DateTimeOffset until, int seconds, CancellationToken ct, IReadOnlyList<long>? ids = null)
    {
        if (until <= since)
        {
            return null;
        }
        var width = BucketSeconds(until - since);
        var first = since.ToUnixTimeSeconds() / width;
        var n = (int)Math.Min(2000, ((until.ToUnixTimeSeconds() - 1) / width) - first + 1);
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        var where = SearchWhere(cmd, hostname, sourceIp, minSeverity, eventId, text, since, until, ids);
        cmd.CommandText = $"SELECT floor(extract(epoch FROM received_at) / @w)::bigint, count(*) FROM syslog.messages {where} GROUP BY 1";
        cmd.Parameters.AddWithValue("w", width);
        cmd.CommandTimeout = Math.Clamp(seconds, 1, 60);
        var counts = new long[Math.Max(1, n)];
        try
        {
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                var i = r.GetInt64(0) - first;
                if (i >= 0 && i < counts.Length)
                {
                    counts[i] = r.GetInt64(1);
                }
            }
        }
        catch (NpgsqlException e) when (e.InnerException is TimeoutException || e.SqlState == "57014")
        {
            return null;
        }
        return (DateTimeOffset.FromUnixTimeSeconds(first * width), width, counts);
    }

    /// <summary>What one sender sent just before and after a message (same address), oldest first.</summary>
    public async Task<IReadOnlyList<MessageDto>> AroundAsync(long id, DateTimeOffset receivedAt, string sourceIp, int each, CancellationToken ct)
    {
        each = Math.Clamp(each, 1, 200);
        if (!System.Net.IPAddress.TryParse(sourceIp, out var ip))
        {
            return [];
        }
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        // The exact time of the message is looked up by its id: the console has it only to the millisecond.
        cmd.CommandText = """
            WITH t AS (SELECT received_at AS at FROM syslog.messages
                        WHERE id = @id AND received_at BETWEEN @at - interval '1 second' AND @at + interval '1 second' LIMIT 1)
            (SELECT id, received_at, host(source_ip), hostname, facility, severity, app_name, event_id, message
               FROM syslog.messages, t
              WHERE source_ip = @ip AND received_at <= t.at AND received_at > t.at - interval '1 day' AND (received_at, id) <= (t.at, @id)
              ORDER BY received_at DESC, id DESC LIMIT @n + 1)
            UNION ALL
            (SELECT id, received_at, host(source_ip), hostname, facility, severity, app_name, event_id, message
               FROM syslog.messages, t
              WHERE source_ip = @ip AND received_at >= t.at AND received_at < t.at + interval '1 day' AND (received_at, id) > (t.at, @id)
              ORDER BY received_at, id LIMIT @n)
            ORDER BY 2, 1
            """;
        cmd.Parameters.AddWithValue("ip", ip);
        cmd.Parameters.AddWithValue("at", receivedAt.UtcDateTime);
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("n", each);
        var rows = new List<MessageDto>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(ReadDto(r));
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
