using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Syslog.Service;

/// <summary>
/// Read-only access to the old (production) server's SQLite database, for the daily comparison
/// and the parser replay. Opened with Mode=ReadOnly and query_only, so it can never write to
/// the old server's audit data. The old server stores received_at as local time without an
/// offset ("2026-12-07T13:05:01.123456"); this machine's time zone turns it into UTC.
/// </summary>
public sealed class OldServer : IDisposable
{
    private readonly SqliteConnection _conn;

    public OldServer(string path)
    {
        if (!File.Exists(path))
        {
            throw new FileNotFoundException($"The old server's database was not found at {path} (Compare:OldDatabase in appsettings.json)", path);
        }
        var cs = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadOnly,
            DefaultTimeout = 60,
            Pooling = false,
        };
        _conn = new SqliteConnection(cs.ToString());
        _conn.Open();
        using var cmd = _conn.CreateCommand();
        cmd.CommandText = "PRAGMA query_only=ON; PRAGMA busy_timeout=60000;";
        cmd.ExecuteNonQuery();
    }

    public void Dispose() => _conn.Dispose();

    /// <summary>The newest received_at in the old database (to tell whether a day is finished).</summary>
    public string Newest()
    {
        using var cmd = _conn.CreateCommand();
        cmd.CommandText = "SELECT max(received_at) FROM messages";
        return cmd.ExecuteScalar() as string ?? "";
    }

    /// <summary>Messages per sender per UTC hour for one local day.</summary>
    public List<(string UtcHour, string Ip, string Host, long Count)> CountsForDay(DateOnly day)
    {
        var lo = day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + "T00:00:00";
        var hi = day.AddDays(1).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + "T00:00:00";
        using var cmd = _conn.CreateCommand();
        // "+source_ip" stops SQLite choosing the source_ip index and scanning the whole table;
        // the received_at index limits the read to this one day.
        cmd.CommandText = "SELECT source_ip, substr(received_at, 1, 13) AS hr, count(*), min(hostname) " +
                          "FROM messages WHERE received_at >= $lo AND received_at < $hi GROUP BY +source_ip, hr";
        cmd.Parameters.AddWithValue("$lo", lo);
        cmd.Parameters.AddWithValue("$hi", hi);
        cmd.CommandTimeout = 1800;
        var rows = new List<(string, string, string, long)>();
        using var rd = cmd.ExecuteReader();
        while (rd.Read())
        {
            var localHour = rd.GetString(1);
            rows.Add((ToUtcHour(localHour), rd.IsDBNull(0) ? "" : rd.GetString(0), rd.IsDBNull(3) ? "" : rd.GetString(3), rd.GetInt64(2)));
        }
        return rows;
    }

    /// <summary>"2026-12-07T13" local -> "2026-12-07T18" UTC, with this machine's daylight-saving rules.</summary>
    public static string ToUtcHour(string localHour)
    {
        var local = DateTime.ParseExact(localHour, "yyyy-MM-dd'T'HH", CultureInfo.InvariantCulture, DateTimeStyles.None);
        if (TimeZoneInfo.Local.IsInvalidTime(local))
        {
            local = local.AddHours(1);          // the skipped hour on the spring-forward day cannot hold real stamps
        }
        // The repeated hour on the fall-back day is ambiguous in the old server's data; it is read as
        // standard time (the report explains the one-hour difference that can cause).
        return TimeZoneInfo.ConvertTimeToUtc(DateTime.SpecifyKind(local, DateTimeKind.Unspecified), TimeZoneInfo.Local)
                           .ToString("yyyy-MM-dd'T'HH", CultureInfo.InvariantCulture);
    }

    /// <summary>One stored message and what the old server made of it.</summary>
    public sealed record OldMessage(long Id, DateTimeOffset ReceivedAt, string Ip, byte[] Raw,
                                    string? Hostname, string? AppName, int? EventId, int? Facility, int? Severity);

    /// <summary>
    /// A spread of different kinds of message from the last <paramref name="days"/> days: per sender,
    /// at most 3 of each program + event ID + message shape, at most 300 per sender, 50,000 in all.
    /// </summary>
    public List<OldMessage> Sample(int days, Action<long, int, int>? progress = null)
    {
        var cutoff = DateTime.Now.AddDays(-days).ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture);
        long lastId;
        using (var first = _conn.CreateCommand())
        {
            first.CommandText = "SELECT id FROM messages WHERE received_at >= $c ORDER BY received_at LIMIT 1";
            first.Parameters.AddWithValue("$c", cutoff);
            var r = first.ExecuteScalar();
            if (r is null)
            {
                return [];
            }
            lastId = Convert.ToInt64(r, CultureInfo.InvariantCulture) - 1;
        }
        const int perKind = 3, perSender = 300, total = 50_000, chunk = 20_000;
        var kinds = new Dictionary<string, int>(StringComparer.Ordinal);
        var senders = new Dictionary<string, int>(StringComparer.Ordinal);
        var picked = new List<OldMessage>();
        long scanned = 0;
        while (picked.Count < total)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT id, received_at, source_ip, hostname, app_name, event_id, facility, severity, raw, message " +
                              "FROM messages WHERE id > $id ORDER BY id LIMIT $n";
            cmd.Parameters.AddWithValue("$id", lastId);
            cmd.Parameters.AddWithValue("$n", chunk);
            cmd.CommandTimeout = 600;
            using var rd = cmd.ExecuteReader();
            var any = false;
            while (rd.Read())
            {
                any = true;
                lastId = rd.GetInt64(0);
                scanned++;
                var ip = rd.IsDBNull(2) ? "" : rd.GetString(2);
                if (senders.GetValueOrDefault(ip) >= perSender)
                {
                    continue;
                }
                byte[] raw = rd.IsDBNull(8) ? [] : rd.GetFieldType(8) == typeof(byte[]) ? (byte[])rd[8]
                    : System.Text.Encoding.UTF8.GetBytes(rd.GetString(8));
                if (raw.Length == 0 && !rd.IsDBNull(9))
                {
                    raw = System.Text.Encoding.UTF8.GetBytes(rd.GetString(9));
                }
                var app = rd.IsDBNull(4) ? null : rd.GetString(4);
                int? ev = rd.IsDBNull(5) ? null : rd.GetInt32(5);
                var key = $"{ip}\u001f{app}\u001f{ev}\u001f{Shape(System.Text.Encoding.UTF8.GetString(raw))}";
                if (kinds.GetValueOrDefault(key) >= perKind)
                {
                    continue;
                }
                kinds[key] = kinds.GetValueOrDefault(key) + 1;
                senders[ip] = senders.GetValueOrDefault(ip) + 1;
                var received = DateTime.TryParse(rd.GetString(1), CultureInfo.InvariantCulture, DateTimeStyles.None, out var t)
                    ? new DateTimeOffset(DateTime.SpecifyKind(t, DateTimeKind.Unspecified), TimeZoneInfo.Local.GetUtcOffset(t))
                    : DateTimeOffset.Now;
                picked.Add(new OldMessage(lastId, received, ip, raw, rd.IsDBNull(3) ? null : rd.GetString(3), app, ev,
                                          rd.IsDBNull(6) ? null : rd.GetInt32(6), rd.IsDBNull(7) ? null : rd.GetInt32(7)));
                if (picked.Count >= total)
                {
                    break;
                }
            }
            progress?.Invoke(scanned, picked.Count, senders.Count);
            if (!any)
            {
                break;
            }
        }
        return picked;
    }

    /// <summary>What kind of message this is, ignoring the parts that change every time.</summary>
    internal static string Shape(string text)
    {
        var t = text.Length > 200 ? text[..200] : text;
        t = System.Text.RegularExpressions.Regex.Replace(t, @"^<\d+>", "");
        t = System.Text.RegularExpressions.Regex.Replace(t, @"\b[0-9A-Fa-f]{8,}\b", "x");
        t = System.Text.RegularExpressions.Regex.Replace(t, @"\d+", "0");
        var words = t.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Take(12).Where(w => w.Length < 40);
        var shape = string.Join(' ', words);
        return shape.Length > 90 ? shape[..90] : shape;
    }
}
