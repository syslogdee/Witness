using System.Text.Json;
using Npgsql;
using NpgsqlTypes;

namespace Syslog.Api;

/// <summary>Writes administrative events to syslog.system_event. Best-effort: a failure to write
/// an audit row must never break the action being audited, so errors are swallowed.</summary>
public sealed class SystemEventWriter(string connectionString)
{
    private static readonly JsonSerializerOptions Json = new();

    public void Write(string category, string action, string actor, short severity = 6,
        string? subject = null, object? detail = null)
    {
        try
        {
            using var conn = new NpgsqlConnection(connectionString);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO syslog.system_event (severity, category, action, actor, subject, detail)
                VALUES (@sev, @cat, @act, @actor, @subject, @detail::jsonb)
                """;
            cmd.Parameters.AddWithValue("sev", severity);
            cmd.Parameters.AddWithValue("cat", category);
            cmd.Parameters.AddWithValue("act", action);
            cmd.Parameters.AddWithValue("actor", actor);
            cmd.Parameters.Add(new NpgsqlParameter("subject", NpgsqlDbType.Text)
            {
                Value = (object?)subject ?? DBNull.Value,
            });
            cmd.Parameters.Add(new NpgsqlParameter("detail", NpgsqlDbType.Jsonb)
            {
                Value = detail is null ? "{}" : JsonSerializer.Serialize(detail, Json),
            });
            cmd.ExecuteNonQuery();
        }
        catch (Exception e) when (e is NpgsqlException or InvalidOperationException or IOException)
        {
            // auditing must never break the operation
        }
    }
}
