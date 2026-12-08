using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Npgsql;
using Syslog.Reports;

namespace Syslog.Ops;

/// <summary>Per-host log files (appsettings.json "HostLogs").</summary>
public sealed class HostLogSettings
{
    public bool Enabled { get; set; } = true;
    /// <summary>One folder per sender, one file per day: &lt;Directory&gt;\&lt;host&gt;\syslog_YYYY-MM-DD.log (as the old server).</summary>
    public string Directory { get; set; } = @"D:\SyslogV2\hostlogs";
    /// <summary>"text" (time, severity, facility, program: message, as the old server) or "raw" (each message exactly as received).</summary>
    public string Format { get; set; } = "text";
    public int IntervalMinutes { get; set; } = 5;
    /// <summary>A day is rewritten from the database and sealed this long after it ends (late spooled messages included).</summary>
    public int FinalizeDelayMinutes { get; set; } = 60;
    public int CompressAfterDays { get; set; } = 7;
    /// <summary>Day files are deleted when older than this (0 = never).</summary>
    public int KeepDays { get; set; } = 730;
}

/// <summary>
/// Writes the per-host daily log files from the database (collection is not involved): new
/// messages are appended every few minutes; each day is then rewritten in full once it is over
/// and sealed: a SHA-256 manifest per day, recorded in the audit log. Older days are gzipped and,
/// past KeepDays, deleted. Times are local; a day is a local calendar day.
/// </summary>
public sealed class HostLogs(string connectionString, HostLogSettings s, HostNames names)
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    private static readonly string[] Sev = ["EMERG", "ALERT", "CRIT", "ERR", "WARNING", "NOTICE", "INFO", "DEBUG"];
    private static readonly string[] Fac = ["kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock",
                                            "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"];
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };
    private readonly TimeZoneInfo _zone = TimeZoneInfo.Local;

    public sealed class State
    {
        public DateOnly Since { get; set; }
        public DateOnly Day { get; set; }
        public DateTime CursorAt { get; set; }
        public long CursorId { get; set; }
        public List<DateOnly> Sealed { get; set; } = [];
        public DateTime LastOk { get; set; }
        public DateOnly LastHousekeeping { get; set; }
    }

    public string StatePath => Path.Combine(s.Directory, "_witness_state.json");
    public string ManifestDir => Path.Combine(s.Directory, "_manifest");

    public State LoadState()
    {
        try
        {
            if (File.Exists(StatePath))
            {
                return JsonSerializer.Deserialize<State>(File.ReadAllText(StatePath)) ?? new State();
            }
        }
        catch (Exception e) when (e is IOException or JsonException)
        {
            // start again from today; the day is rewritten when it is sealed anyway
        }
        return new State();
    }

    private void SaveState(State st)
    {
        var tmp = StatePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(st, Indented));
        File.Move(tmp, StatePath, overwrite: true);
    }

    /// <summary>One pass: append what is new today, seal finished days, tidy old files. Returns a short summary.</summary>
    public async Task<string> TickAsync(DateTime nowLocal, CancellationToken ct)
    {
        System.IO.Directory.CreateDirectory(s.Directory);
        var st = LoadState();
        var today = DateOnly.FromDateTime(nowLocal);
        if (st.Since == default)
        {
            st.Since = today;
        }
        if (st.Day != today)
        {
            st.Day = today;
            st.CursorAt = DayStartUtc(today);
            st.CursorId = 0;
        }
        var parts = new List<string>();

        // 1. Append today's new messages (up to a minute ago, so a batch being written is not split).
        var upTo = DateTime.UtcNow.AddMinutes(-1);
        var (rows, lastAt, lastId) = await AppendAsync(st.CursorAt, st.CursorId, upTo, DayStartUtc(today.AddDays(1)), ct).ConfigureAwait(false);
        if (rows > 0)
        {
            st.CursorAt = lastAt;
            st.CursorId = lastId;
            parts.Add($"{rows} message(s) appended");
        }

        // 2. Seal every finished day since Witness started writing host logs.
        for (var d = st.Since; d < today; d = d.AddDays(1))
        {
            if (st.Sealed.Contains(d) || nowLocal < d.AddDays(1).ToDateTime(TimeOnly.MinValue).AddMinutes(s.FinalizeDelayMinutes))
            {
                continue;
            }
            parts.Add(await SealAsync(d, ct).ConfigureAwait(false));
            st.Sealed.Add(d);
        }
        st.Sealed = st.Sealed.Where(d => d > today.AddDays(-60)).ToList();

        // 3. Once a day: gzip and delete old day files.
        if (st.LastHousekeeping != today)
        {
            var h = Housekeeping(today);
            if (h.Length > 0)
            {
                parts.Add(h);
            }
            st.LastHousekeeping = today;
        }
        st.LastOk = DateTime.UtcNow;
        SaveState(st);
        return string.Join("; ", parts);
    }

    private DateTime DayStartUtc(DateOnly d) => TimeZoneInfo.ConvertTimeToUtc(d.ToDateTime(TimeOnly.MinValue), _zone);

    private async Task<(long Rows, DateTime LastAt, long LastId)> AppendAsync(DateTime fromUtc, long afterId, DateTime upToUtc, DateTime dayEndUtc, CancellationToken ct)
    {
        var to = upToUtc < dayEndUtc ? upToUtc : dayEndUtc;
        if (to <= fromUtc)
        {
            return (0, fromUtc, afterId);
        }
        await using var c = new NpgsqlConnection(connectionString);
        await c.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(
            "SELECT id, received_at, host(source_ip), hostname, severity, facility, app_name, message, raw FROM syslog.messages " +
            "WHERE received_at >= @f AND received_at < @t AND (received_at, id) > (@f, @i) ORDER BY received_at, id", c);
        cmd.Parameters.AddWithValue("f", DateTime.SpecifyKind(fromUtc, DateTimeKind.Utc));
        cmd.Parameters.AddWithValue("t", DateTime.SpecifyKind(to, DateTimeKind.Utc));
        cmd.Parameters.AddWithValue("i", afterId);
        cmd.CommandTimeout = 0;
        var writers = new Dictionary<string, StreamWriter>(StringComparer.OrdinalIgnoreCase);
        long rows = 0;
        var lastAt = fromUtc;
        var lastId = afterId;
        try
        {
            await using var rd = await cmd.ExecuteReaderAsync(System.Data.CommandBehavior.SequentialAccess, ct).ConfigureAwait(false);
            while (await rd.ReadAsync(ct).ConfigureAwait(false))
            {
                var (id, at, host, line) = Line(rd);
                var day = DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(at, _zone));
                var path = FilePath(host, day);
                if (!writers.TryGetValue(path, out var w))
                {
                    System.IO.Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                    writers[path] = w = new StreamWriter(new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read), new UTF8Encoding(false));
                }
                await w.WriteAsync(line.AsMemory(), ct).ConfigureAwait(false);
                rows++;
                lastAt = at;
                lastId = id;
            }
        }
        finally
        {
            foreach (var w in writers.Values)
            {
                await w.DisposeAsync().ConfigureAwait(false);
            }
        }
        return (rows, lastAt, lastId);
    }

    /// <summary>
    /// Rewrites one day's files completely from the database (so messages that arrived late, from a
    /// spool, are included), writes the day's SHA-256 manifest and records it in the audit log.
    /// </summary>
    public async Task<string> SealAsync(DateOnly day, CancellationToken ct)
    {
        System.IO.Directory.CreateDirectory(s.Directory);
        await using var c = new NpgsqlConnection(connectionString);
        await c.OpenAsync(ct).ConfigureAwait(false);
        var from = DayStartUtc(day);
        var to = DayStartUtc(day.AddDays(1));
        await using var cmd = new NpgsqlCommand(
            "SELECT id, received_at, host(source_ip), hostname, severity, facility, app_name, message, raw FROM syslog.messages " +
            "WHERE received_at >= @f AND received_at < @t ORDER BY received_at, id", c);
        cmd.Parameters.AddWithValue("f", from);
        cmd.Parameters.AddWithValue("t", to);
        cmd.CommandTimeout = 0;
        var writers = new Dictionary<string, StreamWriter>(StringComparer.OrdinalIgnoreCase);
        long rows = 0;
        try
        {
            await using var rd = await cmd.ExecuteReaderAsync(System.Data.CommandBehavior.SequentialAccess, ct).ConfigureAwait(false);
            while (await rd.ReadAsync(ct).ConfigureAwait(false))
            {
                var (_, _, host, line) = Line(rd);
                var path = FilePath(host, day) + ".sealing";
                if (!writers.TryGetValue(path, out var w))
                {
                    System.IO.Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                    writers[path] = w = new StreamWriter(new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None), new UTF8Encoding(false));
                }
                await w.WriteAsync(line.AsMemory(), ct).ConfigureAwait(false);
                rows++;
            }
        }
        finally
        {
            foreach (var w in writers.Values)
            {
                await w.DisposeAsync().ConfigureAwait(false);
            }
        }
        var manifest = new StringBuilder();
        foreach (var sealing in writers.Keys.Order(StringComparer.OrdinalIgnoreCase))
        {
            var final = sealing[..^".sealing".Length];
            File.Move(sealing, final, overwrite: true);
            manifest.Append(Inv, $"{Sha(final)}  {Path.GetRelativePath(s.Directory, final).Replace('\\', '/')}\n");
        }
        System.IO.Directory.CreateDirectory(ManifestDir);
        var mpath = Path.Combine(ManifestDir, $"syslog_{day:yyyy-MM-dd}.sha256");
        await File.WriteAllTextAsync(mpath, manifest.ToString(), ct).ConfigureAwait(false);
        var msha = Sha(mpath);
        await using (var audit = new NpgsqlCommand("INSERT INTO syslog.audit_log (event_type, detail) VALUES ('hostlogs_sealed', @d)", c))
        {
            audit.Parameters.AddWithValue("d", $"{day:yyyy-MM-dd}: {writers.Count} file(s), {rows} message(s); manifest sha256={msha}");
            await audit.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        return $"{day:yyyy-MM-dd} sealed: {writers.Count} file(s), {rows} message(s)";
    }

    private (long Id, DateTime At, string Host, string Line) Line(NpgsqlDataReader rd)
    {
        var id = rd.GetInt64(0);
        var at = DateTime.SpecifyKind(rd.GetDateTime(1), DateTimeKind.Utc);
        var ip = rd.IsDBNull(2) ? "" : rd.GetString(2);
        var hostname = rd.IsDBNull(3) ? null : rd.GetString(3);
        int sev = rd.IsDBNull(4) ? -1 : rd.GetInt16(4);
        int fac = rd.IsDBNull(5) ? -1 : rd.GetInt16(5);
        var app = rd.IsDBNull(6) ? null : rd.GetString(6);
        var message = rd.IsDBNull(7) ? "" : rd.GetString(7);
        var raw = rd.IsDBNull(8) ? [] : (byte[])rd[8];
        var host = names.Name(ip, hostname);
        var local = TimeZoneInfo.ConvertTimeFromUtc(at, _zone).ToString("yyyy-MM-dd HH:mm:ss.fff", Inv);
        string text;
        if (s.Format.Equals("raw", StringComparison.OrdinalIgnoreCase))
        {
            text = Encoding.UTF8.GetString(raw).TrimEnd('\r', '\n');
        }
        else
        {
            var sevName = sev is >= 0 and < 8 ? Sev[sev] : "-";
            var facName = fac is >= 0 and < 24 ? Fac[fac] : "-";
            text = $"{local} [{sevName,-8}] [{facName}] {(string.IsNullOrEmpty(app) ? "-" : app)}: {message}";
        }
        return (id, at, host, text.Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal) + "\n");
    }

    public string FilePath(string host, DateOnly day)
    {
        var name = string.IsNullOrWhiteSpace(host) ? "unknown" : host;
        foreach (var ch in "<>:\"/\\|?*")
        {
            name = name.Replace(ch, '_');
        }
        name = name.Trim().TrimEnd('.');
        if (name.Length > 50)
        {
            name = name[..50];
        }
        return Path.Combine(s.Directory, name, $"syslog_{day:yyyy-MM-dd}.log");
    }

    /// <summary>gzips day files older than CompressAfterDays and deletes those older than KeepDays.</summary>
    public string Housekeeping(DateOnly today)
    {
        int zipped = 0, deleted = 0;
        if (!System.IO.Directory.Exists(s.Directory))
        {
            return "";
        }
        foreach (var f in System.IO.Directory.EnumerateFiles(s.Directory, "syslog_*", SearchOption.AllDirectories))
        {
            var name = Path.GetFileName(f);
            if (name.Length < 17 || !DateOnly.TryParseExact(name.AsSpan(7, 10), "yyyy-MM-dd", Inv, DateTimeStyles.None, out var d))
            {
                continue;   // no date: never touched
            }
            var age = today.DayNumber - d.DayNumber;
            try
            {
                if (s.KeepDays > 0 && age > s.KeepDays)
                {
                    File.Delete(f);
                    deleted++;
                }
                else if (s.CompressAfterDays > 0 && age > s.CompressAfterDays && name.EndsWith(".log", StringComparison.Ordinal)
                         && !f.StartsWith(ManifestDir, StringComparison.OrdinalIgnoreCase))
                {
                    var gz = f + ".gz";
                    using (var src = File.OpenRead(f))
                    using (var dst = File.Create(gz))
                    using (var z = new GZipStream(dst, CompressionLevel.SmallestSize))
                    {
                        src.CopyTo(z);
                    }
                    var m = Path.Combine(ManifestDir, $"syslog_{d:yyyy-MM-dd}.sha256");
                    if (File.Exists(m))
                    {
                        File.AppendAllText(m, $"{Sha(gz)}  {Path.GetRelativePath(s.Directory, gz).Replace('\\', '/')}\n");
                    }
                    File.Delete(f);
                    zipped++;
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // tried again tomorrow
            }
        }
        return zipped + deleted == 0 ? "" : $"{zipped} day file(s) compressed, {deleted} deleted";
    }

    private static string Sha(string path)
    {
        using var f = File.OpenRead(path);
        return Convert.ToHexStringLower(SHA256.HashData(f));
    }
}
