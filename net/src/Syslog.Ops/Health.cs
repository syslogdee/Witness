using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;

namespace Syslog.Ops;

/// <summary>Health alert settings (appsettings.json "Health").</summary>
public sealed class HealthSettings
{
    public bool Enabled { get; set; } = true;
    public int CheckSeconds { get; set; } = 60;
    /// <summary>While a problem lasts, it is e-mailed again every this many hours.</summary>
    public int RemindHours { get; set; } = 6;
    /// <summary>status.json older than this means collection has stalled.</summary>
    public int StatusStaleSeconds { get; set; } = 90;
    public int DatabaseDownMinutes { get; set; } = 2;
    /// <summary>Messages waiting in the disk spool for longer than this.</summary>
    public int SpoolMinutes { get; set; } = 10;
    /// <summary>Nothing at all received for this long (0 = never alert on this).</summary>
    public int NothingReceivedMinutes { get; set; } = 30;
    public int MinFreeGB { get; set; } = 20;
    public int MinFreePercent { get; set; } = 5;
    public int BackupMaxAgeHours { get; set; } = 26;
    public int RestoreTestMaxAgeDays { get; set; } = 8;
    /// <summary>A weekly packet not signed off (review sign) within this many days is an alert (0 = off).</summary>
    public int ReviewDueDays { get; set; } = 7;
    /// <summary>Where the current health is written; empty = health.json beside status.json.</summary>
    public string File { get; set; } = "";
}

/// <summary>One thing wrong. Key identifies it across checks (for "still wrong" and "fixed").</summary>
public sealed record Problem(string Key, string Text)
{
    /// <summary>A few words for an e-mail subject.</summary>
    public string Title => Key.StartsWith("disk_", StringComparison.Ordinal) ? $"Low disk space on {Key[5..]}" : Key switch
    {
        "collector_status" => "Collection may have stopped",
        "database_down" => "Database unreachable",
        "spooling" => "Messages waiting in the spool",
        "nothing_received" => "Nothing received",
        "default_partition" => "Messages in the default partition",
        "quarantine" => "Messages quarantined",
        "dropped" => "Messages DROPPED",
        "archive_off" => "WAL archiving is off",
        "archive_failing" => "WAL archiving failing",
        "backup_state_unknown" => "Backup health unknown",
        "backup_missing" => "No verified base backup",
        "backup_running_stale" => "Backup operation exceeded its time limit",
        "backup_failed" => "Backup failing",
        "backup_old" => "No recent backup",
        "restore_test_failed" => "Restore test FAILED",
        "restore_test_old" => "No recent restore test",
        "hostlogs_stalled" => "Host log files not updating",
        "review_overdue" => "Weekly packet not signed off",
        _ => Key,
    };

    /// <summary>"1 minute", "5 minutes", "3 hours", "2 days".</summary>
    public static string Ago(TimeSpan t)
    {
        static string N(double v, string unit) { var n = (int)Math.Round(v); return $"{n} {unit}{(n == 1 ? "" : "s")}"; }
        return t.TotalMinutes < 90 ? N(t.TotalMinutes, "minute") : t.TotalHours < 48 ? N(t.TotalHours, "hour") : N(t.TotalDays, "day");
    }
}

/// <summary>What the collector reported in status.json.</summary>
public sealed record StatusFacts(DateTime WrittenUtc, long Received, bool DbUp, int SpoolFiles, long SpoolBytes,
                                 long Quarantined, long Dropped, long DefaultPartitionRows, string LastError)
{
    public static StatusFacts? Parse(string json)
    {
        try
        {
            var j = JsonNode.Parse(json);
            if (j is null)
            {
                return null;
            }
            var st = j["store"]!;
            long received = 0;
            foreach (var (_, l) in j["listeners"]!.AsObject())
            {
                received += l?["received"]?.GetValue<long>() ?? 0;
            }
            return new StatusFacts(
                DateTime.Parse(j["time"]!.GetValue<string>(), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal),
                received, st["db_up"]?.GetValue<bool>() ?? false, st["spool_files"]?.GetValue<int>() ?? 0,
                st["spool_bytes"]?.GetValue<long>() ?? 0, st["quarantined_rows"]?.GetValue<long>() ?? 0,
                st["dropped"]?.GetValue<long>() ?? 0, st["default_partition_rows"]?.GetValue<long>() ?? 0,
                st["last_error"]?.GetValue<string>() ?? "");
        }
        catch (Exception e) when (e is JsonException or FormatException or InvalidOperationException or NullReferenceException or KeyNotFoundException)
        {
            return null;
        }
    }
}

/// <summary>What the database says about archiving and backups. Null fields = not known.</summary>
public sealed record DbFacts(
    bool ArchiveOn, long ArchiveFailed, string? LastFailedWal, DateTime? LastFailedAt, DateTime? LastArchivedAt,
    DateTime? LastBaseDone, string? LastBaseError, DateTime? LastBaseFailedAt,
    DateTime? LastRestoreDone, string? LastRestoreError, DateTime? LastRestoreFailedAt, DateTime? FirstBaseDone,
    string? DataDirectory, DateTime? OldestRunningAt = null);

/// <summary>Free space on one disk that Witness or PostgreSQL writes to.</summary>
public sealed record DiskFacts(string Label, string Root, long Free, long Total);

/// <summary>
/// Turns facts into problems. Keeps what it needs between checks (when the database went down,
/// when the received counter last moved), so a short blip does not raise an alert.
/// </summary>
public sealed class HealthEvaluator(HealthSettings s, bool backupsEnabled, bool restoreTestsEnabled = true, int jobLimitMinutes = 240)
{
    private DateTime? _dbDownSince;
    private DateTime? _spoolSince;
    private long _lastReceived = -1;
    private DateTime _receivedMovedAt = DateTime.MinValue;
    private long _lastQuarantined = -1;
    private long _lastDropped = -1;

    /// <summary>Things that happened once (not a lasting condition), from the last Evaluate.</summary>
    public List<Problem> Events { get; } = [];

    public List<Problem> Evaluate(DateTime nowUtc, StatusFacts? st, bool statusFileExists, DbFacts? db, bool dbReachable,
                                  IEnumerable<DiskFacts> disks)
    {
        ArgumentNullException.ThrowIfNull(disks);
        var p = new List<Problem>();
        Events.Clear();
        static string Ago(TimeSpan t) => Problem.Ago(t);

        // Collection (from status.json, written every few seconds by the collector)
        if (st is null)
        {
            p.Add(new("collector_status", statusFileExists ? "The status file cannot be read: collection state unknown."
                                                           : "No status file: the collector is not running."));
        }
        else
        {
            var age = nowUtc - st.WrittenUtc;
            if (age.TotalSeconds > s.StatusStaleSeconds)
            {
                p.Add(new("collector_status", $"The collector has not updated its status for {Ago(age)}: collection may have stopped."));
            }
            _dbDownSince = st.DbUp ? null : _dbDownSince ?? nowUtc;
            if (_dbDownSince is { } down && nowUtc - down >= TimeSpan.FromMinutes(s.DatabaseDownMinutes))
            {
                p.Add(new("database_down", $"The database has been unreachable for {Ago(nowUtc - down)}. Messages are kept in the disk spool and will be written when it is back." +
                                           (st.LastError.Length > 0 ? $" Last error: {st.LastError}" : "")));
            }
            _spoolSince = st.SpoolFiles > 0 ? _spoolSince ?? nowUtc : null;
            if (_spoolSince is { } sp && nowUtc - sp >= TimeSpan.FromMinutes(s.SpoolMinutes))
            {
                p.Add(new("spooling", $"{st.SpoolFiles} spool file(s), {Backups.Mb(st.SpoolBytes)}, have been waiting to be written for {Ago(nowUtc - sp)}."));
            }
            if (st.Received != _lastReceived)
            {
                _lastReceived = st.Received;
                _receivedMovedAt = nowUtc;
            }
            if (s.NothingReceivedMinutes > 0 && _receivedMovedAt != DateTime.MinValue && nowUtc - _receivedMovedAt >= TimeSpan.FromMinutes(s.NothingReceivedMinutes))
            {
                p.Add(new("nothing_received", $"Nothing at all has been received for {Ago(nowUtc - _receivedMovedAt)}: check the senders and the network."));
            }
            if (st.DefaultPartitionRows > 0)
            {
                p.Add(new("default_partition", $"{st.DefaultPartitionRows:N0} message(s) landed in the default partition (a month with no partition)."));
            }
            if (_lastQuarantined >= 0 && st.Quarantined > _lastQuarantined)
            {
                Events.Add(new("quarantine", $"{st.Quarantined - _lastQuarantined:N0} message(s) were refused by the database and quarantined (kept in spool\\quarantine)."));
            }
            if (_lastDropped >= 0 && st.Dropped > _lastDropped)
            {
                Events.Add(new("dropped", $"{st.Dropped - _lastDropped:N0} message(s) were DROPPED: the queue and the spool were both full."));
            }
            _lastQuarantined = st.Quarantined;
            _lastDropped = st.Dropped;
        }

        // Disks
        foreach (var d in disks.Where(d => d.Total > 0))
        {
            var pct = 100.0 * d.Free / d.Total;
            if (d.Free < (long)s.MinFreeGB << 30 || pct < s.MinFreePercent)
            {
                p.Add(new("disk_" + d.Root.TrimEnd('\\', '/', ':').ToUpperInvariant(),
                          $"Disk {d.Root} ({d.Label}) is low on space: {Backups.Mb(d.Free)} free ({pct:F0} %)."));
            }
        }

        // Archiving and backups (from the database)
        if (backupsEnabled && (!dbReachable || db is null))
        {
            p.Add(new("backup_state_unknown", "Cannot read PostgreSQL backup history or archiver statistics. Backup health is unknown."));
        }
        if (backupsEnabled && dbReachable && db is not null)
        {
            if (!db.ArchiveOn)
            {
                p.Add(new("archive_off", "WAL archiving is off: backups cannot be rolled forward. Run schema 003 and restart PostgreSQL."));
            }
            else if (db.LastFailedAt is { } f && (db.LastArchivedAt is null || f > db.LastArchivedAt))
            {
                p.Add(new("archive_failing", $"WAL archiving is failing (last failure {f.ToLocalTime():yyyy-MM-dd HH:mm} on {db.LastFailedWal}). " +
                                             "PostgreSQL keeps the WAL until it succeeds, so its disk will fill: check the backup folder and its permissions."));
            }
            if (db.OldestRunningAt is { } started && nowUtc - started > TimeSpan.FromMinutes(Math.Max(1, jobLimitMinutes) + 5))
            {
                p.Add(new("backup_running_stale", $"A backup/restore record has been running for {Ago(nowUtc - started)}; inspect the job log."));
            }
            if (db.LastBaseDone is null)
            {
                if (db.LastBaseFailedAt is not null)
                {
                    p.Add(new("backup_failed", $"No base backup has succeeded yet. Last error: {db.LastBaseError}"));
                }
                else
                {
                    p.Add(new("backup_missing", "No successful base backup has been recorded yet."));
                }
            }
            else if (nowUtc - db.LastBaseDone.Value > TimeSpan.FromHours(s.BackupMaxAgeHours))
            {
                p.Add(new("backup_old", $"The newest good base backup is {Ago(nowUtc - db.LastBaseDone.Value)} old." +
                                        (db.LastBaseFailedAt > db.LastBaseDone ? $" Last error: {db.LastBaseError}" : "")));
            }
            if (restoreTestsEnabled && db.LastRestoreFailedAt is { } rf && (db.LastRestoreDone is null || rf > db.LastRestoreDone))
            {
                p.Add(new("restore_test_failed", $"The last restore test FAILED ({rf.ToLocalTime():yyyy-MM-dd HH:mm}): {db.LastRestoreError}"));
            }
            else if (restoreTestsEnabled && db.FirstBaseDone is { } first && nowUtc - first > TimeSpan.FromDays(s.RestoreTestMaxAgeDays)
                     && (db.LastRestoreDone is null || nowUtc - db.LastRestoreDone.Value > TimeSpan.FromDays(s.RestoreTestMaxAgeDays)))
            {
                p.Add(new("restore_test_old", $"No restore test has passed in the last {s.RestoreTestMaxAgeDays} days."));
            }
        }
        return p;
    }

    /// <summary>Reads what the database knows (archiver statistics, backup_runs). Null if it cannot be read.</summary>
    public static async Task<DbFacts?> ReadDbAsync(string connectionString, CancellationToken ct)
    {
        await using var c = new NpgsqlConnection(new NpgsqlConnectionStringBuilder(connectionString) { Timeout = 10 }.ConnectionString);
        await c.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand("""
            SELECT current_setting('archive_mode') <> 'off',
                   a.failed_count, a.last_failed_wal, a.last_failed_time, a.last_archived_time,
                   (SELECT max(finished_at) FROM syslog.backup_runs WHERE kind='base' AND status='done'),
                   (SELECT error FROM syslog.backup_runs WHERE kind='base' AND status='failed' ORDER BY id DESC LIMIT 1),
                   (SELECT max(started_at) FROM syslog.backup_runs WHERE kind='base' AND status='failed'),
                   (SELECT max(finished_at) FROM syslog.backup_runs WHERE kind='restore_test' AND status='done'),
                   (SELECT error FROM syslog.backup_runs WHERE kind='restore_test' AND status='failed' ORDER BY id DESC LIMIT 1),
                   (SELECT max(started_at) FROM syslog.backup_runs WHERE kind='restore_test' AND status='failed'),
                   (SELECT min(finished_at) FROM syslog.backup_runs WHERE kind='base' AND status='done'),
                   CASE WHEN pg_has_role('pg_read_all_settings', 'MEMBER') THEN current_setting('data_directory') END,
                   (SELECT min(started_at) FROM syslog.backup_runs WHERE status='running')
              FROM pg_stat_archiver a
            """, c);
        await using var rd = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await rd.ReadAsync(ct).ConfigureAwait(false))
        {
            return null;
        }
        DateTime? T(int i) => rd.IsDBNull(i) ? null : rd.GetDateTime(i);
        string? S(int i) => rd.IsDBNull(i) ? null : rd.GetString(i);
        return new DbFacts(rd.GetBoolean(0), rd.GetInt64(1), S(2), T(3), T(4), T(5), S(6), T(7), T(8), S(9), T(10), T(11), S(12), T(13));
    }
}

/// <summary>
/// Decides what to send: a problem is e-mailed when it first appears, again every RemindHours
/// while it lasts, and once more when it clears. Survives restarts through the health file.
/// </summary>
public sealed class AlertState
{
    public sealed class Entry
    {
        public string Text { get; set; } = "";
        public DateTime Since { get; set; }
        public DateTime LastSent { get; set; }
    }

    public Dictionary<string, Entry> Open { get; set; } = new(StringComparer.Ordinal);

    public sealed record Changes(List<Problem> New, List<Problem> Reminders, List<(Problem Problem, TimeSpan Lasted)> Cleared);

    public Changes Apply(IReadOnlyList<Problem> current, DateTime nowUtc, TimeSpan remind)
    {
        ArgumentNullException.ThrowIfNull(current);
        var fresh = new List<Problem>();
        var again = new List<Problem>();
        var cleared = new List<(Problem, TimeSpan)>();
        foreach (var pr in current)
        {
            if (Open.TryGetValue(pr.Key, out var e))
            {
                e.Text = pr.Text;
                if (nowUtc - e.LastSent >= remind)
                {
                    again.Add(pr);
                    e.LastSent = nowUtc;
                }
            }
            else
            {
                Open[pr.Key] = new Entry { Text = pr.Text, Since = nowUtc, LastSent = nowUtc };
                fresh.Add(pr);
            }
        }
        foreach (var key in Open.Keys.Where(k => current.All(c => c.Key != k)).ToList())
        {
            cleared.Add((new Problem(key, Open[key].Text), nowUtc - Open[key].Since));
            Open.Remove(key);
        }
        return new Changes(fresh, again, cleared);
    }
}
