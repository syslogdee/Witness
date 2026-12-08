using System.Formats.Tar;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace Syslog.Ops;

#pragma warning disable CA1819 // bound from appsettings.json

/// <summary>Backup settings (appsettings.json "Backup").</summary>
public sealed class BackupSettings
{
    public bool Enabled { get; set; }
    /// <summary>Base backups go in Directory\base, archived WAL in Directory\wal. Best on another disk.</summary>
    public string Directory { get; set; } = @"D:\WitnessBackup";
    /// <summary>The syslog_backup role (REPLICATION). No database is needed.</summary>
    public string ConnectionString { get; set; } = "Host=localhost;Username=syslog_backup;Password=CHANGE_ME";
    /// <summary>PostgreSQL's bin folder; empty = found from the PostgreSQL service.</summary>
    public string PgBin { get; set; } = "";
    public string At { get; set; } = "01:30";
    /// <summary>Base backups are kept this many days (and WAL back to the oldest kept one).</summary>
    public int KeepDays { get; set; } = 14;
    /// <summary>...but never fewer than this many good ones.</summary>
    public int KeepAtLeast { get; set; } = 3;
    public bool RestoreTest { get; set; } = true;
    public string RestoreTestDay { get; set; } = "Sun";
    public string RestoreTestAt { get; set; } = "03:00";
    /// <summary>Where the test restore is unpacked; empty = Directory\restore-test. Needs room for the whole database.</summary>
    public string RestoreTestDirectory { get; set; } = "";
    public int RestoreTestPort { get; set; } = 55432;
    /// <summary>Days of the restored copy re-verified by verify_integrity (0 = everything).</summary>
    public int RestoreTestVerifyDays { get; set; } = 7;
    /// <summary>The restored copy may be at most this far behind the live database.</summary>
    public int RestoreTestMaxLagMinutes { get; set; } = 60;
    public int TimeLimitMinutes { get; set; } = 240;
    /// <summary>E-mail each restore test result (a failure is always e-mailed).</summary>
    public bool EmailRestoreTest { get; set; } = true;

    public string BaseDir => Path.Combine(Directory, "base");
    public string WalDir => Path.Combine(Directory, "wal");
    public string RestoreDir => string.IsNullOrWhiteSpace(RestoreTestDirectory) ? Path.Combine(Directory, "restore-test") : RestoreTestDirectory;
}

public sealed record BackupResult(string Kind, string Name, bool Ok, string Summary, string? Error);

/// <summary>One base backup on disk.</summary>
public sealed record BaseBackup(string Name, string Path, DateTime TakenUtc, bool Complete, long Bytes);

/// <summary>
/// Nightly base backups (pg_basebackup, compressed tar, with the WAL needed to make each one
/// consistent on its own), retention of base backups and archived WAL, and the restore test:
/// the newest base backup is restored, rolled forward through the archived WAL into a
/// temporary PostgreSQL instance, checked, and thrown away.
/// </summary>
public sealed partial class Backups(string dbConnection, BackupSettings settings, ILogger log)
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    public const string Base = "base";
    public const string RestoreTestKind = "restore_test";

    public BackupSettings Settings => settings;

    // ── base backup ──────────────────────────────────────────────────────

    public async Task<BackupResult> RunBaseAsync(CancellationToken ct)
    {
        var name = "base_" + DateTime.Now.ToString("yyyyMMdd_HHmmss", Inv);
        await using var db = new NpgsqlConnection(dbConnection);
        await db.OpenAsync(ct).ConfigureAwait(false);
        var id = await StartRunAsync(db, Base, name, ct).ConfigureAwait(false);
        var tmp = Path.Combine(settings.BaseDir, name + ".partial");
        var final = Path.Combine(settings.BaseDir, name);
        var started = DateTime.UtcNow;
        try
        {
            var bin = PgTools.FindBin(settings.PgBin) ?? throw new InvalidOperationException(
                "PostgreSQL's bin folder (pg_basebackup) was not found; set Backup:PgBin");
            System.IO.Directory.CreateDirectory(settings.BaseDir);
            var cs = new NpgsqlConnectionStringBuilder(settings.ConnectionString);
            var segSize = await WalSegmentSizeAsync(db, ct).ConfigureAwait(false);
            var r = await PgTools.RunAsync(PgTools.Exe(bin, "pg_basebackup"),
                [
                    "-h", cs.Host ?? "localhost", "-p", cs.Port.ToString(Inv), "-U", cs.Username ?? "syslog_backup",
                    "-D", tmp, "-Ft", "-z", "-Xstream", "-c", "fast", "--no-password", "-l", "Witness " + name,
                ],
                new Dictionary<string, string> { ["PGPASSWORD"] = cs.Password ?? "", ["PGCONNECT_TIMEOUT"] = "30" },
                TimeSpan.FromMinutes(settings.TimeLimitMinutes), ct).ConfigureAwait(false);
            if (!r.Ok)
            {
                throw new InvalidOperationException(r.TimedOut ? $"pg_basebackup did not finish in {settings.TimeLimitMinutes} minutes"
                                                                : "pg_basebackup failed: " + r.Tail());
            }
            var manifest = ReadManifest(tmp);
            var sums = new StringBuilder();
            long bytes = 0;
            var files = new JsonObject();
            foreach (var f in System.IO.Directory.GetFiles(tmp).Order(StringComparer.Ordinal))
            {
                var hash = await Sha256Async(f, ct).ConfigureAwait(false);
                var len = new FileInfo(f).Length;
                bytes += len;
                sums.Append(Inv, $"{hash}  {Path.GetFileName(f)}\n");
                files[Path.GetFileName(f)] = new JsonObject { ["bytes"] = len, ["sha256"] = hash };
            }
            await File.WriteAllTextAsync(Path.Combine(tmp, "SHA256SUMS.txt"), sums.ToString(), ct).ConfigureAwait(false);
            System.IO.Directory.Move(tmp, final);
            var detail = new JsonObject
            {
                ["start_lsn"] = manifest.StartLsn,
                ["timeline"] = manifest.Timeline,
                ["start_wal"] = Wal.FileName(manifest.Timeline, Wal.ParseLsn(manifest.StartLsn), segSize),
                ["wal_segment_size"] = segSize,
                ["data_bytes"] = manifest.DataBytes,
                ["seconds"] = (int)(DateTime.UtcNow - started).TotalSeconds,
                ["files"] = files,
            };
            await FinishRunAsync(db, id, "done", bytes, detail, null, ct).ConfigureAwait(false);
            await AuditAsync(db, "backup_completed", $"{name} {Mb(bytes)} start_wal={detail["start_wal"]}", ct).ConfigureAwait(false);
            var pruned = await PruneAsync(db, ct).ConfigureAwait(false);
            return new BackupResult(Base, name, true,
                $"{name}: {Mb(bytes)} compressed ({Mb(manifest.DataBytes)} of data) in {detail["seconds"]} s{(pruned.Length > 0 ? "; " + pruned : "")}", null);
        }
#pragma warning disable CA1031 // any failure is recorded, audited and reported; the scheduler retries
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
#pragma warning restore CA1031
        {
            TryDelete(tmp);
            var msg = Plain(e);
            await FinishRunAsync(db, id, "failed", null, new JsonObject(), msg, CancellationToken.None).ConfigureAwait(false);
            await AuditAsync(db, "backup_failed", $"{name}: {msg}", CancellationToken.None).ConfigureAwait(false);
            Log.Failed(log, Base, msg);
            return new BackupResult(Base, name, false, "", msg);
        }
    }

    internal sealed record Manifest(string StartLsn, uint Timeline, long DataBytes);

    internal static Manifest ReadManifest(string dir)
    {
        var path = Path.Combine(dir, "backup_manifest");
        if (!File.Exists(path))
        {
            throw new InvalidDataException("the backup has no backup_manifest");
        }
        var j = JsonNode.Parse(File.ReadAllText(path))!;
        var range = j["WAL-Ranges"]!.AsArray()[0]!;
        long data = j["Files"]!.AsArray().Sum(f => f!["Size"]!.GetValue<long>());
        return new Manifest(range["Start-LSN"]!.GetValue<string>(), range["Timeline"]!.GetValue<uint>(), data);
    }

    // ── what is on disk, retention ────────────────────────────────────────

    public IReadOnlyList<BaseBackup> List()
    {
        if (!System.IO.Directory.Exists(settings.BaseDir))
        {
            return [];
        }
        var list = new List<BaseBackup>();
        foreach (var d in System.IO.Directory.GetDirectories(settings.BaseDir))
        {
            var n = Path.GetFileName(d);
            var stamp = n.Replace(".partial", "", StringComparison.Ordinal);
            if (!DateTime.TryParseExact(stamp, "'base_'yyyyMMdd_HHmmss", Inv, DateTimeStyles.AssumeLocal, out var taken))
            {
                continue;   // not ours
            }
            var complete = !n.EndsWith(".partial", StringComparison.Ordinal)
                           && File.Exists(Path.Combine(d, "backup_manifest")) && File.Exists(Path.Combine(d, "SHA256SUMS.txt"));
            var bytes = new DirectoryInfo(d).EnumerateFiles().Sum(f => f.Length);
            list.Add(new BaseBackup(n, d, taken.ToUniversalTime(), complete, bytes));
        }
        return list.OrderByDescending(b => b.TakenUtc).ToList();
    }

    /// <summary>
    /// Removes base backups past KeepDays (always keeping the newest KeepAtLeast good ones and the
    /// newest one that passed a restore test), leftovers of failed runs, and archived WAL older
    /// than the oldest base backup kept. Returns a one-line summary ("" when nothing was removed).
    /// </summary>
    public async Task<string> PruneAsync(NpgsqlConnection db, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var all = List();
        var good = all.Where(b => b.Complete).ToList();
        var keep = new HashSet<string>(StringComparer.Ordinal);
        foreach (var b in good.Take(Math.Max(1, settings.KeepAtLeast)))
        {
            keep.Add(b.Name);
        }
        foreach (var b in good.Where(b => b.TakenUtc >= DateTime.UtcNow.AddDays(-Math.Max(1, settings.KeepDays))))
        {
            keep.Add(b.Name);
        }
        var tested = await LastRestoreTestedBaseAsync(db, ct).ConfigureAwait(false);
        if (tested is not null && good.Any(b => b.Name == tested))
        {
            keep.Add(tested);
        }
        int removedBases = 0, removedWal = 0;
        foreach (var b in all.Where(b => !keep.Contains(b.Name)))
        {
            if (!b.Complete && b.TakenUtc > DateTime.UtcNow.AddDays(-1))
            {
                continue;   // may still be running
            }
            if (TryDelete(b.Path))
            {
                removedBases++;
                if (b.Complete)
                {
                    await AuditAsync(db, "backup_removed", $"{b.Name} (older than {settings.KeepDays} days)", ct).ConfigureAwait(false);
                }
            }
        }
        var oldest = good.Where(b => keep.Contains(b.Name)).MinBy(b => b.TakenUtc);
        if (oldest is not null && System.IO.Directory.Exists(settings.WalDir))
        {
            var startWal = ReadStartWal(oldest.Path);
            foreach (var f in System.IO.Directory.GetFiles(settings.WalDir))
            {
                if (Wal.OlderThan(Path.GetFileName(f), startWal))
                {
                    try
                    {
                        File.Delete(f);
                        removedWal++;
                    }
                    catch (IOException)
                    {
                        // next time
                    }
                    catch (UnauthorizedAccessException)
                    {
                        // next time
                    }
                }
            }
        }
        return removedBases + removedWal == 0 ? "" : $"removed {removedBases} old base backup(s) and {removedWal} archived WAL file(s)";
    }

    private static string ReadStartWal(string dir)
    {
        var m = ReadManifest(dir);
        return Wal.FileName(m.Timeline, Wal.ParseLsn(m.StartLsn));
    }

    // ── restore test ─────────────────────────────────────────────────────

    /// <summary>
    /// Restores the newest complete base backup and every archived WAL segment after it into a
    /// temporary PostgreSQL instance (on RestoreTestPort, localhost only, archiving off), waits for
    /// recovery to finish, and checks: the hash chain of the restored copy is identical to the live
    /// one up to the last restored batch; verify_integrity() finds nothing over the last
    /// RestoreTestVerifyDays; the copy is at most RestoreTestMaxLagMinutes behind. Then it stops the
    /// instance and deletes it.
    /// </summary>
    public async Task<BackupResult> RestoreTestAsync(CancellationToken ct)
    {
        var b = List().FirstOrDefault(x => x.Complete)
                ?? throw new InvalidOperationException("There is no complete base backup to test yet.");
        var name = "restore_" + b.Name;
        await using var db = new NpgsqlConnection(dbConnection);
        await db.OpenAsync(ct).ConfigureAwait(false);
        var id = await StartRunAsync(db, RestoreTestKind, name, ct).ConfigureAwait(false);
        var work = Path.Combine(settings.RestoreDir, "restore_" + DateTime.Now.ToString("yyyyMMdd_HHmmss", Inv));
        var data = Path.Combine(work, "data");
        string? bin = null;
        var started = DateTime.UtcNow;
        var running = false;
        try
        {
            bin = PgTools.FindBin(settings.PgBin) ?? throw new InvalidOperationException("PostgreSQL's bin folder (pg_ctl) was not found; set Backup:PgBin");
            await CleanOldRestoresAsync(bin, ct).ConfigureAwait(false);
            var manifest = ReadManifest(b.Path);
            System.IO.Directory.CreateDirectory(work);
            var need = (long)(manifest.DataBytes * 1.2) + (4L << 30);
            var free = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(work))!).AvailableFreeSpace;
            if (free < need)
            {
                throw new InvalidOperationException($"not enough free space in {settings.RestoreDir}: {Mb(free)} free, about {Mb(need)} needed (set Backup:RestoreTestDirectory)");
            }

            // 1. Unpack: the data folder, then the WAL that makes it consistent.
            System.IO.Directory.CreateDirectory(data);
            await ExtractAsync(Path.Combine(b.Path, "base.tar.gz"), data, ct).ConfigureAwait(false);
            System.IO.Directory.CreateDirectory(Path.Combine(data, "pg_wal"));
            await ExtractAsync(Path.Combine(b.Path, "pg_wal.tar.gz"), Path.Combine(data, "pg_wal"), ct).ConfigureAwait(false);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(data, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            // 2. Configure as a private, non-archiving instance that rolls forward through the archive.
            PrepareRestoredConfig(data, settings.WalDir, settings.RestoreTestPort);

            // 3. Start it, and wait for recovery to end.
            var log2 = Path.Combine(work, "postgres.log");
            var limit = TimeSpan.FromMinutes(settings.TimeLimitMinutes);
            var start = await PgTools.RunAsync(PgTools.Exe(bin, "pg_ctl"), ["-D", data, "-l", log2, "-w", "-t", ((int)limit.TotalSeconds).ToString(Inv), "start"],
                                               null, limit + TimeSpan.FromMinutes(1), ct).ConfigureAwait(false);
            running = true;
            if (!start.Ok)
            {
                throw new InvalidOperationException("the restored copy did not start: " + start.Tail(3) + " " + LogTail(log2));
            }
            var restoredCs = new NpgsqlConnectionStringBuilder(dbConnection)
            {
                Host = "127.0.0.1", Port = settings.RestoreTestPort, Pooling = false, CommandTimeout = 0, Timeout = 30,
            }.ConnectionString;
            // pg_ctl reports "started" once recovery is under way; with hot standby off the copy
            // refuses connections (57P03) until recovery is complete, so keep trying until then.
            var deadline = DateTime.UtcNow + limit;
            NpgsqlConnection? opened = null;
            while (opened is null)
            {
                var attempt = new NpgsqlConnection(restoredCs);
                try
                {
                    await attempt.OpenAsync(ct).ConfigureAwait(false);
                    opened = attempt;
                }
                catch (PostgresException e) when (e.SqlState == "57P03" && DateTime.UtcNow < deadline)
                {
                    await attempt.DisposeAsync().ConfigureAwait(false);
                    await Task.Delay(3000, ct).ConfigureAwait(false);
                }
                catch (PostgresException e) when (e.SqlState == "57P03")
                {
                    await attempt.DisposeAsync().ConfigureAwait(false);
                    throw new InvalidOperationException($"recovery did not finish in {settings.TimeLimitMinutes} minutes ({LogTail(log2)})", e);
                }
            }
            await using var rc = opened;
            while (await ScalarAsync<bool>(rc, "SELECT pg_is_in_recovery()", ct).ConfigureAwait(false))
            {
                if (DateTime.UtcNow > deadline)
                {
                    throw new InvalidOperationException($"recovery did not finish in {settings.TimeLimitMinutes} minutes");
                }
                await Task.Delay(2000, ct).ConfigureAwait(false);
            }

            // 4. Check it.
            var (seq, chain, written) = await LastBatchAsync(rc, null, ct).ConfigureAwait(false);
            var (_, liveChain, _) = await LastBatchAsync(db, seq, ct).ConfigureAwait(false);
            var (_, _, liveWritten) = await LastBatchAsync(db, null, ct).ConfigureAwait(false);
            var problems = new List<string>();
            if (seq == 0)
            {
                problems.Add("the restored copy has no batches");
            }
            else if (liveChain is null || !chain!.AsSpan().SequenceEqual(liveChain))
            {
                problems.Add($"batch {seq}: the restored hash chain differs from the live database");
            }
            var lag = Math.Max(0, (liveWritten - written).TotalMinutes);
            if (lag > settings.RestoreTestMaxLagMinutes)
            {
                problems.Add($"the restored copy is {lag:F0} minutes behind the live database (limit {settings.RestoreTestMaxLagMinutes}); is WAL archiving working?");
            }
            var from = settings.RestoreTestVerifyDays <= 0 ? DateTime.MinValue : DateTime.UtcNow.AddDays(-settings.RestoreTestVerifyDays);
            await using (var cmd = new NpgsqlCommand("SELECT chain_seq, problem FROM syslog.verify_integrity(@f, 'infinity')", rc))
            {
                cmd.Parameters.AddWithValue("f", settings.RestoreTestVerifyDays <= 0 ? DateTime.MinValue : DateTime.SpecifyKind(from, DateTimeKind.Utc));
                cmd.Parameters[0].NpgsqlDbType = NpgsqlTypes.NpgsqlDbType.TimestampTz;
                await using var rd = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
                while (await rd.ReadAsync(ct).ConfigureAwait(false))
                {
                    if (problems.Count < 10)
                    {
                        problems.Add($"verify_integrity in the restored copy: batch {rd.GetInt64(0)}: {rd.GetString(1)}");
                    }
                }
            }
            var messages = await ScalarAsync<long>(rc, "SELECT count(*) FROM syslog.messages", ct).ConfigureAwait(false);
            await rc.CloseAsync().ConfigureAwait(false);

            // 5. Stop and remove.
            await StopAsync(bin, data, ct).ConfigureAwait(false);
            running = false;
            TryDelete(work);

            var seconds = (int)(DateTime.UtcNow - started).TotalSeconds;
            var detail = new JsonObject
            {
                ["base"] = b.Name,
                ["restored_through_batch"] = seq,
                ["restored_through"] = written.ToString("o", Inv),
                ["lag_minutes"] = Math.Round(lag, 1),
                ["verify_days"] = settings.RestoreTestVerifyDays,
                ["messages"] = messages,
                ["seconds"] = seconds,
                ["problems"] = new JsonArray(problems.Select(p => (JsonNode?)JsonValue.Create(p)).ToArray()),
            };
            var ok = problems.Count == 0;
            await FinishRunAsync(db, id, ok ? "done" : "failed", null, detail, ok ? null : string.Join("; ", problems), CancellationToken.None).ConfigureAwait(false);
            await AuditAsync(db, ok ? "restore_test_passed" : "restore_test_failed",
                $"{b.Name}: restored through batch {seq} ({lag:F0} min behind), {messages:N0} messages{(ok ? "" : ": " + string.Join("; ", problems))}", CancellationToken.None).ConfigureAwait(false);
            var summary = string.Create(Inv, $"{b.Name} restored and checked in {seconds / 60} min {seconds % 60} s: {messages:N0} messages, hash chain identical to live through batch {seq}, {lag:F0} min behind live, integrity verified for the last {settings.RestoreTestVerifyDays} days");
            return ok ? new BackupResult(RestoreTestKind, b.Name, true, summary, null)
                      : new BackupResult(RestoreTestKind, b.Name, false, "", string.Join("; ", problems));
        }
#pragma warning disable CA1031 // recorded, audited and reported
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
#pragma warning restore CA1031
        {
            if (running && bin is not null)
            {
                await StopAsync(bin, data, CancellationToken.None).ConfigureAwait(false);
            }
            var keepForInspection = e is InvalidOperationException && e.Message.StartsWith("the restored copy did not start", StringComparison.Ordinal);
            if (!keepForInspection)
            {
                TryDelete(work);
            }
            var msg = Plain(e);
            await FinishRunAsync(db, id, "failed", null, new JsonObject { ["base"] = b.Name }, msg, CancellationToken.None).ConfigureAwait(false);
            await AuditAsync(db, "restore_test_failed", $"{b.Name}: {msg}", CancellationToken.None).ConfigureAwait(false);
            Log.Failed(log, RestoreTestKind, msg);
            return new BackupResult(RestoreTestKind, b.Name, false, "", msg);
        }
    }

    /// <summary>
    /// For a real restore: builds a complete data folder in <paramref name="target"/> (which must
    /// not exist) from the newest base backup taken before <paramref name="untilLocal"/> (or the
    /// newest of all), set to roll forward through the WAL archive to that moment (or to the end of
    /// the archive) and then become a normal server. Touches nothing else: the live data folder is
    /// swapped for this one by hand, with PostgreSQL stopped (INSTALL.md, "Restoring").
    /// </summary>
    public async Task<string> PrepareRestoreAsync(string target, DateTime? untilLocal, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (System.IO.Directory.Exists(target) && System.IO.Directory.EnumerateFileSystemEntries(target).Any())
        {
            throw new InvalidOperationException($"{target} already exists and is not empty; give a new folder");
        }
        var candidates = List().Where(x => x.Complete);
        if (untilLocal is { } u)
        {
            candidates = candidates.Where(x => x.TakenUtc < u.ToUniversalTime());
        }
        var b = candidates.FirstOrDefault() ?? throw new InvalidOperationException(
            untilLocal is null ? "there is no complete base backup" : $"there is no complete base backup taken before {untilLocal:yyyy-MM-dd HH:mm}");
        var manifest = ReadManifest(b.Path);
        var free = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(target))!).AvailableFreeSpace;
        if (free < (long)(manifest.DataBytes * 1.2))
        {
            throw new InvalidOperationException($"not enough free space for {target}: {Mb(free)} free, about {Mb((long)(manifest.DataBytes * 1.2))} needed");
        }
        System.IO.Directory.CreateDirectory(target);
        await ExtractAsync(Path.Combine(b.Path, "base.tar.gz"), target, ct).ConfigureAwait(false);
        System.IO.Directory.CreateDirectory(Path.Combine(target, "pg_wal"));
        await ExtractAsync(Path.Combine(b.Path, "pg_wal.tar.gz"), Path.Combine(target, "pg_wal"), ct).ConfigureAwait(false);
        var restore = OperatingSystem.IsWindows()
            ? $"copy \"{Path.Combine(settings.WalDir, "%f")}\" \"%p\""
            : $"cp \"{Path.Combine(settings.WalDir, "%f")}\" \"%p\"";
        static string Q(string v) => "'" + v.Replace(@"\", @"\\", StringComparison.Ordinal).Replace("'", "''", StringComparison.Ordinal) + "'";
        var conf = new StringBuilder();
        conf.Append(CultureInfo.InvariantCulture, $"\n# Witness restore from {b.Name}, prepared {DateTime.Now:yyyy-MM-dd HH:mm}\n");
        conf.Append(CultureInfo.InvariantCulture, $"restore_command = {Q(restore)}\n");
        conf.Append("recovery_target_timeline = 'latest'\n");
        if (untilLocal is { } until)
        {
            conf.Append(CultureInfo.InvariantCulture, $"recovery_target_time = {Q(until.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + "+00")}\n");
            conf.Append("recovery_target_inclusive = 'false'\nrecovery_target_action = 'promote'\n");
        }
        await File.AppendAllTextAsync(Path.Combine(target, "postgresql.auto.conf"), conf.ToString(), ct).ConfigureAwait(false);
        await File.WriteAllTextAsync(Path.Combine(target, "recovery.signal"), "", ct).ConfigureAwait(false);
        File.Delete(Path.Combine(target, "standby.signal"));
        return string.Create(CultureInfo.InvariantCulture,
            $"{target} prepared from {b.Name} ({Mb(manifest.DataBytes)}); at start-up PostgreSQL will replay the archived WAL {(untilLocal is null ? "to the end of the archive" : $"up to {untilLocal:yyyy-MM-dd HH:mm} (local time)")}.");
    }

    /// <summary>Writes the settings that make the restored copy private and roll forward through the WAL archive.</summary>
    internal static void PrepareRestoredConfig(string data, string walDir, int port)
    {
        // A data folder from a package install (Linux) has no configuration files of its own.
        foreach (var f in new[] { "postgresql.conf", "pg_ident.conf" })
        {
            var p = Path.Combine(data, f);
            if (!File.Exists(p))
            {
                File.WriteAllText(p, "");
            }
        }
        var hba = Path.Combine(data, "pg_hba.conf");
        if (!File.Exists(hba))
        {
            File.WriteAllText(hba, "host all all 127.0.0.1/32 scram-sha-256\n");
        }
        var restore = OperatingSystem.IsWindows()
            ? $"copy \"{Path.Combine(walDir, "%f")}\" \"%p\""
            : $"cp \"{Path.Combine(walDir, "%f")}\" \"%p\"";
        string Q(string v) => "'" + v.Replace(@"\", @"\\", StringComparison.Ordinal).Replace("'", "''", StringComparison.Ordinal) + "'";
        var overrides = new StringBuilder("\n# Witness restore test: a private copy, never archiving\n");
        foreach (var (k, v) in new[]
        {
            ("port", port.ToString(CultureInfo.InvariantCulture)),
            ("listen_addresses", Q("127.0.0.1")),
            ("archive_mode", Q("off")),
            ("archive_library", Q("")),
            ("archive_command", Q("")),
            ("restore_command", Q(restore)),
            ("recovery_target_timeline", Q("latest")),
            // Not a hot standby: connections open only when recovery is complete, and the copy
            // may use smaller limits than production (a hot standby must match them).
            ("hot_standby", Q("off")),
            ("hba_file", Q(hba)),
            ("ident_file", Q(Path.Combine(data, "pg_ident.conf"))),
            ("ssl", Q("off")),
            ("logging_collector", Q("off")),
            ("shared_buffers", Q("256MB")),
            ("max_connections", "20"),
            ("max_wal_senders", "0"),
            ("shared_preload_libraries", Q("")),
            ("cluster_name", Q("witness-restore-test")),
        })
        {
            overrides.Append(CultureInfo.InvariantCulture, $"{k} = {v}\n");
        }
        File.AppendAllText(Path.Combine(data, "postgresql.auto.conf"), overrides.ToString());
        File.WriteAllText(Path.Combine(data, "recovery.signal"), "");
        foreach (var f in new[] { "standby.signal", "postmaster.pid" })
        {
            File.Delete(Path.Combine(data, f));
        }
    }

    private async Task CleanOldRestoresAsync(string bin, CancellationToken ct)
    {
        if (!System.IO.Directory.Exists(settings.RestoreDir))
        {
            return;
        }
        foreach (var d in System.IO.Directory.GetDirectories(settings.RestoreDir, "restore_*"))
        {
            var data = Path.Combine(d, "data");
            if (File.Exists(Path.Combine(data, "postmaster.pid")))
            {
                await StopAsync(bin, data, ct).ConfigureAwait(false);
            }
            TryDelete(d);
        }
    }

    private static async Task StopAsync(string bin, string data, CancellationToken ct) =>
        await PgTools.RunAsync(PgTools.Exe(bin, "pg_ctl"), ["-D", data, "-m", "fast", "-w", "-t", "120", "stop"], null,
                               TimeSpan.FromMinutes(3), ct).ConfigureAwait(false);

    private static async Task ExtractAsync(string tarGz, string into, CancellationToken ct)
    {
        await using var file = File.OpenRead(tarGz);
        await using var gz = new GZipStream(file, CompressionMode.Decompress);
        await TarFile.ExtractToDirectoryAsync(gz, into, overwriteFiles: true, ct).ConfigureAwait(false);
    }

    private static string LogTail(string path)
    {
        try
        {
            return File.Exists(path) ? string.Join(" | ", File.ReadLines(path).TakeLast(4)) : "";
        }
        catch (IOException)
        {
            return "";
        }
    }

    private static async Task<(long Seq, byte[]? Chain, DateTime Written)> LastBatchAsync(NpgsqlConnection c, long? seq, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand(seq is null
            ? "SELECT chain_seq, chain_sha256, written_at FROM syslog.ingest_batches ORDER BY chain_seq DESC LIMIT 1"
            : "SELECT chain_seq, chain_sha256, written_at FROM syslog.ingest_batches WHERE chain_seq = @s", c);
        if (seq is not null)
        {
            cmd.Parameters.AddWithValue("s", seq.Value);
        }
        await using var rd = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await rd.ReadAsync(ct).ConfigureAwait(false)
            ? (rd.GetInt64(0), (byte[])rd[1], rd.GetDateTime(2))
            : (0, null, DateTime.MinValue);
    }

    // ── what is due ───────────────────────────────────────────────────────

    /// <summary>
    /// Whether a base backup and/or a restore test should run now: the nightly backup once its
    /// time has passed today (or at once when the newest good one is over 26 hours old), retried
    /// up to 3 times 30 minutes apart; the restore test once its weekly time has passed, and once
    /// straight after the very first base backup.
    /// </summary>
    public async Task<(bool Base, bool RestoreTest)> DueAsync(DateTime nowLocal, CancellationToken ct)
    {
        if (!settings.Enabled)
        {
            return (false, false);
        }
        await using var db = new NpgsqlConnection(dbConnection);
        await db.OpenAsync(ct).ConfigureAwait(false);
        var todayAt = nowLocal.Date + Time(settings.At);
        var since = nowLocal >= todayAt ? todayAt : todayAt.AddDays(-1);
        var runs = await RunsSinceAsync(db, Base, since.ToUniversalTime(), ct).ConfigureAwait(false);
        var lastGood = await LastDoneAsync(db, Base, ct).ConfigureAwait(false);
        var stale = lastGood is null || lastGood < DateTime.UtcNow.AddHours(-26);
        var baseDue = Retryable(runs) && (nowLocal >= todayAt && !runs.Any(r => r.Status == "done") || stale && !runs.Any(r => r.Status == "done"));

        var restoreDue = false;
        if (settings.RestoreTest && lastGood is not null && !baseDue)
        {
            var day = ReportDay(settings.RestoreTestDay);
            var weekAt = nowLocal.Date.AddDays(-(((int)nowLocal.DayOfWeek - (int)day + 7) % 7)) + Time(settings.RestoreTestAt);
            if (weekAt > nowLocal)
            {
                weekAt = weekAt.AddDays(-7);
            }
            var tests = await RunsSinceAsync(db, RestoreTestKind, weekAt.ToUniversalTime(), ct).ConfigureAwait(false);
            var everTested = await LastDoneAsync(db, RestoreTestKind, ct).ConfigureAwait(false) is not null
                             || (await RunsSinceAsync(db, RestoreTestKind, DateTime.MinValue, ct).ConfigureAwait(false)).Count > 0;
            restoreDue = tests.Count == 0 || !everTested;
            restoreDue &= Retryable(tests) && !tests.Any(r => r.Status == "done");
        }
        return (baseDue, restoreDue);

        static bool Retryable(List<(string Status, DateTime Started)> runs) =>
            !runs.Any(r => r.Status == "running" && r.Started > DateTime.UtcNow.AddHours(-6))
            && runs.Count(r => r.Status == "failed") < 3
            && !runs.Any(r => r.Status == "failed" && r.Started > DateTime.UtcNow.AddMinutes(-30));
    }

    /// <summary>An error in plain words: PostgreSQL's own message, without Npgsql's redaction note.</summary>
    internal static string Plain(Exception e) => e is PostgresException pe ? $"{pe.MessageText} ({pe.SqlState})" : e.Message;

    internal static TimeSpan Time(string hhmm) => TimeSpan.ParseExact(hhmm, @"hh\:mm", CultureInfo.InvariantCulture);

    internal static DayOfWeek ReportDay(string d) =>
        Enum.GetValues<DayOfWeek>().First(x => x.ToString().StartsWith(d, StringComparison.OrdinalIgnoreCase));

    // ── backup_runs and the audit log ────────────────────────────────────

    public sealed record RunRow(long Id, string Kind, string Name, DateTime Started, DateTime? Finished, string Status, long? Bytes, string Detail, string? Error);

    public async Task<IReadOnlyList<RunRow>> RecentRunsAsync(int limit, CancellationToken ct)
    {
        await using var db = new NpgsqlConnection(dbConnection);
        await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(
            "SELECT id, kind, name, started_at, finished_at, status, bytes, detail::text, error FROM syslog.backup_runs ORDER BY id DESC LIMIT @n", db);
        cmd.Parameters.AddWithValue("n", limit);
        var list = new List<RunRow>();
        await using var rd = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await rd.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(new RunRow(rd.GetInt64(0), rd.GetString(1), rd.GetString(2), rd.GetDateTime(3),
                                rd.IsDBNull(4) ? null : rd.GetDateTime(4), rd.GetString(5), rd.IsDBNull(6) ? null : rd.GetInt64(6),
                                rd.GetString(7), rd.IsDBNull(8) ? null : rd.GetString(8)));
        }
        return list;
    }

    private static async Task<long> StartRunAsync(NpgsqlConnection db, string kind, string name, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("INSERT INTO syslog.backup_runs (kind, name) VALUES (@k, @n) RETURNING id", db);
        cmd.Parameters.AddWithValue("k", kind);
        cmd.Parameters.AddWithValue("n", name);
        return (long)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
    }

    private static async Task FinishRunAsync(NpgsqlConnection db, long id, string status, long? bytes, JsonObject detail, string? error, CancellationToken ct)
    {
        try
        {
            await using var cmd = new NpgsqlCommand(
                "UPDATE syslog.backup_runs SET finished_at = now(), status = @s, bytes = @b, detail = @d::jsonb, error = @e WHERE id = @i", db);
            cmd.Parameters.AddWithValue("s", status);
            cmd.Parameters.AddWithValue("b", (object?)bytes ?? DBNull.Value);
            cmd.Parameters.AddWithValue("d", detail.ToJsonString());
            cmd.Parameters.AddWithValue("e", (object?)error ?? DBNull.Value);
            cmd.Parameters.AddWithValue("i", id);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        catch (NpgsqlException)
        {
            // the database itself may be the problem; the result is still returned and logged
        }
    }

    private static async Task AuditAsync(NpgsqlConnection db, string type, string detail, CancellationToken ct)
    {
        try
        {
            await using var cmd = new NpgsqlCommand("INSERT INTO syslog.audit_log (event_type, detail) VALUES (@t, @d)", db);
            cmd.Parameters.AddWithValue("t", type);
            cmd.Parameters.AddWithValue("d", detail);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        catch (NpgsqlException)
        {
            // as above
        }
    }

    private static async Task<List<(string Status, DateTime Started)>> RunsSinceAsync(NpgsqlConnection db, string kind, DateTime sinceUtc, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("SELECT status, started_at FROM syslog.backup_runs WHERE kind = @k AND started_at >= @s", db);
        cmd.Parameters.AddWithValue("k", kind);
        cmd.Parameters.AddWithValue("s", DateTime.SpecifyKind(sinceUtc == DateTime.MinValue ? new DateTime(2000, 1, 1) : sinceUtc, DateTimeKind.Utc));
        var list = new List<(string, DateTime)>();
        await using var rd = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await rd.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add((rd.GetString(0), rd.GetDateTime(1)));
        }
        return list;
    }

    private static async Task<DateTime?> LastDoneAsync(NpgsqlConnection db, string kind, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("SELECT max(finished_at) FROM syslog.backup_runs WHERE kind = @k AND status = 'done'", db);
        cmd.Parameters.AddWithValue("k", kind);
        var v = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        return v is DateTime d ? d : null;
    }

    private static async Task<string?> LastRestoreTestedBaseAsync(NpgsqlConnection db, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand(
            "SELECT detail->>'base' FROM syslog.backup_runs WHERE kind = 'restore_test' AND status = 'done' ORDER BY id DESC LIMIT 1", db);
        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
    }

    private static async Task<long> WalSegmentSizeAsync(NpgsqlConnection db, CancellationToken ct)
    {
        try
        {
            return await ScalarAsync<long>(db, "SELECT setting::bigint * CASE unit WHEN 'B' THEN 1 WHEN 'kB' THEN 1024 WHEN 'MB' THEN 1048576 ELSE 1 END FROM pg_settings WHERE name = 'wal_segment_size'", ct).ConfigureAwait(false);
        }
        catch (NpgsqlException)
        {
            return 16L * 1024 * 1024;
        }
    }

    private static async Task<T> ScalarAsync<T>(NpgsqlConnection c, string sql, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand(sql, c);
        return (T)Convert.ChangeType((await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!, typeof(T), CultureInfo.InvariantCulture);
    }

    private static async Task<string> Sha256Async(string path, CancellationToken ct)
    {
        await using var f = File.OpenRead(path);
        return Convert.ToHexStringLower(await SHA256.HashDataAsync(f, ct).ConfigureAwait(false));
    }

    public static string Mb(long bytes) => bytes >= 1L << 30
        ? string.Create(CultureInfo.InvariantCulture, $"{bytes / (double)(1L << 30):F1} GB")
        : string.Create(CultureInfo.InvariantCulture, $"{bytes / (double)(1L << 20):F0} MB");

    private static bool TryDelete(string path)
    {
        for (var i = 0; i < 3; i++)
        {
            try
            {
                if (System.IO.Directory.Exists(path))
                {
                    System.IO.Directory.Delete(path, recursive: true);
                }
                return true;
            }
            catch (IOException)
            {
                Thread.Sleep(1000);
            }
            catch (UnauthorizedAccessException)
            {
                Thread.Sleep(1000);
            }
        }
        return false;
    }

    private static partial class Log
    {
        [LoggerMessage(6001, LogLevel.Error, "Backup job {Kind} failed: {Error}")]
        public static partial void Failed(ILogger log, string kind, string error);
    }
}
