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
public sealed partial class Backups(string dbConnection, BackupSettings settings, ILogger log, Action<string>? progress = null)
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    public const string Base = "base";
    public const string RestoreTestKind = "restore_test";

    public BackupSettings Settings => settings;

    // All maintenance operations sharing this backup directory use the same OS-held lock.
    // The file is intentionally never removed: deleting a lock pathname can race with another opener.
    public static FileStream AcquireJobLock(string directory)
    {
        System.IO.Directory.CreateDirectory(directory);
        try
        {
            return new FileStream(Path.Combine(directory, ".witness-backup.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }
        catch (IOException e)
        {
            throw new InvalidOperationException("Cannot acquire Witness backup lock; another maintenance operation may be running. " + e.Message, e);
        }
    }

    private sealed class RunRecordingException(string message, Exception innerException) : InvalidOperationException(message, innerException) { }

    private TimeSpan JobLimit => TimeSpan.FromMinutes(Math.Clamp(settings.TimeLimitMinutes, 1, 1440));

    private void Stage(string kind, string stage)
    {
        Log.Stage(log, kind, stage);
        progress?.Invoke($"{DateTime.Now:HH:mm:ss} {kind}: {stage}");
    }

    // ── base backup ──────────────────────────────────────────────────────

    public async Task<BackupResult> RunBaseAsync(CancellationToken ct)
    {
        using var jobLock = AcquireJobLock(settings.Directory);
        await ReconcileInterruptedAsync(ct).ConfigureAwait(false);
        return await RunBaseCoreAsync(ct).ConfigureAwait(false);
    }

    private async Task<BackupResult> RunBaseCoreAsync(CancellationToken callerToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(callerToken);
        deadline.CancelAfter(JobLimit);
        var ct = deadline.Token;
        var name = "base_" + DateTime.Now.ToString("yyyyMMdd_HHmmss", Inv);
        await using var db = new NpgsqlConnection(dbConnection);
        await db.OpenAsync(ct).ConfigureAwait(false);
        var id = await StartRunAsync(db, Base, name, ct).ConfigureAwait(false);
        var tmp = Path.Combine(settings.BaseDir, name + ".partial");
        var final = Path.Combine(settings.BaseDir, name);
        var started = DateTime.UtcNow;
        try
        {
            Stage(Base, "Taking physical base backup");
            var bin = PgTools.FindBin(settings.PgBin) ?? throw new InvalidOperationException(
                "PostgreSQL's bin folder (pg_basebackup) was not found; set Backup:PgBin");
            System.IO.Directory.CreateDirectory(settings.BaseDir);
            if (System.IO.Directory.Exists(tmp) || System.IO.Directory.Exists(final))
                throw new InvalidOperationException("Backup destination already exists; use a later run time.");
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
            Stage(Base, "Reading manifest and hashing backup files");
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
            Stage(Base, "Recording completed base backup");
            await FinishRunAsync(id, "done", bytes, detail, null).ConfigureAwait(false);
            await AuditAsync(db, "backup_completed", $"{name} {Mb(bytes)} start_wal={detail["start_wal"]}", CancellationToken.None).ConfigureAwait(false);
            var pruned = "";
            try
            {
                Stage(Base, "Applying backup retention");
                pruned = await PruneAsync(db, ct).ConfigureAwait(false);
            }
            catch (Exception e) when (e is NpgsqlException or IOException or InvalidOperationException or UnauthorizedAccessException or OperationCanceledException or FormatException or JsonException)
            {
                Log.Failed(log, Base, "Backup completed, but retention was not completed: " + Plain(e));
            }
            return new BackupResult(Base, name, true,
                $"{name}: {Mb(bytes)} compressed ({Mb(manifest.DataBytes)} of data) in {detail["seconds"]} s{(pruned.Length > 0 ? "; " + pruned : "")}", null);
        }
#pragma warning disable CA1031 // any failure is recorded, audited and reported; the scheduler retries
        catch (Exception e) when (e is not RunRecordingException)
#pragma warning restore CA1031
        {
            // Preserve incomplete backup evidence; never delete a pre-existing partial directory.
            var msg = e is OperationCanceledException ? CancellationMessage(callerToken) : Plain(e);
            await FinishRunAsync(id, "failed", null, new JsonObject(), msg).ConfigureAwait(false);
            await AuditAsync(db, "backup_failed", $"{name}: {msg}", CancellationToken.None).ConfigureAwait(false);
            Log.Failed(log, Base, msg);
            callerToken.ThrowIfCancellationRequested();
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
                           && File.Exists(Path.Combine(d, "backup_manifest")) && File.Exists(Path.Combine(d, "SHA256SUMS.txt"))
                           && File.Exists(Path.Combine(d, "base.tar.gz")) && File.Exists(Path.Combine(d, "pg_wal.tar.gz"));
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
    private async Task<string> PruneAsync(NpgsqlConnection db, CancellationToken ct)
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
            var startWal = ReadStartWal(oldest.Path, await WalSegmentSizeAsync(db, ct).ConfigureAwait(false));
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

    private static string ReadStartWal(string dir, long segmentSize)
    {
        var m = ReadManifest(dir);
        return Wal.FileName(m.Timeline, Wal.ParseLsn(m.StartLsn), segmentSize);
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
        using var jobLock = AcquireJobLock(settings.Directory);
        await ReconcileInterruptedAsync(ct).ConfigureAwait(false);
        return await RestoreTestCoreAsync(ct).ConfigureAwait(false);
    }

    private async Task<BackupResult> RestoreTestCoreAsync(CancellationToken callerToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(callerToken);
        timeout.CancelAfter(JobLimit);
        var ct = timeout.Token;
        var b = List().FirstOrDefault(x => x.Complete)
                ?? throw new InvalidOperationException("There is no complete base backup to test yet.");
        var name = "restore_" + b.Name;
        await using var db = new NpgsqlConnection(dbConnection);
        await db.OpenAsync(ct).ConfigureAwait(false);
        var id = await StartRunAsync(db, RestoreTestKind, name, ct).ConfigureAwait(false);
        var work = Path.GetFullPath(Path.Combine(settings.RestoreDir, "restore_" + DateTime.Now.ToString("yyyyMMdd_HHmmss", Inv) + "_" + Guid.NewGuid().ToString("N")));
        var data = Path.Combine(work, "data");
        string? bin = null;
        var started = DateTime.UtcNow;
        var startAttempted = false;
        var stage = "Preparing restore test";
        void Report(string text)
        {
            stage = text;
            Stage(RestoreTestKind, text);
        }
        try
        {
            bin = PgTools.FindBin(settings.PgBin) ?? throw new InvalidOperationException("PostgreSQL's bin folder (pg_ctl) was not found; set Backup:PgBin");
            Report("Checking restore isolation and previous instances");
            var liveData = await ScalarAsync<string>(db, "SHOW data_directory", ct).ConfigureAwait(false);
            var livePort = await ScalarAsync<int>(db, "SELECT inet_server_port()", ct).ConfigureAwait(false);
            CheckRestoreLocation(liveData, work, livePort, settings.RestoreTestPort);
            EnsureNoPreviousRunningRestore(settings.RestoreDir);
            Report("Validating backup checksums");
            await VerifyBackupFilesAsync(b.Path, ct).ConfigureAwait(false);
            var manifest = ReadManifest(b.Path);
            System.IO.Directory.CreateDirectory(work);
            var need = (long)(manifest.DataBytes * 1.2) + (4L << 30);
            var free = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(work))!).AvailableFreeSpace;
            if (free < need)
            {
                throw new InvalidOperationException($"not enough free space in {settings.RestoreDir}: {Mb(free)} free, about {Mb(need)} needed (set Backup:RestoreTestDirectory)");
            }

            // Reject links and external tablespaces before writing outside this fresh directory.
            Report("Extracting base backup");
            System.IO.Directory.CreateDirectory(data);
            await ExtractTestAsync(Path.Combine(b.Path, "base.tar.gz"), data, ct).ConfigureAwait(false);
            Report("Extracting WAL");
            System.IO.Directory.CreateDirectory(Path.Combine(data, "pg_wal"));
            await ExtractTestAsync(Path.Combine(b.Path, "pg_wal.tar.gz"), Path.Combine(data, "pg_wal"), ct).ConfigureAwait(false);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(data, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            // 2. Configure as a private, non-archiving instance that rolls forward through the archive.
            Report("Writing private PostgreSQL configuration");
            PrepareRestoredConfig(data, settings.WalDir, settings.RestoreTestPort);

            // 3. Start it, and wait for recovery to end.
            var log2 = Path.Combine(work, "postgres.log");
            var limit = JobLimit;
            Report("Starting temporary PostgreSQL and replaying WAL");
            startAttempted = true;
            var start = await PgTools.RunAsync(PgTools.Exe(bin, "pg_ctl"), ["-D", data, "-l", log2, "-w", "-t", ((int)limit.TotalSeconds).ToString(Inv), "start"],
                                               null, limit + TimeSpan.FromMinutes(1), ct).ConfigureAwait(false);
            if (!start.Ok)
            {
                throw new InvalidOperationException("the restored copy did not start: " + start.Tail(3) + " " + LogTail(log2));
            }
            Report("Connecting to isolated PostgreSQL");
            var restoredCs = new NpgsqlConnectionStringBuilder(dbConnection)
            {
                Host = "127.0.0.1", Port = settings.RestoreTestPort, Pooling = false,
                CommandTimeout = (int)limit.TotalSeconds, Timeout = 30, SslMode = SslMode.Disable,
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
                catch
                {
                    await attempt.DisposeAsync().ConfigureAwait(false);
                    throw;
                }
            }
            await using var rc = opened;
            var actualData = await ScalarAsync<string>(rc, "SHOW data_directory", ct).ConfigureAwait(false);
            var actualPort = await ScalarAsync<int>(rc, "SELECT inet_server_port()", ct).ConfigureAwait(false);
            if (!SamePath(data, actualData) || actualPort != settings.RestoreTestPort)
            {
                throw new InvalidOperationException("Connected server is not the expected isolated restore instance.");
            }
            while (await ScalarAsync<bool>(rc, "SELECT pg_is_in_recovery()", ct).ConfigureAwait(false))
            {
                if (DateTime.UtcNow > deadline)
                {
                    throw new InvalidOperationException($"recovery did not finish in {settings.TimeLimitMinutes} minutes");
                }
                await Task.Delay(2000, ct).ConfigureAwait(false);
            }

            // 4. Check it.
            Report("Comparing restored and live hash chains");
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
            Report("Verifying restored database integrity");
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
            Report("Counting restored messages");
            var messages = await ScalarAsync<long>(rc, "SELECT count(*) FROM syslog.messages", ct).ConfigureAwait(false);
            await rc.CloseAsync().ConfigureAwait(false);

            // 5. Stop and remove.
            Report("Stopping isolated PostgreSQL");
            if (!File.Exists(Path.Combine(data, "postmaster.pid")))
                throw new InvalidOperationException("Temporary PostgreSQL exited unexpectedly before shutdown.");
            await StopAsync(bin, data, settings.RestoreTestPort, CancellationToken.None).ConfigureAwait(false);
            startAttempted = false;
            if (problems.Count == 0 && !TryDelete(work))
            {
                problems.Add("Temporary restore could not be removed; retained at " + work);
            }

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
                ["stage"] = "Verification complete",
                ["work_directory"] = System.IO.Directory.Exists(work) ? work : null,
                ["problems"] = new JsonArray(problems.Select(p => (JsonNode?)JsonValue.Create(p)).ToArray()),
            };
            var ok = problems.Count == 0;
            Report("Recording restore result");
            await FinishRunAsync(id, ok ? "done" : "failed", null, detail, ok ? null : string.Join("; ", problems)).ConfigureAwait(false);
            await AuditAsync(db, ok ? "restore_test_passed" : "restore_test_failed",
                $"{b.Name}: restored through batch {seq} ({lag:F0} min behind), {messages:N0} messages{(ok ? "" : ": " + string.Join("; ", problems))}", CancellationToken.None).ConfigureAwait(false);
            var summary = string.Create(Inv, $"{b.Name} restored and checked in {seconds / 60} min {seconds % 60} s: {messages:N0} messages, hash chain identical to live through batch {seq}, {lag:F0} min behind live, integrity verified for the last {settings.RestoreTestVerifyDays} days");
            return ok ? new BackupResult(RestoreTestKind, b.Name, true, summary, null)
                      : new BackupResult(RestoreTestKind, b.Name, false, "", string.Join("; ", problems));
        }
#pragma warning disable CA1031 // recorded, audited and reported
        catch (Exception e) when (e is not RunRecordingException)
#pragma warning restore CA1031
        {
            var msg = e is OperationCanceledException ? CancellationMessage(callerToken) : Plain(e);
            if (startAttempted && bin is not null && File.Exists(Path.Combine(data, "postmaster.pid")))
            {
                try
                {
                    await StopAsync(bin, data, settings.RestoreTestPort, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception stopError) when (stopError is IOException or InvalidOperationException or UnauthorizedAccessException)
                {
                    msg += "; cleanup failed: " + Plain(stopError);
                }
            }
            // Retain evidence after any failure. Never delete or stop another run's directory.
            msg = stage + ": " + msg + (System.IO.Directory.Exists(work) ? "; restore retained at " + work : "");
            await FinishRunAsync(id, "failed", null, new JsonObject { ["base"] = b.Name, ["stage"] = stage, ["work_directory"] = work }, msg).ConfigureAwait(false);
            await AuditAsync(db, "restore_test_failed", $"{b.Name}: {msg}", CancellationToken.None).ConfigureAwait(false);
            Log.Failed(log, RestoreTestKind, msg);
            callerToken.ThrowIfCancellationRequested();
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
        using var jobLock = AcquireJobLock(settings.Directory);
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
        data = Path.GetFullPath(data);
        walDir = Path.GetFullPath(walDir);
        // Don't retain production includes, archive hooks, preload libraries, signals or HBA rules.
        File.WriteAllText(Path.Combine(data, "postgresql.conf"), "# Dedicated Witness restore-test configuration\n");
        File.WriteAllText(Path.Combine(data, "pg_ident.conf"), "");
        var hba = Path.Combine(data, "pg_hba.conf");
        File.WriteAllText(hba, "host all all 127.0.0.1/32 scram-sha-256\n");
        var restore = OperatingSystem.IsWindows()
            ? $"copy \"{Path.Combine(walDir, "%f")}\" \"%p\""
            : $"cp \"{Path.Combine(walDir, "%f")}\" \"%p\"";
        string Q(string v) => "'" + v.Replace(@"\", @"\\", StringComparison.Ordinal).Replace("'", "''", StringComparison.Ordinal) + "'";
        var overrides = new StringBuilder("\n# Witness restore test: a private copy, never archiving\n");
        foreach (var (k, v) in new[]
        {
            ("data_directory", Q(data)),
            ("port", port.ToString(CultureInfo.InvariantCulture)),
            ("listen_addresses", Q("127.0.0.1")),
            ("unix_socket_directories", Q("")),
            ("external_pid_file", Q("")),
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
        File.WriteAllText(Path.Combine(data, "postgresql.auto.conf"), overrides.ToString());
        File.WriteAllText(Path.Combine(data, "recovery.signal"), "");
        foreach (var f in new[] { "standby.signal", "postmaster.pid" })
        {
            File.Delete(Path.Combine(data, f));
        }
    }

    internal static bool SamePath(string a, string b) =>
        string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(a)), Path.TrimEndingDirectorySeparator(Path.GetFullPath(b)),
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    internal static void CheckRestoreLocation(string liveData, string work, int livePort, int restorePort)
    {
        if (restorePort == livePort || restorePort is < 1024 or > 65535)
            throw new InvalidOperationException("Restore-test port must be distinct from production and between 1024 and 65535.");

        var live = Path.TrimEndingDirectorySeparator(Path.GetFullPath(liveData));
        var test = Path.TrimEndingDirectorySeparator(Path.GetFullPath(work));
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (SamePath(live, test) || test.StartsWith(live + Path.DirectorySeparatorChar, cmp) || live.StartsWith(test + Path.DirectorySeparatorChar, cmp))
            throw new InvalidOperationException("Restore-test location overlaps production PostgreSQL data.");
        if (System.IO.Directory.Exists(test) || File.Exists(test))
            throw new InvalidOperationException("Restore-test directory already exists.");
        for (var dir = new DirectoryInfo(test).Parent; dir is not null; dir = dir.Parent)
        {
            if (dir.Exists && (dir.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Restore-test path contains a symbolic link or junction: " + dir.FullName);
        }
    }

    /// <summary>Refuse an upgrade while the configured restore endpoint is in use, without
    /// mistaking a normal pg_ctl runservice supervisor for an active restore.</summary>
    public static void EnsureRestorePortNotListening(int port)
    {
        if (System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties()
            .GetActiveTcpListeners().Any(endpoint => endpoint.Port == port))
            throw new InvalidOperationException($"Restore-test port {port} is listening; verify the server's identity and finish the operation before upgrading.");
    }

    public static void EnsureNoPreviousRunningRestore(string directory)
    {
        if (!System.IO.Directory.Exists(directory)) return;
        foreach (var work in System.IO.Directory.GetDirectories(directory, "restore_*"))
        {
            if (File.Exists(Path.Combine(work, "data", "postmaster.pid")))
                throw new InvalidOperationException("Previous restore has a PID file; verify its identity and shut it down separately before retrying: " + work);
        }
    }

    private static async Task StopAsync(string bin, string data, int port, CancellationToken ct)
    {
        var pidFile = Path.Combine(data, "postmaster.pid");
        if (!File.Exists(pidFile)) return;
        var lines = await File.ReadAllLinesAsync(pidFile, ct).ConfigureAwait(false);
        if (lines.Length < 4 || !SamePath(data, lines[1]) || lines[3].Trim() != port.ToString(Inv))
            throw new InvalidOperationException("Refusing to stop an instance with an unexpected PID file identity.");
        var result = await PgTools.RunAsync(PgTools.Exe(bin, "pg_ctl"), ["-D", data, "-m", "fast", "-w", "-t", "120", "stop"], null,
                               TimeSpan.FromMinutes(3), ct).ConfigureAwait(false);
        if (!result.Ok || File.Exists(pidFile))
            throw new InvalidOperationException("Temporary PostgreSQL shutdown not confirmed: " + result.Tail());
    }

    internal static async Task ExtractTestAsync(string tarGz, string into, CancellationToken ct)
    {
        await using var file = File.OpenRead(tarGz);
        await using var gz = new GZipStream(file, CompressionMode.Decompress);
        await using var tar = new TarReader(gz);
        var root = Path.GetFullPath(into);
        var prefix = Path.TrimEndingDirectorySeparator(root) + Path.DirectorySeparatorChar;
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        while (await tar.GetNextEntryAsync(copyData: false, cancellationToken: ct).ConfigureAwait(false) is { } entry)
        {
            if (entry.Name.Contains(':') || entry.Name.Contains('\\'))
                throw new InvalidDataException("Unsupported backup member path: " + entry.Name);
            var target = Path.GetFullPath(Path.Combine(root, entry.Name));
            if ((!SamePath(root, target) && !target.StartsWith(prefix, cmp)) || Path.IsPathRooted(entry.Name))
                throw new InvalidDataException("Backup member escapes the test directory: " + entry.Name);
            // Regular files and directories only. External tablespaces and link-based layouts need a dedicated restore plan.
            if (entry.EntryType == TarEntryType.Directory)
            {
                System.IO.Directory.CreateDirectory(target);
            }
            else if (entry.EntryType is TarEntryType.RegularFile or TarEntryType.V7RegularFile)
            {
                System.IO.Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                await entry.ExtractToFileAsync(target, overwrite: true, cancellationToken: ct).ConfigureAwait(false);
            }
            else
            {
                throw new InvalidDataException("Unsupported backup entry (links and external tablespaces are not allowed in restore tests): " + entry.Name);
            }
        }
    }

    internal static async Task VerifyBackupFilesAsync(string directory, CancellationToken ct)
    {
        var manifestPath = Path.Combine(directory, "SHA256SUMS.txt");
        if ((File.GetAttributes(manifestPath) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Checksum manifest is a link.");
        var sums = await File.ReadAllLinesAsync(manifestPath, ct).ConfigureAwait(false);
        var required = new HashSet<string>(["base.tar.gz", "pg_wal.tar.gz", "backup_manifest"], StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var line in sums)
        {
            var split = line.IndexOf("  ", StringComparison.Ordinal);
            if (split != 64) throw new InvalidDataException("Invalid checksum entry in SHA256SUMS.txt.");
            var name = line[(split + 2)..];
            if (name.Length == 0 || name != Path.GetFileName(name) || name is "." or ".." || name.Contains(':') || name.Contains('\\') || !seen.Add(name))
                throw new InvalidDataException("Invalid or duplicate checksum filename.");
            var file = Path.Combine(directory, name);
            if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("Backup file is a link: " + name);
            var actual = await Sha256Async(file, ct).ConfigureAwait(false);
            if (!actual.Equals(line[..split], StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Backup checksum mismatch: " + name);
            required.Remove(name);
        }
        if (required.Count != 0) throw new InvalidDataException("Backup checksum manifest is missing required files: " + string.Join(", ", required));
        if (System.IO.Directory.GetFiles(directory, "*.tar.gz").Any(f => Path.GetFileName(f) is not ("base.tar.gz" or "pg_wal.tar.gz")))
            throw new InvalidDataException("Additional tablespace archives require a dedicated restore plan.");
    }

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
    public async Task<BackupResult?> RunScheduledAsync(DateTime nowLocal, CancellationToken ct)
    {
        using var jobLock = AcquireJobLock(settings.Directory);
        await ReconcileInterruptedAsync(ct).ConfigureAwait(false);
        var (baseDue, restoreDue) = await DueAsync(nowLocal, ct).ConfigureAwait(false);
        if (baseDue) return await RunBaseCoreAsync(ct).ConfigureAwait(false);
        if (restoreDue) return await RestoreTestCoreAsync(ct).ConfigureAwait(false);
        return null;
    }

    private string CancellationMessage(CancellationToken callerToken) => callerToken.IsCancellationRequested
        ? "Job cancelled by service shutdown or operator."
        : $"Job exceeded the {JobLimit.TotalMinutes:F0}-minute time limit.";

    private async Task ReconcileInterruptedAsync(CancellationToken ct)
    {
        // Only while holding the interprocess lock. Grace protects legacy/in-flight completion.
        await using var db = new NpgsqlConnection(dbConnection);
        await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand("""
            UPDATE syslog.backup_runs SET status = 'failed', finished_at = now(),
                error = 'Interrupted: no completed result before job deadline; inspect service log and retained restore files',
                detail = detail || '{"interrupted":true}'::jsonb
            WHERE status = 'running' AND started_at < @cutoff
            """, db);
        cmd.Parameters.AddWithValue("cutoff", DateTime.UtcNow - JobLimit - TimeSpan.FromMinutes(5));
        var count = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        if (count > 0) Stage("maintenance", $"Reconciled {count} abandoned backup/restore run(s) as failed");
    }

    private async Task<(bool Base, bool RestoreTest)> DueAsync(DateTime nowLocal, CancellationToken ct)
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
        var baseDue = Retryable(runs, DateTime.UtcNow) && (nowLocal >= todayAt && !runs.Any(r => r.Status == "done") || stale && !runs.Any(r => r.Status == "done"));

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
            restoreDue = Retryable(tests, DateTime.UtcNow) && !tests.Any(r => r.Status == "done");
        }
        return (baseDue, restoreDue);
    }

    internal static bool Retryable(List<(string Status, DateTime At)> runs, DateTime nowUtc) =>
        !runs.Any(r => r.Status == "running")
        && runs.Count(r => r.Status == "failed") < 3
        && !runs.Any(r => r.Status == "failed" && r.At > nowUtc.AddMinutes(-30));

    /// <summary>An error in plain words: PostgreSQL's own message, without Npgsql's redaction note.</summary>
    public static string Plain(Exception e) => e is PostgresException pe ? $"{pe.MessageText} ({pe.SqlState})" : e.Message;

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

    private async Task FinishRunAsync(long id, string status, long? bytes, JsonObject detail, string? error)
    {
        // Do not reuse a potentially broken job connection, and do not silently report success.
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using var db = new NpgsqlConnection(new NpgsqlConnectionStringBuilder(dbConnection) { Timeout = 10, CommandTimeout = 15 }.ConnectionString);
        try
        {
            await db.OpenAsync(limit.Token).ConfigureAwait(false);
            await using var cmd = new NpgsqlCommand(
                "UPDATE syslog.backup_runs SET finished_at = now(), status = @s, bytes = @b, detail = @d::jsonb, error = @e WHERE id = @i AND status = 'running'", db);
            cmd.Parameters.AddWithValue("s", status);
            cmd.Parameters.AddWithValue("b", (object?)bytes ?? DBNull.Value);
            cmd.Parameters.AddWithValue("d", detail.ToJsonString());
            cmd.Parameters.AddWithValue("e", (object?)error ?? DBNull.Value);
            cmd.Parameters.AddWithValue("i", id);
            if (await cmd.ExecuteNonQueryAsync(limit.Token).ConfigureAwait(false) != 1)
                throw new InvalidOperationException($"Backup run {id} is missing or already terminal.");
        }
        catch (Exception e) when (e is NpgsqlException or OperationCanceledException or InvalidOperationException or TimeoutException)
        {
            Stage("maintenance", $"Could not record {status} for backup run {id}: {Plain(e)}");
            throw new RunRecordingException($"Could not record {status} for backup run {id}: {Plain(e)}", e);
        }
    }

    private async Task AuditAsync(NpgsqlConnection db, string type, string detail, CancellationToken ct)
    {
        try
        {
            await using var cmd = new NpgsqlCommand("INSERT INTO syslog.audit_log (event_type, detail) VALUES (@t, @d)", db);
            cmd.Parameters.AddWithValue("t", type);
            cmd.Parameters.AddWithValue("d", detail);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is NpgsqlException or InvalidOperationException or TimeoutException or OperationCanceledException)
        {
            // Audit was not committed; do not convert an already terminal backup into a failed job.
            Log.Failed(log, "audit", Plain(e));
        }
    }

    private static async Task<List<(string Status, DateTime At)>> RunsSinceAsync(NpgsqlConnection db, string kind, DateTime sinceUtc, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("SELECT status, COALESCE(finished_at, started_at) FROM syslog.backup_runs WHERE kind = @k AND started_at >= @s", db);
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

    private static Task<long> WalSegmentSizeAsync(NpgsqlConnection db, CancellationToken ct) =>
        ScalarAsync<long>(db, "SELECT setting::bigint * CASE unit WHEN 'B' THEN 1 WHEN 'kB' THEN 1024 WHEN 'MB' THEN 1048576 ELSE 1 END FROM pg_settings WHERE name = 'wal_segment_size'", ct);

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
        [LoggerMessage(6002, LogLevel.Information, "Backup job {Kind}: {Stage}")]
        public static partial void Stage(ILogger log, string kind, string stage);

        [LoggerMessage(6001, LogLevel.Error, "Backup job {Kind} failed: {Error}")]
        public static partial void Failed(ILogger log, string kind, string error);
    }
}
