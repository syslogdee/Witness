using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using Syslog.Ops;
using Xunit;

namespace Syslog.Tests;

/// <summary>Backups and health: the logic that needs no database.</summary>
public class OpsTests
{
    private static readonly DateTime T0 = new(2026, 12, 8, 12, 0, 0, DateTimeKind.Utc);

    // ── WAL names and pruning ────────────────────────────────────────────

    [Theory]
    [InlineData(1u, "0/A3000028", "0000000100000000000000A3")]   // as pg_walfile_name('0/A3000028') on timeline 1
    [InlineData(1u, "1/0", "000000010000000100000000")]
    [InlineData(2u, "1/FF000000", "0000000200000001000000FF")]
    [InlineData(1u, "0/A4CC1538", "0000000100000000000000A4")]
    public void Wal_file_name_matches_postgres(uint tli, string lsn, string expected) =>
        Assert.Equal(expected, Wal.FileName(tli, Wal.ParseLsn(lsn)));

    [Fact]
    public void Wal_pruning_keeps_history_and_newer_files_and_ignores_timeline()
    {
        const string keep = "0000000100000000000000A3";
        Assert.True(Wal.OlderThan("0000000100000000000000A2", keep));
        Assert.True(Wal.OlderThan("0000000100000000000000A2.00000028.backup", keep));
        Assert.False(Wal.OlderThan("0000000100000000000000A3", keep));
        Assert.False(Wal.OlderThan("0000000200000000000000A4", keep));
        Assert.True(Wal.OlderThan("0000000200000000000000A1", keep));   // compared like pg_archivecleanup
        Assert.False(Wal.OlderThan("00000002.history", keep));
        Assert.False(Wal.OlderThan("archtemp.0000000100000000000000A1.123.456", keep));
        Assert.False(Wal.OlderThan("readme.txt", keep));
    }

    // ── alert state ──────────────────────────────────────────────────────

    [Fact]
    public void Alert_is_sent_once_reminded_and_cleared()
    {
        var a = new AlertState();
        var p = new Problem("database_down", "down");
        var c = a.Apply([p], T0, TimeSpan.FromHours(6));
        Assert.Single(c.New);
        c = a.Apply([p], T0.AddMinutes(1), TimeSpan.FromHours(6));
        Assert.Empty(c.New);
        Assert.Empty(c.Reminders);
        c = a.Apply([p], T0.AddHours(6), TimeSpan.FromHours(6));
        Assert.Single(c.Reminders);
        c = a.Apply([], T0.AddHours(7), TimeSpan.FromHours(6));
        Assert.Single(c.Cleared);
        Assert.Equal(TimeSpan.FromHours(7), c.Cleared[0].Lasted);
        Assert.Empty(a.Open);
    }

    // ── health rules ─────────────────────────────────────────────────────

    private static StatusFacts St(DateTime at, long received = 100, bool dbUp = true, int spool = 0, long dropped = 0, long quarantined = 0, long defaultRows = 0) =>
        new(at, received, dbUp, spool, spool * 1000L, quarantined, dropped, defaultRows, dbUp ? "" : "connection refused");

    private static DbFacts Db(bool archiveOn = true, DateTime? lastBase = null, DateTime? baseFailed = null, DateTime? restoreDone = null,
                              DateTime? restoreFailed = null, DateTime? archFailed = null, DateTime? archived = null, DateTime? firstBase = null) =>
        new(archiveOn, archFailed is null ? 0 : 3, archFailed is null ? null : "0000000100000000000000A5", archFailed, archived ?? T0,
            lastBase, baseFailed is null ? null : "pg_basebackup failed: no pg_hba.conf entry", baseFailed,
            restoreDone, restoreFailed is null ? null : "hash chain differs", restoreFailed, firstBase ?? lastBase, null);

    private static List<string> Keys(List<Problem> p) => p.Select(x => x.Key).ToList();

    [Fact]
    public void Healthy_system_has_no_problems()
    {
        var e = new HealthEvaluator(new HealthSettings(), backupsEnabled: true);
        var p = e.Evaluate(T0, St(T0), true, Db(lastBase: T0.AddHours(-3), restoreDone: T0.AddDays(-2)), true,
                           [new DiskFacts("data", "D:\\", 500L << 30, 1000L << 30)]);
        Assert.Empty(p);
    }

    [Fact]
    public void Database_down_alerts_only_after_the_grace_period()
    {
        var e = new HealthEvaluator(new HealthSettings { DatabaseDownMinutes = 2 }, false);
        Assert.Empty(e.Evaluate(T0, St(T0, dbUp: false), true, null, false, []));
        Assert.Empty(e.Evaluate(T0.AddMinutes(1), St(T0.AddMinutes(1), dbUp: false), true, null, false, []));
        Assert.Contains("database_down", Keys(e.Evaluate(T0.AddMinutes(2), St(T0.AddMinutes(2), dbUp: false), true, null, false, [])));
        Assert.Empty(e.Evaluate(T0.AddMinutes(3), St(T0.AddMinutes(3)), true, null, false, []));
    }

    [Fact]
    public void Stale_or_missing_status_means_collection_stopped()
    {
        var e = new HealthEvaluator(new HealthSettings { StatusStaleSeconds = 90 }, false);
        Assert.Contains("collector_status", Keys(e.Evaluate(T0, St(T0.AddMinutes(-5)), true, null, false, [])));
        Assert.Contains("collector_status", Keys(e.Evaluate(T0, null, false, null, false, [])));
        Assert.Empty(e.Evaluate(T0, St(T0.AddSeconds(-10)), true, null, false, []));
    }

    [Fact]
    public void Nothing_received_spool_and_dropped()
    {
        var e = new HealthEvaluator(new HealthSettings { NothingReceivedMinutes = 30, SpoolMinutes = 10 }, false);
        e.Evaluate(T0, St(T0, received: 100, spool: 2), true, null, false, []);
        var p = e.Evaluate(T0.AddMinutes(30), St(T0.AddMinutes(30), received: 100, spool: 2, dropped: 5), true, null, false, []);
        Assert.Contains("nothing_received", Keys(p));
        Assert.Contains("spooling", Keys(p));
        Assert.Contains("dropped", e.Events.Select(x => x.Key));
        p = e.Evaluate(T0.AddMinutes(31), St(T0.AddMinutes(31), received: 101, spool: 0, dropped: 5), true, null, false, []);
        Assert.Empty(p);
        Assert.Empty(e.Events);
    }

    [Fact]
    public void Low_disk_by_size_or_percent()
    {
        var e = new HealthEvaluator(new HealthSettings { MinFreeGB = 20, MinFreePercent = 5 }, false);
        var p = e.Evaluate(T0, St(T0), true, null, false,
        [
            new DiskFacts("backups", "E:\\", 10L << 30, 100L << 30),       // under 20 GB
            new DiskFacts("data", "D:\\", 40L << 30, 2000L << 30),         // 2 %
            new DiskFacts("logs", "C:\\", 300L << 30, 1000L << 30),        // fine
        ]);
        Assert.Equal(["disk_E", "disk_D"], Keys(p));
        Assert.Equal("Low disk space on E", p[0].Title);
    }

    [Fact]
    public void Archiving_and_backup_problems()
    {
        var e = new HealthEvaluator(new HealthSettings { BackupMaxAgeHours = 26, RestoreTestMaxAgeDays = 8 }, true);
        Assert.Contains("archive_off", Keys(e.Evaluate(T0, St(T0), true, Db(archiveOn: false, lastBase: T0), true, [])));
        Assert.Contains("archive_failing", Keys(e.Evaluate(T0, St(T0), true, Db(lastBase: T0, archFailed: T0, archived: T0.AddMinutes(-20)), true, [])));
        Assert.DoesNotContain("archive_failing", Keys(e.Evaluate(T0, St(T0), true, Db(lastBase: T0, archFailed: T0.AddMinutes(-20), archived: T0), true, [])));
        Assert.Contains("backup_old", Keys(e.Evaluate(T0, St(T0), true, Db(lastBase: T0.AddHours(-30)), true, [])));
        Assert.Contains("backup_failed", Keys(e.Evaluate(T0, St(T0), true, Db(baseFailed: T0), true, [])));
        Assert.Contains("restore_test_failed", Keys(e.Evaluate(T0, St(T0), true, Db(lastBase: T0, restoreDone: T0.AddDays(-8), restoreFailed: T0), true, [])));
        Assert.Contains("restore_test_old", Keys(e.Evaluate(T0, St(T0), true, Db(lastBase: T0, firstBase: T0.AddDays(-20), restoreDone: T0.AddDays(-9)), true, [])));
        // Backups disabled: none of these.
        var off = new HealthEvaluator(new HealthSettings(), false);
        Assert.Empty(off.Evaluate(T0, St(T0), true, Db(archiveOn: false), true, []));
    }

    [Fact]
    public void Status_file_is_parsed()
    {
        const string json = """
            {"version":"0.4.0","time":"2026-12-08T17:20:40.6955177+00:00","uptime_s":81,
             "listeners":{"udp/5514":{"received":83360},"tcp/5468":{"received":100000,"open":0}},
             "store":{"written":183360,"spool_files":2,"spool_bytes":5000,"quarantined_rows":1,"dropped":0,
                      "default_partition_rows":0,"db_up":false,"last_error":"boom"}}
            """;
        var s = StatusFacts.Parse(json)!;
        Assert.Equal(183360, s.Received);
        Assert.False(s.DbUp);
        Assert.Equal(2, s.SpoolFiles);
        Assert.Equal("boom", s.LastError);
        Assert.Equal(new DateTime(2026, 12, 8, 17, 20, 40, DateTimeKind.Utc), s.WrittenUtc.AddTicks(-(s.WrittenUtc.Ticks % TimeSpan.TicksPerSecond)));
        Assert.Null(StatusFacts.Parse("{not json"));
    }

    // ── setup and restore configuration ──────────────────────────────────

    [Theory]
    [InlineData("LocalSystem", "*S-1-5-18")]
    [InlineData(@"NT AUTHORITY\SYSTEM", "*S-1-5-18")]
    [InlineData(@"NT AUTHORITY\LocalService", "*S-1-5-19")]
    [InlineData(@"NT AUTHORITY\NetworkService", "*S-1-5-20")]
    [InlineData(@"NT SERVICE\postgresql-x64-18", @"NT SERVICE\postgresql-x64-18")]
    [InlineData(@".\postgres", @".\postgres")]
    public void Service_accounts_are_given_to_icacls_in_a_form_it_accepts(string registry, string expected) =>
        Assert.Equal(expected, PgTools.IcaclsAccount(registry));

    [Fact]
    public void Postgres_service_command_line_gives_bin_and_data_folders()
    {
        const string image = "\"C:\\Program Files\\PostgreSQL\\18\\bin\\pg_ctl.exe\" runservice -N \"postgresql-x64-18\" -D \"D:\\PostgreSQL\\18\\data\" -w";
        Assert.Equal("C:\\Program Files\\PostgreSQL\\18\\bin\\pg_ctl.exe", PgTools.FirstQuotedOrWord(image));
        Assert.Equal("D:\\PostgreSQL\\18\\data", PgTools.ArgumentAfter(image, "-D"));
        Assert.Equal("postgresql-x64-18", PgTools.ArgumentAfter(image, "-N"));
        Assert.Equal("D:\\pgdata", PgTools.ArgumentAfter("C:\\pg\\bin\\pg_ctl.exe runservice -D D:\\pgdata", "-D"));
    }

    [Fact]
    public void Replication_line_is_added_once_and_existing_rules_are_respected()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var hba = Path.Combine(dir.FullName, "pg_hba.conf");
            File.WriteAllText(hba, "# comment\nhost all all 127.0.0.1/32 scram-sha-256\n#host replication all 127.0.0.1/32 scram-sha-256\n");
            Assert.True(PgTools.AllowReplication(hba).Item1);
            var after = File.ReadAllText(hba);
            Assert.Contains("host    replication     syslog_backup   127.0.0.1/32", after, StringComparison.Ordinal);
            Assert.True(File.Exists(hba + ".before-witness"));
            PgTools.AllowReplication(hba);
            Assert.Equal(after, File.ReadAllText(hba));   // not added twice

            File.WriteAllText(hba, "host replication all 127.0.0.1/32 scram-sha-256\n");
            Assert.Equal("already allowed", PgTools.AllowReplication(hba).Item2);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public void Restored_copy_is_private_non_archiving_and_rolls_forward()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            File.WriteAllText(Path.Combine(dir.FullName, "postgresql.auto.conf"), "archive_mode = 'on'\narchive_library = 'basic_archive'\ndata_directory = 'production-data'\n");
            File.WriteAllText(Path.Combine(dir.FullName, "postgresql.conf"), "include = 'production.conf'\n");
            File.WriteAllText(Path.Combine(dir.FullName, "pg_hba.conf"), "host all all 0.0.0.0/0 trust\n");
            File.WriteAllText(Path.Combine(dir.FullName, "standby.signal"), "");
            Backups.PrepareRestoredConfig(dir.FullName, Path.Combine("X", "wal"), 55432);
            var conf = File.ReadAllText(Path.Combine(dir.FullName, "postgresql.auto.conf"));
            var last = conf[conf.LastIndexOf("# Witness restore test", StringComparison.Ordinal)..];
            Assert.DoesNotContain("production-data", conf, StringComparison.Ordinal);
            Assert.DoesNotContain("include", File.ReadAllText(Path.Combine(dir.FullName, "postgresql.conf")), StringComparison.Ordinal);
            Assert.DoesNotContain("trust", File.ReadAllText(Path.Combine(dir.FullName, "pg_hba.conf")), StringComparison.Ordinal);
            Assert.Contains("data_directory = ", last, StringComparison.Ordinal);
            foreach (var want in new[] { "port = 55432", "archive_mode = 'off'", "archive_library = ''", "hot_standby = 'off'",
                                         "listen_addresses = '127.0.0.1'", "recovery_target_timeline = 'latest'", "restore_command = " })
            {
                Assert.Contains(want, last, StringComparison.Ordinal);
            }
            Assert.True(File.Exists(Path.Combine(dir.FullName, "recovery.signal")));
            Assert.False(File.Exists(Path.Combine(dir.FullName, "standby.signal")));
            Assert.True(File.Exists(Path.Combine(dir.FullName, "pg_hba.conf")));
            Assert.True(File.Exists(Path.Combine(dir.FullName, "postgresql.conf")));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public void Retry_gate_uses_completion_time_and_limits_attempts()
    {
        Assert.True(Backups.Retryable([], T0));
        Assert.False(Backups.Retryable([("running", T0.AddHours(-1))], T0));
        Assert.False(Backups.Retryable([("failed", T0.AddMinutes(-5))], T0));
        Assert.True(Backups.Retryable([("failed", T0.AddMinutes(-31))], T0));
        Assert.False(Backups.Retryable([("failed", T0.AddHours(-3)), ("failed", T0.AddHours(-2)), ("failed", T0.AddHours(-1))], T0));
    }

    [Fact]
    public void Restore_path_and_port_must_be_distinct()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var live = Path.Combine(dir.FullName, "live");
            var work = Path.Combine(dir.FullName, "restore");
            Backups.CheckRestoreLocation(live, work, 5432, 55432);
            Assert.Throws<InvalidOperationException>(() => Backups.CheckRestoreLocation(live, work, 5432, 5432));
            Assert.Throws<InvalidOperationException>(() => Backups.CheckRestoreLocation(live, Path.Combine(live, "test"), 5432, 55432));
            Assert.Throws<InvalidOperationException>(() => Backups.CheckRestoreLocation(live, live, 5432, 55432));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void Maintenance_lock_excludes_another_operation()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            using (Backups.AcquireJobLock(dir.FullName))
            {
                Assert.Throws<InvalidOperationException>(() => { using var second = Backups.AcquireJobLock(dir.FullName); });
            }
            using var next = Backups.AcquireJobLock(dir.FullName);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void Previous_restore_pid_is_not_deleted_or_ignored()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var data = Directory.CreateDirectory(Path.Combine(dir.FullName, "restore_old", "data"));
            var pid = Path.Combine(data.FullName, "postmaster.pid");
            File.WriteAllText(pid, "123");
            Assert.Throws<InvalidOperationException>(() => Backups.EnsureNoPreviousRunningRestore(dir.FullName));
            Assert.True(File.Exists(pid));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void Upgrade_refuses_a_listening_restore_port()
    {
        using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
        Assert.Throws<InvalidOperationException>(() => Backups.EnsureRestorePortNotListening(port));
    }

    [Fact]
    public async Task Checksum_verification_rejects_corruption()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var names = new[] { "base.tar.gz", "pg_wal.tar.gz", "backup_manifest" };
            var lines = new List<string>();
            foreach (var name in names)
            {
                var bytes = System.Text.Encoding.UTF8.GetBytes(name);
                File.WriteAllBytes(Path.Combine(dir.FullName, name), bytes);
                lines.Add(Convert.ToHexString(SHA256.HashData(bytes)) + "  " + name);
            }
            var sums = Path.Combine(dir.FullName, "SHA256SUMS.txt");
            File.WriteAllLines(sums, lines);
            await Backups.VerifyBackupFilesAsync(dir.FullName, CancellationToken.None);
            File.AppendAllText(Path.Combine(dir.FullName, names[0]), "changed");
            await Assert.ThrowsAsync<InvalidDataException>(() => Backups.VerifyBackupFilesAsync(dir.FullName, CancellationToken.None));
            File.WriteAllLines(sums, lines.Skip(1));
            await Assert.ThrowsAsync<InvalidDataException>(() => Backups.VerifyBackupFilesAsync(dir.FullName, CancellationToken.None));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public async Task Restore_extraction_rejects_links()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var archive = Path.Combine(dir.FullName, "test.tar.gz");
            using (var file = File.Create(archive))
            using (var gzip = new GZipStream(file, CompressionMode.Compress))
            using (var tar = new TarWriter(gzip, TarEntryFormat.Ustar, leaveOpen: false))
            {
                tar.WriteEntry(new UstarTarEntry(TarEntryType.SymbolicLink, "link") { LinkName = "../outside" });
            }
            var target = Directory.CreateDirectory(Path.Combine(dir.FullName, "target"));
            await Assert.ThrowsAsync<InvalidDataException>(() => Backups.ExtractTestAsync(archive, target.FullName, CancellationToken.None));
            Assert.Empty(target.EnumerateFileSystemInfos());
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void Unavailable_backup_metadata_and_stale_runs_are_not_healthy()
    {
        var e = new HealthEvaluator(new HealthSettings(), true, jobLimitMinutes: 60);
        Assert.Contains("backup_state_unknown", Keys(e.Evaluate(T0, St(T0), true, null, false, [])));
        var db = Db(lastBase: T0, restoreDone: T0) with { OldestRunningAt = T0.AddMinutes(-66) };
        Assert.Contains("backup_running_stale", Keys(e.Evaluate(T0, St(T0), true, db, true, [])));
        var off = new HealthEvaluator(new HealthSettings(), true, restoreTestsEnabled: false);
        Assert.DoesNotContain("restore_test_failed", Keys(off.Evaluate(T0, St(T0), true, Db(lastBase: T0, restoreFailed: T0), true, [])));
    }
    [Fact]
    public async Task Process_launcher_reports_exit_and_output()
    {
        var result = OperatingSystem.IsWindows()
            ? await PgTools.RunAsync("cmd.exe", ["/d", "/c", "echo WITNESS_TEST"], null, TimeSpan.FromSeconds(15), CancellationToken.None)
            : await PgTools.RunAsync("/bin/sh", ["-c", "echo WITNESS_TEST"], null, TimeSpan.FromSeconds(15), CancellationToken.None);
        Assert.True(result.Ok);
        Assert.Contains("WITNESS_TEST", result.Output, StringComparison.Ordinal);
    }

}
