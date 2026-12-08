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
            File.WriteAllText(Path.Combine(dir.FullName, "postgresql.auto.conf"), "archive_mode = 'on'\narchive_library = 'basic_archive'\n");
            File.WriteAllText(Path.Combine(dir.FullName, "standby.signal"), "");
            Backups.PrepareRestoredConfig(dir.FullName, Path.Combine("X", "wal"), 55432);
            var conf = File.ReadAllText(Path.Combine(dir.FullName, "postgresql.auto.conf"));
            var last = conf[conf.LastIndexOf("# Witness restore test", StringComparison.Ordinal)..];   // later lines win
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
}
