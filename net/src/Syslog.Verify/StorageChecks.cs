using System.Globalization;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Syslog.Core;
using Syslog.Storage;

namespace Syslog.Verify;

/// <summary>One check's outcome.</summary>
public sealed record CheckResult(string Name, bool Ok, string? Detail = null);

/// <summary>Connection strings and hooks for the storage checks.</summary>
public sealed class StorageCheckOptions
{
    public required string WriterConnection { get; init; }
    public required string AdminConnection { get; init; }
    public string? ReaderConnection { get; init; }
    /// <summary>Optional: stop and start PostgreSQL, for the mid-stream restart check.</summary>
    public Func<Task>? StopDatabase { get; init; }
    public Func<Task>? StartDatabase { get; init; }
    public ILoggerFactory? Logging { get; init; }
}

/// <summary>
/// Storage checks against a real PostgreSQL: the same cases as the Python suite
/// (v2/tests/run_tests.py), so the C# store is held to what the Python one proved.
/// Writes test rows: run against a test database, never production.
/// </summary>
public static class StorageChecks
{
    public static async Task<List<CheckResult>> RunAsync(StorageCheckOptions o, Action<CheckResult>? report = null)
    {
        ArgumentNullException.ThrowIfNull(o);
        var results = new List<CheckResult>();
        void Check(string name, bool ok, string? detail = null)
        {
            var r = new CheckResult(name, ok, detail);
            results.Add(r);
            report?.Invoke(r);
        }
        var logs = o.Logging ?? NullLoggerFactory.Instance;
        var spoolDir = Path.Combine(Path.GetTempPath(), "syslog_verify_" + Guid.NewGuid().ToString("N")[..8]);
        var run = DateTime.UtcNow.ToString("HHmmssfff", CultureInfo.InvariantCulture);
        string Tag(string t) => $"{t}{run}";

        PgStore NewStore(string cs, int batch = 500, double flush = 0.3) =>
            new(new StoreOptions
            {
                ConnectionString = cs,
                SpoolDirectory = spoolDir,
                BatchSize = batch,
                FlushInterval = TimeSpan.FromSeconds(flush),
                UpkeepInterval = TimeSpan.FromHours(1),
            }, logs.CreateLogger<PgStore>());

        await using var admin = new NpgsqlConnection(o.AdminConnection);
        await admin.OpenAsync().ConfigureAwait(false);

        try
        {
            // 1. Basic write path and integrity
            var s = NewStore(o.WriterConnection);
            s.Start();
            for (var i = 0; i < 5000; i++)
            {
                s.Submit(Rec(i, Tag("basic")));
            }
            await s.StopAsync(TimeSpan.FromSeconds(60)).ConfigureAwait(false);
            var n = await Count(admin, Tag("basic")).ConfigureAwait(false);
            Check("basic: 5,000 submitted, 5,000 stored", n == 5000, $"{n} stored");
            var bad = await Scalar(admin, "SELECT count(*) FROM syslog.verify_integrity()").ConfigureAwait(false);
            Check("integrity: chain and contents verify clean", bad == 0, $"{bad} problems");

            // 2. NULs, bad addresses and odd values are cleaned; raw kept intact
            s = NewStore(o.WriterConnection, 10, 0.2);
            s.Start();
            var r = Rec(1, Tag("clean"));
            r.Message = $"{Tag("clean")} message 1 with \0 NUL";
            r.Raw = Encoding.ASCII.GetBytes("raw\0bytes kept");
            r.SourceIp = "not-an-ip";
            r.EventId = 4625;
            r.StructuredData = new(StringComparer.Ordinal) { ["sd\0id"] = new(StringComparer.Ordinal) { ["k"] = "v\0al" } };
            s.Submit(r);
            await s.StopAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            await using (var cmd = new NpgsqlCommand(
                "SELECT message, raw, source_ip, event_id, structured_data::text FROM syslog.messages WHERE message LIKE @t", admin))
            {
                cmd.Parameters.AddWithValue("t", $"{Tag("clean")} message 1%");
                await using var rd = await cmd.ExecuteReaderAsync().ConfigureAwait(false);
                var found = await rd.ReadAsync().ConfigureAwait(false);
                Check("cleaning: NUL stripped from text and structured data, kept in raw, bad IP dropped",
                      found && !rd.GetString(0).Contains('\0', StringComparison.Ordinal)
                      && ((byte[])rd[1]).SequenceEqual(Encoding.ASCII.GetBytes("raw\0bytes kept"))
                      && rd.IsDBNull(2) && rd.GetInt32(3) == 4625 && rd.GetString(4).Contains("sdid", StringComparison.Ordinal),
                      found ? rd.GetString(4) : "row not found");
            }

            // 3. A row that cannot be stored is quarantined; the rest of its batch is stored.
            // (A lone UTF-16 surrogate cannot be encoded as UTF-8, so the driver refuses it.)
            var quarantineBefore = Directory.Exists(Path.Combine(spoolDir, "quarantine"))
                ? Directory.GetFiles(Path.Combine(spoolDir, "quarantine")).Length : 0;
            s = NewStore(o.WriterConnection, 100, 0.2);
            s.Start();
            for (var i = 0; i < 50; i++)
            {
                var p = Rec(i, Tag("poison"));
                if (i == 17)
                {
                    p.Hostname = "bad\uD800host";
                }
                s.Submit(p);
            }
            await s.StopAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            n = await Count(admin, Tag("poison")).ConfigureAwait(false);
            var quarantined = Directory.GetFiles(s.Spool.QuarantineDirectory).Length - quarantineBefore;
            Check("bad data: 49 stored, 1 quarantined", n == 49 && (long)s.Stats()["quarantined_rows"]! == 1 && quarantined == 1,
                  $"{n} stored, {quarantined} quarantine files");

            // 4. Database unreachable: everything spools, then replays with no loss
            var dead = new NpgsqlConnectionStringBuilder(o.WriterConnection) { Port = 1 }.ConnectionString;
            s = NewStore(dead, 200, 0.2);
            s.Start();
            for (var i = 0; i < 1000; i++)
            {
                s.Submit(Rec(i, Tag("outage")));
            }
            await Task.Delay(1500).ConfigureAwait(false);
            await s.StopAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            var files = s.Spool.Size().Files;
            n = await Count(admin, Tag("outage")).ConfigureAwait(false);
            Check("outage: nothing written, all 1,000 spooled", n == 0 && files >= 1, $"{files} spool files");
            s = NewStore(o.WriterConnection, 200, 0.2);
            s.Start();
            var drained = await WaitFor(() => Task.FromResult(s.Spool.Size().Files == 0), 60).ConfigureAwait(false);
            await s.StopAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            n = await Count(admin, Tag("outage")).ConfigureAwait(false);
            var replayed = await Scalar(admin, "SELECT coalesce(sum(row_count),0) FROM syslog.ingest_batches WHERE replayed").ConfigureAwait(false);
            Check("outage: spool replayed, 1,000 stored, marked replayed", drained && n == 1000 && replayed >= 1000,
                  $"{n} stored, replayed rows {replayed}");

            // 4b. Batches out of time order (a late replay of last week's messages after newer ones):
            //     checking one day must link each batch to its real predecessor, not report a break.
            async Task StoreAt(DateTimeOffset at, string tag)
            {
                var st = NewStore(o.WriterConnection, 50, 0.2);
                st.Start();
                for (var i = 0; i < 50; i++)
                {
                    st.Submit(Rec(i, tag, at.AddSeconds(i)));
                }
                await WaitFor(async () => await Count(admin, tag).ConfigureAwait(false) == 50, 30).ConfigureAwait(false);
                await st.StopAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            }
            var oldDay = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-9), TimeSpan.Zero).AddHours(12);
            await StoreAt(oldDay, Tag("order-a")).ConfigureAwait(false);
            await StoreAt(oldDay.AddDays(5), Tag("order-b")).ConfigureAwait(false);
            await StoreAt(oldDay.AddHours(1), Tag("order-c")).ConfigureAwait(false);
            var day = string.Create(CultureInfo.InvariantCulture, $"SELECT count(*) FROM syslog.verify_integrity('{oldDay.Date:yyyy-MM-dd}T00:00:00Z', '{oldDay.Date.AddDays(1):yyyy-MM-dd}T00:00:00Z')");
            var dayProblems = await Scalar(admin, day).ConfigureAwait(false);
            Check("integrity: one day checks clean when its batches are not consecutive in the chain", dayProblems == 0, $"{dayProblems} problems");

            // 5. Server stopped mid-stream (optional)
            if (o.StopDatabase is not null && o.StartDatabase is not null)
            {
                s = NewStore(o.WriterConnection, 200, 0.2);
                s.Start();
                for (var i = 0; i < 1000; i++)
                {
                    s.Submit(Rec(i, Tag("midstream")));
                }
                await Task.Delay(1000).ConfigureAwait(false);
                await o.StopDatabase().ConfigureAwait(false);
                for (var i = 1000; i < 3000; i++)
                {
                    s.Submit(Rec(i, Tag("midstream")));
                }
                await Task.Delay(2000).ConfigureAwait(false);
                await o.StartDatabase().ConfigureAwait(false);
                var ok = await WaitFor(() => Task.FromResult(s.Spool.Size().Files == 0 && s.DatabaseUp), 90).ConfigureAwait(false);
                await s.StopAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
                await using var admin2 = new NpgsqlConnection(o.AdminConnection);
                await admin2.OpenAsync().ConfigureAwait(false);
                n = await Count(admin2, Tag("midstream")).ConfigureAwait(false);
                Check("server restart mid-stream: all 3,000 stored", ok && n == 3000, $"{n} stored");
            }

            await using var admin3 = new NpgsqlConnection(o.AdminConnection);
            await admin3.OpenAsync().ConfigureAwait(false);

            // 6. Retention drops whole old months and audits it
            await Exec(admin3, "SET ROLE syslog_admin").ConfigureAwait(false);
            await Exec(admin3, "SELECT syslog.ensure_month_partitions('2024-01-01', '2024-02-01')").ConfigureAwait(false);
            await Exec(admin3, "RESET ROLE").ConfigureAwait(false);
            await using var w = new NpgsqlConnection(o.WriterConnection);
            await w.OpenAsync().ConfigureAwait(false);
            await Exec(w, "INSERT INTO syslog.messages (received_at, batch_id, raw) VALUES ('2024-01-15T00:00:00Z', 0, 'old')").ConfigureAwait(false);
            var dropped = await Scalar(w, "SELECT syslog.drop_expired_partitions(730)").ConfigureAwait(false);
            var gone = await Scalar(admin3, "SELECT (to_regclass('syslog.messages_202401') IS NULL)::int").ConfigureAwait(false);
            var audited = await Scalar(admin3, "SELECT count(*) FROM syslog.audit_log WHERE event_type='retention_drop' " +
                                               "AND detail LIKE 'messages_202401%'").ConfigureAwait(false);
            Check("retention: month older than 730 days dropped and audited", dropped >= 3 && gone == 1 && audited >= 1,
                  $"dropped {dropped}, audited {audited}");
            var current = await Scalar(admin3, "SELECT (to_regclass('syslog.messages_' || to_char(now() AT TIME ZONE 'UTC','YYYYMM')) IS NOT NULL)::int").ConfigureAwait(false);
            Check("retention: current month kept", current == 1);

            // 7. Privileges and append-only audit log
            foreach (var (sql, label) in new[]
            {
                ("UPDATE syslog.messages SET message='x' WHERE false", "writer cannot UPDATE messages"),
                ("DELETE FROM syslog.messages WHERE false", "writer cannot DELETE messages"),
                ("DROP TABLE syslog.messages_default", "writer cannot DROP partitions directly"),
            })
            {
                Check(label, await Refused(w, sql).ConfigureAwait(false));
            }
            Check("audit log refuses UPDATE even for the superuser",
                  await Refused(admin3, "UPDATE syslog.audit_log SET detail='x' WHERE chain_seq=1").ConfigureAwait(false));
            if (o.ReaderConnection is not null)
            {
                await using var rdr = new NpgsqlConnection(o.ReaderConnection);
                await rdr.OpenAsync().ConfigureAwait(false);
                Check("reader cannot INSERT",
                      await Refused(rdr, "INSERT INTO syslog.messages (received_at, batch_id, raw) VALUES (now(), 0, 'x')").ConfigureAwait(false));
            }

            // 8. Tampering is detected; the original bytes are then put back so the
            //    test database verifies clean again (the suite leaves no damage behind).
            byte[]? original = null;
            long id = 0;
            DateTime at = default;
            await using (var cmd = new NpgsqlCommand(
                "SELECT id, received_at, raw FROM syslog.messages WHERE message = @m LIMIT 1", admin3))
            {
                cmd.Parameters.AddWithValue("m", $"{Tag("basic")} message 42");
                await using var rd = await cmd.ExecuteReaderAsync().ConfigureAwait(false);
                if (await rd.ReadAsync().ConfigureAwait(false))
                {
                    id = rd.GetInt64(0);
                    at = rd.GetDateTime(1);
                    original = (byte[])rd[2];
                }
            }
            async Task SetRaw(byte[] raw)
            {
                await using var cmd = new NpgsqlCommand("UPDATE syslog.messages SET raw = @r WHERE id = @i AND received_at = @t", admin3);
                cmd.Parameters.AddWithValue("r", raw);
                cmd.Parameters.AddWithValue("i", id);
                cmd.Parameters.AddWithValue("t", at);
                await cmd.ExecuteNonQueryAsync().ConfigureAwait(false);
            }
            async Task<List<string>> Problems()
            {
                var list = new List<string>();
                await using var cmd = new NpgsqlCommand("SELECT problem FROM syslog.verify_integrity()", admin3);
                await using var rd = await cmd.ExecuteReaderAsync().ConfigureAwait(false);
                while (await rd.ReadAsync().ConfigureAwait(false))
                {
                    list.Add(rd.GetString(0));
                }
                return list;
            }
            if (original is null)
            {
                Check("tamper: altered message detected by verify_integrity", false, "test row not found");
            }
            else
            {
                await SetRaw(Encoding.ASCII.GetBytes("forged")).ConfigureAwait(false);
                var problems = await Problems().ConfigureAwait(false);
                Check("tamper: altered message detected by verify_integrity",
                      problems.Any(p => p.Contains("altered", StringComparison.Ordinal)), string.Join("; ", problems.Take(2)));
                await SetRaw(original).ConfigureAwait(false);
                problems = await Problems().ConfigureAwait(false);
                Check("tamper: original restored, verifies clean again", problems.Count == 0, string.Join("; ", problems.Take(2)));
            }
        }
        finally
        {
            try
            {
                Directory.Delete(spoolDir, recursive: true);
            }
            catch (IOException)
            {
                // leave it for inspection
            }
        }
        return results;
    }

    private static SyslogRecord Rec(int i, string tag, DateTimeOffset? at = null)
    {
        var now = at ?? DateTimeOffset.UtcNow;
        return new SyslogRecord
        {
            ReceivedAt = now,
            Raw = Encoding.UTF8.GetBytes($"<34>1 {now:o} host{i % 7} app - - - {tag} message {i}"),
            SourceIp = $"10.0.{i % 3}.{(i % 250) + 1}",
            Hostname = $"host{i % 7}",
            Facility = 4,
            Severity = 2,
            AppName = "app",
            Message = $"{tag} message {i}",
        };
    }

    private static async Task<long> Count(NpgsqlConnection c, string tag)
    {
        await using var cmd = new NpgsqlCommand("SELECT count(*) FROM syslog.messages WHERE message LIKE @t", c);
        cmd.Parameters.AddWithValue("t", $"{tag} message %");
        return (long)(await cmd.ExecuteScalarAsync().ConfigureAwait(false))!;
    }

    private static async Task<long> Scalar(NpgsqlConnection c, string sql)
    {
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync().ConfigureAwait(false), CultureInfo.InvariantCulture);
    }

    private static async Task Exec(NpgsqlConnection c, string sql)
    {
        await using var cmd = new NpgsqlCommand(sql, c);
        await cmd.ExecuteNonQueryAsync().ConfigureAwait(false);
    }

    private static async Task<bool> Refused(NpgsqlConnection c, string sql)
    {
        try
        {
            await Exec(c, sql).ConfigureAwait(false);
            return false;
        }
        catch (PostgresException)
        {
            return true;
        }
    }

    private static async Task<bool> WaitFor(Func<Task<bool>> condition, int seconds)
    {
        var end = DateTime.UtcNow.AddSeconds(seconds);
        while (DateTime.UtcNow < end)
        {
            if (await condition().ConfigureAwait(false))
            {
                return true;
            }
            await Task.Delay(500).ConfigureAwait(false);
        }
        return false;
    }
}
