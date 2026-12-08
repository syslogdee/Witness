using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Npgsql;
using NpgsqlTypes;
using Syslog.Core;

namespace Syslog.Storage;

/// <summary>Settings for <see cref="PgStore"/>.</summary>
public sealed class StoreOptions
{
    /// <summary>Npgsql connection string for the syslog_writer role.</summary>
    public string ConnectionString { get; set; } = "";
    public string SpoolDirectory { get; set; } = "spool";
    public int BatchSize { get; set; } = 2000;
    public TimeSpan FlushInterval { get; set; } = TimeSpan.FromSeconds(1);
    public int QueueCapacity { get; set; } = 200_000;
    public long SpoolMaxBytes { get; set; } = 100L * 1024 * 1024 * 1024;
    public int RetentionDays { get; set; } = 730;
    public TimeSpan UpkeepInterval { get; set; } = TimeSpan.FromHours(1);
    public int MonthsAhead { get; set; } = 3;
}

/// <summary>
/// PostgreSQL message store: queue -> batched binary COPY, with a disk spool.
/// Nothing handed to <see cref="Submit"/> is lost while the disk has room:
/// <list type="bullet">
/// <item>database healthy: rows are written in batches with COPY, and each batch gets a
/// hash-chained integrity record in the same transaction (AU-9);</item>
/// <item>database down or slow: batches go to the disk spool and are replayed, oldest first,
/// once it is back;</item>
/// <item>queue full: the batch goes straight to the spool;</item>
/// <item>a batch the database rejects as bad data: it is split until the bad rows are
/// isolated, and those rows are kept in the spool's quarantine folder.</item>
/// </list>
/// One writer task does all database writes; a second does partition upkeep.
/// </summary>
public sealed class PgStore : IAsyncDisposable
{
    private const string CopySql =
        "COPY syslog.messages (received_at, batch_id, source_ip, hostname, source_ts, facility, severity, " +
        "app_name, proc_id, msg_id, event_id, message, structured_data, raw) FROM STDIN (FORMAT BINARY)";

    private const string BatchSql = """
        INSERT INTO syslog.ingest_batches (batch_id, first_received, last_received, row_count, content_sha256, replayed)
        SELECT @b, @lo, @hi, count(*),
               sha256(string_agg(syslog.row_digest(m.received_at, m.source_ip, m.raw), ''::bytea ORDER BY m.id)),
               @replayed
          FROM syslog.messages m
         WHERE m.batch_id = @b AND m.received_at BETWEEN @lo AND @hi
        """;

    private static readonly JsonSerializerOptions Json = new();

    private readonly StoreOptions _o;
    private readonly ILogger _log;
    private readonly Channel<SyslogRecord> _queue;
    private readonly Lock _overflowLock = new();
    private readonly CancellationTokenSource _stop = new();
    private List<SyslogRecord> _overflow = [];
    private NpgsqlConnection? _conn;
    private DateTime _retryAt = DateTime.MinValue;
    private TimeSpan _backoff = TimeSpan.FromSeconds(1);
    private Task? _writer;
    private Task? _upkeep;
    private volatile bool _running;

    // counters (Interlocked)
    private long _submitted, _written, _batches, _spooledBatches, _overflowBatches, _replayedBatches,
                 _quarantinedRows, _dropped, _defaultPartitionRows, _partitionsCreated, _partitionsDropped;

    public PgStore(StoreOptions options, ILogger<PgStore> log)
    {
        ArgumentNullException.ThrowIfNull(options);
        _o = options;
        _log = log;
        Spool = new Spool(options.SpoolDirectory, options.SpoolMaxBytes);
        _queue = Channel.CreateBounded<SyslogRecord>(new BoundedChannelOptions(options.QueueCapacity)
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.Wait,
        });
    }

    public Spool Spool { get; }
    public bool DatabaseUp { get; private set; }
    public DateTimeOffset? LastWrite { get; private set; }
    public string LastError { get; private set; } = "";

    public void Start()
    {
        _running = true;
        _writer = Task.Factory.StartNew(WriterLoopAsync, CancellationToken.None,
                                        TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap();
        _upkeep = Task.Run(UpkeepLoopAsync);
    }

    /// <summary>Stops accepting work, writes or spools everything still queued, then returns.</summary>
    public async Task StopAsync(TimeSpan timeout)
    {
        _running = false;
        _queue.Writer.TryComplete();
        await _stop.CancelAsync().ConfigureAwait(false);
        var all = Task.WhenAll(_writer ?? Task.CompletedTask, _upkeep ?? Task.CompletedTask);
        await Task.WhenAny(all, Task.Delay(timeout)).ConfigureAwait(false);
        await CloseAsync().ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        if (_running)
        {
            await StopAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
        }
        _stop.Dispose();
    }

    // ── intake ───────────────────────────────────────────────────────────

    /// <summary>Hands one message to storage. Never blocks for long, never throws.</summary>
    public void Submit(SyslogRecord rec)
    {
        Interlocked.Increment(ref _submitted);
        if (_queue.Writer.TryWrite(rec))
        {
            return;
        }
        List<SyslogRecord>? batch = null;
        lock (_overflowLock)
        {
            _overflow.Add(rec);
            if (_overflow.Count >= _o.BatchSize)
            {
                batch = _overflow;
                _overflow = [];
            }
        }
        if (batch is not null)
        {
            Interlocked.Increment(ref _overflowBatches);
            ToSpool(batch.Select(r => r.Normalized()).ToList());
        }
    }

    public IReadOnlyDictionary<string, object?> Stats()
    {
        var (files, bytes) = Spool.Size();
        return new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["submitted"] = Interlocked.Read(ref _submitted),
            ["written"] = Interlocked.Read(ref _written),
            ["batches"] = Interlocked.Read(ref _batches),
            ["spooled_batches"] = Interlocked.Read(ref _spooledBatches),
            ["overflow_batches"] = Interlocked.Read(ref _overflowBatches),
            ["replayed_batches"] = Interlocked.Read(ref _replayedBatches),
            ["quarantined_rows"] = Interlocked.Read(ref _quarantinedRows),
            ["dropped"] = Interlocked.Read(ref _dropped),
            ["default_partition_rows"] = Interlocked.Read(ref _defaultPartitionRows),
            ["partitions_created"] = Interlocked.Read(ref _partitionsCreated),
            ["partitions_dropped"] = Interlocked.Read(ref _partitionsDropped),
            ["queue_depth"] = _queue.Reader.CanCount ? _queue.Reader.Count : -1,
            ["spool_files"] = files,
            ["spool_bytes"] = bytes,
            ["db_up"] = DatabaseUp,
            ["last_write"] = LastWrite?.ToString("o", System.Globalization.CultureInfo.InvariantCulture),
            ["last_error"] = LastError,
        };
    }

    // ── writer ───────────────────────────────────────────────────────────

    private List<SyslogRecord> TakeOverflow()
    {
        lock (_overflowLock)
        {
            var o = _overflow;
            _overflow = [];
            return o;
        }
    }

    private async Task WriterLoopAsync()
    {
        while (true)
        {
            var leftover = TakeOverflow();
            if (leftover.Count > 0)
            {
                await StoreAsync(leftover.Select(r => r.Normalized()).ToList(), replayed: false).ConfigureAwait(false);
            }
            var batch = await TakeBatchAsync().ConfigureAwait(false);
            if (batch.Count > 0)
            {
                await StoreAsync(batch, replayed: false).ConfigureAwait(false);
            }
            else if (_queue.Reader.Completion.IsCompleted)
            {
                leftover = TakeOverflow();
                if (leftover.Count > 0)
                {
                    await StoreAsync(leftover.Select(r => r.Normalized()).ToList(), replayed: false).ConfigureAwait(false);
                    continue;
                }
                break;
            }
            await ReplayOneAsync().ConfigureAwait(false);
        }
    }

    private async Task<List<SyslogRecord>> TakeBatchAsync()
    {
        var batch = new List<SyslogRecord>(Math.Min(_o.BatchSize, 4096));
        using var window = new CancellationTokenSource(_o.FlushInterval);
        try
        {
            while (batch.Count < _o.BatchSize)
            {
                while (batch.Count < _o.BatchSize && _queue.Reader.TryRead(out var r))
                {
                    batch.Add(r.Normalized());
                }
                if (batch.Count >= _o.BatchSize || !await _queue.Reader.WaitToReadAsync(window.Token).ConfigureAwait(false))
                {
                    break;                       // full, or the queue is closed and empty
                }
            }
        }
        catch (OperationCanceledException)
        {
            // flush interval reached
        }
        return batch;
    }

    /// <summary>Writes a batch, or spools it. True if it reached the database.</summary>
    private async Task<bool> StoreAsync(List<SyslogRecord> batch, bool replayed)
    {
        if (!await ConnectAsync().ConfigureAwait(false))
        {
            ToSpool(batch);
            return false;
        }
        try
        {
            await WriteAsync(batch, replayed).ConfigureAwait(false);
            return true;
        }
        catch (Exception e) when (IsUnavailable(e))
        {
            await FailAsync(e).ConfigureAwait(false);
            ToSpool(batch);
            return false;
        }
        catch (Exception e) when (IsDataError(e))
        {
            // The database is up but refused this data: isolate the bad rows.
            LastError = "rejected batch: " + e.Message;
            StoreLog.Rejected(_log, batch.Count, e.Message);
            await ResetConnectionIfBrokenAsync().ConfigureAwait(false);
            if (batch.Count == 1)
            {
                Spool.PutQuarantine(batch);
                Interlocked.Increment(ref _quarantinedRows);
                return true;
            }
            var mid = batch.Count / 2;
            var a = await StoreAsync(batch[..mid], replayed).ConfigureAwait(false);
            var b = await StoreAsync(batch[mid..], replayed).ConfigureAwait(false);
            return a && b;
        }
    }

    private async Task WriteAsync(List<SyslogRecord> batch, bool replayed)
    {
        var conn = _conn!;
        await using var tx = await conn.BeginTransactionAsync().ConfigureAwait(false);
        long batchId;
        await using (var seq = new NpgsqlCommand("SELECT nextval('syslog.ingest_batch_seq')", conn, tx))
        {
            batchId = (long)(await seq.ExecuteScalarAsync().ConfigureAwait(false))!;
        }
        await using (var copy = await conn.BeginBinaryImportAsync(CopySql).ConfigureAwait(false))
        {
            foreach (var r in batch)
            {
                await copy.StartRowAsync().ConfigureAwait(false);
                await copy.WriteAsync(r.ReceivedAt.UtcDateTime, NpgsqlDbType.TimestampTz).ConfigureAwait(false);
                await copy.WriteAsync(batchId, NpgsqlDbType.Bigint).ConfigureAwait(false);
                await WriteOrNull(copy, r.SourceIp is null ? null : IPAddress.Parse(r.SourceIp), NpgsqlDbType.Inet).ConfigureAwait(false);
                await WriteOrNull(copy, r.Hostname, NpgsqlDbType.Text).ConfigureAwait(false);
                await WriteOrNull(copy, r.SourceTimestamp?.UtcDateTime, NpgsqlDbType.TimestampTz).ConfigureAwait(false);
                await WriteOrNull(copy, r.Facility, NpgsqlDbType.Smallint).ConfigureAwait(false);
                await WriteOrNull(copy, r.Severity, NpgsqlDbType.Smallint).ConfigureAwait(false);
                await WriteOrNull(copy, r.AppName, NpgsqlDbType.Text).ConfigureAwait(false);
                await WriteOrNull(copy, r.ProcId, NpgsqlDbType.Text).ConfigureAwait(false);
                await WriteOrNull(copy, r.MsgId, NpgsqlDbType.Text).ConfigureAwait(false);
                await WriteOrNull(copy, r.EventId, NpgsqlDbType.Integer).ConfigureAwait(false);
                await WriteOrNull(copy, r.Message, NpgsqlDbType.Text).ConfigureAwait(false);
                await WriteOrNull(copy, r.StructuredData is null ? null : JsonSerializer.Serialize(r.StructuredData, Json),
                                  NpgsqlDbType.Jsonb).ConfigureAwait(false);
                await copy.WriteAsync(r.Raw, NpgsqlDbType.Bytea).ConfigureAwait(false);
            }
            await copy.CompleteAsync().ConfigureAwait(false);
        }
        var lo = batch.Min(r => r.ReceivedAt).UtcDateTime;
        var hi = batch.Max(r => r.ReceivedAt).UtcDateTime;
        await using (var cmd = new NpgsqlCommand(BatchSql, conn, tx))
        {
            cmd.Parameters.Add(new NpgsqlParameter<long>("b", NpgsqlDbType.Bigint) { TypedValue = batchId });
            cmd.Parameters.Add(new NpgsqlParameter<DateTime>("lo", NpgsqlDbType.TimestampTz) { TypedValue = lo });
            cmd.Parameters.Add(new NpgsqlParameter<DateTime>("hi", NpgsqlDbType.TimestampTz) { TypedValue = hi });
            cmd.Parameters.Add(new NpgsqlParameter<bool>("replayed", NpgsqlDbType.Boolean) { TypedValue = replayed });
            await cmd.ExecuteNonQueryAsync().ConfigureAwait(false);
        }
        await tx.CommitAsync().ConfigureAwait(false);
        Interlocked.Add(ref _written, batch.Count);
        Interlocked.Increment(ref _batches);
        LastWrite = DateTimeOffset.UtcNow;
    }

    private static Task WriteOrNull<T>(NpgsqlBinaryImporter copy, T? value, NpgsqlDbType type) =>
        value is null ? copy.WriteNullAsync() : copy.WriteAsync(value, type);

    /// <summary>Replays the oldest spooled batch, if the database is reachable.</summary>
    private async Task ReplayOneAsync()
    {
        if (!_running && _queue.Reader.CanCount && _queue.Reader.Count > 0)
        {
            return;                                 // shutting down: live messages first
        }
        if (Spool.Size().Files == 0)
        {
            return;
        }
        var path = Spool.Oldest();
        if (path is null)
        {
            return;
        }
        var records = Spool.Read(path);
        if (records is null || !await ConnectAsync().ConfigureAwait(false))
        {
            return;
        }
        try
        {
            await WriteAsync(records, replayed: true).ConfigureAwait(false);
        }
        catch (Exception e) when (IsUnavailable(e))
        {
            await FailAsync(e).ConfigureAwait(false);
            return;
        }
        catch (Exception e) when (IsDataError(e))
        {
            // Bad data inside a spool file: run it through the splitting path,
            // which quarantines only the offending rows.
            await ResetConnectionIfBrokenAsync().ConfigureAwait(false);
            Spool.Done(path);
            await StoreAsync(records, replayed: true).ConfigureAwait(false);
            Interlocked.Increment(ref _replayedBatches);
            return;
        }
        Spool.Done(path);
        Interlocked.Increment(ref _replayedBatches);
    }

    private void ToSpool(List<SyslogRecord> batch)
    {
        try
        {
            if (Spool.Put(batch))
            {
                Interlocked.Increment(ref _spooledBatches);
                return;
            }
        }
        catch (IOException e)
        {
            StoreLog.SpoolError(_log, e.Message);
        }
        catch (UnauthorizedAccessException e)
        {
            StoreLog.SpoolError(_log, e.Message);
        }
        Interlocked.Add(ref _dropped, batch.Count);
        StoreLog.Dropped(_log, batch.Count);
    }

    // ── error classes ────────────────────────────────────────────────────

    /// <summary>The connection or server is unavailable: spool and retry later.</summary>
    internal static bool IsUnavailable(Exception e) => e switch
    {
        PostgresException pg => pg.SqlState.Length >= 2 && pg.SqlState[..2] is "08" or "53" or "57" or "58" or "XX",
        NpgsqlException => true,                     // socket, I/O, timeout, broken connection
        IOException or SocketException or TimeoutException => true,
        ObjectDisposedException => true,
        InvalidOperationException ioe when ioe.Message.Contains("connection", StringComparison.OrdinalIgnoreCase) => true,
        _ => false,
    };

    /// <summary>The database is up but refused this data.</summary>
    internal static bool IsDataError(Exception e) => !IsUnavailable(e) && e is PostgresException or InvalidCastException
        or FormatException or OverflowException or ArgumentException or JsonException or InvalidOperationException;

    // ── connection ───────────────────────────────────────────────────────

    private async Task<bool> ConnectAsync()
    {
        if (_conn is { State: System.Data.ConnectionState.Open })
        {
            return true;
        }
        if (DateTime.UtcNow < _retryAt)
        {
            return false;
        }
        try
        {
            var csb = new NpgsqlConnectionStringBuilder(_o.ConnectionString)
            {
                ApplicationName = "syslog.writer",
                Timeout = 5,
                Timezone = "UTC",
                Pooling = false,
            };
            var conn = new NpgsqlConnection(csb.ConnectionString);
            await conn.OpenAsync().ConfigureAwait(false);
            _conn = conn;
            if (!DatabaseUp)
            {
                StoreLog.Connected(_log);
            }
            DatabaseUp = true;
            _backoff = TimeSpan.FromSeconds(1);
            LastError = "";
            return true;
        }
        catch (Exception e) when (e is NpgsqlException or IOException or SocketException or TimeoutException or ArgumentException)
        {
            await FailAsync(e).ConfigureAwait(false);
            return false;
        }
    }

    private async Task FailAsync(Exception e)
    {
        if (DatabaseUp)
        {
            StoreLog.Unavailable(_log, e.Message);
        }
        DatabaseUp = false;
        LastError = e.Message;
        await CloseAsync().ConfigureAwait(false);
        _retryAt = DateTime.UtcNow + _backoff;
        _backoff = TimeSpan.FromSeconds(Math.Min(_backoff.TotalSeconds * 2, 30));
    }

    private async Task ResetConnectionIfBrokenAsync()
    {
        if (_conn is not { State: System.Data.ConnectionState.Open })
        {
            await CloseAsync().ConfigureAwait(false);
        }
    }

    private async Task CloseAsync()
    {
        if (_conn is not null)
        {
            try
            {
                await _conn.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception e) when (e is NpgsqlException or IOException or SocketException)
            {
                // already broken
            }
            _conn = null;
        }
    }

    // ── upkeep ───────────────────────────────────────────────────────────

    /// <summary>Creates upcoming partitions, drops expired ones, checks the DEFAULT partitions.</summary>
    public async Task<(int Created, int Dropped, long DefaultRows)> RunUpkeepAsync(CancellationToken ct = default)
    {
        var csb = new NpgsqlConnectionStringBuilder(_o.ConnectionString) { ApplicationName = "syslog.upkeep", Timeout = 5 };
        await using var conn = new NpgsqlConnection(csb.ConnectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        async Task<long> Scalar(string sql, int? arg)
        {
            await using var cmd = new NpgsqlCommand(sql, conn);
            if (arg is not null)
            {
                cmd.Parameters.Add(new NpgsqlParameter<int>("a", NpgsqlDbType.Integer) { TypedValue = arg.Value });
            }
            return Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false), System.Globalization.CultureInfo.InvariantCulture);
        }
        var created = (int)await Scalar("SELECT syslog.ensure_upcoming_partitions(@a)", _o.MonthsAhead).ConfigureAwait(false);
        var dropped = (int)await Scalar("SELECT syslog.drop_expired_partitions(@a)", _o.RetentionDays).ConfigureAwait(false);
        var stray = await Scalar("SELECT syslog.default_partition_rows()", null).ConfigureAwait(false);
        Interlocked.Add(ref _partitionsCreated, created);
        Interlocked.Add(ref _partitionsDropped, dropped);
        Interlocked.Exchange(ref _defaultPartitionRows, stray);
        if (stray > 0)
        {
            StoreLog.DefaultRows(_log, stray);
        }
        return (created, dropped, stray);
    }

    private async Task UpkeepLoopAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                await RunUpkeepAsync(_stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception e) when (e is NpgsqlException or IOException or SocketException or TimeoutException)
            {
                StoreLog.UpkeepFailed(_log, e.Message);
            }
            try
            {
                await Task.Delay(_o.UpkeepInterval, _stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }
}
