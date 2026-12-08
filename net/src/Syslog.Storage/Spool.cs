using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Syslog.Core;

namespace Syslog.Storage;

/// <summary>
/// Disk spool: holds batches the database could not take, until it can.
/// Each batch is one JSON-lines file, written under a .tmp name, flushed to disk and then
/// renamed, so a crash never leaves a half-written batch that looks complete. Files replay
/// oldest first. A file that cannot be read is moved to quarantine, never deleted.
/// The file format is the same as the Python version's, so either can replay the other's spool.
/// </summary>
public sealed class Spool
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    };

    private readonly string _dir;
    private readonly string _quarantine;
    private readonly long _maxBytes;
    private readonly Lock _lock = new();
    private long _seq;
    private int _files;
    private long _bytes;

    public Spool(string directory, long maxBytes)
    {
        _dir = Path.GetFullPath(directory);
        _quarantine = Path.Combine(_dir, "quarantine");
        _maxBytes = maxBytes;
        Directory.CreateDirectory(_quarantine);
        foreach (var tmp in Directory.GetFiles(_dir, "*.tmp"))       // leftovers from a crash mid-write
        {
            File.Move(tmp, Path.Combine(_quarantine, Path.GetFileName(tmp)), overwrite: true);
        }
        var files = Directory.GetFiles(_dir, "*.jsonl");
        _files = files.Length;
        _bytes = files.Sum(f => new FileInfo(f).Length);
    }

    public string QuarantineDirectory => _quarantine;

    /// <summary>Files and bytes waiting in the spool.</summary>
    public (int Files, long Bytes) Size()
    {
        lock (_lock)
        {
            return (_files, _bytes);
        }
    }

    private string NewName()
    {
        var n = Interlocked.Increment(ref _seq);
        var now = DateTime.UtcNow;
        return string.Create(CultureInfo.InvariantCulture, $"{now:yyyyMMdd'T'HHmmss}_{now.Ticks % 10_000_000_000:0000000000}_{n:000000}.jsonl");
    }

    /// <summary>Writes a batch to disk. False if the spool is full (the caller counts a drop).</summary>
    public bool Put(IReadOnlyList<SyslogRecord> records)
    {
        if (records.Count == 0)
        {
            return true;
        }
        lock (_lock)
        {
            if (_bytes >= _maxBytes)
            {
                return false;
            }
            var final = Path.Combine(_dir, NewName());
            var tmp = Path.ChangeExtension(final, ".tmp");
            WriteLines(tmp, records, durable: true);
            File.Move(tmp, final);
            _files++;
            _bytes += new FileInfo(final).Length;
            return true;
        }
    }

    /// <summary>Keeps rows the database refused, for inspection. Never counted as spooled.</summary>
    public void PutQuarantine(IReadOnlyList<SyslogRecord> records)
    {
        lock (_lock)
        {
            WriteLines(Path.Combine(_quarantine, NewName()), records, durable: true);
        }
    }

    public string? Oldest()
    {
        var files = Directory.GetFiles(_dir, "*.jsonl");
        if (files.Length == 0)
        {
            return null;
        }
        Array.Sort(files, StringComparer.Ordinal);
        return files[0];
    }

    /// <summary>The records in a spool file, or null (and the file is quarantined) if unreadable.</summary>
    public List<SyslogRecord>? Read(string path)
    {
        try
        {
            var list = new List<SyslogRecord>();
            foreach (var line in File.ReadLines(path, Encoding.UTF8))
            {
                if (!string.IsNullOrWhiteSpace(line))
                {
                    list.Add(FromLine(line));
                }
            }
            return list;
        }
        catch (Exception e) when (e is IOException or JsonException or FormatException or InvalidOperationException
                                       or KeyNotFoundException or ArgumentException)
        {
            SetAside(path);
            return null;
        }
    }

    public void Done(string path)
    {
        Forget(path);
        File.Delete(path);
    }

    public void SetAside(string path)
    {
        Forget(path);
        try
        {
            File.Move(path, Path.Combine(_quarantine, Path.GetFileName(path)), overwrite: true);
        }
        catch (IOException)
        {
            // already gone
        }
    }

    private void Forget(string path)
    {
        long n;
        try
        {
            n = new FileInfo(path).Length;
        }
        catch (IOException)
        {
            return;
        }
        lock (_lock)
        {
            _files--;
            _bytes -= n;
        }
    }

    private static void WriteLines(string path, IReadOnlyList<SyslogRecord> records, bool durable)
    {
        using (var fs = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16))
        using (var w = new StreamWriter(fs, new UTF8Encoding(false)))
        {
            foreach (var r in records)
            {
                w.Write(ToLine(r));
                w.Write('\n');
            }
            w.Flush();
            if (durable)
            {
                fs.Flush(flushToDisk: true);
            }
        }
    }

    // ── line format (same field names and encodings as the Python version) ──

    private sealed class Line
    {
        public string ReceivedAt { get; set; } = "";
        public string Raw { get; set; } = "";
        public string? SourceIp { get; set; }
        public string? Hostname { get; set; }
        public string? SourceTs { get; set; }
        public short? Facility { get; set; }
        public short? Severity { get; set; }
        public string? AppName { get; set; }
        public string? ProcId { get; set; }
        public string? MsgId { get; set; }
        public int? EventId { get; set; }
        public string? Message { get; set; }
        public Dictionary<string, Dictionary<string, JsonElement>>? StructuredData { get; set; }
    }

    internal static string ToLine(SyslogRecord r)
    {
        var line = new Line
        {
            ReceivedAt = r.ReceivedAt.ToString("o", CultureInfo.InvariantCulture),
            Raw = Convert.ToBase64String(r.Raw),
            SourceIp = r.SourceIp,
            Hostname = r.Hostname,
            SourceTs = r.SourceTimestamp?.ToString("o", CultureInfo.InvariantCulture),
            Facility = r.Facility,
            Severity = r.Severity,
            AppName = r.AppName,
            ProcId = r.ProcId,
            MsgId = r.MsgId,
            EventId = r.EventId,
            Message = r.Message,
            StructuredData = r.StructuredData?.ToDictionary(
                e => e.Key,
                e => e.Value.ToDictionary(p => p.Key, p => JsonSerializer.SerializeToElement(p.Value, Json), StringComparer.Ordinal),
                StringComparer.Ordinal),
        };
        return JsonSerializer.Serialize(line, Json);
    }

    internal static SyslogRecord FromLine(string text)
    {
        var line = JsonSerializer.Deserialize<Line>(text, Json) ?? throw new JsonException("empty spool line");
        return new SyslogRecord
        {
            ReceivedAt = DateTimeOffset.Parse(line.ReceivedAt, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal),
            Raw = Convert.FromBase64String(line.Raw),
            SourceIp = line.SourceIp,
            Hostname = line.Hostname,
            SourceTimestamp = line.SourceTs is null ? null
                : DateTimeOffset.Parse(line.SourceTs, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal),
            Facility = line.Facility,
            Severity = line.Severity,
            AppName = line.AppName,
            ProcId = line.ProcId,
            MsgId = line.MsgId,
            EventId = line.EventId,
            Message = line.Message,
            StructuredData = line.StructuredData?.ToDictionary(
                e => e.Key,
                e => e.Value.ToDictionary(p => p.Key, p => FromJson(p.Value), StringComparer.Ordinal),
                StringComparer.Ordinal),
        };
    }

    private static object FromJson(JsonElement e) => e.ValueKind == JsonValueKind.Array
        ? e.EnumerateArray().Select(x => x.GetString() ?? string.Empty).ToList()
        : e.GetString() ?? string.Empty;
}
