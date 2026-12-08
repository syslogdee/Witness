using System.Net;

namespace Syslog.Core;

/// <summary>
/// One received syslog message, as handed from the collector to storage.
/// Only <see cref="ReceivedAt"/> and <see cref="Raw"/> are required; Raw always
/// holds the bytes exactly as they arrived.
/// </summary>
public sealed class SyslogRecord
{
    public required DateTimeOffset ReceivedAt { get; set; }
    public required byte[] Raw { get; set; }
    public string? SourceIp { get; set; }
    public string? Hostname { get; set; }
    public DateTimeOffset? SourceTimestamp { get; set; }
    public short? Facility { get; set; }
    public short? Severity { get; set; }
    public string? AppName { get; set; }
    public string? ProcId { get; set; }
    public string? MsgId { get; set; }
    public int? EventId { get; set; }
    public string? Message { get; set; }

    /// <summary>RFC 5424 structured data: SD-ID -> param -> value (string, or list of strings when repeated).</summary>
    public Dictionary<string, Dictionary<string, object>>? StructuredData { get; set; }

    /// <summary>A copy with every value made safe for the database. Never throws: if a field
    /// cannot be cleaned, the copy keeps the receive time, sender and raw bytes only.</summary>
    public SyslogRecord Normalized()
    {
        try
        {
            return new SyslogRecord
            {
                ReceivedAt = ReceivedAt.ToUniversalTime(),
                Raw = Raw ?? [],
                SourceIp = CleanIp(SourceIp),
                Hostname = CleanText(Hostname, 255),
                SourceTimestamp = SourceTimestamp,
                Facility = Facility is >= 0 ? Facility : null,
                Severity = Severity is >= 0 ? Severity : null,
                AppName = CleanText(AppName, 255),
                ProcId = CleanText(ProcId, 128),
                MsgId = CleanText(MsgId, 128),
                EventId = EventId,
                Message = CleanText(Message, 0),
                StructuredData = CleanStructuredData(StructuredData),
            };
        }
#pragma warning disable CA1031 // storage must never lose a message to a cleaning bug
        catch (Exception)
#pragma warning restore CA1031
        {
            return new SyslogRecord { ReceivedAt = ReceivedAt.ToUniversalTime(), Raw = Raw ?? [], SourceIp = CleanIp(SourceIp) };
        }
    }

    /// <summary>PostgreSQL jsonb refuses \u0000 too, so NULs come out of structured data as well.
    /// If cleaning makes two names equal, the later value wins.</summary>
    private static Dictionary<string, Dictionary<string, object>>? CleanStructuredData(
        Dictionary<string, Dictionary<string, object>>? sd)
    {
        if (sd is null)
        {
            return null;
        }
        var output = new Dictionary<string, Dictionary<string, object>>(StringComparer.Ordinal);
        foreach (var (id, parameters) in sd)
        {
            var clean = new Dictionary<string, object>(StringComparer.Ordinal);
            foreach (var (name, value) in parameters)
            {
                clean[CleanText(name, 0)!] = value is List<string> list
                    ? list.Select(v => CleanText(v, 0) ?? string.Empty).ToList()
                    : CleanText(value as string ?? Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture), 0) ?? string.Empty;
            }
            output[CleanText(id, 0)!] = clean;
        }
        return output;
    }

    /// <summary>PostgreSQL text cannot hold NUL characters; strip them (Raw keeps the bytes).</summary>
    internal static string? CleanText(string? value, int limit)
    {
        if (value is null)
        {
            return null;
        }
        value = value.Replace("\0", string.Empty, StringComparison.Ordinal);
        return limit > 0 && value.Length > limit ? value[..limit] : value;
    }

    internal static string? CleanIp(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }
        var bare = value.Split('%')[0];
        if (!IPAddress.TryParse(bare, out var ip))
        {
            return null;
        }
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }
        return ip.ToString();
    }
}
