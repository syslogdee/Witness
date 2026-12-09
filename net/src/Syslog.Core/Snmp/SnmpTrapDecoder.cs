using System.Globalization;

namespace Syslog.Core.Snmp;

/// <summary>
/// Minimal SNMP v1/v2c message decoder — enough to read traps (trap-PDU and the v2c
/// SNMPv2-Trap-PDU notification form) without a third-party SNMP library. Handles the BER/DER
/// subset SNMP uses: SEQUENCE, INTEGER, OCTET STRING, NULL, OBJECT IDENTIFIER, IpAddress,
/// Counter32, Gauge32, TimeTicks, Counter64, Opaque. Anything it cannot decode yields null rather
/// than throwing, so a malformed packet never stops ingestion.
/// </summary>
public static class SnmpTrapDecoder
{
    // SNMP PDU tags (context-specific, constructed).
    private const int TagGetRequest = 0xA0;
    private const int TagGetNextRequest = 0xA1;
    private const int TagGetResponse = 0xA2;
    private const int TagSetRequest = 0xA3;
    private const int TagTrapV1 = 0xA4;
    private const int TagGetBulkRequest = 0xA5;
    private const int TagInformRequest = 0xA6;
    private const int TagTrapV2 = 0xA7;
    private const int TagReport = 0xA8;

    /// <summary>Decodes a trap packet. Returns null if the bytes are not a v1/v2c trap.</summary>
    public static SnmpTrap? Decode(byte[] data)
    {
        try
        {
            var reader = new BerReader(data);
            if (!reader.ReadSequence(out var msg))
            {
                return null;
            }
            if (!msg.ReadInteger(out var version))
            {
                return null;
            }
            // v1 = 0, v2c = 1, v3 = 3 (v3 has a different, secured envelope — not handled here).
            if (version is not 0 and not 1)
            {
                return null;
            }
            if (!msg.ReadString(out var community))
            {
                return null;
            }
            if (!msg.TryPeekTag(out var pduTag))
            {
                return null;
            }
            if (pduTag is not (TagTrapV1 or TagTrapV2 or TagInformRequest))
            {
                return null;
            }

            return version == 0 ? DecodeV1(msg) : DecodeV2(msg, community);
        }
        catch (BerException)
        {
            return null;
        }
    }

    private static SnmpTrap? DecodeV1(BerReader reader)
    {
        if (!reader.ReadPdu(out var pdu))
        {
            return null;
        }
        if (!pdu.ReadOidRaw(out var enterprise)
            || !pdu.ReadIpAddress(out var agent)
            || !pdu.ReadInteger(out var generic)
            || !pdu.ReadInteger(out var specific)
            || !pdu.ReadTimeTicks(out var uptime))
        {
            return null;
        }
        var varbinds = ReadVarbinds(pdu);
        // v1 traps encode the trap type in the enterprise OID + generic/specific-trap fields.
        var trapOid = $"{enterprise}.0.{generic}.{specific}";
        return new SnmpTrap
        {
            Version = "v1",
            Community = null,
            AgentAddress = agent,
            EnterpriseOid = enterprise,
            GenericTrap = generic,
            SpecificTrap = specific,
            UptimeTicks = uptime,
            TrapOid = trapOid,
            Varbinds = varbinds,
        };
    }

    private static SnmpTrap? DecodeV2(BerReader reader, string community)
    {
        if (!reader.ReadPdu(out var pdu))
        {
            return null;
        }
        // SNMPv2-Trap-PDU body: request-id, error-status, error-index, variable-bindings.
        // sysUpTime.0 and snmpTrapOID.0 are the first two VARBINDS, not PDU-level fields.
        if (!pdu.ReadInteger(out _)          // request-id
            || !pdu.ReadInteger(out _)       // error-status
            || !pdu.ReadInteger(out _)       // error-index
            || !pdu.ReadSequence(out var vbList))
        {
            return null;
        }
        var varbinds = ReadVarbinds(vbList);
        var uptime = varbinds
            .Where(v => v.Oid == "1.3.6.1.2.1.1.3.0")
            .Select(v => long.TryParse(v.Value.Text, out var t) ? t : (long?)null)
            .FirstOrDefault();
        var trapOidVb = varbinds.FirstOrDefault(v => v.Oid == "1.3.6.1.6.3.1.1.4.1.0");
        return new SnmpTrap
        {
            Version = "v2c",
            Community = string.IsNullOrEmpty(community) ? null : community,
            AgentAddress = null,
            EnterpriseOid = null,
            GenericTrap = null,
            SpecificTrap = null,
            UptimeTicks = uptime,
            TrapOid = trapOidVb?.Value.Text ?? "1.3.6.1.6.3.1.1.4.1.0",
            Varbinds = varbinds,
        };
    }

    private static List<SnmpVarbind> ReadVarbinds(BerReader list)
    {
        var result = new List<SnmpVarbind>();
        while (list.HasMore)
        {
            if (!list.ReadSequence(out var vb) || !vb.ReadOidRaw(out var oid))
            {
                break;
            }
            result.Add(new SnmpVarbind(oid, ReadTypedValue(vb)));
        }
        return result;
    }

    /// <summary>Reads one typed SNMP value as a (kind, text) pair.</summary>
    private static SnmpValue ReadTypedValue(BerReader r)
    {
        if (!r.TryPeekTag(out var tag))
        {
            return new SnmpValue("null", "");
        }
        switch (tag)
        {
            case 0x02: // INTEGER
                return r.ReadInteger(out var i) ? new SnmpValue("integer", i.ToString(CultureInfo.InvariantCulture)) : new("null", "");
            case 0x04: // OCTET STRING
                return r.ReadBytes(out var b) ? new SnmpValue("string", RenderOctets(b)) : new("null", "");
            case 0x05: // NULL
                r.SkipValue();
                return new SnmpValue("null", "");
            case 0x06: // OID
                return r.ReadOidRaw(out var oid) ? new SnmpValue("oid", oid) : new("null", "");
            case 0x40: // IpAddress
                return r.ReadIpAddress(out var ip) ? new SnmpValue("ipaddress", ip) : new("null", "");
            case 0x41: // Counter32
                return r.ReadCounter32(out var c) ? new SnmpValue("counter32", c.ToString(CultureInfo.InvariantCulture)) : new("null", "");
            case 0x42: // Gauge32 / Unsigned32
                return r.ReadCounter32(out var g) ? new SnmpValue("gauge32", g.ToString(CultureInfo.InvariantCulture)) : new("null", "");
            case 0x43: // TimeTicks
                return r.ReadTimeTicks(out var t) ? new SnmpValue("timeticks", t.ToString(CultureInfo.InvariantCulture)) : new("null", "");
            case 0x44: // Opaque
                return r.ReadBytes(out var o) ? new SnmpValue("opaque", Convert.ToHexString(o)) : new("null", "");
            case 0x46: // Counter64
                return r.ReadCounter64(out var c64) ? new SnmpValue("counter64", c64.ToString(CultureInfo.InvariantCulture)) : new("null", "");
            default:
                r.SkipValue();
                return new SnmpValue("unknown", "");
        }
    }

    private static string RenderOctets(byte[] bytes)
    {
        // Printable ASCII stays text; otherwise hex. SNMP octet strings carry both.
        var printable = bytes.Length > 0 && bytes.All(b => b is >= 0x20 and < 0x7F or 0x09 or 0x0A or 0x0D);
        return printable ? System.Text.Encoding.ASCII.GetString(bytes) : "0x" + Convert.ToHexString(bytes);
    }
}

/// <summary>A decoded SNMP trap.</summary>
public sealed class SnmpTrap
{
    public required string Version { get; init; }
    public string? Community { get; init; }
    public string? AgentAddress { get; init; }
    public string? EnterpriseOid { get; init; }
    public int? GenericTrap { get; init; }
    public int? SpecificTrap { get; init; }
    public long? UptimeTicks { get; init; }
    public required string TrapOid { get; init; }
    public required IReadOnlyList<SnmpVarbind> Varbinds { get; init; }

    /// <summary>The varbind named by well-known OIDs (sysName, snmpTrapAddress) if present.</summary>
    public string? VarbindText(string oidPrefix) =>
        Varbinds.FirstOrDefault(v => v.Oid.StartsWith(oidPrefix, StringComparison.Ordinal))?.Value.Text;
}

public sealed record SnmpVarbind(string Oid, SnmpValue Value);
public sealed record SnmpValue(string Kind, string Text);

internal sealed class BerException : Exception
{
    public BerException(string message) : base(message)
    {
    }
}
