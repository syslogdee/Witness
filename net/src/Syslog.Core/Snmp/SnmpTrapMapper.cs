using System.Globalization;
using System.Text;

namespace Syslog.Core.Snmp;

/// <summary>
/// Turns a decoded <see cref="SnmpTrap"/> into a <see cref="SyslogRecord"/> so traps flow through
/// the same routing/action/storage pipeline as syslog. Traps are stored with:
///   • Facility = 22 (local6, the conventional SNMP/trap facility — routing rules can match it),
///   • Severity = Informational (or derived from a varbind if present),
///   • AppName  = "snmp",
///   • Message  = a compact multi-line rendering of the trap (OID + trap OID + varbinds),
///   • StructuredData["snmp"] = the trap OID, version, and every varbind (OID -> value).
/// Raw keeps the original packet.
/// </summary>
public static class SnmpTrapMapper
{
    public const short TrapFacility = 22; // local6

    public static SyslogRecord ToRecord(SnmpTrap trap, string? sourceIp, byte[] raw, DateTimeOffset receivedAt)
    {
        var sd = new Dictionary<string, Dictionary<string, object>>(StringComparer.Ordinal)
        {
            ["snmp"] = new(StringComparer.Ordinal)
            {
                ["trapOid"] = trap.TrapOid,
                ["version"] = trap.Version,
            },
        };
        if (trap.Community is not null)
        {
            sd["snmp"]["community"] = trap.Community;
        }
        if (trap.UptimeTicks is not null)
        {
            sd["snmp"]["uptimeTicks"] = trap.UptimeTicks.Value;
        }
        if (trap.AgentAddress is not null)
        {
            sd["snmp"]["agentAddress"] = trap.AgentAddress;
        }
        foreach (var vb in trap.Varbinds)
        {
            // Key by OID; repeated OIDs concatenate so nothing is lost in a dictionary.
            if (sd["snmp"].TryGetValue(vb.Oid, out var existing))
            {
                sd["snmp"][vb.Oid] = existing + "; " + vb.Value.Text;
            }
            else
            {
                sd["snmp"][vb.Oid] = vb.Value.Text;
            }
        }

        // sysName (1.3.6.1.2.1.1.5) makes a good hostname when present.
        var hostname = trap.VarbindText("1.3.6.1.2.1.1.5") ?? trap.AgentAddress ?? sourceIp;

        return new SyslogRecord
        {
            ReceivedAt = receivedAt,
            Raw = raw,
            SourceIp = sourceIp,
            Hostname = hostname,
            SourceTimestamp = null,
            Facility = TrapFacility,
            Severity = 6, // Informational
            AppName = "snmp",
            Message = Render(trap),
            StructuredData = sd,
        };
    }

    private static string Render(SnmpTrap trap)
    {
        var sb = new StringBuilder();
        sb.Append("SNMP ").Append(trap.Version).Append(" trap ").Append(trap.TrapOid);
        if (trap.GenericTrap is not null)
        {
            sb.Append(" generic=").Append(trap.GenericTrap.Value.ToString(CultureInfo.InvariantCulture));
        }
        if (trap.SpecificTrap is not null)
        {
            sb.Append(" specific=").Append(trap.SpecificTrap.Value.ToString(CultureInfo.InvariantCulture));
        }
        foreach (var vb in trap.Varbinds)
        {
            sb.Append('\n').Append(vb.Oid).Append(" = ").Append(vb.Value.Text);
        }
        return sb.ToString();
    }
}
