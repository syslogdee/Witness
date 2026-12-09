using Syslog.Core.Snmp;
using Xunit;

namespace Syslog.Tests;

public sealed class SnmpTrapTests
{
    // A real-shaped SNMPv2c trap for linkUp (1.3.6.1.6.3.1.1.5.3), built by hand:
    // SNMPv2-MIB::sysUpTime.0 = 12345, snmpTrapOID.0 = linkUp,
    // and linkDown-style varbinds for ifIndex/ifAdminStatus/ifOperStatus.
    private static byte[] BuildV2cTrap(string community = "public")
    {
        static byte[] Seq(params byte[][] items)
        {
            var body = items.SelectMany(x => x).ToArray();
            var header = new List<byte> { 0x30 };
            AppendLen(header, body.Length);
            return [.. header, .. body];
        }
        static void AppendLen(List<byte> b, int len)
        {
            if (len < 0x80)
            {
                b.Add((byte)len);
            }
            else
            {
                b.Add(0x81);
                b.Add((byte)len);
            }
        }
        static byte[] Int(int v) => [0x02, 0x01, (byte)(v & 0xFF)];
        static byte[] Bytes(string s) { var d = System.Text.Encoding.ASCII.GetBytes(s); return [0x04, (byte)d.Length, .. d]; }
        static byte[] Timeticks(uint v) => [0x43, 0x02, (byte)(v >> 8), (byte)(v & 0xFF)];
        // OID encoder for small arcs (each arc < 128).
        static byte[] Oid(params int[] arcs)
        {
            var body = new List<byte> { (byte)(arcs[0] * 40 + arcs[1]) };
            for (var i = 2; i < arcs.Length; i++)
            {
                body.Add((byte)arcs[i]);
            }
            return [0x06, (byte)body.Count, .. body];
        }

        var uptimeOid = Oid(1, 3, 6, 1, 2, 1, 1, 3, 0);          // sysUpTime.0
        var trapOidOid = Oid(1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0);    // snmpTrapOID.0
        var linkUp = Oid(1, 3, 6, 1, 6, 3, 1, 1, 5, 3);          // linkUp

        var vb1 = Seq(uptimeOid, Timeticks(12345));
        var vb2 = Seq(trapOidOid, linkUp);
        var vb3 = Seq(Oid(1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 3), Int(3)); // ifIndex.3

        var varbinds = Seq(vb1, vb2, vb3);

        // SNMPv2-Trap-PDU [0x A7] { requestId, errorStatus, errorIndex, varbinds }
        var pduBody = new List<byte>();
        pduBody.AddRange(Int(1));       // request-id
        pduBody.AddRange(Int(0));       // error-status
        pduBody.AddRange(Int(0));       // error-index
        pduBody.AddRange(varbinds);
        var pdu = new List<byte> { 0xA7 };
        AppendLen(pdu, pduBody.Count);
        pdu.AddRange(pduBody);

        return Seq(Int(1), Bytes(community), [.. pdu]);
    }

    [Fact]
    public void decodes_v2c_trap_with_varbinds()
    {
        var trap = SnmpTrapDecoder.Decode(BuildV2cTrap());
        Assert.NotNull(trap);
        Assert.Equal("v2c", trap!.Version);
        Assert.Equal("public", trap.Community);
        Assert.Equal("1.3.6.1.6.3.1.1.5.3", trap.TrapOid);
        Assert.Equal(12345, trap.UptimeTicks);
        Assert.Contains(trap.Varbinds, v => v.Oid == "1.3.6.1.2.1.2.2.1.1.3" && v.Value.Text == "3");
    }

    [Fact]
    public void rejects_non_snmp_and_v3()
    {
        Assert.Null(SnmpTrapDecoder.Decode("not snmp at all"u8.ToArray()));
        Assert.Null(SnmpTrapDecoder.Decode([0x30, 0x03, 0x02, 0x01, 0x03])); // v3 version
        Assert.Null(SnmpTrapDecoder.Decode([]));
    }

    [Fact]
    public void truncated_packet_is_null_not_throw()
    {
        var full = BuildV2cTrap();
        for (var cut = 1; cut < full.Length; cut += 4)
        {
            // Must never throw on truncated input.
            var t = SnmpTrapDecoder.Decode(full[..cut]);
            Assert.Null(t); // a torn packet cannot be a complete trap
        }
    }

    [Fact]
    public void maps_trap_to_record_with_facility_and_structured_data()
    {
        var trap = SnmpTrapDecoder.Decode(BuildV2cTrap())!;
        var rec = SnmpTrapMapper.ToRecord(trap, "10.0.0.9", BuildV2cTrap(), DateTimeOffset.UtcNow);
        Assert.Equal((short)22, rec.Facility);
        Assert.Equal("snmp", rec.AppName);
        Assert.Equal("10.0.0.9", rec.SourceIp);
        Assert.Contains("1.3.6.1.6.3.1.1.5.3", rec.Message, StringComparison.Ordinal);
        Assert.NotNull(rec.StructuredData);
        Assert.Equal("v2c", rec.StructuredData!["snmp"]["version"]);
        Assert.Equal("3", rec.StructuredData["snmp"]["1.3.6.1.2.1.2.2.1.1.3"]);
    }
}
