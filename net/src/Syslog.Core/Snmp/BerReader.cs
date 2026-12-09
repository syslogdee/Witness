using System.Globalization;

namespace Syslog.Core.Snmp;

/// <summary>A cursor over BER/DER-encoded bytes for the SNMP subset. Tracks the enclosing value's
/// length so nested reads cannot run past their parent. Read methods return false on any
/// malformed input rather than throwing (except <see cref="ReadSequence"/>).
/// </summary>
internal sealed class BerReader
{
    private readonly byte[] _b;
    private readonly int _end;
    private int _pos;

    public BerReader(byte[] data) : this(data, 0, data.Length)
    {
    }

    private BerReader(byte[] data, int start, int end)
    {
        _b = data;
        _pos = start;
        _end = end;
    }

    public bool HasMore => _pos < _end;

    public bool TryPeekTag(out int tag)
    {
        tag = 0;
        if (_pos >= _end)
        {
            return false;
        }
        tag = _b[_pos];
        return true;
    }

    /// <summary>Reads a SEQUENCE/constructed value's contents into a sub-reader.</summary>
    public bool ReadSequence(out BerReader contents)
    {
        contents = null!;
        if (!ReadTlv(expectTag: null, out var tag, out var start, out var len))
        {
            return false;
        }
        if ((tag & 0x20) == 0 && tag != 0x30)
        {
            // not constructed
            return false;
        }
        contents = new BerReader(_b, start, start + len);
        return true;
    }

    /// <summary>Reads a PDU (context-specific constructed) value into a sub-reader.</summary>
    public bool ReadPdu(out BerReader contents) => ReadSequenceContentsTagged(out contents);

    private bool ReadSequenceContentsTagged(out BerReader contents)
    {
        contents = null!;
        if (_pos >= _end)
        {
            return false;
        }
        var tag = _b[_pos];
        if ((tag & 0xC0) != 0x80)
        {
            // not context-specific
            return false;
        }
        if (!ReadTlv(expectTag: tag, out _, out var start, out var len))
        {
            return false;
        }
        contents = new BerReader(_b, start, start + len);
        return true;
    }

    public bool ReadInteger(out int value)
    {
        value = 0;
        if (!ReadTlv(0x02, out _, out var start, out var len) || len <= 0 || len > 4)
        {
            return false;
        }
        long v = (_b[start] & 0x80) != 0 ? -1 : 0;
        for (var i = 0; i < len; i++)
        {
            v = (v << 8) | _b[start + i];
        }
        value = (int)v;
        return true;
    }

    public bool ReadString(out string value)
    {
        value = "";
        if (!ReadTlv(0x04, out _, out var start, out var len))
        {
            return false;
        }
        value = System.Text.Encoding.ASCII.GetString(_b, start, len);
        return true;
    }

    public bool ReadBytes(out byte[] value)
    {
        value = [];
        if (!ReadTlv(0x04, out _, out var start, out var len))
        {
            return false;
        }
        value = new byte[len];
        Array.Copy(_b, start, value, 0, len);
        return true;
    }

    public bool ReadOidRaw(out string oid)
    {
        oid = "";
        if (!ReadTlv(0x06, out _, out var start, out var len) || len <= 0)
        {
            return false;
        }
        oid = Oid.Decode(_b, start, len);
        return true;
    }

    public bool ReadIpAddress(out string ip)
    {
        ip = "";
        if (!ReadTlv(0x40, out _, out var start, out var len) || len != 4)
        {
            return false;
        }
        ip = $"{_b[start]}.{_b[start + 1]}.{_b[start + 2]}.{_b[start + 3]}";
        return true;
    }

    public bool ReadCounter32(out uint value)
    {
        value = 0;
        if (_pos >= _end)
        {
            return false;
        }
        var tag = _b[_pos];
        if (tag is not (0x41 or 0x42))
        {
            return false;
        }
        if (!ReadTlv(tag, out _, out var start, out var len) || len <= 0 || len > 5)
        {
            return false;
        }
        ulong v = 0;
        for (var i = 0; i < len; i++)
        {
            v = (v << 8) | _b[start + i];
        }
        value = (uint)v;
        return true;
    }

    public bool ReadCounter64(out ulong value)
    {
        value = 0;
        if (!ReadTlv(0x46, out _, out var start, out var len) || len <= 0 || len > 9)
        {
            return false;
        }
        for (var i = 0; i < len; i++)
        {
            value = (value << 8) | _b[start + i];
        }
        return true;
    }

    public bool ReadTimeTicks(out long value)
    {
        value = 0;
        if (!ReadTlv(0x43, out _, out var start, out var len) || len <= 0 || len > 5)
        {
            return false;
        }
        long v = 0;
        for (var i = 0; i < len; i++)
        {
            v = (v << 8) | _b[start + i];
        }
        value = v;
        return true;
    }

    public void SkipValue() => ReadTlv(expectTag: null, out _, out _, out _);

    private bool ReadTlv(int? expectTag, out int tag, out int valueStart, out int length)
    {
        tag = 0;
        valueStart = 0;
        length = 0;
        if (_pos >= _end)
        {
            return false;
        }
        tag = _b[_pos++];
        if (expectTag is not null && tag != expectTag)
        {
            return false;
        }
        if (_pos >= _end)
        {
            return false;
        }
        int len = _b[_pos++];
        if ((len & 0x80) != 0)
        {
            var n = len & 0x7F;
            if (n == 0 || n > 4)
            {
                return false; // indefinite length or absurd size
            }
            len = 0;
            for (var i = 0; i < n; i++)
            {
                if (_pos >= _end)
                {
                    return false;
                }
                len = (len << 8) | _b[_pos++];
            }
        }
        if (_pos + len > _end)
        {
            return false;
        }
        valueStart = _pos;
        _pos += len;
        length = len;
        return true;
    }
}

/// <summary>BER OBJECT IDENTIFIER decoding to dotted-decimal form.</summary>
internal static class Oid
{
    public static string Decode(byte[] b, int start, int len)
    {
        if (len <= 0)
        {
            return "";
        }
        var parts = new List<string>();
        long value = 0;
        var first = true;
        for (var i = start; i < start + len; i++)
        {
            var octet = b[i];
            value = (value << 7) | (long)(octet & 0x7F);
            if ((octet & 0x80) == 0)
            {
                if (first)
                {
                    var a = value < 40 ? 0 : value < 80 ? 1 : 2;
                    var bb = value - (a * 40L);
                    parts.Add(a.ToString(CultureInfo.InvariantCulture));
                    parts.Add(bb.ToString(CultureInfo.InvariantCulture));
                    first = false;
                }
                else
                {
                    parts.Add(value.ToString(CultureInfo.InvariantCulture));
                }
                value = 0;
            }
        }
        return string.Join('.', parts);
    }
}
