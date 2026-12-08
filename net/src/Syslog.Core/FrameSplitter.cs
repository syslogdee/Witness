namespace Syslog.Core;

/// <summary>
/// Cuts a TCP/TLS byte stream into syslog frames, accepting both RFC 6587 framings on the
/// same connection, frame by frame:
/// <list type="bullet">
/// <item>octet counting: "&lt;len&gt; &lt;syslog message&gt;" (RFC 5425, RFC 6587 3.4.1)</item>
/// <item>newline framing: "&lt;syslog message&gt;\n" (RFC 6587 3.4.2, what most senders do)</item>
/// </list>
/// Frames longer than the limit are cut to it (the rest is skipped), never dropped.
/// Not thread-safe: one instance per connection.
/// </summary>
public sealed class FrameSplitter
{
    private readonly int _maxLength;
    private byte[] _buf;
    private int _start;
    private int _count;
    private long _skip;             // bytes still to discard (octet frame too long)
    private bool _skipToNewline;    // discarding the tail of an over-long line

    public FrameSplitter(int maxLength)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxLength, 16);
        _maxLength = maxLength;
        _buf = new byte[Math.Max(4096, maxLength + 16)];
    }

    /// <summary>How many frames have been cut to the limit so far.</summary>
    public long Truncated { get; private set; }

    /// <summary>Adds received bytes; returns the complete frames they finish.</summary>
    public List<byte[]> Feed(ReadOnlySpan<byte> data)
    {
        Append(data);
        var output = new List<byte[]>();
        while (_count > 0)
        {
            var span = _buf.AsSpan(_start, _count);
            if (_skip > 0)
            {
                var n = (int)Math.Min(_skip, _count);
                Consume(n);
                _skip -= n;
                continue;
            }
            if (_skipToNewline)
            {
                var nl = span.IndexOf((byte)'\n');
                if (nl < 0)
                {
                    Consume(_count);
                    break;
                }
                Consume(nl + 1);
                _skipToNewline = false;
                continue;
            }
            if (TryOctetHeader(span, out var length, out var headerLength))
            {
                var take = Math.Min(length, _maxLength);
                if (_count - headerLength < take)
                {
                    break;                                   // wait for the rest
                }
                output.Add(span.Slice(headerLength, take).ToArray());
                Consume(headerLength + take);
                if (length > take)
                {
                    Truncated++;
                    _skip = length - take;
                }
                continue;
            }
            var i = span.IndexOf((byte)'\n');
            if (i >= 0 && i <= _maxLength)
            {
                var frame = span[..i].TrimEnd("\r\0"u8);
                if (!IsBlank(frame))
                {
                    output.Add(frame.ToArray());
                }
                Consume(i + 1);
                continue;
            }
            if (_count > _maxLength)
            {
                output.Add(span[.._maxLength].ToArray());
                Truncated++;
                Consume(_maxLength);
                _skipToNewline = true;
                continue;
            }
            break;
        }
        return output;
    }

    /// <summary>Connection closed: whatever is left is the last frame.</summary>
    public List<byte[]> Flush()
    {
        var rest = _buf.AsSpan(_start, _count).Trim("\r\n\0 "u8);
        var skipping = _skip > 0 || _skipToNewline;
        _start = _count = 0;
        if (skipping || rest.IsEmpty)
        {
            return [];
        }
        if (TryOctetHeader(rest, out _, out var header))
        {
            rest = rest[header..];
        }
        return [rest[..Math.Min(rest.Length, _maxLength)].ToArray()];
    }

    /// <summary>"&lt;1-6 digits, not starting with 0&gt; &lt;" at the start.</summary>
    private static bool TryOctetHeader(ReadOnlySpan<byte> span, out int length, out int headerLength)
    {
        length = 0;
        headerLength = 0;
        var d = 0;
        while (d < span.Length && d < 7 && span[d] is >= (byte)'0' and <= (byte)'9')
        {
            d++;
        }
        if (d is 0 or > 6 || span[0] == (byte)'0' || d + 1 >= span.Length || span[d] != (byte)' ' || span[d + 1] != (byte)'<')
        {
            return false;
        }
        for (var k = 0; k < d; k++)
        {
            length = (length * 10) + (span[k] - '0');
        }
        headerLength = d + 1;
        return true;
    }

    private static bool IsBlank(ReadOnlySpan<byte> s)
    {
        foreach (var b in s)
        {
            if (b is not ((byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n'))
            {
                return false;
            }
        }
        return true;
    }

    private void Append(ReadOnlySpan<byte> data)
    {
        if (_start + _count + data.Length > _buf.Length)
        {
            if (_count + data.Length <= _buf.Length)
            {
                Buffer.BlockCopy(_buf, _start, _buf, 0, _count);
            }
            else
            {
                var bigger = new byte[Math.Max(_buf.Length * 2, _count + data.Length)];
                Buffer.BlockCopy(_buf, _start, bigger, 0, _count);
                _buf = bigger;
            }
            _start = 0;
        }
        data.CopyTo(_buf.AsSpan(_start + _count));
        _count += data.Length;
    }

    private void Consume(int n)
    {
        _start += n;
        _count -= n;
        if (_count == 0)
        {
            _start = 0;
        }
    }
}
