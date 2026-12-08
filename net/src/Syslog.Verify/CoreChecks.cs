using System.Globalization;
using System.Text;
using Syslog.Core;
using Syslog.Storage;

namespace Syslog.Verify;

/// <summary>
/// Checks of the parser, TCP framing, masking, record cleaning and spool format, plus the golden
/// corpus. The same cases as the Python suite, so the C# code is held to what the Python version
/// proved. No database needed; run by the self-test and by "SyslogServer.exe selftest" on the server.
/// </summary>
public static class CoreChecks
{
    public static List<CheckResult> Run(string? goldenDir = null, Action<CheckResult>? report = null)
    {
        var results = new List<CheckResult>();
        void Check(string name, bool ok, object? detail = null)
        {
            var r = new CheckResult(name, ok, detail is null ? null : Convert.ToString(detail, CultureInfo.InvariantCulture));
            results.Add(r);
            report?.Invoke(r);
        }

        var ny = Eastern();
        var now = new DateTime(2026, 12, 7, 12, 0, 0);
        SyslogRecord P(string s) => SyslogParser.Parse(Encoding.UTF8.GetBytes(s), "10.9.9.9", null, ny, now);
        SyslogRecord PB(byte[] b) => SyslogParser.Parse(b, "10.9.9.9", null, ny, now);

        // ── 1. parser ──
        var bom = Encoding.UTF8.GetBytes("<34>1 2026-12-07T10:00:00.123456789Z dc01 sshd 123 ID47 " +
                                         "[ex@32473 iut=\"3\" src=\"A\\\"B\"][x a=\"1\" a=\"2\"] ")
                               .Concat(new byte[] { 0xEF, 0xBB, 0xBF }).Concat("hello"u8.ToArray()).ToArray();
        var r = PB(bom);
        Check("RFC 5424 header fields", (r.Hostname, r.AppName, r.ProcId, r.MsgId, r.Facility, r.Severity)
              == ("dc01", "sshd", "123", "ID47", (short?)4, (short?)2));
        var sd = r.StructuredData;
        Check("RFC 5424 structured data (escapes, repeated names)",
              sd is not null && (string)sd["ex@32473"]["iut"] == "3" && (string)sd["ex@32473"]["src"] == "A\"B"
              && sd["x"]["a"] is List<string> { Count: 2 } l && l[0] == "1" && l[1] == "2");
        Check("RFC 5424 BOM removed, 9-digit fraction accepted",
              r.Message == "hello" && r.SourceTimestamp == new DateTimeOffset(2026, 12, 7, 10, 0, 0, TimeSpan.Zero).AddTicks(1234567),
              r.SourceTimestamp?.ToString("o"));

        r = P("<13>Dec  7 10:01:02 rhel01 sshd[4711]: Failed password for root");
        Check("RFC 3164", (r.Hostname, r.AppName, r.ProcId, r.Message, r.SourceTimestamp?.Hour, r.SourceTimestamp?.Offset)
              == ("rhel01", "sshd", "4711", "Failed password for root", 10, TimeSpan.FromHours(-5)));

        r = P("<30>Dec  7 10:01:02 kernel: no hostname");
        Check("RFC 3164 without hostname falls back to sender IP", (r.Hostname, r.AppName, r.Message) == ("10.9.9.9", "kernel", "no hostname"));

        r = P("<189>123: *Dec  7 10:01:02.345: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin]");
        Check("Cisco IOS", (r.AppName, r.MsgId, r.Message, r.Hostname, r.Facility)
              == ("SEC_LOGIN", "LOGIN_SUCCESS", "Login Success [user: admin]", "10.9.9.9", (short?)23));

        r = P("<189>Dec  7 2026 10:01:02 sw01 %LINK-3-UPDOWN: Interface Gi0/1, changed state to down");
        Check("Cisco with year and origin hostname", (r.Hostname, r.AppName, r.MsgId) == ("sw01", "LINK", "UPDOWN"));

        r = P("<14>Dec 07 11:32:59 WIN-DC01 MSWinEventLog\t1\tSecurity\t1234\tMon Dec 07 11:32:56 2026\t4625\t" +
              "Microsoft-Windows-Security-Auditing\tN/A\tAudit Failure\tWIN-DC01\t12544\tAn account failed\r\nline two");
        Check("Windows forwarder: event ID, host, one line",
              (r.EventId, r.Hostname, r.Message!.Contains('\n'), r.Message.EndsWith("failed line two", StringComparison.Ordinal))
              == (4625, "WIN-DC01", false, true));

        r = P("<14>Dec 07 11:00:00 10.1.1.22 MSWinEventLog\t1\tSystem\t7\tMon Dec 07 11:32:56 2026\t104\t" +
              "Service Control Manager\tN/A\tInformation\tWIN-FS01\t0\tThe System log file was cleared.");
        Check("Windows forwarder, non-Microsoft source: event ID and computer by position", (r.EventId, r.Hostname) == (104, "WIN-FS01"),
              (r.EventId, r.Hostname));
        r = P("<14>Dec 07 11:00:00 10.1.1.23 MSWinEventLog\t1\tSecurity\t9\tMon Dec 07 11:32:56 2026\t4624\t" +
              "Microsoft-Windows-Security-Auditing\tN/A\tN/A\tSuccess Audit\tWIN-APP01\tLogon\t\tAn account was logged on.");
        Check("Snare layout (with SID-type field)", (r.EventId, r.Hostname) == (4624, "WIN-APP01"), (r.EventId, r.Hostname));

        r = P("<13>2026-12-07T10:00:00-05:00 host1 app: iso stamp");
        Check("ISO stamp in RFC 3164 position", (r.Hostname, r.AppName, r.Message) == ("host1", "app", "iso stamp"));

        r = SyslogParser.Parse("<13>Dec 31 23:59:59 h t: x"u8.ToArray(), "1.1.1.1", null, ny, new DateTime(2027, 1, 1, 0, 0, 5));
        Check("December stamp arriving in January is last year", r.SourceTimestamp?.Year == 2026);

        r = SyslogParser.Parse("<13>Jul  4 12:00:00 h t: x"u8.ToArray(), "1.1.1.1", null, ny, new DateTime(2026, 7, 5, 0, 0, 0));
        Check("summer stamp gets daylight-saving offset", r.SourceTimestamp?.Offset == TimeSpan.FromHours(-4), r.SourceTimestamp);

        var raws = new[] { "plain text"u8.ToArray(), "<999>bad pri"u8.ToArray(), Array.Empty<byte>(),
                           new byte[] { 0, 0xff, 0xfe, (byte)'<', (byte)'1', (byte)'3', (byte)'>' },
                           "<13>1 - - - - - -"u8.ToArray(), "<13>1 broken"u8.ToArray(),
                           "<13>Feb 31 10:00:00 h t: impossible date"u8.ToArray(), "<13>1 2026-99-99T99:99:99Z h a - - - bad stamp"u8.ToArray() };
        Check("unparseable frames kept whole (never throw, raw kept)", raws.All(x => ReferenceEquals(SyslogParser.Parse(x, "1.2.3.4").Raw, x)));

        r = P("<13>1 2026-99-99T99:99:99Z h a - - - bad stamp");
        Check("impossible stamp: no source time, message kept", r.SourceTimestamp is null && r.Message == "bad stamp");

        // ── 2. masking ──
        var red = new Redactor(["WIN-DC01", "rhel01"]);
        var masked = red.Text("<13>Dec  7 10:01:02 rhel01 sshd[4711]: Failed password for jdoe from 192.168.4.20 port 22 ssh2");
        Check("masking: host, user, address", masked == "<13>Dec  7 10:01:02 host0001 sshd[4711]: Failed password for user0001 from 10.0.0.1 port 22 ssh2", masked);
        masked = red.Text("Account Name: jdoe Account Domain: CORP Workstation Name: LAPTOP7 Source Network Address: 10.4.4.4 CORP\\jdoe");
        Check("masking: Windows labels, same value same stand-in",
              masked == "Account Name: user0001 Account Domain: DOM01 Workstation Name: HOST0002 Source Network Address: 10.0.0.2 DOM01\\user0001", masked);
        masked = red.Text("rhel01.corp.example.com sudo[12]:   admin7 : TTY=pts/0 ; USER=root ; mac 00:1a:2b:3c:4d:5e at 10:01:02");
        Check("masking: FQDN keeps the host's stand-in, sudo user, MAC, times untouched",
              masked == "host0001.example.test sudo[12]:   user0002 : TTY=pts/0 ; USER=root ; mac 02:00:00:00:00:01 at 10:01:02", masked);
        masked = red.Text("session opened for user carol by (uid=0)");
        Check("masking: parenthesised values left alone", masked == "session opened for user user0003 by (uid=0)", masked);

        // ── 3. TCP framing ──
        static string Show(List<byte[]> f) => string.Join(" | ", f.Select(b => Encoding.UTF8.GetString(b)));
        var fs = new FrameSplitter(100);
        var o = fs.Feed("<13>one\n<13>tw"u8);
        o.AddRange(fs.Feed("o\r\n15 <13>octet\nsplit"u8));
        o.AddRange(fs.Feed("<13>after\n"u8));
        Check("newline + octet framing on one stream, split across reads", Show(o) == "<13>one | <13>two | <13>octet\nsplit | <13>after", Show(o));
        fs = new FrameSplitter(16);
        o = fs.Feed("<13>abcdefghijklmnopqrstuvwxyz\n<13>ok\n"u8);
        Check("over-long line truncated, next frame intact", Show(o) == "<13>abcdefghijkl | <13>ok" && fs.Truncated == 1, Show(o));
        fs = new FrameSplitter(16);
        o = fs.Feed("30 <13>abcdefghijklmnopqrstuvwxyz"u8);
        o.AddRange(fs.Feed("20 <13>abcdefghijklmnop"u8));
        Check("over-long octet frame truncated, next frame intact", Show(o) == "<13>abcdefghijkl | <13>abcdefghijkl" && fs.Truncated == 2, Show(o));
        fs = new FrameSplitter(100);
        o = fs.Feed("<13>no newline at close"u8);
        Check("last frame without newline kept at close", o.Count == 0 && Show(fs.Flush()) == "<13>no newline at close");
        fs = new FrameSplitter(100);
        var stream = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Range(0, 1000).Select(i => $"<13>m{i}\n")));
        var got = new List<byte[]>();
        for (var i = 0; i < stream.Length; i += 7)
        {
            got.AddRange(fs.Feed(stream.AsSpan(i, Math.Min(7, stream.Length - i))));
        }
        Check("1,000 frames delivered 7 bytes at a time", got.Count == 1000 && Encoding.UTF8.GetString(got[999]) == "<13>m999");

        // ── 4. record normalisation ──
        var n = new SyslogRecord { ReceivedAt = new DateTimeOffset(2026, 12, 7, 10, 0, 0, TimeSpan.FromHours(-5)), Raw = [1],
                                   SourceIp = "::ffff:10.1.2.3", Hostname = "a\0b", Message = "x\0y" }.Normalized();
        Check("normalise: UTC, IPv4-mapped address, NULs removed",
              n.ReceivedAt.Offset == TimeSpan.Zero && n.ReceivedAt.Hour == 15 && n.SourceIp == "10.1.2.3" && n.Hostname == "ab" && n.Message == "xy");

        // ── 5. spool files are interchangeable with the Python version ──
        const string pyLine = """{"received_at":"2026-12-07T15:00:00.123456+00:00","raw":"PDM0PjEgMjAyNi0xMi0wN1QxMDowMDowMC41WiBkYzAxIHNzaGQgNyBJRCBbZXhAMSBhPSIxIiBhPSIyIl0gaGVsbG8gw6k=","source_ip":"10.0.0.5","hostname":"dc01","source_ts":"2026-12-07T10:00:00.500000+00:00","facility":4,"severity":2,"app_name":"sshd","proc_id":"7","msg_id":"ID","event_id":null,"message":"hello \u00e9","structured_data":{"ex@1":{"a":["1","2"]}}}""";
        var fromPy = Spool.FromLine(pyLine);
        Check("spool: a line written by the Python version reads back exactly",
              fromPy.ReceivedAt == new DateTimeOffset(2026, 12, 7, 15, 0, 0, TimeSpan.Zero).AddTicks(1234560)
              && fromPy.SourceTimestamp == new DateTimeOffset(2026, 12, 7, 10, 0, 0, 500, TimeSpan.Zero)
              && fromPy.Message == "hello \u00e9" && fromPy.SourceIp == "10.0.0.5" && fromPy.EventId is null
              && Encoding.UTF8.GetString(fromPy.Raw).EndsWith("hello \u00e9", StringComparison.Ordinal)
              && fromPy.StructuredData!["ex@1"]["a"] is List<string> { Count: 2 });
        var roundTrip = Spool.FromLine(Spool.ToLine(fromPy));
        Check("spool: C# line round-trips", Spool.ToLine(roundTrip) == Spool.ToLine(fromPy));

        // ── 6. golden corpus: 4,941 real-shaped and mangled frames, expected output from the Python reference ──
        var golden = goldenDir ?? Path.Combine(AppContext.BaseDirectory, "golden");
        if (File.Exists(Path.Combine(golden, "frames.b64.txt")))
        {
            var frames = File.ReadAllLines(Path.Combine(golden, "frames.b64.txt"));
            var expected = File.ReadAllText(Path.Combine(golden, "expected.txt")).Split('\n');
            var received = new DateTimeOffset(2026, 12, 7, 17, 0, 0, TimeSpan.Zero);
            var mismatches = 0;
            string? firstMismatch = null;
            for (var i = 0; i < frames.Length; i++)
            {
                var line = ParityLine(SyslogParser.Parse(Convert.FromBase64String(frames[i]), "10.9.9.9", received, ny, now));
                if (line != expected[i])
                {
                    mismatches++;
                    firstMismatch ??= $"frame {i}: expected [{expected[i]}] got [{line}]";
                }
            }
            Check($"golden corpus: {frames.Length:N0} frames parse exactly as the reference", mismatches == 0,
                  mismatches == 0 ? null : $"{mismatches} differ; {firstMismatch}");
        }


        return results;
    }

    /// <summary>One line of parsed fields, in the format of the golden corpus's expected.txt.</summary>
    public static string ParityLine(SyslogRecord rec)
    {
        ArgumentNullException.ThrowIfNull(rec);
        var ts = rec.SourceTimestamp?.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.ffffff", CultureInfo.InvariantCulture);
        var sdKeys = rec.StructuredData is null ? "" : string.Join(",", rec.StructuredData.Keys.Order(StringComparer.Ordinal));
        return string.Join("\u001f", rec.Hostname, ts, rec.Facility, rec.Severity, rec.AppName, rec.ProcId, rec.MsgId,
                           rec.EventId, rec.Message, sdKeys).Replace("\n", "\\n", StringComparison.Ordinal);
    }

    /// <summary>US Eastern time, the zone the corpus was made in, on Windows or Linux.</summary>
    public static TimeZoneInfo Eastern()
    {
        try
        {
            return TimeZoneInfo.FindSystemTimeZoneById("America/New_York");
        }
        catch (TimeZoneNotFoundException)
        {
            return TimeZoneInfo.FindSystemTimeZoneById("Eastern Standard Time");
        }
    }
}
