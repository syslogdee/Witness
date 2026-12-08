using System.Text;
using Syslog.Core;
using Syslog.Verify;

// Developer harness: core checks (default), storage checks against PostgreSQL (--db),
// and parser output for comparing with the Python reference (--parity).

if (args.Length >= 3 && args[0] == "--db")
{
    // --db <writer> <admin> [reader] [--restart "<stop cmd>" "<start cmd>"]
    static Func<Task> Shell(string cmd) => async () =>
    {
        using var p = System.Diagnostics.Process.Start("/bin/sh", ["-c", cmd])!;
        await p.WaitForExitAsync();
    };
    var ri = Array.IndexOf(args, "--restart");
    var opts = new Syslog.Verify.StorageCheckOptions
    {
        WriterConnection = args[1],
        AdminConnection = args[2],
        ReaderConnection = args.Length > 3 && args[3] != "--restart" ? args[3] : null,
        StopDatabase = ri > 0 ? Shell(args[ri + 1]) : null,
        StartDatabase = ri > 0 ? Shell(args[ri + 2]) : null,
    };
    var res = await Syslog.Verify.StorageChecks.RunAsync(opts, c =>
        Console.WriteLine($"[{(c.Ok ? "PASS" : "FAIL")}] {c.Name}{(c.Detail is null ? "" : "  " + c.Detail)}"));
    Console.WriteLine($"\n{res.Count(c => c.Ok)}/{res.Count} passed");
    return res.All(c => c.Ok) ? 0 : 1;
}

if (args.Length >= 4 && args[0] == "--analyze")
{
    // --analyze <connection> <watchlist.json> <from yyyy-MM-dd> [days]
    var wl = Syslog.Reports.Watchlist.Load(args[2]);
    var fromLocal = DateTime.ParseExact(args[3], "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
    var days = args.Length > 4 ? int.Parse(args[4], System.Globalization.CultureInfo.InvariantCulture) : 7;
    var from = new DateTimeOffset(fromLocal, TimeZoneInfo.Local.GetUtcOffset(fromLocal));
    var toLocal = fromLocal.AddDays(days);
    var to = new DateTimeOffset(toLocal, TimeZoneInfo.Local.GetUtcOffset(toLocal));
    var an = await new Syslog.Reports.Analyzer(args[1], wl).RunAsync(from, to, baseline: true, integrity: false, CancellationToken.None);
    Console.WriteLine($"{an.Messages} messages in {an.Took.TotalSeconds:N1}s; {an.AllFindings.Count()} findings");
    foreach (var f in an.AllFindings)
    {
        Console.WriteLine($"[{f.Rule.Severity,-6}] {f.Rule.Id,-30} {f.Kind,-11} {f.Host,-10} user={f.User ?? "-",-10} ip={f.Ip ?? "-",-13} n={f.Count,-4} {TimeZoneInfo.ConvertTime(f.First, TimeZoneInfo.Local):ddd HH:mm}  {f.Detail}");
    }
    foreach (var r in an.Rules.Values.Where(r => r.BaselineNote is not null).Take(1))
    {
        Console.WriteLine("baseline: " + r.BaselineNote);
    }
    foreach (var s in an.Senders.Values.OrderBy(s => s.Host))
    {
        Console.WriteLine($"  sender {s.Host,-10} {s.Ip,-12} total={s.Total,6} longest gap={s.LongestGap.TotalHours}h active={s.ActiveShare:P0}");
    }
    return 0;
}

if (args.Length == 2 && args[0] == "--parity")
{
    // One base64 frame per line in; one line of parsed fields out, for comparing with the Python parser.
    var zone = CoreChecks.Eastern();
    var fixedNow = new DateTime(2026, 12, 7, 12, 0, 0);
    var received = new DateTimeOffset(2026, 12, 7, 17, 0, 0, TimeSpan.Zero);
    foreach (var line in File.ReadLines(args[1]))
    {
        Console.WriteLine(CoreChecks.ParityLine(SyslogParser.Parse(Convert.FromBase64String(line), "10.9.9.9", received, zone, fixedNow)));
    }
    return 0;
}

var core = CoreChecks.Run(null, c => Console.WriteLine($"[{(c.Ok ? "PASS" : "FAIL")}] {c.Name}{(c.Detail is null ? "" : "  " + c.Detail)}"));
var failed = core.Where(c => !c.Ok).Select(c => c.Name).ToList();
Console.WriteLine($"\n{core.Count - failed.Count}/{core.Count} passed" + (failed.Count > 0 ? "; FAILED: " + string.Join(", ", failed) : ""));
return failed.Count == 0 ? 0 : 1;
