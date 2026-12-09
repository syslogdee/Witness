using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.EventLog;
using Serilog;
using Syslog.Service;
using Syslog.Verify;

// SyslogServer.exe                 run (as the Windows service, or in this window)
// SyslogServer.exe check           check appsettings.json and the database connection
// SyslogServer.exe selftest        parser, framing, masking and golden-corpus checks (no database)
// SyslogServer.exe verify-db "<admin connection>" ["<reader connection>"]
//                                  storage checks against a TEST database (writes test rows)
// SyslogServer.exe send-test [host] [udp|tcp|tls] [port] [count]
// SyslogServer.exe loadtest [full] drive the RUNNING service at the design targets (writes test rows);
//                                  checks first that our own service is the one receiving
// SyslogServer.exe compare [day|N]  old server versus new, per sender (yesterday, a day, or the last N days)
// SyslogServer.exe replay [days]   real messages from the old server through the new parser (read-only)
// SyslogServer.exe report daily|weekly [date]   make a report now (also re-makes one)
// SyslogServer.exe report due      make every report that is due and missing (what the service does)
// SyslogServer.exe test-email      send one test message and show each step
// SyslogServer.exe watchlist       check watchlist.json and write WATCHLIST.md beside it
// SyslogServer.exe review [sign --by "Name" [--note "text"]]   weekly packets and their sign-off (AU-6)
// SyslogServer.exe alerts [N] | alerts open | alerts test | alerts ack <id|all> --by "Name" [--note "text"]
// SyslogServer.exe console setup [--port 8443]   (as administrator) the web console: certificate, firewall, first admin
// SyslogServer.exe notifier install|uninstall   (as administrator) Witness Notifier at sign-in for every user
// SyslogServer.exe hostlogs [status | write | seal YYYY-MM-DD [to YYYY-MM-DD]]   per-host daily log files
// SyslogServer.exe upgrade         (as administrator, from the unzipped new release) the whole upgrade
// SyslogServer.exe backup setup    (as administrator) backup folders, permissions, pg_hba.conf
// SyslogServer.exe backup check|now|test-restore|list
// SyslogServer.exe health          run the health checks once and show any problem
// SyslogServer.exe install         install and start the Windows service (as administrator)
// SyslogServer.exe uninstall       stop and remove the Windows service (data is kept)
// SyslogServer.exe version

var command = args.Length > 0 ? args[0].ToLowerInvariant() : "run";
var baseDir = AppContext.BaseDirectory;
var config = new ConfigurationBuilder()
    .SetBasePath(baseDir)
    .AddJsonFile("appsettings.json", optional: false, reloadOnChange: false)
    .AddEnvironmentVariables("SYSLOG_")
    .Build();
var settings = (config.Get<Settings>() ?? new Settings()).WithDefaults();

static void Print(CheckResult c) =>
    Console.WriteLine($"[{(c.Ok ? "PASS" : "FAIL")}] {c.Name}{(c.Detail is null ? "" : "  " + c.Detail)}");

static int Summary(List<CheckResult> r)
{
    var failed = r.Where(c => !c.Ok).Select(c => c.Name).ToList();
    Console.WriteLine($"\n{r.Count - failed.Count}/{r.Count} passed" + (failed.Count > 0 ? "; FAILED: " + string.Join(", ", failed) : ""));
    return failed.Count == 0 ? 0 : 1;
}

try
{
    var result = await RunCommandAsync();
    if (result is not null)
    {
        return result.Value;
    }
}
catch (Exception e) when (e is Npgsql.NpgsqlException or Microsoft.Data.Sqlite.SqliteException or FileNotFoundException or InvalidDataException
                              or DirectoryNotFoundException or UnauthorizedAccessException or IOException or FormatException)
{
    Console.WriteLine($"{command} failed: {e.Message}");
    if (e is Npgsql.NpgsqlException)
    {
        Console.WriteLine("Is PostgreSQL running, and is Database:ConnectionString in appsettings.json right? (SyslogServer.exe check tests it.)");
    }
    return 1;
}

// null = carry on and run the service
async Task<int?> RunCommandAsync()
{
    switch (command)
    {
        case "version":
        case "--version":
            Console.WriteLine($"Witness {CollectorService.Version} (.NET {Environment.Version})");
            return 0;

        case "selftest":
            return Summary(CoreChecks.Run(null, Print));

        case "verify-db":
            if (args.Length < 2)
            {
                Console.WriteLine("Usage: SyslogServer.exe verify-db \"<admin connection string>\" [\"<reader connection string>\"]");
                Console.WriteLine("Writes test rows: use a TEST database, never one holding real logs.");
                return 2;
            }
            return Summary(await StorageChecks.RunAsync(new StorageCheckOptions
            {
                WriterConnection = settings.Database.ConnectionString,
                AdminConnection = args[1],
                ReaderConnection = args.Length > 2 ? args[2] : null,
            }, Print));

        case "check":
            return await Commands.CheckAsync(settings);

        case "send-test":
            try
            {
                return await Commands.SendTestAsync(args.Skip(1).ToArray());
            }
            catch (Exception e) when (e is System.Net.Sockets.SocketException or IOException
                                          or System.Security.Authentication.AuthenticationException or FormatException or OperationCanceledException)
            {
                Console.WriteLine($"send-test failed: {e.Message}");
                return 1;
            }

        case "loadtest":
            return await Commands.LoadTestAsync(settings, args.Length > 1 ? args[1] : "gentle");

        case "compare":
            return await Comparison.CompareAsync(settings, args.Length > 1 ? args[1] : null);

        case "replay":
            return Comparison.Replay(settings, args.Skip(1).ToArray());

        case "report":
            return await Commands.ReportAsync(settings, args.Skip(1).ToArray());

        case "test-email":
            return await Commands.TestEmailAsync(settings);

        case "watchlist":
            return Commands.WatchlistCheck(settings);

        case "console":
            if (args.Length > 1 && args[1].Equals("setup", StringComparison.OrdinalIgnoreCase))
            {
                return ConsoleSetup.Run(settings, args.Skip(2).ToArray());
            }
            Console.WriteLine("Usage: SyslogServer.exe console setup [--port 8443]");
            return 2;

        case "notifier":
            return OpsCommands.Notifier(args.Skip(1).ToArray());

        case "alerts":
            return await OpsCommands.AlertsAsync(settings, args.Skip(1).ToArray());

        case "hostlogs":
            return await OpsCommands.HostLogsAsync(settings, args.Skip(1).ToArray());

        case "review":
            return await Commands.ReviewAsync(settings, args.Skip(1).ToArray());

        case "upgrade":
            return await Upgrade.RunAsync(args.Skip(1).ToArray());

        case "backup":
            return await OpsCommands.BackupAsync(settings, args.Skip(1).ToArray());

        case "health":
            return await OpsCommands.HealthAsync(settings);

        case "install":
            return Commands.Install(settings, baseDir);

        case "uninstall":
            return Commands.Uninstall(settings);

        case "run":
            return null;

        default:
            Console.WriteLine($"Unknown command \"{args[0]}\". Commands: check, selftest, verify-db, send-test, loadtest, compare, replay, report, test-email, watchlist, backup, health, review, alerts, notifier, console, hostlogs, upgrade, install, uninstall, version");
            return 2;
    }
}

// ── run ──
Directory.CreateDirectory(settings.Log.Directory);
var fileLog = new LoggerConfiguration()
    .MinimumLevel.Information()
    .WriteTo.File(Path.Combine(settings.Log.Directory, "service-.log"),
                  rollingInterval: RollingInterval.Day,
                  retainedFileCountLimit: Math.Max(1, settings.Log.RetainDays),
                  formatProvider: System.Globalization.CultureInfo.InvariantCulture,
                  outputTemplate: "{Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} {Level:u3} {SourceContext}: {Message:lj}{NewLine}{Exception}")
    .CreateLogger();

var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = [], ContentRootPath = baseDir });
builder.Services.AddWindowsService(o => o.ServiceName = Commands.ServiceName);
builder.Services.Configure<HostOptions>(o => o.ShutdownTimeout = TimeSpan.FromSeconds(60));
if (OperatingSystem.IsWindows())
{
    builder.Services.Configure<EventLogSettings>(Commands.ConfigureEventLog);
}
builder.Logging.AddSerilog(fileLog, dispose: true);
builder.Logging.AddFilter("Microsoft", LogLevel.Warning);
builder.Services.AddSingleton(settings);
builder.Services.AddHostedService<CollectorService>();
builder.Services.AddHostedService<ReportScheduler>();
builder.Services.AddHostedService<BackupScheduler>();
builder.Services.AddHostedService<HealthService>();
builder.Services.AddHostedService<HostLogService>();
builder.Services.AddHostedService<AlertService>();
builder.Services.AddHostedService<ApiService>();
await builder.Build().RunAsync();
return Environment.ExitCode;
