using System.Diagnostics;
using System.Reflection;
using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Syslog.Collector;
using Syslog.Storage;

namespace Syslog.Service;

/// <summary>
/// The running service: store first, then listeners; on stop, listeners first (no new
/// messages), then the store writes or spools everything still queued. Writes a status file
/// every few seconds and a summary line to the log every minute.
/// </summary>
public sealed partial class CollectorService : BackgroundService
{
    private static readonly JsonSerializerOptions StatusJson = new() { WriteIndented = true };

    private readonly Settings _s;
    private readonly ILoggerFactory _logs;
    private readonly ILogger _log;
    private readonly IHostApplicationLifetime _life;
    private readonly Stopwatch _uptime = Stopwatch.StartNew();
    private PgStore? _store;
    private Listeners? _listeners;
    private Syslog.Routing.Router? _router;
    private Syslog.Collector.TrapListener? _traps;

    public CollectorService(Settings settings, ILoggerFactory logs, IHostApplicationLifetime life)
    {
        _s = settings;
        _logs = logs;
        _log = logs.CreateLogger<CollectorService>();
        _life = life;
    }

    public static string Version =>
        typeof(CollectorService).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? "unknown";

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await RunAsync(stoppingToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // report any startup failure in plain words, then stop with an error code
        catch (Exception e) when (e is not OperationCanceledException)
#pragma warning restore CA1031
        {
            Log.Failed(_log, e.Message, e);
            Environment.ExitCode = 1;
            _life.StopApplication();
        }
    }

    private async Task RunAsync(CancellationToken stoppingToken)
    {
        var problems = _s.Validate();
        if (problems.Count > 0)
        {
            foreach (var p in problems)
            {
                Log.SettingProblem(_log, p);
            }
            Environment.ExitCode = 2;
            _life.StopApplication();
            return;
        }

        _store = new PgStore(_s.ToStoreOptions(), _logs.CreateLogger<PgStore>());
        _store.Start();
        Action<Syslog.Core.SyslogRecord> submit = _store.Submit;
        if (_s.Routing.Enabled)
        {
            // Route first (best-effort, never throwing), then always store.
            var dbCatalog = new Syslog.Storage.PgRoutingCatalog(_s.Database.ConnectionString);
            _router = new Syslog.Routing.Router(_s.Routing, _store.Submit, _s.Email, _logs,
                catalogProvider: dbCatalog.Load);
            submit = _router.Submit;
        }
        _listeners = new Listeners(submit, _s.ToListenOptions(), _logs.CreateLogger<Listeners>());
        var opened = 0;
        if (_s.Udp.Enabled)
        {
            opened += _listeners.StartUdp(_s.Udp.Port, _s.Udp.ReceiveBufferMB * 1024 * 1024, _s.Udp.Receivers);
        }
        if (_s.Tcp.Enabled)
        {
            foreach (var port in _s.Tcp.Ports)
            {
                opened += _listeners.StartStream(port);
            }
        }
        if (_s.Tls.Enabled)
        {
            var t = _s.Tls;
            var cert = Listeners.LoadCertificate(t.CertificateThumbprint, t.PfxFile, t.PfxPassword, t.PemCertificateFile, t.PemKeyFile);
            Log.Certificate(_log, cert.Subject, cert.NotAfter);
            opened += _listeners.StartStream(t.Port, cert, t.RequireClientCertificate);
        }
        if (_s.Snmp.Enabled)
        {
            _traps = new Syslog.Collector.TrapListener(submit, _s.Snmp.ToTrapOptions(), _logs.CreateLogger<Syslog.Collector.TrapListener>());
            opened += _traps.Start(_s.Listen.Hosts);
        }
        if (opened == 0)
        {
            Log.NoListener(_log);
            Environment.ExitCode = 3;
            _life.StopApplication();
            return;
        }
        Log.Running(_log, Version, opened);

        var interval = TimeSpan.FromSeconds(Math.Max(1, _s.Status.IntervalSeconds));
        var lastSummary = Stopwatch.StartNew();
        using var timer = new PeriodicTimer(interval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                WriteStatus();
                if (lastSummary.Elapsed >= TimeSpan.FromMinutes(1))
                {
                    lastSummary.Restart();
                    var st = _store.Stats();
                    var received = _listeners.Stats().Values.Sum(c => c.GetValueOrDefault("received"));
                    Log.Summary(_log, received, (long)st["written"]!, (int)st["queue_depth"]!, (int)st["spool_files"]!,
                                (bool)st["db_up"]! ? "up" : "DOWN");
                }
            }
        }
        catch (OperationCanceledException)
        {
            // stopping
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        if (_listeners is not null)
        {
            Log.Stopping(_log, "closing listeners");
            await _listeners.DisposeAsync().ConfigureAwait(false);
        }
        _router?.Dispose();
        if (_traps is not null)
        {
            await _traps.DisposeAsync().ConfigureAwait(false);
        }
        if (_store is not null)
        {
            Log.Stopping(_log, "writing what is still queued");
            await _store.StopAsync(TimeSpan.FromSeconds(50)).ConfigureAwait(false);
            WriteStatus();
            await _store.DisposeAsync().ConfigureAwait(false);
        }
        Log.Stopped(_log);
    }

    private void WriteStatus()
    {
        if (string.IsNullOrWhiteSpace(_s.Status.File) || _store is null || _listeners is null)
        {
            return;
        }
        var status = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["version"] = Version,
            ["time"] = DateTimeOffset.UtcNow.ToString("o", System.Globalization.CultureInfo.InvariantCulture),
            ["uptime_s"] = (long)_uptime.Elapsed.TotalSeconds,
            ["listeners"] = _listeners.Stats(),
            ["store"] = _store.Stats(),
        };
        var tmp = _s.Status.File + ".tmp";
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_s.Status.File))!);
            File.WriteAllText(tmp, JsonSerializer.Serialize(status, StatusJson));
            File.Move(tmp, _s.Status.File, overwrite: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Log.StatusFailed(_log, e.Message);
        }
    }

    private static partial class Log
    {
        [LoggerMessage(3001, LogLevel.Critical, "Setting problem: {Problem}")]
        public static partial void SettingProblem(ILogger log, string problem);

        [LoggerMessage(3002, LogLevel.Critical, "No listener could start; stopping")]
        public static partial void NoListener(ILogger log);

        [LoggerMessage(3003, LogLevel.Information, "Witness {Version} running; {Sockets} sockets open")]
        public static partial void Running(ILogger log, string version, int sockets);

        [LoggerMessage(3004, LogLevel.Information, "Received {Received}, written {Written}, queue {Queue}, spool files {Spool}, database {Db}")]
        public static partial void Summary(ILogger log, long received, long written, int queue, int spool, string db);

        [LoggerMessage(3005, LogLevel.Information, "Stopping: {Step}")]
        public static partial void Stopping(ILogger log, string step);

        [LoggerMessage(3006, LogLevel.Information, "Stopped")]
        public static partial void Stopped(ILogger log);

        [LoggerMessage(3007, LogLevel.Warning, "Cannot write the status file: {Error}")]
        public static partial void StatusFailed(ILogger log, string error);

        [LoggerMessage(3009, LogLevel.Critical, "Could not start: {Error}")]
        public static partial void Failed(ILogger log, string error, Exception exception);

        [LoggerMessage(3008, LogLevel.Information, "TLS certificate {Subject}, valid until {NotAfter}")]
        public static partial void Certificate(ILogger log, string subject, DateTime notAfter);
    }
}
