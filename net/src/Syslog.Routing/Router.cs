using Microsoft.Extensions.Logging;
using Syslog.Core;

namespace Syslog.Routing;

/// <summary>
/// Evaluates incoming messages against the routing catalog and runs matching actions. The
/// collector hands every parsed record to <see cref="Submit"/>, which routes (fast, best-effort)
/// and then always forwards the record to the store callback — so routing can never drop or
/// stall storage. The catalog is reloaded when the file's SHA-256 changes, checked on each
/// <see cref="Submit"/> at most once every <see cref="_reloadEverySeconds"/> seconds.
/// </summary>
public sealed partial class Router : IDisposable
{
    private readonly RoutingSettings _settings;
    private readonly Action<SyslogRecord> _store;
    private readonly ActionRunner _runner;
    private readonly ILogger<Router> _log;
    private readonly int _reloadEverySeconds;
    private readonly FloodSuppressor _flood = new();

    private volatile RouteCatalog _catalog;
    private long _nextCheckTicks;

    /// <summary>Optional catalog source (e.g. the database). When set, it is preferred over the
    /// JSON file on start and on every reload; returning null falls back to the file.</summary>
    private readonly Func<RouteCatalog?>? _catalogProvider;

    public Router(
        RoutingSettings settings,
        Action<SyslogRecord> store,
        Syslog.Reports.EmailSettings email,
        ILoggerFactory logs,
        int reloadEverySeconds = 30,
        Func<RouteCatalog?>? catalogProvider = null)
    {
        _settings = settings;
        _store = store;
        _log = logs.CreateLogger<Router>();
        _runner = new ActionRunner(settings, email, logs.CreateLogger<ActionRunner>());
        _reloadEverySeconds = Math.Max(5, reloadEverySeconds);
        _catalogProvider = catalogProvider;
        _catalog = TryLoadFromProvider() ?? RouteCatalog.Load(Resolve(settings.CatalogFile));
        Log.RoutingEnabled(_log, _catalog.Rules.Count, _catalog.EnabledInRankOrder().Count);
    }

    private RouteCatalog? TryLoadFromProvider()
    {
        try
        {
            return _catalogProvider?.Invoke();
        }
        catch (Exception e) when (e is InvalidOperationException or System.Data.Common.DbException or IOException)
        {
            Log.CatalogReloadFailed(_log, "database catalog unavailable: " + e.Message);
            return null;
        }
    }

    /// <summary>Hands one record through routing, then to storage. Never throws.</summary>
    public void Submit(SyslogRecord rec)
    {
        try
        {
            MaybeReload();
            var catalog = _catalog;
            var ctx = new RouteRecordContext(rec);
            foreach (var rule in catalog.EnabledInRankOrder())
            {
                if (!rule.Matches(ctx))
                {
                    continue;
                }
                // Kiwi-style flood protection: once the rule has fired `count` times inside
                // `window_minutes`, suppress its actions until a window slot frees up.
                if (rule.Flood is { Count: > 0 } flood
                    && !_flood.TryAcquire(rule.Id, flood.Count, TimeSpan.FromMinutes(Math.Max(1, flood.WindowMinutes))))
                {
                    continue;
                }
                if (_runner.Run(rule.Actions, rec, rule.Id))
                {
                    break; // Stop action: later rules do not see this message
                }
            }
        }
#pragma warning disable CA1031 // routing must never stop ingestion
        catch (Exception e)
#pragma warning restore CA1031
        {
            Log.RouteError(_log, e.Message, e);
        }
        _store(rec);
    }

    private void MaybeReload()
    {
        var now = Environment.TickCount64;
        var due = Interlocked.Read(ref _nextCheckTicks);
        if (now < due)
        {
            return;
        }
        Interlocked.Exchange(ref _nextCheckTicks, now + _reloadEverySeconds * 1000);
        try
        {
            var loaded = TryLoadFromProvider() ?? RouteCatalog.Load(Resolve(_settings.CatalogFile));
            var changed = _catalogProvider is not null
                ? Fingerprint(loaded) != Fingerprint(_catalog)
                : !string.Equals(loaded.Sha256, _catalog.Sha256, StringComparison.Ordinal);
            if (changed)
            {
                _catalog = loaded;
                _flood.Reset();
                Log.CatalogReloaded(_log, loaded.Rules.Count, loaded.EnabledInRankOrder().Count,
                    loaded.Sha256.Length >= 12 ? loaded.Sha256[..12] : "db");
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            // Keep serving the previous catalog; a bad edit must not take routing down.
            Log.CatalogReloadFailed(_log, e.Message);
        }
    }

    /// <summary>A cheap content fingerprint over rule ids/versions so DB-sourced catalogs can be
    /// compared without a file hash.</summary>
    private static string Fingerprint(RouteCatalog c) =>
        string.Join('|', c.Rules.OrderBy(r => r.Id, StringComparer.Ordinal)
            .Select(r => $"{r.Id}:{r.Rank}:{r.Enabled}:{r.Name}"));

    private static string Resolve(string file) =>
        Path.IsPathRooted(file) ? file : Path.Combine(AppContext.BaseDirectory, file);

    public void Dispose()
    {
        // no background timers to stop; catalog is swapped atomically
    }

    private static partial class Log
    {
        [LoggerMessage(4201, LogLevel.Information, "Routing enabled: {Total} rules ({Enabled} active)")]
        public static partial void RoutingEnabled(ILogger log, int total, int enabled);

        [LoggerMessage(4202, LogLevel.Information, "Routing catalog reloaded: {Total} rules ({Enabled} active, sha {Sha})")]
        public static partial void CatalogReloaded(ILogger log, int total, int enabled, string sha);

        [LoggerMessage(4203, LogLevel.Warning, "Routing catalog reload failed, keeping current rules: {Error}")]
        public static partial void CatalogReloadFailed(ILogger log, string error);

        [LoggerMessage(4204, LogLevel.Warning, "Routing error (message still stored): {Error}")]
        public static partial void RouteError(ILogger log, string error, Exception exception);
    }
}
