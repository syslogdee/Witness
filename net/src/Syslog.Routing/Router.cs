using Microsoft.Extensions.Logging;
using Syslog.Core;

namespace Syslog.Routing;

/// <summary>
/// Evaluates incoming messages against the routing catalog and runs matching actions. The
/// collector hands every parsed record to <see cref="Submit"/>, which routes (fast, best-effort)
/// and then always forwards the record to the store callback — so routing can never drop or
/// stall storage. The catalog is reloaded on a background timer, never on the receiving thread:
/// a database that is slow or down cannot hold up the listeners (they would drop UDP).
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
    private readonly Timer _reload;
    private int _reloading;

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
        _reload = new Timer(_ => Reload(), null, TimeSpan.FromSeconds(_reloadEverySeconds), TimeSpan.FromSeconds(_reloadEverySeconds));
    }

    /// <summary>Actions dropped (queue full) and skipped (per-rule limit) so far.</summary>
    public (long Dropped, long RateLimited) ActionCounters => _runner.Counters;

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
                var limited = rule.Flood is { Count: > 0 };
                if (limited
                    && !_flood.TryAcquire(rule.Id, rule.Flood!.Count, TimeSpan.FromMinutes(Math.Max(1, rule.Flood.WindowMinutes))))
                {
                    continue;
                }
                if (_runner.Run(rule.Actions, rec, rule.Id, ruleHasFloodLimit: limited))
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

    /// <summary>Reloads the catalog (timer thread). Overlapping runs are skipped.</summary>
    internal void Reload()
    {
        if (Interlocked.Exchange(ref _reloading, 1) == 1)
        {
            return;
        }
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
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException)
        {
            // Keep serving the previous catalog; a bad edit must not take routing down.
            Log.CatalogReloadFailed(_log, e.Message);
        }
        finally
        {
            Interlocked.Exchange(ref _reloading, 0);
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
        _reload.Dispose();
        _runner.Dispose();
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
