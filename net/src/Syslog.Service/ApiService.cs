using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Syslog.Api;

namespace Syslog.Service;

/// <summary>
/// Hosts the web console and its API inside the Witness service when Api:Enabled is true. Its
/// files (users, signing key, login state) live in the data folder, which the service can write.
/// A setting problem (no certificate, plain http on the network) is logged, and the console
/// stays off; collection is never affected.
/// </summary>
public sealed partial class ApiService(Settings settings, ILogger<ApiService> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var o = settings.Api;
        if (!o.Enabled)
        {
            return;
        }
        WebApplication app;
        try
        {
            var cs = string.IsNullOrWhiteSpace(o.ConnectionString) ? settings.Database.ConnectionString : o.ConnectionString;
            var routes = string.IsNullOrWhiteSpace(o.RoutesFile) ? settings.Routing.CatalogFile : o.RoutesFile;
            var cert = Certificate(o, settings.DataDirectory);
            var ctx = new ApiContext(settings.DataDirectory, settings.HealthFile, settings.Reports.Directory, settings.Compare.Directory, Environment.MachineName)
            {
                HealthMaxAgeSeconds = Math.Max(180, 3 * Math.Max(15, settings.Health.CheckSeconds)),
                WatchlistFile = ReportScheduler.Jobs(settings, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance).WatchlistPath,
                Hosts = settings.Hosts,
                Reports = settings.Reports,
                Email = settings.Email,
                SiteSettingsPath = settings.SiteSettingsFile,
                WatchlistSiteFile = settings.WatchlistSiteFile,
                RoutingEnabled = settings.Routing.Enabled,
                SettingsJson = () => System.Text.Json.JsonSerializer.Serialize(settings),
                Certificate = cert,
                PerformanceLogger = log,
            };
            app = ApiHost.Build([], o, cs, routes, settings.DataDirectory, cert, ctx);
            await app.StartAsync(stoppingToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is InvalidOperationException or System.Security.Cryptography.CryptographicException or IOException
                                      or System.Net.Sockets.SocketException or UnauthorizedAccessException)
        {
            Log.Failed(log, e.Message);
            return;
        }
        Log.Started(log, o.Urls);
        try
        {
            await Task.Delay(Timeout.Infinite, stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // stopping
        }
        await app.StopAsync(CancellationToken.None).ConfigureAwait(false);
        await app.DisposeAsync().ConfigureAwait(false);
    }

    /// <summary>The https certificate: by thumbprint from LocalMachine\My, or a .pfx (relative = the data folder). Null when none is set.</summary>
    public static X509Certificate2? Certificate(ApiOptions o, string dataDirectory)
    {
        ArgumentNullException.ThrowIfNull(o);
        if (!string.IsNullOrWhiteSpace(o.CertificateThumbprint))
        {
            return Syslog.Collector.Listeners.LoadCertificate(o.CertificateThumbprint, null, null, null, null);
        }
        if (!string.IsNullOrWhiteSpace(o.CertificatePfx))
        {
            var pfx = Path.IsPathRooted(o.CertificatePfx) ? o.CertificatePfx : Path.Combine(dataDirectory, o.CertificatePfx);
            // UserKeySet: the service account keeps the key in its own profile; it needs no
            // rights on the machine key store.
            return X509CertificateLoader.LoadPkcs12FromFile(pfx, o.CertificatePfxPassword, X509KeyStorageFlags.UserKeySet);
        }
        return null;
    }

    private static partial class Log
    {
        [LoggerMessage(6501, LogLevel.Information, "Web console listening on {Urls}")]
        public static partial void Started(ILogger log, string urls);

        [LoggerMessage(6502, LogLevel.Error, "Web console NOT started: {Error}")]
        public static partial void Failed(ILogger log, string error);
    }
}
