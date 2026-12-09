using Microsoft.Extensions.Configuration;
using Syslog.Api;

// Standalone read-only API host: WitnessApi.exe
//   reads appsettings.json, binds "Api", and serves /token, /graphql, /healthz.
// In production it can also be hosted inside the collector service; this exe exists so the
// API can be run and tested on its own.

var baseDir = AppContext.BaseDirectory;
var config = new ConfigurationBuilder()
    .SetBasePath(baseDir)
    .AddJsonFile("appsettings.json", optional: false, reloadOnChange: false)
    .AddEnvironmentVariables("SYSLOG_")
    .Build();

var options = config.GetSection("Api").Get<ApiOptions>() ?? new ApiOptions();
if (!options.Enabled)
{
    Console.Error.WriteLine("Api:Enabled is false in appsettings.json — nothing to do.");
    return 0;
}
if (string.IsNullOrWhiteSpace(options.JwtSecret) || options.JwtSecret.Length < 32)
{
    Console.Error.WriteLine("Api:JwtSecret must be set to at least 32 characters when the API is enabled.");
    return 2;
}
var connectionString = options.ConnectionString;
if (string.IsNullOrWhiteSpace(connectionString))
{
    connectionString = config["Store:ConnectionString"] ?? "";
}
if (string.IsNullOrWhiteSpace(connectionString))
{
    Console.Error.WriteLine("No database connection: set Api:ConnectionString or Store:ConnectionString.");
    return 3;
}

var routesPath = string.IsNullOrWhiteSpace(options.RoutesFile)
    ? (config["Routing:CatalogFile"] ?? "routes.json")
    : options.RoutesFile;

var app = ApiHost.Build(args, options, connectionString, routesPath);
await app.RunAsync().ConfigureAwait(false);
return 0;
