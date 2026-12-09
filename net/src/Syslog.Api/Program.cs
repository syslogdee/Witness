using Microsoft.Extensions.Configuration;
using Syslog.Api;

// Standalone API host, for development: reads appsettings.json, binds "Api", and serves /token,
// /graphql, /healthz and the console. In production the Witness service hosts the same thing.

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
var connectionString = options.ConnectionString;
if (string.IsNullOrWhiteSpace(connectionString))
{
    connectionString = config["Database:ConnectionString"] ?? "";
}
if (string.IsNullOrWhiteSpace(connectionString))
{
    Console.Error.WriteLine("No database connection: set Api:ConnectionString or Database:ConnectionString.");
    return 3;
}

var routesPath = string.IsNullOrWhiteSpace(options.RoutesFile)
    ? (config["Routing:CatalogFile"] ?? "routes.json")
    : options.RoutesFile;

var app = ApiHost.Build(args, options, connectionString, routesPath);
await app.RunAsync().ConfigureAwait(false);
return 0;
