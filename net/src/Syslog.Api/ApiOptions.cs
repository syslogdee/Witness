namespace Syslog.Api;

/// <summary>Bindable options for the read-only API (appsettings "Api").</summary>
public sealed class ApiOptions
{
    /// <summary>Turn the API listener on. When false, nothing is served and nothing binds.</summary>
    public bool Enabled { get; set; }

    /// <summary>Comma-separated prefixes, e.g. "http://127.0.0.1:8080" or "https://0.0.0.0:8443".</summary>
    public string Urls { get; set; } = "http://127.0.0.1:8080";

    /// <summary>HMAC secret for minting/validating bearer tokens. Must be >= 32 chars when API is on.</summary>
    public string JwtSecret { get; set; } = "";

    public string Issuer { get; set; } = "witness";
    public string Audience { get; set; } = "witness-api";

    /// <summary>Token lifetime in minutes for the /token endpoint.</summary>
    public int TokenMinutes { get; set; } = 60;

    /// <summary>Message page size cap for queries.</summary>
    public int MaxPageSize { get; set; } = 500;

    /// <summary>Database connection (reader role). When empty, taken from Store:ConnectionString.</summary>
    public string ConnectionString { get; set; } = "";

    /// <summary>Where the users file lives. Defaults beside the exe: users.json.</summary>
    public string UsersFile { get; set; } = "users.json";

    /// <summary>
    /// Allow the bootstrap secret (Api:JwtSecret) to mint an Admin token at /token. Intended for
    /// first-run and headless automation only; turn off once real users exist.
    /// </summary>
    public bool AllowBootstrapAdmin { get; set; } = true;

    /// <summary>Path to the routing catalog the API edits (empty = Routing:CatalogFile).</summary>
    public string RoutesFile { get; set; } = "";

    /// <summary>Login throttling / lockout settings.</summary>
    public LoginThrottleOptions Login { get; set; } = new();
}
