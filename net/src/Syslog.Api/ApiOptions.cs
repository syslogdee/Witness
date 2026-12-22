namespace Syslog.Api;

/// <summary>Bindable options for the read-only API (appsettings "Api").</summary>
public sealed class ApiOptions
{
    /// <summary>Turn the API listener on. When false, nothing is served and nothing binds.</summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// Comma-separated prefixes, e.g. "http://127.0.0.1:8080" or "https://0.0.0.0:8443". Plain
    /// http is refused on anything but this machine (127.0.0.1, localhost, ::1): passwords and
    /// tokens would cross the network unencrypted. https needs a certificate (below).
    /// </summary>
    public string Urls { get; set; } = "http://127.0.0.1:8080";

    /// <summary>Only for a test bench: allow plain http on a network address.</summary>
    public bool AllowInsecureHttp { get; set; }

    /// <summary>The certificate for https: a thumbprint in the machine store (LocalMachine\My) ...</summary>
    public string CertificateThumbprint { get; set; } = "";

    /// <summary>... or a .pfx file and its password (console setup makes one if none is given).</summary>
    public string CertificatePfx { get; set; } = "";

    public string CertificatePfxPassword { get; set; } = "";

    /// <summary>
    /// Optional fixed key for signing tokens (at least 32 characters). Leave empty: a random key
    /// is generated on first start and kept in SigningKeyFile. It is never the bootstrap secret.
    /// </summary>
    public string JwtSecret { get; set; } = "";

    /// <summary>Where the generated signing key is kept (relative = the data folder).</summary>
    public string SigningKeyFile { get; set; } = "api-signing.key";

    /// <summary>
    /// A one-time secret that may mint an Admin token at /token, for automation or a first run
    /// without console setup. Used only when AllowBootstrapAdmin is true, it is at least 16
    /// characters, and no enabled Admin account exists yet.
    /// </summary>
    public string BootstrapSecret { get; set; } = "";

    /// <summary>The built web console (index.html and assets), relative = the program folder.</summary>
    public string ConsoleDirectory { get; set; } = "console";

    public string Issuer { get; set; } = "witness";
    public string Audience { get; set; } = "witness-api";

    /// <summary>Token lifetime in minutes for the /token endpoint.</summary>
    public int TokenMinutes { get; set; } = 60;

    /// <summary>A console session can be extended ("stay signed in") up to this many hours after the password was given.</summary>
    public int SessionHours { get; set; } = 12;

    /// <summary>Overall GraphQL execution budget, in seconds. Individual SQL commands keep their own limits.</summary>
    public int ExecutionTimeoutSeconds { get; set; } = 300;

    internal TimeSpan ExecutionTimeout => TimeSpan.FromSeconds(Math.Clamp(ExecutionTimeoutSeconds, 30, 600));

    /// <summary>Message page size cap for queries.</summary>
    public int MaxPageSize { get; set; } = 500;

    /// <summary>Database connection. When empty, the service's Database:ConnectionString.</summary>
    public string ConnectionString { get; set; } = "";

    /// <summary>Where the users file lives (relative = the data folder, which the service can write).</summary>
    public string UsersFile { get; set; } = "users.json";

    /// <summary>Allow BootstrapSecret (see above). Off by default; never works once an Admin exists.</summary>
    public bool AllowBootstrapAdmin { get; set; }

    /// <summary>Path to the routing catalog the API edits (empty = Routing:CatalogFile).</summary>
    public string RoutesFile { get; set; } = "";

    /// <summary>Login throttling / lockout settings.</summary>
    public LoginThrottleOptions Login { get; set; } = new();
}
