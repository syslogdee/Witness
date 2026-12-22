using HotChocolate;
using HotChocolate.AspNetCore;
using HotChocolate.Authorization;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;

namespace Syslog.Api;

/// <summary>Builds the API host (GraphQL + token endpoint). Kept separate from Program so the
/// Windows service can host it in-process and so it can be integration-tested.</summary>
public static class ApiHost
{
    /// <summary>
    /// The listening addresses, checked: plain http only on this machine (unless AllowInsecureHttp),
    /// and https only with a certificate. Throws with a plain-words reason otherwise.
    /// </summary>
    public static string[] CheckUrls(ApiOptions options, bool haveCertificate)
    {
        ArgumentNullException.ThrowIfNull(options);
        var urls = options.Urls.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var u in urls)
        {
            if (!Uri.TryCreate(u.Replace("://*", "://0.0.0.0", StringComparison.Ordinal).Replace("://+", "://0.0.0.0", StringComparison.Ordinal), UriKind.Absolute, out var uri))
            {
                throw new InvalidOperationException($"Api:Urls: \"{u}\" is not an address");
            }
            var local = uri.IsLoopback || uri.Host is "localhost";
            if (uri.Scheme == Uri.UriSchemeHttp && !local && !options.AllowInsecureHttp)
            {
                throw new InvalidOperationException($"Api:Urls: {u} would send passwords and tokens unencrypted over the network. Use https (SyslogServer.exe console setup does it), or http only on 127.0.0.1.");
            }
            if (uri.Scheme == Uri.UriSchemeHttps && !haveCertificate)
            {
                throw new InvalidOperationException($"Api:Urls: {u} needs a certificate: set Api:CertificateThumbprint or Api:CertificatePfx (SyslogServer.exe console setup does it).");
            }
        }
        return urls;
    }

    public static WebApplication Build(string[] args, ApiOptions options, string connectionString, string routesPath,
                                       string? dataDirectory = null, System.Security.Cryptography.X509Certificates.X509Certificate2? certificate = null,
                                       ApiContext? context = null)
    {
        var dataDir = dataDirectory ?? AppContext.BaseDirectory;
        var ctx = context ?? ApiContext.Default(dataDir);
        string InData(string file) => System.IO.Path.IsPathRooted(file) ? file : System.IO.Path.Combine(dataDir, file);
        var builder = WebApplication.CreateBuilder(args);
        builder.WebHost.UseUrls(CheckUrls(options, certificate is not null));
        if (certificate is not null)
        {
            builder.WebHost.ConfigureKestrel(k => k.ConfigureHttpsDefaults(h => h.ServerCertificate = certificate));
        }

        var tokens = new TokenService(options, TokenService.LoadOrCreateKey(options, InData(options.SigningKeyFile)));
        var users = new UserStore(InData(options.UsersFile));
        var throttle = new LoginThrottle(options.Login, dataDir);
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(ctx);
        builder.Services.AddSingleton(new ApiConnection(connectionString));
        builder.Services.AddSingleton(new ConsoleStore(System.IO.Path.Combine(dataDir, "console-state.json")));
        builder.Services.AddSingleton(tokens);
        builder.Services.AddSingleton(users);
        builder.Services.AddSingleton(throttle);
        var reader = new MessageReader(connectionString);
        builder.Services.AddSingleton(reader);
        builder.Services.AddSingleton<IMessageReader>(reader);
        builder.Services.AddSingleton(new PgRouteStore(connectionString));
        builder.Services.AddSingleton<ISystemEventReader>(new SystemEventReader(connectionString));
        builder.Services.AddSingleton(new SystemEventWriter(connectionString));
        builder.Services.AddHttpContextAccessor();

        builder.Services
            .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
            .AddJwtBearer(o =>
            {
                o.TokenValidationParameters = tokens.ValidationParameters();
                o.RequireHttpsMetadata = false; // behind TLS at the edge in production
                o.Events = new Microsoft.AspNetCore.Authentication.JwtBearer.JwtBearerEvents
                {
                    // Browsers cannot set an Authorization header on a WebSocket upgrade, so accept
                    // the bearer token from the query string for the GraphQL WS endpoint only.
                    OnMessageReceived = ctx =>
                    {
                        var token = ctx.Request.Query["access_token"].ToString();
                        if (!string.IsNullOrEmpty(token) &&
                            ctx.HttpContext.Request.Path.StartsWithSegments("/graphql"))
                        {
                            ctx.Token = token;
                        }
                        return Task.CompletedTask;
                    },
                };
            });
        builder.Services.AddAuthorization(o =>
        {
            foreach (var scope in Scopes.All)
            {
                o.AddPolicy(scope, p => p.RequireAuthenticatedUser()
                    .RequireClaim(TokenService.ScopeClaim, scope));
            }
        });

        // HotChocolate 15 auth needs both: the schema directive type and the request-builder handler.
        builder.Services
            .AddGraphQLServer()
            .AddQueryType<Query>()
            .AddTypeExtension<ConsoleQueries>()
            .AddTypeExtension<ConsoleQueries2>()
            .AddTypeExtension<ConsoleQueries3>()
            .AddTypeExtension<CoverageQueries>()
            .AddTypeExtension<SiteQueries>()
            .AddMutationType<Mutation>()
            .AddTypeExtension<ConsoleMutations>()
            .AddTypeExtension<ConsoleMutations2>()
            .AddTypeExtension<ConsoleMutations3>()
            .AddTypeExtension<SiteMutations>()
            .AddSubscriptionType<Subscription>()
            .AddInMemorySubscriptions()
            .ModifyRequestOptions(o =>
            {
                o.IncludeExceptionDetails = builder.Environment.IsDevelopment();
                o.ExecutionTimeout = options.ExecutionTimeout;
            })
            .AddAuthorizationCore()
            .AddAuthorizationHandler<DefaultAuthorizationHandler>();

        var pollMs = int.TryParse(builder.Configuration["Subscription:PollMilliseconds"], out var pm) ? pm : 750;
        builder.Services.AddSingleton(new MessagePollerOptions { PollMilliseconds = pollMs });
        builder.Services.AddHostedService<MessagePoller>();

        var app = builder.Build();
        app.Use(async (ctx, next) =>
        {
            var h = ctx.Response.Headers;
            h["X-Content-Type-Options"] = "nosniff";
            h["X-Frame-Options"] = "DENY";
            h["Referrer-Policy"] = "no-referrer";
            h["Content-Security-Policy"] = "default-src 'self'; connect-src 'self' ws: wss:; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'";
            if (ctx.Request.IsHttps)
            {
                h["Strict-Transport-Security"] = "max-age=31536000";
            }
            await next(ctx).ConfigureAwait(false);
        });
        app.UseWebSockets();
        app.UseAuthentication();
        app.UseAuthorization();

        MapTokenEndpoint(app, options, tokens, users, throttle, app.Services.GetRequiredService<SystemEventWriter>());
        MapRefreshEndpoint(app, options, tokens, users, app.Services.GetRequiredService<SystemEventWriter>());

        app.MapGraphQL("/graphql").RequireAuthorization();
        ReportFiles.Map(app, ctx);
        app.MapGet("/healthz", () => Results.Ok(new { status = "ok", utc = DateTimeOffset.UtcNow }));

        // The web console: the built pages, and index.html for every other path (its own routing).
        var console = System.IO.Path.IsPathRooted(options.ConsoleDirectory) ? options.ConsoleDirectory
            : System.IO.Path.Combine(AppContext.BaseDirectory, options.ConsoleDirectory);
        if (System.IO.File.Exists(System.IO.Path.Combine(console, "index.html")))
        {
            var files = new Microsoft.Extensions.FileProviders.PhysicalFileProvider(console);
            app.UseDefaultFiles(new DefaultFilesOptions { FileProvider = files });
            app.UseStaticFiles(new StaticFileOptions { FileProvider = files });
            app.MapFallbackToFile("index.html", new StaticFileOptions { FileProvider = files });
        }

        return app;
    }

    private static void MapTokenEndpoint(WebApplication app, ApiOptions options, TokenService tokens, UserStore users, LoginThrottle throttle, SystemEventWriter sys)
    {
        // POST /token { "username": "...", "password": "..." }  -> bearer with that user's scopes
        // POST /token { "secret": "<Api:BootstrapSecret>" }       -> bootstrap Admin (only if enabled, 16+ characters, and no Admin exists yet)
        // Returning the bearer here keeps the password/secret out of the browser's long-term state.
        app.MapPost("/token", async (HttpContext ctx) =>
        {
            using var reader = new StreamReader(ctx.Request.Body);
            var body = await reader.ReadToEndAsync(ctx.RequestAborted).ConfigureAwait(false);
            string? username = null, password = null, secret = null;
            try
            {
                using var doc = System.Text.Json.JsonDocument.Parse(body);
                if (doc.RootElement.TryGetProperty("username", out var u)) username = u.GetString();
                if (doc.RootElement.TryGetProperty("password", out var p)) password = p.GetString();
                if (doc.RootElement.TryGetProperty("secret", out var s)) secret = s.GetString();
            }
            catch (System.Text.Json.JsonException)
            {
                return Results.BadRequest(new { error = "invalid json" });
            }

            // Bootstrap secret path: also throttled (per-IP) but not tied to a username.
            var ip = ctx.Connection.RemoteIpAddress?.ToString();
            if (!string.IsNullOrEmpty(secret))
            {
                var (ok, retry, reason) = throttle.Check("bootstrap", ip);
                if (!ok)
                {
                    return TooMany(ctx, retry, reason);
                }
                var bootstrapOpen = options.AllowBootstrapAdmin && options.BootstrapSecret.Length >= 16
                                    && !users.Users.Any(u => u.Enabled && u.Role == UserRole.Admin);
                if (bootstrapOpen && CryptoEquals(secret, options.BootstrapSecret))
                {
                    throttle.Reset("bootstrap");
                    var adminToken = tokens.Issue("bootstrap", UserRole.Admin, Scopes.For(UserRole.Admin));
                    return Results.Ok(TokenResponse(adminToken, options));
                }
                throttle.RecordFailure("bootstrap", ip);
                sys.Write("auth", "bootstrap_failed", "bootstrap", 3, null, new { ip });
                return Results.Unauthorized();
            }

            // Password path: throttled per username AND per IP.
            if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password))
            {
                return Results.BadRequest(new { error = "username and password are required" });
            }
            var check = throttle.Check(username, ip);
            if (!check.Allowed)
            {
                sys.Write("auth", "locked_out", username, 4, username, new { ip, retry = check.RetryAfterSeconds });
                return TooMany(ctx, check.RetryAfterSeconds, check.Reason);
            }
            if (users.Verify(username, password, out var role))
            {
                throttle.Reset(username);
                sys.Write("auth", "login", username, 6, username, new { ip, role = role.ToString() });
                var token = tokens.Issue(username, role, Scopes.For(role));
                return Results.Ok(TokenResponse(token, options));
            }
            throttle.RecordFailure(username, ip);
            sys.Write("auth", "login_failed", username, 4, username, new { ip });
            return Results.Unauthorized();
        });
    }

    private static void MapRefreshEndpoint(WebApplication app, ApiOptions options, TokenService tokens, UserStore users, SystemEventWriter sys)
    {
        // POST /token/refresh (with a valid bearer) -> a new bearer, if the account is still enabled and the session is
        // younger than Api:SessionHours. The role is read again, so a changed role applies at the next refresh.
        app.MapPost("/token/refresh", (HttpContext ctx) =>
        {
            var sub = ctx.User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value ?? ctx.User.FindFirst("sub")?.Value;
            var auth = ctx.User.FindFirst(TokenService.AuthTimeClaim)?.Value;
            if (sub is null or "bootstrap" || !long.TryParse(auth, System.Globalization.CultureInfo.InvariantCulture, out var authUnix))
            {
                return Results.Unauthorized();
            }
            var authTime = DateTimeOffset.FromUnixTimeSeconds(authUnix);
            if (DateTimeOffset.UtcNow - authTime > TimeSpan.FromHours(Math.Max(1, options.SessionHours)))
            {
                return Results.Json(new { error = "session too old: sign in again" }, statusCode: StatusCodes.Status401Unauthorized);
            }
            var user = users.Find(sub);
            if (user is null || !user.Enabled)
            {
                sys.Write("auth", "refresh_refused", sub, 4, sub, null);
                return Results.Unauthorized();
            }
            return Results.Ok(TokenResponse(tokens.Issue(user.Username, user.Role, Scopes.For(user.Role), authTime), options));
        }).RequireAuthorization();
    }

    private static IResult TooMany(HttpContext ctx, int retrySeconds, string? reason)
    {
        ctx.Response.Headers.RetryAfter = Math.Max(1, retrySeconds).ToString(System.Globalization.CultureInfo.InvariantCulture);
        return Results.Json(
            new { error = reason ?? "too many attempts", retry_after = Math.Max(1, retrySeconds) },
            statusCode: StatusCodes.Status429TooManyRequests);
    }

    private static object TokenResponse(string token, ApiOptions options) => new
    {
        access_token = token,
        token_type = "Bearer",
        expires_in = options.TokenMinutes * 60,
    };

    private static bool CryptoEquals(string a, string b)
    {
        var ab = System.Text.Encoding.UTF8.GetBytes(a);
        var bb = System.Text.Encoding.UTF8.GetBytes(b);
        return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(ab, bb);
    }
}
