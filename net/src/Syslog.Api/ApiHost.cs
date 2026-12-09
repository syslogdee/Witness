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
    public static WebApplication Build(string[] args, ApiOptions options, string connectionString, string routesPath)
    {
        var builder = WebApplication.CreateBuilder(args);
        builder.WebHost.UseUrls(options.Urls.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

        var tokens = new TokenService(options);
        var users = new UserStore(ResolvePath(options.UsersFile));
        var throttle = new LoginThrottle(options.Login, AppContext.BaseDirectory);
        builder.Services.AddSingleton(options);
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
            foreach (var scope in new[] { Scopes.MessagesRead, Scopes.RulesRead, Scopes.RulesWrite, Scopes.UsersRead, Scopes.UsersWrite })
            {
                o.AddPolicy(scope, p => p.RequireAuthenticatedUser()
                    .RequireClaim(TokenService.ScopeClaim, scope));
            }
        });

        // HotChocolate 15 auth needs both: the schema directive type and the request-builder handler.
        builder.Services
            .AddGraphQLServer()
            .AddQueryType<Query>()
            .AddMutationType<Mutation>()
            .AddSubscriptionType<Subscription>()
            .AddInMemorySubscriptions()
            .ModifyRequestOptions(o =>
                o.IncludeExceptionDetails = builder.Environment.IsDevelopment())
            .AddAuthorizationCore()
            .AddAuthorizationHandler<DefaultAuthorizationHandler>();

        var pollMs = int.TryParse(builder.Configuration["Subscription:PollMilliseconds"], out var pm) ? pm : 750;
        builder.Services.AddSingleton(new MessagePollerOptions { PollMilliseconds = pollMs });
        builder.Services.AddHostedService<MessagePoller>();

        var app = builder.Build();
        app.UseWebSockets();
        app.UseAuthentication();
        app.UseAuthorization();

        MapTokenEndpoint(app, options, tokens, users, throttle, app.Services.GetRequiredService<SystemEventWriter>());

        app.MapGraphQL("/graphql").RequireAuthorization();
        app.MapGet("/healthz", () => Results.Ok(new { status = "ok", utc = DateTimeOffset.UtcNow }));

        return app;
    }

    private static void MapTokenEndpoint(WebApplication app, ApiOptions options, TokenService tokens, UserStore users, LoginThrottle throttle, SystemEventWriter sys)
    {
        // POST /token { "username": "...", "password": "..." }  -> bearer with that user's scopes
        // POST /token { "secret": "<Api:JwtSecret>" }            -> bootstrap Admin (if enabled)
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
                if (options.AllowBootstrapAdmin && CryptoEquals(secret, options.JwtSecret))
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

    private static string ResolvePath(string file) =>
        System.IO.Path.IsPathRooted(file) ? file : System.IO.Path.Combine(AppContext.BaseDirectory, file);

    private static bool CryptoEquals(string a, string b)
    {
        var ab = System.Text.Encoding.UTF8.GetBytes(a);
        var bb = System.Text.Encoding.UTF8.GetBytes(b);
        return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(ab, bb);
    }
}
