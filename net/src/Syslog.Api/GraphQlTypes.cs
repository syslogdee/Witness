using HotChocolate;
using HotChocolate.Authorization;
using HotChocolate.Subscriptions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Syslog.Routing;

namespace Syslog.Api;

/// <summary>Resolves the acting principal for audit records from the authenticated request.</summary>
internal static class Actor
{
    public static string From(IHttpContextAccessor http)
    {
        var user = http.HttpContext?.User;
        // Tokens carry the username in "sub". ASP.NET JWT auth maps inbound "sub" to
        // ClaimTypes.NameIdentifier, so check the raw claim, the mapped one, and Identity.Name.
        return user?.FindFirst("sub")?.Value
            ?? user?.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value
            ?? user?.Identity?.Name
            ?? "system";
    }

}

/// <summary>GraphQL query surface. Every field is authorized by scope.</summary>
public sealed class Query
{
    [Authorize(Scopes.MessagesRead)]
    public async Task<IReadOnlyList<MessageDto>> RecentMessages(
        [Service] MessageReader reader,
        CancellationToken ct,
        string? hostname = null,
        short? minSeverity = null,
        int? eventId = null,
        string? textContains = null,
        int first = 100,
        long? beforeId = null,
        DateTimeOffset? beforeReceived = null)
        => await reader.QueryAsync(hostname, minSeverity, eventId, textContains, first, beforeId, beforeReceived, ct)
            .ConfigureAwait(false);

    [Authorize(Scopes.MessagesRead)]
    public async Task<long> MessageCountSince([Service] MessageReader reader, DateTimeOffset since, CancellationToken ct)
        => await reader.CountAsync(since, ct).ConfigureAwait(false);

    public ServiceInfo Service([Service] IConfiguration config, [Service] ApiContext ctx)
        => new(
            Version: config["Version"] ?? typeof(Query).Assembly.GetName().Version?.ToString(3) ?? "0.0.0",
            Machine: Environment.MachineName,
            UtcNow: DateTimeOffset.UtcNow,
            RoutingEnabled: ctx.RoutingEnabled);

    [Authorize(Scopes.RulesRead)]
    public async Task<RouteCatalogDto> Routes([Service] PgRouteStore routes, CancellationToken ct)
    {
        var c = await routes.SnapshotAsync(ct).ConfigureAwait(false);
        return new RouteCatalogDto(
            c.CatalogVersion,
            "",
            c.Rules.Count,
            c.Rules.Select(RouteRuleDto.From).ToList());
    }

    /// <summary>System log: administrative events (rule/user/service changes), kept separate
    /// from ingested syslog messages. Read under the operator's events.read scope.</summary>
    [Authorize(Scopes.MessagesRead)]
    public async Task<IReadOnlyList<SystemEventDto>> SystemEvents(
        [Service] ISystemEventReader events, int limit, string? category, CancellationToken ct, bool hideSignIns = false, string? text = null)
    {
        var rows = await events.RecentAsync(limit, category, ct, hideSignIns, text).ConfigureAwait(false);
        return rows.Select(x => new SystemEventDto(
            x.OccurredAt, x.Severity, x.Source, x.Category, x.Action, x.Actor, x.Subject, x.Detail)).ToList();
    }

    [Authorize(Scopes.UsersRead)]
    public IReadOnlyList<UserDto> Users([Service] UserStore users)
        => users.Users.Select(UserDto.From).ToList();
}

/// <summary>GraphQL mutations: rule CRUD (operator+), user management (admin).</summary>
public sealed class Mutation
{
    [Authorize(Scopes.RulesWrite)]
    public async Task<RouteRuleDto> UpsertRule(
        [Service] PgRouteStore routes, [Service] IHttpContextAccessor http, RouteRuleInput rule, long? expectedVersion, CancellationToken ct)
    {
        var actor = Actor.From(http);
        var saved = await routes.UpsertAsync(rule.ToModel(), expectedVersion, actor, ct).ConfigureAwait(false);
        return RouteRuleDto.From(saved);
    }

    [Authorize(Scopes.RulesWrite)]
    public async Task<bool> DeleteRule([Service] PgRouteStore routes, [Service] IHttpContextAccessor http, string id, CancellationToken ct)
        => await routes.DeleteAsync(id, Actor.From(http), ct).ConfigureAwait(false);

    [Authorize(Scopes.RulesWrite)]
    public async Task<bool> SetRuleEnabled([Service] PgRouteStore routes, [Service] IHttpContextAccessor http, string id, bool enabled, CancellationToken ct)
        => await routes.SetEnabledAsync(id, enabled, Actor.From(http), ct).ConfigureAwait(false);

    /// <summary>Import rules from a Base64-encoded Kiwi configuration backup.</summary>
    [Authorize(Scopes.RulesWrite)]
    public async Task<ImportReport> ImportKiwiBackup(
        [Service] PgRouteStore routes, [Service] IHttpContextAccessor http, string backupBase64, string password, bool replaceExisting, CancellationToken ct)
    {
        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(backupBase64);
        }
        catch (FormatException)
        {
            throw new InvalidOperationException("backupBase64 is not valid Base64");
        }
        var parsed = KiwiConfigImporter.Import(bytes, password);
        var written = await routes.ImportAsync(parsed.Rules, replaceExisting, Actor.From(http), ct).ConfigureAwait(false);
        return new ImportReport(parsed.Rules.Count, parsed.Warnings.Count, parsed.Warnings);
    }

    [Authorize(Scopes.UsersWrite)]
    public UserDto UpsertUser([Service] UserStore users, [Service] SystemEventWriter sys, [Service] IHttpContextAccessor http,
        string username, string password, UserRoleInput role, bool enabled)
    {
        var r = role switch
        {
            UserRoleInput.Admin => UserRole.Admin,
            UserRoleInput.Operator => UserRole.Operator,
            _ => UserRole.Viewer,
        };
        var existed = users.Find(username) is not null;
        if (!users.Upsert(username, password, r, enabled))
        {
            throw new InvalidOperationException("username and password are required");
        }
        sys.Write("user", existed ? "updated" : "created", Actor.From(http), 6, username,
            new { role = r.ToString(), enabled });
        return UserDto.From(users.Find(username)!);
    }

    /// <summary>Changes a role and/or enables or disables an account, keeping its password.</summary>
    [Authorize(Scopes.UsersWrite)]
    public UserDto SetUser([Service] UserStore users, [Service] SystemEventWriter sys, [Service] IHttpContextAccessor http,
        string username, UserRoleInput? role = null, bool? enabled = null)
    {
        UserRole? r = role switch
        {
            null => null,
            UserRoleInput.Admin => UserRole.Admin,
            UserRoleInput.Operator => UserRole.Operator,
            _ => UserRole.Viewer,
        };
        if (users.Update(username, r, enabled) is { } why)
        {
            throw new GraphQLException(char.ToUpperInvariant(why[0]) + why[1..] + ".");
        }
        var u = users.Find(username)!;
        sys.Write("user", "updated", Actor.From(http), 6, username, new { role = u.Role.ToString(), enabled = u.Enabled });
        return UserDto.From(u);
    }

    /// <summary>Any signed-in user changes their own password (the current one is checked).</summary>
    [Authorize]
    public bool ChangeMyPassword([Service] UserStore users, [Service] SystemEventWriter sys, [Service] IHttpContextAccessor http,
        [Service] LoginThrottle throttle, string currentPassword, string newPassword)
    {
        var me = Actor.From(http);
        var ip = http.HttpContext?.Connection.RemoteIpAddress?.ToString();
        var check = throttle.Check(me, ip);
        if (!check.Allowed)
        {
            throw new GraphQLException("Too many wrong passwords. Try again later.");
        }
        if (users.ChangePassword(me, currentPassword, newPassword) is { } why)
        {
            if (why.StartsWith("the current", StringComparison.Ordinal))
            {
                throttle.RecordFailure(me, ip);
                sys.Write("auth", "password_change_failed", me, 4, me, new { ip });
            }
            throw new GraphQLException(char.ToUpperInvariant(why[0]) + why[1..] + ".");
        }
        sys.Write("user", "password_changed", me, 6, me);
        return true;
    }

    [Authorize(Scopes.UsersWrite)]
    public bool DeleteUser([Service] UserStore users, [Service] SystemEventWriter sys, [Service] IHttpContextAccessor http, string username)
    {
        if (users.IsLastAdmin(username))
        {
            throw new GraphQLException("This is the only enabled Admin: make another Admin first.");
        }
        var ok = users.Delete(username);
        if (ok)
        {
            sys.Write("user", "deleted", Actor.From(http), 4, username);
        }
        return ok;
    }
}

/// <summary>RoutingEnabled: whether routing rules run on this server (Routing:Enabled); the console hides the page when they do not.</summary>
public sealed record ServiceInfo(string Version, string Machine, DateTimeOffset UtcNow, bool RoutingEnabled = false);
public sealed record RouteCatalogInfo(int Total, int Enabled, string Sha256);
public sealed record ImportReport(int Imported, int WarningCount, IReadOnlyList<string> Warnings);
public sealed record SystemEventDto(DateTime OccurredAt, short Severity, string Source, string Category, string Action, string Actor, string? Subject, string Detail);

/// <summary>GraphQL subscriptions. New messages are pushed from <see cref="MessagePoller"/>.</summary>
public sealed class Subscription
{
    [Subscribe]
    [Authorize(Scopes.MessagesRead)]
    [Topic(MessagePoller.Topic)]
    public MessageDto MessageAdded([EventMessage] MessageDto message) => message;
}

public sealed record RouteCatalogDto(int CatalogVersion, string Sha256, int Total, IReadOnlyList<RouteRuleDto> Rules);

public sealed record RouteRuleDto(
    string Id, string Name, bool Enabled, int Rank, long Version,
    IReadOnlyList<RouteConditionDto> Conditions, IReadOnlyList<RouteActionDto> Actions)
{
    public static RouteRuleDto From(RouteRule r) => new(
        r.Id, r.Name, r.Enabled, r.Rank, r.Version,
        r.Conditions.Select(c => new RouteConditionDto(c.Field, c.Operator, c.Values)).ToList(),
        r.Actions.Select(RouteActionDto.From).ToList());
}

public sealed record RouteConditionDto(string Field, string Op, IReadOnlyList<string> Values);
public sealed record RouteActionDto(
    string Type, string? Host, int? Port, string? Protocol, string? Format,
    string? Path, string? To, string? Subject, string? Url, string? Program, string? Arguments)
{
    public static RouteActionDto From(RouteAction a) => new(
        a.Type, a.Host, a.Port, a.Protocol, a.Format, a.Path, a.To, a.Subject, a.Url, a.Program, a.Arguments);
}

/// <summary>Input for creating/updating a rule; converted to the routing model.</summary>
public sealed class RouteRuleInput
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public int Rank { get; set; }
    public List<RouteConditionInput> Conditions { get; set; } = [];
    public List<RouteActionInput> Actions { get; set; } = [];

    public RouteRule ToModel() => new()
    {
        Id = Id,
        Name = Name,
        Enabled = Enabled,
        Rank = Rank,
        Conditions = Conditions.Select(c => new RouteCondition
        {
            Field = c.Field,
            Operator = c.Op,
            Values = [.. c.Values],
        }).ToList(),
        Actions = Actions.Select(a => new RouteAction
        {
            Type = a.Type,
            Host = a.Host,
            Port = a.Port,
            Protocol = a.Protocol,
            Format = a.Format,
            Path = a.Path,
            To = a.To,
            Subject = a.Subject,
            Url = a.Url,
            Program = a.Program,
            Arguments = a.Arguments,
        }).ToList(),
    };
}

public sealed class RouteConditionInput
{
    public string Field { get; set; } = "";
    public string Op { get; set; } = "=";
    public List<string> Values { get; set; } = [];
}

public sealed class RouteActionInput
{
    public string Type { get; set; } = "";
    public string? Host { get; set; }
    public int? Port { get; set; }
    public string? Protocol { get; set; }
    public string? Format { get; set; }
    public string? Path { get; set; }
    public string? To { get; set; }
    public string? Subject { get; set; }
    public string? Url { get; set; }
    public string? Program { get; set; }
    public string? Arguments { get; set; }
}

public enum UserRoleInput
{
    Viewer,
    Operator,
    Admin,
}

public sealed record UserDto(string Username, string Role, bool Enabled)
{
    public static UserDto From(UserAccount u) => new(u.Username, u.Role.ToString(), u.Enabled);
}
