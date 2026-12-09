using System.Security.Claims;
using HotChocolate.Authorization;
using HotChocolate.Resolvers;
using Microsoft.AspNetCore.Authorization;

namespace Syslog.Api;

/// <summary>
/// HotChocolate's authorization bridge. Each <c>[Authorize("scope")]</c> maps to an ASP.NET
/// policy of the same name, so we run the ASP.NET authorization service over that policy (user
/// must be authenticated and carry the matching "scope" claim). Unauthenticated callers are never
/// allowed. The <see cref="AuthorizationContext"/> overload (batching/request-level) is denied so
/// nothing slips through that path.
/// </summary>
public sealed class DefaultAuthorizationHandler(IAuthorizationService authorization)
    : HotChocolate.Authorization.IAuthorizationHandler
{
    private const string PrincipalKey = "ClaimsPrincipal";

    public async ValueTask<AuthorizeResult> AuthorizeAsync(
        IMiddlewareContext context, AuthorizeDirective directive, CancellationToken cancellationToken = default)
    {
        var state = (IHasContextData)context;
        var principal = state.ContextData.TryGetValue(PrincipalKey, out var p) ? p as ClaimsPrincipal : null;
        return await CheckAsync(principal, directive.Policy).ConfigureAwait(false);
    }

    public ValueTask<AuthorizeResult> AuthorizeAsync(
        AuthorizationContext context, IReadOnlyList<AuthorizeDirective> directives, CancellationToken cancellationToken = default)
        => new(AuthorizeResult.NotAllowed);

    private async ValueTask<AuthorizeResult> CheckAsync(ClaimsPrincipal? user, string? policy)
    {
        if (user?.Identity?.IsAuthenticated != true)
        {
            return AuthorizeResult.NotAuthenticated;
        }
        if (string.IsNullOrEmpty(policy))
        {
            return AuthorizeResult.Allowed;
        }
        var result = await authorization.AuthorizeAsync(user, policy).ConfigureAwait(false);
        return result.Succeeded ? AuthorizeResult.Allowed : AuthorizeResult.NotAllowed;
    }
}
