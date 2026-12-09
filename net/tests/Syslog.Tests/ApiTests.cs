using Syslog.Api;
using Xunit;

namespace Syslog.Tests;

public sealed class ApiTests
{
    [Fact]
    public void empty_filters_produce_no_where_clause()
    {
        Assert.Equal("", MessageReader.BuildFilter(null, null, null, null));
        Assert.Equal("", MessageReader.BuildFilter("", null, null, "   "));
    }

    [Fact]
    public void filters_are_and_joined_and_parameterised()
    {
        var where = MessageReader.BuildFilter("web01", 3, 4624, "failure");
        Assert.StartsWith("WHERE ", where, StringComparison.Ordinal);
        Assert.Contains("hostname = @hostname", where, StringComparison.Ordinal);
        Assert.Contains("severity <= @minseverity", where, StringComparison.Ordinal);
        Assert.Contains("event_id = @eventid", where, StringComparison.Ordinal);
        Assert.Contains("message ILIKE @textlike", where, StringComparison.Ordinal);
        // No raw values leak into the SQL text (injection-safe).
        Assert.DoesNotContain("web01", where, StringComparison.Ordinal);
        Assert.DoesNotContain("failure", where, StringComparison.Ordinal);
    }

    [Fact]
    public void single_filter_has_no_leading_and()
    {
        var where = MessageReader.BuildFilter("dc01", null, null, null);
        Assert.Equal("WHERE hostname = @hostname", where);
    }

    [Fact]
    public void token_carries_role_scopes_and_rejects_wrong_key()
    {
        var opts = new ApiOptions { JwtSecret = new string('k', 40), Issuer = "witness", Audience = "witness-api" };
        var svc = new TokenService(opts);
        var token = svc.Issue("operator1", UserRole.Operator, Scopes.For(UserRole.Operator));
        Assert.False(string.IsNullOrEmpty(token));

        var handler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
        var principal = handler.ValidateToken(token, svc.ValidationParameters(), out _);
        var scopes = principal.Claims.Where(c => c.Type == TokenService.ScopeClaim).Select(c => c.Value).ToHashSet();
        Assert.Contains(Scopes.MessagesRead, scopes);
        Assert.Contains(Scopes.RulesWrite, scopes);
        Assert.DoesNotContain(Scopes.UsersWrite, scopes);
        Assert.Contains(principal.Claims, c => c.Value == "Operator" && c.Type.EndsWith("role", StringComparison.Ordinal));

        var other = new TokenService(new ApiOptions { JwtSecret = new string('x', 40), Issuer = "witness", Audience = "witness-api" });
        Assert.ThrowsAny<Microsoft.IdentityModel.Tokens.SecurityTokenException>(
            () => handler.ValidateToken(token, other.ValidationParameters(), out _));
    }

    [Fact]
    public void scopes_are_hierarchical()
    {
        Assert.DoesNotContain(Scopes.RulesWrite, Scopes.For(UserRole.Viewer));
        Assert.Contains(Scopes.RulesWrite, Scopes.For(UserRole.Operator));
        Assert.DoesNotContain(Scopes.UsersWrite, Scopes.For(UserRole.Operator));
        Assert.Contains(Scopes.UsersWrite, Scopes.For(UserRole.Admin));
    }

    [Fact]
    public void user_store_verifies_password_and_rejects_wrong_one()
    {
        var path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "users-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var store = new UserStore(path);
            Assert.True(store.Upsert("alice", "s3cret-pass!", UserRole.Operator, enabled: true));
            Assert.True(store.Verify("alice", "s3cret-pass!", out var role));
            Assert.Equal(UserRole.Operator, role);
            Assert.False(store.Verify("alice", "wrong", out _));
            Assert.False(store.Verify("nobody", "whatever", out _));

            // Reload from disk proves the file is written and hash round-trips.
            var reloaded = new UserStore(path);
            Assert.True(reloaded.Verify("alice", "s3cret-pass!", out _));
            // Password is never stored in clear.
            Assert.DoesNotContain("s3cret-pass!", File.ReadAllText(path), StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void user_store_never_deletes_the_last_admin()
    {
        var path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "users-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var store = new UserStore(path);
            Assert.True(store.Upsert("root", "pw-12345678", UserRole.Admin, enabled: true));
            Assert.False(store.Delete("root")); // last admin protected
            Assert.NotNull(store.Find("root"));
        }
        finally
        {
            File.Delete(path);
        }
    }
}
