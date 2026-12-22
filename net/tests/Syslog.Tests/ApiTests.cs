using Syslog.Api;
using Xunit;

namespace Syslog.Tests;

public sealed class ApiTests
{
    [Theory]
    [InlineData(-1, 30)]
    [InlineData(30, 30)]
    [InlineData(300, 300)]
    [InlineData(1000, 600)]
    public void graphql_timeout_is_bounded(int configured, int expected)
    {
        Assert.Equal(TimeSpan.FromSeconds(300), new ApiOptions().ExecutionTimeout);
        Assert.Equal(TimeSpan.FromSeconds(expected), new ApiOptions { ExecutionTimeoutSeconds = configured }.ExecutionTimeout);
    }

    [Fact]
    public async Task dashboard_timing_preserves_results_and_cancellation()
    {
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
        Assert.Equal(42, await DashboardTiming.MeasureAsync(logger, "test", () => Task.FromResult(42)));
        await Assert.ThrowsAsync<InvalidOperationException>(() => DashboardTiming.MeasureAsync(logger, "test", () => Task.FromException<int>(new InvalidOperationException())));
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => DashboardTiming.MeasureAsync(logger, "test", () => Task.FromCanceled<int>(cancelled.Token)));
    }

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
    public void text_search_uses_the_full_text_index_when_it_has_words()
    {
        var words = MessageReader.BuildFilter(null, null, null, "failed password");
        Assert.Contains("to_tsvector('simple', coalesce(message, '')) @@", words, StringComparison.Ordinal);
        Assert.Contains("message ILIKE @textlike", words, StringComparison.Ordinal);
        var symbols = MessageReader.BuildFilter(null, null, null, "--");
        Assert.DoesNotContain("to_tsvector", symbols, StringComparison.Ordinal);
        Assert.Equal(@"100\% \_x\\", MessageReader.LikeEscape(@"100% _x\"));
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

public sealed class ApiSecurityTests
{
    [Theory]
    [InlineData("http://127.0.0.1:8080", false, true)]
    [InlineData("http://localhost:8080", false, true)]
    [InlineData("http://[::1]:8080", false, true)]
    [InlineData("http://0.0.0.0:8080", false, false)]
    [InlineData("http://*:8080", false, false)]
    [InlineData("http://10.1.1.5:8080", false, false)]
    [InlineData("https://0.0.0.0:8443", true, true)]
    [InlineData("https://0.0.0.0:8443", false, false)]
    public void plain_http_only_on_this_machine_and_https_only_with_a_certificate(string url, bool cert, bool allowed)
    {
        var o = new ApiOptions { Urls = url };
        if (allowed)
        {
            Assert.Equal([url], ApiHost.CheckUrls(o, cert));
        }
        else
        {
            Assert.Throws<InvalidOperationException>(() => ApiHost.CheckUrls(o, cert));
        }
    }

    [Fact]
    public void insecure_http_can_be_allowed_explicitly_for_a_test_bench() =>
        Assert.Single(ApiHost.CheckUrls(new ApiOptions { Urls = "http://0.0.0.0:8080", AllowInsecureHttp = true }, false));

    [Fact]
    public void signing_key_is_generated_once_and_kept()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var file = Path.Combine(dir.FullName, "api-signing.key");
            var a = TokenService.LoadOrCreateKey(new ApiOptions(), file);
            var b = TokenService.LoadOrCreateKey(new ApiOptions(), file);
            Assert.Equal(64, a.Length);
            Assert.Equal(a, b);
            Assert.Throws<InvalidOperationException>(() => TokenService.LoadOrCreateKey(new ApiOptions { JwtSecret = "short" }, file));
            Assert.False(new ApiOptions().AllowBootstrapAdmin);            // off unless asked for
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }
}
