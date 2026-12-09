using Syslog.Api;
using Xunit;

namespace Syslog.Tests;

public sealed class LoginThrottleTests
{
    private static LoginThrottle Make(out string statePath, int maxUser = 3, int baseSec = 1)
    {
        var dir = Path.Combine(Path.GetTempPath(), "throttle-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        statePath = Path.Combine(dir, "login-throttle.json");
        return new LoginThrottle(new LoginThrottleOptions
        {
            MaxUsernameFailures = maxUser,
            MaxIpFailures = 100,
            BaseLockoutSeconds = baseSec,
            MaxLockoutSeconds = 60,
            FailureWindowMinutes = 15,
            StateFile = statePath,
        }, dir);
    }

    [Fact]
    public void allows_until_threshold_then_locks()
    {
        var t = Make(out _);
        for (var i = 0; i < 3; i++)
        {
            Assert.True(t.Check("alice", "10.0.0.1").Allowed);
            t.RecordFailure("alice", "10.0.0.1");
        }
        var (ok, retry, reason) = t.Check("alice", "10.0.0.1");
        Assert.False(ok);
        Assert.True(retry > 0);
        Assert.Contains("locked", reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void reset_clears_the_counter()
    {
        var t = Make(out _);
        t.RecordFailure("bob", "10.0.0.2");
        t.RecordFailure("bob", "10.0.0.2");
        t.Reset("bob");
        Assert.True(t.Check("bob", "10.0.0.2").Allowed);
    }

    [Fact]
    public void backoff_doubles_each_lockout()
    {
        var t = Make(out _, maxUser: 1, baseSec: 1);
        t.RecordFailure("carol", null);
        var first = t.Check("carol", null);       // locked ~1s
        Assert.False(first.Allowed);
        Assert.InRange(first.RetryAfterSeconds, 1, 2);

        // simulate the first lock elapsing
        Thread.Sleep(1200);
        // one more failure -> second lock doubles to ~2s
        t.RecordFailure("carol", null);
        var second = t.Check("carol", null);
        Assert.False(second.Allowed);
        Assert.InRange(second.RetryAfterSeconds, 2, 3);
    }

    [Fact]
    public void lockout_survives_restart_via_state_file()
    {
        var t = Make(out var statePath, maxUser: 1);
        t.RecordFailure("dave", null);
        Assert.False(t.Check("dave", null).Allowed);

        var reloaded = new LoginThrottle(new LoginThrottleOptions
        {
            MaxUsernameFailures = 1,
            StateFile = statePath,
        }, Path.GetDirectoryName(statePath)!);
        Assert.False(reloaded.Check("dave", null).Allowed);   // still locked after reload
    }

    [Fact]
    public void per_ip_limit_enforced_independently()
    {
        var dir = Path.Combine(Path.GetTempPath(), "throttle-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var t = new LoginThrottle(new LoginThrottleOptions
        {
            MaxUsernameFailures = 100,
            MaxIpFailures = 2,
            BaseLockoutSeconds = 30,
            StateFile = Path.Combine(dir, "s.json"),
        }, dir);
        t.RecordFailure("u1", "10.9.9.9");
        t.RecordFailure("u2", "10.9.9.9");
        var (ok, _, reason) = t.Check("u3", "10.9.9.9");
        Assert.False(ok);
        Assert.Contains("address", reason, StringComparison.OrdinalIgnoreCase);
        Assert.True(t.Check("u3", "10.8.8.8").Allowed);   // other IP unaffected
    }
}
