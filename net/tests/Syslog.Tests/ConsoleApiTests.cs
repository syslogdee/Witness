using Syslog.Api;
using Xunit;

namespace Syslog.Tests;

public sealed class ConsoleApiTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("witness-console-").FullName;

    public void Dispose() => Directory.Delete(_dir, true);

    [Fact]
    public void CutoverStreakCountsMatchingDaysFromTheEnd()
    {
        var f = Path.Combine(_dir, "history.csv");
        File.WriteAllLines(f, [
            "day,verdict,senders,old_total,new_total,difference,senders_with_problems,compared_at",
            "2026-12-01,MATCH,1,1,1,0,0,x", "2026-12-02,DIFFERENT,1,2,1,-1,1,x",
            "2026-12-03,MATCH,1,1,1,0,0,x", "2026-12-04,MATCH,1,1,1,0,0,x",
        ]);
        var c = ConsoleQueries.ReadCutover(f)!;
        Assert.Equal(2, c.MatchingDays);
        Assert.Equal(30, c.Needed);
        Assert.Equal("2026-12-04", c.LastDay);
        Assert.Null(ConsoleQueries.ReadCutover(Path.Combine(_dir, "missing.csv")));
    }

    [Fact]
    public void HealthFileIsReadAndAMissingOrBrokenFileIsUnknown()
    {
        var f = Path.Combine(_dir, "health.json");
        var now = new DateTimeOffset(2026, 12, 9, 5, 1, 0, TimeSpan.Zero);
        Assert.False(ConsoleQueries.ReadHealth(f, now).Known);
        File.WriteAllText(f, """{"CheckedAt":"2026-12-09T05:00:00+00:00","Healthy":false,"Problems":["Disk D: 8% free"]}""");
        var h = ConsoleQueries.ReadHealth(f, now);
        Assert.True(h.Known);
        Assert.False(h.Healthy);
        Assert.Equal(["Disk D: 8% free"], h.Problems);
        Assert.False(ConsoleQueries.ReadHealth(f, now.AddMinutes(10)).Known);
        File.WriteAllText(f, "{not json");
        Assert.False(ConsoleQueries.ReadHealth(f, now).Known);
    }

    [Fact]
    public void OnlyOperatorsAndAdminsCanAcknowledgeAndSign()
    {
        Assert.Contains(Scopes.AlertsWrite, Scopes.For(UserRole.Operator));
        Assert.Contains(Scopes.ReportsSign, Scopes.For(UserRole.Admin));
        Assert.DoesNotContain(Scopes.AlertsWrite, Scopes.For(UserRole.Viewer));
        Assert.DoesNotContain(Scopes.ReportsSign, Scopes.For(UserRole.Viewer));
    }
}
