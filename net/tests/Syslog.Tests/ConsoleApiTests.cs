using HotChocolate.Execution;
using Microsoft.Extensions.DependencyInjection;
using Syslog.Api;
using Xunit;

namespace Syslog.Tests;

public sealed class ConsoleApiTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("witness-console-").FullName;

    public void Dispose() => Directory.Delete(_dir, true);

    [Fact]
    public async Task DashboardSchemaSupportsIndependentQueriesAndOlderConsoles()
    {
        await using var app = ApiHost.Build([], new ApiOptions(), "Host=localhost", Path.Combine(_dir, "routes.json"), _dir);
        var resolver = app.Services.GetRequiredService<IRequestExecutorResolver>();
        var executor = await resolver.GetRequestExecutorAsync();
        var names = executor.Schema.QueryType.Fields.Select(field => field.Name).ToList();
        Assert.Contains("dashboardStatus", names);
        Assert.Contains("dashboardHistory", names);
        Assert.Contains("overview", names);
    }

    [Fact]
    public void EmptyHistoryIncludesTheCurrentHourAnd47EarlierHours()
    {
        var now = new DateTimeOffset(2026, 12, 23, 10, 45, 0, TimeSpan.Zero);
        var h = ConsoleQueries.SummarizeHistory([], now);
        Assert.Equal(now.AddMinutes(-45).AddHours(-47), h.HourlyFrom);
        Assert.Equal(48, h.Hourly.Count);
        Assert.All(h.Hourly, count => Assert.Equal(0L, count));
        Assert.Empty(h.Overdue);
        Assert.Equal(0, h.SendersActive);
    }

    [Fact]
    public void HistoryCountsActiveSendersAndOrdersOverdueSendersBySilence()
    {
        var now = new DateTimeOffset(2026, 12, 23, 10, 0, 0, TimeSpan.Zero);
        var values = new long[168];
        values[^49] = 42;
        values[^48] = 7;
        values[^25] = 8;
        values[^24] = 2;
        values[^1] = 3;
        var active = new SenderStat("a", "active", null, [], now, 3, values, now.AddHours(-167), "ok", 1, 0);
        var quiet = new SenderStat("b", "quiet", null, [], now.AddHours(-25), 0, new long[168], now.AddHours(-167), "overdue", 1, 25);
        var h = ConsoleQueries.SummarizeHistory([active, quiet, quiet with { Address = "c", SilentHours = 27 }], now);
        Assert.Equal(20L, h.Hourly.Sum());
        Assert.Equal(5L, h.MessagesLast24h);
        Assert.Equal(1, h.SendersActive);
        Assert.Equal(2, h.OverdueSenders);
        Assert.Equal("c", h.Overdue[0].Address);
        Assert.Equal(now.AddHours(-47), h.HourlyFrom);
    }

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
