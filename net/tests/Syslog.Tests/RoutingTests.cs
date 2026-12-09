using Syslog.Core;
using Syslog.Routing;
using Xunit;

namespace Syslog.Tests;

public sealed class RoutingTests
{
    private static SyslogRecord Rec(
        string? host = "web01", short? severity = 6, int? eventId = null, string message = "hello")
        => new()
        {
            ReceivedAt = DateTimeOffset.UtcNow,
            Raw = System.Text.Encoding.UTF8.GetBytes($"<134>{host} {message}"),
            Hostname = host,
            Severity = severity,
            EventId = eventId,
            Message = message,
        };

    private static RouteCondition Cond(string field, string op, params string[] values)
    {
        var c = new RouteCondition { Field = field, Operator = op };
        c.Values.AddRange(values);
        c.Compile();
        return c;
    }

    private static RouteCatalog Catalog(params RouteRule[] rules) => new() { Rules = [.. rules] };

    [Fact]
    public void condition_equals_is_case_insensitive()
    {
        var rule = new RouteRule { Id = "r1", Conditions = [Cond("hostname", "=", "WEB01")] };
        Assert.True(rule.Matches(new RouteRecordContext(Rec(host: "web01"))));
        Assert.False(rule.Matches(new RouteRecordContext(Rec(host: "db01"))));
    }

    [Fact]
    public void conditions_all_must_match()
    {
        var rule = new RouteRule
        {
            Id = "r1",
            Conditions = [Cond("hostname", "=", "web01"), Cond("severity", "=", "2")],
        };
        Assert.False(rule.Matches(new RouteRecordContext(Rec(host: "web01", severity: 6))));
        Assert.True(rule.Matches(new RouteRecordContext(Rec(host: "web01", severity: 2))));
    }

    [Theory]
    [InlineData("regex", "err.*", "error here", true)]
    [InlineData("regex", "^exact$", "exact", true)]
    [InlineData("contains", "fail", "connection failed", true)]
    [InlineData("startswith", "conn", "connection failed", true)]
    [InlineData("endswith", "failed", "connection failed", true)]
    [InlineData("!=", "x", "connection failed", true)]
    public void operators_behave(string op, string value, string message, bool expected)
    {
        var rule = new RouteRule { Id = "r1", Conditions = [Cond("message", op, value)] };
        Assert.Equal(expected, rule.Matches(new RouteRecordContext(Rec(message: message))));
    }

    [Fact]
    public void numeric_operators_compare_as_numbers()
    {
        var ge = new RouteRule { Id = "r1", Conditions = [Cond("severity", ">=", "4")] };
        Assert.True(ge.Matches(new RouteRecordContext(Rec(severity: 6))));
        Assert.False(ge.Matches(new RouteRecordContext(Rec(severity: 2))));
    }

    [Fact]
    public void invalid_operator_throws_on_compile()
    {
        var c = new RouteCondition { Field = "hostname", Operator = "bogus", Values = { "x" } };
        Assert.Throws<ArgumentException>(c.Compile);
    }

    [Fact]
    public void rank_order_puts_lowest_first_and_skips_disabled()
    {
        var cat = Catalog(
            new RouteRule { Id = "b", Rank = 20, Enabled = true },
            new RouteRule { Id = "a", Rank = 10, Enabled = true },
            new RouteRule { Id = "off", Rank = 5, Enabled = false });
        Assert.Equal(["a", "b"], cat.EnabledInRankOrder().Select(r => r.Id));
    }

    [Fact]
    public void validated_catalog_reports_unknown_action_and_duplicate_ids()
    {
        var cat = new RouteCatalog
        {
            Rules =
            [
                new RouteRule { Id = "dup", Actions = { new RouteAction { Type = "bogus" } } },
                new RouteRule { Id = "dup", Actions = { new RouteAction { Type = "stop" } } },
            ],
        };
        var problems = cat.Validate();
        Assert.Contains(problems, p => p.Contains("used twice", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.Contains("unknown type", StringComparison.Ordinal));
    }

    [Fact]
    public void a_rule_with_no_actions_is_a_valid_draft()
    {
        var cat = new RouteCatalog
        {
            Rules = [new RouteRule { Id = "draft", Name = "Draft rule" }],
        };
        Assert.Empty(cat.Validate());                       // saving is allowed
        Assert.Contains(cat.Warnings(), w => w.Contains("draft", StringComparison.Ordinal));
    }

    [Fact]
    public void catalog_round_trips_from_json()
    {
        var json = """
        {
          "catalog_version": 1,
          "rules": [
            { "id": "errors", "rank": 1,
              "conditions": [ { "field": "severity", "op": "<=", "values": ["3"] } ],
              "actions": [ { "type": "forward", "host": "10.0.0.5", "port": 514 } ] }
          ]
        }
        """;
        var dir = Path.Combine(Path.GetTempPath(), "routes-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "routes.json");
        File.WriteAllText(path, json);
        try
        {
            var cat = RouteCatalog.Load(path);
            Assert.Single(cat.Rules);
            Assert.Equal("errors", cat.Rules[0].Id);
            Assert.Equal("forward", cat.Rules[0].Actions[0].Type);
            Assert.False(string.IsNullOrEmpty(cat.Sha256));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void router_run_calls_store_and_stop_halts_later_rules()
    {
        var dir = Path.Combine(Path.GetTempPath(), "routes-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "routes.json");
        // rule1 matches + Stop; rule2 would match but must not run.
        File.WriteAllText(path, """
        { "catalog_version": 1, "rules": [
          { "id": "stop-first", "rank": 1,
            "conditions": [ { "field": "hostname", "op": "=", "values": ["web01"] } ],
            "actions": [ { "type": "stop" } ] },
          { "id": "never", "rank": 2, "conditions": [], "actions": [ { "type": "logfile" } ] }
        ] }
        """);
        using var logs = Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance;
        try
        {
            var stored = 0;
            using var router = new Router(
                new RoutingSettings { Enabled = true, CatalogFile = path },
                _ => stored++,
                new Syslog.Reports.EmailSettings(),
                logs);
            router.Submit(Rec(host: "web01"));
            Assert.Equal(1, stored); // store is always called, even when routing stops
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void flood_suppressor_allows_limit_then_blocks_within_window()
    {
        var f = new FloodSuppressor();
        // limit 2 per 1 minute: first two allowed, third blocked.
        Assert.True(f.TryAcquire("r", 2, TimeSpan.FromMinutes(1)));
        Assert.True(f.TryAcquire("r", 2, TimeSpan.FromMinutes(1)));
        Assert.False(f.TryAcquire("r", 2, TimeSpan.FromMinutes(1)));
        // other rules are unaffected
        Assert.True(f.TryAcquire("other", 2, TimeSpan.FromMinutes(1)));
    }

    [Fact]
    public void flood_window_expiry_lets_the_rule_fire_again()
    {
        var f = new FloodSuppressor();
        Assert.True(f.TryAcquire("r", 1, TimeSpan.FromMilliseconds(50)));
        Assert.False(f.TryAcquire("r", 1, TimeSpan.FromMilliseconds(50)));
        System.Threading.Thread.Sleep(80);
        Assert.True(f.TryAcquire("r", 1, TimeSpan.FromMilliseconds(50)));
    }

    [Fact]
    public void runprogram_paths_must_be_allow_listed()
    {
        var dir = Path.Combine(Path.GetTempPath(), "routes-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "routes.json");
        File.WriteAllText(path, """
        { "catalog_version": 1, "rules": [
          { "id": "run", "rank": 1, "conditions": [], "actions": [
            { "type": "runprogram", "program": "C:\\Windows\\System32\\whoami.exe", "arguments": "" } ] }
        ] }
        """);
        using var logs = Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance;
        try
        {
            var stored = 0;
            // No allow-list configured -> the program must not be started.
            using var router = new Router(
                new RoutingSettings { Enabled = true, CatalogFile = path, AllowedPrograms = [] },
                _ => stored++, new Syslog.Reports.EmailSettings(), logs);
            router.Submit(Rec(host: "web01"));
            Assert.Equal(1, stored); // still stores; program was refused silently (logged)
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
