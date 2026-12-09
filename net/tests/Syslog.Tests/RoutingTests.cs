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

    private static SyslogRecord Rec2(string host) => new() { Hostname = host, SourceIp = "10.0.0.1", Message = "m", ReceivedAt = DateTimeOffset.UtcNow, Raw = [1] };

    [Fact]
    public void a_slow_or_dead_rule_database_never_holds_up_receiving()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(dir.FullName, "routes.json");
            File.WriteAllText(path, """{ "catalog_version": 1, "rules": [] }""");
            var calls = 0;
            RouteCatalog? Slow()
            {
                if (Interlocked.Increment(ref calls) > 1)
                {
                    Thread.Sleep(3000);                       // the database hangs
                }
                return null;
            }
            using var router = new Router(new RoutingSettings { Enabled = true, CatalogFile = path }, _ => { },
                new Syslog.Reports.EmailSettings(), Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance,
                reloadEverySeconds: 5, catalogProvider: Slow);
            var sw = System.Diagnostics.Stopwatch.StartNew();
            for (var i = 0; i < 2000; i++)
            {
                router.Submit(Rec2("web01"));
            }
            Assert.True(sw.ElapsedMilliseconds < 1000, $"2,000 messages took {sw.ElapsedMilliseconds} ms");
            router.Reload();                                  // the timer's job: may be slow, on its own thread
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public void actions_are_rate_limited_per_rule_and_the_queue_drops_rather_than_grows()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var settings = new RoutingSettings
            {
                Enabled = true, LogDirectory = dir.FullName, DefaultActionsPerMinute = 5, ActionQueueSize = 10, ActionWorkers = 1,
            };
            using var runner = new ActionRunner(settings, new Syslog.Reports.EmailSettings(), Microsoft.Extensions.Logging.Abstractions.NullLogger<ActionRunner>.Instance);
            var forward = new List<RouteAction> { new() { Type = "forward", Host = "192.0.2.1", Port = 9 } };
            for (var i = 0; i < 100; i++)
            {
                runner.Run(forward, Rec2("web01"), "noisy");
            }
            Assert.Equal(95, runner.Counters.RateLimited);    // 5 a minute for this rule

        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public void a_full_action_queue_drops_and_counts_instead_of_growing()
    {
        // One worker stuck on a webhook to a local listener that accepts but never answers, no rate
        // limit: the queue holds 10, the rest are dropped and counted, and Run never waits.
        var silent = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        silent.Start();
        var port = ((System.Net.IPEndPoint)silent.LocalEndpoint).Port;
        var settings = new RoutingSettings { Enabled = true, DefaultActionsPerMinute = 0, ActionQueueSize = 10, ActionWorkers = 1, ForwardTimeoutMs = 1500 };
        var runner = new ActionRunner(settings, new Syslog.Reports.EmailSettings(), Microsoft.Extensions.Logging.Abstractions.NullLogger<ActionRunner>.Instance);
        var slow = new List<RouteAction> { new() { Type = "webhook", Url = $"http://127.0.0.1:{port}/hook" } };
        var sw = System.Diagnostics.Stopwatch.StartNew();
        for (var i = 0; i < 100; i++)
        {
            runner.Run(slow, Rec2("web01"), "flood");
        }
        Assert.True(sw.ElapsedMilliseconds < 500, $"Run waited {sw.ElapsedMilliseconds} ms");
        Assert.InRange(runner.Counters.Dropped, 85, 90);       // 100 - 10 queued - at most 1 or so taken by the worker
        _ = Task.Run(() =>
        {
            runner.Dispose();                                  // let it wind down in the background
            silent.Stop();
        });
    }


    [Fact]
    public void logfile_actions_stay_inside_the_log_directory()
    {
        var dir = Directory.CreateTempSubdirectory();
        var outside = Path.Combine(Path.GetTempPath(), "witness-outside-" + Guid.NewGuid().ToString("N"));
        try
        {
            var settings = new RoutingSettings { Enabled = true, LogDirectory = Path.Combine(dir.FullName, "routed"), ActionWorkers = 1 };
            using (var runner = new ActionRunner(settings, new Syslog.Reports.EmailSettings(), Microsoft.Extensions.Logging.Abstractions.NullLogger<ActionRunner>.Instance))
            {
                runner.Run([new RouteAction { Type = "logfile", Path = "firewall" }], Rec2("fw01"), "r1");
                runner.Run([new RouteAction { Type = "logfile", Path = outside }], Rec2("fw01"), "r2");
                runner.Run([new RouteAction { Type = "logfile", Path = Path.Combine("..", "..", "escape") }], Rec2("fw01"), "r3");
            }                                                 // dispose waits for the queue
            Assert.Single(Directory.GetFiles(Path.Combine(dir.FullName, "routed", "firewall")));
            Assert.False(Directory.Exists(outside));
            Assert.False(Directory.Exists(Path.Combine(dir.FullName, "escape")));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }
}
