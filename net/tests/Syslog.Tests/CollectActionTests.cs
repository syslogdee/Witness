using Syslog.Core;
using Syslog.Routing;
using Xunit;

namespace Syslog.Tests;

public sealed class CollectActionTests
{
    private static SyslogRecord Rec() => new()
    {
        ReceivedAt = DateTimeOffset.UtcNow,
        Raw = "<134>host"u8.ToArray(),
        Hostname = "web01",
        SourceIp = "10.0.0.9",
        EventId = 7045,
        Severity = 2,
        AppName = "Service Control Manager",
        Message = "New service installed: imagePath C:\\evil\\svc.exe",
    };

    [Fact]
    public void template_substitutes_fields_and_quotes()
    {
        var args = ActionRunner.Template("--eventid {eventid} --host {hostname} --ip {sourceip} --msg {message}", Rec());
        Assert.Contains("--eventid \"7045\"", args);
        Assert.Contains("--host \"web01\"", args);
        Assert.Contains("--ip \"10.0.0.9\"", args);
        Assert.Contains("New service installed", args);
    }

    [Fact]
    public void template_escapes_double_quotes_in_message()
    {
        var rec = Rec();
        rec.Message = "he said \"drop table\" now";
        var args = ActionRunner.Template("{message}", rec);
        Assert.DoesNotContain("\"drop table\"", args);   // inner quotes neutralised
        Assert.Contains("'drop table'", args);
    }

    [Fact]
    public void empty_template_is_empty()
    {
        Assert.Equal("", ActionRunner.Template(null, Rec()));
        Assert.Equal("", ActionRunner.Template("", Rec()));
    }

    [Fact]
    public void known_action_types_includes_collect()
    {
        Assert.Contains("collect", RouteRule.KnownActionTypes);
    }

    [Fact]
    public void catalog_accepts_a_collect_action()
    {
        var cat = new RouteCatalog
        {
            Rules =
            [
                new RouteRule
                {
                    Id = "c1",
                    Actions = { new RouteAction { Type = "collect", Program = @"D:\collectors\collect-service-hash.ps1" } },
                },
            ],
        };
        Assert.Empty(cat.Validate());
    }
}

public sealed class BuildLaunchTests
{
    [Fact]
    public void ps1_is_wrapped_in_powershell_file()
    {
        var psi = Syslog.Routing.ActionRunner.BuildLaunch(@"D:\c\x.ps1", "--eventid \"1\"");
        Assert.Equal("powershell.exe", psi.FileName);
        Assert.Contains("-File", psi.Arguments);
        Assert.Contains(@"D:\c\x.ps1", psi.Arguments);
    }

    [Fact]
    public void exe_is_run_directly()
    {
        var psi = Syslog.Routing.ActionRunner.BuildLaunch(@"C:\Windows\System32\whoami.exe", "");
        Assert.Equal(@"C:\Windows\System32\whoami.exe", psi.FileName);
    }
}
