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
    public void template_substitutes_fields_inside_their_own_arguments()
    {
        var args = ActionRunner.Template("--eventid {eventid} --host {hostname} --ip {sourceip} --msg {message}", Rec());
        Assert.Equal(["--eventid", "7045", "--host", "web01", "--ip", "10.0.0.9", "--msg", "New service installed: imagePath C:\\evil\\svc.exe"], args);
    }

    [Theory]
    [InlineData("he said \"drop table\" now")]
    [InlineData("ends with a backslash\\")]
    [InlineData("x\\\" --extra \"y")]
    [InlineData("a b c -Force")]
    public void message_text_can_never_become_extra_arguments(string hostile)
    {
        var rec = Rec();
        rec.Message = hostile;
        var args = ActionRunner.Template("--msg {message} --end", rec);
        Assert.Equal(["--msg", hostile, "--end"], args);
        var psi = ActionRunner.BuildLaunch(@"C:\Tools\x.exe", args);
        Assert.Equal(3, psi.ArgumentList.Count);              // passed one by one, never as a command line
        Assert.Equal(hostile, psi.ArgumentList[1]);
    }

    [Fact]
    public void a_value_starting_with_a_dash_cannot_be_a_powershell_parameter()
    {
        var rec = Rec();
        rec.Message = "-Force";
        Assert.Equal(["-Msg", " -Force"], ActionRunner.Template("-Msg {message}", rec, powershell: true));
        Assert.Equal(["-Msg", "-Force"], ActionRunner.Template("-Msg {message}", rec, powershell: false));
    }

    [Fact]
    public void quoted_template_parts_stay_together_and_empty_template_is_empty()
    {
        Assert.Equal(["--title", "Witness alert web01"], ActionRunner.Template("--title \"Witness alert {hostname}\"", Rec()));
        Assert.Empty(ActionRunner.Template(null, Rec()));
        Assert.Empty(ActionRunner.Template("  ", Rec()));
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
        var psi = Syslog.Routing.ActionRunner.BuildLaunch(@"D:\c\x.ps1", ["--eventid", "1"]);
        Assert.Equal("powershell.exe", psi.FileName);
        Assert.Equal(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", @"D:\c\x.ps1", "--eventid", "1"], psi.ArgumentList);
    }

    [Fact]
    public void exe_is_run_directly()
    {
        var psi = Syslog.Routing.ActionRunner.BuildLaunch(@"C:\Windows\System32\whoami.exe", []);
        Assert.Equal(@"C:\Windows\System32\whoami.exe", psi.FileName);
    }
}
