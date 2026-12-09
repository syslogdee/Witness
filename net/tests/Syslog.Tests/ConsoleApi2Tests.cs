using Syslog.Api;
using Xunit;

namespace Syslog.Tests;

public sealed class ConsoleApi2Tests
{
    private static string CatalogPath()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "src", "Syslog.Reports", "catalog", "watchlist.json")))
        {
            dir = Path.GetDirectoryName(dir);
        }
        return Path.Combine(dir!, "src", "Syslog.Reports", "catalog", "watchlist.json");
    }

    private static ApiContext Ctx() => ApiContext.Default(Path.GetTempPath()) with { WatchlistFile = CatalogPath() };

    [Fact]
    public void SettingsAreMaskedButShowWhetherASecretIsSet()
    {
        var json = """
            {"Database":{"ConnectionString":"Host=x;Username=w;Password=hunter2;Pooling=true"},
             "Email":{"Password":"p","Username":"u"},"Api":{"JwtSecret":"","BootstrapSecret":"abc"},
             "Snmp":{"Communities":["public","s3cret"]},"Udp":{"Port":514}}
            """;
        var m = ConsoleQueries2.Mask(json);
        Assert.DoesNotContain("hunter2", m, StringComparison.Ordinal);
        Assert.DoesNotContain("s3cret", m, StringComparison.Ordinal);
        Assert.DoesNotContain("\"abc\"", m, StringComparison.Ordinal);
        Assert.Contains("Password=(set);Pooling=true", m, StringComparison.Ordinal);
        Assert.Contains("\"(2 set)\"", m, StringComparison.Ordinal);
        Assert.Contains("\"Username\": \"u\"", m, StringComparison.Ordinal);
        Assert.Contains("514", m, StringComparison.Ordinal);
    }

    [Fact]
    public void TesterParsesASyslogLineAndExplainsTheThreshold()
    {
        var r = new ConsoleQueries2().TestWatchlist(Ctx(),
            "<86>Dec  9 07:12:01 rhel8 sshd[2231]: Failed password for invalid user admin from 203.0.113.9 port 51522 ssh2");
        Assert.Equal("rhel8", r.Parsed.Hostname);
        var hit = Assert.Single(r.Hits, h => h.RuleId == "rhel-ssh-failures");
        Assert.Equal("admin", hit.User);
        Assert.Equal("203.0.113.9", hit.SourceIp);
        Assert.Contains("3 within 30 minutes", hit.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void TesterMatchesWindowsEventsByEventId()
    {
        var text = "MSWinEventLog\t1\tSecurity\t10459\tMon Dec 01 10:00:00 2026\t4740\tMicrosoft-Windows-Security-Auditing\tN/A\tAudit Success\tDC01\t0\tA user account was locked out. Account Name: bob";
        var r = new ConsoleQueries2().TestWatchlist(Ctx(), text, 4740);
        Assert.Contains(r.Hits, h => h.Title.Contains("locked out", StringComparison.OrdinalIgnoreCase));
        Assert.Empty(new ConsoleQueries2().TestWatchlist(Ctx(), "an ordinary message with nothing to see").Hits);
    }
}
