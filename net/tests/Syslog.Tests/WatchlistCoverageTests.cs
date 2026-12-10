using Syslog.Reports;
using Xunit;

namespace Syslog.Tests;

public sealed class WatchlistCoverageTests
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

    private static readonly Watchlist W = Watchlist.Load(CatalogPath());

    private static List<string> Rules(int eventId, string log, string provider, string text)
    {
        var message = $"MSWinEventLog\t1\t{log}\t1\tMon Dec 01 10:00:00 2026\t{eventId}\t{provider}\tN/A\tAudit\tDC01\t0\t{text}";
        var row = new MessageRow(1, DateTimeOffset.UtcNow, "10.0.0.1", "DC01", 6, eventId, message, message);
        return new RuleMatcher(W).Match(row).Select(x => x.Rule.Id).ToList();
    }

    private const string Sec = "Microsoft-Windows-Security-Auditing";

    [Fact]
    public void FailedLoginWindowsAreSixtyMinutes()
    {
        foreach (var id in new[] { "win-logon-failures-burst", "win-logon-failures-source", "win-dc-auth-failures", "rhel-ssh-failures", "rhel-ssh-failures-source", "net-login-failed" })
        {
            Assert.Equal(60, W.Rules.Single(r => r.Id == id).Threshold!.WindowMinutes);
        }
        Assert.All(W.Correlations.Where(c => c.Id is "corr-failures-then-success-account" or "corr-failures-then-success-source" or "corr-password-spray"),
                   c => Assert.Equal(60, c.WithinMinutes));
        Assert.Contains("3 or more for one account within 60 minutes", Logbook_.FailedLogonGrouping(W), StringComparison.Ordinal);
    }

    [Fact]
    public void DomainControllerFailuresCountButSuccessesAndNormalPreAuthDoNot()
    {
        const string rule = "win-dc-auth-failures";
        Assert.Contains(rule, Rules(4771, "Security", Sec, "Kerberos pre-authentication failed. Account Information: Account Name: bob Network Information: Client Address: ::ffff:10.1.2.9 Additional Information: Failure Code: 0x18"));
        Assert.Contains(rule, Rules(4776, "Security", Sec, "The computer attempted to validate the credentials for an account. Logon Account: bob Source Workstation: WS01 Error Code: 0xC000006A"));
        Assert.Contains(rule, Rules(4768, "Security", Sec, "A Kerberos authentication ticket (TGT) was requested. Account Information: Account Name: bob Result Code: 0x6"));
        Assert.DoesNotContain(rule, Rules(4776, "Security", Sec, "The computer attempted to validate the credentials for an account. Logon Account: bob Source Workstation: WS01 Error Code: 0x0"));
        Assert.DoesNotContain(rule, Rules(4768, "Security", Sec, "A Kerberos authentication ticket (TGT) was requested. Account Information: Account Name: bob Result Code: 0x0"));
        Assert.DoesNotContain(rule, Rules(4768, "Security", Sec, "A Kerberos authentication ticket (TGT) was requested. Account Information: Account Name: bob Result Code: 0x19"));
    }

    [Fact]
    public void TheAccountAndAddressAreReadFromDomainControllerEvents()
    {
        Assert.Equal("bob", Fields.User("The computer attempted to validate the credentials for an account. Logon Account: bob Source Workstation: WS01 Error Code: 0xC000006A", true));
        const string k = "Kerberos pre-authentication failed. Account Information: Security ID: S-1-5-21-1 Account Name: alice Network Information: Client Address: ::ffff:10.1.2.9 Failure Code: 0x18";
        Assert.Equal("alice", Fields.User(k, true));
        Assert.Equal("10.1.2.9", Fields.SourceIp(k, true));
    }

    [Theory]
    [InlineData(4706, "Security", Sec, "win-domain-trust")]
    [InlineData(5142, "Security", Sec, "win-share-changed")]
    [InlineData(5376, "Security", Sec, "win-credential-backup")]
    [InlineData(4882, "Security", Sec, "win-certificate-services")]
    [InlineData(6273, "Security", Sec, "win-nps-denied")]
    [InlineData(4714, "Security", Sec, "win-kerberos-policy")]
    [InlineData(1024, "Microsoft-Windows-TerminalServices-RDPClient/Operational", "Microsoft-Windows-TerminalServices-ClientActiveXCore", "win-outbound-rdp")]
    [InlineData(2001, "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-Windows Defender", "win-defender-update-failed")]
    [InlineData(3004, "Microsoft-Windows-CodeIntegrity/Operational", "Microsoft-Windows-CodeIntegrity", "win-code-integrity-log")]
    [InlineData(400, "Microsoft-Windows-Kernel-PnP/Configuration", "Microsoft-Windows-Kernel-PnP", "win-device-configured")]
    [InlineData(2009, "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "Microsoft-Windows-Windows Firewall With Advanced Security", "win-firewall-failed")]
    [InlineData(1126, "System", "Microsoft-Windows-GroupPolicy", "win-gpo-errors")]
    [InlineData(7000, "System", "Service Control Manager", "win-service-failures")]
    [InlineData(1022, "Application", "MsiInstaller", "win-msi-installed")]
    [InlineData(25, "Microsoft-Windows-WindowsUpdateClient/Operational", "Microsoft-Windows-WindowsUpdateClient", "win-update-failures")]
    public void EventsAddedFromTheNsaListAreOnTheWatchlist(int id, string log, string provider, string rule) =>
        Assert.Contains(rule, Rules(id, log, provider, "text"));

    [Fact]
    public void EachEventIsReportedAsWhatItMeans()
    {
        const string def = "Microsoft-Windows-Windows Defender/Operational";
        // a Defender setting changing is not protection being switched off
        Assert.Equal(["win-defender-settings"], Rules(5007, def, "x", "Microsoft Defender Antivirus Configuration has changed."));
        Assert.Equal(["win-defender-settings"], Rules(5004, def, "x", "t"));
        Assert.Equal(["win-defender-disabled"], Rules(5001, def, "x", "Real-time protection is disabled."));
        Assert.Equal("low", W.Rules.Single(r => r.Id == "win-defender-settings").Severity);
        // the start of the "defences off, then high-risk activity" pattern needs a real switch-off
        Assert.DoesNotContain("win-defender-settings", W.Correlations.Single(c => c.Id == "corr-defense-off-then-activity").First);
        // a failed security intelligence update is not a failed scan, and not a medium finding on its own
        Assert.Equal(["win-defender-update-failed"], Rules(2001, def, "x", "Microsoft Defender Antivirus has encountered an error trying to update security intelligence. Update Source: Microsoft Update Server Error code: 0x8024402c"));
        Assert.Equal("low", W.Rules.Single(r => r.Id == "win-defender-update-failed").Severity);
        Assert.Equal(["win-defender-scan-failed"], Rules(1005, def, "x", "Microsoft Defender Antivirus scan has encountered an error and terminated."));
        Assert.Equal(["win-defender-action-failed"], Rules(1008, def, "x", "Microsoft Defender Antivirus has encountered an error when taking action on malware."));
        Assert.Equal("high", W.Rules.Single(r => r.Id == "win-defender-action-failed").Severity);
        Assert.Equal(["win-defender-quarantine"], Rules(1009, def, "x", "Microsoft Defender Antivirus has restored an item from quarantine."));
        // Hyper-V's own housekeeping is not a user-right change by a person
        Assert.Empty(Rules(4705, "Security", Sec, "A user right was removed. Subject: Account Name: SRV01$ Target Account: Account Name: S-1-5-83-0 Removed Right: User Right: SeServiceLogonRight"));
        Assert.Empty(Rules(4718, "Security", Sec, "System security access was removed from an account. Subject: Account Name: SRV01$ Account Modified: Account Name: S-1-5-83-0 Access Removed: SeServiceLogonRight"));
        Assert.Equal(["win-user-rights"], Rules(4704, "Security", Sec, "A user right was assigned. Subject: Account Name: bob Target Account: Account Name: S-1-5-21-1-2-3-1105 New Right: SeDebugPrivilege"));
        // routine at every start-up or shutdown: not an audit failure and not a policy change
        Assert.Equal(["win-startup-shutdown"], Rules(1100, "Security", "Microsoft-Windows-Eventlog", "The event logging service has shut down."));
        Assert.Empty(Rules(4902, "Security", Sec, "The Per-user audit policy table was created."));
        Assert.Equal(["win-object-auditing-changed"], Rules(4907, "Security", Sec, "Auditing settings on object were changed."));
        Assert.Equal(["win-audit-policy-changed"], Rules(4719, "Security", Sec, "System audit policy was changed."));
        Assert.Equal(["win-audit-loss"], Rules(1104, "Security", "Microsoft-Windows-Eventlog", "The security log is now full."));
        // 4663 is "an object was accessed"; only the removable-storage kind is about removable storage
        Assert.Empty(Rules(4663, "Security", Sec, "An attempt was made to access an object. Object Type: File Object Name: C:\\data\\x.txt"));
        var removable = $"MSWinEventLog\t1\tSecurity\t1\tMon Dec 01 10:00:00 2026\t4663\t{Sec}\tN/A\tN/A\tAudit Success\tWS01\tRemovable Storage\tAn attempt was made to access an object. Object Name: \\Device\\HarddiskVolume5\\x.txt";
        Assert.Equal(["win-removable-storage-access"], new RuleMatcher(W).Match(new MessageRow(1, DateTimeOffset.UtcNow, "10.0.0.1", "WS01", 6, 4663, removable, removable)).Select(x => x.Rule.Id).ToList());
        Assert.Equal(["win-usb"], Rules(6416, "Security", Sec, "A new external device was recognized by the system."));
    }

    [Fact]
    public void TheSameNumberInAnotherLogIsNotMistakenForIt()
    {
        // 2004 is "firewall rule added" in the firewall log and "reverting signatures" in Defender's; 3002 is code integrity or a Defender failure.
        Assert.Equal(["win-firewall-changed"], Rules(2004, "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "x", "t"));
        Assert.Empty(Rules(2004, "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-Windows Defender", "t"));
        Assert.Equal(["win-code-integrity-log"], Rules(3002, "Microsoft-Windows-CodeIntegrity/Operational", "x", "t"));
        Assert.Equal(["win-defender-protection-error"], Rules(3002, "Microsoft-Windows-Windows Defender/Operational", "x", "t"));
    }
}

public sealed class EventCoverageTests
{
    private static Syslog.Reports.Watchlist Load()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "src", "Syslog.Reports", "catalog", "watchlist.json")))
        {
            dir = Path.GetDirectoryName(dir);
        }
        return Syslog.Reports.Watchlist.Load(Path.Combine(dir!, "src", "Syslog.Reports", "catalog", "watchlist.json"));
    }

    private static string Snare(string log, int id, string source) => $"MSWinEventLog\t1\t{log}\t1\tMon Dec 01 10:00:00 2026\t{id}\t{source}\tN/A\tx\tH\t0\ttext";

    [Fact]
    public void EachListedEventIsSortedIntoOneOfFourGroups()
    {
        var listed = new List<(string, string, int, string, string)>
        {
            ("Account Usage", "Account Lockouts", 4740, "Security", "Microsoft-Windows-Security-Auditing"),
            ("Account Usage", "New User Account Created", 4720, "Security", "Microsoft-Windows-Security-Auditing"),
            ("Application Whitelisting", "Process Created", 4688, "Security", "Microsoft-Windows-Security-Auditing"),
            ("DNS", "DNS Query Complete", 3008, "Microsoft-Windows-DNS-Client/Operational", "Microsoft-Windows-DNS-Client"),
            ("Windows Defender Activities", "Reverting signatures", 2004, "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-Windows Defender"),
        };
        var seen = new Dictionary<int, long> { [4740] = 3, [4688] = 900, [2004] = 5, [9999] = 40 };
        var samples = new Dictionary<int, string>
        {
            [4740] = Snare("Security", 4740, "Microsoft-Windows-Security-Auditing"),
            [4688] = Snare("Security", 4688, "Microsoft-Windows-Security-Auditing"),
            [2004] = Snare("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", 2004, "fw"),      // the firewall's 2004, not Defender's
            [9999] = Snare("Application", 9999, "SomeApp"),
        };
        var c = Syslog.Api.CoverageQueries.BuildWindows(listed, Load(), seen, samples);
        string Status(int id) => c.Rows.Single(r => r.EventId == id && r.Category != "On the watchlist only").Status;
        Assert.True(c.LogNamesReadable);
        Assert.Equal("watched_arriving", Status(4740));
        Assert.Equal("watched_not_arriving", Status(4720));
        Assert.Equal("arriving_not_watched", Status(4688));
        Assert.Equal("neither", Status(3008));
        Assert.Equal("neither", Status(2004));
        Assert.NotNull(c.Rows.Single(r => r.EventId == 2004 && r.Category != "On the watchlist only").SeenElsewhere);
        // What the watchlist looks at beyond the list is shown too: the firewall's own 2004, and 4625.
        Assert.Equal("watched_arriving", c.Rows.Single(r => r.EventId == 2004 && r.Category == "On the watchlist only").Status);
        Assert.Contains(c.Rows, r => r.EventId == 4625 && r.Category == "On the watchlist only" && r.Status == "watched_not_arriving");
        Assert.Equal(9999, Assert.Single(c.Unwatched).EventId);     // 4688 is on the list; 2004 (firewall) has a rule
    }

    [Fact]
    public void WithoutTheSnareLayoutLogNamesAreReportedAsUnreadable()
    {
        var c = Syslog.Api.CoverageQueries.BuildWindows([("A", "Lockout", 4740, "Security", "x")], Load(),
            new Dictionary<int, long> { [4740] = 2 }, new Dictionary<int, string> { [4740] = "EventID=4740 A user account was locked out." });
        Assert.False(c.LogNamesReadable);
        Assert.Equal("watched_arriving", c.Rows[0].Status);
    }
}

public sealed class AuditDayTests
{
    private static DateOnly D(string s) => DateOnly.ParseExact(s, "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);

    [Fact]
    public void AuditWeeksStartOnTheAuditDay()
    {
        // Wednesday Dec 9 2026
        Assert.Equal(D("2026-12-07"), Syslog.Reports.ReportJobs.WeekStart(D("2026-12-09")));                          // Monday weeks, as before
        Assert.Equal(D("2026-12-09"), Syslog.Reports.ReportJobs.WeekStart(D("2026-12-09"), DayOfWeek.Wednesday));
        Assert.Equal(D("2026-12-02"), Syslog.Reports.ReportJobs.WeekStart(D("2026-12-08"), DayOfWeek.Wednesday));
        Assert.Equal(D("2026-12-06"), Syslog.Reports.ReportJobs.WeekStart(D("2026-12-09"), DayOfWeek.Sunday));
        Assert.Equal(DayOfWeek.Wednesday, Syslog.Reports.ReportJobs.ParseDay("wed"));
        Assert.Equal(DayOfWeek.Wednesday, Syslog.Reports.ReportJobs.ParseDay("Wednesday"));
        Assert.Equal(DayOfWeek.Monday, Syslog.Reports.ReportJobs.ParseDay("someday"));
    }

    [Fact]
    public void PacketsOnDifferentAuditDaysNeverShareAName()
    {
        Assert.Equal("2026-W49", Syslog.Reports.ReportJobs.WeekLabel(D("2026-11-30")));          // Monday week: the ISO week, unchanged
        Assert.Equal("2026-W49-Wed", Syslog.Reports.ReportJobs.WeekLabel(D("2026-12-02")));      // the bridging Wednesday week in the same ISO week
        Assert.Equal("2026-W50-Wed", Syslog.Reports.ReportJobs.WeekLabel(D("2026-12-09")));
    }

    [Fact]
    public void TheNextPacketIsOnTheNextAuditDayAtTheWeeklyTime()
    {
        var ctx = Syslog.Api.ApiContext.Default(Path.GetTempPath()) with { Reports = new Syslog.Reports.ReportSettings { WeeklyDay = "Wed", WeeklyAt = "06:30" } };
        Assert.Equal(new DateTime(2026, 12, 9, 6, 30, 0), Syslog.Api.ConsoleQueries.NextWeekly(ctx, new DateTime(2026, 12, 9, 5, 0, 0)).DateTime);     // early on the audit day
        Assert.Equal(new DateTime(2026, 12, 16, 6, 30, 0), Syslog.Api.ConsoleQueries.NextWeekly(ctx, new DateTime(2026, 12, 9, 10, 0, 0)).DateTime);   // later that day
        Assert.Equal(new DateTime(2026, 12, 14, 6, 30, 0), Syslog.Api.ConsoleQueries.NextWeekly(ctx with { Reports = new Syslog.Reports.ReportSettings { WeeklyDay = "Mon", WeeklyAt = "06:30" } }, new DateTime(2026, 12, 9, 10, 0, 0)).DateTime);
    }
}
