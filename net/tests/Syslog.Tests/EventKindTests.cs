using System.Text;
using Npgsql;
using Syslog.Api;
using Syslog.Core;
using Syslog.Reports;
using Xunit;

namespace Syslog.Tests;

public sealed class EventKindTests
{
    private static Watchlist Load()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "src", "Syslog.Reports", "catalog", "watchlist.json")))
        {
            dir = Path.GetDirectoryName(dir);
        }
        return Watchlist.Load(Path.Combine(dir!, "src", "Syslog.Reports", "catalog", "watchlist.json"));
    }

    private static readonly Watchlist W = Load();

    private static (Shape Shape, SyslogRecord Rec) Parse(string frame)
    {
        var r = SyslogParser.Parse(Encoding.UTF8.GetBytes(frame), "10.0.0.21");
        return (EventKinds.ShapeOf(r.AppName, r.MsgId, r.Message), r);
    }

    private static List<string> RulesFor(string frame) =>
        new RuleMatcher(W).Match(new MessageRow(1, DateTimeOffset.UtcNow, "10.0.0.21", "h", 6, null, "", frame)).Select(x => x.Rule.Id).ToList();

    [Fact]
    public void EveryExampleIsRecognisedAsItsOwnKind()
    {
        Assert.True(EventKinds.All.Count > 60);
        foreach (var k in EventKinds.All)
        {
            Assert.NotEmpty(k.Examples);
            foreach (var e in k.Examples)
            {
                var (shape, rec) = Parse(e);
                Assert.Null(rec.EventId);
                Assert.True(EventKinds.Classify(shape)?.Id == k.Id, $"{k.Id}: example was recognised as {EventKinds.Classify(shape)?.Id ?? "nothing"} ({shape})");
            }
        }
    }

    [Fact]
    public void EveryShippedRhelAndNetworkRuleHasAKindItLooksAt()
    {
        var examples = EventKinds.All.SelectMany(k => k.Examples).ToList();
        foreach (var r in W.Rules.Where(r => !r.IsWindows && r.Text is not null && r.Flag != "silence"))
        {
            Assert.True(examples.Any(e => r.Text!.IsMatch(e)), $"no listed kind has an example that rule {r.Id} matches");
        }
    }

    [Theory]
    [InlineData("ssh-failed", "rhel-ssh-failures")]
    [InlineData("faillock", "rhel-faillock")]
    [InlineData("audit-lockout", "rhel-faillock")]
    [InlineData("audit-auth-failed", "rhel-ssh-failures")]
    [InlineData("sudo-refused", "rhel-sudo-failed")]
    [InlineData("sudo-command", "rhel-sudo-used")]
    [InlineData("su-session", "rhel-su-root")]
    [InlineData("account-tools", "rhel-account-mgmt")]
    [InlineData("audit-identity", "rhel-identity-files")]
    [InlineData("audit-sudoers", "rhel-sudoers-changed")]
    [InlineData("audit-mount", "rhel-mounts")]
    [InlineData("audit-privileged", "rhel-privileged-exec")]
    [InlineData("audit-perm-mod", "rhel-perm-changes")]
    [InlineData("audit-access", "rhel-access-denied")]
    [InlineData("audit-delete", "rhel-file-deletes")]
    [InlineData("audit-modules", "rhel-kernel-modules")]
    [InlineData("audit-time", "rhel-time-change")]
    [InlineData("audit-sshd-config", "rhel-ssh-config")]
    [InlineData("audit-daemon-stop", "rhel-auditd-stopped")]
    [InlineData("audit-config-change", "rhel-audit-config")]
    [InlineData("audit-selinux-status", "rhel-selinux-disabled")]
    [InlineData("audit-avc", "rhel-selinux-denials")]
    [InlineData("audit-software", "rhel-software")]
    [InlineData("audit-boot", "rhel-boot-shutdown")]
    [InlineData("aide", "rhel-aide")]
    [InlineData("antivirus", "rhel-av")]
    [InlineData("kernel-errors", "rhel-kernel-errors")]
    // new in this release
    [InlineData("audit-usb", "rhel-usb")]
    [InlineData("kernel-usb-storage", "rhel-usb")]
    [InlineData("audit-fapolicyd", "rhel-app-blocked")]
    [InlineData("fapolicyd-lines", "rhel-app-blocked")]
    [InlineData("cron-edit", "rhel-cron-changed")]
    [InlineData("audit-cron", "rhel-cron-changed")]
    [InlineData("service-failed", "rhel-service-failures")]
    [InlineData("log-loss", "rhel-log-loss")]
    [InlineData("net-login-failed", "net-login-failed")]
    [InlineData("net-quiet-mode", "net-login-blocked")]
    [InlineData("net-enable", "net-login-failed")]
    [InlineData("net-snmp-auth", "net-snmp-auth-failed")]
    [InlineData("net-config", "net-config-changed")]
    [InlineData("net-port-security", "net-port-security")]
    public void TheRuleMeantForAKindFiresOnItsExample(string kind, string rule)
    {
        var k = EventKinds.All.Single(x => x.Id == kind);
        Assert.Contains(k.Examples, e => RulesFor(e).Contains(rule));
    }

    [Fact]
    public void LoadingTheAuditRulesAtBootIsNotReportedAsTheEventsThoseRulesWatchFor()
    {
        // At every boot auditd logs one CONFIG_CHANGE per rule, each naming the rule's key.
        const string boot = "<86>Dec  9 10:00:00 rhel01 audisp-syslog[900]: type=CONFIG_CHANGE msg=audit(1765292400.123:5): auid=4294967295 ses=4294967295 subj=system_u:system_r:unconfined_service_t:s0 op=add_rule key=\"identity\" list=4 res=1";
        var rules = RulesFor(boot);
        Assert.Equal(["rhel-audit-config"], rules);
        foreach (var key in new[] { "identity", "actions", "perm_mod", "delete", "module_chng", "privileged-mount", "perm_access", "time-change", "sshd_config" })
        {
            Assert.Equal(["rhel-audit-config"], RulesFor(boot.Replace("identity", key, StringComparison.Ordinal)));
        }
        Assert.Equal("audit-config-change", EventKinds.Classify(Parse(boot).Shape)?.Id);
    }

    [Fact]
    public void OnlyARealLockoutIsReportedAsFaillock()
    {
        const string h = "<86>Dec  9 10:00:00 rhel01 ";
        // every successful login names pam_faillock among the modules that approved it
        Assert.DoesNotContain("rhel-faillock", RulesFor(h + "audisp-syslog[900]: type=USER_ACCT msg=audit(1765292400.123:456): pid=2211 uid=0 auid=4294967295 msg='op=PAM:accounting grantors=pam_faillock,pam_unix,pam_localuser acct=\"bob\" exe=\"/usr/sbin/sshd\" hostname=10.0.0.5 addr=10.0.0.5 terminal=ssh res=success'"));
        Assert.DoesNotContain("rhel-faillock", RulesFor(h + "audisp-syslog[900]: type=USER_AUTH msg=audit(1765292400.123:457): pid=2211 uid=0 msg='op=PAM:authentication grantors=pam_faillock,pam_unix acct=\"bob\" exe=\"/usr/sbin/sshd\" res=success'"));
        Assert.DoesNotContain("rhel-faillock", RulesFor(h + "audisp-syslog[900]: type=PATH msg=audit(1765292400.123:458): item=0 name=\"/var/run/faillock/bob\" inode=1 nametype=NORMAL"));
        Assert.DoesNotContain("rhel-faillock", RulesFor(h + "sshd[2211]: pam_faillock(sshd:auth): User unknown"));
        Assert.DoesNotContain("rhel-faillock", RulesFor(h + "sudo[3100]:      bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/sbin/faillock --user carol --reset"));
        // the real thing
        Assert.Contains("rhel-faillock", RulesFor(h + "sshd[2211]: pam_faillock(sshd:auth): Consecutive login failures for user bob account temporarily locked"));
        Assert.Contains("rhel-faillock", RulesFor(h + "audisp-syslog[900]: type=RESP_ACCT_LOCK msg=audit(1765292400.123:459): pid=2211 uid=0 msg='pam_faillock uid=1001 exe=\"/usr/sbin/sshd\" hostname=10.0.0.5 addr=10.0.0.5 terminal=ssh res=success'"));
    }

    [Fact]
    public void KeyedAuditEventsGoByTheirKeyExactNameFirst()
    {
        string K(string key) => EventKinds.Classify(new Shape("audit", null, null, "SYSCALL", key, null, null))?.Id ?? "none";
        Assert.Equal("audit-sudoers", K("privileged-actions"));          // not "privileged ..."
        Assert.Equal("audit-mount", K("privileged-mount"));
        Assert.Equal("audit-privileged", K("privileged-passwd"));
        Assert.Equal("audit-privileged", K("priv_cmd"));
        Assert.Equal("none", K("crontab"));                              // "cron" must not swallow other words
        Assert.Equal("none", K("my_site_key"));
        Assert.Equal("audit key \"my_site_key\"", EventKinds.Label(new Shape("audit", null, null, "SYSCALL", "my_site_key", null, null)));
        Assert.Equal("audit-supporting", EventKinds.Classify(new Shape("audit", null, null, "SYSCALL", null, null, null))?.Id);
    }

    [Fact]
    public void CoverageSortsKindsIntoGroupsAndNamesLinuxSendersWithoutAuditRecords()
    {
        var failed = Parse(EventKinds.All.Single(k => k.Id == "ssh-failed").Examples[0]).Shape;
        var session = Parse(EventKinds.All.Single(k => k.Id == "ssh-session").Examples[0]).Shape;
        var odd = new Shape("other", "myapp", null, null, null, null, null);
        var mine = new Shape("other", "backupd", null, null, null, null, null);
        var cisco = Parse(EventKinds.All.Single(k => k.Id == "net-login-failed").Examples[0]).Shape;
        var t = new DateTime(2026, 12, 9, 15, 0, 0, DateTimeKind.Utc);
        var shapes = new List<ShapeCount> { new(failed, 12, t), new(session, 300, t), new(odd, 50, t), new(mine, 7, t), new(cisco, 4, t) };
        var newest = new Dictionary<Shape, MessageRow>
        {
            [odd] = new(1, t, "10.0.0.31", "rhel02", 6, null, "started worker 4", "<30>Dec  9 10:00:00 rhel02 myapp[1]: started worker 4"),
            [mine] = new(2, t, "10.0.0.31", "rhel02", 6, null, "x", "<30>Dec  9 10:00:00 rhel02 backupd[1]: Failed password for root from 10.9.9.9 port 1 ssh2"),
        };
        var senders = new List<SenderCount>
        {
            new("10.0.0.21", "rhel01", "other", 300), new("10.0.0.21", "rhel01", "audit", 900),
            new("10.0.0.31", "rhel02", "other", 69),
            new("10.0.0.2", "sw1", "cisco", 4), new("10.0.0.2", "sw1", "other", 1),
            new("10.0.0.50", "WS01", "windows", 5000), new("10.0.0.50", "WS01", "other", 3),
        };
        var p = CoverageQueries.BuildOthers(W, shapes, newest, senders, HostNames.None);
        var rhel = p.Single(x => x.Key == "rhel");
        var net = p.Single(x => x.Key == "network");
        Assert.Equal("watched_arriving", rhel.Rows.Single(r => r.Name == "SSH login failed").Status);
        Assert.Equal(12, rhel.Rows.Single(r => r.Name == "SSH login failed").Seen);
        Assert.Equal("arriving_not_watched", rhel.Rows.Single(r => r.Name == "SSH session opened or closed").Status);
        Assert.Equal("watched_not_arriving", rhel.Rows.Single(r => r.Name == "Account locked after repeated failures (faillock)").Status);
        // a program the list does not know: a row when a rule matches its newest message, otherwise "on neither list"
        Assert.Equal("watched_arriving", rhel.Rows.Single(r => r.Name == "backupd").Status);
        Assert.Equal("myapp", Assert.Single(rhel.Unwatched).Label);
        Assert.Equal(369, rhel.Messages);
        Assert.Equal(2, rhel.Senders);                        // the switch and the Windows host are not Linux senders
        Assert.Equal(1, rhel.AuditSenders);
        Assert.Equal(0, rhel.AuditMessages);                  // none of the shapes above is an audit record
        Assert.Equal("10.0.0.31", Assert.Single(rhel.NoAuditRecords).Ip);
        Assert.Equal("watched_arriving", net.Rows.Single(r => r.Name == "Login failed").Status);
        Assert.Equal(1, net.Senders);
        Assert.Equal(4, net.Messages);
        Assert.DoesNotContain(rhel.Rows.Concat(net.Rows), r => r.Category == "On the watchlist only");
    }

    [Fact]
    [Trait("Category", "Database")]
    public async Task TheDatabaseRecognisesMessagesExactlyAsTheProgramDoes()
    {
        // The administrator connection: the writer role may not create the temporary table this uses.
        var writer = Environment.GetEnvironmentVariable("SYSLOG_TEST_ADMIN");
        Assert.False(string.IsNullOrEmpty(writer), "Set SYSLOG_TEST_ADMIN to a TEST database, or run: dotnet test --filter Category!=Database");
        var frames = EventKinds.All.SelectMany(k => k.Examples).Concat(
        [
            "<30>Dec  9 10:00:00 rhel01 myapp[1]: nothing special",
            "<30>Dec  9 10:00:00 rhel01 SSHD[1]: Failed password for bob from 10.0.0.5 port 1 ssh2",
            "<30>Dec  9 10:00:00 rhel01 audisp-syslog[9]: node=rhel01 type=SYSCALL msg=audit(1.1:1): arch=c000003e syscall=2 key=(null)",
            "<30>Dec  9 10:00:00 rhel01 audisp-syslog[9]: type=SYSCALL msg=audit(1.1:1): arch=c000003e syscall=2 key=\"my_site_key\"\u001dARCH=x86_64",
            "<30>Dec  9 10:00:00 rhel01 audisp-syslog[9]: type=USER_AUTH msg=audit(1.1:1): pid=1 msg='op=PAM:authentication acct=\"bob\" res=success'",
            "<189>46: *Dec  9 10:00:00.123: %OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.1 on Gi0/1 from FULL to DOWN",
            "<30>Dec  9 10:00:00 rhel01 a-very-long-program-name-that-goes-on-and-on-past-forty-chars[1]: hello",
            "no header at all",
        ]).ToList();
        await using var c = new NpgsqlConnection(writer);
        await c.OpenAsync();
        await using (var mk = new NpgsqlCommand("CREATE TEMP TABLE kind_probe (received_at timestamptz, hostname text, source_ip inet, app_name text, msg_id text, message text, event_id int)", c))
        {
            await mk.ExecuteNonQueryAsync();
        }
        var expected = new List<Shape>();
        for (var i = 0; i < frames.Count; i++)
        {
            var (shape, rec) = Parse(frames[i]);
            expected.Add(shape);
            await using var ins = new NpgsqlCommand("INSERT INTO kind_probe VALUES (now() - make_interval(secs => @i), 'h', '10.0.0.21', @a, @m, @t, NULL)", c);
            ins.Parameters.AddWithValue("i", (double)i);
            ins.Parameters.AddWithValue("a", (object?)rec.AppName ?? DBNull.Value);
            ins.Parameters.AddWithValue("m", (object?)rec.MsgId ?? DBNull.Value);
            ins.Parameters.AddWithValue("t", (object?)rec.Message ?? DBNull.Value);
            await ins.ExecuteNonQueryAsync();
        }
        var sql = EventKinds.ShapeSql.Replace("syslog.messages", "kind_probe", StringComparison.Ordinal);
        await using var cmd = new NpgsqlCommand($"SELECT cls, app, mid, atype, akey, res, tag FROM ({sql}) s ORDER BY received_at DESC", c);
        cmd.Parameters.AddWithValue("d", 1);
        await using var r = await cmd.ExecuteReaderAsync();
        string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
        var n = 0;
        while (await r.ReadAsync())
        {
            var got = new Shape(r.GetString(0), S(1), S(2), S(3), S(4), S(5), r.IsDBNull(6) ? null : r.GetInt32(6));
            Assert.True(got == expected[n], $"frame {n}: database says {got}, program says {expected[n]}\n{frames[n]}");
            n++;
        }
        Assert.Equal(frames.Count, n);
    }
}

/// <summary>The formats NXLog can send Windows events in, and what the rules make of each.</summary>
public sealed class NxlogFormatTests
{
    private static readonly Watchlist W = Watchlist.Load(Find());

    private static string Find()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "src", "Syslog.Reports", "catalog", "watchlist.json")))
        {
            dir = Path.GetDirectoryName(dir);
        }
        return Path.Combine(dir!, "src", "Syslog.Reports", "catalog", "watchlist.json");
    }

    // The description as Windows writes it: line breaks and tabs.
    private const string Body = "An account failed to log on.\r\n\r\nSubject:\r\n\tSecurity ID:\t\tS-1-0-0\r\n\tAccount Name:\t\t-\r\n\r\nLogon Type:\t\t\t3\r\n\r\nAccount For Which Logon Failed:\r\n\tSecurity ID:\t\tS-1-0-0\r\n\tAccount Name:\t\tbob\r\n\tAccount Domain:\t\tCORP\r\n\r\nNetwork Information:\r\n\tWorkstation Name:\tWS01\r\n\tSource Network Address:\t10.1.2.9\r\n\tSource Port:\t\t50000";

    private static (SyslogRecord Rec, List<Hit> Hits, List<string> Rules) Run(string frame)
    {
        var rec = SyslogParser.Parse(Encoding.UTF8.GetBytes(frame), "10.9.9.9");
        var row = new MessageRow(1, DateTimeOffset.UtcNow, "10.9.9.9", rec.Hostname ?? "", 6, rec.EventId, rec.Message ?? "", frame.Replace('\r', ' ').Replace('\n', ' '));
        var m = new RuleMatcher(W).Match(row).ToList();
        return (rec, m.Select(x => RuleMatcher.ToHit(row, x.Rule, x.Text)).ToList(), m.Select(x => x.Rule.Id).ToList());
    }

    [Fact]
    public void TheLineBuiltByTheSiteNxlogConfigIsReadInFull()
    {
        // '<' + pri + '>' + time + ' ' + host + ' MSWinEventLog' TAB sev TAB channel TAB record TAB time TAB id TAB source TAB account TAB 'N/A' TAB type TAB host TAB category TAB message
        var frame = "<107>Dec 09 10:00:00 WS01 MSWinEventLog\t3\tSecurity\t98765\tWed Dec 09 10:00:00 2026\t4625\tMicrosoft-Windows-Security-Auditing\tN/A\tN/A\tAudit Failure\tWS01\tLogon\t" + Body;
        var (rec, hits, rules) = Run(frame);
        Assert.Equal(4625, rec.EventId);
        Assert.Equal("WS01", rec.Hostname);
        Assert.Equal(("Security", "Microsoft-Windows-Security-Auditing"), Fields.WindowsOrigin(rec.Message!));
        Assert.Contains("win-logon-failures-burst", rules);
        Assert.All(hits, h => { Assert.Equal("bob", h.User); Assert.Equal("10.1.2.9", h.Ip); });

        var system = "<110>Dec 09 10:00:00 WS01 MSWinEventLog\t6\tSystem\t555\tWed Dec 09 10:00:00 2026\t7045\tService Control Manager\tN/A\tN/A\tINFO\tWS01\tN/A\tA service was installed in the system.\r\n\r\nService Name:  Foo";
        Assert.Equal(["win-service-installed"], Run(system).Rules);
        var defender = "<107>Dec 09 10:00:00 WS01 MSWinEventLog\t3\tMicrosoft-Windows-Windows Defender/Operational\t77\tWed Dec 09 10:00:00 2026\t1116\tMicrosoft-Windows-Windows Defender\tN/A\tN/A\tWARNING\tWS01\tN/A\tMicrosoft Defender Antivirus has detected malware.";
        Assert.Equal(["win-defender-detection"], Run(defender).Rules);
        var pnp = "<110>Dec 09 10:00:00 WS01 MSWinEventLog\t6\tMicrosoft-Windows-Kernel-PnP/Configuration\t78\tWed Dec 09 10:00:00 2026\t400\tMicrosoft-Windows-Kernel-PnP\tN/A\tN/A\tINFO\tWS01\tN/A\tDevice USB\\VID_0781 was configured.";
        Assert.Equal(["win-usb"], Run(pnp).Rules);
    }

    [Fact]
    public void JsonEventsGiveTheSameAccountAddressAndLogName()
    {
        var json = Body.Replace("\r", "\\r", StringComparison.Ordinal).Replace("\n", "\\n", StringComparison.Ordinal).Replace("\t", "\\t", StringComparison.Ordinal);
        var frame = "<11>Dec  9 10:00:00 WS01 Microsoft-Windows-Security-Auditing[624]: {\"EventTime\":\"2026-12-09 10:00:00\",\"Hostname\":\"WS01\",\"EventID\":4625,\"SourceName\":\"Microsoft-Windows-Security-Auditing\",\"Channel\":\"Security\",\"Message\":\"" + json + "\",\"LogonType\":\"3\"}";
        var (rec, hits, rules) = Run(frame);
        Assert.Equal(4625, rec.EventId);
        Assert.Equal(("Security", "Microsoft-Windows-Security-Auditing"), Fields.WindowsOrigin(rec.Message!));
        Assert.Contains("win-logon-failures-burst", rules);
        Assert.All(hits, h => { Assert.Equal("bob", h.User); Assert.Equal("10.1.2.9", h.Ip); });
        Assert.StartsWith("An account failed to log on. Subject: Security ID: S-1-0-0", Fields.WindowsText(rec.Message!), StringComparison.Ordinal);
    }

    [Fact]
    public void PlainSyslogFormatsCarryNoEventNumberSoWindowsRulesCannotSeeThem()
    {
        // to_syslog_bsd() sends only the description. Recorded here so the limit is known, not discovered.
        var (rec, _, rules) = Run("<11>Dec  9 10:00:00 WS01 Microsoft-Windows-Security-Auditing[624]: An account failed to log on. Account Name: bob");
        Assert.Null(rec.EventId);
        Assert.Empty(rules);
    }
}
