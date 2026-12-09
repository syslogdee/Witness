using System.Text.Json.Nodes;
using Syslog.Ops;
using Syslog.Reports;
using Xunit;

namespace Syslog.Tests;

/// <summary>Upgrade settings merge, config.ini import, host names, logbook items, the catalog.</summary>
public class ReleaseSixTests
{
    private const string OldIni = """
        ; Syslog Server
        [server]
        udp_port = 514
        [hostname]
        dns_lookups = true
        ; 10.42.42.99 = commented-out
        10.42.42.50 = rhel8-server
        10.42.42.10 = dc01
        [email]
        enabled = true
        smtp_server = localhost
        smtp_port = 25
        smtp_tls = false
        username =
        password =
        from_address = syslog-server@corp.local
        to_addresses = admin1@corp.local, admin2@corp.local
        """;

    [Fact]
    public void Merge_adds_new_sections_and_keys_and_keeps_every_existing_value()
    {
        const string installed = """{ "Database": { "ConnectionString": "Host=x;Password=secret" }, "Udp": { "Port": 5514 } }""";
        const string shipped = """{ "Database": { "ConnectionString": "CHANGE_ME", "BatchSize": 2000 }, "Udp": { "Port": 514, "Enabled": true }, "Backup": { "Enabled": false } }""";
        var r = SettingsMerge.Merge(installed, shipped);
        var j = JsonNode.Parse(r.Json)!;
        Assert.Equal("Host=x;Password=secret", j["Database"]!["ConnectionString"]!.GetValue<string>());
        Assert.Equal(2000, j["Database"]!["BatchSize"]!.GetValue<int>());
        Assert.Equal(5514, j["Udp"]!["Port"]!.GetValue<int>());
        Assert.True(j["Udp"]!["Enabled"]!.GetValue<bool>());
        Assert.False(j["Backup"]!["Enabled"]!.GetValue<bool>());
        Assert.Equal(["added Database:BatchSize", "added Udp:Enabled", "added Backup"], r.Changes);
        Assert.Empty(SettingsMerge.Merge(r.Json, shipped).Changes);   // running it again changes nothing
    }

    [Fact]
    public void Email_and_host_names_are_imported_from_config_ini_once()
    {
        var ini = SettingsMerge.ReadIni(OldIni);
        var s = JsonNode.Parse("""{ "Email": { "Enabled": false, "From": "", "To": [] } }""")!.AsObject();
        var done = SettingsMerge.ImportEmail(s, ini);
        Assert.Single(done);
        Assert.True(s["Email"]!["Enabled"]!.GetValue<bool>());
        Assert.Equal("localhost", s["Email"]!["Server"]!.GetValue<string>());
        Assert.Equal("None", s["Email"]!["Security"]!.GetValue<string>());
        Assert.Equal("syslog-server@corp.local", s["Email"]!["From"]!.GetValue<string>());
        Assert.Equal(["admin1@corp.local", "admin2@corp.local"], s["Email"]!["To"]!.AsArray().Select(x => x!.GetValue<string>()));
        Assert.Empty(SettingsMerge.ImportEmail(s, ini));   // already set: never overwritten

        Assert.Single(SettingsMerge.ImportAliases(s, ini));
        Assert.Equal("rhel8-server", s["Hosts"]!["Aliases"]!["10.42.42.50"]!.GetValue<string>());
        Assert.Null(s["Hosts"]!["Aliases"]!["10.42.42.99"]);           // commented out
        Assert.Null(s["Hosts"]!["Aliases"]!["dns_lookups"]);           // not an address
        Assert.Empty(SettingsMerge.ImportAliases(s, ini));
    }

    [Fact]
    public void Host_names_alias_first_then_message_then_address()
    {
        var n = new HostNames(new HostSettings { ReverseDns = false, Aliases = new(StringComparer.OrdinalIgnoreCase) { ["10.0.0.5"] = "dc01" } });
        Assert.Equal("dc01", n.Name("10.0.0.5", "WIN-XYZ"));
        Assert.Equal("web01", n.Name("10.0.0.6", "web01.corp.local"));
        Assert.Equal("10.0.0.7", n.Name("10.0.0.7", null));
        Assert.Equal("10.0.0.8", n.Name("10.0.0.8", "-"));
        Assert.Equal("web01.corp.local", HostNames.None.Name("10.0.0.6", "web01.corp.local"));
    }

    [Theory]
    [InlineData("CN=tempsvc,OU=Users,DC=corp,DC=local", "tempsvc")]
    [InlineData("CN=tempsvc", "tempsvc")]
    [InlineData("jdoe", "jdoe")]
    [InlineData(null, null)]
    public void Directory_style_account_names_are_shortened(string? raw, string? expected) => Assert.Equal(expected, Analyzer.CleanUser(raw));

    [Fact]
    public void Host_log_file_names_are_safe()
    {
        var h = new HostLogs("Host=x", new HostLogSettings { Directory = "base" }, HostNames.None);
        Assert.Equal(Path.Combine("base", "a_b_c", "syslog_2026-12-01.log"), h.FilePath("a:b/c", new DateOnly(2026, 12, 1)));
        Assert.Equal(Path.Combine("base", "unknown", "syslog_2026-12-01.log"), h.FilePath(" ", new DateOnly(2026, 12, 1)));
    }

    private static readonly DateTimeOffset T = new(2026, 12, 1, 15, 0, 0, TimeSpan.Zero);

    private static Finding F(string id, string sev, string? user, DateTimeOffset first, DateTimeOffset last, string flag = "always") =>
        new(new WatchRule { Id = id, Title = id, Severity = sev, Flag = flag }, "x", "WIN-DC01", user, "10.1.3.77", first, last, 1, "once", null);

    [Fact]
    public void Logbook_items_join_lockouts_and_success_to_the_failure_burst()
    {
        var items = Logbook_.Items(
        [
            F("win-logon-failures-burst", "high", "jdoe", T, T.AddMinutes(4), "threshold"),
            F("win-lockout", "high", "JDOE", T.AddMinutes(6), T.AddMinutes(6)),
            F("corr-failures-then-success-account", "high", "jdoe", T, T.AddMinutes(10), "correlation"),
            F("win-special-privileges", "low", "admin", T, T),
        ]);
        Assert.Equal(2, items.Count);                                    // the burst and the lockout; low left out; the correlation merged
        Assert.Contains("LOCKED OUT", items[0].What, StringComparison.Ordinal);
        Assert.Contains("SUCCESSFUL", items[0].What, StringComparison.Ordinal);
        Assert.Equal("win-lockout", items[1].What);
        var csv = Logbook_.ItemsCsv(items);
        Assert.StartsWith("when_local,system,account,source,what_happened,count,severity,nist,action_taken\n", csv, StringComparison.Ordinal);
    }

    [Fact]
    public void Shipped_catalog_loads_and_bad_correlations_are_refused()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "watchlist.json");
        var w = Watchlist.Load(File.Exists(path) ? path : Path.Combine("..", "..", "..", "..", "..", "src", "Syslog.Reports", "catalog", "watchlist.json"));
        Assert.Equal(5, w.Correlations.Count);
        var burst = w.Rules.Single(r => r.Id == "win-logon-failures-burst");
        Assert.Equal(3, burst.Threshold!.Count);
        Assert.Equal(60, burst.Threshold.WindowMinutes);

        w.Correlations.Add(new Correlation { Id = "bad", Title = "x", Kind = "sequence", First = ["no-such-rule"], Then = ["win-lockout"], Same = ["user"] });
        Assert.Contains(w.Validate(), p => p.Contains("no rule called no-such-rule", StringComparison.Ordinal));
    }
}

/// <summary>Real-time alerts: wording, the notifier file.</summary>
public class AlertTests
{
    private static AlertInfo A(long id, string sev, string? account = "jdoe", bool acked = false) =>
        new(id, new DateTimeOffset(2026, 12, 8, 22, 0, 0, TimeSpan.Zero), "win-lockout", "Account locked out", sev, "WIN-DC01", account, "10.1.3.77",
            new DateTimeOffset(2026, 12, 8, 21, 59, 0, TimeSpan.Zero), new DateTimeOffset(2026, 12, 8, 21, 59, 30, TimeSpan.Zero), 1, "once", "raw text", "AC-7",
            acked ? DateTimeOffset.UtcNow : null, acked ? "M" : null);

    [Fact]
    public void Headline_names_account_system_and_source()
    {
        Assert.Equal("Account locked out: jdoe on WIN-DC01 from 10.1.3.77", A(1, "high").Headline);
        Assert.Equal("Account locked out: WIN-DC01 from 10.1.3.77", A(1, "high", account: null).Headline);
    }

    [Fact]
    public void Email_has_subject_fields_and_one_time_when_within_a_minute()
    {
        var (subject, html, text) = AlertEngine.Email(A(7, "high"), "SRV");
        Assert.Equal("[ALERT high] Witness: Account locked out: jdoe on WIN-DC01 from 10.1.3.77", subject);
        Assert.Contains("NIST SP 800-53: AC-7", text, StringComparison.Ordinal);
        Assert.DoesNotContain(" to ", text.Split('\n').First(l => l.StartsWith("When", StringComparison.Ordinal)), StringComparison.Ordinal);
        Assert.Contains("alerts ack 7", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Notifier_file_keeps_only_the_chosen_severities()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(dir.FullName, "alerts.json");
            AlertEngine.WriteNotifierFile(path, [A(3, "high"), A(2, "medium", acked: true), A(1, "low")], "medium");
            var j = JsonNode.Parse(File.ReadAllText(path))!;
            var ids = j["alerts"]!.AsArray().Select(a => a!["id"]!.GetValue<long>()).ToList();
            Assert.Equal([3L, 2L], ids);
            Assert.True(j["alerts"]![1]!["acknowledged"]!.GetValue<bool>());
            Assert.NotNull(j["written"]);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }
}
