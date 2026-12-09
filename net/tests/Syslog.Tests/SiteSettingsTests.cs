using HotChocolate;
using Microsoft.AspNetCore.Http;
using Syslog.Api;
using Syslog.Reports;
using Xunit;
using Path = System.IO.Path;

namespace Syslog.Tests;

/// <summary>What an administrator can change from the console: the report schedule and the site's watchlist choices.</summary>
public sealed class SiteSettingsTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("witness-site-").FullName;
    private readonly SystemEventWriter _sys = new("Host=127.0.0.1;Port=1;Timeout=1;Username=x;Password=x");   // nowhere: writing the log is best-effort
    private readonly HttpContextAccessor _http = new();
    private readonly SiteMutations _m = new();

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static string Catalog()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "src", "Syslog.Reports", "catalog", "watchlist.json")))
        {
            dir = Path.GetDirectoryName(dir);
        }
        return Path.Combine(dir!, "src", "Syslog.Reports", "catalog", "watchlist.json");
    }

    private ApiContext Ctx(bool emailOn = false) => ApiContext.Default(_dir) with
    {
        WatchlistFile = Catalog(), WatchlistSiteFile = Path.Combine(_dir, "watchlist-site.json"),
        Reports = new ReportSettings(), Email = new EmailSettings { Enabled = emailOn, To = ["old@example.com"] },
    };

    private static Watchlist Loaded(ApiContext ctx) => Watchlist.Load(ctx.WatchlistFile, ctx.WatchlistSiteFile);

    [Fact]
    public void TheScheduleChangesAtOnceAndSurvivesARestart()
    {
        var ctx = Ctx(emailOn: true);
        var r = _m.SetSchedule(ctx, _sys, _http, auditDay: "wednesday", weeklyAt: "07:15", recipients: [" a@example.com ", "b@example.com", "A@example.com", ""]);
        Assert.Equal("Wednesday", r.AuditDay);
        // the service's own settings objects were changed, so the scheduler and the mailer see it without a restart
        Assert.Equal("Wed", ctx.Reports.WeeklyDay);
        Assert.Equal("07:15", ctx.Reports.WeeklyAt);
        Assert.Equal("06:00", ctx.Reports.DailyAt);                                  // not mentioned: left alone
        Assert.Equal(["a@example.com", "b@example.com"], ctx.Email.To);
        // a restart reads appsettings.json again, then lays the saved choices over it
        var reports = new ReportSettings();
        var email = new EmailSettings { Enabled = true, To = ["old@example.com"] };
        Assert.True(SiteSettingsFile.Apply(reports, email, ctx.SiteSettingsPath));
        Assert.Equal(("Wed", "07:15", "06:00"), (reports.WeeklyDay, reports.WeeklyAt, reports.DailyAt));
        Assert.Equal(["a@example.com", "b@example.com"], email.To);
        // a second change keeps the first
        _m.SetSchedule(ctx, _sys, _http, dailyAt: "05:30", emailDaily: false);
        Assert.Equal(("Wed", "05:30", false), (ctx.Reports.WeeklyDay, ctx.Reports.DailyAt, ctx.Reports.EmailDaily));
    }

    [Theory]
    [InlineData("Someday", null, null)]
    [InlineData(null, "25:00", null)]
    [InlineData(null, "6", null)]
    [InlineData(null, null, "not-an-address")]
    [InlineData(null, null, "two@@example.com")]
    public void AMistakeInTheScheduleIsRefusedAndNothingChanges(string? day, string? at, string? to)
    {
        var ctx = Ctx(emailOn: true);
        Assert.Throws<GraphQLException>(() => _m.SetSchedule(ctx, _sys, _http, auditDay: day, weeklyAt: at, recipients: to is null ? null : [to]));
        Assert.Equal(("Mon", "06:30"), (ctx.Reports.WeeklyDay, ctx.Reports.WeeklyAt));
        Assert.Equal(["old@example.com"], ctx.Email.To);
        Assert.False(File.Exists(ctx.SiteSettingsPath));
    }

    [Fact]
    public void RecipientsCannotBeEmptiedWhileEmailIsOn()
    {
        Assert.Throws<GraphQLException>(() => _m.SetSchedule(Ctx(emailOn: true), _sys, _http, recipients: []));
        Assert.Empty(_m.SetSchedule(Ctx(emailOn: false), _sys, _http, recipients: []).Recipients);
    }

    [Fact]
    public void AHandEditedSiteFileWithAMistakeChangesNothing()
    {
        var path = Path.Combine(_dir, "site-settings.json");
        File.WriteAllText(path, """{ "WeeklyDay": "Wed", "WeeklyAt": "half past six" }""");
        var reports = new ReportSettings();
        Assert.False(SiteSettingsFile.Apply(reports, new EmailSettings(), path));
        Assert.Equal("Mon", reports.WeeklyDay);
        File.WriteAllText(path, "{ not json");
        Assert.False(SiteSettingsFile.Apply(reports, new EmailSettings(), path));
    }

    [Fact]
    public void BusinessHoursAndAccountListsAreLaidOverTheShippedWatchlist()
    {
        var ctx = Ctx();
        var shipped = File.ReadAllBytes(ctx.WatchlistFile);
        var before = Loaded(ctx);
        _m.SetWatchlistSite(ctx, _sys, _http, businessStart: "7:00", businessEnd: "17:30", businessDays: ["fri", "Mon", "Tue", "Wed", "Thu", "Sat"],
            privilegedAccounts: ["adm-matt", " ADM-MATT ", "adm-sue"], serviceAccounts: ["svc-backup"]);
        var w = Loaded(ctx);
        Assert.Equal(("07:00", "17:30"), (w.Site.BusinessHours.Start, w.Site.BusinessHours.End));
        Assert.Equal(["Mon", "Tue", "Wed", "Thu", "Fri", "Sat"], w.Site.BusinessHours.Days);
        Assert.Equal(["adm-matt", "adm-sue"], w.Site.PrivilegedAccounts);
        Assert.Equal(["svc-backup"], w.Site.ServiceAccounts);
        Assert.Equal(before.Site.IgnoreAccounts, w.Site.IgnoreAccounts);              // not mentioned: left alone
        Assert.True(w.IsBusinessHours(new DateTime(2026, 12, 12, 9, 0, 0)));          // a Saturday morning now counts
        Assert.NotEqual(before.Sha256, w.Sha256);                                     // so the change is noticed and recorded
        Assert.Equal(shipped, File.ReadAllBytes(ctx.WatchlistFile));                  // watchlist.json itself is never written
        // setting them back to what the file says leaves no choice behind
        _m.SetWatchlistSite(ctx, _sys, _http, businessStart: "06:00", businessEnd: "18:00", businessDays: ["Mon", "Tue", "Wed", "Thu", "Fri"], privilegedAccounts: [], serviceAccounts: []);
        Assert.Equal(before.Sha256.Length, Loaded(ctx).Sha256.Length);
        Assert.Null(WatchlistSite.Read(ctx.WatchlistSiteFile!).Site.BusinessHours);
        Assert.Null(WatchlistSite.Read(ctx.WatchlistSiteFile!).Site.PrivilegedAccounts);
    }

    [Theory]
    [InlineData("18:00", "06:00", "Mon")]
    [InlineData("06:00", "18:00", "Funday")]
    [InlineData("six", "18:00", "Mon")]
    public void WrongBusinessHoursAreRefused(string start, string end, string day)
    {
        var ctx = Ctx();
        Assert.Throws<GraphQLException>(() => _m.SetWatchlistSite(ctx, _sys, _http, businessStart: start, businessEnd: end, businessDays: [day]));
        Assert.False(File.Exists(ctx.WatchlistSiteFile));
    }

    [Fact]
    public void ARuleCanBeSwitchedOffRetunedAndPutBack()
    {
        var ctx = Ctx();
        const string id = "win-logon-failures-burst";
        _m.SetWatchlistRule(ctx, _sys, _http, id, count: 5, windowMinutes: 30);
        _m.SetWatchlistRule(ctx, _sys, _http, "rhel-service-failures", enabled: false);
        var w = Loaded(ctx);
        Assert.Equal((5, 30), (w.Rules.Single(r => r.Id == id).Threshold!.Count, w.Rules.Single(r => r.Id == id).Threshold!.WindowMinutes));
        Assert.False(w.Rules.Single(r => r.Id == "rhel-service-failures").Enabled);
        Assert.DoesNotContain(w.Enabled, r => r.Id == "rhel-service-failures");
        // the console shows which rules were changed here
        var dto = new ConsoleQueries2().Watchlist(ctx);
        Assert.True(dto.Editable);
        Assert.Equal([id, "rhel-service-failures"], dto.Rules.Where(r => r.ChangedHere).Select(r => r.Id).Order().Reverse().ToArray());
        Assert.Equal((5, 30), (dto.Rules.Single(r => r.Id == id).ThresholdCount, dto.Rules.Single(r => r.Id == id).ThresholdWindowMinutes));
        // a value equal to the file's is not a choice
        _m.SetWatchlistRule(ctx, _sys, _http, id, count: 3);
        Assert.Equal(30, Loaded(ctx).Rules.Single(r => r.Id == id).Threshold!.WindowMinutes);
        Assert.Null(WatchlistSite.Read(ctx.WatchlistSiteFile!).Rules[id].Count);
        // reset puts it back to the file
        Assert.True(_m.ResetWatchlistItem(ctx, _sys, _http, id));
        Assert.Equal(60, Loaded(ctx).Rules.Single(r => r.Id == id).Threshold!.WindowMinutes);
        Assert.False(_m.ResetWatchlistItem(ctx, _sys, _http, id));
    }

    [Fact]
    public void ChangesThatMakeNoSenseAreRefused()
    {
        var ctx = Ctx();
        Assert.Throws<GraphQLException>(() => _m.SetWatchlistRule(ctx, _sys, _http, "no-such-rule", enabled: false));
        Assert.Throws<GraphQLException>(() => _m.SetWatchlistRule(ctx, _sys, _http, "win-lockout", count: 3));              // not a threshold rule
        Assert.Throws<GraphQLException>(() => _m.SetWatchlistRule(ctx, _sys, _http, "win-logon-failures-burst", count: 0));
        Assert.Throws<GraphQLException>(() => _m.SetWatchlistRule(ctx, _sys, _http, "win-logon-failures-burst", windowMinutes: 5000));
        Assert.Throws<GraphQLException>(() => _m.SetWatchlistCorrelation(ctx, _sys, _http, "corr-password-spray", withinMinutes: 0));
        Assert.Throws<GraphQLException>(() => _m.SetWatchlistRule(ctx with { WatchlistSiteFile = null }, _sys, _http, "win-lockout", enabled: false));
        Assert.False(File.Exists(ctx.WatchlistSiteFile));
    }

    [Fact]
    public void ACorrelationCanBeRetuned()
    {
        var ctx = Ctx();
        _m.SetWatchlistCorrelation(ctx, _sys, _http, "corr-password-spray", enabled: false, withinMinutes: 30);
        var c = Loaded(ctx).Correlations.Single(x => x.Id == "corr-password-spray");
        Assert.Equal((false, 30), (c.Enabled, c.WithinMinutes));
        Assert.True(new ConsoleQueries2().Watchlist(ctx).Correlations.Single(x => x.Id == "corr-password-spray").ChangedHere);
    }

    [Fact]
    public void AChoiceForARuleThatALaterWatchlistDroppedIsIgnored()
    {
        var site = Path.Combine(_dir, "watchlist-site.json");
        File.WriteAllText(site, """{ "rules": { "a-rule-from-an-older-release": { "enabled": false }, "win-lockout": { "enabled": false } } }""");
        var w = Watchlist.Load(Catalog(), site);
        Assert.False(w.Rules.Single(r => r.Id == "win-lockout").Enabled);
    }

    [Fact]
    public void OnlyAdministratorsMayChangeSettings()
    {
        Assert.Contains(Scopes.SettingsWrite, Scopes.For(UserRole.Admin));
        Assert.DoesNotContain(Scopes.SettingsWrite, Scopes.For(UserRole.Operator));
        Assert.DoesNotContain(Scopes.SettingsWrite, Scopes.For(UserRole.Viewer));
    }

    [Fact]
    public void EveryScopeHasAPolicy()
    {
        // The policies are registered from Scopes.All: a scope left out of it makes every call that needs it fail.
        var declared = typeof(Scopes).GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
            .Where(f => f.IsLiteral && f.FieldType == typeof(string)).Select(f => (string)f.GetRawConstantValue()!).Order().ToArray();
        Assert.Equal(declared, Scopes.All.Order().ToArray());
        Assert.All(Enum.GetValues<UserRole>().SelectMany(Scopes.For), s => Assert.Contains(s, Scopes.All));
    }
}
