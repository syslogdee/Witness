using System.Globalization;
using HotChocolate;
using HotChocolate.Authorization;
using HotChocolate.Types;
using Microsoft.AspNetCore.Http;
using Syslog.Reports;

namespace Syslog.Api;

public sealed record ScheduleDto(string AuditDay, string WeeklyAt, string DailyAt, bool EmailDaily, bool EmailWeekly, IReadOnlyList<string> Recipients,
                                 bool EmailEnabled, DateTimeOffset NextWeeklyAt, string File);

/// <summary>When reports are made and who is e-mailed: what is in force now.</summary>
[ExtendObjectType(typeof(Query))]
public sealed class SiteQueries
{
    [Authorize(Scopes.SettingsRead)]
    public ScheduleDto Schedule([Service] ApiContext ctx) => Of(ctx);

    internal static ScheduleDto Of(ApiContext ctx) =>
        new(ReportJobs.ParseDay(ctx.Reports.WeeklyDay).ToString(), ctx.Reports.WeeklyAt, ctx.Reports.DailyAt, ctx.Reports.EmailDaily, ctx.Reports.EmailWeekly,
            ctx.Email.To, ctx.Email.Enabled, ConsoleQueries.NextWeekly(ctx, DateTime.Now), ctx.SiteSettingsPath);
}

/// <summary>
/// The settings an administrator can change from the console: the report schedule and recipients, and
/// the site's choices for the watchlist. Each is kept in its own file in the data folder and laid over
/// the files on the server, which the console never writes. Every change is recorded in the system log.
/// </summary>
[ExtendObjectType(typeof(Mutation))]
public sealed class SiteMutations
{
    private static readonly Lock Gate = new();
    private static readonly string[] DayNames = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

    // ── report schedule and recipients ───────────────────────────────────

    /// <summary>Changes when reports are made and who is e-mailed. What is left out stays as it is. Takes effect at once.</summary>
    [Authorize(Scopes.SettingsWrite)]
    public ScheduleDto SetSchedule([Service] ApiContext ctx, [Service] SystemEventWriter sys, [Service] IHttpContextAccessor http,
        string? auditDay = null, string? weeklyAt = null, string? dailyAt = null, bool? emailDaily = null, bool? emailWeekly = null,
        IReadOnlyList<string>? recipients = null)
    {
        var changes = new ScheduleChoices
        {
            WeeklyDay = auditDay?.Trim(), WeeklyAt = weeklyAt?.Trim(), DailyAt = dailyAt?.Trim(), EmailDaily = emailDaily, EmailWeekly = emailWeekly,
            Recipients = recipients is null ? null : Clean(recipients, 254, "e-mail address"),
        };
        var problems = SiteSettingsFile.Problems(changes, ctx.Email.Enabled);
        if (problems.Count > 0)
        {
            throw new GraphQLException(string.Join(" ", problems));
        }
        changes.WeeklyDay = changes.WeeklyDay is null ? null : ReportJobs.ParseDay(changes.WeeklyDay).ToString()[..3];
        var before = SiteQueries.Of(ctx);
        try
        {
            SiteSettingsFile.Save(ctx.SiteSettingsPath, changes);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new GraphQLException("The change could not be saved: " + e.Message);
        }
        SiteSettingsFile.Apply(ctx.Reports, ctx.Email, ctx.SiteSettingsPath);
        ConsoleQueries.ForgetOverview();
        var after = SiteQueries.Of(ctx);
        sys.Write("config", "schedule_changed", Actor.From(http), 5, "reports and e-mail", new
        {
            before = new { before.AuditDay, before.WeeklyAt, before.DailyAt, before.EmailDaily, before.EmailWeekly, before.Recipients },
            after = new { after.AuditDay, after.WeeklyAt, after.DailyAt, after.EmailDaily, after.EmailWeekly, after.Recipients },
        });
        return after;
    }

    // ── the site's watchlist choices ─────────────────────────────────────

    /// <summary>Business hours and the account lists. What is left out stays as it is.</summary>
    [Authorize(Scopes.SettingsWrite)]
    public bool SetWatchlistSite([Service] ApiContext ctx, [Service] SystemEventWriter sys, [Service] IHttpContextAccessor http,
        string? businessStart = null, string? businessEnd = null, IReadOnlyList<string>? businessDays = null,
        IReadOnlyList<string>? privilegedAccounts = null, IReadOnlyList<string>? serviceAccounts = null,
        IReadOnlyList<string>? criticalHosts = null, IReadOnlyList<string>? ignoreAccounts = null)
    {
        object? before = null, after = null;
        Change(ctx, (site, shipped, current) =>
        {
            before = Snapshot(current.Site);
            if (businessStart is not null || businessEnd is not null || businessDays is not null)
            {
                var start = Time(businessStart ?? current.Site.BusinessHours.Start, "start");
                var end = Time(businessEnd ?? current.Site.BusinessHours.End, "end");
                if (start >= end)
                {
                    throw new GraphQLException("Business hours must start before they end.");
                }
                var days = (businessDays ?? current.Site.BusinessHours.Days).Select(d => DayNames.FirstOrDefault(n => n.Equals(d.Trim(), StringComparison.OrdinalIgnoreCase))
                    ?? throw new GraphQLException($"\"{d}\" is not a day. Use Mon, Tue, Wed, Thu, Fri, Sat or Sun.")).Distinct().OrderBy(d => Array.IndexOf(DayNames, d)).ToArray();
                if (days.Length == 0)
                {
                    throw new GraphQLException("Business hours need at least one day.");
                }
                var bh = new BusinessHours { Start = start.ToString("HH:mm", CultureInfo.InvariantCulture), End = end.ToString("HH:mm", CultureInfo.InvariantCulture), Days = days };
                var s0 = shipped.Site.BusinessHours;
                site.Site.BusinessHours = bh.Start == s0.Start && bh.End == s0.End && bh.Days.SequenceEqual(s0.Days, StringComparer.OrdinalIgnoreCase) ? null : bh;
            }
            site.Site.PrivilegedAccounts = List(privilegedAccounts, site.Site.PrivilegedAccounts, shipped.Site.PrivilegedAccounts, "account");
            site.Site.ServiceAccounts = List(serviceAccounts, site.Site.ServiceAccounts, shipped.Site.ServiceAccounts, "account");
            site.Site.CriticalHosts = List(criticalHosts, site.Site.CriticalHosts, shipped.Site.CriticalHosts, "host");
            site.Site.IgnoreAccounts = List(ignoreAccounts, site.Site.IgnoreAccounts, shipped.Site.IgnoreAccounts, "account");
        }, w => after = Snapshot(w.Site));
        sys.Write("config", "watchlist_site_changed", Actor.From(http), 5, "business hours and account lists", new { before, after });
        return true;
    }

    /// <summary>Switches a rule on or off, or changes the count and window of a threshold rule. What is left out stays as it is.</summary>
    [Authorize(Scopes.SettingsWrite)]
    public bool SetWatchlistRule([Service] ApiContext ctx, [Service] SystemEventWriter sys, [Service] IHttpContextAccessor http,
        string id, bool? enabled = null, int? count = null, int? windowMinutes = null)
    {
        object? before = null, after = null;
        var title = id;
        Change(ctx, (site, shipped, current) =>
        {
            var was = current.Rules.FirstOrDefault(r => r.Id == id) ?? throw new GraphQLException("There is no rule with that id.");
            var orig = shipped.Rules.First(r => r.Id == id);
            title = was.Title;
            before = Snapshot(was);
            if ((count is not null || windowMinutes is not null) && (was.Flag != "threshold" || orig.Threshold is null))
            {
                throw new GraphQLException("Only a threshold rule has a count and a window.");
            }
            if (count is < 1 or > 100000)
            {
                throw new GraphQLException("The count must be between 1 and 100,000.");
            }
            if (windowMinutes is < 1 or > 1440)
            {
                throw new GraphQLException("The window must be between 1 minute and 24 hours (1440 minutes).");
            }
            var c = site.Rules.TryGetValue(id, out var x) ? x : site.Rules[id] = new RuleChoice();
            // A value equal to the one in watchlist.json is not a choice: the rule then follows the file again.
            c.Enabled = enabled is null ? c.Enabled : enabled == orig.Enabled ? null : enabled;
            c.Count = count is null ? c.Count : count == orig.Threshold!.Count ? null : count;
            c.WindowMinutes = windowMinutes is null ? c.WindowMinutes : windowMinutes == orig.Threshold!.WindowMinutes ? null : windowMinutes;
        }, w => after = Snapshot(w.Rules.First(r => r.Id == id)));
        sys.Write("config", "watchlist_rule_changed", Actor.From(http), 5, id, new { title, before, after });
        return true;
    }

    /// <summary>Switches a correlation on or off, or changes the time its pattern must complete in.</summary>
    [Authorize(Scopes.SettingsWrite)]
    public bool SetWatchlistCorrelation([Service] ApiContext ctx, [Service] SystemEventWriter sys, [Service] IHttpContextAccessor http,
        string id, bool? enabled = null, int? withinMinutes = null)
    {
        object? before = null, after = null;
        var title = id;
        Change(ctx, (site, shipped, current) =>
        {
            var was = current.Correlations.FirstOrDefault(c => c.Id == id) ?? throw new GraphQLException("There is no correlation with that id.");
            var orig = shipped.Correlations.First(c => c.Id == id);
            title = was.Title;
            before = new { was.Enabled, was.WithinMinutes };
            if (withinMinutes is < 1 or > 1440)
            {
                throw new GraphQLException("The time must be between 1 minute and 24 hours (1440 minutes).");
            }
            var c = site.Correlations.TryGetValue(id, out var x) ? x : site.Correlations[id] = new CorrelationChoice();
            c.Enabled = enabled is null ? c.Enabled : enabled == orig.Enabled ? null : enabled;
            c.WithinMinutes = withinMinutes is null ? c.WithinMinutes : withinMinutes == orig.WithinMinutes ? null : withinMinutes;
        }, w => { var n = w.Correlations.First(c => c.Id == id); after = new { n.Enabled, n.WithinMinutes }; });
        sys.Write("config", "watchlist_correlation_changed", Actor.From(http), 5, id, new { title, before, after });
        return true;
    }

    /// <summary>Puts a rule or correlation back to what watchlist.json says.</summary>
    [Authorize(Scopes.SettingsWrite)]
    public bool ResetWatchlistItem([Service] ApiContext ctx, [Service] SystemEventWriter sys, [Service] IHttpContextAccessor http, string id)
    {
        var had = false;
        Change(ctx, (site, _, _) => had = site.Rules.Remove(id) | site.Correlations.Remove(id), _ => { });
        if (had)
        {
            sys.Write("config", "watchlist_item_reset", Actor.From(http), 5, id, null);
        }
        return had;
    }

    // ── helpers ──────────────────────────────────────────────────────────

    /// <summary>
    /// Reads the site's choices, lets <paramref name="edit"/> change them, checks that the watchlist still
    /// loads with them, and only then puts them in place. Nothing is written if the check fails.
    /// </summary>
    private static void Change(ApiContext ctx, Action<WatchlistSite, Watchlist, Watchlist> edit, Action<Watchlist> done)
    {
        var file = ctx.WatchlistSiteFile ?? throw new GraphQLException("The watchlist cannot be changed from the console on this server.");
        lock (Gate)
        {
            WatchlistSite site;
            Watchlist shipped, current;
            try
            {
                site = WatchlistSite.Read(file);
                shipped = Watchlist.Load(ctx.WatchlistFile, null);
                current = Watchlist.Load(ctx.WatchlistFile, file);
            }
            catch (Exception e) when (e is InvalidDataException or IOException or UnauthorizedAccessException)
            {
                throw new GraphQLException("The watchlist could not be read: " + e.Message);
            }
            edit(site, shipped, current);
            var tmp = file + ".tmp";
            try
            {
                File.WriteAllBytes(tmp, site.ToBytes());
                var result = Watchlist.Load(ctx.WatchlistFile, tmp);
                File.Move(tmp, file, overwrite: true);
                done(result);
            }
            catch (InvalidDataException e)
            {
                File.Delete(tmp);
                throw new GraphQLException("That change would leave the watchlist unusable, so it was not made: " + e.Message);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw new GraphQLException("The change could not be saved: " + e.Message);
            }
        }
    }

    private static TimeOnly Time(string value, string which) =>
        TimeOnly.TryParseExact(value.Trim(), ["HH:mm", "H:mm"], CultureInfo.InvariantCulture, DateTimeStyles.None, out var t)
            ? t : throw new GraphQLException($"The {which} of business hours must be a time like 06:00.");

    /// <summary>Trims, drops blanks and repeats, and refuses anything that could not be a name.</summary>
    private static string[] Clean(IReadOnlyList<string> values, int maxLength, string what)
    {
        var list = values.Select(v => (v ?? "").Trim()).Where(v => v.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (list.Length > 500)
        {
            throw new GraphQLException("At most 500 entries in one list.");
        }
        foreach (var v in list)
        {
            if (v.Length > maxLength || v.Any(char.IsControl))
            {
                throw new GraphQLException($"\"{(v.Length > 40 ? v[..40] + "..." : v)}\" is not a usable {what}.");
            }
        }
        return list;
    }

    /// <summary>The new choice for a list: unchanged when not given; none when it equals what watchlist.json has.</summary>
    private static string[]? List(IReadOnlyList<string>? given, string[]? choice, string[] shipped, string what)
    {
        if (given is null)
        {
            return choice;
        }
        var list = Clean(given, 128, what);
        return list.SequenceEqual(shipped, StringComparer.OrdinalIgnoreCase) ? null : list;
    }

    private static object Snapshot(SiteSettings s) => new
    {
        businessHours = $"{s.BusinessHours.Start} to {s.BusinessHours.End}, {string.Join(" ", s.BusinessHours.Days)}",
        privilegedAccounts = s.PrivilegedAccounts, serviceAccounts = s.ServiceAccounts, criticalHosts = s.CriticalHosts, ignoreAccounts = s.IgnoreAccounts,
    };

    private static object Snapshot(WatchRule r) => new { r.Enabled, count = r.Threshold?.Count, windowMinutes = r.Threshold?.WindowMinutes };
}
