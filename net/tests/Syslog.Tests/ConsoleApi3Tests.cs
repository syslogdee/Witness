using Syslog.Api;
using Syslog.Reports;
using Xunit;

namespace Syslog.Tests;

public sealed class ConsoleApi3Tests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("witness-console3-").FullName;
    private static readonly DateTimeOffset Now = new(2026, 12, 9, 12, 30, 0, TimeSpan.Zero);

    public void Dispose() => Directory.Delete(_dir, true);

    /// <summary>168 hours; the sender sends in every <paramref name="every"/>th hour up to <paramref name="silentHours"/> ago.</summary>
    private static (long[] Hourly, DateTimeOffset Last) Pattern(int every, int silentHours)
    {
        var h = new long[168];
        var last = -1;
        for (var i = 0; i < 168 - silentHours; i += every)
        {
            h[i] = 5;
            last = i;
        }
        return (h, Now.AddHours(-(167 - last)));
    }

    [Fact]
    public void ASteadySenderIsOverdueAfterThreeHours()
    {
        var (h, last) = Pattern(1, 0);
        Assert.Equal("ok", SenderData.Status(h, Now.AddMinutes(-90), Now).Status);
        Assert.Equal("overdue", SenderData.Status(h, Now.AddHours(-3.5), Now).Status);
        Assert.Equal(1, SenderData.Status(h, last, Now).UsualGapHours);
    }

    [Fact]
    public void ASenderThatLogsTwiceADayIsNotOverdueAfterAFewQuietHours()
    {
        var (h, _) = Pattern(12, 0);
        var s = SenderData.Status(h, Now.AddHours(-20), Now);
        Assert.Equal("ok", s.Status);
        Assert.Equal(12, s.UsualGapHours);
        Assert.Equal("overdue", SenderData.Status(h, Now.AddHours(-40), Now).Status);
    }

    [Fact]
    public void SevenSilentDaysIsStoppedAndARareSenderHasNoHabit()
    {
        var (h, _) = Pattern(1, 0);
        Assert.Equal("stopped", SenderData.Status(h, Now.AddDays(-8), Now).Status);
        var rare = new long[168];
        rare[10] = 1;
        Assert.Equal("ok", SenderData.Status(rare, Now.AddDays(-6), Now).Status);
    }

    [Fact]
    public void NamesSetFromTheConsoleLayOverTheSettingsAndCanBeRemoved()
    {
        var file = Path.Combine(_dir, "host-aliases.json");
        var settings = new HostSettings();
        settings.Aliases["10.0.0.1"] = "from-settings";
        HostAliasFile.Set(settings, file, "10.0.0.2", "core-switch");
        HostAliasFile.Set(settings, file, "10.0.0.1", "");
        Assert.Equal("core-switch", settings.Aliases["10.0.0.2"]);
        Assert.False(settings.Aliases.ContainsKey("10.0.0.1"));

        var fresh = new HostSettings();
        fresh.Aliases["10.0.0.1"] = "from-settings";
        HostAliasFile.Apply(fresh, file);
        Assert.Equal("core-switch", fresh.Aliases["10.0.0.2"]);
        Assert.False(fresh.Aliases.ContainsKey("10.0.0.1"));

        Assert.True(HostAliasFile.IsValidName("dc01.corp_x-2"));
        Assert.False(HostAliasFile.IsValidName("..\\evil"));
        Assert.False(HostAliasFile.IsValidName("a b"));
    }

    [Fact]
    public void AccountsCanBeDisabledWithoutAPasswordButNotTheLastAdmin()
    {
        var users = new UserStore(Path.Combine(_dir, "users.json"));
        users.Upsert("root-admin", "correct-horse-battery", UserRole.Admin, true);
        users.Upsert("op", "another-long-password", UserRole.Operator, true);

        Assert.Null(users.Update("op", null, false));
        Assert.False(users.Verify("op", "another-long-password", out _));
        Assert.Null(users.Update("op", UserRole.Viewer, true));
        Assert.True(users.Verify("op", "another-long-password", out var role));     // the password was kept
        Assert.Equal(UserRole.Viewer, role);

        Assert.NotNull(users.Update("root-admin", null, false));
        Assert.NotNull(users.Update("root-admin", UserRole.Operator, null));
        Assert.True(users.IsLastAdmin("root-admin"));
        Assert.Null(users.Update("op", UserRole.Admin, null));
        Assert.Null(users.Update("root-admin", null, false));
    }

    [Fact]
    public void AUserChangesTheirOwnPasswordOnlyWithTheCurrentOne()
    {
        var users = new UserStore(Path.Combine(_dir, "users.json"));
        users.Upsert("matt", "correct-horse-battery", UserRole.Admin, true);
        Assert.NotNull(users.ChangePassword("matt", "wrong", "a-new-long-password"));
        Assert.NotNull(users.ChangePassword("matt", "correct-horse-battery", "short"));
        Assert.Null(users.ChangePassword("matt", "correct-horse-battery", "a-new-long-password"));
        Assert.True(users.Verify("matt", "a-new-long-password", out _));
        Assert.False(users.Verify("matt", "correct-horse-battery", out _));
    }
}
