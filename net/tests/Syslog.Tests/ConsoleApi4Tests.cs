using Syslog.Api;
using Xunit;

namespace Syslog.Tests;

public sealed class ConsoleApi4Tests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("witness-console4-").FullName;

    public void Dispose() => Directory.Delete(_dir, true);

    private string File_ => Path.Combine(_dir, "console-state.json");

    [Fact]
    public void SavedSearchesArePerUserReplacedByNameAndSurviveAReload()
    {
        var store = new ConsoleStore(File_);
        Assert.Null(store.SaveSearch("matt", "Failed logons", """{"text":"failed","range":"7d"}"""));
        Assert.Null(store.SaveSearch("matt", "failed LOGONS", """{"text":"failed","range":"30d"}"""));      // same name: replaced
        Assert.Null(store.SaveSearch("olive", "Mine", "{}"));
        Assert.NotNull(store.SaveSearch("matt", "", "{}"));
        Assert.NotNull(store.SaveSearch("matt", "Broken", "{not json"));

        var again = new ConsoleStore(File_);
        var mine = Assert.Single(again.User("MATT").SavedSearches);
        Assert.Contains("30d", mine.Filters, StringComparison.Ordinal);
        Assert.Single(again.User("olive").SavedSearches);
        Assert.True(again.DeleteSearch("matt", "failed logons"));
        Assert.False(again.DeleteSearch("matt", "failed logons"));
        Assert.Empty(again.User("matt").SavedSearches);
    }

    [Fact]
    public void LastVisitSenderInfoAndReviewProgressAreKept()
    {
        var store = new ConsoleStore(File_);
        Assert.Null(store.User("matt").LastSeen);
        var seen = store.MarkSeen("matt");
        store.SetSender("10.0.0.5", "Network", "Net team", "Rack 4", new string('x', 5000));
        Assert.Null(store.SaveReview("2026-11-30", "matt", """{"step":2}"""));
        Assert.NotNull(store.SaveReview("2026-11-30", "matt", "nope"));

        var again = new ConsoleStore(File_);
        Assert.Equal(seen, again.User("matt").LastSeen);
        Assert.Equal("Network", again.Senders["10.0.0.5"].Group);
        Assert.Equal(1000, again.Senders["10.0.0.5"].Note.Length);                // long notes are cut
        Assert.Equal("matt", again.Review("2026-11-30")!.By);
        again.SetSender("10.0.0.5", "", "", "", "");                              // all empty: removed
        Assert.Empty(again.Senders);
    }

    [Fact]
    public void AnUnreadableStateFileStartsEmptyInsteadOfFailing()
    {
        File.WriteAllText(File_, "{ this is not json");
        var store = new ConsoleStore(File_);
        Assert.Empty(store.User("matt").SavedSearches);
        Assert.Null(store.SaveSearch("matt", "A", "{}"));
    }

    [Theory]
    [InlineData(1, 60)]
    [InlineData(24, 3600)]
    [InlineData(168, 10800)]
    [InlineData(720, 43200)]
    [InlineData(2400, 86400)]
    public void HistogramBarsAreAboutSixtyAcrossTheRange(int hours, int expectedSeconds) =>
        Assert.Equal(expectedSeconds, MessageReader.BucketSeconds(TimeSpan.FromHours(hours)));
}
