using Syslog.Verify;
using Xunit;
using Xunit.Abstractions;

namespace Syslog.Tests;

/// <summary>
/// Storage checks against a real PostgreSQL TEST database. Set SYSLOG_TEST_WRITER and
/// SYSLOG_TEST_ADMIN (Npgsql connection strings), and optionally SYSLOG_TEST_READER.
/// Without them the test fails with instructions, rather than passing silently.
/// </summary>
public class StorageTests(ITestOutputHelper output)
{
    [Fact]
    [Trait("Category", "Database")]
    public async Task All_storage_checks_pass()
    {
        var writer = Environment.GetEnvironmentVariable("SYSLOG_TEST_WRITER");
        var admin = Environment.GetEnvironmentVariable("SYSLOG_TEST_ADMIN");
        Assert.False(string.IsNullOrEmpty(writer) || string.IsNullOrEmpty(admin),
            "Set SYSLOG_TEST_WRITER and SYSLOG_TEST_ADMIN to a TEST database, or run: dotnet test --filter Category!=Database");
        var results = await StorageChecks.RunAsync(new StorageCheckOptions
        {
            WriterConnection = writer!,
            AdminConnection = admin!,
            ReaderConnection = Environment.GetEnvironmentVariable("SYSLOG_TEST_READER"),
        }, c => output.WriteLine($"[{(c.Ok ? "PASS" : "FAIL")}] {c.Name} {c.Detail}"));
        var failed = results.Where(c => !c.Ok).Select(c => $"{c.Name}: {c.Detail}").ToList();
        Assert.True(failed.Count == 0, string.Join("\n", failed));
    }
}
