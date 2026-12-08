using Syslog.Verify;
using Xunit;

namespace Syslog.Tests;

/// <summary>Parser, framing, masking, cleaning, spool format and golden corpus: one test per check.</summary>
public class CoreTests
{
    public static TheoryData<string> Checks()
    {
        var data = new TheoryData<string>();
        foreach (var c in CoreChecks.Run())
        {
            data.Add(c.Name);
        }
        return data;
    }

    private static readonly Lazy<Dictionary<string, CheckResult>> Results =
        new(() => CoreChecks.Run().ToDictionary(c => c.Name, StringComparer.Ordinal));

    [Theory]
    [MemberData(nameof(Checks))]
    public void Check_passes(string name)
    {
        var r = Results.Value[name];
        Assert.True(r.Ok, $"{r.Name}: {r.Detail}");
    }
}
