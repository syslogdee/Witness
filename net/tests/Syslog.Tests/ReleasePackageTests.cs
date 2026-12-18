using System.Security.Cryptography;
using Syslog.Ops;
using Xunit;

namespace Syslog.Tests;

public sealed class ReleasePackageTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("witness-release-").FullName;
    private static readonly string[] Names = ["SyslogServer.exe", "WitnessNotifier.exe", "appsettings.json",
        "routes.json", "watchlist.json", "INSTALL.md", "console/index.html", "schema/001_schema.sql",
        "golden/expected.txt", "golden/frames.b64.txt"];

    private void MakePackage()
    {
        var lines = new List<string>();
        foreach (var name in Names)
        {
            var path = Path.Combine(_directory, name);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, name);
            var hash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
            lines.Add(hash + "  ./" + name);
        }
        File.WriteAllLines(Path.Combine(_directory, "SHA256SUMS.txt"), lines);
    }

    [Fact]
    public void Complete_release_with_matching_hashes_is_accepted()
    {
        MakePackage();
        ReleasePackage.Verify(_directory);
    }

    [Fact]
    public void Changed_binary_is_rejected()
    {
        MakePackage();
        File.AppendAllText(Path.Combine(_directory, "SyslogServer.exe"), "tampered");
        Assert.Throws<InvalidDataException>(() => ReleasePackage.Verify(_directory));
    }

    [Fact]
    public void Unlisted_file_is_rejected()
    {
        MakePackage();
        File.WriteAllText(Path.Combine(_directory, "extra.txt"), "not in manifest");
        Assert.Throws<InvalidDataException>(() => ReleasePackage.Verify(_directory));
    }

    [Fact]
    public void Missing_member_is_rejected()
    {
        MakePackage();
        File.Delete(Path.Combine(_directory, "console/index.html"));
        Assert.Throws<InvalidDataException>(() => ReleasePackage.Verify(_directory));
    }

    [Fact]
    public void Traversal_member_is_rejected()
    {
        MakePackage();
        File.AppendAllText(Path.Combine(_directory, "SHA256SUMS.txt"), new string('0', 64) + "  ../outside\n");
        Assert.Throws<InvalidDataException>(() => ReleasePackage.Verify(_directory));
    }

    public void Dispose() => Directory.Delete(_directory, recursive: true);
}
