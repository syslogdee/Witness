using System.Security.Cryptography;

namespace Syslog.Ops;

/// <summary>Verify a separate, extracted Witness release before changing the installed service.</summary>
public static class ReleasePackage
{
    private const string Manifest = "SHA256SUMS.txt";
    private static readonly string[] Required = ["SyslogServer.exe", "WitnessNotifier.exe", "appsettings.json",
        "routes.json", "watchlist.json", "INSTALL.md", "console/index.html", "schema/001_schema.sql",
        "golden/expected.txt", "golden/frames.b64.txt"];

    public static void Verify(string directory)
    {
        ArgumentNullException.ThrowIfNull(directory);
        var root = Path.GetFullPath(directory);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var manifest = Path.Combine(root, Manifest);
        // Reject links, including directory junctions, before recursively enumerating files.
        var actual = EnumerateSafe(root).Select(f => Path.GetRelativePath(root, f).Replace('\\', '/'))
            .Where(f => !f.Equals(Manifest, StringComparison.OrdinalIgnoreCase)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var line in File.ReadLines(manifest))
        {
            var split = line.IndexOf("  ", StringComparison.Ordinal);
            if (split != 64 || !line[..split].All(Uri.IsHexDigit))
                throw new InvalidDataException("Invalid release checksum entry.");
            var name = line[(split + 2)..];
            if (name.StartsWith("./", StringComparison.Ordinal)) name = name[2..];
            if (name.Length == 0 || name.Contains('\\') || name.Contains(':') || name.Split('/').Any(x => x is "" or "." or "..")
                || !seen.Add(name) || !actual.Contains(name))
                throw new InvalidDataException("Unexpected or duplicate release member: " + name);
            using var file = File.OpenRead(Path.Combine(root, name));
            if (!Convert.ToHexString(SHA256.HashData(file)).Equals(line[..split], StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Release checksum mismatch: " + name);
        }
        if (!actual.SetEquals(seen) || Required.Any(f => !seen.Contains(f)))
            throw new InvalidDataException("Release files are missing or are not listed in SHA256SUMS.txt.");
    }

    private static IEnumerable<string> EnumerateSafe(string directory)
    {
        if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Release directory is a link: " + directory);
        foreach (var path in Directory.EnumerateFileSystemEntries(directory))
        {
            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("Release contains a link: " + path);
            if ((attributes & FileAttributes.Directory) != 0)
            {
                foreach (var file in EnumerateSafe(path)) yield return file;
            }
            else
            {
                yield return path;
            }
        }
    }
}
