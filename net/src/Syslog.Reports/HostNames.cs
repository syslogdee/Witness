using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Syslog.Reports;

#pragma warning disable CA2227 // bound from appsettings.json

/// <summary>Host names (appsettings.json "Hosts").</summary>
public sealed class HostSettings
{
    /// <summary>Address = name, as in the old server's config.ini [hostname]. Wins over everything else.</summary>
    public Dictionary<string, string> Aliases { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Look up a name in DNS for a sender whose messages carry none.</summary>
    public bool ReverseDns { get; set; } = true;
    /// <summary>"dc01.corp.local" is shown as "dc01".</summary>
    public bool StripDomain { get; set; } = true;
}

/// <summary>
/// Names set from the console, kept in host-aliases.json in the data folder (the service can write
/// there; appsettings.json stays as the administrator left it). They are laid over Hosts:Aliases
/// when the settings load; an empty name there removes an alias.
/// </summary>
public static class HostAliasFile
{
    private static readonly Lock Gate = new();
    private static readonly System.Text.Json.JsonSerializerOptions Indented = new() { WriteIndented = true };
    private static readonly System.Text.RegularExpressions.Regex Valid =
        new(@"^[A-Za-z0-9][A-Za-z0-9._\-]{0,62}$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    public static bool IsValidName(string name) => name is not null && Valid.IsMatch(name);

    public static Dictionary<string, string> Read(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                var d = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(path));
                if (d is not null)
                {
                    return new Dictionary<string, string>(d, StringComparer.OrdinalIgnoreCase);
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            // an unreadable file leaves the names from appsettings.json in use
        }
        return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Lays the file's names over the settings (called when settings load).</summary>
    public static void Apply(HostSettings settings, string path)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var merged = new Dictionary<string, string>(settings.Aliases, StringComparer.OrdinalIgnoreCase);
        foreach (var (ip, name) in Read(path))
        {
            if (string.IsNullOrWhiteSpace(name))
            {
                merged.Remove(ip);
            }
            else
            {
                merged[ip] = name;
            }
        }
        settings.Aliases = merged;
    }

    /// <summary>
    /// Sets (or with an empty name, removes) one name: saved to the file and applied to the running
    /// settings at once. The dictionary is replaced, never changed in place, so readers on other
    /// threads always see a whole one.
    /// </summary>
    public static void Set(HostSettings settings, string path, string ip, string name)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(ip);
        name = (name ?? "").Trim();
        lock (Gate)
        {
            var file = Read(path);
            file[ip] = name;
            var tmp = path + ".tmp";
            File.WriteAllText(tmp, System.Text.Json.JsonSerializer.Serialize(file, Indented));
            File.Move(tmp, path, true);
            var merged = new Dictionary<string, string>(settings.Aliases, StringComparer.OrdinalIgnoreCase);
            if (name.Length == 0)
            {
                merged.Remove(ip);
            }
            else
            {
                merged[ip] = name;
            }
            settings.Aliases = merged;
        }
    }
}

/// <summary>
/// The name shown for a sender: its alias if one is set, else the host name in its messages,
/// else its reverse-DNS name, else its address. DNS answers are cached for the life of the object
/// and each lookup gives up after two seconds, so an isolated network without DNS costs nothing.
/// </summary>
public sealed class HostNames(HostSettings settings)
{
    private readonly ConcurrentDictionary<string, string?> _dns = new(StringComparer.OrdinalIgnoreCase);

    public static HostNames None { get; } = new(new HostSettings { ReverseDns = false, StripDomain = false });

    public string Name(string ip, string? hostname)
    {
        ArgumentNullException.ThrowIfNull(ip);
        if (ip.Length > 0 && settings.Aliases.TryGetValue(ip, out var alias) && !string.IsNullOrWhiteSpace(alias))
        {
            return alias;
        }
        if (!string.IsNullOrWhiteSpace(hostname) && hostname != ip && hostname != "-")
        {
            return Short(hostname);
        }
        if (settings.ReverseDns && ip.Length > 0)
        {
            var name = _dns.GetOrAdd(ip, Lookup);
            if (name is not null)
            {
                return name;
            }
        }
        return ip.Length > 0 ? ip : hostname ?? "unknown";
    }

    /// <summary>The alias for an address, if any (for showing "name (address)").</summary>
    public string? Alias(string ip) => ip is not null && settings.Aliases.TryGetValue(ip, out var a) ? a : null;

    private string Short(string name)
    {
        if (!settings.StripDomain || IPAddress.TryParse(name, out _))
        {
            return name;
        }
        var dot = name.IndexOf('.', StringComparison.Ordinal);
        return dot > 0 ? name[..dot] : name;
    }

    private string? Lookup(string ip)
    {
        if (!IPAddress.TryParse(ip, out var addr))
        {
            return null;
        }
        try
        {
            var t = Dns.GetHostEntryAsync(addr);
            if (!t.Wait(TimeSpan.FromSeconds(2)))
            {
                return null;
            }
            var n = t.Result.HostName;
            return string.IsNullOrWhiteSpace(n) || n == ip ? null : Short(n);
        }
        catch (AggregateException e) when (e.InnerException is SocketException or ArgumentException)
        {
            return null;
        }
        catch (SocketException)
        {
            return null;
        }
    }
}
