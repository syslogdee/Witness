using System.Collections.Concurrent;
using System.Text.Json;

namespace Syslog.Api;

/// <summary>Tunables for login throttling (bound from appsettings "Api:Login").</summary>
public sealed class LoginThrottleOptions
{
    /// <summary>Failures allowed for a username before it is temporarily locked.</summary>
    public int MaxUsernameFailures { get; set; } = 5;

    /// <summary>Failures allowed from a single client IP before it is temporarily locked.</summary>
    public int MaxIpFailures { get; set; } = 20;

    /// <summary>Base lockout duration; doubles on each consecutive lockout up to the max.</summary>
    public int BaseLockoutSeconds { get; set; } = 30;

    public int MaxLockoutSeconds { get; set; } = 15 * 60;

    /// <summary>Window in which failures are counted; older failures are forgotten.</summary>
    public int FailureWindowMinutes { get; set; } = 15;

    /// <summary>Where the counter state is persisted so a restart does not clear lockouts.</summary>
    public string StateFile { get; set; } = "login-throttle.json";
}

/// <summary>
/// Per-username and per-IP login failure tracking with exponential backoff, persisted to disk.
/// <see cref="Check"/> says whether an attempt is currently allowed (and how long until retry);
/// <see cref="RecordFailure"/> counts a failure and may lock; <see cref="Reset"/> clears a
/// username's counter after a successful login. Thread-safe.
/// </summary>
public sealed class LoginThrottle
{
    private sealed class Entry
    {
        public int Failures { get; set; }
        public int Lockouts { get; set; }
        public DateTimeOffset LastFailure { get; set; }
        public DateTimeOffset LockedUntil { get; set; }
    }

    private readonly LoginThrottleOptions _o;
    private readonly string _path;
    private readonly Lock _gate = new();
    private readonly ConcurrentDictionary<string, Entry> _byUser = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, Entry> _byIp = new(StringComparer.Ordinal);

    public LoginThrottle(LoginThrottleOptions options, string baseDir)
    {
        _o = options;
        _path = System.IO.Path.IsPathRooted(options.StateFile) ? options.StateFile : System.IO.Path.Combine(baseDir, options.StateFile);
        Load();
    }

    /// <summary>Returns (allowed, retryAfterSeconds, reason) for the given user+ip.</summary>
    public (bool Allowed, int RetryAfterSeconds, string? Reason) Check(string username, string? ip)
    {
        var now = DateTimeOffset.UtcNow;
        lock (_gate)
        {
            if (TryLocked(_byUser, username, now, out var uSec))
            {
                return (false, uSec, "username temporarily locked");
            }
            if (ip is not null && TryLocked(_byIp, ip, now, out var iSec))
            {
                return (false, iSec, "too many attempts from this address");
            }
        }
        return (true, 0, null);
    }

    public void RecordFailure(string username, string? ip)
    {
        var now = DateTimeOffset.UtcNow;
        var window = TimeSpan.FromMinutes(Math.Max(1, _o.FailureWindowMinutes));
        lock (_gate)
        {
            Bump(_byUser, username, now, window, _o.MaxUsernameFailures);
            if (ip is not null)
            {
                Bump(_byIp, ip, now, window, _o.MaxIpFailures);
            }
            Save();
        }
    }

    public void Reset(string username)
    {
        lock (_gate)
        {
            if (_byUser.TryRemove(username, out _))
            {
                Save();
            }
        }
    }

    private bool TryLocked(ConcurrentDictionary<string, Entry> map, string key, DateTimeOffset now, out int seconds)
    {
        seconds = 0;
        if (!map.TryGetValue(key, out var e))
        {
            return false;
        }
        if (e.LockedUntil > now)
        {
            seconds = (int)Math.Ceiling((e.LockedUntil - now).TotalSeconds);
            return true;
        }
        // window elapsed: forget old failures so a quiet period resets the count
        if (e.LastFailure + TimeSpan.FromMinutes(Math.Max(1, _o.FailureWindowMinutes)) < now && e.LockedUntil <= now)
        {
            e.Failures = 0;
        }
        return false;
    }

    private void Bump(ConcurrentDictionary<string, Entry> map, string key, DateTimeOffset now, TimeSpan window, int max)
    {
        var e = map.GetOrAdd(key, _ => new Entry());
        if (e.LastFailure + window < now && e.LockedUntil <= now)
        {
            e.Failures = 0;
            e.Lockouts = 0;
        }
        e.Failures++;
        e.LastFailure = now;
        if (e.Failures >= max)
        {
            e.Lockouts++;
            var dur = Math.Min(_o.MaxLockoutSeconds, _o.BaseLockoutSeconds * (1 << Math.Min(e.Lockouts - 1, 10)));
            e.LockedUntil = now.AddSeconds(dur);
            e.Failures = 0; // restart counting after the lock
        }
    }

    private void Load()
    {
        try
        {
            if (!File.Exists(_path)) return;
            var data = JsonSerializer.Deserialize<State>(File.ReadAllText(_path));
            if (data is null) return;
            foreach (var (k, v) in data.Users) _byUser[k] = v;
            foreach (var (k, v) in data.Ips) _byIp[k] = v;
        }
        catch (Exception e) when (e is IOException or JsonException)
        {
            // corrupt state file: start clean rather than refuse to serve
        }
    }

    private void Save()
    {
        try
        {
            var data = new State { Users = new(_byUser), Ips = new(_byIp) };
            var tmp = _path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(data));
            File.Move(tmp, _path, overwrite: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // never fail a login because the counter file could not be written
        }
    }

    private sealed class State
    {
        public Dictionary<string, Entry> Users { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, Entry> Ips { get; set; } = new(StringComparer.Ordinal);
    }
}
