using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Syslog.Api;

/// <summary>Role a user account may hold. Reads messages vs. also managing users and rules.</summary>
public enum UserRole
{
    Viewer,
    Operator,
    Admin,
}

public sealed class UserAccount
{
    public string Username { get; set; } = "";
    public UserRole Role { get; set; } = UserRole.Viewer;
    public bool Enabled { get; set; } = true;
    public string Salt { get; set; } = "";
    public string Hash { get; set; } = "";

    [JsonIgnore] public bool IsAdmin => Role == UserRole.Admin && Enabled;
}

public sealed class UsersFile
{
    public int Version { get; set; } = 1;
    public List<UserAccount> Users { get; set; } = [];
}

/// <summary>
/// Username/password accounts backed by a JSON file. Passwords are PBKDF2-SHA256 (210k iters,
/// 128-bit salt, 256-bit hash). The store is thread-safe: every mutation rewrites the file
/// atomically (temp + rename) under a lock. This is the single source of truth for who may hold
/// a token; routes.json and messages are separate.
/// </summary>
public sealed class UserStore
{
    private const int Iterations = 210_000;
    private const int SaltBytes = 16;
    private const int HashBytes = 32;

    private readonly string _path;
    private readonly Lock _gate = new();
    private UsersFile _data;

    public UserStore(string path)
    {
        _path = path;
        _data = Load();
    }

    public IReadOnlyList<UserAccount> Users
    {
        get { lock (_gate) { return _data.Users.ToList(); } }
    }

    public UserAccount? Find(string username)
    {
        lock (_gate)
        {
            return _data.Users.FirstOrDefault(u => string.Equals(u.Username, username, StringComparison.OrdinalIgnoreCase));
        }
    }

    /// <summary>Returns true and the role when the password matches an enabled account.</summary>
    public bool Verify(string username, string password, out UserRole role)
    {
        role = UserRole.Viewer;
        var user = Find(username);
        if (user is null || !user.Enabled || string.IsNullOrEmpty(user.Salt) || string.IsNullOrEmpty(user.Hash))
        {
            // Still hash to blunt username-enumeration timing.
            _ = Hash(password, "00000000000000000000000000000000");
            return false;
        }
        var computed = Hash(password, user.Salt);
        var ok = CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(computed), Encoding.UTF8.GetBytes(user.Hash));
        if (ok)
        {
            role = user.Role;
        }
        return ok;
    }

    /// <summary>Creates or replaces an account. Returns false if the username is empty.</summary>
    public bool Upsert(string username, string password, UserRole role, bool enabled)
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password))
        {
            return false;
        }
        lock (_gate)
        {
            var salt = Convert.ToHexString(RandomNumberGenerator.GetBytes(SaltBytes));
            var hash = Hash(password, salt);
            var existing = _data.Users.FirstOrDefault(u =>
                string.Equals(u.Username, username, StringComparison.OrdinalIgnoreCase));
            if (existing is null)
            {
                _data.Users.Add(new UserAccount { Username = username, Role = role, Enabled = enabled, Salt = salt, Hash = hash });
            }
            else
            {
                existing.Role = role;
                existing.Enabled = enabled;
                existing.Salt = salt;
                existing.Hash = hash;
            }
            Save();
            return true;
        }
    }

    /// <summary>
    /// Changes an account's role and/or whether it is enabled, keeping its password. Returns null on
    /// success, or why not (unknown account, or the change would leave no enabled Admin).
    /// </summary>
    public string? Update(string username, UserRole? role, bool? enabled)
    {
        lock (_gate)
        {
            var u = _data.Users.FirstOrDefault(x => string.Equals(x.Username, username, StringComparison.OrdinalIgnoreCase));
            if (u is null)
            {
                return "no such account";
            }
            var newRole = role ?? u.Role;
            var newEnabled = enabled ?? u.Enabled;
            if (u.IsAdmin && !(newRole == UserRole.Admin && newEnabled) && !_data.Users.Any(x => x != u && x.IsAdmin))
            {
                return "this is the only enabled Admin: make another Admin first";
            }
            u.Role = newRole;
            u.Enabled = newEnabled;
            Save();
            return null;
        }
    }

    /// <summary>Whether deleting this account would leave no enabled Admin.</summary>
    public bool IsLastAdmin(string username)
    {
        lock (_gate)
        {
            var u = _data.Users.FirstOrDefault(x => string.Equals(x.Username, username, StringComparison.OrdinalIgnoreCase));
            return u is not null && u.IsAdmin && !_data.Users.Any(x => x != u && x.IsAdmin);
        }
    }

    /// <summary>Sets a new password after checking the current one. Returns null on success, or why not.</summary>
    public string? ChangePassword(string username, string current, string next)
    {
        if (string.IsNullOrEmpty(next) || next.Length < 12)
        {
            return "the new password must be at least 12 characters";
        }
        if (!Verify(username, current, out _))
        {
            return "the current password is not right";
        }
        lock (_gate)
        {
            var u = _data.Users.First(x => string.Equals(x.Username, username, StringComparison.OrdinalIgnoreCase));
            u.Salt = Convert.ToHexString(RandomNumberGenerator.GetBytes(SaltBytes));
            u.Hash = Hash(next, u.Salt);
            Save();
            return null;
        }
    }

    public bool Delete(string username)
    {
        lock (_gate)
        {
            var user = _data.Users.FirstOrDefault(u =>
                string.Equals(u.Username, username, StringComparison.OrdinalIgnoreCase));
            if (user is null)
            {
                return false;
            }
            // Never delete the last enabled admin.
            if (user.IsAdmin && _data.Users.Count(u => u.IsAdmin) <= 1)
            {
                return false;
            }
            _data.Users.Remove(user);
            Save();
            return true;
        }
    }

    public static string Hash(string password, string saltHex)
    {
        var salt = Convert.FromHexString(saltHex);
        var bytes = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password), salt, Iterations, HashAlgorithmName.SHA256, HashBytes);
        return Convert.ToHexString(bytes);
    }

    private UsersFile Load()
    {
        if (!File.Exists(_path))
        {
            return new UsersFile();
        }
        try
        {
            var json = File.ReadAllText(_path);
            return JsonSerializer.Deserialize<UsersFile>(json, JsonOptions()) ?? new UsersFile();
        }
        catch (JsonException)
        {
            throw new InvalidDataException($"{_path} is not valid users JSON");
        }
    }

    private void Save()
    {
        var dir = System.IO.Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }
        var tmp = _path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_data, JsonOptions()));
        File.Move(tmp, _path, overwrite: true);
    }

    private static JsonSerializerOptions JsonOptions() => new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };
}
