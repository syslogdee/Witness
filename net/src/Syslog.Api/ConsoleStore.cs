using System.Text.Json;

namespace Syslog.Api;

#pragma warning disable CA2227 // read from and written to JSON

public sealed class SavedSearch
{
    public string Name { get; set; } = "";
    /// <summary>The Search page's filters, as the console wrote them (JSON).</summary>
    public string Filters { get; set; } = "{}";
}

public sealed class UserConsoleState
{
    public DateTimeOffset? LastSeen { get; set; }
    public List<SavedSearch> SavedSearches { get; set; } = [];
}

public sealed class SenderInfo
{
    public string Group { get; set; } = "";
    public string Owner { get; set; } = "";
    public string Location { get; set; } = "";
    public string Note { get; set; } = "";
}

public sealed class ReviewProgress
{
    public string By { get; set; } = "";
    public DateTimeOffset Updated { get; set; }
    /// <summary>The guided review's state, as the console wrote it (JSON): which steps are done, notes per item.</summary>
    public string State { get; set; } = "{}";
}

public sealed class ConsoleState
{
    public Dictionary<string, UserConsoleState> Users { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, SenderInfo> Senders { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, ReviewProgress> Reviews { get; set; } = new(StringComparer.Ordinal);
}

/// <summary>
/// What the console remembers on the server, in console-state.json in the data folder: each user's
/// saved searches and last visit, what each sender is (group, owner, location, note), and the
/// progress of guided weekly reviews. Convenience data only: nothing here is evidence, and losing
/// the file loses no logs, alerts or sign-offs. Written whole (temp file, then rename) under a lock.
/// </summary>
public sealed class ConsoleStore
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };
    private readonly string _path;
    private readonly Lock _gate = new();
    private ConsoleState _state;

    public ConsoleStore(string path)
    {
        _path = path;
        _state = Load();
    }

    private ConsoleState Load()
    {
        try
        {
            if (File.Exists(_path))
            {
                var s = JsonSerializer.Deserialize<ConsoleState>(File.ReadAllText(_path));
                if (s is not null)
                {
                    s.Users = new Dictionary<string, UserConsoleState>(s.Users, StringComparer.OrdinalIgnoreCase);
                    s.Senders = new Dictionary<string, SenderInfo>(s.Senders, StringComparer.OrdinalIgnoreCase);
                    return s;
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            // an unreadable file starts empty: it only holds conveniences
        }
        return new ConsoleState();
    }

    private void Save()
    {
        var tmp = _path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_state, Json));
        File.Move(tmp, _path, true);
    }

    private static string Cut(string? s, int max)
    {
        s = (s ?? "").Trim();
        return s.Length > max ? s[..max] : s;
    }

    public UserConsoleState User(string name)
    {
        lock (_gate)
        {
            var u = _state.Users.GetValueOrDefault(name);
            return new UserConsoleState { LastSeen = u?.LastSeen, SavedSearches = u?.SavedSearches.ToList() ?? [] };
        }
    }

    public DateTimeOffset MarkSeen(string name)
    {
        lock (_gate)
        {
            var u = _state.Users.TryGetValue(name, out var x) ? x : _state.Users[name] = new UserConsoleState();
            u.LastSeen = DateTimeOffset.UtcNow;
            Save();
            return u.LastSeen.Value;
        }
    }

    /// <summary>Saves (or replaces, by name) a search. Returns why not, or null.</summary>
    public string? SaveSearch(string user, string name, string filters)
    {
        name = Cut(name, 60);
        if (name.Length == 0)
        {
            return "give the search a name";
        }
        if (filters is null || filters.Length > 2000)
        {
            return "that search is too long to save";
        }
        try
        {
            using var _ = JsonDocument.Parse(filters);
        }
        catch (JsonException)
        {
            return "that search could not be read";
        }
        lock (_gate)
        {
            var u = _state.Users.TryGetValue(user, out var x) ? x : _state.Users[user] = new UserConsoleState();
            u.SavedSearches.RemoveAll(s => string.Equals(s.Name, name, StringComparison.OrdinalIgnoreCase));
            if (u.SavedSearches.Count >= 30)
            {
                return "30 searches are saved already: delete one first";
            }
            u.SavedSearches.Add(new SavedSearch { Name = name, Filters = filters });
            Save();
            return null;
        }
    }

    public bool DeleteSearch(string user, string name)
    {
        lock (_gate)
        {
            if (!_state.Users.TryGetValue(user, out var u) || u.SavedSearches.RemoveAll(s => string.Equals(s.Name, name, StringComparison.OrdinalIgnoreCase)) == 0)
            {
                return false;
            }
            Save();
            return true;
        }
    }

    public IReadOnlyDictionary<string, SenderInfo> Senders
    {
        get
        {
            lock (_gate)
            {
                return new Dictionary<string, SenderInfo>(_state.Senders, StringComparer.OrdinalIgnoreCase);
            }
        }
    }

    public void SetSender(string address, string? group, string? owner, string? location, string? note)
    {
        var info = new SenderInfo { Group = Cut(group, 60), Owner = Cut(owner, 120), Location = Cut(location, 120), Note = Cut(note, 1000) };
        lock (_gate)
        {
            if (info.Group.Length + info.Owner.Length + info.Location.Length + info.Note.Length == 0)
            {
                _state.Senders.Remove(address);
            }
            else
            {
                _state.Senders[address] = info;
            }
            Save();
        }
    }

    public ReviewProgress? Review(string week)
    {
        lock (_gate)
        {
            return _state.Reviews.GetValueOrDefault(week);
        }
    }

    /// <summary>Keeps the guided review's progress for a week (the newest 60 weeks are kept). Returns why not, or null.</summary>
    public string? SaveReview(string week, string by, string state)
    {
        if (state is null || state.Length > 200_000)
        {
            return "the review notes are too long to save";
        }
        try
        {
            using var _ = JsonDocument.Parse(state);
        }
        catch (JsonException)
        {
            return "the review progress could not be read";
        }
        lock (_gate)
        {
            _state.Reviews[week] = new ReviewProgress { By = by, Updated = DateTimeOffset.UtcNow, State = state };
            foreach (var old in _state.Reviews.Keys.OrderByDescending(k => k, StringComparer.Ordinal).Skip(60).ToList())
            {
                _state.Reviews.Remove(old);
            }
            Save();
            return null;
        }
    }
}
