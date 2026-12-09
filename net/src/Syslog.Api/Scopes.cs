namespace Syslog.Api;

/// <summary>The API's permission scopes. A token carries the scopes its user's role grants.</summary>
public static class Scopes
{
    public const string MessagesRead = "messages.read";
    public const string RulesRead = "rules.read";
    public const string RulesWrite = "rules.write";
    public const string UsersRead = "users.read";
    public const string UsersWrite = "users.write";
    /// <summary>Acknowledge alerts.</summary>
    public const string AlertsWrite = "alerts.write";
    /// <summary>Sign off a weekly audit packet (the AU-6 review record).</summary>
    public const string ReportsSign = "reports.sign";
    /// <summary>See the settings in effect (secrets masked).</summary>
    public const string SettingsRead = "settings.read";
    /// <summary>Change the report schedule, recipients and the site's watchlist choices.</summary>
    public const string SettingsWrite = "settings.write";
    /// <summary>Name senders.</summary>
    public const string HostsWrite = "hosts.write";

    /// <summary>Every scope. Each one is an authorization policy of the same name.</summary>
    public static IReadOnlyList<string> All { get; } =
        [MessagesRead, RulesRead, RulesWrite, UsersRead, UsersWrite, AlertsWrite, ReportsSign, SettingsRead, SettingsWrite, HostsWrite];

    /// <summary>Scopes implied by a role (hierarchical: Admin ⊇ Operator ⊇ Viewer).</summary>
    public static string[] For(UserRole role) => role switch
    {
        UserRole.Admin => [MessagesRead, RulesRead, RulesWrite, UsersRead, UsersWrite, AlertsWrite, ReportsSign, SettingsRead, SettingsWrite, HostsWrite],
        UserRole.Operator => [MessagesRead, RulesRead, RulesWrite, AlertsWrite, ReportsSign, HostsWrite],
        _ => [MessagesRead],
    };
}
