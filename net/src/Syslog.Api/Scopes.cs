namespace Syslog.Api;

/// <summary>The API's permission scopes. A token carries the scopes its user's role grants.</summary>
public static class Scopes
{
    public const string MessagesRead = "messages.read";
    public const string RulesRead = "rules.read";
    public const string RulesWrite = "rules.write";
    public const string UsersRead = "users.read";
    public const string UsersWrite = "users.write";

    /// <summary>Scopes implied by a role (hierarchical: Admin ⊇ Operator ⊇ Viewer).</summary>
    public static string[] For(UserRole role) => role switch
    {
        UserRole.Admin => [MessagesRead, RulesRead, RulesWrite, UsersRead, UsersWrite],
        UserRole.Operator => [MessagesRead, RulesRead, RulesWrite],
        _ => [MessagesRead],
    };
}
