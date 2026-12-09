using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace Syslog.Api;

/// <summary>Mints and validates the API's bearer tokens. A token carries the user's name, role,
/// and one claim per granted scope; it is signed HS256 with the configured secret. Issuing
/// requires an authenticated user (see the /token endpoint) or the bootstrap secret.</summary>
public sealed class TokenService(ApiOptions options, byte[]? signingKey = null)
{
    /// <summary>
    /// The signing key: Api:JwtSecret if set (32+ characters), else the random key kept in
    /// <paramref name="file"/>, created (64 random bytes) on first use.
    /// </summary>
    public static byte[] LoadOrCreateKey(ApiOptions options, string file)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!string.IsNullOrEmpty(options.JwtSecret))
        {
            if (options.JwtSecret.Length < 32)
            {
                throw new InvalidOperationException("Api:JwtSecret must be at least 32 characters (or empty, to use a generated key)");
            }
            return Encoding.UTF8.GetBytes(options.JwtSecret);
        }
        if (File.Exists(file))
        {
            var k = Convert.FromBase64String(File.ReadAllText(file).Trim());
            if (k.Length >= 32)
            {
                return k;
            }
        }
        var key = System.Security.Cryptography.RandomNumberGenerator.GetBytes(64);
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(file))!);
        File.WriteAllText(file, Convert.ToBase64String(key));
        return key;
    }

    public const string ScopeClaim = "scope";
    public const string RoleClaim = "role";

    private SymmetricSecurityKey Key => new(signingKey ?? Encoding.UTF8.GetBytes(options.JwtSecret));

    public const string AuthTimeClaim = "auth_time";

    /// <summary>A bearer token. <paramref name="authTime"/> is when the user signed in with a password (kept across refreshes).</summary>
    public string Issue(string subject, UserRole role, string[] scopes, DateTimeOffset? authTime = null)
    {
        var creds = new SigningCredentials(Key, SecurityAlgorithms.HmacSha256);
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, subject),
            new(RoleClaim, role.ToString()),
            new(AuthTimeClaim, (authTime ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)),
        };
        foreach (var s in scopes)
        {
            claims.Add(new Claim(ScopeClaim, s));
        }
        var token = new JwtSecurityToken(
            issuer: options.Issuer,
            audience: options.Audience,
            claims: claims,
            notBefore: DateTime.UtcNow,
            expires: DateTime.UtcNow.AddMinutes(options.TokenMinutes),
            signingCredentials: creds);
        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    public TokenValidationParameters ValidationParameters() => new()
    {
        ValidateIssuer = true,
        ValidIssuer = options.Issuer,
        ValidateAudience = true,
        ValidAudience = options.Audience,
        ValidateIssuerSigningKey = true,
        IssuerSigningKey = Key,
        ValidateLifetime = true,
        ClockSkew = TimeSpan.FromSeconds(30),
    };
}
