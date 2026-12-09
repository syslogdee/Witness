using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace Syslog.Api;

/// <summary>Mints and validates the API's bearer tokens. A token carries the user's name, role,
/// and one claim per granted scope; it is signed HS256 with the configured secret. Issuing
/// requires an authenticated user (see the /token endpoint) or the bootstrap secret.</summary>
public sealed class TokenService(ApiOptions options)
{
    public const string ScopeClaim = "scope";
    public const string RoleClaim = "role";

    private SymmetricSecurityKey Key => new(Encoding.UTF8.GetBytes(options.JwtSecret));

    public string Issue(string subject, UserRole role, string[] scopes)
    {
        var creds = new SigningCredentials(Key, SecurityAlgorithms.HmacSha256);
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, subject),
            new(RoleClaim, role.ToString()),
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
