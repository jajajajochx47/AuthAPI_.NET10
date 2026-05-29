using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.AspNetCore.Identity;

namespace AuthAPI.Services;

public interface ITokenService
{
    Task<JwtSecurityToken> CreateAccessTokenAsync(IdentityUser user, IEnumerable<string> userRoles);
    ClaimsPrincipal? GetPrincipalFromExpiredToken(string accessToken);
    string CreateRefreshToken();
    string HashToken(string token);
    int GetRefreshTokenDays();
}
