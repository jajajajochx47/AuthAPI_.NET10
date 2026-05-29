using System.Security.Claims;
using AuthAPI.Models;

namespace AuthAPI.Services;

public interface IAuthService
{
    Task<AuthServiceResult> RegisterAsync(RegisterModel model);
    Task<AuthServiceResult> LoginAsync(LoginModel model);
    Task<AuthServiceResult> GetCurrentUserAsync(ClaimsPrincipal principal);
    Task<AuthServiceResult> LogoutAsync(ClaimsPrincipal principal, LogoutModel? model);
    Task<AuthServiceResult> RefreshTokenAsync(RefreshTokenModel model);
}
