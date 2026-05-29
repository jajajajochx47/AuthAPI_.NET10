using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using AuthAPI.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AuthAPI.Services;

public class AuthService : IAuthService
{
    private readonly ApplicationDbContext _context;
    private readonly UserManager<IdentityUser> _userManager;
    private readonly SignInManager<IdentityUser> _signInManager;
    private readonly RoleManager<IdentityRole> _roleManager;
    private readonly ITokenService _tokenService;

    public AuthService(
        ApplicationDbContext context,
        UserManager<IdentityUser> userManager,
        SignInManager<IdentityUser> signInManager,
        RoleManager<IdentityRole> roleManager,
        ITokenService tokenService)
    {
        _context = context;
        _userManager = userManager;
        _signInManager = signInManager;
        _roleManager = roleManager;
        _tokenService = tokenService;
    }

    public async Task<AuthServiceResult> RegisterAsync(RegisterModel model)
    {
        var userExists = await _userManager.FindByNameAsync(model.Username);
        if (userExists != null)
        {
            return AuthServiceResult.Conflict(new ResponseModel { Status = "Error", Message = "User already exists!" });
        }

        userExists = await _userManager.FindByEmailAsync(model.Email);
        if (userExists != null)
        {
            return AuthServiceResult.Conflict(new ResponseModel { Status = "Error", Message = "Email already exists!" });
        }

        await EnsureUserRoleCreated();

        var user = new IdentityUser
        {
            Email = model.Email,
            SecurityStamp = Guid.NewGuid().ToString(),
            UserName = model.Username
        };

        var result = await _userManager.CreateAsync(user, model.Password);
        if (!result.Succeeded)
        {
            return AuthServiceResult.BadRequest(new
            {
                Status = "Error",
                Message = "User creation failed!",
                Errors = result.Errors.Select(x => x.Description)
            });
        }

        var roleResult = await _userManager.AddToRoleAsync(user, UserRolesModel.User);
        if (!roleResult.Succeeded)
        {
            return AuthServiceResult.BadRequest(new
            {
                Status = "Error",
                Message = "Role assignment failed!",
                Errors = roleResult.Errors.Select(x => x.Description)
            });
        }

        return AuthServiceResult.Ok(new ResponseModel
        {
            Status = "Success",
            Message = "User registered successfully."
        });
    }

    public async Task<AuthServiceResult> LoginAsync(LoginModel model)
    {
        var user = await _userManager.FindByNameAsync(model.Username!);
        if (user == null)
        {
            return AuthServiceResult.Unauthorized();
        }

        var signInResult = await _signInManager.CheckPasswordSignInAsync(
            user,
            model.Password!,
            lockoutOnFailure: true);

        if (signInResult.IsLockedOut)
        {
            return AuthServiceResult.Locked(new ResponseModel
            {
                Status = "Error",
                Message = "User is locked. Please try again later."
            });
        }

        if (!signInResult.Succeeded)
        {
            return AuthServiceResult.Unauthorized();
        }

        var userRoles = await _userManager.GetRolesAsync(user);
        var token = await _tokenService.CreateAccessTokenAsync(user, userRoles);
        var refreshToken = _tokenService.CreateRefreshToken();

        _context.RefreshTokens.Add(new RefreshToken
        {
            UserId = user.Id,
            TokenHash = _tokenService.HashToken(refreshToken),
            ExpiresAt = DateTime.UtcNow.AddDays(_tokenService.GetRefreshTokenDays())
        });
        await _context.SaveChangesAsync();

        return AuthServiceResult.Ok(new LoginResponseModel
        {
            Token = new JwtSecurityTokenHandler().WriteToken(token),
            RefreshToken = refreshToken,
            Expiration = token.ValidTo,
            UserData = new UserDataModel
            {
                UserName = user.UserName,
                Email = user.Email,
                Roles = userRoles
            }
        });
    }

    public async Task<AuthServiceResult> GetCurrentUserAsync(ClaimsPrincipal principal)
    {
        var userId = principal.FindFirstValue(ClaimTypes.NameIdentifier);
        if (userId == null)
        {
            return AuthServiceResult.Unauthorized();
        }

        var user = await _userManager.FindByIdAsync(userId);
        if (user == null)
        {
            return AuthServiceResult.Unauthorized();
        }

        var roles = await _userManager.GetRolesAsync(user);

        return AuthServiceResult.Ok(new UserDataModel
        {
            UserName = user.UserName,
            Email = user.Email,
            Roles = roles
        });
    }

    public async Task<AuthServiceResult> LogoutAsync(ClaimsPrincipal principal, LogoutModel? model)
    {
        var userId = principal.FindFirstValue(ClaimTypes.NameIdentifier);
        if (userId == null)
        {
            return AuthServiceResult.Unauthorized();
        }

        var activeTokens = _context.RefreshTokens.Where(x => x.UserId == userId && x.RevokedAt == null);
        if (!string.IsNullOrWhiteSpace(model?.RefreshToken))
        {
            var tokenHash = _tokenService.HashToken(model.RefreshToken);
            activeTokens = activeTokens.Where(x => x.TokenHash == tokenHash);
        }

        await activeTokens.ExecuteUpdateAsync(setters =>
            setters.SetProperty(x => x.RevokedAt, DateTime.UtcNow));

        var user = await _userManager.FindByIdAsync(userId);
        if (user != null)
        {
            await _userManager.UpdateSecurityStampAsync(user);
        }

        return AuthServiceResult.Ok(new ResponseModel { Status = "Success", Message = "User logged out!" });
    }

    public async Task<AuthServiceResult> RefreshTokenAsync(RefreshTokenModel model)
    {
        var principal = _tokenService.GetPrincipalFromExpiredToken(model.AccessToken);
        if (principal == null)
        {
            return AuthServiceResult.Unauthorized();
        }

        var userId = principal.FindFirstValue(ClaimTypes.NameIdentifier);
        if (userId == null)
        {
            return AuthServiceResult.Unauthorized();
        }

        var user = await _userManager.FindByIdAsync(userId);
        if (user == null)
        {
            return AuthServiceResult.Unauthorized();
        }

        var securityStamp = principal.FindFirstValue("security_stamp");
        if (securityStamp != await _userManager.GetSecurityStampAsync(user))
        {
            return AuthServiceResult.Unauthorized();
        }

        var refreshTokenHash = _tokenService.HashToken(model.RefreshToken);
        var storedToken = await _context.RefreshTokens
            .FirstOrDefaultAsync(x =>
                x.UserId == userId &&
                x.TokenHash == refreshTokenHash);

        if (storedToken == null)
        {
            return AuthServiceResult.Unauthorized();
        }

        if (storedToken.RevokedAt != null)
        {
            await RevokeAllUserRefreshTokens(userId);
            await _userManager.UpdateSecurityStampAsync(user);
            return AuthServiceResult.Unauthorized(new ResponseModel
            {
                Status = "Error",
                Message = "Refresh token reuse detected. Please login again."
            });
        }

        if (storedToken.ExpiresAt <= DateTime.UtcNow)
        {
            storedToken.RevokedAt = DateTime.UtcNow;
            await _context.SaveChangesAsync();
            return AuthServiceResult.Unauthorized();
        }

        await using var transaction = await _context.Database.BeginTransactionAsync();
        storedToken.RevokedAt = DateTime.UtcNow;

        var newRefreshToken = _tokenService.CreateRefreshToken();
        _context.RefreshTokens.Add(new RefreshToken
        {
            UserId = user.Id,
            TokenHash = _tokenService.HashToken(newRefreshToken),
            ExpiresAt = DateTime.UtcNow.AddDays(_tokenService.GetRefreshTokenDays())
        });

        var roles = await _userManager.GetRolesAsync(user);
        var newToken = await _tokenService.CreateAccessTokenAsync(user, roles);
        await _context.SaveChangesAsync();
        await transaction.CommitAsync();

        return AuthServiceResult.Ok(new RefreshTokenResponseModel
        {
            Token = new JwtSecurityTokenHandler().WriteToken(newToken),
            RefreshToken = newRefreshToken,
            Expiration = newToken.ValidTo
        });
    }

    private async Task RevokeAllUserRefreshTokens(string userId)
    {
        await _context.RefreshTokens
            .Where(x => x.UserId == userId && x.RevokedAt == null)
            .ExecuteUpdateAsync(setters => setters.SetProperty(x => x.RevokedAt, DateTime.UtcNow));
    }

    private async Task EnsureUserRoleCreated()
    {
        if (!await _roleManager.RoleExistsAsync(UserRolesModel.User))
        {
            await _roleManager.CreateAsync(new IdentityRole(UserRolesModel.User));
        }
    }
}
