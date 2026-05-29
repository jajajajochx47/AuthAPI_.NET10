using AuthAPI.Models;
using AuthAPI.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace AuthAPI.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AuthenticateController : ControllerBase
{
    private readonly IAuthService _authService;

    public AuthenticateController(IAuthService authService)
    {
        _authService = authService;
    }

    [EnableRateLimiting("auth")]
    [HttpPost("register")]
    public async Task<IActionResult> Register([FromBody] RegisterModel model)
    {
        return ToActionResult(await _authService.RegisterAsync(model));
    }

    [EnableRateLimiting("auth")]
    [HttpPost("login")]
    public async Task<IActionResult> Login([FromBody] LoginModel model)
    {
        return ToActionResult(await _authService.LoginAsync(model));
    }

    [Authorize]
    [HttpGet("me")]
    public async Task<IActionResult> Me()
    {
        return ToActionResult(await _authService.GetCurrentUserAsync(User));
    }

    [Authorize]
    [HttpPost("logout")]
    public async Task<IActionResult> Logout([FromBody] LogoutModel? model)
    {
        return ToActionResult(await _authService.LogoutAsync(User, model));
    }

    [EnableRateLimiting("auth")]
    [HttpPost("refresh-token")]
    public async Task<IActionResult> RefreshToken([FromBody] RefreshTokenModel model)
    {
        return ToActionResult(await _authService.RefreshTokenAsync(model));
    }

    private IActionResult ToActionResult(AuthServiceResult result)
    {
        return result.Status switch
        {
            AuthServiceStatus.Ok => Ok(result.Value),
            AuthServiceStatus.BadRequest => BadRequest(result.Value),
            AuthServiceStatus.Conflict => Conflict(result.Value),
            AuthServiceStatus.Locked => StatusCode(StatusCodes.Status423Locked, result.Value),
            AuthServiceStatus.Unauthorized => result.Value == null ? Unauthorized() : Unauthorized(result.Value),
            _ => StatusCode(StatusCodes.Status500InternalServerError)
        };
    }
}
