namespace AuthAPI.Models;

public class RefreshTokenModel
{
    public required string AccessToken { get; set; }
    public required string RefreshToken { get; set; }
}

public class LogoutModel
{
    public string? RefreshToken { get; set; }
}

public class UserDataModel
{
    public string? UserName { get; set; }
    public string? Email { get; set; }
    public IEnumerable<string> Roles { get; set; } = [];
}

public class LoginResponseModel
{
    public required string Token { get; set; }
    public required string RefreshToken { get; set; }
    public DateTime Expiration { get; set; }
    public required UserDataModel UserData { get; set; }
}

public class RefreshTokenResponseModel
{
    public required string Token { get; set; }
    public required string RefreshToken { get; set; }
    public DateTime Expiration { get; set; }
}
