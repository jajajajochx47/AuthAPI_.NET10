namespace AuthAPI.Services;

public enum AuthServiceStatus
{
    Ok,
    BadRequest,
    Unauthorized,
    Conflict,
    Locked
}

public class AuthServiceResult
{
    public AuthServiceStatus Status { get; init; }
    public object? Value { get; init; }

    public static AuthServiceResult Ok(object value) => new()
    {
        Status = AuthServiceStatus.Ok,
        Value = value
    };

    public static AuthServiceResult BadRequest(object value) => new()
    {
        Status = AuthServiceStatus.BadRequest,
        Value = value
    };

    public static AuthServiceResult Unauthorized(object? value = null) => new()
    {
        Status = AuthServiceStatus.Unauthorized,
        Value = value
    };

    public static AuthServiceResult Conflict(object value) => new()
    {
        Status = AuthServiceStatus.Conflict,
        Value = value
    };

    public static AuthServiceResult Locked(object value) => new()
    {
        Status = AuthServiceStatus.Locked,
        Value = value
    };
}
