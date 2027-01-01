using CityAssets.Api.DTOs.Auth;
using CityAssets.Api.Security;
using CityAssets.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace CityAssets.Api.Controllers;

[ApiController]
[Route("api/auth")]
[Produces("application/json")]
public class AuthController : ControllerBase
{
    private readonly IAuthService _authService;

    public AuthController(IAuthService authService)
    {
        _authService = authService;
    }

    /// <summary>FR-02: log in with email and password and receive a JWT.</summary>
    /// <remarks>Demo logins are listed in the README, e.g. admin@cityassets.local / Admin@123.</remarks>
    /// <response code="200">The token, its expiry time (UTC) and the logged-in user.</response>
    /// <response code="400">Email or password missing or not valid.</response>
    /// <response code="401">Wrong email or password.</response>
    /// <response code="403">The account is deactivated.</response>
    [HttpPost("login")]
    [AllowAnonymous]
    [ProducesResponseType(typeof(LoginResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ValidationProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    public async Task<ActionResult<LoginResponse>> Login(LoginRequest request, CancellationToken ct)
    {
        var result = await _authService.LoginAsync(request, ct);

        return result.Status switch
        {
            LoginStatus.Success => Ok(result.Response),
            LoginStatus.Deactivated => Problem(
                statusCode: StatusCodes.Status403Forbidden,
                title: "Account deactivated",
                detail: "This account has been deactivated. Contact an administrator."),
            _ => Problem(
                statusCode: StatusCodes.Status401Unauthorized,
                title: "Login failed",
                detail: "Invalid email or password."),
        };
    }

    /// <summary>Register: a visitor creates an account with full name, email, phone and password.</summary>
    /// <response code="201">The new user. The password is never returned.</response>
    /// <response code="400">A missing field, a bad email, a password shorter than 8 characters, or two passwords that do not match.</response>
    /// <response code="409">The email is already registered.</response>
    [HttpPost("register")]
    [AllowAnonymous]
    [ProducesResponseType(typeof(CurrentUserDto), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ValidationProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public async Task<ActionResult<CurrentUserDto>> Register(RegisterRequest request, CancellationToken ct)
    {
        var result = await _authService.RegisterAsync(request, ct);
        if (result.IsSuccess)
        {
            return StatusCode(StatusCodes.Status201Created, result.Value);
        }

        return Problem(
            statusCode: result.Error == ServiceError.Conflict ? StatusCodes.Status409Conflict : StatusCodes.Status400BadRequest,
            title: result.Error == ServiceError.Conflict ? "Email already registered" : "Registration failed",
            detail: result.Message);
    }

    /// <summary>Forgot password: asks for a reset link. The answer is the same whether or not the email is registered.</summary>
    /// <response code="200">The same message for every email.</response>
    /// <response code="400">The email is missing or not valid.</response>
    [HttpPost("forgot-password")]
    [AllowAnonymous]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ValidationProblemDetails), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> ForgotPassword(ForgotPasswordRequest request, CancellationToken ct)
    {
        await _authService.RequestPasswordResetAsync(request, ct);
        return Ok(new { message = "If this email is registered, a reset link has been sent." });
    }

    /// <summary>Reset password: sets a new password with the token from the reset link. A token works once and expires after 15 minutes.</summary>
    /// <response code="200">The password was changed.</response>
    /// <response code="400">The token is invalid, used or expired, or the new password is not valid.</response>
    [HttpPost("reset-password")]
    [AllowAnonymous]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> ResetPassword(ResetPasswordRequest request, CancellationToken ct)
    {
        var changed = await _authService.ResetPasswordAsync(request, ct);
        if (!changed)
        {
            return Problem(
                statusCode: StatusCodes.Status400BadRequest,
                title: "Reset link not valid",
                detail: "This reset link is invalid or has expired. Please ask for a new one.");
        }

        return Ok(new { message = "Your password was changed. You can log in now." });
    }

    /// <summary>The logged-in user, read from the database (not only from the token).</summary>
    /// <response code="200">The current user.</response>
    /// <response code="401">No token, or the token is invalid or expired.</response>
    [HttpGet("me")]
    [Authorize]
    [ProducesResponseType(typeof(CurrentUserDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<ActionResult<CurrentUserDto>> Me(CancellationToken ct)
    {
        var user = await _authService.GetCurrentUserAsync(User.GetUserId(), ct);
        return user is null ? Unauthorized() : Ok(user);
    }
}