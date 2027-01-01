using System.ComponentModel.DataAnnotations;

namespace CityAssets.Api.DTOs.Auth;

public class LoginRequest
{
    [Required, EmailAddress, MaxLength(256)]
    public string Email { get; set; } = string.Empty;

    [Required, MaxLength(100)]
    public string Password { get; set; } = string.Empty;
}

/// <summary>What Angular stores after login: the token, when it expires, and who is logged in.</summary>
public record LoginResponse(string Token, DateTime ExpiresAt, CurrentUserDto User);

public record CurrentUserDto(
    int Id,
    string FullName,
    string Email,
    string PhoneNumber,
    string Role,
    int? DistrictId,
    string? DistrictName);

/// <summary>Register: a visitor creates an account. The same password rules are used by the reset page.</summary>
public class RegisterRequest
{
    [Required, MaxLength(100)]
    public string FullName { get; set; } = string.Empty;

    [Required, EmailAddress, MaxLength(256)]
    public string Email { get; set; } = string.Empty;

    [Required, MaxLength(30)]
    public string PhoneNumber { get; set; } = string.Empty;

    [Required, MinLength(8, ErrorMessage = "Password must have at least 8 characters."), MaxLength(100)]
    public string Password { get; set; } = string.Empty;

    [Required, Compare(nameof(Password), ErrorMessage = "The two passwords do not match.")]
    public string ConfirmPassword { get; set; } = string.Empty;
}

public class ForgotPasswordRequest
{
    [Required, EmailAddress, MaxLength(256)]
    public string Email { get; set; } = string.Empty;
}

public class ResetPasswordRequest
{
    [Required, MaxLength(256)]
    public string Token { get; set; } = string.Empty;

    [Required, MinLength(8, ErrorMessage = "Password must have at least 8 characters."), MaxLength(100)]
    public string NewPassword { get; set; } = string.Empty;

    [Required, Compare(nameof(NewPassword), ErrorMessage = "The two passwords do not match.")]
    public string ConfirmNewPassword { get; set; } = string.Empty;
}