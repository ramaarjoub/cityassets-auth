using System.Security.Cryptography;
using System.Text;
using CityAssets.Api.DTOs.Auth;
using CityAssets.Core.Entities;
using CityAssets.Core.Interfaces;
using CityAssets.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace CityAssets.Api.Services;

public enum LoginStatus
{
    Success,
    InvalidCredentials,
    Deactivated
}

public record LoginResult(LoginStatus Status, LoginResponse? Response = null);

public interface IAuthService
{
    Task<LoginResult> LoginAsync(LoginRequest request, CancellationToken ct = default);
    Task<CurrentUserDto?> GetCurrentUserAsync(int userId, CancellationToken ct = default);
    Task<string?> RequestPasswordResetAsync(ForgotPasswordRequest request, CancellationToken ct = default);
    Task<bool> ResetPasswordAsync(ResetPasswordRequest request, CancellationToken ct = default);
}

public class AuthService : IAuthService
{
    // A hash of a random string, made once. It is checked when the email does not exist, so a wrong
    // email takes as long as a wrong password and an attacker cannot discover which emails exist.
    private static string? _dummyHash;

    private readonly AppDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly ITokenService _tokenService;

    public AuthService(AppDbContext db, IPasswordHasher passwordHasher, ITokenService tokenService)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _tokenService = tokenService;
    }

    public async Task<LoginResult> LoginAsync(LoginRequest request, CancellationToken ct = default)
    {
        // Emails are stored in lower case (database check constraint).
        var email = request.Email.Trim().ToLowerInvariant();

        var user = await _db.Users
            .Include(u => u.Role)
            .Include(u => u.District)
            .FirstOrDefaultAsync(u => u.Email == email, ct);

        if (user is null)
        {
            _dummyHash ??= _passwordHasher.Hash(Guid.NewGuid().ToString());
            _passwordHasher.Verify(request.Password, _dummyHash);
            return new LoginResult(LoginStatus.InvalidCredentials);
        }

        if (!_passwordHasher.Verify(request.Password, user.PasswordHash))
        {
            return new LoginResult(LoginStatus.InvalidCredentials);
        }

        // FR-06: a deactivated user cannot log in. Said only after the password is correct.
        if (!user.IsActive)
        {
            return new LoginResult(LoginStatus.Deactivated);
        }

        var (token, expiresAt) = _tokenService.CreateToken(user);
        return new LoginResult(LoginStatus.Success, new LoginResponse(token, expiresAt, ToDto(user)));
    }

    public async Task<CurrentUserDto?> GetCurrentUserAsync(int userId, CancellationToken ct = default)
    {
        var user = await _db.Users
            .AsNoTracking()
            .Include(u => u.Role)
            .Include(u => u.District)
            .FirstOrDefaultAsync(u => u.Id == userId, ct);

        return user is null ? null : ToDto(user);
    }

    public async Task<string?> RequestPasswordResetAsync(ForgotPasswordRequest request, CancellationToken ct = default)
    {
        var email = request.Email.Trim().ToLowerInvariant();

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == email, ct);
        if (user is null || !user.IsActive)
        {
            return null;
        }

        var now = DateTime.UtcNow;

        // Invalidate any previous unused tokens for this user.
        var activeTokens = await _db.PasswordResetTokens
            .Where(t => t.UserId == user.Id && t.UsedAtUtc == null && t.ExpiresAtUtc > now)
            .ToListAsync(ct);

        foreach (var existing in activeTokens)
        {
            existing.UsedAtUtc = now;
        }

        var rawToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var tokenHash = ComputeSha256Hex(rawToken);

        _db.PasswordResetTokens.Add(new PasswordResetToken
        {
            UserId = user.Id,
            TokenHash = tokenHash,
            ExpiresAtUtc = now.AddMinutes(15),
            CreatedAtUtc = now
        });

        await _db.SaveChangesAsync(ct);

        // Useful in development/demo before wiring an email provider.
        return rawToken;
    }

    public async Task<bool> ResetPasswordAsync(ResetPasswordRequest request, CancellationToken ct = default)
    {
        var tokenHash = ComputeSha256Hex(request.Token.Trim());
        var now = DateTime.UtcNow;

        var resetToken = await _db.PasswordResetTokens
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, ct);

        if (resetToken is null || resetToken.UsedAtUtc is not null || resetToken.ExpiresAtUtc <= now)
        {
            return false;
        }

        if (!resetToken.User.IsActive)
        {
            return false;
        }

        resetToken.User.PasswordHash = _passwordHasher.Hash(request.NewPassword);
        resetToken.UsedAtUtc = now;

        await _db.SaveChangesAsync(ct);
        return true;
    }

    private static string ComputeSha256Hex(string input)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(bytes);
    }

    private static CurrentUserDto ToDto(User user) => new(
        user.Id, user.FullName, user.Email, user.PhoneNumber, user.Role.Name, user.DistrictId, user.District?.Name);
}