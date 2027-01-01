using System.Security.Cryptography;
using System.Text;
using CityAssets.Api.DTOs.Auth;
using CityAssets.Core.Constants;
using CityAssets.Core.Entities;
using CityAssets.Core.Interfaces;
using CityAssets.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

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
    Task<ServiceResult<CurrentUserDto>> RegisterAsync(RegisterRequest request, CancellationToken ct = default);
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
    private readonly ILogger<AuthService> _logger;
    private readonly IHostEnvironment _env;

    public AuthService(
        AppDbContext db,
        IPasswordHasher passwordHasher,
        ITokenService tokenService,
        ILogger<AuthService> logger,
        IHostEnvironment env)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _tokenService = tokenService;
        _logger = logger;
        _env = env;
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

    /// <summary>Register: a visitor creates an account. Everyone who registers by themselves is a Technician.</summary>
    public async Task<ServiceResult<CurrentUserDto>> RegisterAsync(RegisterRequest request, CancellationToken ct = default)
    {
        // Emails are stored in lower case (database check constraint).
        var email = request.Email.Trim().ToLowerInvariant();

        // Duplicate email: rejected with a clear message.
        if (await _db.Users.AnyAsync(u => u.Email == email, ct))
        {
            return ServiceResult<CurrentUserDto>.Fail(ServiceError.Conflict, $"A user with the email {email} already exists.");
        }

        var role = await _db.Roles.FirstOrDefaultAsync(r => r.Name == RoleNames.Technician, ct);
        if (role is null)
        {
            return ServiceResult<CurrentUserDto>.Fail(ServiceError.Validation, "The Technician role does not exist.");
        }

        var user = new User
        {
            FullName = request.FullName.Trim(),
            Email = email,
            PhoneNumber = request.PhoneNumber.Trim(),
            // The password is hashed before it is saved, and it is never returned.
            PasswordHash = _passwordHasher.Hash(request.Password),
            Role = role,
            IsActive = true,
            CreatedAt = DateTime.UtcNow,
        };
        _db.Users.Add(user);

        try
        {
            await _db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.IsUniqueViolation())
        {
            // Two people registered the same email at the same moment: the unique index catches it.
            return ServiceResult<CurrentUserDto>.Fail(ServiceError.Conflict, $"A user with the email {email} already exists.");
        }

        return ServiceResult<CurrentUserDto>.Success(ToDto(user));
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

        if (_env.IsDevelopment())
        {
            var resetUrl = $"http://localhost:4200/reset-password?token={Uri.EscapeDataString(rawToken)}";
            _logger.LogInformation("DEV Password reset link: {ResetUrl} | Raw token: {Token}", resetUrl, rawToken);
        }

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