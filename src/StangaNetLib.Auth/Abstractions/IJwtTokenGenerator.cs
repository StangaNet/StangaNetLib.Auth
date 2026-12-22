using System.Security.Claims;

namespace StangaNetLib.Auth.Abstractions;

/// <summary>Generates and validates JWT access tokens, and produces refresh token strings.</summary>
public interface IJwtTokenGenerator
{
    /// <summary>Creates a signed access token embedding the given identity claims.</summary>
    /// <param name="userId">The subject identifier embedded as the <c>sub</c> claim.</param>
    /// <param name="email">The user's email address embedded as the <c>email</c> claim.</param>
    /// <param name="roles">One or more roles assigned to the user; each becomes a separate <c>role</c> claim.</param>
    /// <param name="deviceId">The device identifier embedded as the <c>device_id</c> claim.</param>
    /// <returns>A signed JWT string.</returns>
    string GenerateAccessToken(string userId, string email, IEnumerable<string> roles, string deviceId);

    /// <summary>
    /// Creates a signed access token with the standard identity claims plus <paramref name="additionalClaims"/>,
    /// for application-specific data such as a tenant id or a security stamp.
    /// </summary>
    /// <param name="userId">The subject identifier embedded as the <c>sub</c> claim.</param>
    /// <param name="email">The user's email address embedded as the <c>email</c> claim.</param>
    /// <param name="roles">One or more roles assigned to the user; each becomes a separate <c>role</c> claim.</param>
    /// <param name="deviceId">The device identifier embedded as the <c>device_id</c> claim.</param>
    /// <param name="additionalClaims">
    /// Extra claims. Claims the generator sets itself are rejected with <see cref="ArgumentException"/>:
    /// <c>sub</c>, <c>email</c>, <c>role</c>, <c>device_id</c>, <c>jti</c>, <c>iss</c>, <c>aud</c>, <c>exp</c>,
    /// <c>nbf</c> and <c>iat</c>.
    /// </param>
    /// <returns>A signed JWT string.</returns>
    /// <remarks>
    /// Added in 2.1.0 as a default interface method so existing implementations keep compiling; the default throws
    /// <see cref="NotSupportedException"/>. The built-in <c>JwtTokenGenerator</c> implements it.
    /// </remarks>
    string GenerateAccessToken(
        string userId,
        string email,
        IEnumerable<string> roles,
        string deviceId,
        IEnumerable<Claim> additionalClaims)
        => throw new NotSupportedException(
            $"{GetType().Name} does not support additional claims. Implement this overload to enable them.");

    /// <summary>Creates a cryptographically random refresh token string (not a JWT).</summary>
    /// <returns>A Base64-encoded string of 64 random bytes.</returns>
    string GenerateRefreshToken();

    /// <summary>
    /// Extracts the <c>jti</c> claim from an access token without signature validation.
    /// Use this to look up the token in the revocation blacklist.
    /// </summary>
    /// <param name="accessToken">The JWT string to read.</param>
    /// <returns>The token ID, or <c>null</c> if the string is not a readable JWT.</returns>
    string? GetTokenId(string accessToken);

    /// <summary>
    /// Validates the token signature, issuer, audience, and expiry.
    /// </summary>
    /// <param name="token">The access token to validate.</param>
    /// <param name="tokenId">The <c>jti</c> claim if validation succeeds; <c>null</c> otherwise.</param>
    /// <returns><c>true</c> if the token is valid and not expired.</returns>
    bool ValidateToken(string token, out string? tokenId);
}
