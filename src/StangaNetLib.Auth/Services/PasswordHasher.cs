using StangaNetLib.Auth.Abstractions;

namespace StangaNetLib.Auth.Services;

/// <summary>BCrypt implementation with SHA-512 pre-hashing to support passwords longer than 72 bytes.</summary>
public sealed class PasswordHasher : IPasswordHasher
{
    /// <inheritdoc />
    public string Hash(string password)
        => BCrypt.Net.BCrypt.EnhancedHashPassword(password, BCrypt.Net.HashType.SHA512);

    /// <inheritdoc />
    public bool Verify(string password, string hash)
        => BCrypt.Net.BCrypt.EnhancedVerify(password, hash, BCrypt.Net.HashType.SHA512);

    /// <summary>
    /// Returns <see langword="true"/> when <paramref name="hash"/> is not a BCrypt hash, or uses a work factor
    /// below the default (11).
    /// </summary>
    /// <param name="hash">The stored password hash.</param>
    public bool NeedsRehash(string hash)
    {
        if (string.IsNullOrEmpty(hash) || !hash.StartsWith("$2", StringComparison.Ordinal))
            return true;
        try
        {
            return BCrypt.Net.BCrypt.PasswordNeedsRehash(hash, DefaultWorkFactor);
        }
        catch (BCrypt.Net.SaltParseException)
        {
            return true;
        }
    }

    private const int DefaultWorkFactor = 11;
}
