using StangaNetLib.Auth.Abstractions;

namespace StangaNetLib.Auth.Services;

/// <summary>
/// Moves stored passwords to a new algorithm without forcing resets. New hashes always come from the primary hasher;
/// verification also accepts hashes from the legacy hashers. <see cref="NeedsRehash(string)"/> delegates to the
/// primary hasher, which reports legacy hashes (and its own hashes with outdated parameters) as needing a rehash:
/// after a successful login, store <c>Hash(password)</c> when it returns <see langword="true"/>.
/// </summary>
public sealed class MigratingPasswordHasher : IPasswordHasher
{
    private readonly IPasswordHasher _primary;
    private readonly IReadOnlyList<IPasswordHasher> _legacy;

    /// <summary>Creates a hasher that hashes with <paramref name="primary"/> and also verifies <paramref name="legacy"/> hashes.</summary>
    /// <param name="primary">The current algorithm, used for every new hash.</param>
    /// <param name="legacy">Previous algorithms, tried in order when the primary hasher rejects a hash.</param>
    public MigratingPasswordHasher(IPasswordHasher primary, params IPasswordHasher[] legacy)
    {
        ArgumentNullException.ThrowIfNull(primary);
        ArgumentNullException.ThrowIfNull(legacy);
        if (legacy.Any(h => h is null))
            throw new ArgumentException("Legacy hashers cannot be null.", nameof(legacy));

        _primary = primary;
        _legacy = legacy;
    }

    /// <inheritdoc />
    public string Hash(string password) => _primary.Hash(password);

    /// <inheritdoc />
    public bool Verify(string password, string hash)
    {
        if (string.IsNullOrEmpty(password) || string.IsNullOrEmpty(hash))
            return false;

        if (TryVerify(_primary, password, hash))
            return true;

        foreach (var hasher in _legacy)
        {
            if (TryVerify(hasher, password, hash))
                return true;
        }

        return false;
    }

    /// <inheritdoc />
    public bool NeedsRehash(string hash) => _primary.NeedsRehash(hash);

    // A hasher given a hash in another format may throw (for example a BCrypt salt parse error): treat it as no match.
    private static bool TryVerify(IPasswordHasher hasher, string password, string hash)
    {
        try
        {
            return hasher.Verify(password, hash);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or InvalidOperationException
                                   or BCrypt.Net.SaltParseException)
        {
            return false;
        }
    }
}
