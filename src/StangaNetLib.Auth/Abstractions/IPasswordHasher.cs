namespace StangaNetLib.Auth.Abstractions;

/// <summary>
/// Hashes and verifies passwords. Default DI registration uses BCrypt (SHA-512 pre-hash);
/// call <c>AddStangaNetLibAuthArgon2id</c> (or the self-hosted profile) to switch to Argon2id.
/// </summary>
public interface IPasswordHasher
{
    /// <summary>Produces a salted hash of the given plain-text password.</summary>
    /// <param name="password">The plain-text password to hash.</param>
    /// <returns>An algorithm-specific hash string that includes the embedded salt.</returns>
    string Hash(string password);

    /// <summary>
    /// Returns <c>true</c> if <paramref name="password"/> matches <paramref name="hash"/>.
    /// Timing-safe comparison — safe against timing attacks.
    /// </summary>
    /// <param name="password">The plain-text password to verify.</param>
    /// <param name="hash">The previously stored password hash.</param>
    /// <returns><c>true</c> if the password matches the hash; <c>false</c> otherwise.</returns>
    bool Verify(string password, string hash);

    /// <summary>
    /// Returns <see langword="true"/> when <paramref name="hash"/> should be replaced by a fresh
    /// <see cref="Hash(string)"/> of the same password: it was produced by another algorithm, or with weaker
    /// parameters than the current settings. Call it after a successful <see cref="Verify(string, string)"/> and
    /// store the new hash.
    /// </summary>
    /// <param name="hash">The stored password hash.</param>
    /// <returns><see langword="true"/> if the hash should be upgraded.</returns>
    /// <remarks>
    /// Added in 2.1.0 as a default interface method that returns <see langword="false"/>, so existing
    /// implementations keep compiling. The built-in hashers override it.
    /// </remarks>
    bool NeedsRehash(string hash) => false;
}
