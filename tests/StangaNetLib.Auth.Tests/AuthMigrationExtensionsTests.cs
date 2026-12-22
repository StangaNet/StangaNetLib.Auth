using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using StangaNetLib.Auth.Abstractions;
using StangaNetLib.Auth.Extensions;
using StangaNetLib.Auth.Services;
using StangaNetLib.Auth.Settings;
using Xunit;

namespace StangaNetLib.Auth.Tests;

/// <summary>2.1.0: JWT additional claims, NeedsRehash, and BCrypt → Argon2id migration.</summary>
public sealed class AuthMigrationExtensionsTests
{
    // Cheap Argon2id parameters keep the tests fast; the defaults are much stronger.
    private static Argon2idPasswordHasher Argon(int memoryKb = 1024, int iterations = 1)
        => new(Options.Create(new Argon2idSettings { MemorySizeKb = memoryKb, Iterations = iterations }));

    private static JwtTokenGenerator Jwt() => new(Options.Create(new JwtSettings
    {
        Secret = "test-secret-key-must-be-at-least-32-characters",
        Issuer = "test-issuer",
        Audience = "test-audience",
        AccessTokenExpiryMinutes = 15,
        RefreshTokenExpiryDays = 30,
    }));

    [Fact]
    public void GenerateAccessToken_WithAdditionalClaims_EmbedsThem_AndTokenStillValidates()
    {
        var sut = Jwt();

        var token = sut.GenerateAccessToken("u1", "u@test.com", ["Teacher"], "dev1",
            [new Claim("iid", "institute-7"), new Claim("sst", "stamp-1")]);

        var claims = new JwtSecurityTokenHandler().ReadJwtToken(token).Claims.ToList();
        claims.Should().Contain(c => c.Type == "iid" && c.Value == "institute-7");
        claims.Should().Contain(c => c.Type == "sst" && c.Value == "stamp-1");
        claims.Should().Contain(c => c.Type == "sub" && c.Value == "u1");
        sut.ValidateToken(token, out var tokenId).Should().BeTrue();
        tokenId.Should().NotBeNullOrEmpty();
    }

    [Theory]
    [InlineData("sub")]
    [InlineData("email")]
    [InlineData("role")]
    [InlineData("device_id")]
    [InlineData("jti")]
    [InlineData("iss")]
    [InlineData("aud")]
    [InlineData("exp")]
    [InlineData("nbf")]
    [InlineData("iat")]
    public void GenerateAccessToken_ReservedAdditionalClaim_IsRejected(string type)
    {
        var act = () => Jwt().GenerateAccessToken("u1", "u@test.com", [], "dev1", [new Claim(type, "x")]);

        act.Should().Throw<ArgumentException>().WithMessage($"*'{type}'*");
    }

    [Fact]
    public void GenerateAccessToken_AdditionalClaims_DefaultInterfaceMethod_ThrowsForCustomImplementations()
    {
        IJwtTokenGenerator custom = new LegacyGenerator();

        var act = () => custom.GenerateAccessToken("u1", "e", [], "d", [new Claim("x", "y")]);

        act.Should().Throw<NotSupportedException>();
    }

    [Fact]
    public void NeedsRehash_DefaultInterfaceMethod_IsFalse()
        => ((IPasswordHasher)new LegacyHasher()).NeedsRehash("anything").Should().BeFalse();

    [Fact]
    public void Argon2id_NeedsRehash_FalseForCurrentParameters_TrueForWeakerOrForeignHashes()
    {
        var weak = Argon(memoryKb: 1024, iterations: 1).Hash("pw");
        var strong = Argon(memoryKb: 2048, iterations: 2);
        var current = strong.Hash("pw");
        var bcrypt = new PasswordHasher().Hash("pw");

        strong.NeedsRehash(current).Should().BeFalse();
        strong.NeedsRehash(weak).Should().BeTrue();
        strong.NeedsRehash(bcrypt).Should().BeTrue();
        strong.NeedsRehash("not-a-hash").Should().BeTrue();
    }

    [Fact]
    public void BCrypt_NeedsRehash_FalseForOwnHash_TrueForArgon2idOrLowWorkFactor()
    {
        var sut = new PasswordHasher();

        sut.NeedsRehash(sut.Hash("pw")).Should().BeFalse();
        sut.NeedsRehash(Argon().Hash("pw")).Should().BeTrue();
        sut.NeedsRehash(BCrypt.Net.BCrypt.HashPassword("pw", workFactor: 4)).Should().BeTrue();
    }

    [Fact]
    public void Migrating_HashesWithPrimary_VerifiesBoth_AndFlagsLegacyForRehash()
    {
        var argon = Argon();
        var bcrypt = new PasswordHasher();
        var sut = new MigratingPasswordHasher(argon, bcrypt);
        var legacyHash = bcrypt.Hash("secret");

        var newHash = sut.Hash("secret");

        newHash.Should().StartWith("$argon2id$");
        sut.Verify("secret", newHash).Should().BeTrue();
        sut.Verify("secret", legacyHash).Should().BeTrue();
        sut.Verify("wrong", legacyHash).Should().BeFalse();
        sut.Verify("wrong", newHash).Should().BeFalse();
        sut.NeedsRehash(legacyHash).Should().BeTrue();
        sut.NeedsRehash(newHash).Should().BeFalse();
    }

    [Fact]
    public void Migrating_LegacyHasherThatThrowsOnForeignFormat_IsTreatedAsNoMatch()
    {
        var sut = new MigratingPasswordHasher(new PasswordHasher(), Argon());

        sut.Verify("pw", "$argon2id$garbage").Should().BeFalse();
        sut.Verify("pw", "plain-text").Should().BeFalse();
        sut.Verify("", "x").Should().BeFalse();
    }

    [Fact]
    public void AddStangaNetLibAuthArgon2idMigratingFromBCrypt_RegistersMigratingHasher()
    {
        var services = new ServiceCollection();
        services.AddStangaNetLibAuthArgon2idMigratingFromBCrypt(configure: o =>
        {
            o.MemorySizeKb = 1024;
            o.Iterations = 1;
        });
        using var provider = services.BuildServiceProvider();

        var hasher = provider.GetRequiredService<IPasswordHasher>();
        hasher.Should().BeOfType<MigratingPasswordHasher>();
        hasher.Verify("pw", new PasswordHasher().Hash("pw")).Should().BeTrue();
        hasher.Hash("pw").Should().StartWith("$argon2id$");
    }

    private sealed class LegacyGenerator : IJwtTokenGenerator
    {
        public string GenerateAccessToken(string userId, string email, IEnumerable<string> roles, string deviceId) => "t";

        public string GenerateRefreshToken() => "r";

        public string? GetTokenId(string accessToken) => null;

        public bool ValidateToken(string token, out string? tokenId)
        {
            tokenId = null;
            return false;
        }
    }

    private sealed class LegacyHasher : IPasswordHasher
    {
        public string Hash(string password) => password;

        public bool Verify(string password, string hash) => password == hash;
    }
}
