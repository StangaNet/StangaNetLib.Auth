# Changelog

All notable changes to **StangaNetLib.Auth** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]


## [2.1.0] - 2026-12-22

### Added
- `IJwtTokenGenerator.GenerateAccessToken(userId, email, roles, deviceId, additionalClaims)` for application-specific claims; claims the generator sets itself (`sub`, `email`, `role`, `device_id`, `jti`, `iss`, `aud`, `exp`, `nbf`, `iat`) are rejected. Default interface method: custom implementations keep compiling and throw `NotSupportedException` until they implement it.
- `IPasswordHasher.NeedsRehash(hash)` (default interface method returning `false`). `PasswordHasher` returns `true` for non-BCrypt hashes and work factors below 11; `Argon2idPasswordHasher` for non-Argon2id hashes and parameters weaker than `Argon2idSettings`.
- `MigratingPasswordHasher`: hashes with a primary hasher, verifies legacy hashes too, and reports them as needing a rehash.
- `AddStangaNetLibAuthArgon2idMigratingFromBCrypt` registers Argon2id while still accepting existing BCrypt hashes.

## [2.0.0] - 2026-12-18

### Removed
- **Breaking:** drop the `net8.0` and `net9.0` target frameworks — .NET 8 and .NET 9 reached end of support on 2026-11-10. Projects on .NET 8/9 can keep using 1.2.1; the 1.x line is deprecated and receives no further updates.

### Changed
- Target `net10.0` and `net11.0`; build with .NET SDK 11. No public API changes.
- Update dependencies: `StangaNetLib.Caching` 1.0.3 → 2.0.0, `StangaNetLib.Resilience` 1.0.2 → 2.0.0.
- Update test dependencies.

## [1.2.1] - 2026-12-18

### Security
- Pin transitive `Microsoft.Bcl.Cryptography` to 10.0.16 (GHSA-jhxf-6qff-p2jg).

### Changed
- Update dependencies: `BCrypt.Net-Next` 4.2.0 → 4.2.1, `Microsoft.IdentityModel.Protocols.OpenIdConnect` 8.23.0 → 8.25.0, `Microsoft.IdentityModel.Tokens` 8.23.0 → 8.25.0, `Otp.NET` 1.4.0 → 1.4.1, `StangaNetLib.Caching` 1.0.1 → 1.0.3, `StangaNetLib.Resilience` 1.0.0 → 1.0.2, `System.IdentityModel.Tokens.Jwt` 8.23.0 → 8.25.0.
- Update test dependencies and align repository tooling (EditorConfig, .gitattributes, .gitignore, Directory.Build.props).

## [1.2.0] - 2026-10-23

### Added
- Pluggable `IPasswordHasher` registration via `TryAddSingleton` (BCrypt remains the default).
- Argon2id hasher (`Argon2idPasswordHasher`) and `AddStangaNetLibAuthArgon2id`.
- TOTP MFA (`ITotpService` / `TotpService`) with otpauth URI and recovery codes; `AddStangaNetLibAuthTotp`.
- Login attempt lockout (`ILoginAttemptService` / `InMemoryLoginAttemptService`); `AddStangaNetLibAuthLoginLockout`.
- Self-hosted profile `AddStangaNetLibAuthSelfHosted` (JWT + Argon2id + TOTP + lockout, no Auth0/IdP).

## [1.1.1] - 2026-10-23

### Changed
- Add `net10.0` target framework alongside `net8.0` and `net9.0`.
- Require .NET SDK 10 (global.json) to multi-target `net8.0` / `net9.0` / `net10.0`; opt in Microsoft.Testing.Platform as the `dotnet test` runner.
- Remove redundant Microsoft.Extensions.* PackageReferences from ASP.NET Core projects (provided by Microsoft.AspNetCore.App; avoids NU1510 under the .NET 10 SDK).

## [1.1.0] - 2026-10-21

### Added
- External identity token exchange: `IExternalIdentityProvider`, `IExternalIdentityService`, and `ExternalIdentity`.
- Providers for Google, Apple, and Microsoft (OIDC ID token / JWKS) and Facebook (Graph `debug_token` + `/me`).
- DI: `AddStangaNetLibAuthExternalGoogle` / `Apple` / `Facebook` / `Microsoft` with options under `Auth:External:*`.
- Package dependency on `Microsoft.IdentityModel.Protocols.OpenIdConnect` 8.23.0.

### Fixed
- README pipeline quick-start now documents `UseStangaNetLibAuth` (replacing the outdated `UseStangaNetLibAuthTokenRevocation` name).

## [1.0.1] - 2026-10-17

### Fixed
- Depend on `StangaNetLib.Caching` 1.0.1 (ME 8.x graph). The feed's Caching 1.0.0 nuspec pulled ME 10.x and caused NU1605 downgrade errors under `TreatWarningsAsErrors`.

## [1.0.0] - 2026-10-17

### Added
- Self-signed JWT (HMAC-SHA256) with per-device refresh token rotation.
- BCrypt password hashing (SHA-512 pre-hash) via `IPasswordHasher`.
- Cache-backed access-token revocation blacklist (`ITokenRevocationService` + middleware).
- Auth0 RS256 / JWKS validation and optional Management API client.
- DI registration (`AddStangaNetLibAuth` / `AddStangaNetLibAuth0` / …) with options validation.
- Dual targeting `net8.0` / `net9.0`, XML docs, symbols (`snupkg`), package icon, and MSBuild consumer metadata stamp.
- Depends on `StangaNetLib.Caching` 1.0.0 and `StangaNetLib.Resilience` 1.0.0; Microsoft.Extensions.* pinned to 8.x.
- CI via shared StangaNet reusable workflow (push / PR / manual; publish outside PRs).

[Unreleased]: https://github.com/StangaNet/StangaNetLib.Auth/compare/v2.1.0...HEAD
[2.1.0]: https://github.com/StangaNet/StangaNetLib.Auth/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/StangaNet/StangaNetLib.Auth/compare/v1.2.1...v2.0.0
[1.2.1]: https://github.com/StangaNet/StangaNetLib.Auth/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/StangaNet/StangaNetLib.Auth/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/StangaNet/StangaNetLib.Auth/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/StangaNet/StangaNetLib.Auth/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/StangaNet/StangaNetLib.Auth/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/StangaNet/StangaNetLib.Auth/releases/tag/v1.0.0
