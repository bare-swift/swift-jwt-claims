# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- Minimum toolchain raised to Swift 6.4 (`swift-tools-version: 6.4`), per [RFC-0044](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0044-swift-6.4-toolchain-floor.md). CI now builds and tests on Swift 6.4 on macOS and Linux. No source or API changes.

## [0.1.0] - 2026-05-12

### Added
- `JWTClaims` value type with the seven RFC 7519 § 4.1 registered claims as optional Swift fields (`exp`, `nbf`, `iat`, `iss`, `sub`, `aud`, `jti`).
- `JWTClaims.Audience` enum (`.single`, `.multiple`) normalizing the RFC 7519 § 4.1.3 string-OR-array form.
- `JWTClaims.parse(_ payloadBytes: [UInt8]) throws(JWTClaimsError) -> JWTClaims` — parses a JWT payload (the `[UInt8]` returned by swift-jwt-verify) via swift-json. Unknown / custom claims silently dropped.
- `JWTClaimsValidator(audience:issuer:clockSkew:now:)` — Sendable, value-type validator.
- `JWTClaimsValidator.validate(_ payloadBytes: [UInt8]) throws -> JWTClaims` and `.validate(_ claims: JWTClaims) throws` overloads.
- `JWTClaimsError` typed-throws enum (8 cases: `invalidJSON`, `notAnObject`, `invalidClaimType(name:)`, `expired`, `notYetValid`, `issuedInFuture`, `issuerMismatch`, `audienceMismatch`).
- Symmetric `clockSkew: Duration` tolerance across `exp` / `nbf` / `iat`.
- 38 tests across 5 suites covering parse, clock checks (skew boundaries), identity checks (issuer + audience single/array forms), error enum, and end-to-end API with the RFC 7515 § A.1 worked-example payload.

### Dependencies
- `swift-json` 0.1.0 — JSON parsing.
- `swift-time` 0.1.0 — `Time.Instant` + `Time.Duration` primitives.

(No Foundation. No swift-crypto. No swift-base64.)

### Limitations (out of scope for v0.1)
- Custom / unknown claim accessors (dropped on parse).
- Multiple expected audiences (single `String` only).
- Required-claim enforcement (no `require:` parameter).
- Regex / prefix issuer match (exact equality only).
- Bignum NumericDate (truncated to `Int64`).
