// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Time

/// Validates parsed ``JWTClaims`` against expected issuer / audience and
/// a caller-supplied clock source.
///
/// Construct once with the application's expected `audience` / `issuer` /
/// clock-skew tolerance, then call ``validate(_:)-9rxiu`` (or the bytes
/// overload) per request. The validator is `Sendable` and value-type;
/// the `now` closure is invoked once per `validate` call so a long-lived
/// validator reflects the current wall clock on each request.
///
/// ```swift
/// let validator = JWTClaimsValidator(
///     audience: "api.example.com",
///     issuer: "https://issuer.example.com",
///     clockSkew: .seconds(60),
///     now: { Time.Instant(nanosecondsSinceEpoch: systemClockNanos()) }
/// )
/// let claims = try validator.validate(verified.payloadBytes)
/// ```
public struct JWTClaimsValidator: Sendable {
    /// Expected audience. If non-nil, the token's `aud` must equal this
    /// (single-string form) or contain it (array form); a missing `aud`
    /// when expected is `.audienceMismatch`.
    public let audience: String?
    /// Expected issuer. If non-nil, the token's `iss` must equal this; a
    /// missing `iss` when expected is `.issuerMismatch`.
    public let issuer: String?
    /// Symmetric skew tolerance applied across `exp` / `nbf` / `iat`.
    public let clockSkew: Time.Duration
    /// Wall-clock source. Called once per `validate(_:)`.
    public let now: @Sendable () -> Time.Instant

    public init(
        audience: String? = nil,
        issuer: String? = nil,
        clockSkew: Time.Duration = .zero,
        now: @escaping @Sendable () -> Time.Instant
    ) {
        self.audience = audience
        self.issuer = issuer
        self.clockSkew = clockSkew
        self.now = now
    }

    /// Parse + validate in one step. Convenience for the common case
    /// `validator.validate(verified.payloadBytes)` after `JWTVerifier.verify`.
    public func validate(_ payloadBytes: [UInt8]) throws(JWTClaimsError) -> JWTClaims {
        let claims = try JWTClaims.parse(payloadBytes)
        try validate(claims)
        return claims
    }

    /// Validate already-parsed claims.
    public func validate(_ claims: JWTClaims) throws(JWTClaimsError) {
        let nowSeconds = now().nanosecondsSinceEpoch / 1_000_000_000
        let skewSeconds = clockSkew.nanoseconds / 1_000_000_000

        if let exp = claims.exp {
            if nowSeconds &- skewSeconds > exp { throw .expired }
        }
        if let nbf = claims.nbf {
            if nowSeconds &+ skewSeconds < nbf { throw .notYetValid }
        }
        if let iat = claims.iat {
            if iat > nowSeconds &+ skewSeconds { throw .issuedInFuture }
        }
        if let expectedIssuer = issuer {
            guard let actual = claims.iss, actual == expectedIssuer else {
                throw .issuerMismatch
            }
        }
        if let expectedAudience = audience {
            guard let actual = claims.aud else { throw .audienceMismatch }
            switch actual {
            case .single(let s):
                if s != expectedAudience { throw .audienceMismatch }
            case .multiple(let arr):
                if !arr.contains(expectedAudience) { throw .audienceMismatch }
            }
        }
    }
}
