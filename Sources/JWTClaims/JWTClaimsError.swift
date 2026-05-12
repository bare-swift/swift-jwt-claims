// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// Errors thrown by ``JWTClaims/parse(_:)`` and ``JWTClaimsValidator/validate(_:)-9rxiu``.
public enum JWTClaimsError: Error, Equatable, Sendable {
    /// Payload bytes did not parse as JSON.
    case invalidJSON
    /// Payload parsed but the top-level value was not a JSON object.
    case notAnObject
    /// A registered claim had the wrong JSON type (e.g. `exp` as a string,
    /// `aud` as a number). The associated value names the offending claim.
    case invalidClaimType(name: String)
    /// `exp` was present and is at or before `now - clockSkew`.
    case expired
    /// `nbf` was present and `now + clockSkew` is before it.
    case notYetValid
    /// `iat` was present and is after `now + clockSkew` (claims the token
    /// was issued in the future).
    case issuedInFuture
    /// Validator was configured with an expected issuer but the token's
    /// `iss` is missing or doesn't match.
    case issuerMismatch
    /// Validator was configured with an expected audience but the token's
    /// `aud` is missing or doesn't contain it.
    case audienceMismatch
}
