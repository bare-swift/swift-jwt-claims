// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import JSON

/// RFC 7519 § 4.1 registered claims, parsed from a JWT payload.
///
/// All fields are optional — RFC 7519 makes every registered claim
/// optional, and which ones are *required* for a given application is
/// the validator's policy choice (see ``JWTClaimsValidator``).
///
/// Unknown / custom claims (e.g. Auth0-style `https://...` URIs) are
/// silently dropped on parse; v0.2 may add a custom-claim accessor.
///
/// ```swift
/// let claims = try JWTClaims.parse(verified.payloadBytes)
/// // claims.exp, claims.iss, ... are typed Swift optionals
/// ```
public struct JWTClaims: Sendable, Equatable {
    /// `exp` (RFC 7519 § 4.1.4) — expiration time as Unix seconds.
    public let exp: Int64?
    /// `nbf` (§ 4.1.5) — not-before time as Unix seconds.
    public let nbf: Int64?
    /// `iat` (§ 4.1.6) — issued-at time as Unix seconds.
    public let iat: Int64?
    /// `iss` (§ 4.1.1) — issuer.
    public let iss: String?
    /// `sub` (§ 4.1.2) — subject.
    public let sub: String?
    /// `aud` (§ 4.1.3) — audience(s). RFC 7519 allows a single string
    /// OR an array of strings; both forms are normalized into
    /// ``JWTClaims/Audience``.
    public let aud: Audience?
    /// `jti` (§ 4.1.7) — JWT ID.
    public let jti: String?

    /// Audience claim form (RFC 7519 § 4.1.3 — string OR array of strings).
    public enum Audience: Sendable, Equatable {
        case single(String)
        case multiple([String])
    }

    public init(
        exp: Int64? = nil,
        nbf: Int64? = nil,
        iat: Int64? = nil,
        iss: String? = nil,
        sub: String? = nil,
        aud: Audience? = nil,
        jti: String? = nil
    ) {
        self.exp = exp
        self.nbf = nbf
        self.iat = iat
        self.iss = iss
        self.sub = sub
        self.aud = aud
        self.jti = jti
    }

    /// Parse a JWT payload's raw bytes (the `[UInt8]` returned by
    /// ``JWTVerifier/verify(_:)`` from swift-jwt-verify) into structured
    /// registered claims.
    ///
    /// Unknown / custom claims are silently dropped — v0.1 surfaces only
    /// the seven RFC 7519 § 4.1 registered claims.
    public static func parse(_ payloadBytes: [UInt8]) throws(JWTClaimsError) -> JWTClaims {
        let text = String(decoding: payloadBytes, as: UTF8.self)
        let root: JSONValue
        do {
            root = try JSON.parse(text)
        } catch {
            throw .invalidJSON
        }
        guard case .object(let members) = root else {
            throw .notAnObject
        }

        var exp: Int64? = nil
        var nbf: Int64? = nil
        var iat: Int64? = nil
        var iss: String? = nil
        var sub: String? = nil
        var aud: Audience? = nil
        var jti: String? = nil

        for member in members {
            switch member.key {
            case "exp":
                exp = try numericDate(member.value, name: "exp")
            case "nbf":
                nbf = try numericDate(member.value, name: "nbf")
            case "iat":
                iat = try numericDate(member.value, name: "iat")
            case "iss":
                iss = try stringClaim(member.value, name: "iss")
            case "sub":
                sub = try stringClaim(member.value, name: "sub")
            case "jti":
                jti = try stringClaim(member.value, name: "jti")
            case "aud":
                aud = try audience(member.value)
            default:
                continue  // unknown / custom claim — drop
            }
        }

        return JWTClaims(exp: exp, nbf: nbf, iat: iat, iss: iss, sub: sub, aud: aud, jti: jti)
    }

    private static func numericDate(_ v: JSONValue, name: String) throws(JWTClaimsError) -> Int64 {
        switch v {
        case .integer(let i): return i
        case .double(let d):  return Int64(d)   // truncate fractional seconds
        default: throw .invalidClaimType(name: name)
        }
    }

    private static func stringClaim(_ v: JSONValue, name: String) throws(JWTClaimsError) -> String {
        if case .string(let s) = v { return s }
        throw .invalidClaimType(name: name)
    }

    private static func audience(_ v: JSONValue) throws(JWTClaimsError) -> Audience {
        switch v {
        case .string(let s):
            return .single(s)
        case .array(let items):
            var strings: [String] = []
            strings.reserveCapacity(items.count)
            for item in items {
                guard case .string(let s) = item else {
                    throw .invalidClaimType(name: "aud")
                }
                strings.append(s)
            }
            return .multiple(strings)
        default:
            throw .invalidClaimType(name: "aud")
        }
    }
}
