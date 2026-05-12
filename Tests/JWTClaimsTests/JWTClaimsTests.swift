// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

import Testing
import Time
@testable import JWTClaims

@Suite("JWTClaimsError")
struct JWTClaimsErrorTests {
    @Test("exhaustiveness compile-check")
    func errorCases() {
        let e: JWTClaimsError = .invalidJSON
        switch e {
        case .invalidJSON, .notAnObject, .invalidClaimType,
             .expired, .notYetValid, .issuedInFuture,
             .issuerMismatch, .audienceMismatch:
            #expect(true)
        }
    }

    @Test("invalidClaimType carries the claim name")
    func invalidClaimTypePayload() {
        let e: JWTClaimsError = .invalidClaimType(name: "exp")
        if case .invalidClaimType(let n) = e {
            #expect(n == "exp")
        } else {
            Issue.record("expected invalidClaimType")
        }
    }
}

@Suite("JWTClaims.parse")
struct JWTClaimsParseTests {
    @Test("parses all seven registered claims")
    func allRegistered() throws {
        let json = #"""
        {"iss":"https://issuer","sub":"alice","aud":"api.example.com","exp":2000000000,"nbf":1000000000,"iat":1500000000,"jti":"abc-123"}
        """#
        let claims = try JWTClaims.parse(Array(json.utf8))
        #expect(claims.iss == "https://issuer")
        #expect(claims.sub == "alice")
        #expect(claims.aud == .single("api.example.com"))
        #expect(claims.exp == 2_000_000_000)
        #expect(claims.nbf == 1_000_000_000)
        #expect(claims.iat == 1_500_000_000)
        #expect(claims.jti == "abc-123")
    }

    @Test("audience array form maps to .multiple")
    func audienceArray() throws {
        let json = #"{"aud":["a","b","c"]}"#
        let claims = try JWTClaims.parse(Array(json.utf8))
        #expect(claims.aud == .multiple(["a", "b", "c"]))
    }

    @Test("missing claims leave fields nil")
    func missingClaims() throws {
        let claims = try JWTClaims.parse(Array(#"{}"#.utf8))
        #expect(claims.iss == nil)
        #expect(claims.sub == nil)
        #expect(claims.aud == nil)
        #expect(claims.exp == nil)
        #expect(claims.nbf == nil)
        #expect(claims.iat == nil)
        #expect(claims.jti == nil)
    }

    @Test("unknown claims dropped silently")
    func unknownClaims() throws {
        let json = #"{"iss":"x","custom":"y","https://example.com/role":"admin"}"#
        let claims = try JWTClaims.parse(Array(json.utf8))
        #expect(claims.iss == "x")
    }

    @Test("NumericDate accepts both integer and fractional-seconds double")
    func numericDateDouble() throws {
        let json = #"{"exp":1500000000.7}"#
        let claims = try JWTClaims.parse(Array(json.utf8))
        // Doubles truncated to whole seconds.
        #expect(claims.exp == 1_500_000_000)
    }

    @Test("rejects non-object top-level")
    func nonObject() {
        #expect(throws: JWTClaimsError.notAnObject) {
            _ = try JWTClaims.parse(Array(#"[1,2,3]"#.utf8))
        }
    }

    @Test("rejects invalid JSON")
    func invalidJSON() {
        #expect(throws: JWTClaimsError.invalidJSON) {
            _ = try JWTClaims.parse(Array("{not json".utf8))
        }
    }

    @Test("rejects exp as string")
    func expAsString() {
        let json = #"{"exp":"2000000000"}"#
        #expect(throws: JWTClaimsError.invalidClaimType(name: "exp")) {
            _ = try JWTClaims.parse(Array(json.utf8))
        }
    }

    @Test("rejects iss as number")
    func issAsNumber() {
        let json = #"{"iss":42}"#
        #expect(throws: JWTClaimsError.invalidClaimType(name: "iss")) {
            _ = try JWTClaims.parse(Array(json.utf8))
        }
    }

    @Test("rejects aud as number")
    func audAsNumber() {
        let json = #"{"aud":42}"#
        #expect(throws: JWTClaimsError.invalidClaimType(name: "aud")) {
            _ = try JWTClaims.parse(Array(json.utf8))
        }
    }

    @Test("rejects aud array containing non-string")
    func audMixedArray() {
        let json = #"{"aud":["a",42]}"#
        #expect(throws: JWTClaimsError.invalidClaimType(name: "aud")) {
            _ = try JWTClaims.parse(Array(json.utf8))
        }
    }
}

@Suite("JWTClaimsValidator clock")
struct JWTClaimsValidatorClockTests {
    /// Fixed-instant clock for deterministic tests.
    static func fixedClock(seconds: Int64) -> @Sendable () -> Time.Instant {
        let nanos = seconds &* 1_000_000_000
        return { Time.Instant(nanosecondsSinceEpoch: nanos) }
    }

    @Test("exp in future: passes")
    func expFuturePasses() throws {
        let claims = JWTClaims(exp: 2_000_000_000)
        let validator = JWTClaimsValidator(now: Self.fixedClock(seconds: 1_500_000_000))
        try validator.validate(claims)
    }

    @Test("exp at exactly now: passes (not yet expired)")
    func expAtNow() throws {
        let claims = JWTClaims(exp: 1_500_000_000)
        let validator = JWTClaimsValidator(now: Self.fixedClock(seconds: 1_500_000_000))
        try validator.validate(claims)
    }

    @Test("exp one second in the past with zero skew: expired")
    func expPastNoSkew() {
        let claims = JWTClaims(exp: 1_499_999_999)
        let validator = JWTClaimsValidator(now: Self.fixedClock(seconds: 1_500_000_000))
        #expect(throws: JWTClaimsError.expired) {
            try validator.validate(claims)
        }
    }

    @Test("exp 30s in past with 60s skew: still valid")
    func expPastWithinSkew() throws {
        let claims = JWTClaims(exp: 1_500_000_000 - 30)
        let validator = JWTClaimsValidator(
            clockSkew: .seconds(60),
            now: Self.fixedClock(seconds: 1_500_000_000)
        )
        try validator.validate(claims)
    }

    @Test("exp 61s in past with 60s skew: expired")
    func expPastOutsideSkew() {
        let claims = JWTClaims(exp: 1_500_000_000 - 61)
        let validator = JWTClaimsValidator(
            clockSkew: .seconds(60),
            now: Self.fixedClock(seconds: 1_500_000_000)
        )
        #expect(throws: JWTClaimsError.expired) {
            try validator.validate(claims)
        }
    }

    @Test("nbf in future with zero skew: not yet valid")
    func nbfFutureNoSkew() {
        let claims = JWTClaims(nbf: 1_500_000_001)
        let validator = JWTClaimsValidator(now: Self.fixedClock(seconds: 1_500_000_000))
        #expect(throws: JWTClaimsError.notYetValid) {
            try validator.validate(claims)
        }
    }

    @Test("nbf 30s in future with 60s skew: valid")
    func nbfFutureWithinSkew() throws {
        let claims = JWTClaims(nbf: 1_500_000_000 + 30)
        let validator = JWTClaimsValidator(
            clockSkew: .seconds(60),
            now: Self.fixedClock(seconds: 1_500_000_000)
        )
        try validator.validate(claims)
    }

    @Test("iat in past: always valid (no past-direction check)")
    func iatPast() throws {
        let claims = JWTClaims(iat: 1_000_000_000)  // way in the past
        let validator = JWTClaimsValidator(now: Self.fixedClock(seconds: 1_500_000_000))
        try validator.validate(claims)
    }

    @Test("iat in future with zero skew: issued in future")
    func iatFutureNoSkew() {
        let claims = JWTClaims(iat: 1_500_000_001)
        let validator = JWTClaimsValidator(now: Self.fixedClock(seconds: 1_500_000_000))
        #expect(throws: JWTClaimsError.issuedInFuture) {
            try validator.validate(claims)
        }
    }

    @Test("iat 30s in future with 60s skew: valid")
    func iatFutureWithinSkew() throws {
        let claims = JWTClaims(iat: 1_500_000_000 + 30)
        let validator = JWTClaimsValidator(
            clockSkew: .seconds(60),
            now: Self.fixedClock(seconds: 1_500_000_000)
        )
        try validator.validate(claims)
    }

    @Test("no clock claims: valid (nothing to check)")
    func noClockClaims() throws {
        let claims = JWTClaims()
        let validator = JWTClaimsValidator(now: Self.fixedClock(seconds: 1_500_000_000))
        try validator.validate(claims)
    }
}

@Suite("JWTClaimsValidator identity")
struct JWTClaimsValidatorIdentityTests {
    static let clock: @Sendable () -> Time.Instant = {
        Time.Instant(nanosecondsSinceEpoch: 1_500_000_000 * 1_000_000_000)
    }

    @Test("no audience configured: aud claim ignored")
    func audienceUnchecked() throws {
        let claims = JWTClaims(aud: .single("anyone"))
        let validator = JWTClaimsValidator(now: Self.clock)
        try validator.validate(claims)
    }

    @Test("audience single match")
    func audienceSingleMatch() throws {
        let claims = JWTClaims(aud: .single("api.example.com"))
        let validator = JWTClaimsValidator(audience: "api.example.com", now: Self.clock)
        try validator.validate(claims)
    }

    @Test("audience single mismatch")
    func audienceSingleMismatch() {
        let claims = JWTClaims(aud: .single("other.example.com"))
        let validator = JWTClaimsValidator(audience: "api.example.com", now: Self.clock)
        #expect(throws: JWTClaimsError.audienceMismatch) {
            try validator.validate(claims)
        }
    }

    @Test("audience array contains expected")
    func audienceArrayMatch() throws {
        let claims = JWTClaims(aud: .multiple(["other.example.com", "api.example.com"]))
        let validator = JWTClaimsValidator(audience: "api.example.com", now: Self.clock)
        try validator.validate(claims)
    }

    @Test("audience array does not contain expected")
    func audienceArrayMismatch() {
        let claims = JWTClaims(aud: .multiple(["a", "b"]))
        let validator = JWTClaimsValidator(audience: "api.example.com", now: Self.clock)
        #expect(throws: JWTClaimsError.audienceMismatch) {
            try validator.validate(claims)
        }
    }

    @Test("audience expected but claim missing")
    func audienceMissing() {
        let claims = JWTClaims()
        let validator = JWTClaimsValidator(audience: "api.example.com", now: Self.clock)
        #expect(throws: JWTClaimsError.audienceMismatch) {
            try validator.validate(claims)
        }
    }

    @Test("no issuer configured: iss claim ignored")
    func issuerUnchecked() throws {
        let claims = JWTClaims(iss: "anyone")
        let validator = JWTClaimsValidator(now: Self.clock)
        try validator.validate(claims)
    }

    @Test("issuer match")
    func issuerMatch() throws {
        let claims = JWTClaims(iss: "https://issuer.example.com")
        let validator = JWTClaimsValidator(issuer: "https://issuer.example.com", now: Self.clock)
        try validator.validate(claims)
    }

    @Test("issuer mismatch")
    func issuerMismatch() {
        let claims = JWTClaims(iss: "https://other.example.com")
        let validator = JWTClaimsValidator(issuer: "https://issuer.example.com", now: Self.clock)
        #expect(throws: JWTClaimsError.issuerMismatch) {
            try validator.validate(claims)
        }
    }

    @Test("issuer expected but claim missing")
    func issuerMissing() {
        let claims = JWTClaims()
        let validator = JWTClaimsValidator(issuer: "https://issuer.example.com", now: Self.clock)
        #expect(throws: JWTClaimsError.issuerMismatch) {
            try validator.validate(claims)
        }
    }
}

@Suite("JWTClaimsValidator API")
struct JWTClaimsValidatorAPITests {
    static let clock: @Sendable () -> Time.Instant = {
        Time.Instant(nanosecondsSinceEpoch: 1_300_819_000 * 1_000_000_000)
    }

    /// RFC 7515 § A.1's actual payload — exercised end-to-end as bytes.
    static let rfcPayload = Array(#"""
    {"iss":"joe","exp":1300819380,"http://example.com/is_root":true}
    """#.utf8)

    @Test("validate(payloadBytes) round-trip on RFC 7515 § A.1 payload")
    func roundTrip() throws {
        let validator = JWTClaimsValidator(issuer: "joe", now: Self.clock)
        let claims = try validator.validate(Self.rfcPayload)
        #expect(claims.iss == "joe")
        #expect(claims.exp == 1_300_819_380)
    }

    @Test("parse once, validate against two validators")
    func reuseParsed() throws {
        let claims = try JWTClaims.parse(Self.rfcPayload)
        let v1 = JWTClaimsValidator(issuer: "joe", now: Self.clock)
        let v2 = JWTClaimsValidator(issuer: "joe", clockSkew: .seconds(120), now: Self.clock)
        try v1.validate(claims)
        try v2.validate(claims)
    }

    @Test("validate(payloadBytes) surfaces parse error")
    func parseErrorBubbles() {
        let bad = Array("{not json".utf8)
        let validator = JWTClaimsValidator(now: Self.clock)
        #expect(throws: JWTClaimsError.invalidJSON) {
            _ = try validator.validate(bad)
        }
    }

    @Test("validate(payloadBytes) surfaces semantic error")
    func semanticErrorBubbles() {
        let validator = JWTClaimsValidator(issuer: "different", now: Self.clock)
        #expect(throws: JWTClaimsError.issuerMismatch) {
            _ = try validator.validate(Self.rfcPayload)
        }
    }
}
