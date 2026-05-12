// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

import Testing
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
