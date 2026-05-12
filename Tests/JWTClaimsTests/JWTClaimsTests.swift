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
