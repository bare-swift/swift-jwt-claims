# ``JWTClaims``

RFC 7519 § 4.1 registered-claim parser + validator — Sendable, Foundation-free.

## Overview

`JWTClaims` parses the seven RFC 7519 § 4.1 registered claims (`exp`, `nbf`, `iat`, `iss`, `sub`, `aud`, `jti`) out of a JWT payload's raw bytes. `JWTClaimsValidator` checks the parsed claims against a caller-supplied expected audience, expected issuer, and clock source (with symmetric skew tolerance).

```swift
import JWTClaims
import Time

let validator = JWTClaimsValidator(
    audience: "api.example.com",
    issuer: "https://issuer.example.com",
    clockSkew: .seconds(60),
    now: { Time.Instant(nanosecondsSinceEpoch: systemClockNanos()) }
)
let claims = try validator.validate(verified.payloadBytes)
```

Pairs with `swift-jwt-verify` for end-to-end signature + claim validation. This package handles claims **only** — no signatures, no signing.

Per [RFC-0016](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0016-phase-11-anchor-auth-primitives.md), this is Tranche 11D of Phase 11's auth-primitives wave.

## Topics

### Claims

- ``JWTClaims``
- ``JWTClaims/Audience``

### Validation

- ``JWTClaimsValidator``

### Errors

- ``JWTClaimsError``
