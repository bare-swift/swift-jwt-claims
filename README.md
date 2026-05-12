# swift-jwt-claims

RFC 7519 § 4.1 registered-claim validator (`exp`/`nbf`/`iat`/`iss`/`aud`/`sub`/`jti`) — Sendable, Foundation-free.

Part of the [bare-swift](https://github.com/bare-swift) ecosystem. Pairs with `swift-jwt-verify` for end-to-end JWT validation.

## Install

```swift
.package(url: "https://github.com/bare-swift/swift-jwt-claims.git", from: "0.1.0")
```

```swift
.product(name: "JWTClaims", package: "swift-jwt-claims")
```

## Usage

```swift
import JWTClaims
import Time

let validator = JWTClaimsValidator(
    audience: "api.example.com",
    issuer: "https://issuer.example.com",
    clockSkew: .seconds(60),
    now: { Time.Instant(nanosecondsSinceEpoch: systemClockNanos()) }
)

// Parse + validate in one step (typical pairing with swift-jwt-verify):
let verified = try jwtVerifier.verify(token)
let claims = try validator.validate(verified.payloadBytes)

// Or split for inspection / multi-validator reuse:
let parsed = try JWTClaims.parse(verified.payloadBytes)
try validator.validate(parsed)
```

## Public API

- `JWTClaims` — value type with `exp`/`nbf`/`iat`/`iss`/`sub`/`aud`/`jti` optionals.
- `JWTClaims.Audience` — `.single(String)` / `.multiple([String])` for the RFC 7519 § 4.1.3 string-OR-array form.
- `JWTClaims.parse(_ payloadBytes: [UInt8]) throws(JWTClaimsError) -> JWTClaims`
- `JWTClaimsValidator(audience:issuer:clockSkew:now:)` — Sendable value type.
- `JWTClaimsValidator.validate(_ payloadBytes: [UInt8]) throws(JWTClaimsError) -> JWTClaims`
- `JWTClaimsValidator.validate(_ claims: JWTClaims) throws(JWTClaimsError)`
- `JWTClaimsError` typed-throws enum (8 cases).

## Validation rules

- `exp`: rejected when `now - clockSkew > exp` → `.expired`.
- `nbf`: rejected when `now + clockSkew < nbf` → `.notYetValid`.
- `iat`: rejected when `iat > now + clockSkew` → `.issuedInFuture` (future-direction only; no max past age).
- `iss`: required to match `validator.issuer` if set; missing → `.issuerMismatch`.
- `aud`: required to contain `validator.audience` if set (single equality or array membership); missing → `.audienceMismatch`.
- Unknown / custom claims dropped silently on parse.

## Dependencies

- `swift-json` 0.1+ — JSON parser. Foundation-free.
- `swift-time` 0.1+ — `Instant` + `Duration` ecosystem time primitives. Foundation-free.

(No Foundation. No swift-crypto. No swift-base64. Pure data validation.)

## Out of scope for v0.1

- **Custom claim accessors.** Use `JSON.parse` directly on `verified.payloadBytes` if you need them.
- **Multiple expected audiences.** Validator takes one `String`; v0.2 may take `Set<String>`.
- **Required-claims enforcement.** Validator only checks what it was configured for; no `require: Set<…>` parameter.
- **Regex / prefix issuer match.** Exact equality only.
- **Bignum NumericDate.** RFC 7519 § 2 allows arbitrary precision; v0.1 truncates to `Int64`.

## Documentation

Full DocC documentation: <https://bare-swift.github.io/swift-jwt-claims/>

## License

Apache 2.0 with LLVM exception. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
