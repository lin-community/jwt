# jwt

Pure-Lin RFC 7519 JSON Web Token (JWT) signing, constant-time verification (`HS256` / `HS384` / `HS512`), claims validation, RFC 4648 §5 Base64URL encoding/decoding, and OAuth2 HTTP `Bearer` token extraction for the [Lin](https://github.com/linlang-dev/lin) programming language.

## Features

- **Pure-Lin Shared HMAC Core**: Reuses `lin-community/hmac` 0.1.4 for byte-safe FIPS 180-4 SHA-256 / SHA-384 / SHA-512 and RFC 2104 HMAC (`HS256`, `HS384`, `HS512`) with no FFI. Signing and verification stream the JWS signing input through `hmac.HmacHasher` (precomputed inner/outer pad states, no local ipad/opad), then compare tags with constant-time `EqualBytes`.
- **Algorithm-Confusion Protection**: `Alg` strictly models `HS256`, `HS384`, and `HS512`—explicitly rejecting `"alg": "none"` (case-insensitively), unsupported algorithms, critical header extensions (`"crit"`), duplicate JSON keys, and empty or mismatched `allowedAlgs`.
- **Constant-Time Signature Verification**: Authenticates the raw JWS signing input (`<header>.<payload>`) in constant time via `EqualBytes` before parsing untrusted payload claims.
- **RFC 7519 Claims & Clock-Skew Validation**: Supports `iss`, `sub`, `aud` (seamlessly parsing both single JSON string `"app"` and JSON string array `["app1", "app2"]` per RFC 7519 §4.1.3), `exp`, `nbf`, `iat`, `jti`, `leewaySec`, deterministic `nowUnixSec` injection, and typed custom claims (`WithStr` / `WithInt` / `WithBool` / `WithJson`, `Set*`, `Get*`). For many custom claims, `ClaimsBuilder` builds them in O(k) instead of repeatedly copying the claims map.
- **Strict RFC 8259 JSON on `std.json` v2**: Uses value-type `json.JsonValue` / `Map[String, json.JsonValue]` (no `^JsonValue` boxing), rejects duplicate keys, trailing commas, raw control characters, and fractional/exponential numbers, maps `JsonError` structurally, and serializes headers/claims deterministically with `StringifyWith(json.StringifyOptions{ sortKeys: true })`.
- **Strict RFC 4648 §5 Base64URL**: Unpadded `-` and `_` encoding/decoding via `std.encoding` (`Base64UrlEncodeBytes`, `Base64UrlEncode`, `Base64UrlDecodeBytes`, `Base64UrlDecode`) with explicit whitespace rejection and non-canonical trailing-bit rejection to prevent token signature malleability.
- **Unverified Header Inspection & OAuth2 Bearer Helper**: `DecodeUnverified` (for reading `header.kid` prior to key lookup) and `ExtractBearer` (ASCII case-insensitive `Authorization: Bearer <token>` extraction).

## Installation

```toml
[dependencies]
"lin-community/jwt" = "0.1.7"
```

```bash
lin fetch
```

## Usage

```lin
import jwt

pub fun Main() -> I64 {
	let secret = "my-256-bit-production-signing-secret"
	let now = jwt.NowUnixSec()

	// 1. Build and sign an HS256 JWT with registered + custom claims
	let claims = jwt.Claims{
		iss: "https://auth.example.com"
		sub: "user-42"
		aud: ["billing-api", "dashboard"]
		iat: now
		nbf: now
		exp: now + 3600
		jti: "tok-001"
	}.WithStr("role", "admin").WithInt("org_id", 7).WithBool("mfa", true)

	let token = jwt.Sign(.HS256, claims, secret)
	Println("Signed JWT: ${token}")

	// 2. Extract OAuth2 Bearer token from an HTTP Authorization header
	let authHeader = "Bearer ${token}"
	let extracted = match jwt.ExtractBearer(authHeader) {
		.Ok(t) => t
		.Err(e) => {
			Println("Bearer error: ${e}")
			return 1
		}
	}

	// 3. Verify signature in constant time + validate alg, exp/nbf, iss, and aud
	let opts = jwt.VerifyOptions{
		allowedAlgs: [.HS256]
		issuer: "https://auth.example.com"
		audience: "billing-api"
		leewaySec: 30
		minKeyBytes: 32
	}
	match jwt.Verify(extracted, secret, opts) {
		.Ok(decoded) => {
			Println("Verified sub=${decoded.claims.sub}, role=${decoded.claims.GetStrOr("role", "guest")}")
		}
		.Err(e) => {
			Println("Verification failed: ${e}")
			return 1
		}
	}
	0
}
```

## Security Notes

- **HMAC Key Length (RFC 7518 §3.2)**: RFC 7518 §3.2 requires a key of the same size as the hash output or larger. Use at least **32 bytes** for `HS256`, **48 bytes** for `HS384`, and **64 bytes** for `HS512` (recommended: 32+ random bytes for HS256, e.g. generated with a CSPRNG).
- **Configurable Minimum Key Length**: For backward compatibility, `VerifyOptions.minKeyBytes` and `SignOptions.minKeyBytes` default to `0` (unrestricted). Set `minKeyBytes` (e.g. `32` for HS256) to reject short secrets with a clear error before any HMAC computation:

```lin
// Fallible signing path with an enforced minimum key length
let token = try jwt.SignWithOptions(.HS256, claims, secret, jwt.SignOptions.WithMinKeyBytes(32))
let opts = jwt.VerifyOptions{ allowedAlgs: [.HS256]; minKeyBytes: 32 }
let decoded = try jwt.Verify(token, secret, opts)
```

- Existing `Sign`, `SignBytes`, `SignWithHeader`, and `Verify`/`VerifyBytes` with default options remain fully backward compatible; pass `minKeyBytes` in `VerifyOptions` or use the `Sign*WithOptions` helpers to enforce a policy.

## License

Apache-2.0
