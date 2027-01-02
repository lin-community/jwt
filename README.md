# jwt

English | [简体中文](README.zh-CN.md)

Pure-Lin RFC 7519 / RFC 7515 / RFC 7517 JSON Web Token (JWT/JWS) signing and verification, JWKS parsing, claims validation, RFC 4648 §5 Base64URL encoding/decoding, and OAuth2 HTTP `Bearer` token extraction for the [Lin](https://github.com/linlang-dev/lin) programming language.

## Features

- **HMAC Core & Structured Errors (`0.4.0+`)**: `Alg` (`HS256`/`HS384`/`HS512`), `Header`, `Claims`, `ClaimsBuilder`, `Sign*`, `Verify*`, `DecodeUnverified`, and `ExtractBearer` use `std.crypto` with stack-buffer constant-time HMAC verification (`EqualBytes`). All fallible `pub fun`s return typed `JwtError` (`kind: JwtErrorKind`, `message: String`, implementing `Eq, ToString`) instead of bare `! String`.
- **Asymmetric JWS (`JwsAlg`)**: Adds `HS256`, `HS384`, `HS512`, `EdDSA`, `ES256`, `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512` as a separate enum (the insecure `"none"` algorithm is unrepresentable and rejected case-insensitively). `Ed25519Sign`, `Ed25519Verify`, `EcdsaP256VerifyRaw`, `RS256`/`RS384`, and `PS256`/`PS384` delegate directly to `std.crypto`; `RS512`/`PS512` delegate to `lin-community/tls` `>=0.5.0`.
- **Strict Algorithm / Key Binding (`VerifyKey`)**: `VerifyWithKey` and `VerifyWithJwks` require a non-empty `allowedAlgs` allowlist and bind key types to algorithms (`Hmac` → `HS*`, `Ed25519Pub` → `EdDSA`, `EcdsaP256Pub` → `ES256`, `RsaPub` → `RS*`/`PS*`). This rejects `alg: none`, HS256-with-RSA-public-key confusion (CVE-2015-9235), `crit` extensions, and JWK `alg` conflicts.
- **RFC 7517 JWK / JWK Set Parsing**: `ParseJwkSet` / `ParseJwkSetWithLimits` support `OKP/Ed25519`, `EC/P-256`, and `RSA(n, e)` public keys with strict unpadded Base64URL decoding, `kty`/`crv`/key-length/`use == "sig"`/`key_ops`/`kid`/`alg` validation, and allocation limits (`JwsLimits`: `maxTokenBytes = 16 KiB`, `maxJwksBytes = 256 KiB`, `maxJwksKeys = 128`).
- **EdDSA Signing**: `SignEdDsa(claims, seed32, kid)` signs deterministic RFC 8032 Ed25519 JWS tokens with a 32-byte seed and optional `kid`, zeroizing the seed buffer after signing.
- **Claims & Clock-Skew Validation**: Supports `iss`, `sub`, `aud` (single string or string array per RFC 7519 §4.1.3), `exp`, `nbf`, `iat`, `jti`, `leewaySec`, deterministic `nowUnixSec` injection, and typed custom claims (`WithStr` / `WithInt` / `WithBool` / `WithJson`, `Set*`, `Get*`). `JwsDecodedToken` exposes `hasExp`/`hasNbf`/`hasIat`/`hasIss`/`hasSub`/`hasAud` presence flags for OIDC consumers.
- **Strict JSON & Base64URL**: Strict RFC 8259 JSON via `std.json` (duplicate keys, trailing commas, raw control characters, and fractional/exponential numbers rejected) and strict unpadded RFC 4648 §5 Base64URL with SIMD scanning (whitespace, padding, and non-canonical trailing bits rejected).
- **Header Inspection**: `DecodeJwsHeader` / `DecodeJwsHeaderWithLimits` decode only the typed JWS header (for `kid` lookup) with the 16 KiB token cap and `alg`/`crit` rejection.

## Recent Changes (`0.4.6`)

- Updated lockfile dependencies and CI matrix for **Lin 0.22.0** (`lin check --deny-warnings --include-tests`, `lin test --no-cache --opt speed`, `--race`, and `--ubsan`).
- Added permanent S-tier security/negative/concurrency regression tests (`src/jwt_s_security_test.lin`) covering `alg:none` variants, CVE-2015-9235 key confusion, `kid` traversal/`crit` rejection, exact `exp`/`nbf` boundaries, single-bit tampering, `maxTokenBytes` caps, and 8-worker concurrent sign/verify/JWKS stress under `--race` and `--ubsan`.
- Verified `0` breaking changes via `lin semver-check --rev 0.4.5 .` and `913,197` concurrent ops (`59,916 / 59,916` injected faults cleanly rejected, `0` unexpected errors, `23.28 MiB` peak RSS) over a 62.1s standalone stress run on `aarch64-macos`.

## Installation

```toml
[dependencies]
"lin-community/jwt" = "0.4.6"
```

Requires Lin `>=0.22.0`. Dependency: `lin-community/tls >=0.5.0`.

### Breaking Changes in `0.4.0`

- All fallible `pub fun`s return `! JwtError` (with `kind: JwtErrorKind` and `message: String`, both implementing `Eq, ToString`) instead of bare `! String`.
- `JwtErrorKind` variants: `InvalidInput`, `InvalidConfig`, `InvalidFormat`, `InvalidAlgorithm`, `InvalidKey`, `InvalidSignature`, `InvalidClaims`, `Expired`, `NotBefore`, `LimitExceeded`.

## Usage

### HMAC API

```lin
import jwt

pub fun Main() -> I64 {
	let secret = "my-256-bit-production-signing-secret"
	let now = jwt.NowUnixSec()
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
	let opts = jwt.VerifyOptions{
		allowedAlgs: [.HS256]
		issuer: "https://auth.example.com"
		audience: "billing-api"
		leewaySec: 30
		minKeyBytes: 32
	}
	match jwt.Verify(token, secret, opts) {
		.Ok(decoded) => Println("Verified sub=${decoded.claims.sub}, role=${decoded.claims.GetStrOr("role", "guest")}")
		.Err(e) => {
			Println("Verification failed: ${e}")
			return 1
		}
	}
	0
}
```

### EdDSA Signing, JWKS Verification, and Key-Type Binding

```lin
import jwt

pub fun VerifyEdDsaExample(token: String, jwksJson: String) -> I64 {
	let jwks = try jwt.ParseJwkSet(jwksJson)
	let opts = jwt.JwsVerifyOptions{
		issuer: "https://auth.example.com"
		audience: "billing-api"
		leewaySec: 30
		nowUnixSec: 1900000000
		maxTokenBytes: 16_384
	}
	let allowed: List[jwt.JwsAlg] = [.EdDSA]
	match jwt.VerifyWithJwks(token, jwks, allowed, opts) {
		.Ok(decoded) => {
			Println("alg=${decoded.header.alg.ToString()} kid=${decoded.header.kid} sub=${decoded.claims.sub}")
			0
		}
		.Err(e) => {
			Println("JWS verification failed: ${e}")
			1
		}
	}
}

pub fun SignEdDsaExample(seed32: List[U8]) -> String ! jwt.JwtError {
	let claims = jwt.Claims{ iss: "https://auth.example.com"; sub: "user-42"; exp: 2000000000 }
	jwt.SignEdDsa(claims, seed32, "ed-1")
}
```

## Security Notes

- **Algorithm Confusion**: `JwsAlg`/`ParseJwsAlg` reject `"none"`/`"NONE"`/`"None"`, empty, and unsupported algorithms. `VerifyWithKey`/`VerifyWithJwks` require a non-empty `allowedAlgs` list and reject any key-type/algorithm mismatch. JWK `alg` fields must match the token algorithm when present.
- **JWKS Limits & `kid`**: Token size is capped at `maxTokenBytes` (16 KiB default), JWKS at `maxJwksBytes` (256 KiB) and `maxJwksKeys` (128) before parsing keys. `VerifyWithJwks` requires a non-empty, safe `kid` (rejects NUL/control chars, `/`, `\`, and `..`) and rejects unknown `kid`s.
- **HMAC Key Length (RFC 7518 §3.2)**: Use at least 32 bytes for `HS256`, 48 for `HS384`, and 64 for `HS512`. Set `VerifyOptions.minKeyBytes` / `SignOptions.minKeyBytes` or `JwsVerifyOptions.minKeyBytes` to enforce a floor; defaults remain `0` for 0.1.x compatibility.
- **JWS Key Source**: `EdDSA`, `ES256`, `RS256`/`RS384`, and `PS256`/`PS384` delegate to `std.crypto`; `RS512`/`PS512` delegate to pure-Lin `lin-community/tls`. `SignEdDsa` requires a 32-byte seed and never accepts arbitrary-length keys.

## Performance Baseline (`Lin 0.22.0`)

Measured with **Lin 0.22.0** (`aarch64-macos`, `--opt speed --time 100ms --samples 3`):

| Benchmark | Median | B/op | Allocs/op | Notes |
| :--- | ---: | ---: | ---: | :--- |
| `BenchSignHs256` | 2.7 µs | 396 B | 1 | HMAC-SHA256 sign |
| `BenchSignHs512` | 8.5 µs | 417 B | 1 | HMAC-SHA512 sign |
| `BenchVerifyHs256` | 4.0 µs | 1.2 KB | 9 | HMAC-SHA256 verify + claims |
| `BenchVerifyHs512` | 11.0 µs | 1.2 KB | 9 | HMAC-SHA512 verify + claims |
| `BenchClaimsBuilder50` | 17.2 µs | 8.9 KB | 66 | 50-claim builder |
| `BenchBase64UrlEncode1KB` | 937.4 ns | 1.5 KB | 1 | ~1.02 GB/s |
| `BenchBase64UrlDecode1KB` | 3.8 µs | 1.0 KB | 2 | ~256 MB/s |
| `BenchVerifyEdDsa` | 341.0 µs | 1.6 KB | 13 | full EdDSA JWS verify + claims |
| `BenchParseJwks16Keys` | 15.8 µs | 3.3 KB | 34 | ~116 MB/s, 16-key JWKS parse |

Re-run `lin bench --opt speed --time 100ms --samples 3 .` on Lin `>=0.22.0` to reproduce on your hardware.

## Known Limitations

- **JWE and Encryption**: This package implements JWS/JWT signing and verification only; no JWE encryption or key management.
- **Signing Algorithms**: `SignEdDsa` is the only asymmetric signing helper. RSA (`RS*`/`PS*`) and ECDSA P-256 (`ES256`) are verify-only and rely on keys/tokens produced by external signers (e.g. OpenSSL or an IdP); no RSA/ECDSA private-key signing is implemented.
- **JWK Key Types**: JWKS parsing supports `OKP/Ed25519`, `EC/P-256`, and `RSA(n, e)` only. Symmetric `oct` keys, other curves, and X.509 certificate-chain (`x5c`/`x5t`) validation are not supported; embedded `jwk`/`jku` headers are ignored (keys must come from an explicit `JwkSet`/`VerifyKey`).
- **ECDSA Curve & Encoding**: Only `ES256` (P-256 + SHA-256) with IEEE P1363 64-byte signatures is supported; ES384/ES512 are not in `JwsAlg`.
- **RSA Key Size**: `RSA(n, e)` JWK moduli must be 2048..8192 bits (256..1024 bytes) per RFC 7518 §3.3/§3.5; smaller RSA keys are rejected.
- **RSA-PSS Salt Length**: `PS256`/`PS384`/`PS512` use salt length equal to the hash output length per RFC 7518 §3.5, matching `std.crypto` / `tls.RsaPssVerify`.
- **Strict JSON**: Claims and JWKS must use integer JSON numbers; fractional/exponential numbers are rejected (existing 0.1.x behavior).

## License

Apache-2.0
