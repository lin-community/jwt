# jwt

[English](README.md) | 简体中文

纯 Lin 实现的 RFC 7519 / RFC 7515 / RFC 7517 JSON Web Token（JWT/JWS）签发与验签、JWKS 解析、声明校验、RFC 4648 §5 Base64URL 编解码与 OAuth2 HTTP `Bearer` 提取库，适用于 [Lin](https://github.com/linlang-dev/lin) 语言。

## 特性

- **HMAC 核心与结构化错误（`0.4.0+`）**：`Alg`（`HS256`/`HS384`/`HS512`）、`Header`、`Claims`、`ClaimsBuilder`、`Sign*`、`Verify*`、`DecodeUnverified`、`ExtractBearer` 基于 `std.crypto` 与栈缓冲恒定时间 HMAC 比较（`EqualBytes`）。所有可失败的 `pub fun` 统一返回结构化 `JwtError`（`kind: JwtErrorKind`、`message: String`，均实现 `Eq, ToString`），不再返回裸 `! String`。
- **非对称 JWS（`JwsAlg`）**：新增独立枚举 `HS256`、`HS384`、`HS512`、`EdDSA`、`ES256`、`RS256`、`RS384`、`RS512`、`PS256`、`PS384`、`PS512`（不安全的 `"none"` 算法不可表示且大小写不敏感拒收）。`Ed25519Sign`、`Ed25519Verify`、`EcdsaP256VerifyRaw`、`RS256`/`RS384` 与 `PS256`/`PS384` 直接委托给 `std.crypto`；`RS512`/`PS512` 委托给 `lin-community/tls` `>=0.5.0`。
- **严格算法/密钥绑定（`VerifyKey`）**：`VerifyWithKey` 与 `VerifyWithJwks` 要求 `allowedAlgs` 非空，并强制密钥类型与算法匹配（`Hmac` → `HS*`、`Ed25519Pub` → `EdDSA`、`EcdsaP256Pub` → `ES256`、`RsaPub` → `RS*`/`PS*`），彻底拦截 `alg: none`、HS256 冒充 RSA 公钥混淆攻击（CVE-2015-9235）、`crit` 扩展与 JWK `alg` 冲突。
- **RFC 7517 JWK / JWK Set 解析**：`ParseJwkSet` / `ParseJwkSetWithLimits` 支持 `OKP/Ed25519`、`EC/P-256`、`RSA(n, e)` 公钥，严格校验 `kty`/`crv`/公钥长度/`use == "sig"`/`key_ops`/`kid`/`alg`，并内置分配预算（`JwsLimits`：`maxTokenBytes = 16 KiB`、`maxJwksBytes = 256 KiB`、`maxJwksKeys = 128`）。
- **EdDSA 签发**：`SignEdDsa(claims, seed32, kid)` 使用 32 字节 seed 签发确定性 RFC 8032 Ed25519 JWS，签发后清零 seed 缓冲，并支持可选 `kid`。
- **声明与时钟偏移校验**：支持 `iss`、`sub`、`aud`（按 RFC 7519 §4.1.3 解析单字符串或字符串数组）、`exp`、`nbf`、`iat`、`jti`、`leewaySec`、确定性 `nowUnixSec` 注入及类型化自定义声明（`WithStr`/`WithInt`/`WithBool`/`WithJson`、`Set*`、`Get*`）。`JwsDecodedToken` 暴露 `hasExp`/`hasNbf`/`hasIat`/`hasIss`/`hasSub`/`hasAud` 存在性标志，供 OIDC 消费。
- **严格 JSON 与 Base64URL**：基于 `std.json` 的严格 RFC 8259 解析（拒绝重复键、尾逗号、原始控制字符与小数/指数数字）与带 SIMD 扫描的严格无填充 RFC 4648 §5 Base64URL（拒绝空白、填充与非规范尾比特）。
- **仅头部解码**：`DecodeJwsHeader` / `DecodeJwsHeaderWithLimits` 仅解析类型化 JWS 头（用于 `kid` 查找），执行 16 KiB token 上限与 `alg`/`crit` 拒收。

## 近期变更（`0.4.6`）

- 更新依赖锁文件与 **Lin 0.22.0** CI 门禁（`lin check --deny-warnings --include-tests`、`lin test --no-cache --opt speed`、`--race` 与 `--ubsan`）。
- 新增永久 S 级安全/负向/并发回归测试（`src/jwt_s_security_test.lin`），覆盖 `alg:none` 变体、CVE-2015-9235 密钥混淆、`kid` 路径穿越与 `crit` 拒收、`exp`/`nbf` 精确边界、单比特篡改、`maxTokenBytes` 上限及 8 并发 `--race`/`--ubsan` 签发验签与 JWKS 校验。
- 通过 `lin semver-check --rev 0.4.5 .` 确认 `0` 破坏性变更，并在 `aarch64-macos` 上完成 62.1s 独立并发压测（`913,197` 次操作、`59,916 / 59,916` 注入故障全部拒收、`0` 意外错误、峰值 RSS `23.28 MiB`）。

## 安装

```toml
[dependencies]
"lin-community/jwt" = "0.4.6"
```

要求 Lin `>=0.22.0`。依赖：`lin-community/tls >=0.5.0`。

### `0.4.0` 破坏性变更

- 所有可失败的 `pub fun` 返回 `! JwtError`（包含 `kind: JwtErrorKind` 与 `message: String`，均实现 `Eq, ToString`），不再返回裸 `! String`。
- `JwtErrorKind` 变体：`InvalidInput`、`InvalidConfig`、`InvalidFormat`、`InvalidAlgorithm`、`InvalidKey`、`InvalidSignature`、`InvalidClaims`、`Expired`、`NotBefore`、`LimitExceeded`。

## 使用示例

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

### EdDSA 签发与 JWKS 验签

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

## 安全说明

- **算法混淆防护**：`JwsAlg`/`ParseJwsAlg` 拒绝 `"none"`/`"NONE"`/`"None"`、空串与未知算法；`VerifyWithKey`/`VerifyWithJwks` 强制 `allowedAlgs` 非空并校验密钥类型与算法一致；JWK 的 `alg` 字段存在时必须与 token 算法一致。
- **JWKS 预算与 `kid`**：token 默认上限 16 KiB，JWKS 上限 256 KiB 与 128 个密钥（均在解析前/逐密钥分配前拦截）；`VerifyWithJwks` 要求非空且安全的 `kid`（拒绝 NUL/控制字符、`/`、`\`、`..`），未知 `kid` 直接拒收。
- **HMAC 密钥长度（RFC 7518 §3.2）**：建议 `HS256` 至少 32 字节、`HS384` 48 字节、`HS512` 64 字节；可通过 `VerifyOptions.minKeyBytes`/`SignOptions.minKeyBytes` 或 `JwsVerifyOptions.minKeyBytes` 强制下限（默认 `0` 以保持 0.1.x 兼容）。
- **验签实现来源**：`EdDSA`、`ES256`、`RS256`/`RS384` 与 `PS256`/`PS384` 委托给 `std.crypto`；`RS512`/`PS512` 委托给纯 Lin 的 `lin-community/tls`。`SignEdDsa` 仅接受 32 字节 seed。

## 性能基线（`Lin 0.22.0`）

使用 **Lin 0.22.0**（`aarch64-macos`、`--opt speed --time 100ms --samples 3`）实测：

| 基准 | 中位数 | 字节/op | 分配/op | 说明 |
| :--- | ---: | ---: | ---: | :--- |
| `BenchSignHs256` | 2.7 µs | 396 B | 1 | HMAC-SHA256 签发 |
| `BenchSignHs512` | 8.5 µs | 417 B | 1 | HMAC-SHA512 签发 |
| `BenchVerifyHs256` | 4.0 µs | 1.2 KB | 9 | HMAC-SHA256 验签 + 声明校验 |
| `BenchVerifyHs512` | 11.0 µs | 1.2 KB | 9 | HMAC-SHA512 验签 + 声明校验 |
| `BenchClaimsBuilder50` | 17.2 µs | 8.9 KB | 66 | 50 声明构造 |
| `BenchBase64UrlEncode1KB` | 937.4 ns | 1.5 KB | 1 | ~1.02 GB/s |
| `BenchBase64UrlDecode1KB` | 3.8 µs | 1.0 KB | 2 | ~256 MB/s |
| `BenchVerifyEdDsa` | 341.0 µs | 1.6 KB | 13 | 完整 EdDSA JWS 验签 + 声明校验 |
| `BenchParseJwks16Keys` | 15.8 µs | 3.3 KB | 34 | ~116 MB/s，16 密钥 JWKS 解析 |

可在 Lin `>=0.22.0` 上运行 `lin bench --opt speed --time 100ms --samples 3 .` 复现当前硬件测量值。

## 已知限制

- **不实现 JWE**：仅支持 JWS/JWT 签发与验签，不包含 JWE 加密与密钥管理。
- **签发算法**：仅提供 `SignEdDsa` 非对称签发；RSA（`RS*`/`PS*`）与 ECDSA P-256（`ES256`）仅支持验签，需由外部签名方（OpenSSL、IdP 等）生成密钥与 token；包内不实现 RSA/ECDSA 私钥签名。
- **JWK 密钥类型**：仅支持 `OKP/Ed25519`、`EC/P-256`、`RSA(n, e)`；不支持对称 `oct` 密钥、其它曲线与 X.509 证书链（`x5c`/`x5t`）校验；忽略内嵌 `jwk`/`jku` 头（密钥必须由显式 `JwkSet`/`VerifyKey` 提供）。
- **ECDSA 曲线与编码**：仅支持 `ES256`（P-256 + SHA-256）与 IEEE P1363 64 字节签名；`JwsAlg` 不含 ES384/ES512。
- **RSA 密钥长度**：`RSA(n, e)` JWK 模数长度必须为 2048..8192 位（256..1024 字节，符合 RFC 7518 §3.3/§3.5）；过小的 RSA 密钥会被拒绝。
- **RSA-PSS 盐长度**：`PS256`/`PS384`/`PS512` 按 RFC 7518 §3.5 使用与哈希输出等长的盐，与 `std.crypto` / `tls.RsaPssVerify` 一致。
- **严格 JSON**：声明与 JWKS 仅接受整数 JSON 数字；小数/指数数字会被拒绝（沿用 0.1.x 行为）。

## 许可证

Apache-2.0
