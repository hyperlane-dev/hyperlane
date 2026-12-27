/// Context attribute key storing verified [`crate::JwksVerifiedClaims`].
pub const ATTR_JWKS_CLAIMS: &str = "hyperlane_plugin_jwks_claims";

/// Context attribute key storing [`crate::JwksVerifySummary`].
pub const ATTR_JWKS_SUMMARY: &str = "hyperlane_plugin_jwks_summary";

/// Standard HTTP `WWW-Authenticate` response header name.
pub const HEADER_WWW_AUTHENTICATE: &str = "www-authenticate";

/// Diagnostic response header recording the JWKS verification outcome label.
pub const HEADER_X_JWKS_STATUS: &str = "x-jwks-status";

/// Diagnostic response header recording the verified JWK `kid`.
pub const HEADER_X_JWKS_KID: &str = "x-jwks-kid";

/// Default `WWW-Authenticate` realm name.
pub const DEFAULT_WWW_AUTH_REALM: &str = "api";

/// Default custom header name used by the [`crate::JwksVerifierPreset::ServiceMesh`] preset.
pub const DEFAULT_SERVICE_MESH_HEADER: &str = "x-service-jwt";

/// Default maximum raw JWT byte length (`16 KiB`).
pub const DEFAULT_MAX_TOKEN_BYTES: usize = 16_384;

/// Default clock skew tolerance in seconds (`60s`).
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 60;

/// Default retired-key rotation grace window in seconds (`300s`).
pub const DEFAULT_ROTATION_GRACE_SECS: u64 = 300;

/// Default verified-token cache TTL in seconds (`30s`).
pub const DEFAULT_TOKEN_CACHE_TTL_SECS: u64 = 30;

/// Default maximum cached verified tokens across all 64 shards (`8192`).
pub const DEFAULT_TOKEN_CACHE_MAX_ENTRIES: usize = 8_192;

/// Algorithm allowlist bit for `HS256` (HMAC-SHA256).
pub const ALG_BIT_HS256: u8 = 1 << 0;

/// Algorithm allowlist bit for `RS256` (RSASSA-PKCS1-v1_5 SHA-256).
pub const ALG_BIT_RS256: u8 = 1 << 1;

/// Algorithm allowlist bit for `PS256` (RSASSA-PSS SHA-256).
pub const ALG_BIT_PS256: u8 = 1 << 2;

/// Algorithm allowlist bit for `ES256` (ECDSA P-256 SHA-256).
pub const ALG_BIT_ES256: u8 = 1 << 3;

/// Algorithm allowlist bit for `EdDSA` (Ed25519).
pub const ALG_BIT_EDDSA: u8 = 1 << 4;

/// Algorithm bitmask enabling all asymmetric algorithms (`RS256 | PS256 | ES256 | EdDSA`).
pub const ALG_MASK_ASYMMETRIC: u8 =
    (ALG_BIT_RS256 | ALG_BIT_PS256) | (ALG_BIT_ES256 | ALG_BIT_EDDSA);

/// Algorithm bitmask enabling all five supported algorithms (`HS256 | RS256 | PS256 | ES256 | EdDSA`).
pub const ALG_MASK_ALL: u8 = ALG_BIT_HS256 | ALG_MASK_ASYMMETRIC;

/// Method bypass bit for HTTP `GET`.
pub const METHOD_BIT_GET: u16 = 1 << 0;

/// Method bypass bit for HTTP `HEAD`.
pub const METHOD_BIT_HEAD: u16 = 1 << 1;

/// Method bypass bit for HTTP `POST`.
pub const METHOD_BIT_POST: u16 = 1 << 2;

/// Method bypass bit for HTTP `PUT`.
pub const METHOD_BIT_PUT: u16 = 1 << 3;

/// Method bypass bit for HTTP `PATCH`.
pub const METHOD_BIT_PATCH: u16 = 1 << 4;

/// Method bypass bit for HTTP `DELETE`.
pub const METHOD_BIT_DELETE: u16 = 1 << 5;

/// Method bypass bit for HTTP `OPTIONS`.
pub const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// Method bypass bit for all other HTTP methods.
pub const METHOD_BIT_OTHER: u16 = 1 << 7;

/// Diagnostic status label for verified requests.
pub const DIAG_STATUS_VERIFIED: &str = "verified";

/// Diagnostic status label for verified requests served from the 64-shard token cache.
pub const DIAG_STATUS_CACHED: &str = "cached";

/// Diagnostic status label for verified requests signed by a retired key within its grace window.
pub const DIAG_STATUS_GRACE: &str = "grace";

/// Diagnostic status label for bypassed requests.
pub const DIAG_STATUS_BYPASSED: &str = "bypassed";

/// Diagnostic status label for rejected requests.
pub const DIAG_STATUS_REJECTED: &str = "rejected";

/// Diagnostic status label for failures observed in `monitor_only` audit mode.
pub const DIAG_STATUS_MONITOR_REJECTED: &str = "monitor-rejected";

/// Number of cache-line-aligned JWKS keyset and verified-token cache shards (power of two).
pub(crate) const CACHE_SHARD_COUNT: usize = 64;

/// Bitmask mapping a 64-bit hash to a shard index in `0..CACHE_SHARD_COUNT`.
pub(crate) const CACHE_SHARD_MASK: usize = CACHE_SHARD_COUNT - 1;

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask mapping a thread stripe index to `0..TELEMETRY_STRIPE_COUNT`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Capacity threshold below which attribute/header maps are scanned linearly without SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Threshold below which exact bypass paths use linear scan over a compact boxed slice.
pub(crate) const SMALL_BYPASS_PATH_LIMIT: usize = 8;

/// Stack scratch capacity for Base64URL-decoded JWT header, payload, and signature bytes.
pub(crate) const STACK_JSON_B64_CAP: usize = 2048;

/// Stack scratch capacity for DER-encoded RSA SubjectPublicKeyInfo (`RS256`/`PS256`).
pub(crate) const STACK_RSA_DER_CAP: usize = 1280;

/// Preformatted `Context` attributes map key for [`ATTR_JWKS_CLAIMS`].
pub(crate) const ATTR_MAP_KEY_CLAIMS: &str = "External(\"hyperlane_plugin_jwks_claims\")";

/// Preformatted `Context` attributes map key for [`ATTR_JWKS_SUMMARY`].
pub(crate) const ATTR_MAP_KEY_SUMMARY: &str = "External(\"hyperlane_plugin_jwks_summary\")";

/// Preformatted `Context` attributes map key for staged deferred HTTP/1.1 rejection wire bytes.
pub(crate) const ATTR_MAP_KEY_PENDING_WIRE: &str =
    "External(\"hyperlane_plugin_jwks_pending_wire\")";

/// Preformatted `Context` attributes map key for manual per-request bypass.
pub(crate) const ATTR_MAP_KEY_MANUAL_BYPASS: &str =
    "External(\"hyperlane_plugin_jwks_manual_bypass\")";

/// Root path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// Canonical JWT `alg` name for HMAC-SHA256.
pub(crate) const ALG_STR_HS256: &str = "HS256";

/// Canonical JWT `alg` name for RSASSA-PKCS1-v1_5 SHA-256.
pub(crate) const ALG_STR_RS256: &str = "RS256";

/// Canonical JWT `alg` name for RSASSA-PSS SHA-256.
pub(crate) const ALG_STR_PS256: &str = "PS256";

/// Canonical JWT `alg` name for ECDSA P-256 SHA-256.
pub(crate) const ALG_STR_ES256: &str = "ES256";

/// Canonical JWT `alg` name for Ed25519.
pub(crate) const ALG_STR_EDDSA: &str = "EdDSA";

/// Forbidden JWT `alg` value `"none"`.
pub(crate) const ALG_STR_NONE: &str = "none";

/// JWK key type for symmetric HMAC keys.
pub(crate) const KTY_OCT: &str = "oct";

/// JWK key type for RSA public keys.
pub(crate) const KTY_RSA: &str = "RSA";

/// JWK key type for Elliptic Curve public keys.
pub(crate) const KTY_EC: &str = "EC";

/// JWK key type for Octet Key Pair public keys.
pub(crate) const KTY_OKP: &str = "OKP";

/// JWK curve name for NIST P-256 (`ES256`).
pub(crate) const CRV_P256: &str = "P-256";

/// JWK curve name for Ed25519 (`EdDSA`).
pub(crate) const CRV_ED25519: &str = "Ed25519";

/// JWK `use` value for signature verification keys.
pub(crate) const JWK_USE_SIG: &str = "sig";

/// JSON field name for JWKS key array.
pub(crate) const FIELD_KEYS: &str = "keys";

/// JSON field name for JWK key type.
pub(crate) const FIELD_KTY: &str = "kty";

/// JSON field name for JWK / JWT key identifier.
pub(crate) const FIELD_KID: &str = "kid";

/// JSON field name for JWK / JWT algorithm.
pub(crate) const FIELD_ALG: &str = "alg";

/// JSON field name for JWK usage.
pub(crate) const FIELD_USE: &str = "use";

/// JSON field name for JWK curve.
pub(crate) const FIELD_CRV: &str = "crv";

/// JSON field name for symmetric key material.
pub(crate) const FIELD_K: &str = "k";

/// JSON field name for RSA modulus.
pub(crate) const FIELD_N: &str = "n";

/// JSON field name for RSA public exponent.
pub(crate) const FIELD_E: &str = "e";

/// JSON field name for EC/OKP X coordinate.
pub(crate) const FIELD_X: &str = "x";

/// JSON field name for EC Y coordinate.
pub(crate) const FIELD_Y: &str = "y";

/// Standard JWT claim name for issuer.
pub(crate) const CLAIM_ISS: &str = "iss";

/// Standard JWT claim name for audience.
pub(crate) const CLAIM_AUD: &str = "aud";

/// Standard JWT claim name for subject.
pub(crate) const CLAIM_SUB: &str = "sub";

/// Standard JWT claim name for expiration time.
pub(crate) const CLAIM_EXP: &str = "exp";

/// Standard JWT claim name for not-before time.
pub(crate) const CLAIM_NBF: &str = "nbf";

/// Standard JWT claim name for issued-at time.
pub(crate) const CLAIM_IAT: &str = "iat";

/// Standard JWT claim name for token ID.
pub(crate) const CLAIM_JTI: &str = "jti";

/// OAuth2 space-delimited scope claim name.
pub(crate) const CLAIM_SCOPE: &str = "scope";

/// OIDC/Azure array scope claim name.
pub(crate) const CLAIM_SCP: &str = "scp";

/// Bearer authentication scheme prefix (`"bearer "`).
pub(crate) const BEARER_SCHEME_LOWER: &str = "bearer";

/// JSON `Content-Type` header emitted on frozen `401`/`403` error responses.
pub(crate) const ERROR_CONTENT_TYPE_JSON: &str = "application/json; charset=utf-8";

/// Frozen JSON body for `401 Unauthorized` missing-token responses.
pub(crate) const BODY_401_MISSING: &[u8] = br#"{"error":"unauthorized","reason":"missing_token"}"#;

/// Frozen JSON body for `401 Unauthorized` invalid-token responses.
pub(crate) const BODY_401_INVALID: &[u8] =
    br#"{"error":"invalid_token","reason":"token_verification_failed"}"#;

/// Frozen JSON body for `403 Forbidden` insufficient-scope/claims responses.
pub(crate) const BODY_403_FORBIDDEN: &[u8] =
    br#"{"error":"insufficient_scope","reason":"required_claims_or_scope_missing"}"#;

/// `WWW-Authenticate` error token for invalid tokens.
pub(crate) const WWW_ERR_INVALID_TOKEN: &str = "invalid_token";

/// `WWW-Authenticate` error token for insufficient scopes/claims.
pub(crate) const WWW_ERR_INSUFFICIENT_SCOPE: &str = "insufficient_scope";

/// HTTP/1.1 `401 Unauthorized` status line.
pub(crate) const WIRE_STATUS_401: &str = "HTTP/1.1 401 Unauthorized\r\n";

/// HTTP/1.1 `403 Forbidden` status line.
pub(crate) const WIRE_STATUS_403: &str = "HTTP/1.1 403 Forbidden\r\n";

/// HTTP/1.1 header separator `": "`.
pub(crate) const WIRE_COLON_SPACE: &str = ": ";

/// HTTP/1.1 CRLF terminator.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// `WWW-Authenticate` Bearer prefix (`"Bearer realm=\""`).
pub(crate) const WWW_BEARER_REALM_PREFIX: &str = "Bearer realm=\"";

/// `WWW-Authenticate` error attribute prefix (`"\", error=\""`).
pub(crate) const WWW_ERROR_PREFIX: &str = "\", error=\"";

/// ASCII dot byte separating JWT segments.
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII slash byte for path segment boundaries.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII space byte.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII DEL byte.
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII semicolon byte separating cookies.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII equals byte separating cookie name and value.
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// SWAR broadcast constant for detecting `'.'` bytes on non-SIMD architectures.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DOT_MASK: u64 = 0x2E2E_2E2E_2E2E_2E2E;

/// SWAR low-bit broadcast constant for zero-byte detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR high-bit broadcast constant for zero-byte detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Sentinel value marking invalid Base64URL input bytes in [`BASE64URL_DECODE_LUT`].
pub(crate) const B64_INVALID: u8 = 0xFF;

/// 256-entry lookup table decoding RFC 4648 §5 Base64URL bytes (`A-Z`, `a-z`, `0-9`, `-`, `_`).
pub(crate) const BASE64URL_DECODE_LUT: [u8; 256] = {
    let mut lut: [u8; 256] = [B64_INVALID; 256];
    let mut i: usize = 0;
    while i < 26 {
        lut[(b'A' as usize) + i] = i as u8;
        lut[(b'a' as usize) + i] = (i + 26) as u8;
        i += 1;
    }
    let mut d: usize = 0;
    while d < 10 {
        lut[(b'0' as usize) + d] = (d + 52) as u8;
        d += 1;
    }
    lut[b'-' as usize] = 62;
    lut[b'_' as usize] = 63;
    lut
};

/// Uncompressed SEC1 point prefix byte (`0x04`) for ECDSA P-256 (`ES256`) public keys.
pub(crate) const SEC1_UNCOMPRESSED_PREFIX: u8 = 0x04;

/// Fixed coordinate byte width for NIST P-256 (`ES256`).
pub(crate) const P256_COORD_LEN: usize = 32;

/// Fixed public key byte width for Ed25519 (`EdDSA`).
pub(crate) const ED25519_PUBKEY_LEN: usize = 32;

/// Minimum RSA modulus byte length (`2048` bits = `256` bytes) enforced by `ring`.
pub(crate) const RSA_MIN_MODULUS_BYTES: usize = 256;

/// Maximum RSA modulus byte length (`8192` bits = `1024` bytes) enforced by `ring`.
pub(crate) const RSA_MAX_MODULUS_BYTES: usize = 1024;
