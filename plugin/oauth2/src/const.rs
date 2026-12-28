/// Context attribute key storing the authenticated [`OAuth2Principal`](crate::OAuth2Principal).
pub const ATTR_OAUTH2_PRINCIPAL: &str = "hyperlane.oauth2.principal";

/// Default HTTP request header forwarding the authenticated OAuth 2.0 subject (`sub`).
pub const HEADER_OAUTH2_SUBJECT: &str = "x-oauth2-subject";

/// Default HTTP request header forwarding space-delimited granted OAuth 2.0 scopes.
pub const HEADER_OAUTH2_SCOPES: &str = "x-oauth2-scopes";

/// Default HTTP request header forwarding the OAuth 2.0 client identifier (`client_id`).
pub const HEADER_OAUTH2_CLIENT_ID: &str = "x-oauth2-client-id";

/// Default HTTP request header forwarding the optional tenant claim.
pub const HEADER_OAUTH2_TENANT: &str = "x-oauth2-tenant";

/// Default OAuth 2.0 protection realm embedded in `WWW-Authenticate` challenge headers.
pub const DEFAULT_OAUTH2_REALM: &str = "api";

/// Default positive token introspection cache TTL in seconds (`60s`).
pub const DEFAULT_CACHE_TTL_SECS: u64 = 60;

/// Default negative token introspection cache TTL in seconds (`10s`).
pub const DEFAULT_NEGATIVE_CACHE_TTL_SECS: u64 = 10;

/// Default maximum total cached introspection entries across all 32 shards (`4096`).
pub const DEFAULT_MAX_CACHE_ENTRIES: usize = 4096;

/// Default clock-skew leeway in seconds applied when evaluating token `exp` (`30s`).
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 30;

/// Maximum distinct scopes represented in the O(1) 128-bit scope bitmask registry.
pub const MAX_BITMASK_SCOPES: usize = 128;

/// Method bitmask bit for `GET`.
pub const METHOD_MASK_GET: u16 = 1 << 0;

/// Method bitmask bit for `POST`.
pub const METHOD_MASK_POST: u16 = 1 << 1;

/// Method bitmask bit for `PUT`.
pub const METHOD_MASK_PUT: u16 = 1 << 2;

/// Method bitmask bit for `DELETE`.
pub const METHOD_MASK_DELETE: u16 = 1 << 3;

/// Method bitmask bit for `PATCH`.
pub const METHOD_MASK_PATCH: u16 = 1 << 4;

/// Method bitmask bit for `HEAD`.
pub const METHOD_MASK_HEAD: u16 = 1 << 5;

/// Method bitmask bit for `OPTIONS`.
pub const METHOD_MASK_OPTIONS: u16 = 1 << 6;

/// Method bitmask bit for `CONNECT`.
pub const METHOD_MASK_CONNECT: u16 = 1 << 7;

/// Method bitmask bit for `TRACE`.
pub const METHOD_MASK_TRACE: u16 = 1 << 8;

/// Method bitmask bit for any custom extension HTTP method.
pub const METHOD_MASK_OTHER: u16 = 1 << 9;

/// Method bitmask matching every HTTP method.
pub const METHOD_MASK_ALL: u16 = 0x03FF;

/// Minimum RFC 7636 PKCE `code_verifier` length (`43` characters).
pub const PKCE_VERIFIER_MIN_LEN: usize = 43;

/// Maximum RFC 7636 PKCE `code_verifier` length (`128` characters).
pub const PKCE_VERIFIER_MAX_LEN: usize = 128;

/// Expected Base64URL-unpadded length of a 32-byte SHA-256 PKCE `S256` challenge (`43` characters).
pub const PKCE_S256_CHALLENGE_LEN: usize = 43;

/// Preformatted internal attribute map key for [`ATTR_OAUTH2_PRINCIPAL`].
pub(crate) const ATTR_OAUTH2_PRINCIPAL_MAP_KEY: &str = "External(\"hyperlane.oauth2.principal\")";

/// Number of cache-line-aligned atomic telemetry stripes and introspection cache shards.
pub(crate) const SHARD_COUNT: usize = 32;

/// Threshold above which exact-path lists promote from linear scan to `XxHash3_64` hash sets.
pub(crate) const EXACT_SET_THRESHOLD: usize = 8;

/// Maximum hash map capacity eligible for zero-SipHash linear scanning.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// 64-bit FxHash mixing multiplier for fast 8-byte word token shard hashing.
pub(crate) const TOKEN_HASH_K: u64 = 0x517c_c1b7_2722_0a95;

/// 128-bit ASCII bitset (16 bytes) marking valid RFC 6750 `b64token` characters for 6-instruction NEON `vqtbl1q_u8`.
#[cfg(target_arch = "aarch64")]
pub(crate) const BEARER_TOKEN_BITSET_128: [u8; 16] = {
    let mut table: [u8; 16] = [0u8; 16];
    let mut b: usize = 0;
    while b < 128 {
        if BEARER_TOKEN_CHAR_TABLE[b] {
            table[b >> 3] |= 1u8 << (b & 7);
        }
        b += 1;
    }
    table
};

/// 8-bit single-bit selection table `[1, 2, 4, 8, 16, 32, 64, 128, ...]` for NEON `vqtbl1q_u8` bitset lookup.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_BIT_MASK_LUT: [u8; 16] = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// RFC 6750 Bearer scheme prefix bytes (case-insensitive match against `"Bearer "`).
pub(crate) const BEARER_PREFIX: &[u8] = b"bearer ";

/// Canonical title-case RFC 6750 Bearer scheme prefix bytes (`"Bearer "`) for exact fast-path checks.
pub(crate) const BEARER_TITLE_PREFIX: &[u8] = b"Bearer ";

/// Query and form parameter key carrying an RFC 6750 OAuth 2.0 access token.
pub(crate) const ACCESS_TOKEN_PARAM: &str = "access_token";

/// Prefix matching `application/x-www-form-urlencoded` media types.
pub(crate) const FORM_URLENCODED_PREFIX: &str = "application/x-www-form-urlencoded";

/// Default OAuth 2.0 token type string.
pub(crate) const DEFAULT_TOKEN_TYPE: &str = "Bearer";

/// RFC 6750 error code for invalid or expired bearer tokens.
pub(crate) const OAUTH2_ERR_INVALID_TOKEN: &str = "invalid_token";

/// RFC 6750 error code for malformed bearer token requests.
pub(crate) const OAUTH2_ERR_INVALID_REQUEST: &str = "invalid_request";

/// RFC 6750 error code for insufficient scope authorization.
pub(crate) const OAUTH2_ERR_INSUFFICIENT_SCOPE: &str = "insufficient_scope";

/// Response body JSON for `401 Unauthorized` missing/invalid token rejections.
pub(crate) const BODY_INVALID_TOKEN: &[u8] =
    br#"{"error":"invalid_token","error_description":"The access token is missing, invalid, or expired"}"#;

/// Response body JSON for `400/401` malformed token format rejections.
pub(crate) const BODY_INVALID_REQUEST: &[u8] =
    br#"{"error":"invalid_request","error_description":"The access token syntax is invalid"}"#;

/// Response body JSON for `403 Forbidden` insufficient scope rejections.
pub(crate) const BODY_INSUFFICIENT_SCOPE: &[u8] =
    br#"{"error":"insufficient_scope","error_description":"The access token lacks required scopes"}"#;

/// JSON content type emitted for RFC 6750 error responses.
pub(crate) const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// `Cache-Control` header value preventing intermediary caching of OAuth 2.0 error responses.
pub(crate) const CACHE_CONTROL_NO_STORE: &str = "no-store";

/// `Cache-Control` header name.
pub(crate) const HEADER_CACHE_CONTROL: &str = "cache-control";

/// Error message when `realm` is empty or contains invalid quote/control bytes.
pub(crate) const ERR_INVALID_REALM: &str = "oauth2: realm must be non-empty safe ASCII text";

/// Error message when a route path or prefix does not start with `/`.
pub(crate) const ERR_INVALID_PATH: &str = "oauth2: route path or prefix must start with '/': ";

/// Error message when a scope rule specifies an empty or invalid scope token.
pub(crate) const ERR_INVALID_SCOPE: &str = "oauth2: scope token must be non-empty ASCII: ";

/// Error message when more than 128 distinct scopes are registered across compiled rules.
pub(crate) const ERR_TOO_MANY_SCOPES: &str =
    "oauth2: distinct scope count exceeds 128-bit bitmask capacity";

/// Error message when `max_cache_entries` is zero while caching is enabled.
pub(crate) const ERR_INVALID_CACHE_CAPACITY: &str =
    "oauth2: max_cache_entries must be greater than zero";

/// Error message when `OAuth2Plugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "oauth2: plugin is already initialized";

/// Maximum accepted Bearer token byte length (`8 KiB`) defending against DoS allocations.
pub(crate) const MAX_BEARER_TOKEN_LEN: usize = 8192;

/// 256-byte lookup table marking valid RFC 6750 `b64token` characters (`ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" / "="`).
pub(crate) const BEARER_TOKEN_CHAR_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let byte: u8 = idx as u8;
        table[idx] = byte.is_ascii_alphanumeric()
            || byte == b'-'
            || byte == b'.'
            || byte == b'_'
            || byte == b'~'
            || byte == b'+'
            || byte == b'/'
            || byte == b'=';
        idx += 1;
    }
    table
};

/// 256-byte lookup table marking valid RFC 7636 PKCE unreserved characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
pub(crate) const PKCE_UNRESERVED_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let byte: u8 = idx as u8;
        table[idx] = byte.is_ascii_alphanumeric()
            || byte == b'-'
            || byte == b'.'
            || byte == b'_'
            || byte == b'~';
        idx += 1;
    }
    table
};

/// Base64URL encoding alphabet without padding per RFC 4648 Section 5.
pub(crate) const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// 256-byte lookup table marking valid RFC 6749 `scope-token` characters (`0x21`, `0x23..=0x5B`, `0x5D..=0x7E`).
pub(crate) const SCOPE_TOKEN_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let byte: u8 = idx as u8;
        table[idx] =
            byte == 0x21 || (byte >= 0x23 && byte <= 0x5B) || (byte >= 0x5D && byte <= 0x7E);
        idx += 1;
    }
    table
};

/// Label string for [`OAuth2RejectReason::MissingToken`].
pub(crate) const REASON_MISSING_TOKEN: &str = "missing_token";

/// Label string for [`OAuth2RejectReason::InvalidTokenFormat`].
pub(crate) const REASON_INVALID_TOKEN_FORMAT: &str = "invalid_token_format";

/// Label string for [`OAuth2RejectReason::InvalidToken`].
pub(crate) const REASON_INVALID_TOKEN: &str = "invalid_token";

/// Label string for [`OAuth2RejectReason::ExpiredToken`].
pub(crate) const REASON_EXPIRED_TOKEN: &str = "expired_token";

/// Label string for [`OAuth2RejectReason::InactiveToken`].
pub(crate) const REASON_INACTIVE_TOKEN: &str = "inactive_token";

/// Label string for [`OAuth2RejectReason::InvalidIssuer`].
pub(crate) const REASON_INVALID_ISSUER: &str = "invalid_issuer";

/// Label string for [`OAuth2RejectReason::InvalidAudience`].
pub(crate) const REASON_INVALID_AUDIENCE: &str = "invalid_audience";

/// Label string for [`OAuth2RejectReason::InsufficientScope`].
pub(crate) const REASON_INSUFFICIENT_SCOPE: &str = "insufficient_scope";

/// Label string for [`OAuth2RejectReason::IntrospectorError`].
pub(crate) const REASON_INTROSPECTOR_ERROR: &str = "introspector_error";

/// Lowercase ASCII representation of [`PkceMethod::S256`].
pub(crate) const PKCE_METHOD_S256_STR: &str = "S256";

/// Lowercase ASCII representation of [`PkceMethod::Plain`].
pub(crate) const PKCE_METHOD_PLAIN_STR: &str = "plain";
