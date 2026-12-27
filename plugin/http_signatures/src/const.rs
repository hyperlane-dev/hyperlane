/// Canonical lowercase RFC 9421 `Signature` header name.
pub const HEADER_SIGNATURE: &str = "signature";

/// Canonical lowercase RFC 9421 `Signature-Input` header name.
pub const HEADER_SIGNATURE_INPUT: &str = "signature-input";

/// Canonical RFC 9421 `hmac-sha256` algorithm identifier.
pub const ALG_HMAC_SHA256: &str = "hmac-sha256";

/// Canonical RFC 9421 `hmac-sha512` algorithm identifier.
pub const ALG_HMAC_SHA512: &str = "hmac-sha512";

/// Canonical RFC 9421 `ed25519` algorithm identifier.
pub const ALG_ED25519: &str = "ed25519";

/// RFC 9421 derived component identifier for the HTTP method.
pub const COMPONENT_METHOD: &str = "@method";

/// RFC 9421 derived component identifier for the request target path.
pub const COMPONENT_PATH: &str = "@path";

/// RFC 9421 derived component identifier for the request authority (`Host`).
pub const COMPONENT_AUTHORITY: &str = "@authority";

/// RFC 9421 derived component identifier for the request query string.
pub const COMPONENT_QUERY: &str = "@query";

/// RFC 9421 derived component identifier for the HTTP response status code.
pub const COMPONENT_STATUS: &str = "@status";

/// Default RFC 9421 signature label used for response signing and helpers.
pub const DEFAULT_SIGNATURE_LABEL: &str = "sig1";

/// Default maximum allowed absolute clock skew in seconds.
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 60;

/// Default maximum allowed signature age in seconds when `expires` is absent.
pub const DEFAULT_MAX_SIGNATURE_AGE_SECS: u64 = 300;

/// Default total nonce replay cache capacity across all 64 shards.
pub const DEFAULT_MAX_NONCES: usize = 65_536;

/// HTTP method bitmask flag for `GET`.
pub const HTTP_SIG_METHOD_GET: u16 = 1 << 0;

/// HTTP method bitmask flag for `POST`.
pub const HTTP_SIG_METHOD_POST: u16 = 1 << 1;

/// HTTP method bitmask flag for `PUT`.
pub const HTTP_SIG_METHOD_PUT: u16 = 1 << 2;

/// HTTP method bitmask flag for `DELETE`.
pub const HTTP_SIG_METHOD_DELETE: u16 = 1 << 3;

/// HTTP method bitmask flag for `PATCH`.
pub const HTTP_SIG_METHOD_PATCH: u16 = 1 << 4;

/// HTTP method bitmask flag for `HEAD`.
pub const HTTP_SIG_METHOD_HEAD: u16 = 1 << 5;

/// HTTP method bitmask flag for `OPTIONS`.
pub const HTTP_SIG_METHOD_OPTIONS: u16 = 1 << 6;

/// HTTP method bitmask flag for any other custom HTTP method.
pub const HTTP_SIG_METHOD_OTHER: u16 = 1 << 7;

/// HTTP method bitmask matching all HTTP methods.
pub const HTTP_SIG_METHOD_ANY: u16 = HTTP_SIG_METHOD_GET
    | HTTP_SIG_METHOD_POST
    | HTTP_SIG_METHOD_PUT
    | HTTP_SIG_METHOD_DELETE
    | HTTP_SIG_METHOD_PATCH
    | HTTP_SIG_METHOD_HEAD
    | HTTP_SIG_METHOD_OPTIONS
    | HTTP_SIG_METHOD_OTHER;

/// Context attribute key storing the verified [`crate::VerifiedHttpSignature`] metadata.
pub const ATTR_VERIFIED_SIGNATURE_KEY: &str = "hyperlane_plugin_http_signatures_verified";

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Number of cache-line-aligned replay-nonce shards (power of two).
pub(crate) const NONCE_SHARD_COUNT: usize = 64;

/// Bitmask for `NONCE_SHARD_COUNT` (`64 - 1`).
pub(crate) const NONCE_SHARD_MASK: usize = NONCE_SHARD_COUNT - 1;

/// Ed25519 raw public key and seed byte length.
pub(crate) const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Ed25519 raw signature byte length.
pub(crate) const ED25519_SIGNATURE_LEN: usize = 64;

/// HMAC-SHA256 raw signature byte length.
pub(crate) const HMAC_SHA256_LEN: usize = 32;

/// HMAC-SHA512 raw signature byte length.
pub(crate) const HMAC_SHA512_LEN: usize = 64;

/// Padded standard Base64 length for 64-byte signatures (`ceil(64/3)*4`).
pub(crate) const B64_LEN_64: usize = 88;

/// Maximum raw signature length decoded onto the stack.
pub(crate) const MAX_RAW_SIGNATURE_LEN: usize = 128;

/// Stack buffer size in bytes for zero-allocation canonical RFC 9421 signature-base assembly.
pub(crate) const STACK_SIGNATURE_BASE_CAP: usize = 2048;

/// Maximum number of covered components accepted in a single `Signature-Input` inner list.
pub(crate) const MAX_COVERED_COMPONENTS: usize = 32;

/// Preformatted `Context` attributes map key for [`ATTR_VERIFIED_SIGNATURE_KEY`].
pub(crate) const ATTR_MAP_KEY_VERIFIED: &str =
    "External(\"hyperlane_plugin_http_signatures_verified\")";

/// Compact-map threshold below which linear scans beat SipHash lookups.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Stack buffer capacity for zero-allocation `@signature-params` and `Signature-Input` assembly.
pub(crate) const STACK_SIG_PARAMS_CAP: usize = 512;

/// Stack buffer capacity for zero-allocation `Signature` header assembly (`label=:<88B b64>:`).
pub(crate) const STACK_SIG_HEADER_CAP: usize = 160;

/// Internal context attribute key storing keep-alive reusable pending rejection state.
pub(crate) const ATTR_PENDING_REJECT_KEY: &str = "hyperlane_plugin_http_signatures_pending_reject";

/// Canonical RFC 9421 signature-params line prefix.
pub(crate) const SIG_PARAMS_LINE_PREFIX: &str = "\"@signature-params\": ";

/// Canonical lowercase `host` request header name.
pub(crate) const HEADER_HOST: &str = "host";

/// Canonical lowercase `www-authenticate` response header name.
pub(crate) const HEADER_WWW_AUTHENTICATE: &str = "www-authenticate";

/// `WWW-Authenticate` challenge value emitted on `401 Unauthorized` signature rejections.
pub(crate) const WWW_AUTH_SIGNATURE: &str = "Signature";

/// `Cache-Control` directive preventing intermediaries from caching `401` rejections.
pub(crate) const CACHE_CONTROL_NO_STORE: &str = "no-store";

/// Content-Type for JSON error responses.
pub(crate) const CONTENT_TYPE_JSON: &str = "application/json";

/// Canonical root path literal.
pub(crate) const ROOT_PATH: &str = "/";

/// Parameter key for `created` in `Signature-Input`.
pub(crate) const PARAM_CREATED: &str = "created";

/// Parameter key for `expires` in `Signature-Input`.
pub(crate) const PARAM_EXPIRES: &str = "expires";

/// Parameter key for `keyid` in `Signature-Input`.
pub(crate) const PARAM_KEYID: &str = "keyid";

/// Parameter key for `alg` in `Signature-Input`.
pub(crate) const PARAM_ALG: &str = "alg";

/// Parameter key for `nonce` in `Signature-Input`.
pub(crate) const PARAM_NONCE: &str = "nonce";

/// Redacted debug placeholder for secret key material.
pub(crate) const REDACTED_VALUE: &str = "<redacted>";

/// HTTP method string `"GET"`.
pub(crate) const METHOD_GET_STR: &str = "GET";

/// HTTP method string `"POST"`.
pub(crate) const METHOD_POST_STR: &str = "POST";

/// HTTP method string `"PUT"`.
pub(crate) const METHOD_PUT_STR: &str = "PUT";

/// HTTP method string `"DELETE"`.
pub(crate) const METHOD_DELETE_STR: &str = "DELETE";

/// HTTP method string `"PATCH"`.
pub(crate) const METHOD_PATCH_STR: &str = "PATCH";

/// HTTP method string `"HEAD"`.
pub(crate) const METHOD_HEAD_STR: &str = "HEAD";

/// HTTP method string `"OPTIONS"`.
pub(crate) const METHOD_OPTIONS_STR: &str = "OPTIONS";

/// ASCII byte `'a'`.
pub(crate) const BYTE_LOWER_A: u8 = b'a';

/// ASCII byte `'z'`.
pub(crate) const BYTE_LOWER_Z: u8 = b'z';

/// ASCII byte `'0'`.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII byte `'9'`.
pub(crate) const BYTE_NINE: u8 = b'9';

/// ASCII byte `'_'`.
pub(crate) const BYTE_UNDERSCORE: u8 = b'_';

/// ASCII byte `'-'`.
pub(crate) const BYTE_DASH: u8 = b'-';

/// ASCII byte `'.'`.
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII byte `'*'`.
pub(crate) const BYTE_ASTERISK: u8 = b'*';

/// ASCII byte `'='` for Base64 padding.
pub(crate) const BYTE_BASE64_PAD: u8 = b'=';

/// ASCII double-quote character `'"'` delimiting RFC 8941 structured-field strings.
pub(crate) const CHAR_DOUBLE_QUOTE: char = '"';

/// SSE2 signed comparison bound immediately below `'a'`.
#[cfg(target_arch = "x86_64")]
pub(crate) const SSE2_BEFORE_LOWER_A: i8 = (BYTE_LOWER_A - 1) as i8;

/// SSE2 signed comparison bound immediately above `'z'`.
#[cfg(target_arch = "x86_64")]
pub(crate) const SSE2_AFTER_LOWER_Z: i8 = (BYTE_LOWER_Z + 1) as i8;

/// SSE2 signed comparison bound immediately below `'0'`.
#[cfg(target_arch = "x86_64")]
pub(crate) const SSE2_BEFORE_ZERO: i8 = (BYTE_ZERO - 1) as i8;

/// SSE2 signed comparison bound immediately above `'9'`.
#[cfg(target_arch = "x86_64")]
pub(crate) const SSE2_AFTER_NINE: i8 = (BYTE_NINE + 1) as i8;

/// Reject code `0`: no pending rejection.
pub(crate) const REJECT_CODE_NONE: u8 = 0;

/// Reject code `1`: missing signature headers.
pub(crate) const REJECT_CODE_MISSING: u8 = 1;

/// Reject code `2`: malformed signature headers.
pub(crate) const REJECT_CODE_MALFORMED: u8 = 2;

/// Reject code `3`: unknown key ID.
pub(crate) const REJECT_CODE_UNKNOWN_KEY: u8 = 3;

/// Reject code `4`: algorithm mismatch.
pub(crate) const REJECT_CODE_ALGORITHM: u8 = 4;

/// Reject code `5`: expired or future timestamp.
pub(crate) const REJECT_CODE_EXPIRED: u8 = 5;

/// Reject code `6`: replayed nonce.
pub(crate) const REJECT_CODE_REPLAY: u8 = 6;

/// Reject code `7`: missing required or covered component.
pub(crate) const REJECT_CODE_MISSING_COMPONENT: u8 = 7;

/// Reject code `8`: invalid cryptographic signature.
pub(crate) const REJECT_CODE_INVALID_SIGNATURE: u8 = 8;

/// Standard Base64 encoding alphabet (RFC 4648 §4).
pub(crate) const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Reverse lookup table mapping ASCII bytes to 6-bit Base64 sextets (`0xFF` = invalid).
pub(crate) const BASE64_DECODE_LUT: [u8; 256] = {
    let mut table: [u8; 256] = [0xFF; 256];
    let mut i: usize = 0;
    while i < 26 {
        table[b'A' as usize + i] = i as u8;
        table[b'a' as usize + i] = (26 + i) as u8;
        i += 1;
    }
    let mut d: usize = 0;
    while d < 10 {
        table[b'0' as usize + d] = (52 + d) as u8;
        d += 1;
    }
    table[b'+' as usize] = 62;
    table[b'/' as usize] = 63;
    table
};

/// RFC 8941 Structured Field key character lookup table (`lcalpha / DIGIT / "_" / "-" / "." / "*"`).
pub(crate) const SF_KEY_CHAR_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = BYTE_LOWER_A as usize;
    while b <= BYTE_LOWER_Z as usize {
        table[b] = true;
        b += 1;
    }
    let mut d: usize = BYTE_ZERO as usize;
    while d <= BYTE_NINE as usize {
        table[d] = true;
        d += 1;
    }
    table[BYTE_UNDERSCORE as usize] = true;
    table[BYTE_DASH as usize] = true;
    table[BYTE_DOT as usize] = true;
    table[BYTE_ASTERISK as usize] = true;
    table
};

/// JSON error body for missing signature headers.
pub(crate) const BODY_401_MISSING: &[u8] =
    br#"{"error":"unauthorized","reason":"missing_signature"}"#;

/// JSON error body for malformed signature headers.
pub(crate) const BODY_401_MALFORMED: &[u8] =
    br#"{"error":"unauthorized","reason":"malformed_signature"}"#;

/// JSON error body for unknown key ID.
pub(crate) const BODY_401_UNKNOWN_KEY: &[u8] =
    br#"{"error":"unauthorized","reason":"unknown_key"}"#;

/// JSON error body for algorithm mismatch.
pub(crate) const BODY_401_ALGORITHM: &[u8] =
    br#"{"error":"unauthorized","reason":"algorithm_mismatch"}"#;

/// JSON error body for expired or skewed timestamp.
pub(crate) const BODY_401_EXPIRED: &[u8] =
    br#"{"error":"unauthorized","reason":"expired_signature"}"#;

/// JSON error body for replayed nonce.
pub(crate) const BODY_401_REPLAY: &[u8] = br#"{"error":"unauthorized","reason":"replayed_nonce"}"#;

/// JSON error body for missing covered or required component.
pub(crate) const BODY_401_MISSING_COMPONENT: &[u8] =
    br#"{"error":"unauthorized","reason":"missing_component"}"#;

/// JSON error body for invalid cryptographic signature.
pub(crate) const BODY_401_INVALID_SIGNATURE: &[u8] =
    br#"{"error":"unauthorized","reason":"invalid_signature"}"#;

/// Pre-baked HTTP/1.1 `401 Unauthorized` wire frame for missing signature headers.
pub(crate) const WIRE_401_MISSING: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 53\r\n\r\n",
    "{\"error\":\"unauthorized\",\"reason\":\"missing_signature\"}"
)
.as_bytes();

/// Pre-baked HTTP/1.1 `401 Unauthorized` HEAD wire frame for missing signature headers.
pub(crate) const WIRE_401_MISSING_HEAD: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 53\r\n\r\n"
)
.as_bytes();

/// Pre-baked HTTP/1.1 `401 Unauthorized` wire frame for malformed signature headers.
pub(crate) const WIRE_401_MALFORMED: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 55\r\n\r\n",
    "{\"error\":\"unauthorized\",\"reason\":\"malformed_signature\"}"
)
.as_bytes();

/// Pre-baked HTTP/1.1 `401 Unauthorized` HEAD wire frame for malformed signature headers.
pub(crate) const WIRE_401_MALFORMED_HEAD: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 55\r\n\r\n"
)
.as_bytes();

/// Pre-baked HTTP/1.1 `401 Unauthorized` wire frame for unknown key ID.
pub(crate) const WIRE_401_UNKNOWN_KEY: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 47\r\n\r\n",
    "{\"error\":\"unauthorized\",\"reason\":\"unknown_key\"}"
)
.as_bytes();

/// Pre-baked HTTP/1.1 `401 Unauthorized` HEAD wire frame for unknown key ID.
pub(crate) const WIRE_401_UNKNOWN_KEY_HEAD: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 47\r\n\r\n"
)
.as_bytes();

/// Pre-baked HTTP/1.1 `401 Unauthorized` wire frame for algorithm mismatch.
pub(crate) const WIRE_401_ALGORITHM: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 54\r\n\r\n",
    "{\"error\":\"unauthorized\",\"reason\":\"algorithm_mismatch\"}"
)
.as_bytes();

/// Pre-baked HTTP/1.1 `401 Unauthorized` HEAD wire frame for algorithm mismatch.
pub(crate) const WIRE_401_ALGORITHM_HEAD: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 54\r\n\r\n"
)
.as_bytes();

/// Pre-baked HTTP/1.1 `401 Unauthorized` wire frame for expired or skewed timestamp.
pub(crate) const WIRE_401_EXPIRED: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 53\r\n\r\n",
    "{\"error\":\"unauthorized\",\"reason\":\"expired_signature\"}"
)
.as_bytes();

/// Pre-baked HTTP/1.1 `401 Unauthorized` HEAD wire frame for expired or skewed timestamp.
pub(crate) const WIRE_401_EXPIRED_HEAD: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 53\r\n\r\n"
)
.as_bytes();

/// Pre-baked HTTP/1.1 `401 Unauthorized` wire frame for replayed nonce.
pub(crate) const WIRE_401_REPLAY: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 50\r\n\r\n",
    "{\"error\":\"unauthorized\",\"reason\":\"replayed_nonce\"}"
)
.as_bytes();

/// Pre-baked HTTP/1.1 `401 Unauthorized` HEAD wire frame for replayed nonce.
pub(crate) const WIRE_401_REPLAY_HEAD: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 50\r\n\r\n"
)
.as_bytes();

/// Pre-baked HTTP/1.1 `401 Unauthorized` wire frame for missing covered or required component.
pub(crate) const WIRE_401_MISSING_COMPONENT: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 53\r\n\r\n",
    "{\"error\":\"unauthorized\",\"reason\":\"missing_component\"}"
)
.as_bytes();

/// Pre-baked HTTP/1.1 `401 Unauthorized` HEAD wire frame for missing covered or required component.
pub(crate) const WIRE_401_MISSING_COMPONENT_HEAD: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 53\r\n\r\n"
)
.as_bytes();

/// Pre-baked HTTP/1.1 `401 Unauthorized` wire frame for invalid cryptographic signature.
pub(crate) const WIRE_401_INVALID_SIGNATURE: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 53\r\n\r\n",
    "{\"error\":\"unauthorized\",\"reason\":\"invalid_signature\"}"
)
.as_bytes();

/// Pre-baked HTTP/1.1 `401 Unauthorized` HEAD wire frame for invalid cryptographic signature.
pub(crate) const WIRE_401_INVALID_SIGNATURE_HEAD: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "www-authenticate: Signature\r\n",
    "content-type: application/json\r\n",
    "cache-control: no-store\r\n",
    "content-length: 53\r\n\r\n"
)
.as_bytes();

/// Error display message for an empty key ID.
pub(crate) const ERR_EMPTY_KEY_ID: &str = "HTTP signature key ID must not be empty";

/// Error display message for an invalid key ID.
pub(crate) const ERR_INVALID_KEY_ID: &str =
    "HTTP signature key ID contains forbidden quote, backslash, or control characters";

/// Error display message for duplicate key IDs.
pub(crate) const ERR_DUPLICATE_KEY_ID: &str = "duplicate HTTP signature key ID in key ring";

/// Error display message for empty HMAC secret material.
pub(crate) const ERR_EMPTY_KEY_MATERIAL: &str = "HTTP signature key material must not be empty";

/// Error display message for malformed Ed25519 key material.
pub(crate) const ERR_INVALID_ED25519_KEY: &str =
    "Ed25519 public key and seed must each be exactly 32 bytes";

/// Error display message for an invalid RFC 8941 signature label.
pub(crate) const ERR_INVALID_LABEL: &str =
    "RFC 9421 signature label must be a valid RFC 8941 dictionary key";

/// Error display message for an invalid RFC 9421 component identifier.
pub(crate) const ERR_INVALID_COMPONENT: &str =
    "RFC 9421 component identifier must be a lowercase header name or supported derived component";

/// Error display message for an invalid path prefix.
pub(crate) const ERR_INVALID_PREFIX: &str =
    "path prefix must start with '/' and must not contain control characters";

/// Error display message for a response signing key that is missing or verify-only.
pub(crate) const ERR_INVALID_RESPONSE_SIGNING_KEY: &str =
    "response signing key ID must reference a signing-capable key in the key ring";

/// Error display message for repeated global plugin initialization.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-http-signatures has already been initialized";

/// Debug struct name for [`crate::HttpSignatureKey`].
pub(crate) const DEBUG_KEY_STRUCT_NAME: &str = "HttpSignatureKey";

/// Debug field name `key_id`.
pub(crate) const DEBUG_FIELD_KEY_ID: &str = "key_id";

/// Debug field name `algorithm`.
pub(crate) const DEBUG_FIELD_ALGORITHM: &str = "algorithm";

/// Debug field name `secret_or_public`.
pub(crate) const DEBUG_FIELD_SECRET: &str = "secret_or_public";

/// Debug field name `has_signing_seed`.
pub(crate) const DEBUG_FIELD_HAS_SEED: &str = "has_signing_seed";

/// Debug field name `expires_at`.
pub(crate) const DEBUG_FIELD_EXPIRES_AT: &str = "expires_at";
