/// Context attribute key storing [`ResponseDigestSummary`].
pub const RESPONSE_DIGEST_ATTR: &str = "hyperlane_response_digest_summary";

/// Lowercase RFC 9530 `Repr-Digest` response header name.
pub const HEADER_REPR_DIGEST: &str = "repr-digest";

/// Lowercase RFC 9530 `Content-Digest` response header name.
pub const HEADER_CONTENT_DIGEST: &str = "content-digest";

/// Lowercase RFC 9530 `Want-Repr-Digest` request header name.
pub const HEADER_WANT_REPR_DIGEST: &str = "want-repr-digest";

/// Lowercase RFC 9530 `Want-Content-Digest` request header name.
pub const HEADER_WANT_CONTENT_DIGEST: &str = "want-content-digest";

/// Optional diagnostic response header reporting which digest rule matched.
pub const HEADER_X_RESPONSE_DIGEST_RULE: &str = "x-response-digest-rule";

/// Default minimum response body size in bytes eligible for digest computation.
pub const DEFAULT_MIN_BODY_BYTES: usize = 1;

/// Default maximum response body size in bytes eligible for digest computation (`16 MiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default HTTP status codes eligible for response digest stamping (`200`, `201`, `203`, `206`).
pub const DEFAULT_ELIGIBLE_STATUS_CODES: &[u16] = &[200, 201, 203, 206];

/// Diagnostic rule label emitted when the default policy applies.
pub const DEFAULT_RULE_LABEL: &str = "default";

/// Diagnostic rule label emitted when the request was bypassed.
pub const RULE_LABEL_BYPASSED: &str = "bypassed";

/// Diagnostic rule label emitted when `monitor_only` suppressed response header mutation.
pub const RULE_LABEL_MONITOR_ONLY: &str = "monitor-only";

/// Number of cache-line-aligned atomic telemetry stripes eliminating false sharing.
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Small-map linear scan capacity threshold avoiding SipHash on compact header and attribute maps.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum exact-path entries kept in a flat linear array before switching to `XxHash3_64`.
pub(crate) const EXACT_SMALL_LIMIT: usize = 8;

/// Inclusive minimum valid HTTP status code.
pub(crate) const STATUS_MIN: u16 = 100;

/// Inclusive maximum valid HTTP status code.
pub(crate) const STATUS_MAX: u16 = 599;

/// Exact padded standard Base64 byte length of a 32-byte SHA-256 digest.
pub(crate) const SHA256_B64_LEN: usize = 44;

/// Exact padded standard Base64 byte length of a 64-byte SHA-512 digest.
pub(crate) const SHA512_B64_LEN: usize = 88;

/// Stack buffer capacity for a formatted RFC 9530 header value (`sha-256=:<44>:, sha-512=:<88>:` = 153 bytes).
pub(crate) const DIGEST_HEADER_STACK_CAP: usize = 192;

/// Maximum RFC 9530 preference priority weight (`0..=10`).
pub(crate) const PREF_MAX_WEIGHT: u8 = 10;

/// Maximum allowed rule label length in bytes.
pub(crate) const MAX_RULE_NAME_LEN: usize = 128;

/// Internal `Context::attributes` map key for [`RESPONSE_DIGEST_ATTR`].
pub(crate) const ATTR_MAP_KEY_SUMMARY: &str = "External(\"hyperlane_response_digest_summary\")";

/// RFC 9530 structured-field algorithm token for SHA-256.
pub(crate) const ALG_TOKEN_SHA256: &[u8] = b"sha-256";

/// RFC 9530 structured-field algorithm token for SHA-512.
pub(crate) const ALG_TOKEN_SHA512: &[u8] = b"sha-512";

/// Structured-field prefix for a SHA-256 byte sequence member.
pub(crate) const PREFIX_SHA256: &[u8] = b"sha-256=:";

/// Structured-field prefix for a SHA-512 byte sequence member.
pub(crate) const PREFIX_SHA512: &[u8] = b"sha-512=:";

/// Comma-space separator between dictionary members.
pub(crate) const DIGEST_MEMBER_SEP: &[u8] = b", ";

/// ASCII byte for `':'`.
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII byte for `','`.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII byte for `'='`.
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII byte for `';'`.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII byte for `'/'`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII byte for `' '`.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII byte for `'\t'`.
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII byte for `'='` Base64 padding.
pub(crate) const BYTE_BASE64_PAD: u8 = b'=';

/// Root URL path string.
pub(crate) const ROOT_PATH: &str = "/";

/// Standard RFC 4648 Base64 encoding alphabet.
pub(crate) const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// SWAR broadcast constant with `0x01` in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant with `0x80` in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// NEON `vqtbl1q_u8` shuffle mask unpacking four 3-byte triplets into four 32-bit lanes.
#[cfg(target_arch = "aarch64")]
pub(crate) const DIGEST_B64_SHUFFLE_NEON: [u8; 16] =
    [1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10];

/// FIPS 180-4 SHA-256 initial hash values.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
pub(crate) const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// FIPS 180-4 SHA-256 64 round constants.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
pub(crate) const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Error label for `ResponseDigestError::AlreadyInitialized`.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "response-digest plugin is already initialized";

/// Debug struct label for [`ResponseDigestEngine`].
pub(crate) const DEBUG_ENGINE_NAME: &str = "ResponseDigestEngine";

/// Debug field label for `enabled`.
pub(crate) const DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field label for `emit_rule_header`.
pub(crate) const DEBUG_FIELD_EMIT_RULE_HEADER: &str = "emit_rule_header";

/// Debug field label for `exact_rules`.
pub(crate) const DEBUG_FIELD_EXACT_RULES: &str = "exact_rules";

/// Debug field label for `prefix_rules`.
pub(crate) const DEBUG_FIELD_PREFIX_RULES: &str = "prefix_rules";
