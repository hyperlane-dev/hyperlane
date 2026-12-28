/// Standard W3C `Integrity-Policy` response header name (lowercase).
pub const HEADER_INTEGRITY_POLICY: &str = "integrity-policy";

/// Standard W3C `Integrity-Policy-Report-Only` response header name (lowercase).
pub const HEADER_INTEGRITY_POLICY_REPORT_ONLY: &str = "integrity-policy-report-only";

/// Default response header name stamped with computed SRI tokens.
pub const DEFAULT_RESPONSE_SRI_HEADER: &str = "x-content-sri";

/// Primary client-supplied SRI integrity header name (lowercase).
pub const HEADER_CLIENT_SRI_DIGEST: &str = "x-sri-digest";

/// Secondary Fetch/SRI client integrity header name (lowercase).
pub const HEADER_SEC_SRI_INTEGRITY: &str = "sec-sri-integrity";

/// Context attribute key storing the per-request [`SriSummary`].
pub const ATTR_SRI_SUMMARY: &str = "hyperlane.sri.summary";

/// Default maximum total entries across all 64 response digest cache shards.
pub const DEFAULT_SRI_CACHE_MAX_ENTRIES: usize = 4_096;

/// Default maximum body size in bytes eligible for SRI digest hashing (`4 MiB`).
pub const DEFAULT_SRI_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Internal context attribute key staging a deferred HTTP/1.1 rejection wire frame.
pub(crate) const ATTR_MAP_KEY_PENDING_WIRE: &str = "__hyperlane_sri_pending_wire";

/// Number of cache-line-isolated telemetry stripes.
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Number of cache-line-isolated response digest cache shards (power of two).
pub(crate) const DIGEST_CACHE_SHARDS: usize = 64;

/// Maximum `HashMap` capacity treated as compact for linear attribute scanning.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum total stack buffer capacity for one encoded SRI token (`sha512-` + 88 Base64 bytes).
pub(crate) const SRI_TOKEN_STACK_CAP: usize = 96;

/// SHA-256 raw digest length in bytes.
pub(crate) const SHA256_LEN: usize = 32;

/// SHA-384 raw digest length in bytes.
pub(crate) const SHA384_LEN: usize = 48;

/// SHA-512 raw digest length in bytes.
pub(crate) const SHA512_LEN: usize = 64;

/// Base64 length for SHA-256 (32 bytes -> 44 chars).
pub(crate) const SHA256_B64_LEN: usize = 44;

/// Base64 length for SHA-384 (48 bytes -> 64 chars).
pub(crate) const SHA384_B64_LEN: usize = 64;

/// Base64 length for SHA-512 (64 bytes -> 88 chars).
pub(crate) const SHA512_B64_LEN: usize = 88;

/// SRI algorithm prefix for SHA-256.
pub(crate) const PREFIX_SHA256: &str = "sha256-";

/// SRI algorithm prefix for SHA-384.
pub(crate) const PREFIX_SHA384: &str = "sha384-";

/// SRI algorithm prefix for SHA-512.
pub(crate) const PREFIX_SHA512: &str = "sha512-";

/// W3C Integrity-Policy `blocked-destinations` directive prefix.
pub(crate) const DIRECTIVE_BLOCKED_DESTINATIONS: &str = "blocked-destinations=(";

/// W3C Integrity-Policy `sources` inline directive fragment.
pub(crate) const DIRECTIVE_SOURCES_INLINE: &str = "sources=(inline)";

/// W3C Integrity-Policy `endpoints` directive prefix.
pub(crate) const DIRECTIVE_ENDPOINTS: &str = "endpoints=(";

/// W3C Integrity-Policy `script` destination token.
pub(crate) const DEST_TOKEN_SCRIPT: &str = "script";

/// W3C Integrity-Policy `style` destination token.
pub(crate) const DEST_TOKEN_STYLE: &str = "style";

/// Default reporting endpoint token for `report_only_rollout` preset.
pub(crate) const DEFAULT_REPORT_ENDPOINT: &str = "sri-reports";

/// Default CDN script extension `.js`.
pub(crate) const EXT_JS: &str = ".js";

/// Default CDN module script extension `.mjs`.
pub(crate) const EXT_MJS: &str = ".mjs";

/// Default CDN stylesheet extension `.css`.
pub(crate) const EXT_CSS: &str = ".css";

/// Directive separator inside `Integrity-Policy`.
pub(crate) const DIRECTIVE_SEP: &str = ", ";

/// Standard Base64 alphabet lookup table.
pub(crate) const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// ASCII space byte.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte.
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII forward slash byte.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII dot byte.
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII hyphen byte.
pub(crate) const BYTE_HYPHEN: u8 = b'-';

/// ASCII question mark byte (SRI option separator).
pub(crate) const BYTE_QUESTION: u8 = b'?';

/// ASCII equals byte (Base64 padding).
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII comma byte.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII closing parenthesis byte.
pub(crate) const BYTE_RPAREN: u8 = b')';

/// ASCII underscore byte.
pub(crate) const BYTE_UNDERSCORE: u8 = b'_';

/// ASCII plus byte.
pub(crate) const BYTE_PLUS: u8 = b'+';

/// Debug type label for [`SubresourceIntegrityEngine`].
pub(crate) const DEBUG_ENGINE_NAME: &str = "SubresourceIntegrityEngine";

/// Debug type label for [`SubresourceIntegrityPlugin`].
pub(crate) const DEBUG_PLUGIN_NAME: &str = "SubresourceIntegrityPlugin";

/// Debug field label for `config`.
pub(crate) const DEBUG_FIELD_CONFIG: &str = "config";

/// Debug field label for `engine`.
pub(crate) const DEBUG_FIELD_ENGINE: &str = "engine";

/// SWAR broadcast low-ones constant.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast high-bits constant.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// NEON shuffle table rearranging 12 input bytes into four big-endian 24-bit lanes.
#[cfg(target_arch = "aarch64")]
pub(crate) const SRI_B64_SHUFFLE_NEON: [u8; 16] =
    [2, 1, 0, 0, 5, 4, 3, 3, 8, 7, 6, 6, 11, 10, 9, 9];

/// SHA-256 initial hash state words (FIPS 180-4).
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
pub(crate) const SHA256_INIT_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 round constants grouped into 16 four-word SIMD blocks (FIPS 180-4).
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
pub(crate) const SHA256_K_BLOCKS: [[u32; 4]; 16] = [
    [0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5],
    [0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5],
    [0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3],
    [0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174],
    [0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc],
    [0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da],
    [0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7],
    [0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967],
    [0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13],
    [0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85],
    [0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3],
    [0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070],
    [0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5],
    [0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3],
    [0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208],
    [0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2],
];

/// Frozen HTTP/1.1 `400 Bad Request` wire response for malformed SRI headers.
pub(crate) const WIRE_400_FULL: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: 36\r\nconnection: keep-alive\r\n\r\nMalformed Subresource Integrity data";

/// Frozen HTTP/1.1 `400 Bad Request` `HEAD` wire response.
pub(crate) const WIRE_400_HEAD: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: 36\r\nconnection: keep-alive\r\n\r\n";

/// Frozen HTTP/1.1 `403 Forbidden` wire response for missing or weak SRI credentials.
pub(crate) const WIRE_403_FULL: &[u8] = b"HTTP/1.1 403 Forbidden\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: 38\r\nconnection: keep-alive\r\n\r\nSubresource Integrity policy violation";

/// Frozen HTTP/1.1 `403 Forbidden` `HEAD` wire response.
pub(crate) const WIRE_403_HEAD: &[u8] = b"HTTP/1.1 403 Forbidden\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: 38\r\nconnection: keep-alive\r\n\r\n";

/// Frozen HTTP/1.1 `422 Unprocessable Entity` wire response for SRI digest mismatches.
pub(crate) const WIRE_422_FULL: &[u8] = b"HTTP/1.1 422 Unprocessable Entity\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: 37\r\nconnection: keep-alive\r\n\r\nSubresource Integrity digest mismatch";

/// Frozen HTTP/1.1 `422 Unprocessable Entity` `HEAD` wire response.
pub(crate) const WIRE_422_HEAD: &[u8] = b"HTTP/1.1 422 Unprocessable Entity\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: 37\r\nconnection: keep-alive\r\n\r\n";

/// Error prefix for invalid path or extension rule patterns.
pub(crate) const ERR_INVALID_PATH_RULE: &str = "invalid SRI path rule: ";

/// Error prefix for invalid reporting endpoint identifiers.
pub(crate) const ERR_INVALID_ENDPOINT: &str = "invalid SRI reporting endpoint: ";

/// Error prefix for invalid pinned digest entries.
pub(crate) const ERR_INVALID_DIGEST_PIN: &str = "invalid SRI pinned digest: ";

/// Error prefix for invalid HTTP header names.
pub(crate) const ERR_INVALID_HEADER_NAME: &str = "invalid SRI header name: ";

/// Error message when digest cache capacity is configured as zero while stamping is enabled.
pub(crate) const ERR_INVALID_CACHE_CAPACITY: &str = "SRI cache capacity must be greater than zero";

/// Error message when `SubresourceIntegrityPlugin::try_init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-subresource-integrity is already initialized";
