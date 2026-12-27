/// Context attribute key storing the [`HttpDigestReport`](crate::HttpDigestReport) produced on request verification.
pub const ATTR_HTTP_DIGEST_REPORT: &str = "hyperlane.http_digest.report";

/// RFC 9530 `Content-Digest` HTTP header name (lowercase).
pub const HEADER_CONTENT_DIGEST: &str = "content-digest";

/// RFC 9530 `Repr-Digest` HTTP header name (lowercase).
pub const HEADER_REPR_DIGEST: &str = "repr-digest";

/// RFC 9530 `Want-Content-Digest` HTTP header name (lowercase).
pub const HEADER_WANT_CONTENT_DIGEST: &str = "want-content-digest";

/// RFC 9530 `Want-Repr-Digest` HTTP header name (lowercase).
pub const HEADER_WANT_REPR_DIGEST: &str = "want-repr-digest";

/// RFC 9530 algorithm token for SHA-256 (`sha-256`).
pub const ALG_SHA256: &str = "sha-256";

/// RFC 9530 algorithm token for SHA-512 (`sha-512`).
pub const ALG_SHA512: &str = "sha-512";

/// Standard Base64 encoded length in bytes of a 32-byte SHA-256 digest (`44`).
pub const SHA256_B64_LEN: usize = 44;

/// Standard Base64 encoded length in bytes of a 64-byte SHA-512 digest (`88`).
pub const SHA512_B64_LEN: usize = 88;

/// Raw digest byte length for SHA-256 (`32`).
pub const SHA256_RAW_LEN: usize = 32;

/// Raw digest byte length for SHA-512 (`64`).
pub const SHA512_RAW_LEN: usize = 64;

/// Default maximum request or response body size in bytes eligible for digest hashing (`16 MiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Maximum RFC 9530 `Want-*-Digest` preference weight (`10`).
pub const MAX_DIGEST_PREFERENCE: u8 = 10;

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Maximum number of dictionary members parsed from a single digest or preference header (`16`).
pub(crate) const MAX_DICTIONARY_MEMBERS: usize = 16;

/// Formatted prefix for an RFC 8941 `sha-256` byte-sequence dictionary member.
pub(crate) const MEMBER_SHA256_PREFIX: &str = "sha-256=:";

/// Formatted prefix for an RFC 8941 `sha-512` byte-sequence dictionary member.
pub(crate) const MEMBER_SHA512_PREFIX: &str = "sha-512=:";

/// Separator between multiple RFC 8941 dictionary members.
pub(crate) const MEMBER_SEPARATOR: &str = ", ";

/// Precomputed RFC 9530 Base64 SHA-256 digest of an empty (`0`-byte) payload.
pub(crate) const EMPTY_SHA256_B64: &str = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

/// Precomputed RFC 9530 Base64 SHA-512 digest of an empty (`0`-byte) payload.
pub(crate) const EMPTY_SHA512_B64: &str =
    "z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==";

/// Compact-map threshold below which linear scans beat SipHash lookups.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Body size threshold above which canonical verify pre-validates Base64 before hashing.
pub(crate) const LARGE_BODY_PRECHECK_THRESHOLD: usize = 4096;

/// Prebuilt frozen HTTP/1.1 `400 Bad Request` JSON wire response with `Want-Content-Digest` hint.
pub(crate) const FROZEN_400_WIRE: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: application/json; charset=utf-8\r\ncache-control: no-store\r\nwant-content-digest: sha-256=10, sha-512=5\r\nconnection: keep-alive\r\ncontent-length: 72\r\n\r\n{\"error\":\"invalid_digest\",\"error_description\":\"HTTP digest check failed\"}";

/// Prebuilt frozen HTTP/1.1 `400 Bad Request` `HEAD` wire response (headers only).
pub(crate) const FROZEN_400_WIRE_HEAD: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: application/json; charset=utf-8\r\ncache-control: no-store\r\nwant-content-digest: sha-256=10, sha-512=5\r\nconnection: keep-alive\r\ncontent-length: 72\r\n\r\n";

/// Prebuilt frozen HTTP/1.1 `401 Unauthorized` JSON wire response with `Want-Content-Digest` hint.
pub(crate) const FROZEN_401_WIRE: &[u8] = b"HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json; charset=utf-8\r\ncache-control: no-store\r\nwant-content-digest: sha-256=10, sha-512=5\r\nconnection: keep-alive\r\ncontent-length: 72\r\n\r\n{\"error\":\"invalid_digest\",\"error_description\":\"HTTP digest check failed\"}";

/// Prebuilt frozen HTTP/1.1 `401 Unauthorized` `HEAD` wire response (headers only).
pub(crate) const FROZEN_401_WIRE_HEAD: &[u8] = b"HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json; charset=utf-8\r\ncache-control: no-store\r\nwant-content-digest: sha-256=10, sha-512=5\r\nconnection: keep-alive\r\ncontent-length: 72\r\n\r\n";

/// Error JSON body for rejected digest requests.
pub(crate) const BODY_REJECT_JSON: &[u8] =
    br#"{"error":"invalid_digest","error_description":"HTTP digest check failed"}"#;

/// Canonical `Want-Content-Digest` hint header emitted on rejection responses.
pub(crate) const WANT_DIGEST_HINT_VALUE: &str = "sha-256=10, sha-512=5";

/// JSON content type for rejection fallback response population.
pub(crate) const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Cache-Control header value for rejection fallback response population.
pub(crate) const CACHE_CONTROL_NO_STORE: &str = "no-store";

/// Error display prefix for invalid route path or prefix configuration.
pub(crate) const ERR_INVALID_PATH: &str = "route path or prefix must start with '/': ";

/// Error display message when `min_body_bytes` exceeds `max_body_bytes`.
pub(crate) const ERR_INVALID_BODY_BOUNDS: &str = "min_body_bytes must not exceed max_body_bytes";

/// Error display message when `max_body_bytes` is zero.
pub(crate) const ERR_ZERO_MAX_BODY: &str = "max_body_bytes must be greater than zero";

/// Error display message for malformed RFC 8941 digest dictionary syntax.
pub(crate) const ERR_MALFORMED_DIGEST: &str = "malformed RFC 9530 HTTP digest field";

/// Error display message for double plugin initialization.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "HttpDigestPlugin has already been initialized";

/// Status label for verified digest.
pub(crate) const STATUS_VERIFIED: &str = "verified";

/// Status label for failed digest verification.
pub(crate) const STATUS_FAILED: &str = "failed";

/// Status label for missing required digest header.
pub(crate) const STATUS_MISSING: &str = "missing";

/// Status label for skipped request.
pub(crate) const STATUS_SKIPPED: &str = "skipped";

/// RFC 4648 standard Base64 alphabet (64 ASCII bytes).
pub(crate) const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// NEON byte-shuffle indices unpacking 12 raw digest bytes into 4 `[b1, b0, b2, b1]` 32-bit lanes.
#[cfg(target_arch = "aarch64")]
pub(crate) const DIGEST_B64_SHUFFLE_NEON: [u8; 16] =
    [1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10];

/// Exact byte length of a canonical single-member `sha-256=:<44-b64>:` header value (`9 + 44 + 1`).
pub(crate) const CANONICAL_SHA256_MEMBER_LEN: usize = 54;

/// Exact byte length of a canonical single-member `sha-512=:<88-b64>:` header value (`9 + 88 + 1`).
pub(crate) const CANONICAL_SHA512_MEMBER_LEN: usize = 98;

/// FIPS 180-4 SHA-256 initial hash state words for ARMv8 `sha2` hardware acceleration.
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

/// FIPS 180-4 SHA-256 round constants for ARMv8 `sha2` hardware acceleration.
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

/// RFC 4648 standard Base64 padding byte (`=`).
pub(crate) const BYTE_BASE64_PAD: u8 = b'=';

/// RFC 8941 structured-field key leading wildcard byte (`*`).
pub(crate) const BYTE_SF_KEY_STAR: u8 = b'*';

/// Preformatted `Context` attribute map key for [`ATTR_HTTP_DIGEST_REPORT`].
pub(crate) const ATTR_MAP_KEY_REPORT: &str = "External(\"hyperlane.http_digest.report\")";

/// Stack buffer capacity for formatting a full dual-algorithm digest header value (`154 <= 160`).
pub(crate) const DIGEST_HEADER_STACK_CAP: usize = 160;

/// Method bitmask bit for `GET`.
pub(crate) const METHOD_BIT_GET: u16 = 1 << 0;

/// Method bitmask bit for `HEAD`.
pub(crate) const METHOD_BIT_HEAD: u16 = 1 << 1;

/// Method bitmask bit for `POST`.
pub(crate) const METHOD_BIT_POST: u16 = 1 << 2;

/// Method bitmask bit for `PUT`.
pub(crate) const METHOD_BIT_PUT: u16 = 1 << 3;

/// Method bitmask bit for `DELETE`.
pub(crate) const METHOD_BIT_DELETE: u16 = 1 << 4;

/// Method bitmask bit for `PATCH`.
pub(crate) const METHOD_BIT_PATCH: u16 = 1 << 5;

/// Method bitmask bit for `OPTIONS`.
pub(crate) const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// Method bitmask bit for `CONNECT`.
pub(crate) const METHOD_BIT_CONNECT: u16 = 1 << 7;

/// Method bitmask bit for `TRACE`.
pub(crate) const METHOD_BIT_TRACE: u16 = 1 << 8;

/// Method bitmask bit for unknown extension methods.
pub(crate) const METHOD_BIT_OTHER: u16 = 1 << 9;

/// ASCII comma delimiter byte.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII semicolon parameter delimiter byte.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII equals delimiter byte.
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII colon byte sequence delimiter.
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII `+` Base64 byte.
pub(crate) const BYTE_PLUS: u8 = b'+';

/// ASCII `/` Base64 byte.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII uppercase `A` byte.
pub(crate) const BYTE_UPPER_A: u8 = b'A';

/// ASCII uppercase `Z` byte.
pub(crate) const BYTE_UPPER_Z: u8 = b'Z';

/// ASCII lowercase `a` byte.
pub(crate) const BYTE_LOWER_A: u8 = b'a';

/// ASCII lowercase `z` byte.
pub(crate) const BYTE_LOWER_Z: u8 = b'z';

/// ASCII digit `0` byte.
pub(crate) const BYTE_DIGIT_0: u8 = b'0';

/// ASCII digit `9` byte.
pub(crate) const BYTE_DIGIT_9: u8 = b'9';

/// SWAR broadcast of `0x01` across all 8 lanes.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast of `0x80` across all 8 lanes.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// 256-byte LUT marking valid standard Base64 characters (`A-Z`, `a-z`, `0-9`, `+`, `/`, `=`).
pub(crate) const BASE64_CHAR_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let byte: u8 = idx as u8;
        table[idx] = byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/' || byte == b'=';
        idx += 1;
    }
    table
};

/// 256-byte LUT marking valid RFC 8941 dictionary key tail bytes (`[a-z0-9_.*-]`).
pub(crate) const SF_KEY_CHAR_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let byte: u8 = idx as u8;
        table[idx] = byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || byte == b'_'
            || byte == b'-'
            || byte == b'.'
            || byte == b'*';
        idx += 1;
    }
    table
};
