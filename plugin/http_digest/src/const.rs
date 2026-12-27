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

/// Prebuilt frozen HTTP/1.1 `400 Bad Request` JSON wire response with `Want-Content-Digest` hint.
pub(crate) const FROZEN_400_WIRE: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: application/json; charset=utf-8\r\ncache-control: no-store\r\nwant-content-digest: sha-256=10, sha-512=5\r\nconnection: keep-alive\r\ncontent-length: 72\r\n\r\n{\"error\":\"invalid_digest\",\"error_description\":\"HTTP digest check failed\"}";

/// Prebuilt frozen HTTP/1.1 `401 Unauthorized` JSON wire response with `Want-Content-Digest` hint.
pub(crate) const FROZEN_401_WIRE: &[u8] = b"HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json; charset=utf-8\r\ncache-control: no-store\r\nwant-content-digest: sha-256=10, sha-512=5\r\nconnection: keep-alive\r\ncontent-length: 72\r\n\r\n{\"error\":\"invalid_digest\",\"error_description\":\"HTTP digest check failed\"}";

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
