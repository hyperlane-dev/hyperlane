/// HTTP `X-Content-Type-Options` response header name (lowercase).
pub const HEADER_X_CONTENT_TYPE_OPTIONS: &str = "x-content-type-options";

/// RFC 5789 / Linked Data `Accept-Post` HTTP response header name (lowercase).
pub const HEADER_ACCEPT_POST: &str = "accept-post";

/// RFC 5789 `Accept-Patch` HTTP response header name (lowercase).
pub const HEADER_ACCEPT_PATCH: &str = "accept-patch";

/// Standard `X-Content-Type-Options` directive disabling browser MIME sniffing (`nosniff`).
pub const VALUE_NOSNIFF: &str = "nosniff";

/// Context attribute key storing the matched [`ContentTypeGuardDecision`](crate::ContentTypeGuardDecision).
pub const ATTR_CONTENT_TYPE_GUARD_DECISION: &str = "hyperlane.content_type_guard.decision";

/// Canonical JSON media type (`application/json`).
pub const MIME_APPLICATION_JSON: &str = "application/json";

/// Canonical HTML form URL-encoded media type (`application/x-www-form-urlencoded`).
pub const MIME_FORM_URLENCODED: &str = "application/x-www-form-urlencoded";

/// Canonical multipart form-data media type (`multipart/form-data`).
pub const MIME_MULTIPART_FORM_DATA: &str = "multipart/form-data";

/// Canonical plain text media type (`text/plain`).
pub const MIME_TEXT_PLAIN: &str = "text/plain";

/// Canonical UTF-8 charset token (`utf-8`).
pub const CHARSET_UTF8: &str = "utf-8";

/// Maximum accepted `Content-Type` header byte length processed on the zero-allocation stack path (`256`).
pub const MAX_CONTENT_TYPE_HEADER_LEN: usize = 256;

/// Method scope bit for HTTP `POST`.
pub const METHOD_BIT_POST: u16 = 1 << 0;

/// Method scope bit for HTTP `PUT`.
pub const METHOD_BIT_PUT: u16 = 1 << 1;

/// Method scope bit for HTTP `PATCH`.
pub const METHOD_BIT_PATCH: u16 = 1 << 2;

/// Method scope bit for HTTP `DELETE`.
pub const METHOD_BIT_DELETE: u16 = 1 << 3;

/// Method scope bit for HTTP `GET`.
pub const METHOD_BIT_GET: u16 = 1 << 4;

/// Method scope bit for HTTP `HEAD`.
pub const METHOD_BIT_HEAD: u16 = 1 << 5;

/// Method scope bit for HTTP `OPTIONS`.
pub const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// Method scope bit for any other HTTP method.
pub const METHOD_BIT_OTHER: u16 = 1 << 7;

/// Default method bitmask covering body-bearing methods (`POST`, `PUT`, `PATCH`).
pub const METHOD_MASK_BODY_BEARING: u16 = METHOD_BIT_POST + METHOD_BIT_PUT + METHOD_BIT_PATCH;

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Maximum bucket capacity for capacity-bounded linear scan avoiding SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Bit flag indicating `x-content-type-options` was visited in single-pass response mutation.
pub(crate) const RESP_BIT_NOSNIFF: u8 = 1 << 0;

/// Bit flag indicating `content-type` was visited in single-pass response mutation.
pub(crate) const RESP_BIT_CONTENT_TYPE: u8 = 1 << 1;

/// Bit flag indicating `accept-post` was visited in single-pass response mutation.
pub(crate) const RESP_BIT_ACCEPT_POST: u8 = 1 << 2;

/// Bit flag indicating `accept-patch` was visited in single-pass response mutation.
pub(crate) const RESP_BIT_ACCEPT_PATCH: u8 = 1 << 3;

/// Bitmask mapping a monotonic thread counter into `0..TELEMETRY_STRIPES`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Preformatted `Context` attributes map key for [`ATTR_CONTENT_TYPE_GUARD_DECISION`].
pub(crate) const ATTR_MAP_KEY_DECISION: &str =
    "External(\"hyperlane.content_type_guard.decision\")";

/// Preformatted `Context` attributes map key staging a deferred HTTP/1.x `415` wire buffer.
pub(crate) const ATTR_MAP_KEY_PENDING_415: &str =
    "External(\"hyperlane.content_type_guard.pending_415\")";

/// Root path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// Wildcard subtype token (`*`).
pub(crate) const WILDCARD_SUBTYPE: &str = "*";

/// Lowercase RFC 9110 `charset` parameter name.
pub(crate) const PARAM_CHARSET: &[u8] = b"charset";

/// Lowercase RFC 2046 `boundary` parameter name.
pub(crate) const PARAM_BOUNDARY: &[u8] = b"boundary";

/// Header list comma separator (`", "`).
pub(crate) const HEADER_LIST_SEP: &str = ", ";

/// Frozen HTTP/1.1 `415 Unsupported Media Type` JSON response body.
pub(crate) const REJECT_415_BODY: &[u8] = br#"{"error":"unsupported_media_type","status":415}"#;

/// Frozen `Content-Type` value emitted on `415 Unsupported Media Type` responses.
pub(crate) const REJECT_415_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// HTTP/1.1 `415` status line prefix.
pub(crate) const WIRE_415_STATUS_LINE: &str = "HTTP/1.1 415 Unsupported Media Type\r\n";

/// HTTP/1.1 `content-type` wire prefix.
pub(crate) const WIRE_CONTENT_TYPE_LINE: &str = "content-type: application/json; charset=utf-8\r\n";

/// HTTP/1.1 `x-content-type-options: nosniff` wire line.
pub(crate) const WIRE_NOSNIFF_LINE: &str = "x-content-type-options: nosniff\r\n";

/// HTTP/1.1 `accept-post: ` wire prefix.
pub(crate) const WIRE_ACCEPT_POST_PREFIX: &str = "accept-post: ";

/// HTTP/1.1 `accept-patch: ` wire prefix.
pub(crate) const WIRE_ACCEPT_PATCH_PREFIX: &str = "accept-patch: ";

/// HTTP/1.1 `content-length: 47` and keep-alive wire suffix matching [`REJECT_415_BODY`].
pub(crate) const WIRE_415_TAIL_HEADERS: &str =
    "content-length: 47\r\nconnection: keep-alive\r\n\r\n";

/// HTTP/1.1 CRLF terminator.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = 0x09;

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII forward slash byte `/`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII semicolon byte `;`.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII equals byte `=`.
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII double quote byte `"`.
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII backslash byte `\`.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII zero digit byte `'0'`.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII case-folding bit (`0x20`).
pub(crate) const BYTE_CASE_BIT: u8 = 0x20;

/// Packed 4-byte ASCII case-folding mask (`0x2020_2020`).
pub(crate) const CASE_FOLD_U32: u32 = 0x2020_2020;

/// Packed 8-byte ASCII case-folding mask (`0x2020_2020_2020_2020`).
pub(crate) const CASE_FOLD_U64: u64 = 0x2020_2020_2020_2020;

/// Packed little-endian lowercase `"char"` prefix of `"charset"` (`b"char"`).
pub(crate) const PACKED_CHARSET_HEAD: u32 = u32::from_le_bytes(*b"char");

/// Packed little-endian lowercase `"rset"` suffix of `"charset"` (`b"rset"`).
pub(crate) const PACKED_CHARSET_TAIL: u32 = u32::from_le_bytes(*b"rset");

/// Packed little-endian lowercase `"boundary"` parameter name (`b"boundary"`).
pub(crate) const PACKED_BOUNDARY_U64: u64 = u64::from_le_bytes(*b"boundary");

/// NEON high-nibble bit selector table mapping `0..8` to `1 << h` and `8..16` to `0`.
#[cfg(target_arch = "aarch64")]
pub(crate) const TCHAR_NIBBLE_HI: [u8; 16] = [
    1 << 0,
    1 << 1,
    1 << 2,
    1 << 3,
    1 << 4,
    1 << 5,
    1 << 6,
    1 << 7,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
];

/// NEON low-nibble bitmask table derived at compile time from [`TCHAR_LUT`] for exact 16-byte validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const TCHAR_NIBBLE_LO: [u8; 16] = {
    let mut lut: [u8; 16] = [0u8; 16];
    let mut b: usize = 0;
    while b < 128 {
        if TCHAR_LUT[b] != 0 {
            lut[b & 0x0F] |= 1u8 << (b >> 4);
        }
        b += 1;
    }
    lut
};

/// 256-entry RFC 9110 `tchar` lookup table (`1` = valid token character, `0` = invalid).
pub(crate) const TCHAR_LUT: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x00..0x0F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x10..0x1F
    0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, // 0x20..0x2F: ! # $ % & ' * + - .
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, // 0x30..0x3F: 0-9
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 0x40..0x4F: A-O
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, // 0x50..0x5F: P-Z ^ _
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 0x60..0x6F: ` a-o
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 0, // 0x70..0x7F: p-z | ~
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x80..0x8F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x90..0x9F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xA0..0xAF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xB0..0xBF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xC0..0xCF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xD0..0xDF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xE0..0xEF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xF0..0xFF
];

/// Error display prefix for invalid path patterns.
pub(crate) const ERR_INVALID_PATH: &str = "content-type-guard rule path must start with '/': ";

/// Error display prefix for invalid media-type rules.
pub(crate) const ERR_INVALID_MEDIA_TYPE: &str = "invalid RFC 9110 media-type pattern: ";

/// Error display prefix for invalid required charset tokens.
pub(crate) const ERR_INVALID_CHARSET: &str = "invalid RFC 9110 charset token: ";

/// Spaced charset parameter suffix for canonical fast-match strings.
pub(crate) const CHARSET_SUFFIX_SPACED: &str = "; charset=";

/// Compact charset parameter suffix for fast-match strings without OWS.
pub(crate) const CHARSET_SUFFIX_COMPACT: &str = ";charset=";

/// Error display prefix for invalid default response `Content-Type` values.
pub(crate) const ERR_INVALID_DEFAULT_RESPONSE_CT: &str =
    "invalid default response Content-Type value: ";

/// Error display prefix for duplicate path rules.
pub(crate) const ERR_DUPLICATE_RULE: &str = "duplicate content-type-guard path rule: ";

/// Error display message for repeated global plugin initialization.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-content-type-guard is already initialized";
