/// Context attribute key storing the per-request [`crate::UrlNormalizeSummary`].
pub const URL_NORMALIZE_SUMMARY_ATTR: &str = "hyperlane_plugin_url_normalize_summary";

/// Optional diagnostic response header reporting URL normalization outcome.
pub const HEADER_X_URL_NORMALIZED: &str = "x-url-normalized";

/// Method bitmask flag for `GET`.
pub const METHOD_BIT_GET: u16 = 1 << 0;

/// Method bitmask flag for `HEAD`.
pub const METHOD_BIT_HEAD: u16 = 1 << 1;

/// Method bitmask flag for `POST`.
pub const METHOD_BIT_POST: u16 = 1 << 2;

/// Method bitmask flag for `PUT`.
pub const METHOD_BIT_PUT: u16 = 1 << 3;

/// Method bitmask flag for `PATCH`.
pub const METHOD_BIT_PATCH: u16 = 1 << 4;

/// Method bitmask flag for `DELETE`.
pub const METHOD_BIT_DELETE: u16 = 1 << 5;

/// Method bitmask flag for `OPTIONS`.
pub const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// Method bitmask flag for any non-standard HTTP method.
pub const METHOD_BIT_OTHER: u16 = 1 << 7;

/// Default safe method bitmask eligible for HTTP redirects (`GET | HEAD`).
pub const METHOD_MASK_SAFE_REDIRECT: u16 = METHOD_BIT_GET | METHOD_BIT_HEAD;

/// Method bitmask matching every HTTP method.
pub const METHOD_MASK_ALL: u16 = 0x00FF;

/// Diagnostic header value emitted when a request was rewritten in place.
pub const DIAG_REWRITTEN: &str = "rewritten";

/// Diagnostic header value emitted when a request was redirected.
pub const DIAG_REDIRECTED: &str = "redirected";

/// Diagnostic header value emitted when a non-canonical request was observed in audit-only mode.
pub const DIAG_AUDIT: &str = "audit";

/// Diagnostic header value emitted when a request was already canonical.
pub const DIAG_CANONICAL: &str = "canonical";

/// Diagnostic header value emitted when normalization was bypassed.
pub const DIAG_BYPASSED: &str = "bypassed";

/// Number of cache-line-aligned atomic telemetry stripes (`32` x `128B`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask mapping monotonic thread IDs into `0..TELEMETRY_STRIPES`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Maximum hash map capacity eligible for compact linear scan bypassing SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Stack buffer capacity for assembling HTTP/1.1 redirect wire frames without intermediate growth.
pub(crate) const REDIRECT_WIRE_STACK_CAP: usize = 1024;

/// Stack buffer capacity for sorting query parameter pairs without heap allocation.
pub(crate) const STACK_QUERY_SORT_CAP: usize = 16;

/// Maximum configured `Cache-Control` header value length in bytes.
pub(crate) const MAX_CACHE_CONTROL_LEN: usize = 256;

/// Preformatted `Context` attribute map key for [`URL_NORMALIZE_SUMMARY_ATTR`].
pub(crate) const ATTR_MAP_KEY_SUMMARY: &str =
    "External(\"hyperlane_plugin_url_normalize_summary\")";

/// Context attribute key stashing a deferred HTTP/1.1 wire frame between `try_handle_sync` and `handle`.
pub(crate) const ATTR_MAP_KEY_PENDING_WIRE: &str =
    "External(\"hyperlane_plugin_url_normalize_pending_wire\")";

/// Canonical root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Uppercase hexadecimal digits for RFC 3986 percent-encoding normalization.
pub(crate) const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII forward slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII backslash byte (`'\\'`).
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII dot byte (`'.'`).
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII percent byte (`'%'`).
pub(crate) const BYTE_PERCENT: u8 = b'%';

/// ASCII uppercase `'A'` byte.
#[cfg(target_arch = "aarch64")]
pub(crate) const BYTE_UPPER_A: u8 = b'A';

/// ASCII uppercase `'Z'` byte.
#[cfg(target_arch = "aarch64")]
pub(crate) const BYTE_UPPER_Z: u8 = b'Z';

/// Signed byte immediately before `'A'` for SSE2 range checks.
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_BEFORE_UPPER_A: i8 = (b'A' - 1) as i8;

/// Signed byte immediately after `'Z'` for SSE2 range checks.
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_AFTER_UPPER_Z: i8 = (b'Z' + 1) as i8;

/// ASCII `'?'` query delimiter.
pub(crate) const BYTE_QUESTION: u8 = b'?';

/// ASCII `'&'` query pair separator.
pub(crate) const BYTE_AMPERSAND: u8 = b'&';

/// ASCII `'='` query key/value separator.
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// SWAR broadcast constant with the lowest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant with the highest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast of `' '` (`0x20`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast of `0x7F` (`DEL`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// SWAR broadcast of `'\\'` (`0x5C`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_BACKSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

/// SWAR broadcast of `'%'` (`0x25`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_PERCENT: u64 = 0x2525_2525_2525_2525;

/// SWAR broadcast of `'.'` (`0x2E`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DOT: u64 = 0x2E2E_2E2E_2E2E_2E2E;

/// SWAR broadcast of `'/'` (`0x2F`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SLASH: u64 = 0x2F2F_2F2F_2F2F_2F2F;

/// 256-entry ASCII hex nibble decode table (`0..=15` valid, `0xFF` invalid).
pub(crate) const HEX_DECODE_LUT: [u8; 256] = {
    let mut table: [u8; 256] = [0xFFu8; 256];
    let mut c: usize = b'0' as usize;
    while c <= b'9' as usize {
        table[c] = (c - b'0' as usize) as u8;
        c += 1;
    }
    let mut c: usize = b'a' as usize;
    while c <= b'f' as usize {
        table[c] = (c - b'a' as usize + 10) as u8;
        c += 1;
    }
    let mut c: usize = b'A' as usize;
    while c <= b'F' as usize {
        table[c] = (c - b'A' as usize + 10) as u8;
        c += 1;
    }
    table
};

/// 256-entry lookup table marking RFC 3986 unreserved bytes (`A-Za-z0-9-._~`).
pub(crate) const RFC3986_UNRESERVED_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        table[i] = b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_' || b == b'~';
        i += 1;
    }
    table
};

/// HTTP/1.1 `301 Moved Permanently` status line.
pub(crate) const STATUS_LINE_301: &str = "HTTP/1.1 301 Moved Permanently\r\n";

/// HTTP/1.1 `302 Found` status line.
pub(crate) const STATUS_LINE_302: &str = "HTTP/1.1 302 Found\r\n";

/// HTTP/1.1 `307 Temporary Redirect` status line.
pub(crate) const STATUS_LINE_307: &str = "HTTP/1.1 307 Temporary Redirect\r\n";

/// HTTP/1.1 `308 Permanent Redirect` status line.
pub(crate) const STATUS_LINE_308: &str = "HTTP/1.1 308 Permanent Redirect\r\n";

/// HTTP/1.1 `Location` header prefix.
pub(crate) const WIRE_LOCATION_PREFIX: &str = "location: ";

/// HTTP/1.1 `Cache-Control` header prefix.
pub(crate) const WIRE_CACHE_CONTROL_PREFIX: &str = "cache-control: ";

/// HTTP/1.1 `X-Url-Normalized` header prefix for redirect wire frames.
pub(crate) const WIRE_DIAG_HEADER_LINE: &str = "x-url-normalized: redirected\r\n";

/// HTTP/1.1 CRLF line ending.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// HTTP/1.1 zero-body redirect tail.
pub(crate) const WIRE_REDIRECT_TAIL: &str = "content-length: 0\r\nconnection: keep-alive\r\n\r\n";

/// JSON response body emitted on `400 Bad Request` unsafe or malformed URL rejections.
pub(crate) const REJECT_400_BODY: &[u8] =
    b"{\"error\":\"bad_request\",\"message\":\"malformed or unsafe request URL\"}";

/// Content-Type for `400 Bad Request` JSON responses.
pub(crate) const REJECT_400_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Preformatted HTTP/1.1 `400 Bad Request` header block (`69`-byte body).
pub(crate) const WIRE_400_HEAD: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: application/json; charset=utf-8\r\ncontent-length: 69\r\nconnection: keep-alive\r\n\r\n";

/// Error prefix for invalid excluded path or prefix configuration entries.
pub(crate) const ERR_INVALID_PATH: &str = "invalid url-normalize path: ";

/// Error prefix for invalid `Cache-Control` header values.
pub(crate) const ERR_INVALID_CACHE_CONTROL: &str = "invalid url-normalize cache-control: ";

/// Error message when [`crate::UrlNormalizePlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-url-normalize is already initialized";

/// Debug struct name for [`crate::UrlNormalizeEngine`].
pub(crate) const ENGINE_DEBUG_NAME: &str = "UrlNormalizeEngine";

/// Debug field label for enabled state.
pub(crate) const ENGINE_DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field label for action mode.
pub(crate) const ENGINE_DEBUG_FIELD_ACTION: &str = "action";

/// Debug field label for exclusion count.
pub(crate) const ENGINE_DEBUG_FIELD_EXCLUSIONS: &str = "exclusions";
