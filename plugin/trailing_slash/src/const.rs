/// RFC 8288 `Link` HTTP response header name (lowercase).
pub const HEADER_LINK: &str = "link";

/// Canonical path diagnostic response header name (lowercase).
pub const HEADER_X_CANONICAL_PATH: &str = "x-canonical-path";

/// Context attribute key storing the matched [`TrailingSlashDecision`](crate::TrailingSlashDecision).
pub const ATTR_TRAILING_SLASH_DECISION: &str = "hyperlane.trailing_slash.decision";

/// Default `Cache-Control` header applied to SEO permanent redirect presets (`public, max-age=86400`).
pub const DEFAULT_REDIRECT_CACHE_CONTROL: &str = "public, max-age=86400";

/// Method scope bit for HTTP `GET`.
pub const METHOD_BIT_GET: u16 = 1 << 0;

/// Method scope bit for HTTP `HEAD`.
pub const METHOD_BIT_HEAD: u16 = 1 << 1;

/// Method scope bit for HTTP `POST`.
pub const METHOD_BIT_POST: u16 = 1 << 2;

/// Method scope bit for HTTP `PUT`.
pub const METHOD_BIT_PUT: u16 = 1 << 3;

/// Method scope bit for HTTP `PATCH`.
pub const METHOD_BIT_PATCH: u16 = 1 << 4;

/// Method scope bit for HTTP `DELETE`.
pub const METHOD_BIT_DELETE: u16 = 1 << 5;

/// Method scope bit for HTTP `OPTIONS`.
pub const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// Method scope bit for any other HTTP method.
pub const METHOD_BIT_OTHER: u16 = 1 << 7;

/// Default safe method bitmask (`GET` + `HEAD`) avoiding silent `POST` body drops on `301`/`302`.
pub const METHOD_MASK_SAFE_REDIRECT: u16 = METHOD_BIT_GET + METHOD_BIT_HEAD;

/// Method bitmask covering all standard HTTP methods for method-preserving `308`/`307` redirects.
pub const METHOD_MASK_ALL_STANDARD: u16 = METHOD_BIT_GET
    + METHOD_BIT_HEAD
    + METHOD_BIT_POST
    + METHOD_BIT_PUT
    + METHOD_BIT_PATCH
    + METHOD_BIT_DELETE;

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask mapping a monotonic thread counter into `0..TELEMETRY_STRIPES`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Preformatted `Context` attributes map key for [`ATTR_TRAILING_SLASH_DECISION`].
pub(crate) const ATTR_MAP_KEY_DECISION: &str = "External(\"hyperlane.trailing_slash.decision\")";

/// Preformatted `Context` attributes map key staging a deferred HTTP/1.1 redirect or `400` wire frame.
pub(crate) const ATTR_MAP_KEY_PENDING_WIRE: &str =
    "External(\"hyperlane.trailing_slash.pending_wire\")";

/// Root path constant (`"/"`).
pub(crate) const ROOT_PATH: &str = "/";

/// Stack buffer capacity in bytes for zero-allocation HTTP/1.1 redirect wire serialization (`1024`).
pub(crate) const REDIRECT_WIRE_STACK_CAP: usize = 1024;

/// Maximum permitted file extension length after the final `.` in a segment (`16`).
pub(crate) const MAX_FILE_EXTENSION_LEN: usize = 16;

/// Maximum permitted canonical origin length (`256`).
pub(crate) const MAX_CANONICAL_ORIGIN_LEN: usize = 256;

/// Maximum permitted `Cache-Control` header length (`256`).
pub(crate) const MAX_CACHE_CONTROL_LEN: usize = 256;

/// HTTP scheme prefix for canonical origin validation (`"http://"`).
pub(crate) const SCHEME_HTTP_PREFIX: &str = "http://";

/// HTTPS scheme prefix for canonical origin validation (`"https://"`).
pub(crate) const SCHEME_HTTPS_PREFIX: &str = "https://";

/// RFC 8288 canonical link header suffix (`>; rel="canonical"`).
pub(crate) const CANONICAL_LINK_SUFFIX: &str = ">; rel=\"canonical\"";

/// HTTP/1.1 `301` reason phrase.
pub(crate) const REASON_301: &str = "Moved Permanently";

/// HTTP/1.1 `302` reason phrase.
pub(crate) const REASON_302: &str = "Found";

/// HTTP/1.1 `307` reason phrase.
pub(crate) const REASON_307: &str = "Temporary Redirect";

/// HTTP/1.1 `308` reason phrase.
pub(crate) const REASON_308: &str = "Permanent Redirect";

/// HTTP/1.1 `301 Moved Permanently` status line.
pub(crate) const WIRE_STATUS_301: &str = "HTTP/1.1 301 Moved Permanently\r\n";

/// HTTP/1.1 `302 Found` status line.
pub(crate) const WIRE_STATUS_302: &str = "HTTP/1.1 302 Found\r\n";

/// HTTP/1.1 `307 Temporary Redirect` status line.
pub(crate) const WIRE_STATUS_307: &str = "HTTP/1.1 307 Temporary Redirect\r\n";

/// HTTP/1.1 `308 Permanent Redirect` status line.
pub(crate) const WIRE_STATUS_308: &str = "HTTP/1.1 308 Permanent Redirect\r\n";

/// HTTP/1.1 `location: ` wire header prefix.
pub(crate) const WIRE_LOCATION_PREFIX: &str = "location: ";

/// HTTP/1.1 `cache-control: ` wire header prefix.
pub(crate) const WIRE_CACHE_CONTROL_PREFIX: &str = "cache-control: ";

/// HTTP/1.1 `link: <` wire header prefix.
pub(crate) const WIRE_LINK_OPEN_PREFIX: &str = "link: <";

/// HTTP/1.1 `x-canonical-path: ` wire header prefix.
pub(crate) const WIRE_CANONICAL_PATH_PREFIX: &str = "x-canonical-path: ";

/// Capacity threshold below which attribute/header maps scan linearly without SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Stack scratch capacity in bytes for zero-allocation canonical `Link` header formatting.
pub(crate) const LINK_HEADER_STACK_CAP: usize = 512;

/// HTTP/1.1 zero-body keep-alive redirect wire tail.
pub(crate) const WIRE_REDIRECT_TAIL: &str = "content-length: 0\r\nconnection: keep-alive\r\n\r\n";

/// HTTP/1.1 CRLF line terminator.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// Frozen HTTP/1.1 `400 Bad Request` JSON response body for unsafe path rejections.
pub(crate) const REJECT_400_BODY: &[u8] = br#"{"error":"unsafe_request_path","status":400}"#;

/// Frozen `Content-Type` header emitted on `400 Bad Request` rejections.
pub(crate) const REJECT_400_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Frozen HTTP/1.1 `400 Bad Request` header block matching [`REJECT_400_BODY`] (44 bytes).
pub(crate) const WIRE_400_HEAD: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: application/json; charset=utf-8\r\ncontent-length: 44\r\nconnection: keep-alive\r\n\r\n";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = 0x09;

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII forward slash byte `'/'`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII backslash byte `'\\'`.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII dot byte `'.'`.
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII question mark byte `'?'`.
pub(crate) const BYTE_QUESTION: u8 = b'?';

/// ASCII ampersand byte `'&'`.
pub(crate) const BYTE_AMPERSAND: u8 = b'&';

/// ASCII equals byte `'='`.
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII `<` byte for RFC 8288 link formatting.
pub(crate) const BYTE_LT: u8 = b'<';

/// SWAR broadcast of `0x01` per lane for 8-byte parallel scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast of `0x80` per lane for 8-byte parallel scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast of `0x20` per lane for `< 0x20` control-byte detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast of `0x7F` per lane for DEL detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// SWAR broadcast of `b'\\'` (`0x5C`) per lane for backslash detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_BACKSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

/// Error display prefix for invalid path patterns.
pub(crate) const ERR_INVALID_PATH: &str = "trailing-slash rule path must start with '/': ";

/// Error display prefix for invalid `Cache-Control` values.
pub(crate) const ERR_INVALID_CACHE_CONTROL: &str =
    "invalid trailing-slash Cache-Control header value: ";

/// Error display prefix for invalid canonical origin URLs.
pub(crate) const ERR_INVALID_CANONICAL_ORIGIN: &str =
    "invalid trailing-slash canonical origin (expected http:// or https:// without path): ";

/// Error display prefix for duplicate path rules.
pub(crate) const ERR_DUPLICATE_RULE: &str = "duplicate trailing-slash path rule: ";

/// Error display message for repeated global plugin initialization.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-trailing-slash is already initialized";
