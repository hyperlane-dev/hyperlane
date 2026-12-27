/// RFC 9745 `Deprecation` HTTP response header name (lowercase).
pub const HEADER_DEPRECATION: &str = "deprecation";

/// RFC 8594 `Sunset` HTTP response header name (lowercase).
pub const HEADER_SUNSET: &str = "sunset";

/// RFC 8288 `Link` HTTP response header name (lowercase).
pub const HEADER_LINK: &str = "link";

/// Context attribute key storing the matched lifecycle rule metadata.
pub const ATTR_DEPRECATION_MATCH: &str = "hyperlane.deprecation.match";

/// Context attribute key storing dynamic per-request deprecation/sunset overrides.
pub const ATTR_DEPRECATION_DYNAMIC: &str = "hyperlane.deprecation.dynamic";

/// HTTP method bitmask flag matching `GET`.
pub const METHOD_BIT_GET: u16 = 1 << 0;

/// HTTP method bitmask flag matching `HEAD`.
pub const METHOD_BIT_HEAD: u16 = 1 << 1;

/// HTTP method bitmask flag matching `POST`.
pub const METHOD_BIT_POST: u16 = 1 << 2;

/// HTTP method bitmask flag matching `PUT`.
pub const METHOD_BIT_PUT: u16 = 1 << 3;

/// HTTP method bitmask flag matching `DELETE`.
pub const METHOD_BIT_DELETE: u16 = 1 << 4;

/// HTTP method bitmask flag matching `PATCH`.
pub const METHOD_BIT_PATCH: u16 = 1 << 5;

/// HTTP method bitmask flag matching `OPTIONS`.
pub const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// HTTP method bitmask flag matching `CONNECT`, `TRACE`, or extension methods.
pub const METHOD_BIT_OTHER: u16 = 1 << 7;

/// HTTP method bitmask matching all HTTP methods.
pub const METHOD_MASK_ALL: u16 = 0x00FF;

/// Minimum RFC 9651 / IMF-fixdate supported Unix timestamp (`0001-01-01T00:00:00Z`).
pub const MIN_UNIX_TIMESTAMP: i64 = -62_135_596_800;

/// Maximum RFC 9651 / IMF-fixdate supported Unix timestamp (`9999-12-31T23:59:59Z`).
pub const MAX_UNIX_TIMESTAMP: i64 = 253_402_300_799;

/// Default `Content-Type` header emitted on `410 Gone` sunset enforcement responses.
pub const DEFAULT_GONE_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default response body emitted on `410 Gone` sunset enforcement responses.
pub const DEFAULT_GONE_BODY: &str = r#"{"error":"gone","message":"This API endpoint has reached its sunset date and is no longer available"}"#;

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Maximum exact-path bucket count stored in a flat linear array before falling back to `HashMapXxHash3_64`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 8;

/// Small-map linear scan capacity threshold avoiding SipHash probing on compact header and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Bitmask mapping a monotonic thread counter into `0..TELEMETRY_STRIPES`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Exact byte length of an RFC 9110 IMF-fixdate HTTP-date string (`Sun, 06 Nov 1994 08:49:37 GMT`).
pub(crate) const IMF_DATE_LEN: usize = 29;

/// Stack buffer capacity in bytes for formatting an RFC 9745 `@<unix_ts>` structured date.
pub(crate) const DEP_DATE_STACK_CAP: usize = 24;

/// Stack buffer capacity in bytes for formatting a decimal `usize` Content-Length value.
pub(crate) const USIZE_STACK_CAP: usize = 20;

/// Preformatted `Context` attributes map key for [`ATTR_DEPRECATION_MATCH`].
pub(crate) const ATTR_MAP_KEY_MATCH: &str = "External(\"hyperlane.deprecation.match\")";

/// Preformatted `Context` attributes map key for [`ATTR_DEPRECATION_DYNAMIC`].
pub(crate) const ATTR_MAP_KEY_DYNAMIC: &str = "External(\"hyperlane.deprecation.dynamic\")";

/// Preformatted `Context` attributes map key for [`ATTR_DEPRECATION_PENDING_GONE`].
pub(crate) const ATTR_MAP_KEY_PENDING_GONE: &str =
    "External(\"hyperlane.deprecation.pending_gone\")";

/// Root path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// RFC 8288 relation suffix for deprecation documentation links.
pub(crate) const REL_DEPRECATION_SUFFIX: &str = ">; rel=\"deprecation\"";

/// RFC 8288 relation suffix for sunset policy links.
pub(crate) const REL_SUNSET_SUFFIX: &str = ">; rel=\"sunset\"";

/// RFC 8288 relation suffix for replacement successor-version links.
pub(crate) const REL_SUCCESSOR_SUFFIX: &str = ">; rel=\"successor-version\"";

/// Comma-space separator used when joining multiple RFC 8288 `Link` members.
pub(crate) const LINK_SEPARATOR: &str = ", ";

/// Frozen HTTP/1.1 `410 Gone` response status line.
pub(crate) const WIRE_410_STATUS_LINE: &str = "HTTP/1.1 410 Gone\r\n";

/// HTTP/1.1 `content-type: ` wire header prefix.
pub(crate) const WIRE_HDR_CONTENT_TYPE: &str = "content-type: ";

/// HTTP/1.1 `content-length: ` wire header prefix.
pub(crate) const WIRE_HDR_CONTENT_LENGTH: &str = "content-length: ";

/// HTTP/1.1 `connection: keep-alive\r\n` wire header line.
pub(crate) const WIRE_HDR_KEEP_ALIVE: &str = "connection: keep-alive\r\n";

/// HTTP/1.1 `deprecation: ` wire header prefix.
pub(crate) const WIRE_HDR_DEPRECATION: &str = "deprecation: ";

/// HTTP/1.1 `sunset: ` wire header prefix.
pub(crate) const WIRE_HDR_SUNSET: &str = "sunset: ";

/// HTTP/1.1 `link: ` wire header prefix.
pub(crate) const WIRE_HDR_LINK: &str = "link: ";

/// HTTP/1.1 CRLF terminator.
pub(crate) const CRLF: &str = "\r\n";

/// Number of seconds in one UTC day (`86400`).
pub(crate) const SECS_PER_DAY: i64 = 86_400;

/// RFC 9110 IMF-fixdate three-letter weekday names indexed by `(days + 4).rem_euclid(7)`.
pub(crate) const WEEKDAY_NAMES: [&[u8; 3]; 7] =
    [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];

/// RFC 9110 IMF-fixdate three-letter month names indexed by `month - 1` (`0..12`).
pub(crate) const MONTH_NAMES: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// Two-digit ASCII decimal lookup table for `00..=99`.
pub(crate) const DEC_PAIR_LUT: &[u8; 200] = b"00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// Trailing GMT suffix in RFC 9110 IMF-fixdate (`" GMT"`).
pub(crate) const IMF_GMT_SUFFIX: &[u8; 4] = b" GMT";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII printable upper bound (`0x7E`).
pub(crate) const BYTE_TILDE: u8 = 0x7E;

/// ASCII `<` byte forbidden inside RFC 8288 link targets.
pub(crate) const BYTE_LT: u8 = b'<';

/// ASCII `>` byte forbidden inside RFC 8288 link targets.
pub(crate) const BYTE_GT: u8 = b'>';

/// ASCII `"` byte forbidden inside RFC 8288 link targets.
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII `\` byte forbidden inside RFC 8288 link targets.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII `@` prefix for RFC 9745 structured date values.
pub(crate) const BYTE_AT: u8 = b'@';

/// ASCII `-` sign byte for negative Unix timestamps.
pub(crate) const BYTE_MINUS: u8 = b'-';

/// ASCII digit `'0'` byte.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII comma byte `,`.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII colon byte `:`.
pub(crate) const BYTE_COLON: u8 = b':';

/// SWAR broadcast of `0x01` across all 8 lanes.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast of `0x80` across all 8 lanes.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Error display prefix for invalid rule path patterns.
pub(crate) const ERR_INVALID_PATH: &str = "deprecation rule path must start with '/': ";

/// Error display prefix for out-of-range Unix timestamps.
pub(crate) const ERR_INVALID_TIMESTAMP: &str = "unix timestamp out of RFC 9651/IMF-fixdate range: ";

/// Error display prefix for invalid RFC 8288 link URIs.
pub(crate) const ERR_INVALID_LINK: &str = "invalid RFC 8288 link URI: ";

/// Error display prefix for invalid HTTP header values.
pub(crate) const ERR_INVALID_HEADER: &str = "invalid HTTP header value: ";

/// Error display message when a rule configures neither deprecation nor sunset metadata.
pub(crate) const ERR_EMPTY_RULE: &str =
    "deprecation rule must specify at least one of deprecated_at, sunset_at, or a link";

/// Error display message when `sunset_at` precedes `deprecated_at`.
pub(crate) const ERR_SUNSET_BEFORE_DEP: &str = "sunset_at must not precede deprecated_at";

/// Error display message when `enforce_sunset` is enabled without a `sunset_at` timestamp.
pub(crate) const ERR_ENFORCE_WITHOUT_SUNSET: &str =
    "enforce_sunset requires sunset_at to be configured";

/// Error display prefix for duplicate overlapping path + method rules.
pub(crate) const ERR_DUPLICATE_RULE: &str = "overlapping deprecation rule for path: ";

/// Error display message when `DeprecationPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "DeprecationPlugin has already been initialized";
