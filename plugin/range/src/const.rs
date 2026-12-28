/// Default response middleware hook priority for [`RangeResponseHook`].
pub const RANGE_RESPONSE_ORDER: isize = -54;

/// Default maximum number of byte ranges accepted in a single `Range` header to mitigate Range-DoS amplification.
pub const DEFAULT_MAX_RANGES: usize = 16;

/// Upper bound permitted when configuring `max_ranges` on [`RangeConfig`].
pub const MAX_CONFIGURED_RANGES: usize = 64;

/// Default maximum byte length accepted for a `Range` header before treating it as malformed.
pub const DEFAULT_MAX_HEADER_BYTES: usize = 1024;

/// Default deterministic multipart boundary string used for `multipart/byteranges` responses.
pub const DEFAULT_MULTIPART_BOUNDARY: &str = "hyperlane-byteranges-boundary";

/// Default RFC 9457 JSON body returned with HTTP `416 Range Not Satisfiable`.
pub const DEFAULT_REJECT_416_BODY: &str =
    "{\"type\":\"about:blank\",\"title\":\"Range Not Satisfiable\",\"status\":416}";

/// Default `Content-Type` header returned with HTTP `416 Range Not Satisfiable`.
pub const DEFAULT_REJECT_416_CONTENT_TYPE: &str = "application/problem+json; charset=utf-8";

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

/// Default HTTP method bitmask matching `GET` and `HEAD` per RFC 9110 §14.2.
pub const METHOD_MASK_GET_HEAD: u16 = METHOD_BIT_GET | METHOD_BIT_HEAD;

/// Internal `Context` attribute key passing pending HTTP/1.1 `416` framing metadata from `try_handle_sync` to `new`.
pub(crate) const PENDING_416_ATTR_KEY: &str = "hyperlane_range_pending_416";

/// Preformatted internal attribute map key for [`PENDING_416_ATTR_KEY`].
pub(crate) const PENDING_416_ATTR_MAP_KEY: &str = "External(\"hyperlane_range_pending_416\")";

/// Stack buffer capacity for zero-allocation HTTP/1.1 `416 Range Not Satisfiable` wire framing.
pub(crate) const WIRE_416_STACK_CAP: usize = 512;

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Canonical `Accept-Ranges` value advertising byte-range support.
pub(crate) const BYTES_UNIT: &str = "bytes";

/// Case-insensitive `Range` header unit prefix (`bytes=`).
pub(crate) const BYTES_EQUALS_PREFIX: &[u8] = b"bytes=";

/// Weak ETag prefix (`W/`).
pub(crate) const WEAK_ETAG_PREFIX: &[u8] = b"W/";

/// Lowercase weak ETag prefix (`w/`).
pub(crate) const WEAK_ETAG_PREFIX_LOWER: &[u8] = b"w/";

/// Fallback part `Content-Type` when the original response did not specify one.
pub(crate) const DEFAULT_PART_CONTENT_TYPE: &str = "application/octet-stream";

/// Prefix for `multipart/byteranges` `Content-Type` headers.
pub(crate) const MULTIPART_BYTERANGES_PREFIX: &str = "multipart/byteranges; boundary=";

/// Prefix for `Content-Range` values (`bytes `).
pub(crate) const CONTENT_RANGE_BYTES_PREFIX: &str = "bytes ";

/// Prefix for unsatisfiable `Content-Range` values (`bytes */`).
pub(crate) const CONTENT_RANGE_UNSAT_PREFIX: &str = "bytes */";

/// HTTP/1.1 `416 Range Not Satisfiable` status line.
pub(crate) const HTTP11_416_STATUS_LINE: &str = "HTTP/1.1 416 Range Not Satisfiable\r\n";

/// HTTP/1.1 `Content-Type:` header prefix.
pub(crate) const WIRE_CONTENT_TYPE_PREFIX: &str = "content-type: ";

/// HTTP/1.1 `Accept-Ranges: bytes` header line.
pub(crate) const WIRE_ACCEPT_RANGES_BYTES: &str = "accept-ranges: bytes\r\n";

/// HTTP/1.1 `Connection: keep-alive` header line.
pub(crate) const WIRE_CONNECTION_KEEP_ALIVE: &str = "connection: keep-alive\r\n";

/// HTTP/1.1 `Content-Length:` header prefix.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &str = "content-length: ";

/// HTTP/1.1 `Content-Range: bytes */` header prefix.
pub(crate) const WIRE_CONTENT_RANGE_UNSAT_PREFIX: &str = "content-range: bytes */";

/// Multipart boundary delimiter prefix (`--`).
pub(crate) const MULTIPART_DASH_PREFIX: &str = "--";

/// Multipart header line prefix for `Content-Type`.
pub(crate) const MULTIPART_CONTENT_TYPE_HEADER: &str = "Content-Type: ";

/// Multipart header line prefix for `Content-Range`.
pub(crate) const MULTIPART_CONTENT_RANGE_HEADER: &str = "Content-Range: bytes ";

/// HTTP/1.1 CRLF line terminator.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// Double CRLF header terminator.
pub(crate) const WIRE_DOUBLE_CRLF: &str = "\r\n\r\n";

/// Root route path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// ASCII hyphen byte (`'-'`).
pub(crate) const BYTE_DASH: u8 = b'-';

/// ASCII comma byte (`','`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII space byte (`' '`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte (`'\t'`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII zero digit byte (`'0'`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII double-quote byte (`'"'`).
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII underscore byte (`'_'`).
pub(crate) const BYTE_UNDERSCORE: u8 = b'_';

/// ASCII period byte (`'.'`).
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII plus byte (`'+'`).
pub(crate) const BYTE_PLUS: u8 = b'+';

/// ASCII forward slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// Stack buffer capacity for formatting `Content-Range` header values without heap allocation.
pub(crate) const CONTENT_RANGE_STACK_CAP: usize = 80;

/// Small-map linear scan threshold avoiding hashing on compact request/response header maps.
pub(crate) const SMALL_HEADER_MAP_CAP: usize = 16;

/// Maximum exact-path entries stored in a flat linear slice before switching to `HashMapXxHash3_64`.
pub(crate) const SMALL_EXACT_PATHS_LIMIT: usize = 8;

/// Reciprocal multiplier for branchless `u32` division by `100` (`ceil(2^37 / 100)`).
pub(crate) const RECIP_DIV100_MUL: u64 = 0x51EB_851F;

/// Right-shift applied after [`RECIP_DIV100_MUL`] multiplication.
pub(crate) const RECIP_DIV100_SHIFT: u32 = 37;

/// Upper bound below which 32-bit reciprocal division by `100` is exact.
pub(crate) const FAST_DIV100_MAX: usize = u32::MAX as usize;

/// NEON `vqtbl1q_u8` low-nibble lookup table for RFC 9110 byte-range-spec alphabet (`0-9`, `-`, `,`, ` `, `\t`).
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_RANGE_SPEC_LO_LUT: [u8; 16] = [
    0x06, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x05, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00,
];

/// NEON `vqtbl1q_u8` high-nibble lookup table for RFC 9110 byte-range-spec alphabet (`0-9`, `-`, `,`, ` `, `\t`).
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_RANGE_SPEC_HI_LUT: [u8; 16] = [
    0x01, 0x00, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Two-digit ASCII decimal lookup table for branch-light `usize` serialization.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Single-byte strong ETag quote prefix.
pub(crate) const BYTE_QUOTE_SLICE: &[u8] = b"\"";

/// SWAR broadcast constant with the lowest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant with the highest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Error text when `max_ranges` is zero or exceeds [`MAX_CONFIGURED_RANGES`].
pub(crate) const ERR_INVALID_MAX_RANGES_PREFIX: &str = "invalid max_ranges limit: ";

/// Error text when `max_header_bytes` is zero.
pub(crate) const ERR_INVALID_MAX_HEADER_BYTES: &str = "max_header_bytes must be greater than zero";

/// Error text when `boundary` is empty or contains invalid characters.
pub(crate) const ERR_INVALID_BOUNDARY_PREFIX: &str = "invalid multipart boundary: ";

/// Error text prefix when a configured route path is invalid.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid range route path: ";

/// Error text prefix when a duplicate route path is registered.
pub(crate) const ERR_DUPLICATE_PATH_PREFIX: &str = "duplicate range route path: ";

/// Error text when [`RangePlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "range plugin is already initialized";

/// Safe pre-multiply threshold for branch-light decimal `usize` parsing (`(usize::MAX - 9) / 10`).
pub(crate) const SAFE_MUL10_MAX: usize = (usize::MAX - 9) / 10;
