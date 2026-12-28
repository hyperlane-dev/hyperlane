/// [`Context`](hyperlane::Context) attribute key storing [`DecompressionDecisionRecord`](crate::DecompressionDecisionRecord).
pub const ATTR_DECOMPRESSION_DECISION: &str = "hyperlane.decompression.decision";

/// Default maximum decompressed request body size in bytes (`16 MiB`).
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum expansion ratio (`decompressed / compressed`) enforced against zip bombs (`100x`).
pub const DEFAULT_MAX_EXPANSION_RATIO: u32 = 100;

/// Default output byte threshold below which expansion-ratio checks are waived for tiny legitimate payloads (`4 KiB`).
pub const DEFAULT_RATIO_EXEMPT_BYTES: usize = 4096;

/// Default maximum number of chained `Content-Encoding` layers permitted on one request.
pub const DEFAULT_MAX_CHAIN_DEPTH: usize = 3;

/// Hard compile-time upper bound for `max_chain_depth` (`8` layers).
pub const MAX_ALLOWED_CHAIN_DEPTH: usize = 8;

/// Default `Content-Type` header emitted on rejection responses.
pub const DEFAULT_ERROR_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default response body emitted for `413 Payload Too Large` zip-bomb rejections.
pub const DEFAULT_ZIP_BOMB_BODY: &str = "decompressed payload exceeds safety limit";

/// Default response body emitted for `415 Unsupported Media Type` encoding rejections.
pub const DEFAULT_UNSUPPORTED_ENCODING_BODY: &str = "unsupported content-encoding";

/// Default response body emitted for `400 Bad Request` corrupt compressed payload rejections.
pub const DEFAULT_CORRUPT_BODY: &str = "corrupt or malformed compressed request body";

/// HTTP method bit flag matching `GET`.
pub const METHOD_BIT_GET: u16 = 1 << 0;

/// HTTP method bit flag matching `HEAD`.
pub const METHOD_BIT_HEAD: u16 = 1 << 1;

/// HTTP method bit flag matching `POST`.
pub const METHOD_BIT_POST: u16 = 1 << 2;

/// HTTP method bit flag matching `PUT`.
pub const METHOD_BIT_PUT: u16 = 1 << 3;

/// HTTP method bit flag matching `DELETE`.
pub const METHOD_BIT_DELETE: u16 = 1 << 4;

/// HTTP method bit flag matching `PATCH`.
pub const METHOD_BIT_PATCH: u16 = 1 << 5;

/// HTTP method bit flag matching `OPTIONS`.
pub const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// HTTP method bit flag matching `CONNECT`.
pub const METHOD_BIT_CONNECT: u16 = 1 << 7;

/// HTTP method bit flag matching `TRACE`.
pub const METHOD_BIT_TRACE: u16 = 1 << 8;

/// HTTP method bit flag matching non-standard extension methods.
pub const METHOD_BIT_OTHER: u16 = 1 << 9;

/// HTTP method bitmask matching body-bearing write methods (`POST`, `PUT`, `PATCH`, `DELETE`).
pub const METHOD_MASK_MUTATING: u16 =
    METHOD_BIT_POST + METHOD_BIT_PUT + METHOD_BIT_PATCH + METHOD_BIT_DELETE;

/// HTTP method bitmask matching all HTTP methods.
pub const METHOD_MASK_ALL: u16 = 0x03ff;

/// Preformatted `Context` attribute map key for [`ATTR_DECOMPRESSION_DECISION`].
pub(crate) const ATTR_DECOMPRESSION_DECISION_MAP_KEY: &str =
    "External(\"hyperlane.decompression.decision\")";

/// Preformatted `Context` attribute map key for staged synchronous rejection reason.
pub(crate) const ATTR_DECOMPRESSION_PENDING_REJECT_MAP_KEY: &str =
    "External(\"hyperlane.decompression.pending_reject\")";

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum initial output vector preallocation cap in bytes (`64 KiB`).
pub(crate) const MAX_PREALLOC_HINT_BYTES: usize = 65_536;

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Threshold above which exact excluded paths switch from linear scan to `XxHash3_64` lookup.
pub(crate) const EXCLUDE_SET_THRESHOLD: usize = 8;

/// Streaming read chunk size in bytes used during bounded decompression.
pub(crate) const DECODE_CHUNK_BYTES: usize = 8192;

/// Brotli streaming decoder internal buffer size in bytes.
pub(crate) const BROTLI_DECODE_BUFFER_SIZE: usize = 4096;

/// Two-digit ASCII decimal lookup table for branch-light `usize` formatting.
pub(crate) const DEC_PAIR_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Stack buffer size in bytes for formatting `usize` decimal strings.
pub(crate) const USIZE_STACK_BUF_LEN: usize = 20;

/// RFC 8878 Zstandard standard frame magic number (`0xFD2FB528`, little-endian).
pub(crate) const ZSTD_MAGIC: u32 = 0xFD2F_B528;

/// RFC 8878 Zstandard skippable frame magic range lower bound (`0x184D2A50`, little-endian).
pub(crate) const ZSTD_SKIPPABLE_MAGIC_MIN: u32 = 0x184D_2A50;

/// RFC 8878 Zstandard skippable frame magic range upper bound (`0x184D2A5F`, little-endian).
pub(crate) const ZSTD_SKIPPABLE_MAGIC_MAX: u32 = 0x184D_2A5F;

/// RFC 8878 maximum single Zstandard block size (`128 KiB`).
pub(crate) const ZSTD_MAX_BLOCK_SIZE: usize = 128 * 1024;

/// Legacy Content-Encoding alias for gzip (RFC 9110 §8.4.1.3).
pub(crate) const ENCODING_X_GZIP: &str = "x-gzip";

/// Content-Encoding token for deflate.
pub(crate) const ENCODING_DEFLATE: &str = "deflate";

/// Content-Encoding token for identity (no-op).
pub(crate) const ENCODING_IDENTITY: &str = "identity";

/// SWAR mask with the high bit of every byte set (`0x80`).
pub(crate) const SWAR_HIGH_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR mask with every byte set to ASCII space (`0x20`).
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR mask with every byte set to ASCII DEL (`0x7f`).
pub(crate) const SWAR_DEL: u64 = 0x7f7f_7f7f_7f7f_7f7f;

/// SWAR mask with the low bit of every byte set (`0x01`).
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// HTTP/1.1 `tchar` lookup table (RFC 9110 §5.6.2) for header name validation.
pub(crate) const TCHAR_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        table[i] = matches!(
            b,
            b'0'..=b'9'
                | b'A'..=b'Z'
                | b'a'..=b'z'
                | b'!'
                | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        );
        i += 1;
    }
    table
};

/// Frozen HTTP/1.1 status line for `413 Payload Too Large`.
pub(crate) const WIRE_STATUS_413: &str = "HTTP/1.1 413 Payload Too Large\r\n";

/// Frozen HTTP/1.1 status line for `415 Unsupported Media Type`.
pub(crate) const WIRE_STATUS_415: &str = "HTTP/1.1 415 Unsupported Media Type\r\n";

/// Frozen HTTP/1.1 status line for `400 Bad Request`.
pub(crate) const WIRE_STATUS_400: &str = "HTTP/1.1 400 Bad Request\r\n";

/// Header line prefix for `content-type`.
pub(crate) const WIRE_CONTENT_TYPE_PREFIX: &str = "content-type: ";

/// Header line prefix for `content-length`.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &str = "content-length: ";

/// HTTP/1.1 CRLF line delimiter.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// Header separator between name and value in frozen HTTP/1.1 wire buffers.
pub(crate) const WIRE_COLON_SPACE: &str = ": ";

/// Diagnostic rejection label for zip-bomb limit violations.
pub(crate) const REJECT_LABEL_ZIP_BOMB: &str = "zip-bomb";

/// Diagnostic rejection label for unsupported `Content-Encoding` values.
pub(crate) const REJECT_LABEL_UNSUPPORTED: &str = "unsupported";

/// Diagnostic rejection label for corrupt or malformed compressed payloads.
pub(crate) const REJECT_LABEL_CORRUPT: &str = "corrupt";

/// Error message prefix for invalid route paths or prefixes.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid decompression path or prefix: ";

/// Error message prefix for invalid HTTP header names.
pub(crate) const ERR_INVALID_HEADER_NAME_PREFIX: &str = "invalid decompression header name: ";

/// Error message prefix for invalid HTTP header values.
pub(crate) const ERR_INVALID_HEADER_VALUE_PREFIX: &str = "invalid decompression header value: ";

/// Error message for zero `max_decompressed_bytes`.
pub(crate) const ERR_INVALID_MAX_BYTES: &str =
    "decompression max_decompressed_bytes must be at least 1";

/// Error message for out-of-range `max_chain_depth`.
pub(crate) const ERR_INVALID_CHAIN_DEPTH: &str =
    "decompression max_chain_depth must be within 1..=8";

/// Error message when [`DecompressionPlugin::init`](crate::DecompressionPlugin::init) is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "decompression plugin already initialized";
