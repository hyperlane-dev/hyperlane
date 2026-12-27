/// Diagnostic header indicating cache lookup outcome (`HIT`, `MISS`, or `BYPASS`).
pub const HEADER_X_CACHE: &str = "x-cache";

/// `X-Cache` value emitted when served directly from cache.
pub const X_CACHE_HIT: &str = "HIT";

/// `X-Cache` value emitted when computed by the origin handler.
pub const X_CACHE_MISS: &str = "MISS";

/// `X-Cache` value emitted when caching is bypassed by policy or headers.
pub const X_CACHE_BYPASS: &str = "BYPASS";

/// Default response cache TTL in milliseconds (60 seconds).
pub const DEFAULT_CACHE_TTL_MS: u64 = 60_000;

/// Default maximum cached response count across all shards.
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 16_384;

/// Default maximum total cached byte budget (64 MiB).
pub const DEFAULT_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum single response body eligible for HTTP response caching (1 MiB).
pub const DEFAULT_CACHE_MAX_ENTRY_BYTES: usize = 1024 * 1024;

/// Number of independent cache shards (`64`, power of two).
pub(crate) const CACHE_SHARD_COUNT: usize = 64;

/// Maximum decimal digit buffer capacity for stack formatting a `u64` `Age` header value.
pub(crate) const AGE_STACK_BUF_LEN: usize = 20;

/// Maximum query parameter count sorted on the stack before falling back to heap `Vec`.
pub(crate) const CACHE_QUERY_STACK_SORT_CAP: usize = 8;

/// Stack copy capacity in bytes for zero-allocation keep-alive cache key storage on misses.
pub(crate) const CACHE_KEY_STACK_CAP: usize = 256;

/// Fast-path stack wire assembly capacity for small HTTP/1.1 cache hit responses.
pub(crate) const CACHE_WIRE_FAST_STACK_CAP: usize = 512;

/// FNV-1a 64-bit offset basis used for fast cache shard selection.
pub(crate) const CACHE_FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// First SplitMix64 multiplier used for fast 8-byte word cache shard selection.
pub(crate) const CACHE_SHARD_MUL1: u64 = 0xBF58_476D_1CE4_E5B9;

/// Second SplitMix64 multiplier used for tail word cache shard selection.
pub(crate) const CACHE_SHARD_MUL2: u64 = 0x94D0_49BB_1331_11EB;

/// Prebuilt HTTP/1.1 diagnostic header block inserted before the decimal `Age` value.
pub(crate) const CACHE_WIRE_DIAG_PREFIX: &[u8] = b"x-cache: HIT\r\nage: ";

/// CRLF separator terminating HTTP/1.1 headers.
pub(crate) const CACHE_WIRE_CRLF: &[u8] = b"\r\n";

/// Double-CRLF sequence separating HTTP/1.1 headers from the response body.
pub(crate) const CACHE_WIRE_HEADER_END: &[u8] = b"\r\n\r\n";

/// Private context map key passing the computed HTTP cache key from request hook to response hook.
pub(crate) const ATTR_HTTP_CACHE_KEY_MAP_KEY: &str = "__hyperlane_plugin_cache_key";

/// Private context map key stashing a local cache hit across `try_handle_sync -> handle`.
pub(crate) const ATTR_HTTP_CACHE_HIT_MAP_KEY: &str = "__hyperlane_plugin_cache_hit";

/// Milliseconds per second used for fast 64-bit monotonic timestamp calculation.
pub(crate) const MILLIS_PER_SECOND: u64 = 1_000;

/// Two-digit ASCII decimal lookup table for branch-light `Age` header formatting.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Preformatted `"0"`..=`"99"` decimal strings avoiding division on common `Age` header values.
pub(crate) const DEC_0_99: [&str; 100] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
    "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32",
    "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48",
    "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63", "64",
    "65", "66", "67", "68", "69", "70", "71", "72", "73", "74", "75", "76", "77", "78", "79", "80",
    "81", "82", "83", "84", "85", "86", "87", "88", "89", "90", "91", "92", "93", "94", "95", "96",
    "97", "98", "99",
];

/// `Cache-Control` directive prohibiting storing a response.
pub(crate) const CC_NO_STORE: &str = "no-store";

/// `Cache-Control` directive prohibiting unvalidated reuse.
pub(crate) const CC_NO_CACHE: &str = "no-cache";

/// `Cache-Control` directive marking a response private to a single user.
pub(crate) const CC_PRIVATE: &str = "private";

/// `Cache-Control` `max-age=` prefix.
pub(crate) const CC_MAX_AGE_PREFIX: &str = "max-age=";

/// `Cache-Control` `s-maxage=` prefix.
pub(crate) const CC_S_MAXAGE_PREFIX: &str = "s-maxage=";

/// ASCII digit zero byte (`0`).
pub(crate) const ASCII_ZERO: u8 = b'0';

/// ASCII comma byte (`','`) used by 16-byte SIMD `If-None-Match` scanning.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// Maximum map capacity scanned linearly to avoid hashing on small header and attribute tables.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum shard entry count stored in a contiguous small vector before promoting to a hash map.
pub(crate) const SHARD_SMALL_VEC_LIMIT: usize = 8;

/// SWAR broadcast low-bit mask across 8 bytes (`0x01` repeated).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast high-bit mask across 8 bytes (`0x80` repeated).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// HTTP/1.1 status line prefix (`HTTP/1.1 `).
pub(crate) const CACHE_WIRE_HTTP11_PREFIX: &[u8] = b"HTTP/1.1 ";

/// HTTP header separator (`: `).
pub(crate) const CACHE_WIRE_COLON_SPACE: &[u8] = b": ";

/// Default keep-alive connection header line.
pub(crate) const CACHE_WIRE_CONNECTION_LINE: &[u8] = b"connection: keep-alive\r\n";

/// Default content-type header line matching `Response::build()`.
pub(crate) const CACHE_WIRE_DEFAULT_CT_LINE: &[u8] = b"content-type: text/html; charset=utf-8\r\n";

/// HTTP/1.1 `content-length: ` prefix.
pub(crate) const CACHE_WIRE_CL_PREFIX: &[u8] = b"content-length: ";

/// Preformatted `content-length: 0\r\n` header line for empty/HEAD bodies.
pub(crate) const CACHE_WIRE_CL_ZERO_LINE: &[u8] = b"content-length: 0\r\n";

/// Preformatted HTTP/1.1 `304 Not Modified` prefix with keep-alive and `etag: ` header.
pub(crate) const CACHE_WIRE_304_ETAG_PREFIX: &[u8] =
    b"HTTP/1.1 304 Not Modified\r\nconnection: keep-alive\r\netag: ";

/// Server-Sent Events media type prefix requiring fallback framing.
pub(crate) const CACHE_TEXT_EVENT_STREAM: &str = "text/event-stream";

/// Weak ETag prefix (`W/`).
pub(crate) const WEAK_ETAG_PREFIX: &str = "W/";

/// Wildcard `If-None-Match` token (`*`).
pub(crate) const IF_NONE_MATCH_WILDCARD: &str = "*";

/// RFC 9110 `tchar` 256-entry lookup table for O(1) header name validation.
pub(crate) const CACHE_TCHAR_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = 0;
    while b < 256 {
        let ch: u8 = b as u8;
        table[b] = ch.is_ascii_alphanumeric()
            || matches!(
                ch,
                b'!' | b'#'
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
        b += 1;
    }
    table
};
