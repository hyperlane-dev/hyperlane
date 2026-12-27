/// Diagnostic response header naming the singleflight coalescing status (`LEADER`, `COALESCED`, `BYPASS`).
pub const HEADER_X_DEDUP_STATUS: &str = "x-dedup-status";

/// Diagnostic `X-Dedup-Status` value emitted on the request that executed upstream/handler logic.
pub const DEDUP_STATUS_LEADER: &str = "LEADER";

/// Diagnostic `X-Dedup-Status` value emitted on follower requests served from the leader's response.
pub const DEDUP_STATUS_COALESCED: &str = "COALESCED";

/// Diagnostic `X-Dedup-Status` value emitted when a request bypassed coalescing.
pub const DEDUP_STATUS_BYPASS: &str = "BYPASS";

/// Default maximum number of concurrent tracked singleflight keys across all shards (`16_384`).
pub const DEFAULT_MAX_INFLIGHT_FLIGHTS: usize = 16_384;

/// Default maximum response body size in bytes eligible to broadcast to coalesced followers (`1 MiB`).
pub const DEFAULT_MAX_COALESCED_BODY_BYTES: usize = 1024 * 1024;

/// Default maximum duration in milliseconds a follower waits for the leader before falling back (`30_000` ms).
pub const DEFAULT_WAIT_TIMEOUT_MS: u64 = 30_000;

/// Number of cache-line-aligned singleflight shards (power of two).
pub(crate) const DEDUP_SHARD_COUNT: usize = 64;

/// Number of cache-line-aligned telemetry stripes eliminating cross-core counter false sharing.
pub(crate) const DEDUP_METRIC_STRIPES: usize = 32;

/// Bitmask mapping a 64-bit hash to one of `DEDUP_SHARD_COUNT` shards.
pub(crate) const DEDUP_SHARD_MASK: usize = DEDUP_SHARD_COUNT - 1;

/// FNV-1a 64-bit offset basis used by inline shard hashing.
pub(crate) const DEDUP_FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// Primary odd mixing multiplier for 8-byte key chunks in inline shard hashing.
pub(crate) const DEDUP_SHARD_MUL1: u64 = 0x9e37_79b9_7f4a_7c15;

/// Tail mixing multiplier for trailing bytes in inline shard hashing.
pub(crate) const DEDUP_SHARD_MUL2: u64 = 0x517c_c1b7_2722_0a95;

/// Maximum number of exact bypass paths scanned linearly before switching to an `O(1)` hash set.
pub(crate) const BYPASS_HASH_THRESHOLD: usize = 4;

/// Maximum query parameter count sorted on the stack before falling back to heap `Vec`.
pub(crate) const DEDUP_QUERY_STACK_SORT_CAP: usize = 8;

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Internal [`hyperlane::Context`] attribute key storing the active [`crate::DedupLeaderGuard`].
pub(crate) const ATTR_DEDUP_LEADER_GUARD: &str = "hyperlane.dedup.leader_guard";

/// Internal [`hyperlane::Context`] attribute key marking a request that bypassed coalescing.
pub(crate) const ATTR_DEDUP_BYPASSED: &str = "hyperlane.dedup.bypassed";

/// Internal [`hyperlane::Context`] attribute key storing a follower flight handle staged by `try_handle_sync`.
pub(crate) const ATTR_DEDUP_PENDING_FLIGHT: &str = "hyperlane.dedup.pending_flight";

/// Path root slash used during prefix normalization.
pub(crate) const PATH_SLASH: &str = "/";

/// Trailing slash character trimmed during prefix normalization.
pub(crate) const PATH_SLASH_CHAR: char = '/';

/// Path separator byte checked for segment-bounded prefix matching.
pub(crate) const PATH_SLASH_BYTE: u8 = b'/';

/// Field delimiter byte separating key components (`method`, `path`, `query`, `vary` headers).
pub(crate) const KEY_DELIM: char = '\x1f';

/// Separator byte between `vary` header name and value inside derived flight keys.
pub(crate) const KEY_KV_SEP: char = '=';

/// Query string separator placed between path and query parameters in derived flight keys.
pub(crate) const QUERY_SEP: char = '?';

/// Query pair separator used when deriving canonical query key components.
pub(crate) const QUERY_PAIR_SEP: char = '&';

/// Value separator used when multiple header values appear for one vary header.
pub(crate) const VALUE_JOIN_SEP: char = ',';

/// HTTP/1.1 response status line prefix (`HTTP/1.1 `).
pub(crate) const WIRE_HTTP11_PREFIX: &[u8] = b"HTTP/1.1 ";

/// HTTP header name-value separator (`: `).
pub(crate) const WIRE_COLON_SPACE: &[u8] = b": ";

/// HTTP/1.1 line terminator (`\r\n`).
pub(crate) const WIRE_CRLF: &[u8] = b"\r\n";

/// Default HTTP/1.1 keep-alive connection header line.
pub(crate) const WIRE_CONNECTION_KEEP_ALIVE: &[u8] = b"connection: keep-alive\r\n";

/// Default HTTP/1.1 content-type header line matching `Response::build()`.
pub(crate) const WIRE_DEFAULT_CONTENT_TYPE: &[u8] = b"content-type: text/html; charset=utf-8\r\n";

/// Preformatted `x-dedup-status: COALESCED` header line.
pub(crate) const WIRE_DEDUP_COALESCED_LINE: &[u8] = b"x-dedup-status: COALESCED\r\n";

/// HTTP/1.1 `content-length: ` header prefix.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &[u8] = b"content-length: ";

/// Server-Sent Events media type prefix requiring `Response::build()` fallback.
pub(crate) const TEXT_EVENT_STREAM_MEDIA: &str = "text/event-stream";

/// Maximum decimal digits buffer size for `usize` wire formatting.
pub(crate) const U64_STACK_BUF_LEN: usize = 20;

/// ASCII digit zero byte (`'0'`).
pub(crate) const ASCII_ZERO: u8 = b'0';

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// Stack buffer capacity for zero-allocation singleflight key assembly on follower/cap paths.
pub(crate) const STACK_KEY_CAP: usize = 256;

/// Reciprocal multiplier for branchless `u32` division by `100` (`ceil(2^37 / 100)`).
pub(crate) const RECIP_DIV100_MUL: u64 = 0x51EB_851F;

/// Right-shift applied after [`RECIP_DIV100_MUL`] multiplication.
pub(crate) const RECIP_DIV100_SHIFT: u32 = 37;

/// Upper bound below which 32-bit reciprocal division by `100` is exact.
pub(crate) const FAST_DIV100_MAX: usize = u32::MAX as usize;

/// NEON `vqtbl1q_u8` low-nibble lookup table for exact RFC 9110 `tchar` validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_TCHAR_LO_LUT: [u8; 16] = [
    0x3A, 0x3F, 0x3E, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3E, 0x3E, 0x3D, 0x15, 0x34, 0x15, 0x3D, 0x1C,
];

/// NEON `vqtbl1q_u8` high-nibble lookup table for exact RFC 9110 `tchar` validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_TCHAR_HI_LUT: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Two-digit ASCII decimal lookup table for branch-light wire integer formatting.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// RFC 9110 `tchar` 256-entry lookup table for O(1) header name validation.
pub(crate) const TCHAR_LUT: [bool; 256] = {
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
