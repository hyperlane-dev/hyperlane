/// Standard `RateLimit-Limit` response header name.
pub const HEADER_RATE_LIMIT_LIMIT: &str = "ratelimit-limit";

/// Standard `RateLimit-Remaining` response header name.
pub const HEADER_RATE_LIMIT_REMAINING: &str = "ratelimit-remaining";

/// Standard `RateLimit-Reset` response header name (seconds until window/burst reset).
pub const HEADER_RATE_LIMIT_RESET: &str = "ratelimit-reset";

/// Default maximum requests permitted per window.
pub const DEFAULT_RATE_LIMIT_REQUESTS: u64 = 100;

/// Default rate-limit window duration in milliseconds (60 seconds).
pub const DEFAULT_RATE_LIMIT_WINDOW_MS: u64 = 60_000;

/// Default burst capacity when not overridden.
pub const DEFAULT_RATE_LIMIT_BURST: u64 = 100;

/// Default maximum tracked distinct rate-limit keys across all shards.
pub const DEFAULT_RATE_LIMIT_MAX_KEYS: usize = 65_536;

/// Number of independent lock-striped shards (`64`, power of two).
pub(crate) const RATE_LIMIT_SHARD_COUNT: usize = 64;

/// Maximum exempt-path count scanned linearly before indexing into a hash set.
pub(crate) const EXEMPT_PATH_SET_THRESHOLD: usize = 4;

/// Nanoseconds per millisecond conversion factor.
pub(crate) const NANOS_PER_MS: u64 = 1_000_000;

/// Nanoseconds per second conversion factor.
pub(crate) const NANOS_PER_SEC: u64 = 1_000_000_000;

/// Granlund-Montgomery reciprocal shift for exact division by [`NANOS_PER_SEC`].
pub(crate) const NANOS_PER_SEC_SHIFT: u32 = 29;

/// Granlund-Montgomery reciprocal multiplier for exact division by [`NANOS_PER_SEC`].
pub(crate) const NANOS_PER_SEC_MULT: u64 =
    ((1u128 << 94).div_ceil(NANOS_PER_SEC as u128) - (1u128 << 64)) as u64;

/// Maximum per-shard bucket count scanned linearly before hashing in [`ShardedRateLimiter::check_direct`].
pub(crate) const SHARD_LINEAR_SCAN_LIMIT: usize = 2;

/// Fallback key used when no peer address or forwarding header is available.
pub(crate) const FALLBACK_CLIENT_KEY: &str = "anonymous";

/// Maximum decimal digits needed to format any `u64` on the stack.
pub(crate) const U64_STACK_BUF_LEN: usize = 20;

/// Stack buffer capacity in bytes for formatting any IPv4 or IPv6 address without heap allocation.
pub(crate) const IP_STACK_BUF_LEN: usize = 64;

/// Maximum header name length lowercased on the stack before falling back to heap allocation.
pub(crate) const STACK_HEADER_NAME_LEN: usize = 64;

/// Separator character joining request path and client IP in composite rate-limit keys.
pub(crate) const KEY_PATH_IP_SEPARATOR: char = '|';

/// Comma delimiter byte separating addresses in `X-Forwarded-For` headers.
pub(crate) const BYTE_COMMA: u8 = b',';

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// ASCII uppercase `'A'` byte for NEON case detection.
#[cfg(target_arch = "aarch64")]
pub(crate) const ASCII_UPPER_A: u8 = b'A';

/// ASCII uppercase `'Z'` byte for NEON case detection.
#[cfg(target_arch = "aarch64")]
pub(crate) const ASCII_UPPER_Z: u8 = b'Z';

/// Signed byte just below `'A'` for SSE2 signed range comparison.
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_BEFORE_UPPER_A: i8 = (b'A' - 1) as i8;

/// Signed byte just above `'Z'` for SSE2 signed range comparison.
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_AFTER_UPPER_Z: i8 = (b'Z' + 1) as i8;

/// Multiplicative 64-bit mixing constant for zero-allocation [`FxHasher`].
pub(crate) const FX_HASH_K: u64 = 0x517c_c1b7_2722_0a95;

/// ASCII zero digit byte.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII dot byte used in IPv4 formatting.
pub(crate) const BYTE_DOT: u8 = b'.';

/// Two-digit ASCII decimal lookup pairs for `00..=99`.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// Bit shift separating the 32-bit window id from the 32-bit counter in packed fixed-window mode.
pub(crate) const FIXED_WIN_PACK_SHIFT: u32 = 32;

/// Bitmask extracting the 32-bit request count in packed fixed-window mode.
pub(crate) const FIXED_WIN_COUNT_MASK: u64 = 0xFFFF_FFFF;

/// Preformatted context map key marking a sync-rejected `429` response across `try_handle_sync -> handle`.
pub(crate) const ATTR_RATE_LIMIT_REJECTED_MAP_KEY: &str =
    "External(\"hyperlane_plugin_rate_limit_rejected\")";

/// Stack buffer capacity in bytes for zero-allocation HTTP/1.1 `429 Too Many Requests` wire framing.
pub(crate) const WIRE_429_STACK_BUF_LEN: usize = 256;

/// HTTP/1.1 `429 Too Many Requests` status line prefix.
pub(crate) const WIRE_429_STATUS: &[u8] = b"HTTP/1.1 429 Too Many Requests\r\n";

/// HTTP/1.1 `ratelimit-limit: ` header prefix.
pub(crate) const WIRE_HDR_LIMIT: &[u8] = b"ratelimit-limit: ";

/// HTTP/1.1 `ratelimit-remaining: ` header prefix.
pub(crate) const WIRE_HDR_REMAINING: &[u8] = b"ratelimit-remaining: ";

/// HTTP/1.1 `ratelimit-reset: ` header prefix.
pub(crate) const WIRE_HDR_RESET: &[u8] = b"ratelimit-reset: ";

/// HTTP/1.1 `retry-after: ` header prefix.
pub(crate) const WIRE_HDR_RETRY_AFTER: &[u8] = b"retry-after: ";

/// HTTP/1.1 CRLF line terminator.
pub(crate) const WIRE_CRLF: &[u8] = b"\r\n";

/// HTTP/1.1 `429` empty-body trailer (`content-length: 0` + `connection: keep-alive` + CRLF).
pub(crate) const WIRE_429_TAIL: &[u8] = b"content-length: 0\r\nconnection: keep-alive\r\n\r\n";

/// Preformatted `"0"`..=`"99"` decimal strings avoiding formatting on common `RateLimit-*` values.
pub(crate) const DEC_0_99: [&str; 100] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
    "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32",
    "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48",
    "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63", "64",
    "65", "66", "67", "68", "69", "70", "71", "72", "73", "74", "75", "76", "77", "78", "79", "80",
    "81", "82", "83", "84", "85", "86", "87", "88", "89", "90", "91", "92", "93", "94", "95", "96",
    "97", "98", "99",
];
