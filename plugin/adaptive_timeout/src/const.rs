/// Context attribute key storing the per-request [`AdaptiveTimeoutSummary`].
pub const ADAPTIVE_TIMEOUT_ATTR: &str = "hyperlane_plugin_adaptive_timeout.summary";

/// Default inbound client timeout header (`x-request-timeout`).
pub const DEFAULT_CLIENT_TIMEOUT_HEADER: &str = "x-request-timeout";

/// Default gRPC inbound timeout header (`grpc-timeout`).
pub const GRPC_TIMEOUT_HEADER: &str = "grpc-timeout";

/// Default response header advertising the active effective adaptive timeout in milliseconds.
pub const DEFAULT_ADAPTIVE_TIMEOUT_HEADER: &str = "x-adaptive-timeout-ms";

/// Default response header advertising the observed rolling percentile latency in milliseconds.
pub const DEFAULT_ADAPTIVE_P99_HEADER: &str = "x-adaptive-p99-ms";

/// Default `Content-Type` applied on `504 Gateway Timeout` responses.
pub const DEFAULT_TIMEOUT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default JSON body emitted when a request deadline expires.
pub const DEFAULT_TIMEOUT_BODY: &[u8] =
    br#"{"error":"gateway_timeout","message":"adaptive request timeout exceeded"}"#;

/// Default minimum adaptive timeout clamp in milliseconds (`100` ms).
pub const DEFAULT_MIN_TIMEOUT_MS: u64 = 100;

/// Default cold-start initial timeout budget in milliseconds (`3_000` ms).
pub const DEFAULT_INITIAL_TIMEOUT_MS: u64 = 3_000;

/// Default maximum adaptive timeout clamp in milliseconds (`15_000` ms).
pub const DEFAULT_MAX_TIMEOUT_MS: u64 = 15_000;

/// Default multiplier in thousandths (`2_500` = `2.5x` target percentile).
pub const DEFAULT_MULTIPLIER_MILLIS: u32 = 2_500;

/// Default target percentile in basis points (`9_900` = `p99`).
pub const DEFAULT_TARGET_PERCENTILE_BPS: u16 = 9_900;

/// Default minimum completed samples required before leaving cold-start timeout (`32`).
pub const DEFAULT_MIN_SAMPLES: u64 = 32;

/// Default fixed-point EWMA smoothing factor out of `256` (`32` = `0.125`).
pub const DEFAULT_EWMA_ALPHA_256: u16 = 32;

/// Default rolling histogram window size in samples before atomic halving decay (`1_024`).
pub const DEFAULT_ROLLING_WINDOW_SAMPLES: u64 = 1_024;

/// Default `Retry-After` seconds header value emitted on enforced `504 Gateway Timeout` responses.
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 2;

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Number of half-octave log2 latency histogram buckets (`64`).
pub(crate) const HISTOGRAM_BUCKETS: usize = 64;

/// Number of cache-line-aligned atomic bucket groups (`8` groups × `8` buckets = `64`).
pub(crate) const HISTOGRAM_GROUPS: usize = 8;

/// Number of atomic counters packed per cache-line-aligned histogram group (`8`).
pub(crate) const BUCKETS_PER_GROUP: usize = 8;

/// Recompute cadence in samples for refreshing cached percentile and effective timeout atomics (`8`).
pub(crate) const RECOMPUTE_INTERVAL_MASK: u64 = 7;

/// Fixed-point EWMA shift (`8` bits -> scale `256`).
pub(crate) const EWMA_FP_SHIFT: u32 = 8;

/// Fixed-point EWMA denominator (`256`).
pub(crate) const EWMA_FP_SCALE: u64 = 256;

/// Maximum allowed target percentile in basis points (`9_999` = `p99.99`).
pub(crate) const MAX_PERCENTILE_BPS: u16 = 9_999;

/// Minimum allowed target percentile in basis points (`5_000` = `p50`).
pub(crate) const MIN_PERCENTILE_BPS: u16 = 5_000;

/// Percentile basis-point denominator (`10_000`).
pub(crate) const PERCENTILE_BPS_DENOM: u64 = 10_000;

/// Multiplier fixed-point denominator (`1_000` = `1.0x`).
pub(crate) const MULTIPLIER_MILLIS_DENOM: u64 = 1_000;

/// Maximum permitted multiplier in thousandths (`100_000` = `100.0x`).
pub(crate) const MAX_MULTIPLIER_MILLIS: u32 = 100_000;

/// Minimum permitted multiplier in thousandths (`1_000` = `1.0x`).
pub(crate) const MIN_MULTIPLIER_MILLIS: u32 = 1_000;

/// Maximum number of configured per-prefix route rules (`256`).
pub(crate) const MAX_ROUTE_RULES: usize = 256;

/// Small-map linear scan threshold avoiding hashing on compact header/attribute maps (`16`).
pub(crate) const SMALL_MAP_LIMIT: usize = 16;

/// Exact excluded path count threshold above which an `XxHash3_64` set is built (`16`).
pub(crate) const EXCLUDED_SMALL_MAX: usize = 16;

/// Preformatted `Context` attribute map key for [`ADAPTIVE_TIMEOUT_ATTR`].
pub(crate) const ADAPTIVE_TIMEOUT_ATTR_MAP_KEY: &str =
    "External(\"hyperlane_plugin_adaptive_timeout.summary\")";

/// Preformatted `Context` attribute map key stashing pending HTTP/1.1 `504` enforcement metadata.
pub(crate) const PENDING_TIMEOUT_WIRE_MAP_KEY: &str =
    "External(\"hyperlane_plugin_adaptive_timeout.pending_wire\")";

/// Root path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// Canonical `retry-after` response header name.
pub(crate) const HEADER_RETRY_AFTER: &str = "retry-after";

/// Stack buffer capacity for formatting `u64` decimal values.
pub(crate) const U64_STACK_CAP: usize = 20;

/// Stack buffer capacity for zero-allocation HTTP/1.1 `504 Gateway Timeout` wire frames.
pub(crate) const WIRE_504_STACK_CAP: usize = 512;

/// Maximum decimal digits safe from `u64` multiplication overflow (`18`).
pub(crate) const FAST_U64_DIGITS_MAX: usize = 18;

/// Single-byte RFC 9110 HTTP token lookup table (`1` = valid tchar, `0` = invalid).
pub(crate) const HTTP_TOKEN_LUT: [u8; 256] = {
    let mut lut: [u8; 256] = [0u8; 256];
    let mut b: usize = 0;
    while b < 256 {
        let ch: u8 = b as u8;
        if ch.is_ascii_alphanumeric()
            || ch == b'!'
            || ch == b'#'
            || ch == b'$'
            || ch == b'%'
            || ch == b'&'
            || ch == b'\''
            || ch == b'*'
            || ch == b'+'
            || ch == b'-'
            || ch == b'.'
            || ch == b'^'
            || ch == b'_'
            || ch == b'`'
            || ch == b'|'
            || ch == b'~'
        {
            lut[b] = 1;
        }
        b += 1;
    }
    lut
};

/// Precomputed upper-bound milliseconds (`ceil(bucket_upper_bound_us(b) / 1000)`) for all 64 log2 buckets.
pub(crate) const BUCKET_UPPER_MS_LUT: [u64; HISTOGRAM_BUCKETS] = {
    let mut lut: [u64; HISTOGRAM_BUCKETS] = [0u64; HISTOGRAM_BUCKETS];
    let mut b: usize = 0;
    while b < HISTOGRAM_BUCKETS {
        let us: u64 = if b < 2 {
            b as u64
        } else {
            let msb: u32 = (b / 2) as u32;
            let base: u64 = 1u64 << msb;
            if (b & 1) == 0 {
                base + (base >> 1)
            } else {
                base << 1
            }
        };
        lut[b] = if us == 0 {
            0
        } else {
            us.saturating_add(999) / 1_000
        };
        b += 1;
    }
    lut
};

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

/// HTTP/1.1 `504 Gateway Timeout` wire status line prefix.
pub(crate) const WIRE_504_STATUS_LINE: &[u8] = b"HTTP/1.1 504 Gateway Timeout\r\ncontent-type: ";

/// HTTP/1.1 `retry-after: ` header line prefix.
pub(crate) const WIRE_RETRY_AFTER_PREFIX: &[u8] = b"\r\nretry-after: ";

/// HTTP/1.1 `content-length: ` header line prefix.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &[u8] = b"\r\ncontent-length: ";

/// HTTP/1.1 `connection: keep-alive` header line prefix.
pub(crate) const WIRE_CONNECTION_KEEP_ALIVE: &[u8] = b"\r\nconnection: keep-alive";

/// HTTP/1.1 CRLF separator.
pub(crate) const WIRE_CRLF: &[u8] = b"\r\n";

/// HTTP/1.1 header-value colon-space separator.
pub(crate) const WIRE_COLON_SP: &[u8] = b": ";

/// HTTP/1.1 end-of-headers terminator (`\r\n\r\n`).
pub(crate) const WIRE_HEADER_END: &[u8] = b"\r\n\r\n";

/// Maximum fixed-point microsecond value eligible for overflow-free `u64` EWMA blending (`2^55`).
pub(crate) const EWMA_FAST_U64_MAX: u64 = 1u64 << 55;

/// Bitflag indicating the primary adaptive timeout response header was updated in place.
pub(crate) const PAIR_FOUND_FIRST_BIT: u8 = 1;

/// Bitflag indicating the p99 adaptive response header was updated in place.
pub(crate) const PAIR_FOUND_SECOND_BIT: u8 = 2;

/// Combined bitmask indicating both adaptive response headers were updated in place.
pub(crate) const PAIR_FOUND_BOTH_MASK: u8 = PAIR_FOUND_FIRST_BIT | PAIR_FOUND_SECOND_BIT;

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII `'+'` prefix byte.
pub(crate) const BYTE_PLUS: u8 = b'+';

/// ASCII `'0'` zero digit byte.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII `'m'` millisecond unit byte.
pub(crate) const BYTE_LOWER_M: u8 = b'm';

/// ASCII `'s'` second/millisecond unit byte.
pub(crate) const BYTE_LOWER_S: u8 = b's';

/// ASCII `'S'` gRPC seconds unit byte.
pub(crate) const BYTE_UPPER_S: u8 = b'S';

/// ASCII `'M'` gRPC minutes unit byte.
pub(crate) const BYTE_UPPER_M: u8 = b'M';

/// ASCII `'H'` gRPC hours unit byte.
pub(crate) const BYTE_UPPER_H: u8 = b'H';

/// ASCII `'u'` gRPC microseconds unit byte.
pub(crate) const BYTE_LOWER_U: u8 = b'u';

/// ASCII `'n'` gRPC nanoseconds unit byte.
pub(crate) const BYTE_LOWER_N: u8 = b'n';

/// SWAR broadcast constant with the lowest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant with the highest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast constant of `0x20` for control byte scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast constant of `0x7F` for DEL byte scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// Low-latency API preset minimum timeout (`25` ms).
pub(crate) const PRESET_LOW_LATENCY_MIN_MS: u64 = 25;

/// Low-latency API preset cold-start initial timeout (`250` ms).
pub(crate) const PRESET_LOW_LATENCY_INITIAL_MS: u64 = 250;

/// Low-latency API preset maximum timeout (`2_000` ms).
pub(crate) const PRESET_LOW_LATENCY_MAX_MS: u64 = 2_000;

/// Low-latency API preset multiplier (`2_000` = `2.0x`).
pub(crate) const PRESET_LOW_LATENCY_MULTIPLIER: u32 = 2_000;

/// Strict gateway preset minimum timeout (`50` ms).
pub(crate) const PRESET_STRICT_MIN_MS: u64 = 50;

/// Strict gateway preset cold-start initial timeout (`1_000` ms).
pub(crate) const PRESET_STRICT_INITIAL_MS: u64 = 1_000;

/// Strict gateway preset maximum timeout (`5_000` ms).
pub(crate) const PRESET_STRICT_MAX_MS: u64 = 5_000;

/// Strict gateway preset multiplier (`1_800` = `1.8x`).
pub(crate) const PRESET_STRICT_MULTIPLIER: u32 = 1_800;

/// Strict gateway preset target percentile (`9_500` = `p95`).
pub(crate) const PRESET_STRICT_PERCENTILE_BPS: u16 = 9_500;

/// Strict gateway preset minimum samples (`16`).
pub(crate) const PRESET_STRICT_MIN_SAMPLES: u64 = 16;

/// Tolerant batch preset minimum timeout (`500` ms).
pub(crate) const PRESET_BATCH_MIN_MS: u64 = 500;

/// Tolerant batch preset cold-start initial timeout (`30_000` ms).
pub(crate) const PRESET_BATCH_INITIAL_MS: u64 = 30_000;

/// Tolerant batch preset maximum timeout (`120_000` ms).
pub(crate) const PRESET_BATCH_MAX_MS: u64 = 120_000;

/// Tolerant batch preset multiplier (`3_000` = `3.0x`).
pub(crate) const PRESET_BATCH_MULTIPLIER: u32 = 3_000;

/// Tolerant batch preset target percentile (`9_950` = `p99.5`).
pub(crate) const PRESET_BATCH_PERCENTILE_BPS: u16 = 9_950;

/// Tolerant batch preset minimum samples (`24`).
pub(crate) const PRESET_BATCH_MIN_SAMPLES: u64 = 24;

/// Tolerant batch preset `Retry-After` seconds (`5`).
pub(crate) const PRESET_BATCH_RETRY_AFTER_SECS: u64 = 5;

/// Debug struct label for [`AdaptiveTimeoutEngine`].
pub(crate) const DEBUG_ENGINE_NAME: &str = "AdaptiveTimeoutEngine";

/// Debug field name for `enabled`.
pub(crate) const DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field name for `monitor_only`.
pub(crate) const DEBUG_FIELD_MONITOR_ONLY: &str = "monitor_only";

/// Debug field name for `route_rule_count`.
pub(crate) const DEBUG_FIELD_ROUTE_RULES: &str = "route_rule_count";

/// Debug field name for `global_effective_ms`.
pub(crate) const DEBUG_FIELD_GLOBAL_EFFECTIVE_MS: &str = "global_effective_ms";

/// Error display message for invalid min/initial/max timeout bounds.
pub(crate) const ERR_INVALID_BOUNDS: &str =
    "adaptive timeout requires 1 <= min_timeout_ms <= initial_timeout_ms <= max_timeout_ms";

/// Error display message for invalid multiplier outside `[1000, 100000]`.
pub(crate) const ERR_INVALID_MULTIPLIER: &str =
    "adaptive timeout base_multiplier_millis must be within 1000..=100000";

/// Error display message for invalid target percentile outside `[5000, 9999]`.
pub(crate) const ERR_INVALID_PERCENTILE: &str =
    "adaptive timeout target_percentile_bps must be within 5000..=9999";

/// Error display message for invalid EWMA alpha outside `[1, 256]`.
pub(crate) const ERR_INVALID_EWMA_ALPHA: &str =
    "adaptive timeout ewma_alpha_256 must be within 1..=256";

/// Error display message for invalid rolling window size (`< min_samples` or `0`).
pub(crate) const ERR_INVALID_WINDOW: &str =
    "adaptive timeout rolling_window_samples must be non-zero and >= min_samples";

/// Error display message prefix for invalid HTTP header name.
pub(crate) const ERR_INVALID_HEADER_NAME: &str = "invalid adaptive timeout HTTP header name: ";

/// Error display message prefix for invalid HTTP path or prefix.
pub(crate) const ERR_INVALID_PATH: &str = "invalid adaptive timeout path or prefix: ";

/// Error display message prefix for duplicate route rule prefix.
pub(crate) const ERR_DUPLICATE_ROUTE_RULE: &str = "duplicate adaptive timeout route prefix: ";

/// Error display message when configured route rules exceed [`MAX_ROUTE_RULES`].
pub(crate) const ERR_TOO_MANY_ROUTE_RULES: &str =
    "adaptive timeout route rules exceed maximum limit of 256";

/// Error display message for invalid `Content-Type` header value.
pub(crate) const ERR_INVALID_CONTENT_TYPE: &str =
    "adaptive timeout content_type must be non-empty and free of control characters";

/// Error display message when [`AdaptiveTimeoutPlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "adaptive timeout plugin is already initialized";

/// Error display message when an async operation exceeds its request deadline budget.
pub(crate) const ERR_DEADLINE_EXCEEDED: &str = "adaptive request timeout budget exceeded";
