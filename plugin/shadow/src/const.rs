/// [`Context`](hyperlane::Context) attribute key storing [`ShadowDecisionRecord`](crate::ShadowDecisionRecord).
pub const ATTR_SHADOW_DECISION: &str = "hyperlane.shadow.decision";

/// Maximum sampling rate in basis points (`10_000` = 100.00%).
pub const MAX_SAMPLE_BPS: u16 = 10_000;

/// Default sampling rate in basis points (`1_000` = 10.00%).
pub const DEFAULT_SAMPLE_BPS: u16 = 1_000;

/// Default lock-free bounded shadow dispatch queue capacity.
pub const DEFAULT_SHADOW_QUEUE_CAPACITY: usize = 1024;

/// Default maximum mirrored request body length in bytes (`64 KiB`).
pub const DEFAULT_SHADOW_MAX_BODY_BYTES: usize = 64 * 1024;

/// Default shadow target URI label attached to mirrored requests.
pub const DEFAULT_SHADOW_TARGET: &str = "http://127.0.0.1:8081";

/// Default marker header injected onto shadowed traffic and checked for loop prevention.
pub const DEFAULT_SHADOW_MARKER_HEADER: &str = "x-shadow-traffic";

/// Default target header carrying the configured shadow target label.
pub const DEFAULT_SHADOW_TARGET_HEADER: &str = "x-shadow-target";

/// Default correlation header attached to shadowed traffic.
pub const DEFAULT_SHADOW_CORRELATION_HEADER: &str = "x-shadow-correlation-id";

/// Default incoming request header reused as correlation ID when present.
pub const DEFAULT_SOURCE_CORRELATION_HEADER: &str = "x-request-id";

/// Default value stamped onto [`DEFAULT_SHADOW_MARKER_HEADER`].
pub const SHADOW_MARKER_VALUE: &str = "true";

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

/// HTTP method bitmask matching all RFC 9110 safe read-only methods (`GET`, `HEAD`, `OPTIONS`).
pub const METHOD_MASK_SAFE: u16 = METHOD_BIT_GET + METHOD_BIT_HEAD + METHOD_BIT_OPTIONS;

/// HTTP method bitmask matching all HTTP methods.
pub const METHOD_MASK_ALL: u16 = 0x03ff;

/// Default sensitive request headers stripped from shadowed traffic.
pub const DEFAULT_STRIP_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
];

/// Preformatted internal [`Context`](hyperlane::Context) map key for zero-allocation reuse of [`ShadowDecisionRecord`](crate::ShadowDecisionRecord).
pub(crate) const ATTR_SHADOW_DECISION_MAP_KEY: &str = "External(\"hyperlane.shadow.decision\")";

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Threshold above which exact excluded paths switch from linear scan to `XxHash3_64` hash lookup.
pub(crate) const EXCLUDE_SET_THRESHOLD: usize = 8;

/// Maximum header or attribute map capacity eligible for zero-hash linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum query pairs sorted on the stack without heap allocation in [`serialize_query`].
pub(crate) const STACK_QUERY_SORT_CAP: usize = 16;

/// Precomputed 2-byte lowercase hexadecimal lookup pairs for branchless correlation ID formatting.
pub(crate) const HEX_ENCODE_PAIRS: [[u8; 2]; 256] = {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut table: [[u8; 2]; 256] = [[0u8; 2]; 256];
    let mut i: usize = 0;
    while i < 256 {
        table[i] = [DIGITS[i >> 4], DIGITS[i & 0x0F]];
        i += 1;
    }
    table
};

/// SplitMix64 mixing increment constant.
pub(crate) const SPLITMIX64_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

/// SplitMix64 first multiplication constant.
pub(crate) const SPLITMIX64_MUL1: u64 = 0xbf58_476d_1ce4_e5b9;

/// SplitMix64 second multiplication constant.
pub(crate) const SPLITMIX64_MUL2: u64 = 0x94d0_49bb_1331_11eb;

/// Initial non-zero PRNG seed base.
pub(crate) const RNG_SEED_BASE: u64 = 0x517c_c1b7_2722_0a95;

/// SWAR mask with the high bit of every byte set (`0x80`).
pub(crate) const SWAR_HIGH_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR mask with every byte set to ASCII space (`0x20`).
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR mask with every byte set to ASCII DEL (`0x7f`).
pub(crate) const SWAR_DEL: u64 = 0x7f7f_7f7f_7f7f_7f7f;

/// SWAR mask with the low bit of every byte set (`0x01`).
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// HTTP/1.1 `tchar` lookup table (RFC 9110 §5.6.2) for compile-time header name validation.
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

/// Error message prefix for invalid shadow target URIs.
pub(crate) const ERR_INVALID_TARGET_PREFIX: &str = "invalid shadow target: ";

/// Error message prefix for invalid route paths or prefixes.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid shadow path or prefix: ";

/// Error message prefix for invalid HTTP header names.
pub(crate) const ERR_INVALID_HEADER_NAME_PREFIX: &str = "invalid shadow header name: ";

/// Error message prefix for invalid HTTP header values.
pub(crate) const ERR_INVALID_HEADER_VALUE_PREFIX: &str = "invalid shadow header value: ";

/// Error message for out-of-range basis-point sampling rate (`> 10_000`).
pub(crate) const ERR_INVALID_SAMPLE_RATE: &str =
    "shadow sample_bps must be within 0..=10000 basis points";

/// Error message for zero bounded dispatch queue capacity.
pub(crate) const ERR_INVALID_QUEUE_CAPACITY: &str = "shadow queue_capacity must be at least 1";

/// Error message when [`ShadowPlugin::init`](crate::ShadowPlugin::init) is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "shadow plugin already initialized";
