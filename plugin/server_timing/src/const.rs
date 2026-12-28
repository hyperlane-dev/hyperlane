/// Canonical lowercase W3C `Server-Timing` response header name.
pub const HEADER_SERVER_TIMING: &str = "server-timing";

/// Canonical lowercase W3C `Timing-Allow-Origin` response header name.
pub const HEADER_TIMING_ALLOW_ORIGIN: &str = "timing-allow-origin";

/// Context attribute key storing per-request [`ServerTimingState`](crate::ServerTimingState).
pub const ATTR_SERVER_TIMING_STATE: &str = "hyperlane.server_timing.state";

/// Default metric name emitted for total request duration.
pub const DEFAULT_TOTAL_METRIC_NAME: &str = "total";

/// Default maximum number of custom stage metrics retained per request.
pub const DEFAULT_MAX_METRICS: usize = 16;

/// Hard upper bound on `max_metrics` per request to keep response headers bounded.
pub const MAX_ALLOWED_METRICS: usize = 64;

/// Default number of fractional decimal digits emitted for millisecond durations (`0.01 ms` resolution).
pub const DEFAULT_PRECISION_DIGITS: u8 = 2;

/// Maximum supported fractional decimal digits for millisecond durations (`0.001 ms` = `1 us`).
pub const MAX_PRECISION_DIGITS: u8 = 3;

/// Default client opt-in request header name used by [`ServerTimingPreset::InternalOnly`](crate::ServerTimingPreset::InternalOnly).
pub const DEFAULT_OPT_IN_HEADER: &str = "x-server-timing-debug";

/// Default expected value for [`DEFAULT_OPT_IN_HEADER`] in [`ServerTimingPreset::InternalOnly`](crate::ServerTimingPreset::InternalOnly).
pub const DEFAULT_OPT_IN_VALUE: &str = "1";

/// Wildcard `Timing-Allow-Origin` value granting cross-origin resource timing access.
pub const TIMING_ALLOW_ORIGIN_WILDCARD: &str = "*";

/// Preformatted `Context` attribute map key for [`ATTR_SERVER_TIMING_STATE`].
pub(crate) const ATTR_SERVER_TIMING_STATE_MAP_KEY: &str =
    "External(\"hyperlane.server_timing.state\")";

/// Number of cache-line-aligned atomic telemetry stripes eliminating false sharing.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Exact excluded path count threshold above which an `XxHash3_64` hash set replaces linear scanning.
pub(crate) const EXACT_EXEMPT_HASH_THRESHOLD: usize = 8;

/// Maximum bucket capacity for capacity-bounded linear scan avoiding SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Stack buffer capacity in bytes for zero-allocation `Server-Timing` header formatting.
pub(crate) const STACK_HEADER_CAP: usize = 512;

/// Maximum number of cleared `String` buffers retained in the per-thread metric string pool.
pub(crate) const STRING_POOL_MAX_LEN: usize = 32;

/// Maximum byte capacity eligible for retention in the per-thread metric string pool.
pub(crate) const STRING_POOL_MAX_CAP: usize = 256;

/// Maximum permitted byte length of a metric name token.
pub(crate) const MAX_METRIC_NAME_LEN: usize = 64;

/// Maximum permitted byte length of a metric description value.
pub(crate) const MAX_METRIC_DESC_LEN: usize = 128;

/// Maximum permitted byte length of a configured `Timing-Allow-Origin` header value.
pub(crate) const MAX_TAO_LEN: usize = 256;

/// Root path constant `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Comma-space separator between serialized W3C Server Timing metrics.
pub(crate) const METRIC_SEP: &[u8] = b", ";

/// Duration parameter prefix `;dur=`.
pub(crate) const PARAM_DUR_PREFIX: &[u8] = b";dur=";

/// Description parameter prefix `;desc=`.
pub(crate) const PARAM_DESC_PREFIX: &[u8] = b";desc=";

/// Escaped double-quote sequence inside quoted-string descriptions.
pub(crate) const ESC_QUOTE: &[u8] = b"\\\"";

/// Escaped backslash sequence inside quoted-string descriptions.
pub(crate) const ESC_BACKSLASH: &[u8] = b"\\\\";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII forward slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII double-quote byte (`'"'`).
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII backslash byte (`'\\'`).
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII decimal point byte (`'.'`).
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII digit `'0'` byte.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// Default description attached to `total` metric in [`ServerTimingPreset::DetailedWithOrigin`](crate::ServerTimingPreset::DetailedWithOrigin).
pub(crate) const DETAILED_TOTAL_DESC: &str = "Total Request";

/// Two-digit ASCII decimal lookup table (`00`..=`99`) for branchless integer and fractional formatting.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"\
0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";

/// SIMD high-nibble class mask for exact RFC 7230 HTTP token (`tchar`) validation.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "ssse3")
))]
pub(crate) const TCHAR_HI_LUT_SIMD: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// SIMD low-nibble class mask for exact RFC 7230 HTTP token (`tchar`) validation.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "ssse3")
))]
pub(crate) const TCHAR_LO_LUT_SIMD: [u8; 16] = [
    0x3A, 0x3F, 0x3E, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3E, 0x3E, 0x3D, 0x15, 0x34, 0x15, 0x3D, 0x1C,
];

/// Compile-time lookup table of valid RFC 7230 / RFC 9110 HTTP `tchar` token bytes.
pub(crate) const TCHAR_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        let is_alnum: bool = b.is_ascii_alphanumeric();
        let is_punct: bool = matches!(
            b,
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
        lut[i] = is_alnum || is_punct;
        i += 1;
    }
    lut
};

/// SWAR broadcast constant of `0x01` across 8 byte lanes.
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant of `0x80` across 8 byte lanes.
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast constant of `0x20` across 8 byte lanes.
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast constant of `0x7F` across 8 byte lanes.
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// SWAR broadcast constant of `'"'` (`0x22`) across 8 byte lanes.
pub(crate) const SWAR_QUOTE: u64 = 0x2222_2222_2222_2222;

/// SWAR broadcast constant of `'\\'` (`0x5C`) across 8 byte lanes.
pub(crate) const SWAR_BACKSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

/// Error display prefix for invalid configured metric token names.
pub(crate) const ERR_INVALID_METRIC_NAME_PREFIX: &str = "invalid server-timing metric name: ";

/// Error display text for invalid configured metric description strings.
pub(crate) const ERR_INVALID_DESCRIPTION: &str = "server-timing description must be printable ASCII without control bytes and within length limit";

/// Error display text for invalid configured `Timing-Allow-Origin` header values.
pub(crate) const ERR_INVALID_TAO: &str =
    "server-timing timing-allow-origin must be non-empty printable ASCII within 256 bytes";

/// Error display prefix for invalid configured opt-in header names.
pub(crate) const ERR_INVALID_OPT_IN_HEADER_PREFIX: &str =
    "invalid server-timing opt-in header name: ";

/// Error display text for invalid configured opt-in header values.
pub(crate) const ERR_INVALID_OPT_IN_VALUE: &str =
    "server-timing opt-in header value must be non-empty printable ASCII";

/// Error display prefix for invalid configured include/exclude path or prefix rules.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid server-timing path rule: ";

/// Error display text when `max_metrics` exceeds [`MAX_ALLOWED_METRICS`].
pub(crate) const ERR_INVALID_MAX_METRICS: &str = "server-timing max_metrics must not exceed 64";

/// Error display text when `precision_digits` exceeds [`MAX_PRECISION_DIGITS`].
pub(crate) const ERR_INVALID_PRECISION: &str =
    "server-timing precision_digits must be between 0 and 3";

/// Error display text when [`ServerTimingPlugin::init`](crate::ServerTimingPlugin::init) is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "server-timing plugin is already initialized";
