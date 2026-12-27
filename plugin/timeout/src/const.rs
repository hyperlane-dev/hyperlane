/// Context attribute key storing the active [`RequestDeadline`].
pub const ATTR_REQUEST_DEADLINE: &str = "hyperlane_plugin_timeout.deadline";

/// Default global request timeout budget in milliseconds (`30_000` ms).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Default inbound header parsed for client-requested tighter deadlines (`x-request-timeout`).
pub const DEFAULT_TIMEOUT_HEADER: &str = "x-request-timeout";

/// Optional response header recording remaining request budget in milliseconds (`x-timeout-remaining-ms`).
pub const HEADER_TIMEOUT_REMAINING_MS: &str = "x-timeout-remaining-ms";

/// Default `Content-Type` for expired deadline responses.
pub const DEFAULT_TIMEOUT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default JSON body emitted when a request deadline expires.
pub const DEFAULT_TIMEOUT_BODY: &[u8] =
    br#"{"error":"gateway_timeout","message":"request deadline exceeded"}"#;

/// Error message returned when [`TimeoutPlugin::timeout_future`] expires.
pub(crate) const ERR_DEADLINE_EXCEEDED: &str = "request deadline exceeded";

/// Root slash path constant.
pub(crate) const ROOT_SLASH: &str = "/";

/// Preformatted internal map key for zero-allocation lookup/update of [`RequestDeadline`].
pub(crate) const ATTR_REQUEST_DEADLINE_MAP_KEY: &str =
    "External(\"hyperlane_plugin_timeout.deadline\")";

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum decimal digits guaranteed never to overflow `u64` (`10^18 - 1 < u64::MAX`).
pub(crate) const FAST_U64_DIGITS_MAX: usize = 18;

/// Stack buffer capacity for formatting `u64` decimal values.
pub(crate) const U64_STACK_BUF_LEN: usize = 20;

/// ASCII lowercase `'m'` byte for millisecond unit suffix matching.
pub(crate) const BYTE_LOWER_M: u8 = b'm';

/// ASCII lowercase `'s'` byte for second/millisecond unit suffix matching.
pub(crate) const BYTE_LOWER_S: u8 = b's';

/// ASCII `'+'` byte prefix accepted by unsigned integer parsers.
pub(crate) const BYTE_PLUS: u8 = b'+';

/// ASCII `'0'` digit zero byte.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// Reciprocal multiplier for branchless `u32` division by `100` (`ceil(2^37 / 100)`).
pub(crate) const RECIP_DIV100_MUL: u64 = 0x51EB_851F;

/// Right-shift applied after [`RECIP_DIV100_MUL`] multiplication.
pub(crate) const RECIP_DIV100_SHIFT: u32 = 37;

/// Upper bound below which 32-bit reciprocal division by `100` is exact.
pub(crate) const FAST_DIV100_MAX: u64 = u32::MAX as u64;

/// Two-digit ASCII decimal lookup pairs for `00..=99` remaining-budget header formatting.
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
