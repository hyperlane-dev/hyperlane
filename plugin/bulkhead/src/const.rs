/// [`hyperlane::Context`] attribute key storing the active RAII [`crate::BulkheadPermit`].
pub const ATTR_BULKHEAD_PERMIT: &str = "hyperlane.bulkhead.permit";

/// Diagnostic response header naming the bulkhead partition that served the request.
pub const HEADER_BULKHEAD_PARTITION: &str = "x-bulkhead-partition";

/// Diagnostic response header reporting active in-flight permits in the matched partition.
pub const HEADER_BULKHEAD_INFLIGHT: &str = "x-bulkhead-inflight";

/// Default name assigned to the fallback global bulkhead partition.
pub const DEFAULT_PARTITION_NAME: &str = "default";

/// Default maximum concurrent permits per partition when not overridden.
pub const DEFAULT_MAX_CONCURRENT: usize = 64;

/// Default `Retry-After` header delay in seconds emitted on `503 Service Unavailable` rejections.
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 1;

/// Default target request latency in milliseconds for AIMD adaptive concurrency control.
pub const DEFAULT_ADAPTIVE_TARGET_LATENCY_MS: u64 = 100;

/// Default `Content-Type` header emitted on bulkhead rejection responses.
pub const DEFAULT_BULKHEAD_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default response body emitted on bulkhead rejection responses.
pub const DEFAULT_BULKHEAD_REJECT_BODY: &[u8] = b"Service Unavailable: bulkhead saturated";

/// Internal context attribute key flagging a synchronous immediate rejection staged by `try_handle_sync`.
pub(crate) const ATTR_BULKHEAD_REJECT_PENDING: &str = "hyperlane.bulkhead.reject_pending";

/// Preformatted `Context` attribute map key matching `Context::set_attribute(ATTR_BULKHEAD_PERMIT, ...)`.
pub(crate) const ATTR_BULKHEAD_PERMIT_MAP_KEY: &str = "External(\"hyperlane.bulkhead.permit\")";

/// ASCII `'0'` byte used for zero-allocation stack integer formatting.
pub(crate) const ASCII_ZERO: u8 = b'0';

/// Number of cache-line-aligned per-thread telemetry counter stripes (power of two).
pub(crate) const BULKHEAD_METRIC_STRIPES: usize = 32;

/// Maximum inline exempt paths scanned linearly before switching to an `O(1)` hash set.
pub(crate) const EXEMPT_HASH_THRESHOLD: usize = 4;

/// Canonical display label for [`crate::BulkheadRejectReason::QueueFull`].
pub(crate) const LABEL_REJECT_QUEUE_FULL: &str = "queue_full";

/// Canonical display label for [`crate::BulkheadRejectReason::WaitTimeout`].
pub(crate) const LABEL_REJECT_WAIT_TIMEOUT: &str = "wait_timeout";

/// Root path literal used during prefix normalization.
pub(crate) const PATH_SLASH: &str = "/";

/// Trailing slash character trimmed during prefix normalization.
pub(crate) const PATH_SLASH_CHAR: char = '/';

/// Separator byte checked for segment-bounded prefix matching.
pub(crate) const PATH_SLASH_BYTE: u8 = b'/';

/// Microseconds per millisecond conversion factor for latency thresholds.
pub(crate) const MICROS_PER_MS: u64 = 1_000;

/// Percentage denominator for AIMD multiplicative decrease calculations.
pub(crate) const PERCENT_DENOMINATOR: usize = 100;

/// Fixed-point denominator shift for EWMA latency smoothing (`alpha = 1/8`).
pub(crate) const EWMA_SHIFT: u64 = 3;

/// EWMA previous-sample retention numerator (`7/8`).
pub(crate) const EWMA_RETAIN_WEIGHT: u64 = 7;

/// Minimum adaptive decrease percentage.
pub(crate) const MIN_DECREASE_PERCENT: usize = 1;

/// Maximum adaptive decrease percentage.
pub(crate) const MAX_DECREASE_PERCENT: usize = 99;

/// Maximum map capacity scanned linearly to avoid SipHash overhead on small header/attribute tables.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum tenant routes stored in a flat linear slice before switching to `HashMapXxHash3_64`.
pub(crate) const TENANT_LINEAR_THRESHOLD: usize = 8;

/// Reciprocal multiplier for branchless `u32` division by `100` (`ceil(2^37 / 100)`).
pub(crate) const RECIP_DIV100_MUL: u64 = 0x51EB_851F;

/// Right-shift applied after [`RECIP_DIV100_MUL`] multiplication.
pub(crate) const RECIP_DIV100_SHIFT: u32 = 37;

/// Upper bound below which 32-bit reciprocal division by `100` is exact.
pub(crate) const FAST_DIV100_MAX: usize = u32::MAX as usize;

/// Two-digit ASCII decimal lookup pairs for zero-allocation stack integer formatting.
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
