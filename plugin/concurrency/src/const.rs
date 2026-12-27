/// Context attribute key storing the active RAII [`ConcurrencyPermit`](crate::ConcurrencyPermit).
pub const ATTR_CONCURRENCY_PERMIT: &str = "hyperlane_plugin_concurrency_permit";

/// Default global maximum concurrent in-flight requests.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 1_024;

/// Default `Retry-After` header value in seconds emitted on `503 Service Unavailable`.
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 1;

/// Default rejection body emitted when concurrency capacity is saturated.
pub const DEFAULT_SHED_BODY: &[u8] = b"Service Unavailable";

/// Default `Content-Type` header emitted on shed responses.
pub const DEFAULT_SHED_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default target request latency in milliseconds for AIMD adaptive load shedding.
pub const DEFAULT_ADAPTIVE_TARGET_LATENCY_MS: u64 = 100;

/// Default EWMA smoothing denominator (alpha = 1 / 8).
pub(crate) const EWMA_SHIFT: u32 = 3;

/// Microseconds per millisecond conversion factor.
pub(crate) const MICROS_PER_MS: u64 = 1_000;

/// Microseconds per second conversion factor for fast 64-bit elapsed latency calculation.
pub(crate) const MICROS_PER_SECOND: u64 = 1_000_000;

/// Threshold above which exact exempt-path checks switch from linear slice scan to hash set.
pub(crate) const EXEMPT_SET_THRESHOLD: usize = 4;

/// Sentinel stored in compact `u32` permit slots when no prefix concurrency rule matched.
pub(crate) const NO_PREFIX_SLOT: u32 = u32::MAX;

/// ASCII forward-slash byte (`/`).
pub(crate) const ASCII_SLASH: u8 = b'/';

/// Preformatted internal map key matching `Context::set_attribute(ATTR_CONCURRENCY_PERMIT, ...)`.
pub(crate) const ATTR_CONCURRENCY_PERMIT_MAP_KEY: &str =
    "External(\"hyperlane_plugin_concurrency_permit\")";

/// Private context map key stashing a synchronous 503 shed across `try_handle_sync -> handle`.
pub(crate) const ATTR_CONCURRENCY_SHED_MAP_KEY: &str = "__hyperlane_plugin_concurrency_shed";

/// Number of cache-line-aligned counter stripes for `total_admitted` and `total_shed` (power of two).
pub(crate) const COUNTER_STRIPE_COUNT: usize = 32;

/// Maximum recycled `Arc<ConcurrencyPermitInner>` entries retained per thread.
pub(crate) const PERMIT_POOL_CAP: usize = 16;

/// Maximum recycled `(String, Arc<ConcurrencyPermit>)` context map entries retained per thread.
pub(crate) const ATTR_ENTRY_POOL_CAP: usize = 8;

/// Maximum map capacity eligible for zero-hash linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;
