/// Default inbound request header carrying caller priority hints.
pub const DEFAULT_PRIORITY_HEADER: &str = "x-request-priority";

/// Optional response header reporting the classified request priority class.
pub const HEADER_X_LOAD_PRIORITY: &str = "x-load-priority";

/// Optional response header reporting active CoDel load-shedding state (`normal` or `dropping`).
pub const HEADER_X_LOAD_SHED_STATE: &str = "x-load-shed-state";

/// Default CoDel target sojourn latency in milliseconds (`20` ms).
pub const DEFAULT_TARGET_SOJOURN_MS: u64 = 20;

/// Default CoDel observation interval in milliseconds (`100` ms).
pub const DEFAULT_CODEL_INTERVAL_MS: u64 = 100;

/// Default soft in-flight concurrency threshold where deterministic RED shedding begins.
pub const DEFAULT_SOFT_INFLIGHT: usize = 512;

/// Default hard in-flight concurrency ceiling where non-critical requests are shed immediately.
pub const DEFAULT_HARD_INFLIGHT: usize = 1024;

/// Default `Retry-After` header delay in seconds emitted on `503 Service Unavailable` responses.
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 1;

/// Default `Content-Type` header emitted on `503 Service Unavailable` responses.
pub const DEFAULT_LOAD_SHED_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default body bytes emitted on `503 Service Unavailable` responses.
pub const DEFAULT_LOAD_SHED_REJECT_BODY: &[u8] = b"Service Overloaded";

/// Number of cache-line-aligned per-thread telemetry counter stripes (power of two).
pub(crate) const LOAD_SHED_METRIC_STRIPES: usize = 32;

/// Bitmask mapping stripe assignments into `0..LOAD_SHED_METRIC_STRIPES`.
pub(crate) const LOAD_SHED_STRIPE_MASK: usize = LOAD_SHED_METRIC_STRIPES - 1;

/// Exact exempt path count above which lookup switches from linear scan to `O(1)` hash set.
pub(crate) const EXEMPT_HASH_THRESHOLD: usize = 4;

/// Microseconds per millisecond conversion factor.
pub(crate) const MICROS_PER_MS: u64 = 1_000;

/// Basis-point denominator (`10_000` = 100.00%) for integer RED drop curves.
pub(crate) const RED_BASIS_POINTS: u64 = 10_000;

/// SplitMix64 mixing increment constant for deterministic lock-free RED hashing.
pub(crate) const SPLITMIX64_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

/// SplitMix64 first avalanche multiplier.
pub(crate) const SPLITMIX64_MUL1: u64 = 0xbf58_476d_1ce4_e5b9;

/// SplitMix64 second avalanche multiplier.
pub(crate) const SPLITMIX64_MUL2: u64 = 0x94d0_49bb_1331_11eb;

/// CoDel drop-count threshold at which `Low` requests begin shedding.
pub(crate) const CODEL_SHED_LOW_COUNT: u32 = 2;

/// CoDel drop-count threshold at which `Normal` requests begin shedding.
pub(crate) const CODEL_SHED_NORMAL_COUNT: u32 = 4;

/// CoDel drop-count threshold at which `High` requests begin shedding.
pub(crate) const CODEL_SHED_HIGH_COUNT: u32 = 8;

/// CoDel drop-count threshold at which unprotected `Critical` requests begin shedding.
pub(crate) const CODEL_SHED_CRITICAL_COUNT: u32 = 16;

/// Private context attribute key storing the active keep-alive load-shedding slot.
pub(crate) const ATTR_LOAD_SHED_TICKET: &str = "__hyperlane_plugin_load_shed_ticket";

/// Root path slash literal.
pub(crate) const PATH_SLASH: &str = "/";

/// Root path slash character.
pub(crate) const PATH_SLASH_CHAR: char = '/';

/// Root path slash byte.
pub(crate) const PATH_SLASH_BYTE: u8 = b'/';

/// Canonical lowercase label for [`crate::LoadPriority::Background`].
pub(crate) const PRIORITY_BACKGROUND: &str = "background";

/// Canonical lowercase label for [`crate::LoadPriority::Low`].
pub(crate) const PRIORITY_LOW: &str = "low";

/// Canonical lowercase label for [`crate::LoadPriority::Normal`].
pub(crate) const PRIORITY_NORMAL: &str = "normal";

/// Canonical lowercase label for [`crate::LoadPriority::High`].
pub(crate) const PRIORITY_HIGH: &str = "high";

/// Canonical lowercase label for [`crate::LoadPriority::Critical`].
pub(crate) const PRIORITY_CRITICAL: &str = "critical";

/// Canonical lowercase label for [`crate::LoadShedReason::CoDel`].
pub(crate) const REASON_CODEL: &str = "codel";

/// Canonical lowercase label for [`crate::LoadShedReason::Red`].
pub(crate) const REASON_RED: &str = "red";

/// Canonical lowercase label for [`crate::LoadShedReason::Overload`].
pub(crate) const REASON_OVERLOAD: &str = "overload";

/// Header value emitted in `X-Load-Shed-State` when CoDel is not dropping.
pub(crate) const STATE_LABEL_NORMAL: &str = "normal";

/// Header value emitted in `X-Load-Shed-State` when CoDel is actively dropping.
pub(crate) const STATE_LABEL_DROPPING: &str = "dropping";

/// Maximum map capacity scanned linearly to avoid SipHash overhead on small header/attribute tables.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Upper bound below which precomputed 64-bit reciprocal division is exact.
pub(crate) const FAST_DIV_MAX: u64 = 1u64 << 62;
