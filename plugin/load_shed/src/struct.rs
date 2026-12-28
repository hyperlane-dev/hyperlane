use super::*;

/// Segment-bounded route prefix rule assigning an authoritative [`LoadPriority`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct PriorityRouteRule {
    /// Segment-bounded route path prefix (for example `"/api/payments"` or `"/batch"`).
    pub(crate) prefix: String,
    /// Authoritative priority class assigned to matching requests.
    #[get(type(copy))]
    pub(crate) priority: LoadPriority,
}

/// Top-level configuration governing [`LoadShedEngine`] and [`LoadShedPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct LoadShedConfig {
    /// CoDel target request sojourn latency in milliseconds (`>= 1`).
    #[get(type(copy))]
    pub(crate) target_sojourn_ms: u64,
    /// CoDel observation interval in milliseconds (`>= 1`).
    #[get(type(copy))]
    pub(crate) interval_ms: u64,
    /// Soft in-flight concurrency threshold where deterministic RED shedding begins (`>= 1`).
    #[get(type(copy))]
    pub(crate) soft_inflight: usize,
    /// Hard in-flight concurrency ceiling where non-critical traffic is shed immediately (`>= soft_inflight`).
    #[get(type(copy))]
    pub(crate) hard_inflight: usize,
    /// When `true`, [`LoadPriority::Critical`] requests are never shed under overload.
    #[get(type(copy))]
    pub(crate) protect_critical: bool,
    /// Inbound request header name inspected when `honor_priority_header` is enabled.
    pub(crate) priority_header: String,
    /// When `true`, requests without a matching route rule may declare priority via `priority_header`.
    #[get(type(copy))]
    pub(crate) honor_priority_header: bool,
    /// Fallback priority class assigned when neither route rules nor headers classify a request.
    #[get(type(copy))]
    pub(crate) default_priority: LoadPriority,
    /// Longest-prefix-first authoritative route priority rules.
    pub(crate) route_priorities: Vec<PriorityRouteRule>,
    /// Exact request paths bypassing load shedding completely (for example `"/healthz"`).
    pub(crate) exempt_paths: Vec<String>,
    /// Emits `X-Load-Priority` and `X-Load-Shed-State` response headers when `true`.
    #[get(type(copy))]
    pub(crate) emit_headers: bool,
    /// `Retry-After` delay in seconds emitted on `503 Service Unavailable` rejections.
    #[get(type(copy))]
    pub(crate) retry_after_secs: u64,
    /// `Content-Type` header emitted on `503 Service Unavailable` rejections.
    pub(crate) reject_content_type: String,
    /// Body bytes emitted on `503 Service Unavailable` rejections.
    pub(crate) reject_body: Vec<u8>,
}

/// Point-in-time operational snapshot of [`LoadShedEngine`] telemetry and CoDel state.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct LoadShedMetricsSnapshot {
    /// Total admitted requests across all priority classes.
    #[get(type(copy))]
    pub(crate) admitted: u64,
    /// Total requests shed by the CoDel sojourn-time state machine.
    #[get(type(copy))]
    pub(crate) shed_codel: u64,
    /// Total requests shed probabilistically by the deterministic RED drop curve.
    #[get(type(copy))]
    pub(crate) shed_red: u64,
    /// Total requests shed at the hard in-flight concurrency ceiling.
    #[get(type(copy))]
    pub(crate) shed_overload: u64,
    /// Total [`LoadPriority::Critical`] requests saved from shedding by critical protection.
    #[get(type(copy))]
    pub(crate) protected_critical: u64,
    /// Current active in-flight requests tracked by the engine.
    #[get(type(copy))]
    pub(crate) in_flight: usize,
    /// `true` when CoDel is currently in its active dropping state.
    #[get(type(copy))]
    pub(crate) codel_dropping: bool,
    /// Current CoDel drop-schedule counter (`count` in `interval / sqrt(count)`).
    #[get(type(copy))]
    pub(crate) codel_drop_count: u32,
    /// Exponentially weighted moving average request sojourn time in microseconds.
    #[get(type(copy))]
    pub(crate) ewma_sojourn_us: u64,
}

/// Single cache-line-aligned per-thread telemetry counter stripe for [`LoadShedMetrics`].
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct LoadShedMetricStripe {
    /// Total admitted requests recorded on this stripe.
    pub(crate) admitted: AtomicU64,
    /// Total CoDel rejections recorded on this stripe.
    pub(crate) shed_codel: AtomicU64,
    /// Total deterministic RED rejections recorded on this stripe.
    pub(crate) shed_red: AtomicU64,
    /// Total hard-overload rejections recorded on this stripe.
    pub(crate) shed_overload: AtomicU64,
    /// Total protected critical admissions recorded on this stripe.
    pub(crate) protected_critical: AtomicU64,
}

/// 32-way sharded cache-line-aligned lock-free atomic telemetry counters for [`LoadShedEngine`].
#[derive(Debug)]
pub(crate) struct LoadShedMetrics {
    /// Per-thread counter stripes summed lazily during [`LoadShedEngine::metrics`].
    pub(crate) stripes: Box<[LoadShedMetricStripe; LOAD_SHED_METRIC_STRIPES]>,
}

/// Read-mostly cache-line-isolated CoDel drop status read on every incoming request.
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct CoDelDropState {
    /// Whether CoDel is actively shedding congested traffic.
    pub(crate) dropping: AtomicBool,
    /// CoDel drop escalation count driving `1 / sqrt(count)` control law and priority thresholds.
    pub(crate) drop_count: AtomicU32,
}

/// Cache-line-isolated lock-free Nichols-Jacobson CoDel sojourn-time state machine.
#[repr(align(128))]
#[derive(Debug)]
pub(crate) struct CoDelState {
    /// Monotonic microsecond deadline when continuous above-target sojourn enters dropping (`0` = below target).
    pub(crate) first_above_us: AtomicU64,
    /// Monotonic microsecond timestamp of the next scheduled `interval / sqrt(count)` escalation.
    pub(crate) drop_next_us: AtomicU64,
    /// EWMA request sojourn latency in microseconds (`(ewma * 7 + sample) >> 3`).
    pub(crate) ewma_sojourn_us: AtomicU64,
    /// Separate cache-line read-mostly drop state avoiding false sharing with response sojourn updates.
    pub(crate) drop_state: CoDelDropState,
}

/// Cache-line-isolated active in-flight concurrency counter preventing false sharing with CoDel state.
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct PaddedInFlight {
    /// Current active in-flight request count.
    pub(crate) count: AtomicUsize,
}

/// Compact 16-byte arena-backed route priority rule with inline 8-byte tail signature.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FlatRouteRule {
    /// Last 8 bytes of the normalized prefix (`0` when `len < 8`) for single-register rejection.
    pub(crate) tail8: u64,
    /// Byte offset into [`LoadShedEngineInner::route_bytes`].
    pub(crate) offset: u32,
    /// Byte length of the normalized prefix.
    pub(crate) len: u16,
    /// Assigned request priority class.
    pub(crate) priority: LoadPriority,
}

/// Precomputed unsigned 64-bit reciprocal divider eliminating hardware `udiv` on RED pressure paths.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FastDiv64 {
    /// Positive divisor (`>= 1`).
    pub(crate) divisor: u64,
    /// Precomputed reciprocal multiplier (`0` for power-of-two or `>= FAST_DIV_MAX`).
    pub(crate) magic: u64,
    /// Post-multiplication right shift (`u32::MAX` for fallback path).
    pub(crate) shift: u32,
}

/// Shared interior state of [`LoadShedEngine`] referenced by RAII tickets and middleware hooks.
#[derive(Debug)]
pub(crate) struct LoadShedEngineInner {
    /// Retained configuration snapshot.
    pub(crate) config: LoadShedConfig,
    /// Monotonic time origin for compact microsecond timestamps.
    pub(crate) epoch: Instant,
    /// Precomputed CoDel target sojourn latency in microseconds.
    pub(crate) target_us: u64,
    /// Precomputed CoDel observation interval in microseconds.
    pub(crate) interval_us: u64,
    /// Precomputed fast divider for RED concurrency span (`hard_inflight - soft_inflight`).
    pub(crate) red_span_div: FastDiv64,
    /// Fast flag set when neither route rules nor priority header classification is enabled.
    pub(crate) fixed_default_priority: bool,
    /// Lowercased inbound priority header name for zero-alloc lookup.
    pub(crate) priority_header_lower: String,
    /// Contiguous byte arena storing all normalized route priority prefixes without per-rule heap pointers.
    pub(crate) route_bytes: Box<[u8]>,
    /// Compact longest-prefix-first route priority descriptors indexing `route_bytes`.
    pub(crate) route_rules: Box<[FlatRouteRule]>,
    /// 256-bit mixed prefilter mask over non-root route priority rules.
    pub(crate) route_first_mask: [u64; 4],
    /// Minimum byte length across non-root route priority rules (`usize::MAX` when none).
    pub(crate) route_min_len: usize,
    /// Whether a root `"/"` route priority rule is configured.
    pub(crate) has_root_route: bool,
    /// Small linear exempt path slice when `len <= EXEMPT_HASH_THRESHOLD`.
    pub(crate) exempt_small: Box<[String]>,
    /// `O(1)` hash set of exact exempt paths when `len > EXEMPT_HASH_THRESHOLD`.
    pub(crate) exempt_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit mixed prefilter mask over non-root exempt paths.
    pub(crate) exempt_first_mask: [u64; 4],
    /// 64-bit saturating length bitmask over exact exempt paths.
    pub(crate) exempt_len_mask: u64,
    /// Minimum byte length across non-root exempt paths (`usize::MAX` when none).
    pub(crate) exempt_min_len: usize,
    /// Maximum byte length across all exempt paths (`0` when none).
    pub(crate) exempt_max_len: usize,
    /// Whether a root `"/"` exempt path is configured.
    pub(crate) has_root_exempt: bool,
    /// Cached `emit_headers` toggle avoiding cold `config` reads on every response.
    pub(crate) emit_headers: bool,
    /// Cached soft in-flight concurrency threshold avoiding cold `config` reads.
    pub(crate) soft_inflight: usize,
    /// Cached hard in-flight concurrency ceiling avoiding cold `config` reads.
    pub(crate) hard_inflight: usize,
    /// Cached critical-traffic protection toggle avoiding cold `config` reads.
    pub(crate) protect_critical: bool,
    /// Cached priority-header honor flag avoiding cold `config` reads.
    pub(crate) honor_priority_header: bool,
    /// Cached fallback priority class avoiding cold `config` reads.
    pub(crate) default_priority: LoadPriority,
    /// Prebuilt HTTP/1.1 `503 Service Unavailable` + `Retry-After` wire bytes.
    pub(crate) prebuilt_reject_wire: Vec<u8>,
    /// Prebuilt HTTP/1.1 `503 Service Unavailable` `HEAD` wire bytes (headers only).
    pub(crate) prebuilt_reject_head_wire: Box<[u8]>,
    /// Preformatted `Retry-After` decimal string for HTTP/2 and HTTP/3 fallback responses.
    pub(crate) retry_after_header: String,
    /// Fast flag indicating whether any exempt paths are configured.
    pub(crate) has_exempt_paths: bool,
    /// Fast flag indicating whether any route priority rules are configured.
    pub(crate) has_route_rules: bool,
    /// Cache-line-isolated active in-flight request counter.
    pub(crate) in_flight: PaddedInFlight,
    /// Cache-line-isolated lock-free CoDel sojourn-time state machine.
    pub(crate) codel: CoDelState,
    /// 32-way sharded lock-free atomic telemetry counters.
    pub(crate) metrics: LoadShedMetrics,
}

/// Lock-free CoDel and priority-aware deterministic RED adaptive load shedding engine.
#[derive(Clone, Debug)]
pub struct LoadShedEngine {
    /// Shared compiled engine state.
    pub(crate) inner: Arc<LoadShedEngineInner>,
}

/// Single-release interior state backing [`LoadShedTicket`].
#[derive(Debug)]
pub(crate) struct LoadShedTicketInner {
    /// Owning engine state.
    pub(crate) engine: Arc<LoadShedEngineInner>,
    /// Classified priority of the admitted request.
    pub(crate) priority: LoadPriority,
    /// Monotonic admission timestamp in microseconds since `engine.epoch`.
    pub(crate) started_at_us: u64,
    /// Atomic single-release guard preventing double accounting across hooks and `Drop`.
    pub(crate) released: AtomicBool,
}

/// Keep-alive reusable panic-safe middleware slot avoiding per-request ticket allocations and removals.
#[derive(Debug)]
pub(crate) struct ContextLoadShedSlot {
    /// Owning engine state for RAII release on drop.
    pub(crate) engine: Arc<LoadShedEngineInner>,
    /// Classified priority of the active request.
    pub(crate) priority: LoadPriority,
    /// Monotonic admission timestamp in microseconds since `engine.epoch`.
    pub(crate) started_at_us: u64,
    /// Whether an in-flight slot is currently active and must be released on completion or drop.
    pub(crate) active: bool,
    /// Whether `try_handle_sync` staged a rejection pending async flush in `handle`.
    pub(crate) rejected: bool,
}

/// Panic- and cancellation-safe RAII ticket tracking an admitted request's in-flight slot and sojourn time.
///
/// Cloning shares the same underlying ticket; calling [`LoadShedTicket::release`] or dropping the
/// final reference decrements `in_flight` and feeds the measured sojourn duration into CoDel
/// exactly once.
#[derive(Clone, Debug)]
pub struct LoadShedTicket {
    /// Shared single-release ticket state.
    pub(crate) inner: Arc<LoadShedTicketInner>,
}

/// Opt-in process-wide load-shedding plugin facade owning a shared [`LoadShedEngine`].
#[derive(Clone, Debug)]
pub struct LoadShedPlugin {
    /// Shared compiled load shedding engine.
    pub(crate) engine: LoadShedEngine,
}

/// Opt-in request middleware automatically registered at priority `-107`.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-107)]
pub struct LoadShedRequestHook;

/// Opt-in response middleware automatically registered at priority `84`.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::response_middleware(84)]
pub struct LoadShedResponseHook;
