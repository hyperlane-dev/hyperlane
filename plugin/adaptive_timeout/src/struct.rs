use super::*;

/// Per-prefix adaptive timeout policy rule with its own independent EWMA and rolling percentile tracker.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct AdaptiveRouteRule {
    /// Segment-bounded route prefix starting with `/` (for example `"/api/v1/search"`).
    pub(crate) prefix: String,
    /// Minimum dynamic timeout clamp in milliseconds (`>= 1`).
    #[get(type(copy))]
    pub(crate) min_timeout_ms: u64,
    /// Cold-start initial timeout budget in milliseconds until `min_samples` are observed.
    #[get(type(copy))]
    pub(crate) initial_timeout_ms: u64,
    /// Maximum dynamic timeout clamp in milliseconds (`>= initial_timeout_ms`).
    #[get(type(copy))]
    pub(crate) max_timeout_ms: u64,
    /// Multiplier applied to the observed target percentile in thousandths (`2_500` = `2.5x`).
    #[get(type(copy))]
    pub(crate) base_multiplier_millis: u32,
    /// Target latency percentile in basis points (`9_900` = `p99`, `9_500` = `p95`).
    #[get(type(copy))]
    pub(crate) target_percentile_bps: u16,
    /// Minimum completed samples required before transitioning out of cold-start timeout.
    #[get(type(copy))]
    pub(crate) min_samples: u64,
    /// Fixed-point EWMA smoothing alpha out of `256` (`32` = `0.125`).
    #[get(type(copy))]
    pub(crate) ewma_alpha_256: u16,
    /// Rolling window sample cap triggering lock-free atomic histogram halving decay.
    #[get(type(copy))]
    pub(crate) rolling_window_samples: u64,
}

/// Declarative configuration compiled into an immutable lock-free [`AdaptiveTimeoutEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct AdaptiveTimeoutConfig {
    /// Global enable toggle; when `false`, hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Dry-run audit mode: tracks latency, records summary/telemetry/headers without enforcing `504`.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Global fallback minimum dynamic timeout clamp in milliseconds (`>= 1`).
    #[get(type(copy))]
    pub(crate) min_timeout_ms: u64,
    /// Global fallback cold-start timeout budget in milliseconds until `min_samples` are observed.
    #[get(type(copy))]
    pub(crate) initial_timeout_ms: u64,
    /// Global fallback maximum dynamic timeout clamp in milliseconds (`>= initial_timeout_ms`).
    #[get(type(copy))]
    pub(crate) max_timeout_ms: u64,
    /// Global fallback multiplier applied to target percentile in thousandths (`2_500` = `2.5x`).
    #[get(type(copy))]
    pub(crate) base_multiplier_millis: u32,
    /// Global fallback target percentile in basis points (`9_900` = `p99`).
    #[get(type(copy))]
    pub(crate) target_percentile_bps: u16,
    /// Global fallback minimum completed samples before leaving cold-start timeout.
    #[get(type(copy))]
    pub(crate) min_samples: u64,
    /// Global fallback fixed-point EWMA alpha out of `256` (`32` = `0.125`).
    #[get(type(copy))]
    pub(crate) ewma_alpha_256: u16,
    /// Global fallback rolling window sample cap before atomic histogram halving.
    #[get(type(copy))]
    pub(crate) rolling_window_samples: u64,
    /// Per-prefix route rules evaluated longest-prefix first with isolated latency trackers.
    pub(crate) route_rules: Vec<AdaptiveRouteRule>,
    /// Whether inbound client timeout headers (`X-Request-Timeout` / `Grpc-Timeout`) clamp the budget.
    #[get(type(copy))]
    pub(crate) honor_client_timeout: bool,
    /// Whether `Grpc-Timeout` wire header is also parsed as a fallback when primary client header is absent.
    #[get(type(copy))]
    pub(crate) honor_grpc_timeout: bool,
    /// Primary inbound client timeout header name (default `"x-request-timeout"`).
    pub(crate) client_timeout_header: String,
    /// Whether to emit `X-Adaptive-Timeout-Ms` on non-bypassed responses.
    #[get(type(copy))]
    pub(crate) emit_timeout_header: bool,
    /// Response header name carrying the active effective timeout in milliseconds.
    pub(crate) timeout_header_name: String,
    /// Whether to emit `X-Adaptive-P99-Ms` on non-bypassed responses.
    #[get(type(copy))]
    pub(crate) emit_p99_header: bool,
    /// Response header name carrying the observed target percentile latency in milliseconds.
    pub(crate) p99_header_name: String,
    /// `Retry-After` delay in seconds emitted on enforced `504 Gateway Timeout` responses.
    #[get(type(copy))]
    pub(crate) retry_after_secs: u64,
    /// `Content-Type` applied on enforced `504 Gateway Timeout` responses.
    pub(crate) timeout_content_type: String,
    /// Body bytes emitted on enforced `504 Gateway Timeout` responses (omitted on `HEAD`).
    pub(crate) timeout_body: Vec<u8>,
    /// Exact request paths excluded from adaptive timeout tracking and enforcement.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from adaptive timeout tracking and enforcement.
    pub(crate) excluded_prefixes: Vec<String>,
}

/// Per-request adaptive timeout budget summary stashed in [`Context`] under [`ADAPTIVE_TIMEOUT_ATTR`].
#[derive(Clone, Copy, Debug, Eq, Getter, PartialEq)]
pub struct AdaptiveTimeoutSummary {
    /// Monotonic instant when the request entered [`AdaptiveTimeoutRequestHook`].
    #[get(type(copy))]
    pub(crate) started_at: Instant,
    /// Monotonic instant when the effective request deadline expires.
    #[get(type(copy))]
    pub(crate) deadline: Instant,
    /// Server-computed dynamic effective timeout in milliseconds (before client clamping).
    #[get(type(copy))]
    pub(crate) effective_timeout_ms: u64,
    /// Final applied request budget in milliseconds (after optional client clamping).
    #[get(type(copy))]
    pub(crate) budget_ms: u64,
    /// Observed rolling target percentile latency in milliseconds (`0` during cold start).
    #[get(type(copy))]
    pub(crate) p99_ms: u64,
    /// Observed fixed-point EWMA latency in milliseconds (`0` during cold start).
    #[get(type(copy))]
    pub(crate) ewma_ms: u64,
    /// Client-requested timeout in milliseconds if an inbound header was parsed.
    #[get(type(copy))]
    pub(crate) client_requested_ms: Option<u64>,
    /// Matched route rule index (`None` for the global tracker).
    #[get(type(copy))]
    pub(crate) rule_index: Option<usize>,
    /// Final adaptive timeout action recorded for this request.
    #[get(type(copy))]
    pub(crate) action: AdaptiveTimeoutAction,
    /// Whether the request exceeded its deadline by response completion.
    #[get(type(copy))]
    pub(crate) timed_out: bool,
    /// Whether `monitor_only` prevented enforcing `504 Gateway Timeout`.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Whether the request was bypassed due to disabled config or exclusion rules.
    #[get(type(copy))]
    pub(crate) bypassed: bool,
}

/// Point-in-time snapshot of one latency tracker's learned EWMA, percentile, and effective timeout.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct AdaptiveTrackerMetrics {
    /// Total completed latency samples recorded since startup.
    #[get(type(copy))]
    pub(crate) total_samples: u64,
    /// Current effective timeout budget in milliseconds.
    #[get(type(copy))]
    pub(crate) effective_timeout_ms: u64,
    /// Current rolling target percentile latency in milliseconds.
    #[get(type(copy))]
    pub(crate) p99_ms: u64,
    /// Current EWMA latency in milliseconds.
    #[get(type(copy))]
    pub(crate) ewma_ms: u64,
    /// `true` while fewer than `min_samples` have been recorded.
    #[get(type(copy))]
    pub(crate) in_cold_start: bool,
}

/// Point-in-time aggregated telemetry snapshot reported by [`AdaptiveTimeoutEngine::stats`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct AdaptiveTimeoutStats {
    /// Total requests inspected by the request hook.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Requests bypassed due to disabled config or excluded path/prefix.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Requests served under cold-start `initial_timeout_ms`.
    #[get(type(copy))]
    pub(crate) cold_start_requests: u64,
    /// Requests assigned a dynamically computed adaptive timeout.
    #[get(type(copy))]
    pub(crate) adaptive_requests: u64,
    /// Requests whose effective budget was tightened by a client deadline header.
    #[get(type(copy))]
    pub(crate) client_clamped: u64,
    /// Completed latency samples recorded into rolling trackers.
    #[get(type(copy))]
    pub(crate) samples_recorded: u64,
    /// Expired requests enforced with `504 Gateway Timeout`.
    #[get(type(copy))]
    pub(crate) timeouts_enforced: u64,
    /// Expired requests observed in `monitor_only` mode without enforcing `504`.
    #[get(type(copy))]
    pub(crate) monitor_observations: u64,
    /// Responses carrying emitted adaptive timeout or p99 headers.
    #[get(type(copy))]
    pub(crate) headers_emitted: u64,
    /// Requests matched to a dedicated per-prefix route rule.
    #[get(type(copy))]
    pub(crate) route_rule_hits: u64,
    /// Requests evaluated by the global fallback tracker.
    #[get(type(copy))]
    pub(crate) global_fallback_hits: u64,
}

/// Validated numeric parameters governing one [`AdaptiveLatencyTracker`].
#[derive(Clone, Copy)]
pub(crate) struct TrackerParams {
    /// Minimum dynamic timeout clamp in milliseconds.
    pub(crate) min_timeout_ms: u64,
    /// Cold-start initial timeout budget in milliseconds.
    pub(crate) initial_timeout_ms: u64,
    /// Maximum dynamic timeout clamp in milliseconds.
    pub(crate) max_timeout_ms: u64,
    /// Multiplier in thousandths (`2_500` = `2.5x`).
    pub(crate) base_multiplier_millis: u32,
    /// Target percentile in basis points (`9_900` = `p99`).
    pub(crate) target_percentile_bps: u16,
    /// Minimum completed samples before leaving cold-start mode.
    pub(crate) min_samples: u64,
    /// Fixed-point EWMA smoothing alpha in `1..=256`.
    pub(crate) ewma_alpha_256: u16,
    /// Rolling window sample cap before atomic halving decay.
    pub(crate) rolling_window_samples: u64,
}

/// Cache-line-aligned group of 8 atomic latency histogram buckets eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct HistogramBucketGroup {
    /// Eight half-octave log2 latency counters sharing one 128-byte cache line.
    pub(crate) counts: [AtomicU64; BUCKETS_PER_GROUP],
}

/// Lock-free fixed-point EWMA and rolling 64-bucket log2 latency histogram tracker.
#[repr(align(128))]
pub(crate) struct AdaptiveLatencyTracker {
    /// Minimum dynamic timeout clamp in milliseconds.
    pub(crate) min_timeout_ms: u64,
    /// Maximum dynamic timeout clamp in milliseconds.
    pub(crate) max_timeout_ms: u64,
    /// Multiplier in thousandths (`2_500` = `2.5x`).
    pub(crate) base_multiplier_millis: u64,
    /// Target percentile in basis points (`9_900` = `p99`).
    pub(crate) target_percentile_bps: u64,
    /// Minimum completed samples before leaving cold-start mode.
    pub(crate) min_samples: u64,
    /// Fixed-point EWMA smoothing alpha in `1..=256`.
    pub(crate) ewma_alpha_256: u64,
    /// Rolling window sample cap before atomic halving decay.
    pub(crate) rolling_window_samples: u64,
    /// Monotonic total completed samples observed.
    pub(crate) total_samples: AtomicU64,
    /// Snapshot of `total_samples` at the previous rolling window halving decay.
    pub(crate) last_decay_total: AtomicU64,
    /// Fixed-point EWMA latency in microseconds scaled by `<< 8` (`0` before first sample).
    pub(crate) ewma_us_fp: AtomicU64,
    /// Cached target percentile latency in milliseconds for lock-free `O(1)` reads.
    pub(crate) cached_p99_ms: AtomicU64,
    /// Cached EWMA latency in milliseconds for lock-free `O(1)` reads.
    pub(crate) cached_ewma_ms: AtomicU64,
    /// Cached effective timeout in milliseconds for single-load request hot paths.
    pub(crate) cached_effective_ms: AtomicU64,
    /// 64 half-octave log2 latency histogram buckets partitioned into 8 cache-line-aligned groups.
    pub(crate) groups: [HistogramBucketGroup; HISTOGRAM_GROUPS],
}

/// Compiled per-prefix adaptive timeout route rule owning an isolated latency tracker.
pub(crate) struct CompiledAdaptiveRouteRule {
    /// Normalized segment-bounded path prefix.
    pub(crate) prefix: Box<str>,
    /// `true` when `prefix` is the root catch-all `"/"`.
    pub(crate) is_root: bool,
    /// Dedicated lock-free latency tracker for this route prefix.
    pub(crate) tracker: AdaptiveLatencyTracker,
}

/// Cache-line-aligned atomic telemetry stripe fusing route/outcome and sample/header dimensions into single RMWs.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct AdaptiveTelemetryStripe {
    /// Bypassed requests.
    pub(crate) bypassed: AtomicU64,
    /// Route-rule matched cold-start requests.
    pub(crate) route_cold: AtomicU64,
    /// Route-rule matched adaptive requests.
    pub(crate) route_adaptive: AtomicU64,
    /// Route-rule matched client-clamped requests.
    pub(crate) route_clamped: AtomicU64,
    /// Global-fallback cold-start requests.
    pub(crate) global_cold: AtomicU64,
    /// Global-fallback adaptive requests.
    pub(crate) global_adaptive: AtomicU64,
    /// Global-fallback client-clamped requests.
    pub(crate) global_clamped: AtomicU64,
    /// Recorded latency samples without response header emission.
    pub(crate) samples_no_header: AtomicU64,
    /// Enforced `504 Gateway Timeout` responses.
    pub(crate) timeouts_enforced: AtomicU64,
    /// Monitor-only timeout observations.
    pub(crate) monitor_observations: AtomicU64,
    /// Responses carrying adaptive timeout/p99 headers (also count as recorded samples).
    pub(crate) headers_emitted: AtomicU64,
}

/// Pending HTTP/1.1 `504 Gateway Timeout` flush payload stashed between `try_handle_sync` and `handle`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PendingTimeoutWire {
    /// Active budget in milliseconds emitted in `X-Adaptive-Timeout-Ms`.
    pub(crate) budget_ms: u64,
    /// `true` when the originating request method is `HEAD` (omit body).
    pub(crate) is_head: bool,
}

/// Shared immutable runtime state backing [`AdaptiveTimeoutEngine`].
pub(crate) struct AdaptiveTimeoutEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Monitor-only dry-run audit toggle.
    pub(crate) monitor_only: bool,
    /// Global fallback latency tracker.
    pub(crate) global_tracker: AdaptiveLatencyTracker,
    /// Longest-prefix-first per-prefix route rules.
    pub(crate) route_rules: Box<[CompiledAdaptiveRouteRule]>,
    /// 256-bit prefilter mask over byte 1 of non-root route rule prefixes.
    pub(crate) route_prefix_mask: [u64; 4],
    /// Whether a root `"/"` route rule exists.
    pub(crate) has_root_route_rule: bool,
    /// Minimum non-root route rule prefix byte length.
    pub(crate) min_route_prefix_len: usize,
    /// Whether inbound client timeout headers clamp the request budget.
    pub(crate) honor_client_timeout: bool,
    /// Whether `Grpc-Timeout` is parsed as fallback client timeout header.
    pub(crate) honor_grpc_timeout: bool,
    /// Lowercased primary inbound client timeout header name.
    pub(crate) client_timeout_header_lower: Box<str>,
    /// Whether to emit the effective timeout response header.
    pub(crate) emit_timeout_header: bool,
    /// Lowercased effective timeout response header name.
    pub(crate) timeout_header_lower: Box<str>,
    /// Whether to emit the observed p99 latency response header.
    pub(crate) emit_p99_header: bool,
    /// Lowercased p99 latency response header name.
    pub(crate) p99_header_lower: Box<str>,
    /// Preformatted `Retry-After` ASCII decimal string.
    pub(crate) retry_after_str: Box<str>,
    /// Validated `Content-Type` header for `504 Gateway Timeout` responses.
    pub(crate) timeout_content_type: Box<str>,
    /// Body bytes for `504 Gateway Timeout` responses.
    pub(crate) timeout_body: Box<[u8]>,
    /// Pre-serialized HTTP/1.1 `504` wire prefix (`status + content-type + retry-after + content-length + keep-alive + \r\n<timeout_hdr>: `).
    pub(crate) wire_504_prefix: Box<[u8]>,
    /// Fast flag indicating whether any path or prefix exclusions exist.
    pub(crate) has_exclusions: bool,
    /// Compact linear exact excluded paths (`len <= EXCLUDED_SMALL_MAX`).
    pub(crate) excluded_small: Box<[Box<str>]>,
    /// Hash set of exact excluded paths (`len > EXCLUDED_SMALL_MAX`).
    pub(crate) excluded_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit prefilter mask over byte 1 of non-root exact excluded paths.
    pub(crate) excluded_first_mask: [u64; 4],
    /// 64-bit length bitmask over exact excluded paths.
    pub(crate) excluded_len_mask: u64,
    /// Minimum exact excluded path byte length.
    pub(crate) min_excluded_len: usize,
    /// Maximum exact excluded path byte length.
    pub(crate) max_excluded_len: usize,
    /// Normalized segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit prefilter mask over byte 1 of non-root excluded prefixes.
    pub(crate) excluded_prefix_mask: [u64; 4],
    /// Whether root `"/"` is in excluded prefixes.
    pub(crate) has_root_excluded_prefix: bool,
    /// Minimum non-root excluded prefix byte length.
    pub(crate) min_excluded_prefix_len: usize,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[AdaptiveTelemetryStripe; TELEMETRY_STRIPES]>,
}

/// Thread-safe cloneable handle to a compiled zero-overhead adaptive timeout engine.
#[derive(Clone)]
pub struct AdaptiveTimeoutEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<AdaptiveTimeoutEngineInner>,
}

/// Zero-sized namespace exposing [`AdaptiveTimeoutPlugin`] lifecycle, budget helpers, and telemetry APIs.
pub struct AdaptiveTimeoutPlugin;

/// Auto-registered request middleware (`order = -162`) computing dynamic EWMA/p99 request deadlines.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-162)]
pub struct AdaptiveTimeoutRequestHook;

/// Auto-registered response middleware (`order = -4`) observing request latency, emitting headers, and enforcing `504` timeouts.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-4)]
pub struct AdaptiveTimeoutResponseHook;
