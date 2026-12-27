use super::*;

/// Per-prefix hedged request route rule owning an isolated 32-bucket latency histogram and hedge token budget.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct HedgedRouteRule {
    /// Segment-bounded route prefix starting with `/` (for example `"/api/v1/catalog"`).
    pub(crate) prefix: String,
    /// Delay calculation strategy (`Adaptive` histogram quantile or `Fixed` constant delay).
    #[get(type(copy))]
    pub(crate) delay_mode: HedgeDelayMode,
    /// Minimum adaptive hedge delay clamp in milliseconds (`>= 1`).
    #[get(type(copy))]
    pub(crate) min_hedge_delay_ms: u64,
    /// Cold-start adaptive delay or constant fixed hedge delay in milliseconds.
    #[get(type(copy))]
    pub(crate) initial_hedge_delay_ms: u64,
    /// Maximum adaptive hedge delay clamp in milliseconds (`>= initial_hedge_delay_ms`).
    #[get(type(copy))]
    pub(crate) max_hedge_delay_ms: u64,
    /// Target latency quantile in basis points (`9_500` = `p95`, `9_900` = `p99`).
    #[get(type(copy))]
    pub(crate) target_quantile_bps: u16,
    /// Minimum completed samples before leaving cold-start delay in adaptive mode.
    #[get(type(copy))]
    pub(crate) min_samples: u64,
    /// Rolling window sample cap triggering lock-free atomic histogram halving decay.
    #[get(type(copy))]
    pub(crate) rolling_window_samples: u64,
    /// Maximum hedge traffic ratio in basis points (`1_000` = 10% of eligible requests).
    #[get(type(copy))]
    pub(crate) max_hedge_ratio_bps: u16,
    /// Token-bucket burst capacity in whole hedge permits.
    #[get(type(copy))]
    pub(crate) budget_burst_tokens: u64,
    /// Maximum concurrent in-flight hedge attempts for this route tier.
    #[get(type(copy))]
    pub(crate) max_inflight_hedges: u64,
    /// Request deadline budget in milliseconds for this route tier.
    #[get(type(copy))]
    pub(crate) deadline_budget_ms: u64,
    /// Maximum total attempts (`2..=4`) permitted per request on this route tier.
    #[get(type(copy))]
    pub(crate) max_attempts: u8,
}

/// Declarative configuration compiled into an immutable lock-free [`HedgedRequestEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct HedgedRequestConfig {
    /// Global enable toggle; when `false`, hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Dry-run audit mode: tracks latencies and evaluates eligibility without permitting live hedges.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Global fallback delay calculation strategy (`Adaptive` or `Fixed`).
    #[get(type(copy))]
    pub(crate) delay_mode: HedgeDelayMode,
    /// Global fallback minimum adaptive hedge delay in milliseconds (`>= 1`).
    #[get(type(copy))]
    pub(crate) min_hedge_delay_ms: u64,
    /// Global fallback cold-start or fixed hedge delay in milliseconds.
    #[get(type(copy))]
    pub(crate) initial_hedge_delay_ms: u64,
    /// Global fallback maximum adaptive hedge delay in milliseconds (`>= initial_hedge_delay_ms`).
    #[get(type(copy))]
    pub(crate) max_hedge_delay_ms: u64,
    /// Global fallback target latency quantile in basis points (`9_500` = `p95`).
    #[get(type(copy))]
    pub(crate) target_quantile_bps: u16,
    /// Global fallback minimum completed samples before leaving cold-start mode.
    #[get(type(copy))]
    pub(crate) min_samples: u64,
    /// Global fallback rolling window sample cap before atomic histogram halving decay.
    #[get(type(copy))]
    pub(crate) rolling_window_samples: u64,
    /// Global fallback maximum hedge ratio in basis points (`1_000` = 10%).
    #[get(type(copy))]
    pub(crate) max_hedge_ratio_bps: u16,
    /// Global fallback token-bucket burst capacity in whole hedge permits.
    #[get(type(copy))]
    pub(crate) budget_burst_tokens: u64,
    /// Global fallback maximum concurrent in-flight hedge attempts.
    #[get(type(copy))]
    pub(crate) max_inflight_hedges: u64,
    /// Global fallback request deadline budget in milliseconds.
    #[get(type(copy))]
    pub(crate) deadline_budget_ms: u64,
    /// Global fallback maximum total attempts (`2..=4`).
    #[get(type(copy))]
    pub(crate) max_attempts: u8,
    /// Bitmask of safe/idempotent HTTP methods eligible for hedging (defaults to `GET | HEAD | OPTIONS`).
    #[get(type(copy))]
    pub(crate) allowed_methods: u16,
    /// When `true`, allows `POST` and `PUT` requests carrying a non-empty idempotency key header.
    #[get(type(copy))]
    pub(crate) allow_idempotent_writes: bool,
    /// Inbound header name checked for idempotent write opt-in (default `"idempotency-key"`).
    pub(crate) idempotency_key_header: String,
    /// When `true`, emits `X-Hedge-*` coordination metadata headers on responses.
    #[get(type(copy))]
    pub(crate) emit_headers: bool,
    /// Per-prefix route rules evaluated longest-prefix first with isolated latency tiers.
    pub(crate) route_rules: Vec<HedgedRouteRule>,
    /// Exact request paths excluded from hedging and latency observation.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from hedging and latency observation.
    pub(crate) excluded_prefixes: Vec<String>,
}

/// Per-request hedging coordination metadata stashed in [`Context`] under [`HEDGED_REQUEST_ATTR`].
#[derive(Clone, Copy, Debug, Eq, Getter, PartialEq)]
pub struct HedgedRequestSummary {
    /// Monotonic instant when the request entered [`HedgedRequestHook`].
    #[get(type(copy))]
    pub(crate) started_at: Instant,
    /// Monotonic instant when the request deadline budget expires.
    #[get(type(copy))]
    pub(crate) deadline: Instant,
    /// Selected hedge trigger delay in milliseconds for this request.
    #[get(type(copy))]
    pub(crate) hedge_delay_ms: u64,
    /// Configured request deadline budget in milliseconds.
    #[get(type(copy))]
    pub(crate) deadline_budget_ms: u64,
    /// Remaining whole hedge tokens observed on the route tier at request entry.
    #[get(type(copy))]
    pub(crate) budget_remaining: u64,
    /// Incoming or assigned hedge attempt number (`1` = primary, `>= 2` = upstream hedge probe).
    #[get(type(copy))]
    pub(crate) attempt_number: u8,
    /// Maximum total attempts permitted for this request.
    #[get(type(copy))]
    pub(crate) max_attempts: u8,
    /// Matched route rule index (`None` for the global fallback tier).
    #[get(type(copy))]
    pub(crate) rule_index: Option<usize>,
    /// Active delay mode (`Adaptive` or `Fixed`).
    #[get(type(copy))]
    pub(crate) delay_mode: HedgeDelayMode,
    /// Evaluated eligibility classification for this request.
    #[get(type(copy))]
    pub(crate) eligibility: HedgeEligibility,
    /// `true` when `monitor_only` dry-run mode was active.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// `true` when the request was eligible via `Idempotency-Key` opt-in on `POST`/`PUT`.
    #[get(type(copy))]
    pub(crate) idempotent_write_opt_in: bool,
}

/// Point-in-time snapshot of one route tier's latency histogram and atomic hedge token budget.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct HedgeTierSnapshot {
    /// Total completed latency samples recorded on this tier.
    #[get(type(copy))]
    pub(crate) total_samples: u64,
    /// Current active hedge delay in milliseconds.
    #[get(type(copy))]
    pub(crate) hedge_delay_ms: u64,
    /// Current remaining whole hedge tokens in the sliding-window budget.
    #[get(type(copy))]
    pub(crate) budget_remaining: u64,
    /// Current active in-flight hedged attempts on this tier.
    #[get(type(copy))]
    pub(crate) inflight_hedges: u64,
    /// `true` while adaptive mode has fewer than `min_samples` observations.
    #[get(type(copy))]
    pub(crate) in_cold_start: bool,
}

/// Point-in-time aggregated telemetry snapshot reported by [`HedgedRequestEngine::stats`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct HedgedRequestStats {
    /// Total requests inspected by the request hook.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Requests marked eligible for hedging.
    #[get(type(copy))]
    pub(crate) eligible_requests: u64,
    /// Requests bypassed due to disabled config or excluded path/prefix.
    #[get(type(copy))]
    pub(crate) bypassed_requests: u64,
    /// Requests skipped because the HTTP method was not eligible.
    #[get(type(copy))]
    pub(crate) skipped_method: u64,
    /// Requests skipped due to `Cache-Control: no-store` or `X-No-Hedge: 1`/`true`.
    #[get(type(copy))]
    pub(crate) skipped_opt_out: u64,
    /// Inbound upstream hedge probes suppressed to prevent recursive amplification.
    #[get(type(copy))]
    pub(crate) suppressed_upstream_probes: u64,
    /// Requests throttled because token budget or in-flight cap was exhausted.
    #[get(type(copy))]
    pub(crate) throttled_budget: u64,
    /// Requests evaluated under `monitor_only` dry-run mode.
    #[get(type(copy))]
    pub(crate) monitor_only_observations: u64,
    /// Live hedge permits acquired via token budget + in-flight circuit breaker.
    #[get(type(copy))]
    pub(crate) hedges_dispatched: u64,
    /// Hedged races won by the primary attempt.
    #[get(type(copy))]
    pub(crate) primary_wins: u64,
    /// Hedged races won by the secondary hedge attempt (tail-latency saved).
    #[get(type(copy))]
    pub(crate) hedge_wins: u64,
    /// Completed response latency samples fed into the 32-bucket histograms.
    #[get(type(copy))]
    pub(crate) latency_samples_recorded: u64,
    /// Responses enriched with `X-Hedge-*` metadata headers.
    #[get(type(copy))]
    pub(crate) headers_emitted: u64,
    /// Requests matched to a dedicated per-prefix route rule.
    #[get(type(copy))]
    pub(crate) route_rule_hits: u64,
    /// Requests evaluated by the global fallback tier.
    #[get(type(copy))]
    pub(crate) global_tier_hits: u64,
}

/// Result returned by [`HedgedRequestPlugin::execute_hedged`] identifying the winning attempt and value.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct HedgeExecutionOutcome<T> {
    /// Winning response value produced by either the primary or secondary hedged attempt.
    pub(crate) value: T,
    /// Which attempt won the race (`Primary` or `Hedge`).
    #[get(type(copy))]
    pub(crate) winner: HedgeExecutionWinner,
    /// Whether a secondary hedge attempt was actually dispatched.
    #[get(type(copy))]
    pub(crate) hedge_dispatched: bool,
}

/// RAII circuit-breaker permit tracking one live in-flight hedged attempt on a route tier.
pub struct HedgePermit {
    /// Shared engine handle keeping the tier's `inflight_hedges` atomic alive until drop.
    pub(crate) inner: Arc<HedgedRequestEngineInner>,
    /// Matched route rule index (`None` for global tier).
    pub(crate) rule_index: Option<usize>,
    /// Assigned hedge attempt number (`>= 2`).
    pub(crate) attempt_number: u8,
}

/// Validated tier parameters shared by the global fallback tier and each [`HedgedRouteRule`].
#[derive(Clone, Copy)]
pub(crate) struct TierParams {
    /// Delay calculation mode (`Adaptive` or `Fixed`).
    pub(crate) delay_mode: HedgeDelayMode,
    /// Minimum adaptive hedge delay in milliseconds.
    pub(crate) min_hedge_delay_ms: u64,
    /// Cold-start or fixed hedge delay in milliseconds.
    pub(crate) initial_hedge_delay_ms: u64,
    /// Maximum adaptive hedge delay in milliseconds.
    pub(crate) max_hedge_delay_ms: u64,
    /// Target quantile in basis points.
    pub(crate) target_quantile_bps: u16,
    /// Minimum completed samples before leaving cold-start mode.
    pub(crate) min_samples: u64,
    /// Rolling histogram window sample count before halving decay.
    pub(crate) rolling_window_samples: u64,
    /// Maximum hedge ratio in basis points.
    pub(crate) max_hedge_ratio_bps: u16,
    /// Token-bucket burst cap in whole permits.
    pub(crate) budget_burst_tokens: u64,
    /// Maximum concurrent in-flight hedge permits.
    pub(crate) max_inflight_hedges: u64,
    /// Request deadline budget in milliseconds.
    pub(crate) deadline_budget_ms: u64,
    /// Maximum total attempts (`2..=4`).
    pub(crate) max_attempts: u8,
}

/// Lock-free 32-bucket logarithmic latency histogram and atomic token-budget coordinator for one route tier.
#[repr(align(128))]
pub(crate) struct HedgeRouteTier {
    /// Delay strategy (`Adaptive` or `Fixed`).
    pub(crate) delay_mode: HedgeDelayMode,
    /// Minimum adaptive hedge delay in milliseconds.
    pub(crate) min_hedge_delay_ms: u64,
    /// Maximum adaptive hedge delay in milliseconds.
    pub(crate) max_hedge_delay_ms: u64,
    /// Target quantile in basis points (`5_000..=9_999`).
    pub(crate) target_quantile_bps: u64,
    /// Minimum samples required before adaptive delay replaces cold-start delay.
    pub(crate) min_samples: u64,
    /// Rolling window sample count before atomic halving decay.
    pub(crate) rolling_window_samples: u64,
    /// Fixed-point credit replenished per eligible request (`max_hedge_ratio_bps`).
    pub(crate) credit_per_request_fp: u64,
    /// Maximum fixed-point token-bucket balance (`budget_burst_tokens * BPS_DENOM`).
    pub(crate) max_budget_fp: u64,
    /// Maximum concurrent in-flight hedges permitted on this tier.
    pub(crate) max_inflight_hedges: u64,
    /// Configured request deadline budget in milliseconds.
    pub(crate) deadline_budget_ms: u64,
    /// Maximum total attempts permitted per request (`2..=4`).
    pub(crate) max_attempts: u8,
    /// Total completed latency samples recorded on this tier.
    pub(crate) total_samples: AtomicU64,
    /// Rolling sample counter since last halving decay.
    pub(crate) window_samples: AtomicU64,
    /// Cached active hedge delay in milliseconds for single-load hot-path reads.
    pub(crate) cached_delay_ms: AtomicU64,
    /// Lock-free fixed-point hedge token budget (`BPS_DENOM` = 1 hedge permit).
    pub(crate) budget_fp: AtomicU64,
    /// Active in-flight hedged attempts counter guarded by [`HedgePermit`].
    pub(crate) inflight_hedges: AtomicU64,
    /// 32 logarithmic latency buckets (`O(1)` `leading_zeros` indexing, zero allocation).
    pub(crate) buckets: [AtomicU64; HISTOGRAM_BUCKETS],
}

/// Compiled segment-bounded per-prefix route rule owning an isolated [`HedgeRouteTier`].
pub(crate) struct CompiledHedgedRouteRule {
    /// Normalized segment-bounded path prefix.
    pub(crate) prefix: Box<str>,
    /// `true` when `prefix` is root catch-all `"/"`.
    pub(crate) is_root: bool,
    /// Dedicated lock-free latency histogram and token-budget tier.
    pub(crate) tier: HedgeRouteTier,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct HedgedTelemetryStripe {
    /// Total inspected requests.
    pub(crate) total_requests: AtomicU64,
    /// Eligible requests.
    pub(crate) eligible_requests: AtomicU64,
    /// Bypassed requests.
    pub(crate) bypassed_requests: AtomicU64,
    /// Method-skipped requests.
    pub(crate) skipped_method: AtomicU64,
    /// Opt-out skipped requests.
    pub(crate) skipped_opt_out: AtomicU64,
    /// Suppressed upstream hedge probes.
    pub(crate) suppressed_upstream_probes: AtomicU64,
    /// Budget-throttled requests.
    pub(crate) throttled_budget: AtomicU64,
    /// Monitor-only observations.
    pub(crate) monitor_only_observations: AtomicU64,
    /// Dispatched live hedge attempts.
    pub(crate) hedges_dispatched: AtomicU64,
    /// Primary race wins.
    pub(crate) primary_wins: AtomicU64,
    /// Hedge race wins.
    pub(crate) hedge_wins: AtomicU64,
    /// Recorded response latency samples.
    pub(crate) latency_samples_recorded: AtomicU64,
    /// Responses carrying `X-Hedge-*` headers.
    pub(crate) headers_emitted: AtomicU64,
    /// Route rule match hits.
    pub(crate) route_rule_hits: AtomicU64,
    /// Global tier fallback hits.
    pub(crate) global_tier_hits: AtomicU64,
}

/// Shared immutable runtime state backing [`HedgedRequestEngine`].
pub(crate) struct HedgedRequestEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Monitor-only dry-run mode toggle.
    pub(crate) monitor_only: bool,
    /// Bitmask of safe/idempotent HTTP methods eligible for hedging.
    pub(crate) allowed_methods: u16,
    /// Whether `POST`/`PUT` requests with an idempotency key header may hedge.
    pub(crate) allow_idempotent_writes: bool,
    /// Lowercased idempotency key header name.
    pub(crate) idempotency_key_header_lower: Box<str>,
    /// Whether `X-Hedge-*` response headers are emitted.
    pub(crate) emit_headers: bool,
    /// Global fallback latency histogram and token-budget tier.
    pub(crate) global_tier: HedgeRouteTier,
    /// Longest-prefix-first segment-bounded route rules.
    pub(crate) route_rules: Box<[CompiledHedgedRouteRule]>,
    /// 256-bit prefilter mask over byte 1 of non-root route rule prefixes.
    pub(crate) route_prefix_mask: [u64; 4],
    /// Whether a root `"/"` route rule exists.
    pub(crate) has_root_route_rule: bool,
    /// Minimum non-root route rule prefix byte length.
    pub(crate) min_route_prefix_len: usize,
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
    pub(crate) telemetry: Box<[HedgedTelemetryStripe; TELEMETRY_STRIPES]>,
}

/// Thread-safe cloneable handle to a compiled zero-overhead Hedged Request Coordinator engine.
#[derive(Clone)]
pub struct HedgedRequestEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<HedgedRequestEngineInner>,
}

/// Zero-sized namespace exposing [`HedgedRequestPlugin`] lifecycle, permit, async hedge coordination, and telemetry APIs.
pub struct HedgedRequestPlugin;

/// Auto-registered request middleware (`order = -168`) evaluating hedge eligibility, token budgets, and adaptive delays.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-168)]
pub struct HedgedRequestHook;

/// Auto-registered response middleware (`order = -73`) observing latency into 32-bucket histograms and emitting `X-Hedge-*` headers.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-73)]
pub struct HedgedResponseHook;
