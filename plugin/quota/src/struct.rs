use super::*;

/// Named multi-tier quota plan with sliding window duration, budget, soft warning, and overage headroom.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct QuotaPlan {
    /// Unique tier identifier (for example `"free"`, `"pro"`, `"enterprise"`).
    pub(crate) name: String,
    /// Sliding window length in whole seconds (`>= 1`).
    #[get(type(copy))]
    pub(crate) window_secs: u64,
    /// Nominal cost-unit budget per window (`>= 1`).
    #[get(type(copy))]
    pub(crate) budget: u64,
    /// Soft-warning threshold in basis points (`0..=10_000`; `0` disables warnings).
    #[get(type(copy))]
    pub(crate) soft_warn_bps: u16,
    /// Additional overage units admitted beyond `budget` with `X-Quota-Warning: overage`.
    #[get(type(copy))]
    pub(crate) overage_limit: u64,
}

/// Weighted route cost rule matching either an exact path or a segment-bounded prefix.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RouteCost {
    /// Target path (exact when `is_prefix` is `false`, segment-bounded prefix when `true`).
    pub(crate) path: String,
    /// Matches segment-bounded subpaths when `true`; exact path only when `false`.
    #[get(type(copy))]
    pub(crate) is_prefix: bool,
    /// Bitmask of HTTP methods matched by this cost rule (defaults to [`QUOTA_METHOD_ANY`]).
    #[get(type(copy))]
    pub(crate) method_mask: u16,
    /// Cost units charged per matching request (`>= 1`).
    #[get(type(copy))]
    pub(crate) cost: u64,
}

/// Caller identity and optional tier override attached directly to a Hyperlane [`Context`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct QuotaSubject {
    /// Partition key isolating quota consumption (for example API key or tenant ID).
    pub(crate) key: String,
    /// Optional explicit tier name overriding the configured `tier_header`.
    pub(crate) tier: Option<String>,
}

/// Detailed quota accounting result attached to [`Context`] and returned by [`QuotaPlugin::evaluate`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct QuotaDecision {
    /// Final quota outcome.
    #[get(type(copy))]
    pub(crate) outcome: QuotaOutcome,
    /// Resolved plan name applied to this request.
    pub(crate) plan: String,
    /// Weighted request cost evaluated against the plan.
    #[get(type(copy))]
    pub(crate) cost: u64,
    /// Nominal budget of the resolved plan.
    #[get(type(copy))]
    pub(crate) limit: u64,
    /// Estimated sliding-window usage after evaluation (or prior to rejection when rejected).
    #[get(type(copy))]
    pub(crate) used: u64,
    /// Remaining nominal budget after evaluation (`0` when in overage or rejected).
    #[get(type(copy))]
    pub(crate) remaining: u64,
    /// Whole seconds remaining until the current window resets.
    #[get(type(copy))]
    pub(crate) reset_after_secs: u64,
    /// Whole seconds the caller should wait before retrying (`0` unless rejected).
    #[get(type(copy))]
    pub(crate) retry_after_secs: u64,
}

/// Top-level configuration for [`QuotaPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct QuotaConfig {
    /// Registered multi-tier plans.
    pub(crate) plans: Vec<QuotaPlan>,
    /// Fallback plan name used when no caller tier header or subject tier matches.
    pub(crate) default_plan: String,
    /// Weighted route-cost rules compiled into an `O(1)` exact table and sorted prefix list.
    pub(crate) routes: Vec<RouteCost>,
    /// Segment-bounded path prefixes bypassing quota accounting completely.
    pub(crate) exempt_prefixes: Vec<String>,
    /// Enforcement mode (`Block` or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: QuotaMode,
    /// Request header carrying the caller partition key when no [`QuotaSubject`] is set.
    pub(crate) key_header: String,
    /// Request header carrying the caller tier name when no [`QuotaSubject`] tier is set.
    pub(crate) tier_header: String,
    /// Default request cost applied when no route rule matches (`>= 1`).
    #[get(type(copy))]
    pub(crate) default_cost: u64,
    /// Maximum distinct tracked keys across all 64 shards before bounded eviction triggers.
    #[get(type(copy))]
    pub(crate) max_keys: usize,
    /// Whether to attach `X-Quota-*` headers to responses.
    #[get(type(copy))]
    pub(crate) include_headers: bool,
    /// Optional response payload bytes per extra quota unit charged in [`QuotaResponseHook`] (`0` disables).
    #[get(type(copy))]
    pub(crate) response_bytes_per_unit: usize,
}

/// Point-in-time snapshot of 32-stripe cache-line-isolated quota telemetry counters.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct QuotaMetricsSnapshot {
    /// Total requests admitted within nominal budget.
    #[get(type(copy))]
    pub(crate) allowed: u64,
    /// Total requests admitted after crossing `soft_warn_bps`.
    #[get(type(copy))]
    pub(crate) warned: u64,
    /// Total requests admitted within overage headroom.
    #[get(type(copy))]
    pub(crate) overage_allowed: u64,
    /// Total requests rejected due to exhausted quota (`429`).
    #[get(type(copy))]
    pub(crate) rejected_quota: u64,
    /// Total requests bypassed via exempt prefixes.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
}

/// Compiled thread-safe multi-tier sliding-quota and usage-metering engine.
#[derive(Clone)]
pub struct QuotaPlugin {
    /// Shared compiled quota runtime.
    pub(crate) inner: Arc<CompiledQuota>,
}

/// Opt-in request middleware enforcing multi-tier sliding quotas at priority `-86`.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-86)]
pub struct QuotaRequestHook;

/// Opt-in response middleware metering response payload bytes at priority `80`.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::response_middleware(80)]
pub struct QuotaResponseHook;

/// Precomputed unsigned 64-bit reciprocal divider eliminating hardware `udiv` and `__udivti3` on hot paths.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FastDiv64 {
    /// Positive divisor (`>= 1`).
    pub(crate) divisor: u64,
    /// Precomputed reciprocal multiplier (`0` for power-of-two or `>= FAST_DIV_MAX`).
    pub(crate) magic: u64,
    /// Post-multiplication right shift (`u32::MAX` for fallback path).
    pub(crate) shift: u32,
}

/// Compiled immutable plan parameters with precomputed millisecond windows and reciprocal dividers.
#[derive(Clone, Debug)]
pub(crate) struct CompiledPlan {
    /// Plan name.
    pub(crate) name: String,
    /// Window length in milliseconds (`window_secs * 1000`).
    pub(crate) window_ms: u64,
    /// Precomputed reciprocal divider for `window_ms`.
    pub(crate) window_ms_div: FastDiv64,
    /// Nominal budget per window.
    pub(crate) budget: u64,
    /// Precomputed hard ceiling (`budget + overage_limit`).
    pub(crate) hard_ceiling: u64,
    /// Precomputed minimum usage units triggering soft warning (`u64::MAX` when disabled).
    pub(crate) soft_warn_threshold: u64,
    /// Preformatted `X-Quota-Limit` ASCII string.
    pub(crate) limit_str: String,
}

/// Compiled weighted route-cost entry stored in exact or prefix tables.
#[derive(Clone, Debug)]
pub(crate) struct CompiledRouteCost {
    /// Normalized segment-bounded prefix (empty for exact routes).
    pub(crate) prefix: String,
    /// Guarded HTTP method bitmask.
    pub(crate) method_mask: u16,
    /// Weighted request cost (`>= 1`).
    pub(crate) cost: u64,
}

/// Cache-line-isolated lock-free atomic sliding-window state for one caller key.
#[repr(align(128))]
pub(crate) struct QuotaSlot {
    /// Packed `(window_idx: u32 << 32) | (curr_used: u32)` updated via lock-free CAS.
    pub(crate) state: AtomicU64,
    /// Previous window's accumulated usage count for weighted sliding estimation.
    pub(crate) prev_used: AtomicU64,
    /// Monotonic last-access timestamp in milliseconds since plugin epoch.
    pub(crate) last_seen_ms: AtomicU64,
}

/// Hybrid small-slice / hash-map shard table eliminating redundant `XxHash3_64` probing on sparse shards.
pub(crate) struct QuotaShardTable {
    /// Contiguous `(key_hash, key, slot)` entries used while `len <= QUOTA_SHARD_SMALL_LIMIT`.
    pub(crate) small: Vec<(u64, String, Arc<QuotaSlot>)>,
    /// Promoted hash map used once a shard holds more than [`QUOTA_SHARD_SMALL_LIMIT`] keys.
    pub(crate) large: Option<HashMapXxHash3_64<String, Arc<QuotaSlot>>>,
}

/// Cache-line-isolated shard inside the 64-way quota store.
#[repr(align(128))]
pub(crate) struct QuotaShard {
    /// Read-mostly per-shard key table.
    pub(crate) map: RwLock<QuotaShardTable>,
}

/// Cache-line-isolated atomic key counter.
#[repr(align(128))]
pub(crate) struct PaddedAtomicUsize {
    /// Live distinct key count across all 64 shards.
    pub(crate) value: AtomicUsize,
}

/// 64-way sharded bounded lock-free sliding-quota store.
pub(crate) struct ShardedQuotaStore {
    /// Maximum total tracked keys across all shards.
    pub(crate) max_keys: usize,
    /// Maximum keys per shard before eviction triggers.
    pub(crate) max_per_shard: usize,
    /// Staleness threshold in milliseconds for expired-key eviction.
    pub(crate) stale_after_ms: u64,
    /// Live distinct key count on its own cache line.
    pub(crate) key_count: PaddedAtomicUsize,
    /// 64 cache-line-aligned key shards.
    pub(crate) shards: Box<[QuotaShard; QUOTA_SHARD_COUNT]>,
}

/// Cache-line-isolated telemetry stripe preventing cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct QuotaMetricStripe {
    /// Admitted request count within nominal budget.
    pub(crate) allowed: AtomicU64,
    /// Admitted request count crossing soft warning threshold.
    pub(crate) warned: AtomicU64,
    /// Admitted request count within overage headroom.
    pub(crate) overage_allowed: AtomicU64,
    /// Rejected over-budget request count (`429`).
    pub(crate) rejected_quota: AtomicU64,
    /// Bypassed exempt-prefix request count.
    pub(crate) bypassed: AtomicU64,
}

/// 32-stripe cache-line-isolated quota telemetry table.
pub(crate) struct QuotaMetrics {
    /// Fixed 32-stripe aligned atomic counters.
    pub(crate) stripes: Box<[QuotaMetricStripe; QUOTA_METRIC_STRIPES]>,
}

/// Keep-alive reusable attribute slot staging a synchronous quota `429` rejection.
#[derive(Clone)]
pub(crate) struct QuotaRejectSlot {
    /// Whether a `429` rejection is pending flush in [`QuotaRequestHook::handle`].
    pub(crate) pending: bool,
    /// `Retry-After` seconds for the pending rejection.
    pub(crate) retry_after_secs: u64,
}

/// Stack-only evaluation summary passed to keep-alive attribute updates without cloning `plan`.
#[derive(Clone, Copy)]
pub(crate) struct QuotaEvalSummary {
    /// Evaluated quota outcome.
    pub(crate) outcome: QuotaOutcome,
    /// Dense index of the active compiled plan.
    pub(crate) plan_idx: usize,
    /// Charged request cost.
    pub(crate) cost: u64,
    /// Plan window budget limit.
    pub(crate) limit: u64,
    /// Total units used in window.
    pub(crate) used: u64,
    /// Remaining units in window.
    pub(crate) remaining: u64,
    /// Seconds until window reset.
    pub(crate) reset_after_secs: u64,
    /// `Retry-After` seconds if rejected.
    pub(crate) retry_after_secs: u64,
}

/// Shared compiled state of [`QuotaPlugin`].
/// Compact exact-path route bucket scanned linearly when exact route count is small.
pub(crate) struct QuotaExactRouteEntry {
    /// Exact normalized request path.
    pub(crate) path: Box<str>,
    /// Compiled method-cost rules matching `path`.
    pub(crate) rules: Box<[CompiledRouteCost]>,
}

pub(crate) struct CompiledQuota {
    /// Monotonic startup instant for zero-syscall millisecond timestamps.
    pub(crate) epoch: Instant,
    /// Dense slice of compiled plans indexed by plan ID.
    pub(crate) plans: Box<[CompiledPlan]>,
    /// `O(1)` lowercased plan-name to plan-index map.
    pub(crate) plan_index: HashMapXxHash3_64<String, usize>,
    /// Index of the fallback default plan inside `plans`.
    pub(crate) default_plan_idx: usize,
    /// `O(1)` exact-path route cost lookup table.
    pub(crate) exact_routes: HashMapXxHash3_64<String, Box<[CompiledRouteCost]>>,
    /// Compact flat exact-path table scanned linearly when `exact_routes.len() <= QUOTA_SHARD_SMALL_LIMIT`.
    pub(crate) exact_small: Box<[QuotaExactRouteEntry]>,
    /// 256-bit mixed prefilter mask over non-root exact routes.
    pub(crate) exact_first_mask: [u64; 4],
    /// 64-bit saturating length bitmask over exact routes (`1 << len.min(63)`).
    pub(crate) exact_len_mask: u64,
    /// Minimum normalized byte length across non-root exact routes.
    pub(crate) exact_min_len: usize,
    /// Maximum normalized byte length across exact routes.
    pub(crate) exact_max_len: usize,
    /// Whether a root `"/"` exact route is configured.
    pub(crate) has_root_exact: bool,
    /// Longest-first sorted segment-bounded prefix route cost list (or CSR-bucketed when `prefix_csr_offsets` is `Some`).
    pub(crate) prefix_routes: Box<[CompiledRouteCost]>,
    /// Optional 256-bucket CSR boundary offsets partitioning non-root `prefix_routes` by `prefix[1]`.
    pub(crate) prefix_csr_offsets: Option<Box<[u16; QUOTA_PREFIX_CSR_OFFSETS_LEN]>>,
    /// Root `"/"` prefix route cost rules evaluated after CSR-bucketed rules when `prefix_csr_offsets` is `Some`.
    pub(crate) root_prefix_routes: Box<[CompiledRouteCost]>,
    /// 256-bit mixed prefilter mask over non-root prefix routes.
    pub(crate) prefix_first_mask: [u64; 4],
    /// Minimum normalized byte length across non-root prefix routes.
    pub(crate) prefix_min_len: usize,
    /// Whether a root `"/"` prefix route is configured.
    pub(crate) has_root_prefix: bool,
    /// Fast flag skipping all route cost checks when neither exact nor prefix routes exist.
    pub(crate) has_routes: bool,
    /// Normalized segment-bounded exempt path prefixes.
    pub(crate) exempt_prefixes: Box<[String]>,
    /// 256-bit mixed prefilter mask over non-root exempt prefixes.
    pub(crate) exempt_first_mask: [u64; 4],
    /// Minimum normalized byte length across non-root exempt prefixes.
    pub(crate) exempt_min_len: usize,
    /// Whether a root `"/"` exempt prefix is configured.
    pub(crate) has_root_exempt: bool,
    /// Enforcement mode (`Block` or `Monitor`).
    pub(crate) mode: QuotaMode,
    /// Lowercased request header name carrying the partition key.
    pub(crate) key_header_lower: String,
    /// Lowercased request header name carrying the tier name.
    pub(crate) tier_header_lower: String,
    /// Default request cost when no route cost rule matches.
    pub(crate) default_cost: u64,
    /// Whether to set `X-Quota-*` response headers.
    pub(crate) include_headers: bool,
    /// Optional response payload bytes per extra quota unit (`0` disables response metering).
    pub(crate) response_bytes_per_unit: usize,
    /// 64-way cache-line-isolated lock-free quota store.
    pub(crate) store: ShardedQuotaStore,
    /// 32-stripe cache-line-isolated telemetry table.
    pub(crate) metrics: QuotaMetrics,
}
