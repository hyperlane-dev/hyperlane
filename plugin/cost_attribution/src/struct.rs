use super::*;

/// Per-prefix route cost override rule compiled with segment-bounded matching.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CostRouteRule {
    /// Segment-bounded normalized path prefix (for example `"/v1/inference"`).
    pub(crate) prefix: String,
    /// Human-readable route tier label emitted in `X-Cost-Route-Tier`.
    pub(crate) tier: String,
    /// Fixed-point basis-points cost multiplier (`10_000 = 1.00x`, `25_000 = 2.50x`).
    #[get(type(copy))]
    pub(crate) multiplier_bps: u64,
    /// Optional per-route base request micro-credit override.
    #[get(type(copy))]
    pub(crate) base_request_units: Option<u64>,
    /// Optional per-route ingress KiB micro-credit override.
    #[get(type(copy))]
    pub(crate) ingress_units_per_kib: Option<u64>,
    /// Optional per-route egress KiB micro-credit override.
    #[get(type(copy))]
    pub(crate) egress_units_per_kib: Option<u64>,
    /// Optional per-route compute-ms micro-credit override.
    #[get(type(copy))]
    pub(crate) compute_units_per_ms: Option<u64>,
}

/// Per-tenant soft and hard micro-credit budget ceiling override rule.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct TenantBudgetRule {
    /// Validated tenant identifier matched against extracted tenant IDs.
    pub(crate) tenant: String,
    /// Optional soft budget threshold in micro-credits emitting `X-Cost-Budget-Warning`.
    #[get(type(copy))]
    pub(crate) soft_budget_units: Option<u64>,
    /// Optional hard budget ceiling in micro-credits enforcing `402`/`429` rejection.
    #[get(type(copy))]
    pub(crate) hard_budget_units: Option<u64>,
}

/// Fixed-point HTTP status-class cost weighting policy (`10_000 = 100%`, `0 = waived`).
#[derive(Clone, Copy, Data, Debug, Eq, PartialEq)]
pub struct StatusCostPolicy {
    /// Basis-points charge weight applied to `2xx` (and `1xx`) responses.
    #[get(type(copy))]
    pub(crate) class_2xx_bps: u64,
    /// Basis-points charge weight applied to `3xx` responses.
    #[get(type(copy))]
    pub(crate) class_3xx_bps: u64,
    /// Basis-points charge weight applied to `4xx` responses.
    #[get(type(copy))]
    pub(crate) class_4xx_bps: u64,
    /// Basis-points charge weight applied to `5xx` responses.
    #[get(type(copy))]
    pub(crate) class_5xx_bps: u64,
}

/// Declarative configuration compiled into an immutable lock-free [`CostAttributionEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CostAttributionConfig {
    /// Global enable toggle; when `false`, both hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Strategy extracting the tenant identifier from incoming requests.
    pub(crate) tenant_extractor: TenantExtractor,
    /// Fallback tenant identifier used when extraction fails or produces an invalid tenant ID.
    pub(crate) default_tenant: String,
    /// Default route tier label emitted when no route-prefix rule matches.
    pub(crate) default_tier: String,
    /// Default base micro-credit cost per request.
    #[get(type(copy))]
    pub(crate) base_request_units: u64,
    /// Default micro-credit cost per incoming request KiB (ceiling integer division).
    #[get(type(copy))]
    pub(crate) ingress_units_per_kib: u64,
    /// Default micro-credit cost per outgoing response KiB (ceiling integer division).
    #[get(type(copy))]
    pub(crate) egress_units_per_kib: u64,
    /// Default micro-credit cost per wall-clock compute millisecond.
    #[get(type(copy))]
    pub(crate) compute_units_per_ms: u64,
    /// HTTP status-class weighting policy (`2xx`/`3xx`/`4xx`/`5xx` basis-points weights).
    #[get(type(copy))]
    pub(crate) status_policy: StatusCostPolicy,
    /// Optional default soft budget warning threshold in micro-credits applied to all tenants.
    #[get(type(copy))]
    pub(crate) soft_budget_units: Option<u64>,
    /// Optional default hard budget ceiling in micro-credits applied to all tenants.
    #[get(type(copy))]
    pub(crate) hard_budget_units: Option<u64>,
    /// Per-tenant soft and hard budget ceiling overrides.
    pub(crate) tenant_budgets: Vec<TenantBudgetRule>,
    /// Exact normalized paths bypassed from cost metering and budget enforcement.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded normalized path prefixes bypassed from cost metering and budget enforcement.
    pub(crate) excluded_prefixes: Vec<String>,
    /// Segment-bounded per-prefix route cost override rules.
    pub(crate) route_rules: Vec<CostRouteRule>,
    /// When `true`, meters cost and records warnings/telemetry without blocking over-budget requests.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// When `true`, stamps `X-Request-Cost-Units`, `X-Tenant-Cost-Total`, and `X-Cost-Route-Tier` headers on responses.
    #[get(type(copy))]
    pub(crate) emit_headers: bool,
    /// HTTP status code emitted on enforced hard-budget rejections (`400..=599`, default `402`).
    #[get(type(copy))]
    pub(crate) reject_status: usize,
    /// `Content-Type` header emitted on hard-budget rejection responses.
    pub(crate) reject_content_type: String,
    /// Response body payload emitted on hard-budget rejection responses.
    pub(crate) reject_body: String,
}

/// Per-request FinOps cost attribution summary stashed in [`Context`] under [`COST_ATTRIBUTION_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct CostAttributionSummary {
    /// Final policy evaluation decision for this request lifecycle.
    #[get(type(copy))]
    pub(crate) decision: CostAttributionDecision,
    /// Extracted or fallback tenant identifier.
    pub(crate) tenant: String,
    /// Effective matched route cost tier label.
    pub(crate) route_tier: String,
    /// Exact integer micro-credits charged for this request.
    #[get(type(copy))]
    pub(crate) request_cost_units: u64,
    /// Cumulative tenant micro-credit total recorded in the ledger after this request.
    #[get(type(copy))]
    pub(crate) tenant_total_units: u64,
    /// Accounted incoming request byte count.
    #[get(type(copy))]
    pub(crate) ingress_bytes: u64,
    /// Accounted outgoing response byte count.
    #[get(type(copy))]
    pub(crate) egress_bytes: u64,
    /// Measured wall-clock compute duration in milliseconds.
    #[get(type(copy))]
    pub(crate) compute_ms: u64,
    /// Applied HTTP status-class basis-points weight (`10_000 = 100%`, `0 = waived`).
    #[get(type(copy))]
    pub(crate) status_weight_bps: u64,
    /// Whether the tenant reached or exceeded its soft budget warning threshold.
    #[get(type(copy))]
    pub(crate) soft_budget_warned: bool,
    /// Whether `monitor_only` mode observed an over-budget event without enforcing.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Whether hard budget enforcement rejected this request.
    #[get(type(copy))]
    pub(crate) blocked: bool,
    /// Whether the request was manually bypassed via [`CostAttributionPlugin::bypass_request`].
    #[get(type(copy))]
    pub(crate) bypassed: bool,
}

/// Point-in-time FinOps ledger snapshot for one tenant exported by [`CostAttributionEngine::tenant_snapshot`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct TenantCostSnapshot {
    /// Tenant identifier recorded in the lock-free ledger.
    pub(crate) tenant: String,
    /// Cumulative integer micro-credits attributed to this tenant.
    #[get(type(copy))]
    pub(crate) total_units: u64,
    /// Total metered requests attributed to this tenant.
    #[get(type(copy))]
    pub(crate) request_count: u64,
    /// Total accounted incoming request bytes for this tenant.
    #[get(type(copy))]
    pub(crate) ingress_bytes: u64,
    /// Total accounted outgoing response bytes for this tenant.
    #[get(type(copy))]
    pub(crate) egress_bytes: u64,
    /// Total measured wall-clock compute milliseconds for this tenant.
    #[get(type(copy))]
    pub(crate) compute_ms_total: u64,
    /// Total requests rejected due to hard budget exhaustion for this tenant.
    #[get(type(copy))]
    pub(crate) rejected_count: u64,
    /// Total soft-budget warning events recorded for this tenant.
    #[get(type(copy))]
    pub(crate) warning_count: u64,
}

/// Point-in-time aggregated lock-free telemetry snapshot reported by [`CostAttributionEngine::stats`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct CostAttributionStats {
    /// Total requests evaluated by [`CostAttributionEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total responses metered by [`CostAttributionEngine`].
    #[get(type(copy))]
    pub(crate) total_responses: u64,
    /// Requests passed through because the engine was disabled.
    #[get(type(copy))]
    pub(crate) allowed_disabled: u64,
    /// Requests bypassed via manual bypass or excluded path/prefix.
    #[get(type(copy))]
    pub(crate) allowed_excluded: u64,
    /// Requests metered within budget ceilings.
    #[get(type(copy))]
    pub(crate) metered_requests: u64,
    /// Requests that triggered soft budget warning headers.
    #[get(type(copy))]
    pub(crate) soft_warnings: u64,
    /// Requests rejected due to hard per-tenant budget exhaustion.
    #[get(type(copy))]
    pub(crate) rejected_hard_budget: u64,
    /// Over-budget events observed under `monitor_only` mode without rejecting.
    #[get(type(copy))]
    pub(crate) monitor_only_violations: u64,
    /// Requests that fell back to `default_tenant` due to missing or invalid tenant ID.
    #[get(type(copy))]
    pub(crate) fallback_tenant_count: u64,
    /// Cumulative integer micro-credits metered across all tenants.
    #[get(type(copy))]
    pub(crate) total_cost_units: u64,
    /// Cumulative incoming request bytes metered across all tenants.
    #[get(type(copy))]
    pub(crate) total_ingress_bytes: u64,
    /// Cumulative outgoing response bytes metered across all tenants.
    #[get(type(copy))]
    pub(crate) total_egress_bytes: u64,
    /// Cumulative measured wall-clock compute milliseconds across all tenants.
    #[get(type(copy))]
    pub(crate) total_compute_ms: u64,
    /// Responses stamped with FinOps chargeback headers.
    #[get(type(copy))]
    pub(crate) headers_written: u64,
    /// Total updates routed to shard overflow accumulators when all 16 slots in a shard were occupied.
    #[get(type(copy))]
    pub(crate) ledger_overflow_events: u64,
}

/// Thread-safe cloneable handle to a compiled lock-free [`CostAttributionEngine`].
#[derive(Clone)]
pub struct CostAttributionEngine {
    /// Shared immutable compiled policy and lock-free 64-shard atomic tenant ledger.
    pub(crate) inner: Arc<CostAttributionEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-cost-attribution`.
pub struct CostAttributionPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-163`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-163)]
pub struct CostAttributionRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-3`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-3)]
pub struct CostAttributionResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct CostAttributionTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) total_requests: AtomicU64,
    /// Total responses metered.
    pub(crate) total_responses: AtomicU64,
    /// Allowed because disabled.
    pub(crate) allowed_disabled: AtomicU64,
    /// Allowed excluded or manually bypassed.
    pub(crate) allowed_excluded: AtomicU64,
    /// Metered requests.
    pub(crate) metered_requests: AtomicU64,
    /// Soft budget warning count.
    pub(crate) soft_warnings: AtomicU64,
    /// Hard budget rejection count.
    pub(crate) rejected_hard_budget: AtomicU64,
    /// Monitor-only violation count.
    pub(crate) monitor_only_violations: AtomicU64,
    /// Fallback tenant count.
    pub(crate) fallback_tenant_count: AtomicU64,
    /// Total micro-credits metered.
    pub(crate) total_cost_units: AtomicU64,
    /// Total ingress bytes metered.
    pub(crate) total_ingress_bytes: AtomicU64,
    /// Total egress bytes metered.
    pub(crate) total_egress_bytes: AtomicU64,
    /// Total compute milliseconds metered.
    pub(crate) total_compute_ms: AtomicU64,
    /// Chargeback headers written count.
    pub(crate) headers_written: AtomicU64,
    /// Ledger shard overflow event count.
    pub(crate) ledger_overflow_events: AtomicU64,
}

/// Single lock-free atomic per-tenant FinOps ledger slot.
pub(crate) struct TenantLedgerSlot {
    /// Publication state (`0` empty, `1` initializing, `2` active).
    pub(crate) state: AtomicU8,
    /// Non-zero 64-bit FNV-1a hash of the tenant identifier.
    pub(crate) key_hash: AtomicU64,
    /// Validated tenant identifier byte length (`1..=64`).
    pub(crate) name_len: AtomicUsize,
    /// Fixed inline atomic byte array storing the tenant identifier with zero heap allocation.
    pub(crate) name_bytes: TenantNameBytes,
    /// Cumulative integer micro-credits attributed to this tenant.
    pub(crate) total_units: AtomicU64,
    /// Total metered requests attributed to this tenant.
    pub(crate) request_count: AtomicU64,
    /// Total ingress bytes attributed to this tenant.
    pub(crate) ingress_bytes: AtomicU64,
    /// Total egress bytes attributed to this tenant.
    pub(crate) egress_bytes: AtomicU64,
    /// Total compute milliseconds attributed to this tenant.
    pub(crate) compute_ms_total: AtomicU64,
    /// Total hard-budget rejections for this tenant.
    pub(crate) rejected_count: AtomicU64,
    /// Total soft-budget warning events for this tenant.
    pub(crate) warning_count: AtomicU64,
}

/// Cache-line-aligned shard holding 16 lock-free per-tenant ledger slots plus overflow counters.
#[repr(align(128))]
pub(crate) struct TenantLedgerShard {
    /// 16 lock-free tenant ledger slots indexed by hashed probe offset.
    pub(crate) slots: LedgerSlotArray,
    /// Per-shard cold-path lock serializing first-time tenant slot claims (reads and charges stay lock-free).
    pub(crate) claim_lock: Mutex<()>,
    /// Overflow micro-credits recorded if all 16 shard slots are occupied.
    pub(crate) overflow_units: AtomicU64,
    /// Overflow request count recorded if all 16 shard slots are occupied.
    pub(crate) overflow_requests: AtomicU64,
}

/// 256-bit first-byte prefilter mask skipping prefix loops in O(1) when the leading segment byte cannot match.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct PrefixMask256 {
    /// Four 64-bit bitmask lanes covering all 256 byte values.
    pub(crate) bits: [u64; 4],
}

/// Compiled segment-bounded exact path lookup table switching from flat scan to `HashSet` above 16 entries.
pub(crate) struct ExactPathTable {
    /// Linear scan list used when `<= 16` exact paths are configured.
    pub(crate) flat: Vec<String>,
    /// Hash set used when `> 16` exact paths are configured.
    pub(crate) hashed: Option<HashSet<String>>,
}

/// Compiled segment-bounded prefix exclusion table guarded by a 256-bit first-byte mask.
pub(crate) struct PrefixExclusionTable {
    /// 256-bit first-byte mask for the byte immediately after the leading `/`.
    pub(crate) first_byte_mask: PrefixMask256,
    /// Normalized prefix entries sorted by descending byte length.
    pub(crate) prefixes: Vec<String>,
    /// `true` when `"/"` is included (matching every path).
    pub(crate) matches_root: bool,
}

/// Compiled segment-bounded route-prefix cost rule with pre-resolved rates.
pub(crate) struct CompiledCostRouteRule {
    /// Normalized segment-bounded path prefix.
    pub(crate) prefix: String,
    /// Route tier label.
    pub(crate) tier: String,
    /// Basis-points multiplier (`10_000 = 1.00x`).
    pub(crate) multiplier_bps: u64,
    /// Effective base request micro-credit cost.
    pub(crate) base_request_units: u64,
    /// Effective ingress KiB micro-credit cost.
    pub(crate) ingress_units_per_kib: u64,
    /// Effective egress KiB micro-credit cost.
    pub(crate) egress_units_per_kib: u64,
    /// Effective compute-ms micro-credit cost.
    pub(crate) compute_units_per_ms: u64,
}

/// Compiled route-prefix cost rule table guarded by a 256-bit first-byte mask.
pub(crate) struct CompiledRouteRuleTable {
    /// 256-bit first-byte mask for the byte immediately after the leading `/`.
    pub(crate) first_byte_mask: PrefixMask256,
    /// Rules sorted by descending prefix byte length (longest-prefix-first).
    pub(crate) rules: Vec<CompiledCostRouteRule>,
    /// Optional index of a `"/"` catch-all rule if configured.
    pub(crate) root_rule_index: Option<usize>,
}

/// Compiled tenant identifier extraction strategy with normalized lowercase lookup name.
pub(crate) struct CompiledTenantExtractor {
    /// Extractor kind (`0` = Header, `1` = Cookie, `2` = PathSegment).
    pub(crate) kind: u8,
    /// Lowercase header name or exact cookie name.
    pub(crate) name: String,
    /// 0-based path segment index for `PathSegment` extraction.
    pub(crate) segment_index: usize,
}

/// Pre-allocated per-request state bridged from request hook (`-163`) to response hook (`-3`).
#[derive(Clone, Copy)]
pub(crate) struct RequestCostState {
    /// Whether this keep-alive slot holds an active in-flight request state.
    pub(crate) active: bool,
    /// Monotonic timestamp captured at request ingress for wall-clock compute-ms metering.
    pub(crate) started_at: Instant,
    /// Inline fixed-size validated tenant identifier bytes (zero heap allocation).
    pub(crate) tenant_buf: [u8; MAX_TENANT_ID_LEN],
    /// Active byte length in `tenant_buf` (`0..=MAX_TENANT_ID_LEN`).
    pub(crate) tenant_len: u8,
    /// Pre-computed non-zero 64-bit FNV-1a hash of `tenant`.
    pub(crate) tenant_hash: u64,
    /// Accounted incoming request byte count.
    pub(crate) ingress_bytes: u64,
    /// Index into `CompiledRouteRuleTable::rules` when a route override matched.
    pub(crate) matched_rule_index: Option<usize>,
    /// Soft budget threshold active for this tenant, if configured.
    pub(crate) soft_budget_units: Option<u64>,
    /// Hard budget ceiling active for this tenant, if configured.
    pub(crate) hard_budget_units: Option<u64>,
    /// Whether the request bypassed cost metering (disabled, manual bypass, or excluded path).
    pub(crate) bypassed: bool,
    /// Whether the request was rejected on ingress due to hard budget exhaustion.
    pub(crate) rejected_on_ingress: bool,
    /// Whether hard budget exhaustion was observed on ingress under `monitor_only` mode.
    pub(crate) monitored_hard_exceeded: bool,
}

/// Immutable compiled policy and lock-free state shared by [`CostAttributionEngine`].
pub(crate) struct CostAttributionEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Compiled tenant extractor.
    pub(crate) tenant_extractor: CompiledTenantExtractor,
    /// Validated fallback default tenant identifier.
    pub(crate) default_tenant: String,
    /// Pre-computed FNV-1a hash of `default_tenant`.
    pub(crate) default_tenant_hash: u64,
    /// Default route cost tier label.
    pub(crate) default_tier: String,
    /// Default base request micro-credits.
    pub(crate) base_request_units: u64,
    /// Default ingress KiB micro-credits.
    pub(crate) ingress_units_per_kib: u64,
    /// Default egress KiB micro-credits.
    pub(crate) egress_units_per_kib: u64,
    /// Default compute-ms micro-credits.
    pub(crate) compute_units_per_ms: u64,
    /// HTTP status-class basis-points cost weighting policy.
    pub(crate) status_policy: StatusCostPolicy,
    /// Global default soft budget warning threshold.
    pub(crate) soft_budget_units: Option<u64>,
    /// Global default hard budget ceiling.
    pub(crate) hard_budget_units: Option<u64>,
    /// Per-tenant budget ceiling overrides keyed by tenant ID.
    pub(crate) tenant_budgets: HashMap<String, ResolvedTenantBudget>,
    /// Compiled exact excluded-path lookup table.
    pub(crate) excluded_paths: ExactPathTable,
    /// Compiled segment-bounded prefix exclusion table.
    pub(crate) excluded_prefixes: PrefixExclusionTable,
    /// Compiled segment-bounded route-prefix cost rule table.
    pub(crate) route_rules: CompiledRouteRuleTable,
    /// Dry-run audit flag.
    pub(crate) monitor_only: bool,
    /// Whether to emit FinOps chargeback headers on responses.
    pub(crate) emit_headers: bool,
    /// Configured rejection HTTP status code (`400..=599`).
    pub(crate) reject_status: usize,
    /// Configured rejection `Content-Type` header value.
    pub(crate) reject_content_type: String,
    /// Configured rejection response body bytes.
    pub(crate) reject_body: Vec<u8>,
    /// Pre-compiled frozen HTTP/1.1 full rejection wire frame (zero allocation on reject).
    pub(crate) frozen_reject_h1_full: Vec<u8>,
    /// Pre-compiled frozen HTTP/1.1 `HEAD` rejection wire frame (zero allocation on reject).
    pub(crate) frozen_reject_h1_head: Vec<u8>,
    /// 64 cache-line-aligned lock-free per-tenant ledger shards.
    pub(crate) ledger_shards: Box<LedgerShardArray>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: TelemetryStripeArray,
}
