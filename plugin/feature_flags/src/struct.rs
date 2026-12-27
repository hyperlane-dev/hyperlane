use super::*;

/// Single cache-line-aligned per-thread telemetry counter stripe for [`FeatureFlagsMetrics`].
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct FeatureFlagsMetricStripe {
    /// Total flag evaluations recorded on this stripe.
    pub(crate) evaluations: AtomicU64,
    /// Evaluations that resolved to enabled (`true`) on this stripe.
    pub(crate) enabled_hits: AtomicU64,
    /// Evaluations that resolved to disabled (`false`) on this stripe.
    pub(crate) disabled_hits: AtomicU64,
    /// Requests rejected by a configured [`RouteFlagGate`] on this stripe.
    pub(crate) gated_rejections: AtomicU64,
}

/// 32-way sharded cache-line-aligned lock-free atomic feature-flag telemetry counters.
#[derive(Debug)]
pub(crate) struct FeatureFlagsMetrics {
    /// Per-thread counter stripes summed lazily during [`FeatureFlagsMetrics::snapshot`].
    pub(crate) stripes: Box<[FeatureFlagsMetricStripe; FEATURE_FLAGS_METRIC_STRIPES]>,
}

/// Immutable point-in-time snapshot of [`FeatureFlagsPlugin`] telemetry counters.
#[derive(Clone, Copy, Data, Debug, Default, Eq, PartialEq)]
pub struct FeatureFlagsMetricsSnapshot {
    /// Total flag evaluations executed.
    #[get(type(copy))]
    pub(crate) evaluations: u64,
    /// Evaluations that resolved to enabled (`true`).
    #[get(type(copy))]
    pub(crate) enabled_hits: u64,
    /// Evaluations that resolved to disabled (`false`).
    #[get(type(copy))]
    pub(crate) disabled_hits: u64,
    /// Requests rejected by a configured [`RouteFlagGate`].
    #[get(type(copy))]
    pub(crate) gated_rejections: u64,
}

/// Weighted variant arm for multi-variant feature flag rollouts.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct FlagVariant {
    /// Variant identifier (for example `"control"` or `"treatment"`).
    pub(crate) name: String,
    /// Relative weight in basis points (`0..=10_000`).
    #[get(type(copy))]
    pub(crate) weight_bps: u32,
}

/// Ordered request targeting rule overriding percentage rollouts.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct TargetingRule {
    /// Request predicate evaluated against incoming headers, query parameters, or path prefix.
    pub(crate) condition: TargetingCondition,
    /// Whether matching requests see the flag enabled.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Variant assigned to matching requests.
    pub(crate) variant: String,
}

/// Declarative specification for a single feature flag.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct FlagDefinition {
    /// Unique flag identifier.
    pub(crate) name: String,
    /// Master enable switch for the flag.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Emergency kill-switch override forcing the flag off immediately.
    #[get(type(copy))]
    pub(crate) kill_switch: bool,
    /// Deterministic sticky rollout exposure in basis points (`0..=10_000`).
    #[get(type(copy))]
    pub(crate) rollout_bps: u32,
    /// Exact subjects forced ON (`O(1)` lookup).
    pub(crate) allowlist: Vec<String>,
    /// Exact subjects forced OFF (`O(1)` lookup; takes precedence over allowlist and rules).
    pub(crate) blocklist: Vec<String>,
    /// Ordered request targeting rules evaluated before percentage bucketing.
    pub(crate) rules: Vec<TargetingRule>,
    /// Optional weighted multi-variant arms chosen when the flag evaluates to enabled.
    pub(crate) variants: Vec<FlagVariant>,
    /// Fallback enabled variant when `variants` is empty or has zero total weight.
    pub(crate) default_variant: String,
    /// Variant returned when the flag evaluates to disabled.
    pub(crate) off_variant: String,
}

/// Route-level gate rejecting requests under `path_prefix` whenever `flag_name` is disabled.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RouteFlagGate {
    /// Segment-bounded path prefix protected by this gate (for example `"/beta"`).
    pub(crate) path_prefix: String,
    /// Required feature flag name that must evaluate to enabled.
    pub(crate) flag_name: String,
    /// HTTP status code emitted when the gate blocks a request (`404`, `503`, etc.).
    #[get(type(copy))]
    pub(crate) status: usize,
    /// `Content-Type` header emitted on gate rejections.
    pub(crate) content_type: String,
    /// Body bytes emitted on gate rejections.
    pub(crate) body: Vec<u8>,
}

/// Result of evaluating one feature flag for a request.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct FlagEvaluation {
    /// Evaluated feature flag name.
    pub(crate) name: String,
    /// Whether the feature flag is active for this request.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Assigned variant label.
    pub(crate) variant: String,
    /// Reason explaining how the decision was reached.
    #[get(type(copy))]
    pub(crate) reason: FlagReason,
    /// Deterministic rollout bucket in `0..10_000`.
    #[get(type(copy))]
    pub(crate) bucket: u16,
}

/// Per-request collection of all evaluated feature flags stored in `Context`.
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct FeatureFlagEvaluations {
    /// Resolved sticky subject key for the request.
    pub(crate) subject: String,
    /// Snapshot generation observed when evaluating this request.
    #[get(type(copy))]
    pub(crate) generation: u64,
    /// Evaluated flags in snapshot definition order.
    pub(crate) entries: Vec<FlagEvaluation>,
}

/// Top-level configuration for [`FeatureFlagsPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct FeatureFlagsConfig {
    /// Configured feature flags.
    pub(crate) flags: Vec<FlagDefinition>,
    /// Optional route gates blocking requests when a required flag is disabled.
    pub(crate) gates: Vec<RouteFlagGate>,
    /// Request header name supplying the sticky subject key.
    pub(crate) subject_header: String,
    /// Optional cookie name supplying the fallback sticky subject key.
    #[get(type(clone))]
    pub(crate) subject_cookie: Option<String>,
    /// Fallback subject key used when neither header nor cookie supplies one.
    pub(crate) fallback_subject: String,
    /// Whether [`FeatureFlagsResponseHook`] emits a compact summary response header.
    #[get(type(copy))]
    pub(crate) emit_response_header: bool,
    /// Response header name emitted when `emit_response_header` is enabled.
    pub(crate) response_header_name: String,
}

/// Compiled targeting rule stored inside an immutable [`FlagSnapshot`].
#[derive(Clone, Debug)]
pub(crate) struct CompiledRule {
    /// Pre-normalized condition predicate.
    pub(crate) condition: CompiledCondition,
    /// Enabled flag state returned on match.
    pub(crate) enabled: bool,
    /// Variant label returned on match.
    pub(crate) variant: Arc<str>,
}

/// Compiled read-optimized representation of one [`FlagDefinition`].
#[derive(Clone, Debug)]
pub(crate) struct CompiledFlag {
    /// Flag identifier.
    pub(crate) name: Arc<str>,
    /// Pre-concatenated `<name>:rollout:` prefix bytes for stack single-shot hashing.
    pub(crate) rollout_hash_prefix: Box<[u8]>,
    /// Pre-concatenated `<name>:variant:` prefix bytes for stack single-shot hashing.
    pub(crate) variant_hash_prefix: Box<[u8]>,
    /// Master enable switch.
    pub(crate) enabled: bool,
    /// Emergency kill-switch override.
    pub(crate) kill_switch: bool,
    /// Clamped rollout basis points (`0..=10_000`).
    pub(crate) rollout_bps: u32,
    /// Small linear subject allowlist (`len <= SUBJECT_LIST_SMALL_MAX`).
    pub(crate) allowlist_small: Box<[Box<str>]>,
    /// Exact `O(1)` subject allowlist (`len > SUBJECT_LIST_SMALL_MAX`).
    pub(crate) allowlist: HashSetXxHash3_64<String>,
    /// Small linear subject blocklist (`len <= SUBJECT_LIST_SMALL_MAX`).
    pub(crate) blocklist_small: Box<[Box<str>]>,
    /// Exact `O(1)` subject blocklist (`len > SUBJECT_LIST_SMALL_MAX`).
    pub(crate) blocklist: HashSetXxHash3_64<String>,
    /// Compiled ordered targeting rules.
    pub(crate) rules: Box<[CompiledRule]>,
    /// Cumulative variant thresholds `(upper_bound_exclusive, variant_name)`.
    pub(crate) variant_thresholds: Box<[(u32, Arc<str>)]>,
    /// Total positive variant weight sum (`0` when no positive weighted arms exist).
    pub(crate) variant_total_weight: u32,
    /// Fallback enabled variant.
    pub(crate) default_variant: Arc<str>,
    /// Disabled variant.
    pub(crate) off_variant: Arc<str>,
}

/// Compiled route gate carrying prebuilt HTTP/1.1 wire bytes and H2/H3/HEAD fallback metadata.
#[derive(Clone, Debug)]
pub(crate) struct CompiledGate {
    /// Normalized segment-bounded path prefix.
    pub(crate) path_prefix: String,
    /// Index into `FlagSnapshot::ordered`, or `usize::MAX` when the referenced flag is absent.
    pub(crate) flag_index: usize,
    /// HTTP status code emitted on rejection.
    pub(crate) status: usize,
    /// `Content-Type` header emitted on rejection.
    pub(crate) content_type: Arc<str>,
    /// Body bytes emitted on rejection.
    pub(crate) body: Arc<[u8]>,
    /// Prebuilt HTTP/1.1 wire response bytes (with body).
    pub(crate) prebuilt_wire: Arc<[u8]>,
    /// Prebuilt HTTP/1.1 `HEAD` wire response bytes (headers only).
    pub(crate) prebuilt_head_wire: Arc<[u8]>,
}

/// Immutable compiled snapshot swapped atomically on hot-reload or kill-switch updates.
#[derive(Clone, Debug)]
pub(crate) struct FlagSnapshot {
    /// Original configuration retained for clone-on-update operations such as kill-switch toggles.
    pub(crate) config: FeatureFlagsConfig,
    /// Monotonic generation counter incremented on every snapshot replacement.
    pub(crate) generation: u64,
    /// `O(1)` index from flag name to position in `ordered`.
    pub(crate) flag_index: HashMapXxHash3_64<String, usize>,
    /// Compiled flags in deterministic definition order.
    pub(crate) ordered: Box<[CompiledFlag]>,
    /// Compiled route flag gates.
    pub(crate) gates: Box<[CompiledGate]>,
    /// Compact 64-bit folded prefilter mask over byte 1 (`b & 63`) of non-root route gates.
    pub(crate) gate_first_mask: u64,
    /// Whether a root `"/"` route gate exists.
    pub(crate) has_root_gate: bool,
    /// Minimum byte length among configured route gate prefixes (`usize::MAX` when empty).
    pub(crate) min_gate_prefix_len: usize,
    /// Lowercased subject header key for `O(1)` lookup.
    pub(crate) subject_header_lower: String,
    /// Optional subject cookie key.
    pub(crate) subject_cookie: Option<String>,
    /// Fallback subject key.
    pub(crate) fallback_subject: String,
    /// Whether response header emission is enabled.
    pub(crate) emit_response_header: bool,
    /// Response header name.
    pub(crate) response_header_name: String,
}

/// Thread-local cached immutable [`FlagSnapshot`] entry avoiding lock and `Arc` refcount traffic.
pub(crate) struct ThreadSnapshotCache {
    /// Owning [`FeatureFlagsPlugin`] instance identifier.
    pub(crate) engine_id: u64,
    /// Cached snapshot generation matching [`FeatureFlagsPlugin::generation_atomic`].
    pub(crate) generation: u64,
    /// Cached immutable snapshot handle.
    pub(crate) snapshot: Option<Arc<FlagSnapshot>>,
}

/// Keep-alive reusable attribute slot storing a staged route gate index (`usize::MAX` = none).
pub(crate) struct PendingGateRejectionSlot {
    /// Index into `FlagSnapshot::gates`, or `usize::MAX` when no gate rejection is pending.
    pub(crate) gate_index: AtomicUsize,
}

/// Lock-free read-optimized Feature Flags & Progressive Rollout engine and process-wide facade.
#[derive(Clone)]
pub struct FeatureFlagsPlugin {
    /// Unique engine ID for thread-local snapshot cache disambiguation.
    pub(crate) engine_id: u64,
    /// Atomic generation counter incremented on every snapshot replacement for lock-free cache checks.
    pub(crate) generation_atomic: Arc<AtomicU64>,
    /// Hot-reloadable immutable compiled snapshot.
    pub(crate) snapshot: Arc<RwLock<Arc<FlagSnapshot>>>,
    /// Cache-line-isolated lock-free telemetry counters.
    pub(crate) metrics: Arc<FeatureFlagsMetrics>,
    /// Lock-free mirror of `snapshot.emit_response_header` for zero-lock response hook short-circuiting.
    pub(crate) emit_response_header: Arc<AtomicBool>,
}

/// Opt-in request middleware evaluating feature flags and enforcing configured route gates.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-87)]
pub struct FeatureFlagsRequestHook;

/// Opt-in response middleware emitting the configured feature-flags summary response header.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::response_middleware(-67)]
pub struct FeatureFlagsResponseHook;
