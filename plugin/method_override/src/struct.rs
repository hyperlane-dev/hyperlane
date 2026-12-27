use super::*;

/// Compact HTTP method bitmask for branchless `<1ns` source and target method gating.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, Hash, PartialEq)]
pub struct MethodOverrideMethodMask {
    /// Underlying `METHOD_BIT_*` bitflags.
    #[get(type(copy))]
    pub(crate) bits: u16,
}

/// Segment-bounded path override rule customizing method-override behavior for a URL prefix.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct MethodOverridePathRule {
    /// Segment-bounded URL path prefix starting with `/` (for example `"/api/forms"`).
    pub(crate) prefix: String,
    /// Whether method override processing is active for matching paths (`false` bypasses cleanly).
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Optional per-rule allowed source methods overriding the global setting.
    #[get(type(copy))]
    pub(crate) allowed_source_methods: Option<MethodOverrideMethodMask>,
    /// Optional per-rule allowed target methods overriding the global setting.
    #[get(type(copy))]
    pub(crate) allowed_target_methods: Option<MethodOverrideMethodMask>,
    /// Optional per-rule query parameter override toggle.
    #[get(type(copy))]
    pub(crate) allow_query_param: Option<bool>,
    /// Optional per-rule disallowed override action.
    #[get(type(copy))]
    pub(crate) disallowed_action: Option<MethodOverrideDisallowedAction>,
}

/// Declarative configuration compiled into an immutable zero-allocation [`MethodOverrideEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct MethodOverrideConfig {
    /// Enables method override inspection and response header emission when `true`.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Allowed original HTTP methods permitted to carry overrides (defaults to `POST` only).
    #[get(type(copy))]
    pub(crate) allowed_source_methods: MethodOverrideMethodMask,
    /// Allowed target HTTP methods permitted as override destinations (defaults to `PUT | PATCH | DELETE`).
    #[get(type(copy))]
    pub(crate) allowed_target_methods: MethodOverrideMethodMask,
    /// Ordered HTTP request header names inspected in priority order.
    pub(crate) header_names: Vec<String>,
    /// Enables optional query parameter extraction (disabled by default for security).
    #[get(type(copy))]
    pub(crate) allow_query_param: bool,
    /// URL query parameter name checked when `allow_query_param` is enabled (defaults to `"_method"`).
    pub(crate) query_param_name: String,
    /// Policy action applied when an override candidate is invalid, forbidden, or disallowed.
    #[get(type(copy))]
    pub(crate) disallowed_action: MethodOverrideDisallowedAction,
    /// Emits and merges `Vary` response headers for the configured override headers when `true`.
    #[get(type(copy))]
    pub(crate) emit_vary: bool,
    /// Emits `X-Original-Method` diagnostic response header when an override occurred.
    #[get(type(copy))]
    pub(crate) emit_original_method_header: bool,
    /// Segment-bounded path override rules resolved longest-prefix first.
    pub(crate) path_rules: Vec<MethodOverridePathRule>,
    /// Exact normalized request paths excluded from method override processing.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded request path prefixes excluded from method override processing.
    pub(crate) excluded_prefixes: Vec<String>,
}

/// Reusable per-request method override state stored in [`Context`] under [`ATTR_METHOD_OVERRIDE_STATE`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct MethodOverrideState {
    /// Original incoming HTTP method before any override mutation.
    pub(crate) original_method: Method,
    /// Effective HTTP method after request-hook evaluation.
    pub(crate) effective_method: Method,
    /// Whether the request method was successfully overridden.
    #[get(type(copy))]
    pub(crate) overridden: bool,
    /// Transport source that supplied the override candidate, if any.
    #[get(type(copy))]
    pub(crate) source: Option<MethodOverrideSource>,
    /// Detailed evaluation outcome for this request.
    #[get(type(copy))]
    pub(crate) outcome: MethodOverrideOutcome,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct MethodOverrideMetricsSnapshot {
    /// Total requests inspected by [`MethodOverrideEngine::process_request_sync`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests whose HTTP method was safely overridden.
    #[get(type(copy))]
    pub(crate) overridden_total: u64,
    /// Total requests overridden via an HTTP request header.
    #[get(type(copy))]
    pub(crate) overridden_via_header: u64,
    /// Total requests overridden via the optional URL query parameter.
    #[get(type(copy))]
    pub(crate) overridden_via_query: u64,
    /// Total requests with a disallowed or malformed override ignored under `Ignore` mode.
    #[get(type(copy))]
    pub(crate) disallowed_ignored: u64,
    /// Total requests rejected with `405` or `400` due to disallowed or malformed overrides.
    #[get(type(copy))]
    pub(crate) disallowed_rejected: u64,
    /// Total requests skipped due to disabled mode, path exclusion, or source-method gate.
    #[get(type(copy))]
    pub(crate) skipped_requests: u64,
    /// Total responses where `Vary` was inserted or extended.
    #[get(type(copy))]
    pub(crate) vary_emitted: u64,
    /// Total responses where `X-Original-Method` was emitted.
    #[get(type(copy))]
    pub(crate) original_method_emitted: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct MethodOverrideTelemetryStripe {
    /// Total requests inspected.
    pub(crate) total_requests: AtomicU64,
    /// Total requests overridden.
    pub(crate) overridden_total: AtomicU64,
    /// Total requests overridden via header.
    pub(crate) overridden_via_header: AtomicU64,
    /// Total requests overridden via query parameter.
    pub(crate) overridden_via_query: AtomicU64,
    /// Total disallowed overrides ignored.
    pub(crate) disallowed_ignored: AtomicU64,
    /// Total disallowed overrides rejected.
    pub(crate) disallowed_rejected: AtomicU64,
    /// Total skipped requests.
    pub(crate) skipped_requests: AtomicU64,
    /// Total responses where `Vary` was emitted or merged.
    pub(crate) vary_emitted: AtomicU64,
    /// Total responses where `X-Original-Method` was emitted.
    pub(crate) original_method_emitted: AtomicU64,
}

/// Staged synchronous rejection marker carried from `try_handle_sync` to `handle`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MethodOverrideRejectPending {
    /// Rejection policy action (`RejectMethodNotAllowed` or `RejectBadRequest`).
    pub(crate) action: MethodOverrideDisallowedAction,
    /// Allowed target method bitmask used to build the `Allow` header for `405` responses.
    pub(crate) allow_mask: u16,
}

/// Precompiled policy bundle shared by both the default configuration and each segment-bounded path rule.
pub(crate) struct CompiledMethodOverrideRule {
    /// Normalized segment-bounded path prefix (`""` for default rule).
    pub(crate) prefix: Box<str>,
    /// Whether method override processing is active for this rule.
    pub(crate) enabled: bool,
    /// Allowed original source method bitmask.
    pub(crate) allowed_source_bits: u16,
    /// Allowed target method bitmask (guaranteed free of `TRACE` and `CONNECT`).
    pub(crate) allowed_target_bits: u16,
    /// Whether query-parameter extraction is permitted under this rule.
    pub(crate) allow_query_param: bool,
    /// Disallowed override action (`Ignore`, `RejectMethodNotAllowed`, `RejectBadRequest`).
    pub(crate) disallowed_action: MethodOverrideDisallowedAction,
    /// Prebuilt `Allow` header value listing allowed target methods for `405` responses.
    pub(crate) allow_header: Box<str>,
    /// Prebuilt frozen HTTP/1.1 `405 Method Not Allowed` wire response bytes.
    pub(crate) wire_405: Box<[u8]>,
    /// Prebuilt frozen HTTP/1.1 `400 Bad Request` wire response bytes.
    pub(crate) wire_400: Box<[u8]>,
}

/// Shared immutable compiled state backing [`MethodOverrideEngine`].
pub(crate) struct MethodOverrideEngineInner {
    /// Default compiled rule used when no path rule matches.
    pub(crate) default_rule: CompiledMethodOverrideRule,
    /// Longest-prefix-first segment-bounded path override rules.
    pub(crate) path_rules: Box<[CompiledMethodOverrideRule]>,
    /// 256-bit second-byte prefilter mask over `path_rules`.
    pub(crate) path_rule_mask: [u64; 4],
    /// Minimum normalized length across non-root `path_rules`.
    pub(crate) path_rule_min_len: usize,
    /// Whether `path_rules` contains a root `"/"` rule.
    pub(crate) path_rule_has_root: bool,
    /// Ordered lowercased override request header names.
    pub(crate) header_names_lower: Box<[Box<str>]>,
    /// 64-bit length bitmask prefiltering `header_names_lower` in O(1).
    pub(crate) header_len_mask: u64,
    /// 256-bit case-folded first-byte prefilter mask over `header_names_lower`.
    pub(crate) header_first_mask: [u64; 4],
    /// Ordered canonical header names used for `Vary` header merging.
    pub(crate) vary_tokens: Box<[Box<str>]>,
    /// Pre-baked comma-space joined `Vary` header value for zero-allocation fast inserts.
    pub(crate) frozen_vary_header: Box<str>,
    /// Configured query parameter name (for example `"_method"`).
    pub(crate) query_param_name: Box<str>,
    /// Whether `Vary` response headers are emitted and merged.
    pub(crate) emit_vary: bool,
    /// Whether `X-Original-Method` diagnostic header is emitted on overridden responses.
    pub(crate) emit_original_method_header: bool,
    /// Linear small-set exact excluded paths (`<= EXACT_LINEAR_THRESHOLD`) avoiding hashing.
    pub(crate) excluded_small: Box<[Box<str>]>,
    /// 64-bit length bitmask prefiltering `excluded_small` in O(1).
    pub(crate) excluded_len_mask: u64,
    /// `XxHash3_64` hash set of exact excluded paths (`> EXACT_LINEAR_THRESHOLD`).
    pub(crate) excluded_set: Option<HashSetXxHash3_64<String>>,
    /// Segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit second-byte prefilter mask over `excluded_prefixes`.
    pub(crate) excluded_prefix_mask: [u64; 4],
    /// Minimum normalized length across non-root `excluded_prefixes`.
    pub(crate) excluded_prefix_min_len: usize,
    /// Whether `excluded_prefixes` contains a root `"/"` exclusion.
    pub(crate) excluded_prefix_has_root: bool,
    /// Fast flag skipping exclusion checks when no exclusions exist.
    pub(crate) has_exclusions: bool,
    /// Fast flag skipping path normalization when neither exclusions nor path rules exist.
    pub(crate) has_path_dispatch: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[MethodOverrideTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation HTTP Method Override engine.
#[derive(Clone)]
pub struct MethodOverrideEngine {
    /// Shared immutable compiled state.
    pub(crate) inner: Arc<MethodOverrideEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper facade for `hyperlane-plugin-method-override`.
pub struct MethodOverridePlugin;

/// Opt-in request [`ServerHook`] automatically registered at priority `-137`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-137)]
pub struct MethodOverrideRequestHook;

/// Opt-in response [`ServerHook`] automatically registered at priority `-29`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-29)]
pub struct MethodOverrideResponseHook;
