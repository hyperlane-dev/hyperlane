use super::*;

/// Route, HTTP method, and response status scoping attached to a [`HeaderTransformRule`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct HeaderRuleScope {
    /// Segment-bounded path prefixes included by this rule (empty includes all paths).
    pub(crate) path_prefixes: Vec<String>,
    /// Exact request paths included by this rule (empty imposes no exact-path filter).
    pub(crate) exact_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from this rule.
    pub(crate) exclude_prefixes: Vec<String>,
    /// Bitmask of HTTP methods matched by this rule (default [`METHOD_MASK_ALL`]).
    #[get(type(copy))]
    pub(crate) methods_mask: u16,
    /// Bitmask of response status classes (`1xx`..`5xx`) matched by response rules (default [`STATUS_CLASS_ALL`]).
    #[get(type(copy))]
    pub(crate) status_class_mask: u8,
    /// Optional list of exact HTTP status codes (`100..=599`) matched in addition to or instead of `status_class_mask`.
    pub(crate) exact_statuses: Vec<usize>,
}

/// Single declarative header transformation rule for either request or response processing.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct HeaderTransformRule {
    /// Execution phase ([`HeaderTransformPhase::Request`] or [`HeaderTransformPhase::Response`]).
    #[get(type(copy))]
    pub(crate) phase: HeaderTransformPhase,
    /// Header mutation or redaction action to perform.
    pub(crate) action: HeaderAction,
    /// Route, method, and status scoping predicates.
    pub(crate) scope: HeaderRuleScope,
}

/// Top-level configuration compiled into an immutable [`HeaderTransformEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct HeaderTransformConfig {
    /// Operating mode ([`HeaderTransformMode::Active`] or [`HeaderTransformMode::Monitor`]).
    #[get(type(copy))]
    pub(crate) mode: HeaderTransformMode,
    /// Ordered list of request and response header transformation rules.
    pub(crate) rules: Vec<HeaderTransformRule>,
    /// Exact request paths exempted globally from all request and response transformations.
    pub(crate) exempt_paths: Vec<String>,
    /// Segment-bounded path prefixes exempted globally from all transformations.
    pub(crate) exempt_prefixes: Vec<String>,
}

/// Per-phase execution summary returned by [`HeaderTransformEngine::apply_request`] and [`HeaderTransformEngine::apply_response`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct HeaderTransformOutcome {
    /// Whether at least one rule matched and applied (or would apply in `Monitor` mode).
    #[get(type(copy))]
    pub(crate) transformed: bool,
    /// Number of header set/add/rename operations performed (or simulated in `Monitor` mode).
    #[get(type(copy))]
    pub(crate) headers_set: u64,
    /// Number of header entries removed (or matched for removal in `Monitor` mode).
    #[get(type(copy))]
    pub(crate) headers_removed: u64,
    /// Number of sensitive header values redacted (or matched for redaction in `Monitor` mode).
    #[get(type(copy))]
    pub(crate) headers_redacted: u64,
    /// Whether the phase was skipped due to global exemptions, empty phase rules, or no rule matches.
    #[get(type(copy))]
    pub(crate) skipped: bool,
}

/// Point-in-time aggregated telemetry snapshot reported by [`HeaderTransformEngine::metrics`] and [`HeaderTransformPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct HeaderTransformMetricsSnapshot {
    /// Total requests with at least one matching request-phase header transformation.
    #[get(type(copy))]
    pub(crate) req_transformed: u64,
    /// Total responses with at least one matching response-phase header transformation.
    #[get(type(copy))]
    pub(crate) resp_transformed: u64,
    /// Total header set, append, set-if-missing, and rename target writes across both phases.
    #[get(type(copy))]
    pub(crate) headers_set: u64,
    /// Total header entries removed via `Remove`, `RemovePrefix`, or `Rename` source moves.
    #[get(type(copy))]
    pub(crate) headers_removed: u64,
    /// Total sensitive header values redacted across both phases.
    #[get(type(copy))]
    pub(crate) headers_redacted: u64,
    /// Total request or response phases skipped without any transformation.
    #[get(type(copy))]
    pub(crate) skipped: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct HeaderTransformTelemetryStripe {
    /// Requests transformed counter.
    pub(crate) req_transformed: AtomicU64,
    /// Responses transformed counter.
    pub(crate) resp_transformed: AtomicU64,
    /// Headers set/added/renamed counter.
    pub(crate) headers_set: AtomicU64,
    /// Headers removed counter.
    pub(crate) headers_removed: AtomicU64,
    /// Headers redacted counter.
    pub(crate) headers_redacted: AtomicU64,
    /// Skipped phase evaluations counter.
    pub(crate) skipped: AtomicU64,
}

/// Pre-compiled scope matcher attached to a single [`CompiledRule`].
pub(crate) struct CompiledScope {
    /// Normalized segment-bounded path prefixes included by this rule.
    pub(crate) path_prefixes: Box<[String]>,
    /// Linear table of exact included paths when count `<= EXACT_SET_THRESHOLD`.
    pub(crate) exact_small: Box<[String]>,
    /// Optional `XxHash3_64` set of exact included paths when count `> EXACT_SET_THRESHOLD`.
    pub(crate) exact_set: Option<HashSetXxHash3_64<String>>,
    /// Normalized segment-bounded excluded path prefixes.
    pub(crate) exclude_prefixes: Box<[String]>,
    /// 256-bit prefilter mask over byte 1 of excluded path prefixes.
    pub(crate) exclude_first_mask: [u64; 4],
    /// Whether a root `"/"` exclude prefix is configured on this scope.
    pub(crate) has_root_exclude: bool,
    /// 256-bit prefilter mask over byte 1 of included paths and prefixes.
    pub(crate) include_first_mask: [u64; 4],
    /// Whether a root `"/"` include path or prefix is configured on this scope.
    pub(crate) has_root_include: bool,
    /// Precomputed flag indicating whether any path filter (include or exclude) is configured.
    pub(crate) has_path_filter: bool,
    /// Active HTTP method bitmask.
    pub(crate) methods_mask: u16,
    /// Pre-compiled 500-bit status bitset covering `100..=599` (unifies `status_class_mask` and `exact_statuses`).
    pub(crate) status_bitset: [u64; 8],
    /// Fast flag skipping status bitset checks when all valid statuses `100..=599` are matched.
    pub(crate) match_all_statuses: bool,
}

/// Pre-compiled transformation rule combining validated action and `O(1)` scope matcher.
pub(crate) struct CompiledRule {
    /// Pre-compiled action.
    pub(crate) action: CompiledAction,
    /// Pre-compiled route, method, and status scope.
    pub(crate) scope: CompiledScope,
}

/// Immutable compiled engine state shared across worker threads via [`Arc`].
pub(crate) struct HeaderTransformEngineInner {
    /// Operating mode (`Active` or `Monitor`).
    pub(crate) mode: HeaderTransformMode,
    /// Linear table of globally exempt exact paths when count `<= EXACT_SET_THRESHOLD`.
    pub(crate) exempt_small: Box<[String]>,
    /// Optional `XxHash3_64` set of globally exempt exact paths when count `> EXACT_SET_THRESHOLD`.
    pub(crate) exempt_set: Option<HashSetXxHash3_64<String>>,
    /// Normalized segment-bounded globally exempt path prefixes.
    pub(crate) exempt_prefixes: Box<[String]>,
    /// 256-bit prefilter mask over byte 1 of globally exempt paths and prefixes.
    pub(crate) exempt_first_mask: [u64; 4],
    /// Whether a root `"/"` global exemption exists.
    pub(crate) has_root_exempt: bool,
    /// Fast flag skipping global exemption checks when no exemptions exist.
    pub(crate) has_exemptions: bool,
    /// Bitwise union of `methods_mask` across all request rules for `O(1)` early bypass.
    pub(crate) req_methods_union: u16,
    /// Bitwise union of `methods_mask` across all response rules for `O(1)` early bypass.
    pub(crate) resp_methods_union: u16,
    /// Bitwise union of `status_bitset` across all response rules for `O(1)` early bypass.
    pub(crate) resp_status_union: [u64; 8],
    /// Whether any request rule inspects the request path.
    pub(crate) req_needs_path: bool,
    /// Whether any response rule inspects the request path.
    pub(crate) resp_needs_path: bool,
    /// Pre-compiled request-phase transformation rules.
    pub(crate) req_rules: Box<[CompiledRule]>,
    /// Pre-compiled response-phase transformation rules.
    pub(crate) resp_rules: Box<[CompiledRule]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[HeaderTransformTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation header transformation engine.
#[derive(Clone)]
pub struct HeaderTransformEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<HeaderTransformEngineInner>,
}

/// Process-wide lifecycle controller for [`RequestHeaderTransformHook`] and [`ResponseHeaderTransformHook`].
pub struct HeaderTransformPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-101` (immediately after URL rewrite and before CORS/auth).
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-101)]
pub struct RequestHeaderTransformHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-52` (after compression/range/chaos and before observability hooks).
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-52)]
pub struct ResponseHeaderTransformHook;
