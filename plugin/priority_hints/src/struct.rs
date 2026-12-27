use super::*;

/// Typed RFC 9218 HTTP priority value (`urgency` in `0..=7`, `incremental` boolean).
#[derive(Clone, Copy, Data, Debug, Eq, Hash, PartialEq)]
pub struct HttpPriority {
    /// RFC 9218 urgency parameter `u` (`0` = highest, `7` = lowest, default `3`).
    #[get(type(copy))]
    pub(crate) urgency: u8,
    /// RFC 9218 incremental delivery parameter `i` (`false` by default).
    #[get(type(copy))]
    pub(crate) incremental: bool,
}

/// Resolved priority metadata stored in [`Context`] under [`ATTR_HTTP_PRIORITY`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct PriorityDecision {
    /// Effective RFC 9218 priority selected for this request/response.
    #[get(type(copy))]
    pub(crate) priority: HttpPriority,
    /// Semantic [`PriorityClass`] derived from `priority.urgency`.
    #[get(type(copy))]
    pub(crate) class: PriorityClass,
    /// Source that determined `priority`.
    #[get(type(copy))]
    pub(crate) source: PrioritySource,
    /// Parsed incoming client `Priority` header, if present and syntactically valid.
    #[get(type(copy))]
    pub(crate) client_priority: Option<HttpPriority>,
}

/// Segment-bounded longest-prefix path override rule for RFC 9218 priority hints.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct PriorityPathRule {
    /// Normalized path prefix starting with `'/'` (for example `"/api/v1/checkout"`).
    pub(crate) path_prefix: String,
    /// Server-assigned [`HttpPriority`] applied to matching paths.
    #[get(type(copy))]
    pub(crate) priority: HttpPriority,
    /// Optional per-path [`PriorityMergePolicy`] overriding the global merge policy.
    #[get(type(copy))]
    pub(crate) merge_policy: Option<PriorityMergePolicy>,
    /// When `true`, skips all Priority Hints header injection for matching paths.
    #[get(type(copy))]
    pub(crate) bypass: bool,
}

/// Top-level RFC 9218 Priority Hints configuration compiled into an immutable [`PriorityHintsEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct PriorityHintsConfig {
    /// Baseline server priority used when no path, content-type, or extension rule applies (RFC 9218 default `u=3, i=false`).
    #[get(type(copy))]
    pub(crate) default_priority: HttpPriority,
    /// Global policy governing how incoming client `Priority` headers merge with server classification.
    #[get(type(copy))]
    pub(crate) merge_policy: PriorityMergePolicy,
    /// Inclusive lower urgency bound (`0..=7`) enforced under [`PriorityMergePolicy::ClampUrgency`].
    #[get(type(copy))]
    pub(crate) min_urgency: u8,
    /// Inclusive upper urgency bound (`0..=7`) enforced under [`PriorityMergePolicy::ClampUrgency`].
    #[get(type(copy))]
    pub(crate) max_urgency: u8,
    /// Emits the canonical RFC 9218 `Priority` response header when `true`.
    #[get(type(copy))]
    pub(crate) emit_response_header: bool,
    /// Preserves an existing route-supplied `Priority` response header when `true`.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
    /// Merges `Priority` into the response `Vary` header (deduplicated) when `true`.
    #[get(type(copy))]
    pub(crate) merge_vary: bool,
    /// Emits a diagnostic priority-class response header (default `x-priority-class`) when `true`.
    #[get(type(copy))]
    pub(crate) emit_class_header: bool,
    /// Custom diagnostic class header name (default [`DEFAULT_CLASS_HEADER`]).
    pub(crate) class_header_name: String,
    /// Automatically classifies responses by `Content-Type` media prefix when `true`.
    #[get(type(copy))]
    pub(crate) auto_classify_content_type: bool,
    /// Automatically classifies requests by URL path file extension when `true`.
    #[get(type(copy))]
    pub(crate) auto_classify_extension: bool,
    /// Segment-bounded path override rules evaluated longest-prefix first.
    pub(crate) path_rules: Vec<PriorityPathRule>,
    /// Custom lowercased `Content-Type` prefix overrides evaluated longest-prefix first.
    pub(crate) content_type_rules: Vec<(String, HttpPriority)>,
    /// Custom lowercased file-extension overrides (without leading `.`).
    pub(crate) extension_rules: Vec<(String, HttpPriority)>,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct PriorityHintsMetricsSnapshot {
    /// Total requests inspected by [`PriorityHintsEngine::apply_request`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests carrying a syntactically valid RFC 9218 `Priority` header.
    #[get(type(copy))]
    pub(crate) client_header_parsed: u64,
    /// Total requests carrying a malformed or out-of-range `Priority` header.
    #[get(type(copy))]
    pub(crate) client_header_invalid: u64,
    /// Total responses where the canonical `Priority` header was emitted.
    #[get(type(copy))]
    pub(crate) response_header_emitted: u64,
    /// Total responses where `Vary: Priority` was inserted or merged.
    #[get(type(copy))]
    pub(crate) vary_merged: u64,
    /// Total responses where the diagnostic class header was emitted.
    #[get(type(copy))]
    pub(crate) class_header_emitted: u64,
    /// Total requests matched by a [`PriorityPathRule`] override.
    #[get(type(copy))]
    pub(crate) path_overridden: u64,
    /// Total requests/responses classified via `Content-Type` or file extension.
    #[get(type(copy))]
    pub(crate) auto_classified: u64,
    /// Total responses honoring a manual [`PriorityHintsPlugin::set_priority`] override.
    #[get(type(copy))]
    pub(crate) manual_overridden: u64,
    /// Per-urgency emission/resolution counters indexed by RFC 9218 urgency `0..=7`.
    #[get(type(copy))]
    pub(crate) urgency_counts: [u64; URGENCY_BUCKET_COUNT],
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct PriorityTelemetryStripe {
    /// Total requests inspected.
    pub(crate) total_requests: AtomicU64,
    /// Valid client `Priority` headers parsed.
    pub(crate) client_header_parsed: AtomicU64,
    /// Invalid client `Priority` headers encountered.
    pub(crate) client_header_invalid: AtomicU64,
    /// Canonical `Priority` response headers emitted.
    pub(crate) response_header_emitted: AtomicU64,
    /// Responses with `Vary: Priority` merged.
    pub(crate) vary_merged: AtomicU64,
    /// Responses with diagnostic class header emitted.
    pub(crate) class_header_emitted: AtomicU64,
    /// Requests matched by a path rule.
    pub(crate) path_overridden: AtomicU64,
    /// Auto-classified requests/responses.
    pub(crate) auto_classified: AtomicU64,
    /// Manually overridden responses.
    pub(crate) manual_overridden: AtomicU64,
    /// Per-urgency counters indexed by RFC 9218 urgency `0..=7`.
    pub(crate) urgency_counts: [AtomicU64; URGENCY_BUCKET_COUNT],
}

/// Compiled segment-bounded path rule stored sorted longest-prefix first.
pub(crate) struct CompiledPathRule {
    /// Normalized path prefix (no trailing `/` except root `"/"`).
    pub(crate) path_prefix: String,
    /// Assigned server priority.
    pub(crate) priority: HttpPriority,
    /// Optional per-path merge policy.
    pub(crate) merge_policy: Option<PriorityMergePolicy>,
    /// Whether priority header emission is suppressed on matching paths.
    pub(crate) bypass: bool,
}

/// Shared immutable compiled state backing [`PriorityHintsEngine`].
pub(crate) struct PriorityHintsEngineInner {
    /// Default server priority.
    pub(crate) default_priority: HttpPriority,
    /// Global merge policy.
    pub(crate) merge_policy: PriorityMergePolicy,
    /// Lower urgency clamp bound (`0..=7`).
    pub(crate) min_urgency: u8,
    /// Upper urgency clamp bound (`0..=7`).
    pub(crate) max_urgency: u8,
    /// Emit `Priority` response header flag.
    pub(crate) emit_response_header: bool,
    /// Skip response emission when `Priority` header already exists.
    pub(crate) skip_if_present: bool,
    /// Deduplicated `Vary: Priority` merge flag.
    pub(crate) merge_vary: bool,
    /// Emit diagnostic class header flag.
    pub(crate) emit_class_header: bool,
    /// Lowercased diagnostic class header name.
    pub(crate) class_header_name: String,
    /// Enable built-in `Content-Type` auto-classification.
    pub(crate) auto_classify_content_type: bool,
    /// Enable built-in file-extension auto-classification.
    pub(crate) auto_classify_extension: bool,
    /// Compiled path rules sorted longest-prefix first.
    pub(crate) path_rules: Box<[CompiledPathRule]>,
    /// 256-bit second-byte prefilter mask over `path_rules`.
    pub(crate) path_rule_mask: [u64; 4],
    /// Minimum normalized byte length across non-root `path_rules`.
    pub(crate) path_rule_min_len: usize,
    /// Whether `path_rules` contains a root `"/"` rule.
    pub(crate) path_rule_has_root: bool,
    /// Fast flag skipping response-phase bypass rule scan when no path rule has `bypass == true`.
    pub(crate) has_bypass_rule: bool,
    /// Compiled custom `Content-Type` prefix rules sorted longest-prefix first.
    pub(crate) content_type_rules: Box<[(String, HttpPriority)]>,
    /// Compiled custom lowercased file-extension rules.
    pub(crate) extension_rules: Box<[(String, HttpPriority)]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[PriorityTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation RFC 9218 Priority Hints engine.
#[derive(Clone)]
pub struct PriorityHintsEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<PriorityHintsEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] facade for `hyperlane-plugin-priority-hints`.
pub struct PriorityHintsPlugin;

/// Opt-in request [`ServerHook`] automatically registered at priority `-126`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-126)]
pub struct PriorityHintsRequestHook;

/// Opt-in response [`ServerHook`] automatically registered at priority `-38`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-38)]
pub struct PriorityHintsResponseHook;
