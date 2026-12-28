use super::*;

/// Declarative W3C/WHATWG Cross-Origin Isolation policy applied by default or per-route override.
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct CrossOriginIsolationPolicy {
    /// Optional enforced `Cross-Origin-Opener-Policy` directive.
    #[get(type(copy))]
    pub(crate) coop: Option<CoopPolicy>,
    /// Optional enforced `Cross-Origin-Embedder-Policy` directive.
    #[get(type(copy))]
    pub(crate) coep: Option<CoepPolicy>,
    /// Optional `Cross-Origin-Resource-Policy` directive.
    #[get(type(copy))]
    pub(crate) corp: Option<CorpPolicy>,
    /// When `true`, emits `Origin-Agent-Cluster: ?1`.
    #[get(type(copy))]
    pub(crate) origin_agent_cluster: bool,
    /// Optional `Cross-Origin-Opener-Policy-Report-Only` audit directive.
    #[get(type(copy))]
    pub(crate) coop_report_only: Option<CoopPolicy>,
    /// Optional `Cross-Origin-Embedder-Policy-Report-Only` audit directive.
    #[get(type(copy))]
    pub(crate) coep_report_only: Option<CoepPolicy>,
    /// Optional RFC 7230 Reporting API endpoint token appended as `; report-to="<endpoint>"` to COOP/COEP headers.
    pub(crate) report_to: Option<String>,
    /// When `true`, document-scoped headers (COOP, COEP, Report-Only, `Origin-Agent-Cluster`) are emitted only on HTML responses.
    #[get(type(copy))]
    pub(crate) only_on_html: bool,
}

/// Path-scoped override rule mapping an exact path or segment-bounded prefix to a [`CrossOriginIsolationPolicy`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CrossOriginIsolationRule {
    /// Normalized path or segment-bounded prefix starting with `/`.
    pub(crate) pattern: String,
    /// Path matching mode (`Exact` or segment-bounded `Prefix`).
    #[get(type(copy))]
    pub(crate) match_kind: CrossOriginIsolationPathMatch,
    /// Cross-origin isolation policy applied when this rule matches.
    pub(crate) policy: CrossOriginIsolationPolicy,
}

/// Top-level declarative configuration compiled into an immutable [`CrossOriginIsolationEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CrossOriginIsolationConfig {
    /// Fallback policy applied when no exact or prefix path override matches.
    pub(crate) default_policy: CrossOriginIsolationPolicy,
    /// Ordered exact and segment-bounded prefix path override rules.
    pub(crate) rules: Vec<CrossOriginIsolationRule>,
    /// When `true`, skips overwriting isolation headers already present on the response.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
}

/// Resolved cross-origin isolation decision metadata exposed to handlers via [`CrossOriginIsolationPlugin::get_decision`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct CrossOriginIsolationDecision {
    /// Pre-formatted `Cross-Origin-Opener-Policy` header value, if active.
    pub(crate) coop_header: Option<String>,
    /// Pre-formatted `Cross-Origin-Embedder-Policy` header value, if active.
    pub(crate) coep_header: Option<String>,
    /// Pre-formatted `Cross-Origin-Resource-Policy` header value, if active.
    pub(crate) corp_header: Option<String>,
    /// Pre-formatted `Cross-Origin-Opener-Policy-Report-Only` header value, if active.
    pub(crate) coop_report_only_header: Option<String>,
    /// Pre-formatted `Cross-Origin-Embedder-Policy-Report-Only` header value, if active.
    pub(crate) coep_report_only_header: Option<String>,
    /// Whether `Origin-Agent-Cluster: ?1` is active for this request.
    #[get(type(copy))]
    pub(crate) origin_agent_cluster: bool,
    /// Whether the active COOP + COEP combination enables browser `self.crossOriginIsolated` (`SharedArrayBuffer`).
    #[get(type(copy))]
    pub(crate) is_cross_origin_isolated: bool,
    /// Whether a path override rule matched rather than the default policy.
    #[get(type(copy))]
    pub(crate) matched_override: bool,
}

/// Aggregated point-in-time telemetry snapshot summed across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct CrossOriginIsolationMetricsSnapshot {
    /// Total requests evaluated by the request hook or [`CrossOriginIsolationEngine::evaluate_request`].
    #[get(type(copy))]
    pub(crate) requests_evaluated: u64,
    /// Total responses processed by the response hook or [`CrossOriginIsolationEngine::apply_response`].
    #[get(type(copy))]
    pub(crate) responses_processed: u64,
    /// Total `Cross-Origin-Opener-Policy` headers injected.
    #[get(type(copy))]
    pub(crate) coop_injected: u64,
    /// Total `Cross-Origin-Embedder-Policy` headers injected.
    #[get(type(copy))]
    pub(crate) coep_injected: u64,
    /// Total `Cross-Origin-Resource-Policy` headers injected.
    #[get(type(copy))]
    pub(crate) corp_injected: u64,
    /// Total `Origin-Agent-Cluster` headers injected.
    #[get(type(copy))]
    pub(crate) oac_injected: u64,
    /// Total `-Report-Only` (COOP or COEP) headers injected.
    #[get(type(copy))]
    pub(crate) report_only_injected: u64,
    /// Total responses whose document-level headers were skipped because `only_on_html` was enabled on a non-HTML response.
    #[get(type(copy))]
    pub(crate) skipped_non_html: u64,
    /// Total individual header writes skipped because `skip_if_present` was enabled and the header existed.
    #[get(type(copy))]
    pub(crate) skipped_present: u64,
}

/// Thread-safe cloneable handle to a compiled W3C/WHATWG Cross-Origin Isolation middleware engine.
#[derive(Clone)]
pub struct CrossOriginIsolationEngine {
    /// Shared immutable compiled policy tables, pre-allocated slots, and striped telemetry.
    pub(crate) inner: Arc<CrossOriginIsolationEngineInner>,
}

/// Process-wide lifecycle controller and [`Context`] inspection namespace for `hyperlane-plugin-cross-origin-isolation`.
pub struct CrossOriginIsolationPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-133`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-133)]
pub struct CrossOriginIsolationRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-33`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-33)]
pub struct CrossOriginIsolationResponseHook;

/// Lightweight matched policy slot stashed inside [`Context`] with zero per-request allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MatchedPolicySlot {
    /// Index into `CrossOriginIsolationEngineInner::policies` (`0` = default, `1..` = overrides).
    pub(crate) policy_idx: usize,
    /// Whether this match came from a path override rule.
    pub(crate) matched_override: bool,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct CrossOriginIsolationTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) requests_evaluated: AtomicU64,
    /// Total default-policy full-header responses (coalesces up to 6 hot-path atomics into 1).
    pub(crate) default_full_hits: AtomicU64,
    /// Total responses processed.
    pub(crate) responses_processed: AtomicU64,
    /// Total COOP headers injected.
    pub(crate) coop_injected: AtomicU64,
    /// Total COEP headers injected.
    pub(crate) coep_injected: AtomicU64,
    /// Total CORP headers injected.
    pub(crate) corp_injected: AtomicU64,
    /// Total `Origin-Agent-Cluster` headers injected.
    pub(crate) oac_injected: AtomicU64,
    /// Total `-Report-Only` headers injected.
    pub(crate) report_only_injected: AtomicU64,
    /// Total responses gated out by `only_on_html`.
    pub(crate) skipped_non_html: AtomicU64,
    /// Total headers skipped by `skip_if_present`.
    pub(crate) skipped_present: AtomicU64,
}

/// Precompiled immutable isolation policy holding frozen header strings and a reusable `Context` attribute slot.
pub(crate) struct CompiledPolicy {
    /// Frozen `Cross-Origin-Opener-Policy` header value (with optional `; report-to="..."`).
    pub(crate) coop_header: Option<Box<str>>,
    /// Frozen `Cross-Origin-Embedder-Policy` header value (with optional `; report-to="..."`).
    pub(crate) coep_header: Option<Box<str>>,
    /// Frozen `Cross-Origin-Resource-Policy` header value.
    pub(crate) corp_header: Option<Box<str>>,
    /// Frozen `Cross-Origin-Opener-Policy-Report-Only` header value.
    pub(crate) coop_report_only_header: Option<Box<str>>,
    /// Frozen `Cross-Origin-Embedder-Policy-Report-Only` header value.
    pub(crate) coep_report_only_header: Option<Box<str>>,
    /// Whether `Origin-Agent-Cluster: ?1` is enabled.
    pub(crate) origin_agent_cluster: bool,
    /// Whether document-scoped headers require an HTML `Content-Type`.
    pub(crate) only_on_html: bool,
    /// Whether this policy satisfies browser `self.crossOriginIsolated` (`SharedArrayBuffer`).
    pub(crate) is_cross_origin_isolated: bool,
    /// Whether any document-scoped header (COOP, COEP, Report-Only, OAC) is configured.
    pub(crate) has_document_headers: bool,
    /// Whether all headers are disabled (`Disabled` fast path).
    pub(crate) is_empty: bool,
    /// Pre-packed `(header_name, header_value)` list for single-loop empty-response injection.
    pub(crate) all_headers: Box<[(&'static str, Box<str>)]>,
    /// Number of `-Report-Only` headers enabled on this policy (`0`, `1`, or `2`).
    pub(crate) report_only_count: u64,
    /// Pre-allocated `Context` attribute handle cloned in O(1) atomic increment without heap allocation.
    pub(crate) slot_attr: ArcAnySendSync,
}

/// Precompiled segment-bounded prefix override ordered longest-prefix first.
pub(crate) struct CompiledPrefixRule {
    /// Normalized prefix string without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Index into `CrossOriginIsolationEngineInner::policies`.
    pub(crate) policy_idx: usize,
}

/// Shared immutable compiled state backing [`CrossOriginIsolationEngine`].
pub(crate) struct CrossOriginIsolationEngineInner {
    /// Compiled policies (`policies[0]` is the default policy; `policies[1..]` are path overrides).
    pub(crate) policies: Box<[CompiledPolicy]>,
    /// `O(1)` exact-path lookup mapping normalized path -> policy index.
    pub(crate) exact_map: HashMapXxHash3_64<Box<str>, usize>,
    /// Optional exact-path policy index for `"/"`.
    pub(crate) exact_root_idx: Option<usize>,
    /// 256-bit second-byte prefilter mask for non-root exact rules.
    pub(crate) exact_mask: [u64; 4],
    /// 64-bit length mask for non-root exact rules (`len < 64`).
    pub(crate) exact_len_mask: u64,
    /// Whether any non-root exact rule has length `>= 64`.
    pub(crate) exact_has_long: bool,
    /// Segment-bounded prefix rules sorted longest-prefix first.
    pub(crate) prefix_rules: Box<[CompiledPrefixRule]>,
    /// Whether `prefix_rules` contains a root `"/"` rule.
    pub(crate) prefix_has_root: bool,
    /// 256-bit second-byte prefilter mask for non-root prefix rules.
    pub(crate) prefix_mask: [u64; 4],
    /// Minimum normalized length across non-root prefix rules.
    pub(crate) prefix_min_len: usize,
    /// Fast flag skipping exact-map lookup when no exact rules exist.
    pub(crate) has_exact: bool,
    /// Fast flag skipping prefix scan when no prefix rules exist.
    pub(crate) has_prefixes: bool,
    /// Whether existing response headers skip overwriting.
    pub(crate) skip_if_present: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[CrossOriginIsolationTelemetryStripe; TELEMETRY_STRIPES]>,
}
