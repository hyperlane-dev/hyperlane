use super::*;

/// Effective browser-hardening header policy resolved for a request or path rule.
#[derive(Clone, Copy, Data, Debug, Eq, Hash, PartialEq)]
pub struct DnsPrefetchControlPolicy {
    /// Value for `X-DNS-Prefetch-Control`, or `None` to omit.
    #[get(type(copy))]
    pub(crate) dns_prefetch: Option<DnsPrefetchMode>,
    /// Value for `X-Permitted-Cross-Domain-Policies`, or `None` to omit.
    #[get(type(copy))]
    pub(crate) cross_domain_policy: Option<CrossDomainPolicy>,
    /// When `true`, emits `X-Download-Options: noopen`.
    #[get(type(copy))]
    pub(crate) enable_download_options: bool,
    /// When `true`, emits `X-Content-Type-Options: nosniff`.
    #[get(type(copy))]
    pub(crate) enable_nosniff: bool,
    /// When `true`, emits `Origin-Agent-Cluster: ?1`.
    #[get(type(copy))]
    pub(crate) enable_origin_agent_cluster: bool,
    /// When `true`, stamps headers only on `text/html` and `application/xhtml+xml` responses.
    #[get(type(copy))]
    pub(crate) html_only: bool,
    /// When `true`, overwrites any existing values on managed headers; otherwise preserves them.
    #[get(type(copy))]
    pub(crate) overwrite_existing: bool,
    /// When `true`, suppresses all managed header stamping for matching requests.
    #[get(type(copy))]
    pub(crate) bypass: bool,
}

/// Path-scoped override applying a custom [`DnsPrefetchControlPolicy`] to matching paths.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct DnsPrefetchControlPathRule {
    /// Normalized exact path or segment-bounded prefix (must start with `/`).
    pub(crate) pattern: String,
    /// Whether `pattern` matches exact paths or segment-bounded prefixes.
    #[get(type(copy))]
    pub(crate) match_kind: DnsPrefetchPathMatch,
    /// Effective hardening policy applied to matching requests.
    #[get(type(copy))]
    pub(crate) policy: DnsPrefetchControlPolicy,
    /// Optional diagnostic profile label emitted via `X-Hardening-Profile` when enabled.
    pub(crate) profile_name: Option<String>,
}

/// Per-request resolution state stashed in [`Context`] under [`DNS_PREFETCH_CONTROL_ATTR`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct DnsPrefetchControlSummary {
    /// Effective policy resolved during the request phase (or updated dynamically via plugin helpers).
    #[get(type(copy))]
    pub(crate) policy: DnsPrefetchControlPolicy,
    /// Whether the request matched an exclusion or a bypass path rule.
    #[get(type(copy))]
    pub(crate) bypassed: bool,
    /// Whether a path rule override matched this request.
    #[get(type(copy))]
    pub(crate) matched_rule: bool,
    /// Whether the response phase skipped stamping because `html_only` rejected a non-HTML `Content-Type`.
    #[get(type(copy))]
    pub(crate) skipped_non_html: bool,
    /// Number of managed response headers actually stamped onto the response.
    #[get(type(copy))]
    pub(crate) headers_stamped: u8,
    /// Optional diagnostic profile label associated with the resolved policy.
    pub(crate) profile_name: Option<String>,
}

/// Declarative configuration compiled into an immutable zero-allocation [`DnsPrefetchControlEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct DnsPrefetchControlConfig {
    /// Global enable toggle; when `false`, all hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Default browser-hardening policy applied to requests not matching a path exclusion or rule.
    #[get(type(copy))]
    pub(crate) default_policy: DnsPrefetchControlPolicy,
    /// When `true`, emits the diagnostic `X-Hardening-Profile` response header.
    #[get(type(copy))]
    pub(crate) emit_profile_header: bool,
    /// Default diagnostic profile label emitted when `emit_profile_header` is `true`.
    pub(crate) default_profile_name: String,
    /// Exact paths bypassed completely from header stamping.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes bypassed completely from header stamping.
    pub(crate) excluded_prefixes: Vec<String>,
    /// Ordered exact and segment-bounded prefix path policy overrides.
    pub(crate) path_rules: Vec<DnsPrefetchControlPathRule>,
}

/// Point-in-time aggregated telemetry snapshot reported by [`DnsPrefetchControlEngine::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct DnsPrefetchControlMetricsSnapshot {
    /// Total requests evaluated by the request phase.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Requests bypassed via disabled config, exclusions, or bypass rules.
    #[get(type(copy))]
    pub(crate) requests_bypassed: u64,
    /// Requests matched by a custom [`DnsPrefetchControlPathRule`].
    #[get(type(copy))]
    pub(crate) path_rule_matches: u64,
    /// Total responses evaluated by the response phase.
    #[get(type(copy))]
    pub(crate) responses_checked: u64,
    /// Responses bypassed during response phase due to disabled config, bypass state, or empty policy.
    #[get(type(copy))]
    pub(crate) responses_bypassed: u64,
    /// Responses skipped because `html_only` was active and `Content-Type` was not HTML/XHTML.
    #[get(type(copy))]
    pub(crate) responses_skipped_non_html: u64,
    /// Responses that had at least one managed header stamped.
    #[get(type(copy))]
    pub(crate) responses_stamped: u64,
    /// Total `X-DNS-Prefetch-Control` headers written.
    #[get(type(copy))]
    pub(crate) dns_prefetch_written: u64,
    /// Total `X-Permitted-Cross-Domain-Policies` headers written.
    #[get(type(copy))]
    pub(crate) cross_domain_written: u64,
    /// Total `X-Download-Options` headers written.
    #[get(type(copy))]
    pub(crate) download_options_written: u64,
    /// Total `X-Content-Type-Options` headers written.
    #[get(type(copy))]
    pub(crate) nosniff_written: u64,
    /// Total `Origin-Agent-Cluster` headers written.
    #[get(type(copy))]
    pub(crate) origin_agent_cluster_written: u64,
    /// Total `X-Hardening-Profile` diagnostic headers written.
    #[get(type(copy))]
    pub(crate) profile_header_written: u64,
    /// Total managed headers left intact because `overwrite_existing` was `false`.
    #[get(type(copy))]
    pub(crate) existing_headers_preserved: u64,
}

/// Thread-safe cloneable handle to a compiled zero-allocation [`DnsPrefetchControlEngine`].
#[derive(Clone)]
pub struct DnsPrefetchControlEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<DnsPrefetchControlEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-dns-prefetch-control`.
pub struct DnsPrefetchControlPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-146`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-146)]
pub struct DnsPrefetchControlRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-20`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-20)]
pub struct DnsPrefetchControlResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct DnsPrefetchTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) total_requests: AtomicU64,
    /// Requests bypassed.
    pub(crate) requests_bypassed: AtomicU64,
    /// Path rules matched.
    pub(crate) path_rule_matches: AtomicU64,
    /// Responses evaluated.
    pub(crate) responses_checked: AtomicU64,
    /// Responses bypassed.
    pub(crate) responses_bypassed: AtomicU64,
    /// Responses skipped due to `html_only`.
    pub(crate) responses_skipped_non_html: AtomicU64,
    /// Responses stamped with >= 1 managed header.
    pub(crate) responses_stamped: AtomicU64,
    /// `X-DNS-Prefetch-Control` headers written.
    pub(crate) dns_prefetch_written: AtomicU64,
    /// `X-Permitted-Cross-Domain-Policies` headers written.
    pub(crate) cross_domain_written: AtomicU64,
    /// `X-Download-Options` headers written.
    pub(crate) download_options_written: AtomicU64,
    /// `X-Content-Type-Options` headers written.
    pub(crate) nosniff_written: AtomicU64,
    /// `Origin-Agent-Cluster` headers written.
    pub(crate) origin_agent_cluster_written: AtomicU64,
    /// `X-Hardening-Profile` headers written.
    pub(crate) profile_header_written: AtomicU64,
    /// Existing managed headers preserved.
    pub(crate) existing_headers_preserved: AtomicU64,
}

/// Compiled rule payload stored in exact and prefix rule lookup structures.
#[derive(Clone)]
pub(crate) struct CompiledPolicyRule {
    /// Effective hardening policy.
    pub(crate) policy: DnsPrefetchControlPolicy,
    /// Optional diagnostic profile label.
    pub(crate) profile_name: Option<Arc<str>>,
}

/// Compiled segment-bounded prefix rule ordered longest-prefix first.
#[derive(Clone)]
pub(crate) struct CompiledPrefixPolicyRule {
    /// Normalized prefix without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Policy and profile label applied on match.
    pub(crate) rule: CompiledPolicyRule,
}

/// Shared immutable compiled state backing [`DnsPrefetchControlEngine`].
pub(crate) struct DnsPrefetchControlEngineInner {
    /// Global enable flag.
    pub(crate) enabled: bool,
    /// Default browser-hardening policy.
    pub(crate) default_policy: DnsPrefetchControlPolicy,
    /// Whether to emit `X-Hardening-Profile`.
    pub(crate) emit_profile_header: bool,
    /// Pre-frozen default diagnostic profile label.
    pub(crate) default_profile_name: Arc<str>,
    /// 256-bit first-byte-after-slash prefilter mask for exact excluded paths.
    pub(crate) excluded_exact_mask: ByteBitset256,
    /// 64-bit length bitmask prefilter for exact excluded paths.
    pub(crate) excluded_exact_len_mask: u64,
    /// Whether `"/"` itself is in `excluded_paths`.
    pub(crate) excluded_root_exact: bool,
    /// Exact excluded paths (`O(1)` hash lookup).
    pub(crate) excluded_paths: HashSetXxHash3_64<Box<str>>,
    /// 256-bit first-byte-after-slash prefilter mask for excluded prefixes.
    pub(crate) excluded_prefix_mask: ByteBitset256,
    /// Whether `"/"` itself is in `excluded_prefixes` (excluding every path).
    pub(crate) excluded_root_prefix: bool,
    /// Segment-bounded excluded prefixes ordered longest-first.
    pub(crate) excluded_prefixes: Box<[Arc<str>]>,
    /// 256-bit first-byte-after-slash prefilter mask for exact policy rules.
    pub(crate) exact_rule_mask: ByteBitset256,
    /// 64-bit length bitmask prefilter for exact policy rules.
    pub(crate) exact_rule_len_mask: u64,
    /// Optional exact rule matching `"/"`.
    pub(crate) root_exact_rule: Option<CompiledPolicyRule>,
    /// Exact path rule lookup table (`O(1)`).
    pub(crate) exact_rules: HashMapXxHash3_64<Box<str>, CompiledPolicyRule>,
    /// 256-bit first-byte-after-slash prefilter mask for prefix policy rules.
    pub(crate) prefix_rule_mask: ByteBitset256,
    /// Optional catch-all prefix rule matching `"/"`.
    pub(crate) root_prefix_rule: Option<CompiledPolicyRule>,
    /// Segment-bounded prefix rules ordered longest-first.
    pub(crate) prefix_rules: Box<[CompiledPrefixPolicyRule]>,
    /// Fast flag skipping path matching completely when no exclusions or rules exist.
    pub(crate) has_path_logic: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[DnsPrefetchTelemetryStripe; TELEMETRY_STRIPES]>,
}
