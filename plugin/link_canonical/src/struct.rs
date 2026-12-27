use super::*;

/// Effective canonical `Link` header policy resolved for a request or path rule.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct LinkCanonicalPolicy {
    /// Optional pre-validated canonical origin (`https://example.com` or `http://example.com:8080`).
    pub(crate) base_origin: Option<String>,
    /// Optional canonical host override (`www.example.com`) applied when `base_origin` is unset.
    pub(crate) canonical_host: Option<String>,
    /// Optional pinned absolute canonical URL overriding dynamic request URL construction.
    pub(crate) explicit_canonical_url: Option<String>,
    /// When `true`, forces the canonical URL scheme to `https` unless `base_origin` specifies one.
    #[get(type(copy))]
    pub(crate) force_https: bool,
    /// When `true`, ASCII-lowercases the canonical URL path component.
    #[get(type(copy))]
    pub(crate) lowercase_path: bool,
    /// Trailing-slash normalization behavior applied to non-root paths.
    #[get(type(copy))]
    pub(crate) trailing_slash_mode: TrailingSlashMode,
    /// Query-parameter filtering policy applied when building canonical URLs.
    pub(crate) query_param_mode: QueryParamMode,
    /// Response `Content-Type` eligibility filter.
    #[get(type(copy))]
    pub(crate) content_type_filter: LinkCanonicalContentTypeFilter,
    /// Inclusive minimum HTTP status code eligible for canonical stamping (default `200`).
    #[get(type(copy))]
    pub(crate) min_status: u16,
    /// Inclusive maximum HTTP status code eligible for canonical stamping (default `299`).
    #[get(type(copy))]
    pub(crate) max_status: u16,
    /// When `true`, replaces any existing `Link` header; when `false`, preserves existing canonical links or appends `, <...>; rel="canonical"`.
    #[get(type(copy))]
    pub(crate) overwrite_existing: bool,
    /// When `true`, resolves and records canonical metadata without stamping the response `Link` header.
    #[get(type(copy))]
    pub(crate) audit_only: bool,
    /// When `true`, bypasses canonical URL resolution and stamping completely.
    #[get(type(copy))]
    pub(crate) bypass: bool,
}

/// Path-scoped override applying a custom [`LinkCanonicalPolicy`] to matching paths.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct LinkCanonicalPathRule {
    /// Normalized exact path or segment-bounded prefix (must start with `/`).
    pub(crate) pattern: String,
    /// Whether `pattern` matches exact paths or segment-bounded prefixes.
    #[get(type(copy))]
    pub(crate) match_kind: LinkCanonicalPathMatch,
    /// Effective canonical policy applied to matching requests.
    pub(crate) policy: LinkCanonicalPolicy,
}

/// Per-request canonical resolution state stashed in [`Context`] under [`LINK_CANONICAL_ATTR`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct LinkCanonicalSummary {
    /// Resolved absolute canonical URL, when available and safe.
    pub(crate) canonical_url: Option<String>,
    /// Pre-built RFC 6596 `Link` header value (`<url>; rel="canonical"`), ready for response stamping.
    pub(crate) link_header_value: Option<String>,
    /// Provenance of the resolved canonical URL.
    #[get(type(copy))]
    pub(crate) source: LinkCanonicalSource,
    /// Whether this request matched an exclusion, bypass rule, or manual bypass.
    #[get(type(copy))]
    pub(crate) bypassed: bool,
    /// Whether a [`LinkCanonicalPathRule`] override matched this request.
    #[get(type(copy))]
    pub(crate) matched_rule: bool,
    /// Whether `audit_only` suppressed response `Link` header stamping.
    #[get(type(copy))]
    pub(crate) audit_only: bool,
    /// Whether the response phase stamped or merged a canonical `Link` header.
    #[get(type(copy))]
    pub(crate) stamped: bool,
    /// Whether the canonical entry was appended onto an existing non-canonical `Link` header.
    #[get(type(copy))]
    pub(crate) merged_existing_link: bool,
    /// Whether stamping was skipped because the response status code fell outside `min_status..=max_status`.
    #[get(type(copy))]
    pub(crate) skipped_status: bool,
    /// Whether stamping was skipped because response `Content-Type` failed `content_type_filter`.
    #[get(type(copy))]
    pub(crate) skipped_content_type: bool,
    /// Whether stamping was skipped because an existing `Link` header already carried `rel="canonical"`.
    #[get(type(copy))]
    pub(crate) skipped_existing_canonical: bool,
    /// Whether unsafe input (such as CR/LF/NUL injection or missing host) prevented canonical construction.
    #[get(type(copy))]
    pub(crate) rejected_unsafe_input: bool,
}

/// Declarative configuration compiled into an immutable zero-allocation [`LinkCanonicalEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct LinkCanonicalConfig {
    /// Global enable toggle; when `false`, both hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Default canonical policy applied to requests not matching a path exclusion or rule.
    pub(crate) default_policy: LinkCanonicalPolicy,
    /// When `true`, emits the diagnostic `X-Canonical-Source` response header.
    #[get(type(copy))]
    pub(crate) emit_source_header: bool,
    /// Exact paths bypassed completely from canonical resolution and stamping.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes bypassed completely from canonical resolution and stamping.
    pub(crate) excluded_prefixes: Vec<String>,
    /// Ordered exact and segment-bounded prefix path policy overrides.
    pub(crate) path_rules: Vec<LinkCanonicalPathRule>,
}

/// Point-in-time aggregated telemetry snapshot reported by [`LinkCanonicalEngine::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct LinkCanonicalMetricsSnapshot {
    /// Total requests evaluated by the request phase.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Requests bypassed via disabled config, exclusions, or bypass rules.
    #[get(type(copy))]
    pub(crate) requests_bypassed: u64,
    /// Requests matched by a custom [`LinkCanonicalPathRule`].
    #[get(type(copy))]
    pub(crate) path_rule_matches: u64,
    /// Requests whose path, host, or query required sanitization or injection rejection.
    #[get(type(copy))]
    pub(crate) unsafe_inputs_sanitized: u64,
    /// Total responses evaluated by the response phase.
    #[get(type(copy))]
    pub(crate) responses_checked: u64,
    /// Responses bypassed during response phase due to disabled config, bypass state, or missing URL.
    #[get(type(copy))]
    pub(crate) responses_bypassed: u64,
    /// Responses skipped because status code was outside the configured status range.
    #[get(type(copy))]
    pub(crate) responses_skipped_status: u64,
    /// Responses skipped because `Content-Type` did not satisfy `content_type_filter`.
    #[get(type(copy))]
    pub(crate) responses_skipped_content_type: u64,
    /// Responses skipped because an existing `Link` header already had `rel="canonical"`.
    #[get(type(copy))]
    pub(crate) responses_skipped_existing: u64,
    /// Responses evaluated under `audit_only` without modifying `Link`.
    #[get(type(copy))]
    pub(crate) responses_audit_only: u64,
    /// Responses that had a canonical `Link` header stamped or merged.
    #[get(type(copy))]
    pub(crate) responses_stamped: u64,
    /// Existing non-canonical `Link` headers merged with `, <...>; rel="canonical"`.
    #[get(type(copy))]
    pub(crate) existing_links_merged: u64,
    /// Existing `Link` headers replaced because `overwrite_existing` was `true`.
    #[get(type(copy))]
    pub(crate) existing_links_overwritten: u64,
    /// Diagnostic `X-Canonical-Source` headers written.
    #[get(type(copy))]
    pub(crate) source_headers_written: u64,
}

/// Thread-safe cloneable handle to a compiled [`LinkCanonicalEngine`].
#[derive(Clone)]
pub struct LinkCanonicalEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<LinkCanonicalEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-link-canonical`.
pub struct LinkCanonicalPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-148`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-148)]
pub struct LinkCanonicalRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-18`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-18)]
pub struct LinkCanonicalResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct LinkCanonicalTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) total_requests: AtomicU64,
    /// Requests bypassed.
    pub(crate) requests_bypassed: AtomicU64,
    /// Path rules matched.
    pub(crate) path_rule_matches: AtomicU64,
    /// Unsafe URL inputs sanitized or rejected.
    pub(crate) unsafe_inputs_sanitized: AtomicU64,
    /// Responses evaluated.
    pub(crate) responses_checked: AtomicU64,
    /// Responses bypassed.
    pub(crate) responses_bypassed: AtomicU64,
    /// Responses skipped by status code.
    pub(crate) responses_skipped_status: AtomicU64,
    /// Responses skipped by `Content-Type`.
    pub(crate) responses_skipped_content_type: AtomicU64,
    /// Responses skipped due to existing `rel="canonical"`.
    pub(crate) responses_skipped_existing: AtomicU64,
    /// Responses observed in `audit_only` mode.
    pub(crate) responses_audit_only: AtomicU64,
    /// Responses stamped with canonical `Link`.
    pub(crate) responses_stamped: AtomicU64,
    /// Existing `Link` headers merged.
    pub(crate) existing_links_merged: AtomicU64,
    /// Existing `Link` headers overwritten.
    pub(crate) existing_links_overwritten: AtomicU64,
    /// Diagnostic `X-Canonical-Source` headers written.
    pub(crate) source_headers_written: AtomicU64,
}

/// Compiled query-parameter matcher supporting exact parameter names and trailing `*` prefixes.
#[derive(Clone)]
pub(crate) struct CompiledParamFilter {
    /// 256-bit lowercase first-byte mask across exact parameter names.
    pub(crate) exact_first_mask: ByteBitset256,
    /// 64-bit length mask across exact parameter names (`1..=63`, bit 0 marks `>= 64`).
    pub(crate) exact_len_mask: u64,
    /// Exact lowercase parameter names (`O(1)` XxHash3_64 lookup).
    pub(crate) exact: HashSetXxHash3_64<Box<str>>,
    /// 256-bit lowercase first-byte mask across wildcard prefix patterns.
    pub(crate) prefix_first_mask: ByteBitset256,
    /// Lowercase prefix patterns stripped of trailing `'*'`.
    pub(crate) prefixes: Box<[Box<str>]>,
}

/// Compiled immutable policy used on the request and response hot paths.
#[derive(Clone)]
pub(crate) struct CompiledCanonicalPolicy {
    /// Optional pre-validated origin (`scheme://host[:port]`) without trailing slash.
    pub(crate) base_origin: Option<Arc<str>>,
    /// Optional pre-validated canonical host override.
    pub(crate) canonical_host: Option<Arc<str>>,
    /// Optional pre-validated explicit canonical URL and pre-built `<url>; rel="canonical"` header.
    pub(crate) explicit_url_and_header: Option<(Arc<str>, Arc<str>)>,
    /// Force `https` scheme when deriving from request headers.
    pub(crate) force_https: bool,
    /// Lowercase canonical path bytes.
    pub(crate) lowercase_path: bool,
    /// Trailing-slash mode.
    pub(crate) trailing_slash_mode: TrailingSlashMode,
    /// Compiled query-parameter filter mode.
    pub(crate) query_mode: CompiledQueryMode,
    /// Response `Content-Type` eligibility filter.
    pub(crate) content_type_filter: LinkCanonicalContentTypeFilter,
    /// Inclusive minimum status code.
    pub(crate) min_status: u16,
    /// Inclusive maximum status code.
    pub(crate) max_status: u16,
    /// Overwrite existing `Link` header instead of skipping/merging.
    pub(crate) overwrite_existing: bool,
    /// Audit-only mode.
    pub(crate) audit_only: bool,
    /// Bypass flag.
    pub(crate) bypass: bool,
}

/// Compiled segment-bounded prefix rule ordered longest-prefix first.
#[derive(Clone)]
pub(crate) struct CompiledPrefixCanonicalRule {
    /// Normalized prefix without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Policy applied on match.
    pub(crate) policy: CompiledCanonicalPolicy,
}

/// Shared immutable compiled state backing [`LinkCanonicalEngine`].
pub(crate) struct LinkCanonicalEngineInner {
    /// Global enable flag.
    pub(crate) enabled: bool,
    /// Default canonical policy.
    pub(crate) default_policy: CompiledCanonicalPolicy,
    /// Whether to emit `X-Canonical-Source`.
    pub(crate) emit_source_header: bool,
    /// 256-bit first-byte-after-slash prefilter mask for exact excluded paths.
    pub(crate) excluded_exact_mask: ByteBitset256,
    /// 64-bit length prefilter mask for exact excluded paths.
    pub(crate) excluded_exact_len_mask: u64,
    /// Whether `"/"` itself is in `excluded_paths`.
    pub(crate) excluded_root_exact: bool,
    /// Exact excluded paths (`O(1)` XxHash3_64 lookup).
    pub(crate) excluded_paths: HashSetXxHash3_64<Box<str>>,
    /// 256-bit first-byte-after-slash prefilter mask for excluded prefixes.
    pub(crate) excluded_prefix_mask: ByteBitset256,
    /// Whether `"/"` itself is in `excluded_prefixes`.
    pub(crate) excluded_root_prefix: bool,
    /// Segment-bounded excluded prefixes ordered longest-first.
    pub(crate) excluded_prefixes: Box<[Arc<str>]>,
    /// 256-bit first-byte-after-slash prefilter mask for exact policy rules.
    pub(crate) exact_rule_mask: ByteBitset256,
    /// 64-bit length prefilter mask for exact policy rules.
    pub(crate) exact_rule_len_mask: u64,
    /// Optional exact rule matching `"/"`.
    pub(crate) root_exact_rule: Option<CompiledCanonicalPolicy>,
    /// Exact path rule lookup table (`O(1)` XxHash3_64).
    pub(crate) exact_rules: HashMapXxHash3_64<Box<str>, CompiledCanonicalPolicy>,
    /// 256-bit first-byte-after-slash prefilter mask for prefix policy rules.
    pub(crate) prefix_rule_mask: ByteBitset256,
    /// Optional catch-all prefix rule matching `"/"`.
    pub(crate) root_prefix_rule: Option<CompiledCanonicalPolicy>,
    /// Segment-bounded prefix rules ordered longest-first.
    pub(crate) prefix_rules: Box<[CompiledPrefixCanonicalRule]>,
    /// Fast flag skipping path matching completely when no exclusions or rules exist.
    pub(crate) has_path_logic: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[LinkCanonicalTelemetryStripe; TELEMETRY_STRIPES]>,
}
