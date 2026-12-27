use super::*;

/// Declarative RFC 8288 web link entry compiled into a frozen `Link` header fragment.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct LinkEntry {
    /// Target URI reference placed inside `<...>`.
    pub(crate) uri: String,
    /// RFC 8288 link relation type.
    pub(crate) rel: LinkRelation,
    /// Optional Fetch `as` destination attribute.
    #[get(type(copy))]
    pub(crate) as_type: Option<LinkAs>,
    /// Optional CORS `crossorigin` policy attribute.
    #[get(type(copy))]
    pub(crate) crossorigin: Option<CrossOriginPolicy>,
    /// Optional Priority Hints `fetchpriority` attribute.
    #[get(type(copy))]
    pub(crate) fetchpriority: Option<FetchPriority>,
    /// Optional MIME `type="..."` parameter.
    pub(crate) media_type: Option<String>,
    /// Optional CSS media query `media="..."` parameter.
    pub(crate) media: Option<String>,
    /// Optional BCP 47 `hreflang=...` language tag parameter.
    pub(crate) hreflang: Option<String>,
    /// Optional Subresource Integrity `integrity="..."` parameter.
    pub(crate) integrity: Option<String>,
    /// Whether `; nopush` is appended to suppress HTTP/2 server push.
    #[get(type(copy))]
    pub(crate) nopush: bool,
}

/// Parsed incoming RFC 8288 `Link` header item stored in [`Context`] under [`ATTR_INCOMING_LINKS`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct ParsedIncomingLink {
    /// Target URI extracted from `<...>`.
    pub(crate) uri: String,
    /// First `rel` parameter value, if present.
    pub(crate) rel: Option<String>,
    /// Trimmed raw parameter tail after the closing `>`.
    pub(crate) raw_params: String,
}

/// Path-scoped override rule attaching precompiled `Link` headers to exact paths or prefixes.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct LinkPathRule {
    /// Exact path or segment-bounded path prefix (must begin with `/`).
    pub(crate) pattern: String,
    /// Whether `pattern` matches exact paths or segment-bounded prefixes.
    #[get(type(copy))]
    pub(crate) match_kind: LinkPathMatch,
    /// Link entries attached when this rule matches.
    pub(crate) links: Vec<LinkEntry>,
    /// Optional per-rule override for `only_on_html` gating (`None` inherits global setting).
    #[get(type(copy))]
    pub(crate) only_on_html: Option<bool>,
    /// When `true`, this rule replaces `global_links` instead of appending to them.
    #[get(type(copy))]
    pub(crate) replace_global: bool,
}

/// Declarative configuration compiled into an immutable [`LinkPreloadEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct LinkPreloadConfig {
    /// Global link entries attached to matching responses across all non-excluded paths.
    pub(crate) global_links: Vec<LinkEntry>,
    /// Exact and longest-prefix path override rules.
    pub(crate) path_rules: Vec<LinkPathRule>,
    /// When `true`, only enriches `2xx` responses (`200..=299`).
    #[get(type(copy))]
    pub(crate) only_on_success: bool,
    /// When `true`, only emits static preload links when `Content-Type` is HTML/XHTML.
    #[get(type(copy))]
    pub(crate) only_on_html: bool,
    /// When `true`, merges with handler-emitted `Link` headers without duplicating entries.
    #[get(type(copy))]
    pub(crate) append_to_existing: bool,
    /// When `true`, skips emitting links if the response already contains a `Link` header.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
    /// When `true`, [`LinkPreloadRequestHook`] parses incoming `Link` headers into [`ATTR_INCOMING_LINKS`].
    #[get(type(copy))]
    pub(crate) parse_incoming_links: bool,
    /// Maximum number of link entries emitted in any single response `Link` header.
    #[get(type(copy))]
    pub(crate) max_links_per_response: usize,
    /// Exact request paths bypassed completely without emitting or parsing links.
    pub(crate) exclude_paths: Vec<String>,
    /// Segment-bounded request path prefixes bypassed completely.
    pub(crate) exclude_prefixes: Vec<String>,
}

/// Aggregated lock-free telemetry snapshot summed across all 32 cache-line-aligned stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct LinkPreloadMetricsSnapshot {
    /// Total requests inspected by the request hook.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total responses enriched with one or more `Link` entries.
    #[get(type(copy))]
    pub(crate) responses_enriched: u64,
    /// Total static precompiled link entries emitted across responses.
    #[get(type(copy))]
    pub(crate) static_links_emitted: u64,
    /// Total per-request dynamic link entries emitted across responses.
    #[get(type(copy))]
    pub(crate) dynamic_links_emitted: u64,
    /// Total responses skipped due to non-`2xx` status when `only_on_success` is enabled.
    #[get(type(copy))]
    pub(crate) skipped_status: u64,
    /// Total responses skipped due to non-HTML `Content-Type` when `only_on_html` is enabled.
    #[get(type(copy))]
    pub(crate) skipped_content_type: u64,
    /// Total incoming or dynamic link entries rejected by SIMD URI/parameter sanitization.
    #[get(type(copy))]
    pub(crate) sanitized_rejected: u64,
    /// Total responses where new links were merged cleanly with an existing `Link` header.
    #[get(type(copy))]
    pub(crate) merged_existing: u64,
}

/// Thread-safe cloneable handle to a compiled RFC 8288 link preload engine.
#[derive(Clone)]
pub struct LinkPreloadEngine {
    /// Shared immutable compiled state.
    pub(crate) inner: Arc<LinkPreloadEngineInner>,
}

/// Process-wide lifecycle and per-request [`Context`] helper namespace for `hyperlane-plugin-link-preload`.
pub struct LinkPreloadPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-66`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-66)]
pub struct LinkPreloadRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-44`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-44)]
pub struct LinkPreloadResponseHook;

/// Cache-line-aligned atomic telemetry stripe preventing cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct LinkPreloadTelemetryStripe {
    /// Total requests inspected.
    pub(crate) total_requests: AtomicU64,
    /// Total responses enriched.
    pub(crate) responses_enriched: AtomicU64,
    /// Total static links emitted.
    pub(crate) static_links_emitted: AtomicU64,
    /// Total dynamic links emitted.
    pub(crate) dynamic_links_emitted: AtomicU64,
    /// Responses skipped for status code.
    pub(crate) skipped_status: AtomicU64,
    /// Responses skipped for non-HTML content type.
    pub(crate) skipped_content_type: AtomicU64,
    /// Entries rejected by sanitization.
    pub(crate) sanitized_rejected: AtomicU64,
    /// Responses merged with existing `Link` header.
    pub(crate) merged_existing: AtomicU64,
}

/// Precompiled frozen rule target ready for zero-allocation emission.
pub(crate) struct CompiledLinkSet {
    /// Pre-formatted comma-separated `Link` header string bounded by `max_links_per_response`.
    pub(crate) frozen_header: Arc<str>,
    /// Individual pre-formatted link fragments used during deduplicated merge.
    pub(crate) entries: FrozenLinkList,
    /// Effective `only_on_html` guard for this rule.
    pub(crate) only_on_html: bool,
}

/// Compiled prefix rule ordered longest-prefix first for deterministic resolution.
pub(crate) struct CompiledPrefixRule {
    /// Normalized prefix string without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Precompiled link payload emitted for matching paths.
    pub(crate) link_set: CompiledLinkSet,
}

/// Shared immutable compiled state backing [`LinkPreloadEngine`].
pub(crate) struct LinkPreloadEngineInner {
    /// Precompiled global link set applied when no path override matches.
    pub(crate) global_set: Option<CompiledLinkSet>,
    /// Linear small-set exact-path overrides (`<= EXACT_LINEAR_THRESHOLD`) avoiding SipHash.
    pub(crate) exact_small: Box<[(Box<str>, CompiledLinkSet)]>,
    /// 64-bit length bitmask prefiltering `exact_small` lookups in O(1).
    pub(crate) exact_small_len_mask: u64,
    /// `O(1)` exact-path override map used when exact rules exceed [`EXACT_LINEAR_THRESHOLD`].
    pub(crate) exact_rules: HashMap<Box<str>, CompiledLinkSet>,
    /// Segment-bounded prefix rules sorted longest-prefix first.
    pub(crate) prefix_rules: Box<[CompiledPrefixRule]>,
    /// 256-bit second-byte prefilter mask for `prefix_rules` (`prefix[1]` after leading `'/'`).
    pub(crate) prefix_rule_mask: [u64; 4],
    /// Minimum normalized length across non-root `prefix_rules`.
    pub(crate) prefix_rule_min_len: usize,
    /// Whether `prefix_rules` contains a root `"/"` rule.
    pub(crate) prefix_rule_has_root: bool,
    /// Whether only `2xx` responses are enriched.
    pub(crate) only_on_success: bool,
    /// Whether new links merge cleanly with an existing response `Link` header.
    pub(crate) append_to_existing: bool,
    /// Whether emission is skipped if a `Link` header is already present.
    pub(crate) skip_if_present: bool,
    /// Whether incoming request `Link` headers are parsed into `Context`.
    pub(crate) parse_incoming_links: bool,
    /// Maximum total link entries emitted per response.
    pub(crate) max_links_per_response: usize,
    /// Exact excluded paths.
    pub(crate) exclude_paths: Box<[Box<str>]>,
    /// 64-bit length bitmask prefiltering `exclude_paths` lookups in O(1).
    pub(crate) exclude_path_len_mask: u64,
    /// Segment-bounded excluded path prefixes.
    pub(crate) exclude_prefixes: Box<[Box<str>]>,
    /// 256-bit second-byte prefilter mask for `exclude_prefixes` (`prefix[1]` after leading `'/'`).
    pub(crate) exclude_prefix_mask: [u64; 4],
    /// Minimum normalized length across non-root `exclude_prefixes`.
    pub(crate) exclude_prefix_min_len: usize,
    /// Whether `exclude_prefixes` contains a root `"/"` exclusion.
    pub(crate) exclude_prefix_has_root: bool,
    /// Fast flag skipping exclusion checks when no exclusions are configured.
    pub(crate) has_exclusions: bool,
    /// Fast flag skipping path normalization when neither exclusions nor path rules are configured.
    pub(crate) has_path_dispatch: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[LinkPreloadTelemetryStripe; TELEMETRY_STRIPES]>,
}
