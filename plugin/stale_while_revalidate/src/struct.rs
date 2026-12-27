use super::*;

/// Structured RFC 5861 + RFC 9111 `Cache-Control` directive specification compiled into zero-allocation strings.
#[derive(Clone, Copy, Data, Debug, Eq, PartialEq)]
pub struct SwrDirectiveSpec {
    /// Cache visibility token (`public`, `private`, or omitted).
    #[get(type(copy))]
    pub(crate) visibility: SwrCacheVisibility,
    /// Optional `max-age=<secs>` browser freshness lifetime.
    #[get(type(copy))]
    pub(crate) max_age_secs: Option<u64>,
    /// Optional `s-maxage=<secs>` shared cache (CDN/proxy) freshness lifetime.
    #[get(type(copy))]
    pub(crate) s_maxage_secs: Option<u64>,
    /// Optional RFC 5861 `stale-while-revalidate=<secs>` asynchronous revalidation window.
    #[get(type(copy))]
    pub(crate) stale_while_revalidate_secs: Option<u64>,
    /// Optional RFC 5861 `stale-if-error=<secs>` origin-error fallback window.
    #[get(type(copy))]
    pub(crate) stale_if_error_secs: Option<u64>,
    /// When `true`, appends RFC 8246 `immutable`.
    #[get(type(copy))]
    pub(crate) immutable: bool,
    /// When `true`, appends `must-revalidate`.
    #[get(type(copy))]
    pub(crate) must_revalidate: bool,
    /// When `true`, appends `no-transform`.
    #[get(type(copy))]
    pub(crate) no_transform: bool,
}

/// Segment-bounded exact or longest-prefix per-path policy override for RFC 5861 caching.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SwrPathRule {
    /// Diagnostic rule label emitted in `X-SWR-Rule` when diagnostic headers are enabled.
    pub(crate) name: String,
    /// Normalized exact path or segment-bounded prefix starting with `'/'`.
    pub(crate) pattern: String,
    /// Exact or segment-bounded prefix matching strategy.
    #[get(type(copy))]
    pub(crate) match_kind: SwrPathMatch,
    /// Compiled `Cache-Control` directive specification for this path (ignored when `bypass` is `true`).
    #[get(type(copy))]
    pub(crate) directives: SwrDirectiveSpec,
    /// Optional per-path override for [`SwrHeaderPolicy`] (`None` inherits global policy).
    #[get(type(copy))]
    pub(crate) header_policy: Option<SwrHeaderPolicy>,
    /// When `true`, completely bypasses `Cache-Control` stamping on matching paths.
    #[get(type(copy))]
    pub(crate) bypass: bool,
}

/// Case-insensitive file extension rule (e.g. `"js"`, `"css"`, `"woff2"`, `"png"`).
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SwrExtensionRule {
    /// Diagnostic rule label emitted in `X-SWR-Rule` when diagnostic headers are enabled.
    pub(crate) name: String,
    /// File extension without leading dot (normalized to lowercase ASCII during compilation).
    pub(crate) extension: String,
    /// Compiled `Cache-Control` directive specification for matching file extensions.
    #[get(type(copy))]
    pub(crate) directives: SwrDirectiveSpec,
    /// Optional per-extension override for [`SwrHeaderPolicy`] (`None` inherits global policy).
    #[get(type(copy))]
    pub(crate) header_policy: Option<SwrHeaderPolicy>,
}

/// Declarative configuration compiled into an immutable zero-allocation [`StaleWhileRevalidateEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct StaleWhileRevalidateConfig {
    /// Master switch enabling or disabling middleware evaluation.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Default RFC 5861 + RFC 9111 `Cache-Control` directives applied when no path/extension rule overrides.
    #[get(type(copy))]
    pub(crate) default_directives: SwrDirectiveSpec,
    /// Default interaction policy with existing response `Cache-Control` headers.
    #[get(type(copy))]
    pub(crate) header_policy: SwrHeaderPolicy,
    /// Bitmask of allowed HTTP methods (defaults to [`SWR_SAFE_METHODS`]: `GET` and `HEAD`).
    #[get(type(copy))]
    pub(crate) allowed_methods: u16,
    /// Allowed HTTP response status codes (`100..=599`) eligible for `Cache-Control` stamping.
    pub(crate) status_codes: Vec<usize>,
    /// When `true` (default), skips stamping responses carrying `Set-Cookie`.
    #[get(type(copy))]
    pub(crate) skip_on_set_cookie: bool,
    /// When `true` (default), skips stamping responses whose request carried `Authorization`.
    #[get(type(copy))]
    pub(crate) skip_on_authorization: bool,
    /// When `true` (default), never mutates a response whose existing `Cache-Control` contains `no-store`.
    #[get(type(copy))]
    pub(crate) respect_no_store: bool,
    /// When `true` (default), never merges onto a response whose existing `Cache-Control` contains `no-cache`.
    #[get(type(copy))]
    pub(crate) respect_no_cache: bool,
    /// When `true` (default), skips merging public directives onto a response whose existing `Cache-Control` contains `private`.
    #[get(type(copy))]
    pub(crate) respect_private: bool,
    /// Non-blocking audit mode recording `Monitored` telemetry without mutating `Cache-Control`.
    #[get(type(copy))]
    pub(crate) audit_only: bool,
    /// Emits `X-SWR-Rule` and `X-SWR-Action` diagnostic response headers when `true`.
    #[get(type(copy))]
    pub(crate) emit_diagnostic_headers: bool,
    /// Exact normalized request paths bypassed completely.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded normalized request path prefixes bypassed completely.
    pub(crate) excluded_prefixes: Vec<String>,
    /// Segment-bounded per-path policy overrides evaluated exact-first, then longest-prefix.
    pub(crate) path_rules: Vec<SwrPathRule>,
    /// Case-insensitive file extension rules evaluated after path rules and before default directives.
    pub(crate) extension_rules: Vec<SwrExtensionRule>,
}

/// Per-request evaluation summary stored in [`Context`] attributes under [`ATTR_SWR_SUMMARY`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct StaleWhileRevalidateSummary {
    /// Final evaluation outcome.
    #[get(type(copy))]
    pub(crate) outcome: SwrOutcome,
    /// Name of the matched rule (`"default"`, path rule name, or extension rule name), or empty when bypassed early.
    pub(crate) rule_name: String,
    /// `true` when `Cache-Control` was mutated (stamped, merged, or overwritten).
    #[get(type(copy))]
    pub(crate) header_modified: bool,
    /// `true` when the request carried an `Authorization` header.
    #[get(type(copy))]
    pub(crate) had_authorization: bool,
    /// `true` when the response carried a `Set-Cookie` header.
    #[get(type(copy))]
    pub(crate) had_set_cookie: bool,
}

/// Aggregated lock-free telemetry snapshot summed across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct SwrMetricsSnapshot {
    /// Total responses evaluated by [`StaleWhileRevalidateEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total responses where full precompiled `Cache-Control` was stamped onto an absent header.
    #[get(type(copy))]
    pub(crate) stamped_full: u64,
    /// Total responses where RFC 5861 directives were merged onto an existing `Cache-Control` header.
    #[get(type(copy))]
    pub(crate) merged: u64,
    /// Total responses where existing `Cache-Control` was overwritten.
    #[get(type(copy))]
    pub(crate) overwritten: u64,
    /// Total eligible responses observed in `audit_only` mode without mutation.
    #[get(type(copy))]
    pub(crate) monitored: u64,
    /// Total responses skipped due to disallowed HTTP method.
    #[get(type(copy))]
    pub(crate) skipped_method: u64,
    /// Total responses skipped due to non-cacheable HTTP status code.
    #[get(type(copy))]
    pub(crate) skipped_status: u64,
    /// Total responses skipped due to `Authorization`, `Set-Cookie`, `no-store`, `no-cache`, or `private` guards.
    #[get(type(copy))]
    pub(crate) skipped_sensitive: u64,
    /// Total responses skipped because `Cache-Control` already existed (`SkipIfPresent`) or already carried target directives.
    #[get(type(copy))]
    pub(crate) skipped_existing: u64,
    /// Total requests bypassed via disabled policy, exclusion rule, or bypass path rule.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
}

/// Thread-safe cloneable handle to a compiled zero-allocation RFC 5861 `stale-while-revalidate` engine.
#[derive(Clone)]
pub struct StaleWhileRevalidateEngine {
    /// Shared immutable compiled state.
    pub(crate) inner: Arc<StaleWhileRevalidateEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] facade for `hyperlane-plugin-stale-while-revalidate`.
pub struct StaleWhileRevalidatePlugin;

/// Opt-in request middleware [`ServerHook`] automatically registered at priority `-151`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-151)]
pub struct StaleWhileRevalidateRequestHook;

/// Opt-in response middleware [`ServerHook`] automatically registered at priority `-15`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-15)]
pub struct StaleWhileRevalidateResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct SwrTelemetryStripe {
    /// Total responses evaluated.
    pub(crate) total_requests: AtomicU64,
    /// Stamped full `Cache-Control` responses.
    pub(crate) stamped_full: AtomicU64,
    /// Merged RFC 5861 responses.
    pub(crate) merged: AtomicU64,
    /// Overwritten `Cache-Control` responses.
    pub(crate) overwritten: AtomicU64,
    /// Audited responses in `audit_only` mode.
    pub(crate) monitored: AtomicU64,
    /// Method-skipped responses.
    pub(crate) skipped_method: AtomicU64,
    /// Status-skipped responses.
    pub(crate) skipped_status: AtomicU64,
    /// Sensitivity-skipped responses.
    pub(crate) skipped_sensitive: AtomicU64,
    /// Existing-header-skipped responses.
    pub(crate) skipped_existing: AtomicU64,
    /// Bypassed responses.
    pub(crate) bypassed: AtomicU64,
}

/// Single-pass inspection flags extracted from an existing `Cache-Control` response header.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct CacheControlFlags {
    /// `true` when `no-store` is present.
    pub(crate) has_no_store: bool,
    /// `true` when `no-cache` is present.
    pub(crate) has_no_cache: bool,
    /// `true` when `private` is present.
    pub(crate) has_private: bool,
    /// `true` when `stale-while-revalidate` (with or without `=N`) is present.
    pub(crate) has_swr: bool,
    /// `true` when `stale-if-error` (with or without `=N`) is present.
    pub(crate) has_sie: bool,
}

/// Keep-alive reusable attribute slot handing request-phase facts from [`StaleWhileRevalidateRequestHook`] to [`StaleWhileRevalidateResponseHook`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SwrRequestState {
    /// Whether the request hook already observed the request and populated `has_authorization`.
    pub(crate) populated: bool,
    /// Whether the inbound request carried an `Authorization` header.
    pub(crate) has_authorization: bool,
    /// Whether the request method was permitted by `allowed_methods`.
    pub(crate) method_allowed: bool,
}

/// Precompiled immutable RFC 5861 policy bundle with zero-allocation frozen header strings.
pub(crate) struct CompiledSwrPolicy {
    /// Diagnostic rule label.
    pub(crate) name: Box<str>,
    /// When `true`, bypasses all header stamping on matching requests.
    pub(crate) bypass: bool,
    /// Effective header interaction policy.
    pub(crate) header_policy: SwrHeaderPolicy,
    /// Configured visibility token (used to decide whether `respect_private` skips merging).
    pub(crate) visibility: SwrCacheVisibility,
    /// Precompiled full `Cache-Control` header value.
    pub(crate) full_header: Box<str>,
    /// Precompiled `stale-while-revalidate=<secs>` directive token, if configured.
    pub(crate) swr_directive: Option<Box<str>>,
    /// Precompiled `stale-if-error=<secs>` directive token, if configured.
    pub(crate) sie_directive: Option<Box<str>>,
    /// Precompiled combined RFC 5861 extension suffix (`"stale-while-revalidate=..., stale-if-error=..."`), if any.
    pub(crate) combined_suffix: Option<Box<str>>,
}

/// Compiled segment-bounded prefix rule sorted longest-prefix first.
pub(crate) struct CompiledPrefixRule {
    /// Normalized prefix bytes without trailing slash (except `"/"`).
    pub(crate) prefix: Box<[u8]>,
    /// Index into `StaleWhileRevalidateEngineInner::policies`.
    pub(crate) policy_idx: usize,
}

/// Shared immutable compiled state backing [`StaleWhileRevalidateEngine`].
pub(crate) struct StaleWhileRevalidateEngineInner {
    /// Master enable switch.
    pub(crate) enabled: bool,
    /// Index 0 is the global default policy; indices `1..` are per-path and per-extension override policies.
    pub(crate) policies: Box<[CompiledSwrPolicy]>,
    /// Linear small-set exact-path overrides (`<= SMALL_RULE_LINEAR_THRESHOLD`).
    pub(crate) exact_small: Box<[(Box<str>, usize)]>,
    /// `O(1)` exact-path override map when exact rules exceed [`SMALL_RULE_LINEAR_THRESHOLD`].
    pub(crate) exact_map: HashMapXxHash3_64<Box<str>, usize>,
    /// 256-bit mixed prefilter mask for exact-path overrides.
    pub(crate) exact_rule_mask: [u64; 4],
    /// 64-bit length mask prefiltering exact-path override lengths (`len < 64`, bit 0 for `>= 64`).
    pub(crate) exact_rule_len_mask: u64,
    /// Minimum normalized length across non-root exact-path overrides.
    pub(crate) exact_rule_min_len: usize,
    /// Whether exact-path overrides contain root `"/"`.
    pub(crate) exact_rule_has_root: bool,
    /// Segment-bounded prefix overrides sorted longest-prefix first.
    pub(crate) prefix_rules: Box<[CompiledPrefixRule]>,
    /// 256-bit mixed prefilter mask for `prefix_rules`.
    pub(crate) prefix_rule_mask: [u64; 4],
    /// Minimum normalized length across non-root `prefix_rules`.
    pub(crate) prefix_rule_min_len: usize,
    /// Whether `prefix_rules` contains a root `"/"` rule.
    pub(crate) prefix_rule_has_root: bool,
    /// Linear small-set extension overrides (`<= SMALL_RULE_LINEAR_THRESHOLD`).
    pub(crate) ext_small: Box<[(Box<str>, usize)]>,
    /// `O(1)` extension override map when extension rules exceed [`SMALL_RULE_LINEAR_THRESHOLD`].
    pub(crate) ext_map: HashMapXxHash3_64<Box<str>, usize>,
    /// 256-bit first-byte prefilter mask for extension overrides (both lower and upper ASCII forms).
    pub(crate) ext_first_mask: [u64; 4],
    /// Minimum extension byte length across configured extension rules.
    pub(crate) ext_min_len: usize,
    /// Maximum extension byte length across configured extension rules.
    pub(crate) ext_max_len: usize,
    /// Bitmask of allowed HTTP methods.
    pub(crate) allowed_methods: u16,
    /// O(1) 500-bit status-code allowlist covering `100..=599`.
    pub(crate) status_mask: [u64; STATUS_MASK_WORDS],
    /// Whether responses carrying `Set-Cookie` are skipped.
    pub(crate) skip_on_set_cookie: bool,
    /// Whether requests carrying `Authorization` are skipped.
    pub(crate) skip_on_authorization: bool,
    /// Whether existing `no-store` prevents mutation.
    pub(crate) respect_no_store: bool,
    /// Whether existing `no-cache` prevents merging.
    pub(crate) respect_no_cache: bool,
    /// Whether existing `private` prevents merging public directives.
    pub(crate) respect_private: bool,
    /// Non-blocking audit mode switch.
    pub(crate) audit_only: bool,
    /// Whether `X-SWR-Rule` and `X-SWR-Action` headers are emitted.
    pub(crate) emit_diagnostic_headers: bool,
    /// Exact excluded normalized paths.
    pub(crate) excluded_paths: Box<[Box<str>]>,
    /// 256-bit mixed prefilter mask for `excluded_paths`.
    pub(crate) exclude_exact_mask: [u64; 4],
    /// 64-bit length mask prefiltering exact excluded path lengths.
    pub(crate) exclude_exact_len_mask: u64,
    /// Minimum normalized length across non-root `excluded_paths`.
    pub(crate) exclude_exact_min_len: usize,
    /// Whether `excluded_paths` contains root `"/"`.
    pub(crate) exclude_exact_has_root: bool,
    /// Segment-bounded excluded normalized prefixes.
    pub(crate) excluded_prefixes: Box<[Box<[u8]>]>,
    /// 256-bit mixed prefilter mask for `excluded_prefixes`.
    pub(crate) exclude_prefix_mask: [u64; 4],
    /// Minimum normalized length across non-root `excluded_prefixes`.
    pub(crate) exclude_prefix_min_len: usize,
    /// Whether `excluded_prefixes` contains root `"/"`.
    pub(crate) exclude_prefix_has_root: bool,
    /// Fast flag skipping exclusion checks when no exclusions exist.
    pub(crate) has_exclusions: bool,
    /// Fast flag skipping extension extraction when no extension rules exist.
    pub(crate) has_extension_rules: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[SwrTelemetryStripe; TELEMETRY_STRIPES]>,
}
