use super::*;

/// One parsed device entry from an incoming `Surrogate-Capability` request header
/// (for example `cdn="Surrogate/1.0 ESI/1.0"`).
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct SurrogateCapabilityEntry {
    /// Surrogate device identifier token (e.g. `cdn`).
    pub(crate) device: String,
    /// Advertised capability tokens supported by this surrogate (e.g. `Surrogate/1.0`, `ESI/1.0`).
    pub(crate) tokens: Vec<String>,
}

/// Aggregated capabilities parsed from incoming `Surrogate-Capability` request headers and
/// stored in request `Context` attributes under [`SURROGATE_CAPABILITIES_ATTR`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct SurrogateCapabilities {
    /// Parsed surrogate device entries in wire order.
    pub(crate) entries: Vec<SurrogateCapabilityEntry>,
    /// Fast precomputed flag indicating whether any surrogate advertised `Surrogate/1.0`.
    #[get(type(copy))]
    pub(crate) supports_surrogate_1_0: bool,
    /// Fast precomputed flag indicating whether any surrogate advertised `ESI/1.0`.
    #[get(type(copy))]
    pub(crate) supports_esi: bool,
}

/// Declarative W3C `Surrogate-Control` directive policy compiled into a frozen header string.
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct SurrogatePolicy {
    /// Optional edge cache lifetime in seconds (`max-age=<secs>`).
    #[get(type(copy))]
    pub(crate) max_age_secs: Option<u64>,
    /// Optional `stale-while-revalidate` window in seconds (`stale-while-revalidate=<secs>`).
    #[get(type(copy))]
    pub(crate) stale_while_revalidate_secs: Option<u64>,
    /// Optional `stale-if-error` window in seconds (`stale-if-error=<secs>`).
    #[get(type(copy))]
    pub(crate) stale_if_error_secs: Option<u64>,
    /// When `true`, emits `no-store` instructing surrogates not to store the response.
    #[get(type(copy))]
    pub(crate) no_store: bool,
    /// When `true`, emits `no-store-remote` instructing non-origin surrogates not to store the response.
    #[get(type(copy))]
    pub(crate) no_store_remote: bool,
    /// Optional edge content-processing capabilities (e.g. `ESI/1.0` -> `content="ESI/1.0"`).
    pub(crate) content_capabilities: Vec<String>,
}

/// Longest-prefix segment-bounded path override rule for surrogate caching and invalidation keys.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SurrogatePathRule {
    /// Segment-bounded path prefix starting with `/` (e.g. `/api/catalog`).
    pub(crate) prefix: String,
    /// `Surrogate-Control` policy applied when this prefix matches.
    pub(crate) policy: SurrogatePolicy,
    /// Static `Surrogate-Key` / `Cache-Tag` invalidation tags attached for this prefix.
    pub(crate) surrogate_keys: Vec<String>,
    /// Optional RFC 9213 `CDN-Cache-Control` override for this prefix.
    pub(crate) cdn_cache_control: Option<String>,
    /// Optional browser `Cache-Control` override for this prefix.
    pub(crate) browser_cache_control: Option<String>,
    /// Optional per-rule override for `strip_downstream_headers`.
    #[get(type(copy))]
    pub(crate) strip_downstream_headers: Option<bool>,
}

/// Declarative configuration compiled into an immutable zero-allocation [`SurrogateControlEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SurrogateControlConfig {
    /// Default `Surrogate-Control` policy applied when no [`SurrogatePathRule`] matches.
    pub(crate) default_policy: SurrogatePolicy,
    /// Default static `Surrogate-Key` / `Cache-Tag` invalidation tags.
    pub(crate) default_surrogate_keys: Vec<String>,
    /// Optional default RFC 9213 `CDN-Cache-Control` header value.
    pub(crate) cdn_cache_control: Option<String>,
    /// Optional default browser `Cache-Control` override value.
    pub(crate) browser_cache_control: Option<String>,
    /// When `true`, also emits comma-separated `Cache-Tag` alongside space-separated `Surrogate-Key`.
    #[get(type(copy))]
    pub(crate) emit_cache_tag: bool,
    /// When `true`, strips internal surrogate headers (`Surrogate-Control`, `Surrogate-Key`, `CDN-Cache-Control`, `Cache-Tag`) from outgoing responses.
    #[get(type(copy))]
    pub(crate) strip_downstream_headers: bool,
    /// When `true`, preserves an existing `Surrogate-Control` header set by upstream handlers.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
    /// When `true` (default), injects surrogate caching headers only for cacheable statuses (`200`, `203`, `204`, `206`, `300`, `301`, `404`, `410`).
    #[get(type(copy))]
    pub(crate) only_cacheable_status: bool,
    /// When `true` (default), parses incoming `Surrogate-Capability` request headers into request context attributes.
    #[get(type(copy))]
    pub(crate) parse_surrogate_capability: bool,
    /// Longest-prefix segment-bounded path override rules.
    pub(crate) path_rules: Vec<SurrogatePathRule>,
}

/// Point-in-time aggregated telemetry snapshot reported by [`SurrogateControlEngine::metrics`] and [`SurrogateControlPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct SurrogateMetricsSnapshot {
    /// Total requests observed by the surrogate-control hooks.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests with a valid incoming `Surrogate-Capability` header parsed and attached.
    #[get(type(copy))]
    pub(crate) capability_parsed: u64,
    /// Total responses where `Surrogate-Control` was injected.
    #[get(type(copy))]
    pub(crate) surrogate_control_injected: u64,
    /// Total responses where `Surrogate-Key` (and optional `Cache-Tag`) was injected.
    #[get(type(copy))]
    pub(crate) surrogate_key_injected: u64,
    /// Total responses where RFC 9213 `CDN-Cache-Control` was injected.
    #[get(type(copy))]
    pub(crate) cdn_cache_control_injected: u64,
    /// Total responses where browser `Cache-Control` was overridden.
    #[get(type(copy))]
    pub(crate) browser_cache_control_injected: u64,
    /// Total responses skipped due to non-cacheable status code under `only_cacheable_status`.
    #[get(type(copy))]
    pub(crate) skipped_status: u64,
    /// Total responses where downstream surrogate headers were stripped.
    #[get(type(copy))]
    pub(crate) stripped_headers: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct SurrogateTelemetryStripe {
    /// Total requests counter.
    pub(crate) total_requests: AtomicU64,
    /// Parsed `Surrogate-Capability` counter.
    pub(crate) capability_parsed: AtomicU64,
    /// Injected `Surrogate-Control` counter.
    pub(crate) surrogate_control_injected: AtomicU64,
    /// Injected `Surrogate-Key` counter.
    pub(crate) surrogate_key_injected: AtomicU64,
    /// Injected `CDN-Cache-Control` counter.
    pub(crate) cdn_cache_control_injected: AtomicU64,
    /// Injected browser `Cache-Control` counter.
    pub(crate) browser_cache_control_injected: AtomicU64,
    /// Skipped non-cacheable status counter.
    pub(crate) skipped_status: AtomicU64,
    /// Stripped downstream headers counter.
    pub(crate) stripped_headers: AtomicU64,
}

/// Precompiled frozen header bundle shared by both the default policy and each path rule.
pub(crate) struct CompiledSurrogateRule {
    /// Normalized segment-bounded path prefix (`""` for default fallback rule).
    pub(crate) prefix: String,
    /// Precompiled frozen `Surrogate-Control` header value, if non-empty.
    pub(crate) surrogate_control: Option<String>,
    /// Precompiled space-separated `Surrogate-Key` header value, if non-empty.
    pub(crate) surrogate_key: Option<String>,
    /// Precompiled comma-separated `Cache-Tag` header value, if `emit_cache_tag` and keys are present.
    pub(crate) cache_tag: Option<String>,
    /// Sanitized deduplicated static key list retained for dynamic key merging.
    pub(crate) static_keys: Box<[String]>,
    /// Precompiled RFC 9213 `CDN-Cache-Control` header value, if configured.
    pub(crate) cdn_cache_control: Option<String>,
    /// Precompiled browser `Cache-Control` header value, if configured.
    pub(crate) browser_cache_control: Option<String>,
    /// Effective downstream stripping flag for this rule.
    pub(crate) strip_downstream_headers: bool,
}

/// Immutable compiled surrogate-control engine state shared across worker threads via [`Arc`].
pub(crate) struct SurrogateControlEngineInner {
    /// Default compiled rule used when no path rule matches.
    pub(crate) default_rule: CompiledSurrogateRule,
    /// Path override rules sorted by descending prefix length for longest-prefix matching.
    pub(crate) path_rules: Box<[CompiledSurrogateRule]>,
    /// 256-bit second-byte prefilter mask for `path_rules` (`prefix[1]` after leading `'/'`).
    pub(crate) path_rule_mask: [u64; 4],
    /// Minimum normalized length across non-root `path_rules`.
    pub(crate) path_rule_min_len: usize,
    /// Whether `path_rules` contains a root `"/"` rule.
    pub(crate) path_rule_has_root: bool,
    /// Whether `Cache-Tag` is emitted alongside `Surrogate-Key`.
    pub(crate) emit_cache_tag: bool,
    /// Whether an existing `Surrogate-Control` header suppresses re-injection.
    pub(crate) skip_if_present: bool,
    /// Whether only RFC 9110 cacheable statuses receive surrogate caching headers.
    pub(crate) only_cacheable_status: bool,
    /// Whether incoming `Surrogate-Capability` request headers are parsed.
    pub(crate) parse_surrogate_capability: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[SurrogateTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation surrogate-control engine.
#[derive(Clone)]
pub struct SurrogateControlEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<SurrogateControlEngineInner>,
}

/// Process-wide lifecycle controller for [`SurrogateControlRequestHook`] and [`SurrogateControlResponseHook`].
pub struct SurrogateControlPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-68` (parses incoming `Surrogate-Capability`).
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-68)]
pub struct SurrogateControlRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-46` (emits frozen `Surrogate-Control`, `Surrogate-Key`, `CDN-Cache-Control`, and browser `Cache-Control` or strips downstream surrogate headers).
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-46)]
pub struct SurrogateControlResponseHook;
