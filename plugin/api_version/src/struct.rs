use super::*;

/// Declarative lifecycle policy for a single API version.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ApiVersionPolicy {
    /// Canonical version identifier (e.g., `"v1"`, `"v2"`, `"2025-01-01"`).
    pub(crate) version: String,
    /// Lifecycle state (`Active`, `Deprecated`, or `Sunset`).
    pub(crate) lifecycle: VersionLifecycle,
    /// Optional alternative tokens (e.g., `"1"`, `"1.0"`) resolving to this canonical policy.
    pub(crate) aliases: Vec<String>,
}

/// Top-level configuration compiled into an immutable [`ApiVersionEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ApiVersionConfig {
    /// Operating mode ([`ApiVersionMode::Enforce`] or [`ApiVersionMode::Monitor`]).
    #[get(type(copy))]
    pub(crate) mode: ApiVersionMode,
    /// Ordered extraction precedence (checked left-to-right until a version token is found).
    pub(crate) strategies: Vec<VersionSource>,
    /// Version lifecycle policies registered in the engine.
    pub(crate) policies: Vec<ApiVersionPolicy>,
    /// Optional fallback canonical version or alias used when no request strategy extracts a token.
    pub(crate) default_version: Option<String>,
    /// Status code returned on unsupported or missing versions (`400` or `406`).
    #[get(type(copy))]
    pub(crate) unknown_status: UnsupportedVersionStatus,
    /// Optional base prefix before the version path segment (e.g., `""` for `/v1/...` or `"/api"` for `/api/v1/...`).
    pub(crate) path_prefix_base: String,
    /// Whether matching path-prefix segments are stripped from `request.path` before routing.
    #[get(type(copy))]
    pub(crate) strip_version_prefix: bool,
    /// Ordered request header names inspected by [`VersionSource::Header`].
    pub(crate) header_names: Vec<String>,
    /// Optional vendor media-type prefix inspected by [`VersionSource::AcceptMediaType`] (e.g., `"application/vnd.acme."`).
    pub(crate) vendor_prefix: Option<String>,
    /// Media-type parameter name inspected by [`VersionSource::AcceptMediaType`] (default `"version"`).
    pub(crate) accept_param_name: String,
    /// Query parameter name inspected by [`VersionSource::QueryParam`] (default `"api-version"`).
    pub(crate) query_param_name: String,
    /// Optional response header name echoing the resolved canonical version (default `Some("x-api-version")`).
    pub(crate) response_version_header: Option<String>,
    /// Optional request header name propagating the resolved version to handlers (default `Some("x-resolved-api-version")`).
    pub(crate) resolved_request_header: Option<String>,
    /// Whether to emit and merge RFC 9110 `Vary` response headers for header/`Accept` extraction strategies.
    #[get(type(copy))]
    pub(crate) emit_vary: bool,
    /// Exact request paths exempted from version negotiation and enforcement.
    pub(crate) exempt_paths: Vec<String>,
    /// Segment-bounded path prefixes exempted from version negotiation and enforcement.
    pub(crate) exempt_prefixes: Vec<String>,
    /// Bitmask of HTTP methods subject to API versioning (default [`METHOD_MASK_ALL`]).
    #[get(type(copy))]
    pub(crate) methods_mask: u16,
}

/// Resolved API version metadata stored in `Context` and returned by [`ApiVersionEngine::evaluate_request`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct ResolvedApiVersion {
    /// Canonical version identifier from the matched [`ApiVersionPolicy`].
    pub(crate) canonical_version: String,
    /// Raw version token extracted from the request (or canonical version on default fallback).
    pub(crate) matched_token: String,
    /// Extraction strategy that produced this version.
    #[get(type(copy))]
    pub(crate) source: VersionSource,
    /// Whether the matched version policy is currently `Deprecated`.
    #[get(type(copy))]
    pub(crate) is_deprecated: bool,
    /// Whether the matched version policy is currently `Sunset`.
    #[get(type(copy))]
    pub(crate) is_sunset: bool,
    /// Internal index into the compiled policy table for `O(1)` response header lookup.
    #[get(skip)]
    pub(crate) policy_index: usize,
}

/// Point-in-time aggregated telemetry snapshot reported by [`ApiVersionEngine::metrics`] and [`ApiVersionPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ApiVersionMetricsSnapshot {
    /// Total requests that resolved to a registered version policy.
    #[get(type(copy))]
    pub(crate) resolved: u64,
    /// Total responses/requests served under a `Deprecated` version policy.
    #[get(type(copy))]
    pub(crate) deprecated_served: u64,
    /// Total requests rejected (or flagged in `Monitor` mode) under a `Sunset` policy.
    #[get(type(copy))]
    pub(crate) sunset_rejected: u64,
    /// Total requests rejected (or flagged in `Monitor` mode) due to unsupported or missing version.
    #[get(type(copy))]
    pub(crate) unsupported_rejected: u64,
    /// Total requests that fell back to the configured `default_version`.
    #[get(type(copy))]
    pub(crate) defaulted: u64,
    /// Total requests skipped due to route or HTTP method exemptions.
    #[get(type(copy))]
    pub(crate) skipped: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct ApiVersionTelemetryStripe {
    /// Resolved requests counter.
    pub(crate) resolved: AtomicU64,
    /// Deprecated served counter.
    pub(crate) deprecated_served: AtomicU64,
    /// Sunset rejected counter.
    pub(crate) sunset_rejected: AtomicU64,
    /// Unsupported rejected counter.
    pub(crate) unsupported_rejected: AtomicU64,
    /// Default fallback counter.
    pub(crate) defaulted: AtomicU64,
    /// Skipped requests counter.
    pub(crate) skipped: AtomicU64,
}

/// Pre-compiled immutable policy entry holding pre-formatted RFC 8594 response header values
/// and a frozen HTTP/1.1 `410 Gone` wire frame for sunset versions.
pub(crate) struct CompiledPolicy {
    /// Canonical version identifier.
    pub(crate) canonical_version: String,
    /// Compiled lifecycle kind.
    pub(crate) kind: CompiledLifecycleKind,
    /// Pre-formatted `Deprecation` header value (e.g., `"@1735689600"` or `"true"`), if deprecated.
    pub(crate) deprecation_header: Option<String>,
    /// Pre-formatted `Sunset` IMF-fixdate header value, if configured.
    pub(crate) sunset_header: Option<String>,
    /// Pre-formatted `Link` header value (`<uri>; rel="successor-version"`), if configured.
    pub(crate) link_header: Option<String>,
    /// Pre-serialized JSON body for `410 Gone` responses (non-empty when `kind == Sunset`).
    pub(crate) sunset_body: Arc<[u8]>,
    /// Frozen HTTP/1.1 `410 Gone` response wire bytes (non-empty when `kind == Sunset`).
    pub(crate) sunset_wire: Arc<[u8]>,
    /// Pre-allocated `Context` attribute slots for canonical matches across all 5 [`VersionSource`] variants.
    pub(crate) canonical_attrs: [ArcAnySendSync; VERSION_SOURCE_SLOTS],
}

/// Borrowed version candidate extracted from an incoming request.
pub(crate) struct ExtractedVersionCandidate<'a> {
    /// Raw borrowed version token string.
    pub(crate) token: &'a str,
    /// Pre-resolved policy index when already verified by the strategy (e.g. `PathPrefix`).
    pub(crate) resolved_index: Option<usize>,
    /// Extraction strategy that matched.
    pub(crate) source: VersionSource,
    /// Remainder path tail when `strip_version_prefix` is active.
    pub(crate) tail: Option<&'a str>,
}

/// Immutable compiled engine state shared across worker threads via [`Arc`].
pub(crate) struct ApiVersionEngineInner {
    /// Operating mode (`Enforce` or `Monitor`).
    pub(crate) mode: ApiVersionMode,
    /// Ordered extraction strategies.
    pub(crate) strategies: Box<[VersionSource]>,
    /// Pre-compiled version policies indexed by `policy_index`.
    pub(crate) policies: Box<[CompiledPolicy]>,
    /// 64-bit token length prefilter mask across all registered versions and aliases.
    pub(crate) policy_len_mask: u64,
    /// Linear small-table lookup when entry count `<= EXACT_SET_THRESHOLD` (avoids hashing).
    pub(crate) policy_lookup_small: Box<[(Box<str>, usize)]>,
    /// `XxHash3_64` lookup mapping canonical version names and aliases when count `> EXACT_SET_THRESHOLD`.
    pub(crate) policy_lookup: Option<HashMapXxHash3_64<String, usize>>,
    /// Optional fallback policy index when no request strategy extracts a version.
    pub(crate) default_policy_index: Option<usize>,
    /// HTTP status code used for unsupported/missing rejections (`400` or `406`).
    pub(crate) unknown_status: UnsupportedVersionStatus,
    /// Pre-serialized `X-API-Supported-Versions` header value listing active & deprecated versions.
    pub(crate) supported_versions_header: Option<String>,
    /// Frozen HTTP/1.1 wire bytes for `400`/`406` unsupported version rejections.
    pub(crate) unsupported_wire: Arc<[u8]>,
    /// Normalized path base prefix before the version segment (empty or `"/api"` with no trailing slash).
    pub(crate) path_prefix_base: String,
    /// Whether matched version path prefixes are stripped from `request.path`.
    pub(crate) strip_version_prefix: bool,
    /// Lowercase request header names inspected by [`VersionSource::Header`].
    pub(crate) header_names: Box<[String]>,
    /// Lowercase vendor media-type prefix inspected by [`VersionSource::AcceptMediaType`].
    pub(crate) vendor_prefix: Option<String>,
    /// Lowercase `Accept` media-type parameter name.
    pub(crate) accept_param_name: String,
    /// Query parameter name inspected by [`VersionSource::QueryParam`].
    pub(crate) query_param_name: String,
    /// Optional response header name echoing the resolved version.
    pub(crate) response_version_header: Option<String>,
    /// Optional request header name propagating the resolved version.
    pub(crate) resolved_request_header: Option<String>,
    /// Pre-computed `Vary` tokens to merge onto responses when `emit_vary` is enabled.
    pub(crate) vary_tokens: Box<[String]>,
    /// Pre-formatted `Vary` header value used when the response has no existing `Vary` header.
    pub(crate) vary_joined: Option<String>,
    /// Fast flag skipping all exemption checks when no exempt paths or prefixes exist.
    pub(crate) has_exemptions: bool,
    /// Linear table of exempt exact paths when count `<= EXACT_SET_THRESHOLD`.
    pub(crate) exempt_small: Box<[String]>,
    /// Optional `XxHash3_64` set of exempt exact paths when count `> EXACT_SET_THRESHOLD`.
    pub(crate) exempt_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit prefilter mask over non-root exact exempt paths.
    pub(crate) exempt_exact_mask: [u64; 4],
    /// Minimum length across non-root exact exempt paths.
    pub(crate) exempt_exact_min_len: usize,
    /// Maximum length across non-root exact exempt paths.
    pub(crate) exempt_exact_max_len: usize,
    /// Whether exact exempt paths include `"/"`.
    pub(crate) exempt_exact_has_root: bool,
    /// Normalized segment-bounded exempt path prefixes.
    pub(crate) exempt_prefixes: Box<[String]>,
    /// Minimum byte length across non-root `exempt_prefixes`.
    pub(crate) min_exempt_prefix_len: usize,
    /// 256-bit prefilter mask over byte index 1 of non-root `exempt_prefixes`.
    pub(crate) exempt_prefix_byte1_mask: [u64; 4],
    /// Whether any exempt prefix equals `"/"`.
    pub(crate) has_root_exempt_prefix: bool,
    /// Active HTTP method bitmask.
    pub(crate) methods_mask: u16,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[ApiVersionTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation API versioning engine.
#[derive(Clone)]
pub struct ApiVersionEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<ApiVersionEngineInner>,
}

/// Process-wide lifecycle controller for [`ApiVersionRequestHook`] and [`ApiVersionResponseHook`].
pub struct ApiVersionPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-83` (after session/quota/auth and before cache/dedup).
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-83)]
pub struct ApiVersionRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-61` (after problem details and before idempotency/etag/compression).
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-61)]
pub struct ApiVersionResponseHook;
