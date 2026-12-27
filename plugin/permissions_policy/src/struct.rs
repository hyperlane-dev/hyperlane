use super::*;

/// Composable browser-sandbox header policy bundle compiled into frozen `Arc<str>` values.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct PermissionsPolicyBundle {
    /// Typed W3C `Permissions-Policy` directives and allowlists.
    pub(crate) directives: Vec<(PermissionsFeature, PermissionsAllowlist)>,
    /// Optional `Cross-Origin-Opener-Policy` header policy.
    #[get(type(copy))]
    pub(crate) coop: Option<CoopPolicy>,
    /// Optional `Cross-Origin-Embedder-Policy` header policy.
    #[get(type(copy))]
    pub(crate) coep: Option<CoepPolicy>,
    /// Optional `Cross-Origin-Resource-Policy` header policy.
    #[get(type(copy))]
    pub(crate) corp: Option<CorpPolicy>,
    /// Whether to emit `Origin-Agent-Cluster: ?1`.
    #[get(type(copy))]
    pub(crate) origin_agent_cluster: bool,
    /// Optional `Document-Policy` header value.
    pub(crate) document_policy: Option<String>,
    /// When `true`, suppresses emitting any sandbox headers for matching routes (useful for `/api/` overrides).
    #[get(type(copy))]
    pub(crate) skip_headers: bool,
}

/// Segment-bounded path-prefix override replacing the default [`PermissionsPolicyBundle`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct PathPolicyOverride {
    /// Segment-bounded path prefix starting with `'/'` (for example `"/embed"` or `"/api"`).
    pub(crate) prefix: String,
    /// Policy bundle applied when a request path matches `prefix`.
    pub(crate) policy: PermissionsPolicyBundle,
}

/// Optional W3C Fetch Metadata (`Sec-Fetch-Site`/`Sec-Fetch-Mode`/`Sec-Fetch-Dest`) request guard configuration.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct FetchMetadataConfig {
    /// Enables Fetch Metadata inspection in [`PermissionsPolicyRequestHook`] (default `false`).
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Allows `Sec-Fetch-Site: same-origin` requests (default `true`).
    #[get(type(copy))]
    pub(crate) allow_same_origin: bool,
    /// Allows `Sec-Fetch-Site: same-site` requests (default `true`).
    #[get(type(copy))]
    pub(crate) allow_same_site: bool,
    /// Allows `Sec-Fetch-Site: none` direct browser navigations (default `true`).
    #[get(type(copy))]
    pub(crate) allow_none: bool,
    /// Allows top-level `GET` navigations (`Sec-Fetch-Mode: navigate` with non-`object`/`embed` destination, default `true`).
    #[get(type(copy))]
    pub(crate) allow_top_level_navigation_get: bool,
    /// Allows non-browser requests that omit `Sec-Fetch-Site` (default `true`).
    #[get(type(copy))]
    pub(crate) allow_missing_header: bool,
    /// Trusted cross-site `Origin` header values explicitly permitted by the Fetch Metadata guard.
    pub(crate) trusted_origins: Vec<String>,
    /// Exact paths excluded from Fetch Metadata enforcement.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from Fetch Metadata enforcement.
    pub(crate) excluded_prefixes: Vec<String>,
    /// HTTP methods excluded from Fetch Metadata enforcement.
    pub(crate) excluded_methods: Vec<Method>,
    /// Plain-text response body emitted on `403 Forbidden` rejections.
    pub(crate) rejected_body: String,
}

/// Top-level configuration compiled into an immutable [`PermissionsPolicyEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct PermissionsPolicyConfig {
    /// Operating mode (`Enforce` or `Monitor`) for Fetch Metadata rejections.
    #[get(type(copy))]
    pub(crate) mode: PermissionsPolicyMode,
    /// Default browser-sandbox policy bundle applied to non-excluded responses.
    pub(crate) default_policy: PermissionsPolicyBundle,
    /// Segment-bounded path-prefix overrides (matched longest-prefix first).
    pub(crate) path_overrides: Vec<PathPolicyOverride>,
    /// Optional Fetch Metadata request guard settings.
    pub(crate) fetch_metadata: FetchMetadataConfig,
    /// When `true`, preserves any individual header already present on the outgoing [`Response`].
    #[get(type(copy))]
    pub(crate) skip_if_already_set: bool,
    /// Exact paths excluded from response header stamping.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from response header stamping.
    pub(crate) excluded_prefixes: Vec<String>,
    /// HTTP methods excluded from response header stamping.
    pub(crate) excluded_methods: Vec<Method>,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct PermissionsPolicyMetricsSnapshot {
    /// Total responses stamped with the default browser-sandbox policy bundle.
    #[get(type(copy))]
    pub(crate) applied: u64,
    /// Total responses stamped with a path-prefix override policy bundle.
    #[get(type(copy))]
    pub(crate) overridden: u64,
    /// Total requests permitted by the Fetch Metadata request guard.
    #[get(type(copy))]
    pub(crate) fetch_metadata_allowed: u64,
    /// Total requests rejected (`403 Forbidden`) by the Fetch Metadata guard in `Enforce` mode.
    #[get(type(copy))]
    pub(crate) fetch_metadata_blocked: u64,
    /// Total cross-site violations observed by the Fetch Metadata guard in `Monitor` mode.
    #[get(type(copy))]
    pub(crate) fetch_metadata_monitored: u64,
    /// Total requests or responses bypassed due to exclusions, skip overrides, or already-set headers.
    #[get(type(copy))]
    pub(crate) skipped: u64,
}

/// Cache-line-aligned atomic telemetry stripe preventing cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct PermissionsPolicyTelemetryStripe {
    /// Default policy applications.
    pub(crate) applied: AtomicU64,
    /// Path-override policy applications.
    pub(crate) overridden: AtomicU64,
    /// Fetch Metadata allowed requests.
    pub(crate) fetch_metadata_allowed: AtomicU64,
    /// Fetch Metadata blocked requests.
    pub(crate) fetch_metadata_blocked: AtomicU64,
    /// Fetch Metadata monitored violations.
    pub(crate) fetch_metadata_monitored: AtomicU64,
    /// Skipped requests or responses.
    pub(crate) skipped: AtomicU64,
}

/// Pre-compiled frozen header set ready for zero-allocation response stamping.
pub(crate) struct CompiledPolicyBundle {
    /// Frozen `Permissions-Policy` header string (`None` when empty or skipped).
    pub(crate) permissions_policy: Option<Arc<str>>,
    /// Whether this bundle skips all headers.
    pub(crate) skip_headers: bool,
    /// Pre-flattened `(header_name, header_value)` list for single-loop hot-path stamping.
    pub(crate) headers: Box<[(&'static str, Arc<str>)]>,
}

/// Compiled longest-prefix path override entry.
pub(crate) struct CompiledPathOverride {
    /// Normalized segment-bounded path prefix.
    pub(crate) prefix: String,
    /// Compiled frozen headers for this prefix.
    pub(crate) policy: CompiledPolicyBundle,
}

/// Compiled path/prefix/method exclusion matcher.
pub(crate) struct CompiledExclusions {
    /// Fast-path flag (`false` when no exclusions exist).
    pub(crate) has_exclusions: bool,
    /// Bitmask of excluded standard HTTP methods.
    pub(crate) methods_mask: u16,
    /// Linearly scanned exact paths when count `<= 8`.
    pub(crate) paths_small: Box<[String]>,
    /// 64-bit length bitmask prefiltering exact excluded paths in O(1).
    pub(crate) paths_len_mask: u64,
    /// `XxHash3_64` hash set of exact paths when count `> 8`.
    pub(crate) paths_set: Option<HashSetXxHash3_64<String>>,
    /// Segment-bounded excluded path prefixes.
    pub(crate) prefixes: Box<[String]>,
    /// 256-bit second-byte prefilter mask over `prefixes`.
    pub(crate) prefix_mask: [u64; 4],
    /// Minimum normalized length across non-root `prefixes`.
    pub(crate) prefix_min_len: usize,
    /// Whether `prefixes` contains root `"/"`.
    pub(crate) prefix_has_root: bool,
}

/// Compiled Fetch Metadata guard state.
pub(crate) struct CompiledFetchMetadata {
    /// Whether Fetch Metadata inspection is enabled.
    pub(crate) enabled: bool,
    /// Allows `same-origin`.
    pub(crate) allow_same_origin: bool,
    /// Allows `same-site`.
    pub(crate) allow_same_site: bool,
    /// Allows `none`.
    pub(crate) allow_none: bool,
    /// Allows top-level navigation `GET`.
    pub(crate) allow_top_level_navigation_get: bool,
    /// Allows requests without `Sec-Fetch-Site`.
    pub(crate) allow_missing_header: bool,
    /// Linearly scanned trusted `Origin` values when count `<= 8`.
    pub(crate) trusted_origins_small: Box<[String]>,
    /// `XxHash3_64` hash set of trusted `Origin` values when count `> 8`.
    pub(crate) trusted_origins_set: Option<HashSetXxHash3_64<String>>,
    /// Path/prefix/method exclusions specific to Fetch Metadata.
    pub(crate) exclusions: CompiledExclusions,
    /// Plain-text rejection body for HTTP/2 and HTTP/3 fallback responses.
    pub(crate) rejected_body: Box<[u8]>,
    /// Frozen HTTP/1.1 `403 Forbidden` response wire bytes (with body).
    pub(crate) wire_403: Box<[u8]>,
    /// Frozen HTTP/1.1 `403 Forbidden` response wire bytes for `HEAD` requests (bodyless).
    pub(crate) wire_403_head: Box<[u8]>,
}

/// Immutable compiled state backing [`PermissionsPolicyEngine`].
pub(crate) struct PermissionsPolicyEngineInner {
    /// Operating mode (`Enforce` or `Monitor`).
    pub(crate) mode: PermissionsPolicyMode,
    /// Compiled default browser-sandbox policy bundle.
    pub(crate) default_policy: CompiledPolicyBundle,
    /// Compiled path overrides sorted longest-prefix first.
    pub(crate) path_overrides: Box<[CompiledPathOverride]>,
    /// 256-bit second-byte prefilter mask over `path_overrides`.
    pub(crate) override_prefix_mask: [u64; 4],
    /// Minimum normalized length across non-root `path_overrides`.
    pub(crate) override_prefix_min_len: usize,
    /// Whether `path_overrides` contains root `"/"`.
    pub(crate) override_prefix_has_root: bool,
    /// Compiled Fetch Metadata request guard.
    pub(crate) fetch_metadata: CompiledFetchMetadata,
    /// Preserves already-present response headers when `true`.
    pub(crate) skip_if_already_set: bool,
    /// Response header stamping exclusions.
    pub(crate) exclusions: CompiledExclusions,
    /// 32-stripe cache-line-aligned atomic telemetry counters.
    pub(crate) telemetry: Box<[PermissionsPolicyTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Compiled, immutable, zero-allocation Permissions-Policy and Cross-Origin Isolation engine.
#[derive(Clone)]
pub struct PermissionsPolicyEngine {
    /// Shared compiled engine state.
    pub(crate) inner: Arc<PermissionsPolicyEngineInner>,
}

/// Process-wide singleton facade for installing and inspecting [`PermissionsPolicyEngine`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PermissionsPolicyPlugin;

/// Opt-in request middleware enforcing optional W3C Fetch Metadata (`Sec-Fetch-Site`/`Mode`/`Dest`) rules (`priority = -69`).
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-69)]
pub struct PermissionsPolicyRequestHook;

/// Opt-in response middleware stamping frozen `Permissions-Policy`, `COOP`, `COEP`, `CORP`, `Origin-Agent-Cluster`, and `Document-Policy` headers (`priority = -49`).
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-49)]
pub struct PermissionsPolicyResponseHook;
