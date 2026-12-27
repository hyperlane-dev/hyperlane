use super::*;

/// Declarative RFC 3986 URL normalization configuration compiled into an immutable [`UrlNormalizeEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct UrlNormalizeConfig {
    /// Global enable toggle; when `false`, hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Action taken on non-canonical URLs (`Rewrite`, `Redirect`, or `AuditOnly`).
    #[get(type(copy))]
    pub(crate) action: UrlNormalizeAction,
    /// HTTP redirect status emitted when `action == UrlNormalizeAction::Redirect`.
    #[get(type(copy))]
    pub(crate) redirect_status: UrlNormalizeRedirectStatus,
    /// Bitmask of HTTP methods eligible for redirection (defaults to [`METHOD_MASK_SAFE_REDIRECT`]).
    #[get(type(copy))]
    pub(crate) redirect_methods: u16,
    /// Collapses consecutive duplicate slashes (`//` -> `/`).
    #[get(type(copy))]
    pub(crate) collapse_slashes: bool,
    /// Resolves RFC 3986 dot segments (`/.` and `/..` with root clamping).
    #[get(type(copy))]
    pub(crate) remove_dot_segments: bool,
    /// Uppercases percent-encoding hexadecimal digits (`%2f` -> `%2F`).
    #[get(type(copy))]
    pub(crate) uppercase_percent_encoding: bool,
    /// Decodes percent-encoded RFC 3986 unreserved bytes (`A-Za-z0-9-._~`).
    #[get(type(copy))]
    pub(crate) decode_unreserved: bool,
    /// Rejects malformed `%XX` escape sequences with `400 Bad Request` instead of passing them through.
    #[get(type(copy))]
    pub(crate) reject_malformed_percent: bool,
    /// Lowercases ASCII uppercase letters (`A..=Z`) in the URL path.
    #[get(type(copy))]
    pub(crate) lowercase_path: bool,
    /// Trailing-slash canonicalization mode for non-root paths.
    #[get(type(copy))]
    pub(crate) trailing_slash: UrlTrailingSlashPolicy,
    /// Sorts query parameter keys deterministically in lexicographical order.
    #[get(type(copy))]
    pub(crate) sort_query_params: bool,
    /// Strips query parameters whose values are empty strings.
    #[get(type(copy))]
    pub(crate) strip_empty_query_params: bool,
    /// Emits the optional `X-Url-Normalized` diagnostic response header.
    #[get(type(copy))]
    pub(crate) emit_diagnostic_header: bool,
    /// Optional `Cache-Control` header emitted on `3xx` redirect responses.
    pub(crate) redirect_cache_control: Option<String>,
    /// Exact paths bypassed from URL normalization.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes bypassed from URL normalization.
    pub(crate) excluded_prefixes: Vec<String>,
}

/// Per-request URL normalization summary stashed in [`Context`] under [`URL_NORMALIZE_SUMMARY_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct UrlNormalizeSummary {
    /// Classification of the normalization decision.
    #[get(type(copy))]
    pub(crate) outcome: UrlNormalizeOutcome,
    /// Original incoming path before normalization (empty on zero-alloc canonical fast path unless changed).
    pub(crate) original_path: String,
    /// Canonical normalized path (populated on non-canonical outcomes).
    pub(crate) normalized_path: String,
    /// Full canonical `Location` target (including query string) when redirected or audited.
    pub(crate) redirect_location: Option<String>,
    /// HTTP redirect status code (`301`/`302`/`307`/`308`) when redirected.
    #[get(type(copy))]
    pub(crate) redirect_status: Option<u16>,
    /// Whether the path component changed during normalization.
    #[get(type(copy))]
    pub(crate) path_changed: bool,
    /// Whether the query component changed during normalization.
    #[get(type(copy))]
    pub(crate) query_changed: bool,
}

/// Point-in-time telemetry snapshot summed across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct UrlNormalizeMetricsSnapshot {
    /// Total requests evaluated by the engine.
    #[get(type(copy))]
    pub(crate) requests_evaluated: u64,
    /// Total requests already canonical on the zero-allocation fast path.
    #[get(type(copy))]
    pub(crate) already_canonical: u64,
    /// Total non-canonical requests rewritten in place.
    #[get(type(copy))]
    pub(crate) rewritten: u64,
    /// Total non-canonical requests redirected with `3xx`.
    #[get(type(copy))]
    pub(crate) redirected: u64,
    /// Total non-canonical requests observed in `AuditOnly` mode.
    #[get(type(copy))]
    pub(crate) audited: u64,
    /// Total requests bypassed via disabled config, exclusions, or method gating.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Total requests rejected with `400 Bad Request` for unsafe bytes or malformed percent-encoding.
    #[get(type(copy))]
    pub(crate) rejected_unsafe: u64,
    /// Total `X-Url-Normalized` diagnostic headers stamped on responses or redirects.
    #[get(type(copy))]
    pub(crate) diagnostic_headers_written: u64,
}

/// Thread-safe cloneable handle to a compiled [`UrlNormalizeEngine`].
#[derive(Clone)]
pub struct UrlNormalizeEngine {
    /// Shared immutable compiled configuration, exclusions, frozen `400` wire frames, and telemetry.
    pub(crate) inner: Arc<UrlNormalizeEngineInner>,
}

/// Process-wide lifecycle controller and [`Context`] inspection namespace for `hyperlane-plugin-url-normalize`.
pub struct UrlNormalizePlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-153`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-153)]
pub struct UrlNormalizeRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-13`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-13)]
pub struct UrlNormalizeResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct UrlNormalizeTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) requests_evaluated: AtomicU64,
    /// Total canonical fast-path passes.
    pub(crate) already_canonical: AtomicU64,
    /// Total in-place rewrites.
    pub(crate) rewritten: AtomicU64,
    /// Total redirects emitted.
    pub(crate) redirected: AtomicU64,
    /// Total audit-only observations.
    pub(crate) audited: AtomicU64,
    /// Total bypassed requests.
    pub(crate) bypassed: AtomicU64,
    /// Total unsafe/malformed rejections.
    pub(crate) rejected_unsafe: AtomicU64,
    /// Total diagnostic headers written.
    pub(crate) diagnostic_headers_written: AtomicU64,
}

/// Shared immutable compiled state backing [`UrlNormalizeEngine`].
pub(crate) struct UrlNormalizeEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Configured action mode.
    pub(crate) action: UrlNormalizeAction,
    /// Configured redirect status.
    pub(crate) redirect_status: UrlNormalizeRedirectStatus,
    /// Bitmask of HTTP methods eligible for redirection.
    pub(crate) redirect_methods: u16,
    /// Collapse duplicate slashes flag.
    pub(crate) collapse_slashes: bool,
    /// Resolve dot segments flag.
    pub(crate) remove_dot_segments: bool,
    /// Uppercase `%XX` hex digits flag.
    pub(crate) uppercase_percent_encoding: bool,
    /// Decode RFC 3986 unreserved percent-encoded bytes flag.
    pub(crate) decode_unreserved: bool,
    /// Reject malformed `%XX` escapes with `400` flag.
    pub(crate) reject_malformed_percent: bool,
    /// Lowercase ASCII path flag.
    pub(crate) lowercase_path: bool,
    /// Trailing-slash canonicalization mode.
    pub(crate) trailing_slash: UrlTrailingSlashPolicy,
    /// Sort query parameter keys flag.
    pub(crate) sort_query_params: bool,
    /// Strip empty query parameter values flag.
    pub(crate) strip_empty_query_params: bool,
    /// Emit `X-Url-Normalized` response header flag.
    pub(crate) emit_diagnostic_header: bool,
    /// Optional validated `Cache-Control` header value for redirect responses.
    pub(crate) redirect_cache_control: Option<Box<str>>,
    /// 256-bit byte-1 prefilter mask for exact excluded paths.
    pub(crate) excluded_exact_mask: ByteBitset256,
    /// Whether root `"/"` is in `excluded_paths`.
    pub(crate) excluded_exact_root: bool,
    /// Minimum byte length among exact excluded paths (`usize::MAX` when empty).
    pub(crate) excluded_exact_min_len: usize,
    /// Maximum byte length among exact excluded paths.
    pub(crate) excluded_exact_max_len: usize,
    /// Exact excluded paths (`O(1)` lookup).
    pub(crate) excluded_paths: HashSet<Box<str>>,
    /// 256-bit byte-1 prefilter mask for excluded prefixes.
    pub(crate) excluded_prefix_mask: ByteBitset256,
    /// Whether root `"/"` is in `excluded_prefixes`.
    pub(crate) excluded_prefix_root: bool,
    /// Minimum byte length among excluded prefixes (`usize::MAX` when empty).
    pub(crate) excluded_prefix_min_len: usize,
    /// Segment-bounded excluded prefixes sorted longest-first.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// Fast flag skipping exclusion logic when neither paths nor prefixes exist.
    pub(crate) has_exclusions: bool,
    /// Pre-allocated `Context` attribute slot for zero-alloc `AlreadyCanonical` fast path.
    pub(crate) canonical_slot_attr: ArcAnySendSync,
    /// Pre-allocated `Context` attribute slot for zero-alloc `Bypassed` fast path.
    pub(crate) bypassed_slot_attr: ArcAnySendSync,
    /// Pre-allocated `Context` attribute slot for zero-alloc `RejectedUnsafe` outcomes.
    pub(crate) unsafe_slot_attr: ArcAnySendSync,
    /// Frozen HTTP/1.1 `400 Bad Request` full wire frame.
    pub(crate) wire_400_full: Arc<[u8]>,
    /// Frozen HTTP/1.1 `400 Bad Request` header-only wire frame for `HEAD`.
    pub(crate) wire_400_head: Arc<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[UrlNormalizeTelemetryStripe; TELEMETRY_STRIPES]>,
}

/// Pre-validated path and prefix exclusion tables assembled during compilation.
pub(crate) struct CompiledExclusions {
    /// 256-bit byte-1 prefilter mask for exact excluded paths.
    pub(crate) excluded_exact_mask: ByteBitset256,
    /// Whether root `"/"` is in exact excluded paths.
    pub(crate) excluded_exact_root: bool,
    /// Minimum byte length among non-root exact excluded paths.
    pub(crate) excluded_exact_min_len: usize,
    /// Maximum byte length among non-root exact excluded paths.
    pub(crate) excluded_exact_max_len: usize,
    /// Exact excluded paths set.
    pub(crate) excluded_paths: HashSet<Box<str>>,
    /// 256-bit byte-1 prefilter mask for excluded prefixes.
    pub(crate) excluded_prefix_mask: ByteBitset256,
    /// Whether root `"/"` is in excluded prefixes.
    pub(crate) excluded_prefix_root: bool,
    /// Minimum byte length among non-root excluded prefixes.
    pub(crate) excluded_prefix_min_len: usize,
    /// Segment-bounded excluded prefixes sorted longest-first.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// Fast flag skipping exclusion logic when no exclusions are active.
    pub(crate) has_exclusions: bool,
}
