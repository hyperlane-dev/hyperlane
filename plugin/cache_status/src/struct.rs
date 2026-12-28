use super::*;

/// Per-request RFC 9211 `Cache-Status` observation stored in `Context` attributes under [`CACHE_STATUS_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct CacheStatusContext {
    /// Whether a handler or middleware explicitly recorded cache status for this request.
    #[get(type(copy))]
    pub(crate) recorded: bool,
    /// Whether the request was satisfied from cache (`; hit`).
    #[get(type(copy))]
    pub(crate) hit: bool,
    /// Optional reason the request was forwarded to the next hop (`; fwd=<reason>`).
    #[get(type(copy))]
    pub(crate) fwd: Option<CacheForwardReason>,
    /// Optional HTTP status code returned by the next hop (`; fwd-status=<u16>`).
    #[get(type(copy))]
    pub(crate) fwd_status: Option<u16>,
    /// Optional remaining freshness lifetime in seconds (`; ttl=<i64>`).
    #[get(type(copy))]
    pub(crate) ttl: Option<i64>,
    /// Whether the cache stored the forwarded response (`; stored`).
    #[get(type(copy))]
    pub(crate) stored: bool,
    /// Whether multiple concurrent requests were collapsed into one upstream fetch (`; collapsed`).
    #[get(type(copy))]
    pub(crate) collapsed: bool,
    /// Optional opaque cache key identifier (`; key="<str>"`).
    pub(crate) key: Option<String>,
    /// Optional implementation-specific diagnostic detail (`; detail="<str>"`).
    pub(crate) detail: Option<String>,
}

/// Longest-prefix segment-bounded path override rule for RFC 9211 `Cache-Status` emission.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CacheStatusPathRule {
    /// Segment-bounded path prefix starting with `/` (e.g. `/api/catalog`).
    pub(crate) prefix: String,
    /// Optional cache identifier overriding the global `cache_name` for this prefix.
    pub(crate) cache_name: Option<String>,
    /// Optional default [`CacheStatusContext`] emitted when no explicit or derived status exists.
    pub(crate) default_status: Option<CacheStatusContext>,
    /// When `false`, suppresses `Cache-Status` header emission for matching requests.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Optional per-rule override for `preserve_upstream`.
    #[get(type(copy))]
    pub(crate) preserve_upstream: Option<bool>,
    /// Optional per-rule override for `only_on_cacheable_status`.
    #[get(type(copy))]
    pub(crate) only_on_cacheable_status: Option<bool>,
}

/// Declarative configuration compiled into an immutable zero-allocation [`CacheStatusEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CacheStatusConfig {
    /// RFC 9211 cache identifier token or string (defaults to [`DEFAULT_CACHE_NAME`]).
    pub(crate) cache_name: String,
    /// Default [`CacheStatusContext`] emitted when no explicit status or header derivation applies.
    pub(crate) default_status: CacheStatusContext,
    /// When `true` (default), appends to an existing upstream `Cache-Status` list instead of replacing it.
    #[get(type(copy))]
    pub(crate) preserve_upstream: bool,
    /// When `true`, injects `Cache-Status` only for RFC 9110 heuristically cacheable status codes.
    #[get(type(copy))]
    pub(crate) only_on_cacheable_status: bool,
    /// When `true` (default), derives RFC 9211 fields from `X-Cache`, `Age`, and `Cache-Control` when unrecorded.
    #[get(type(copy))]
    pub(crate) auto_derive_from_headers: bool,
    /// When `true`, forces RFC 8941 quoted-string encoding for `cache_name` even when it is a valid token.
    #[get(type(copy))]
    pub(crate) quote_cache_name: bool,
    /// Longest-prefix segment-bounded path override rules.
    pub(crate) path_rules: Vec<CacheStatusPathRule>,
}

/// Point-in-time aggregated telemetry snapshot reported by [`CacheStatusEngine::metrics`] and [`CacheStatusPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct CacheStatusMetricsSnapshot {
    /// Total requests observed by the cache-status middleware.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total responses where a `Cache-Status` header was written.
    #[get(type(copy))]
    pub(crate) headers_injected: u64,
    /// Total responses served directly from a pre-baked frozen default header without serialization.
    #[get(type(copy))]
    pub(crate) fast_path_hits: u64,
    /// Total emitted entries reporting `; hit`.
    #[get(type(copy))]
    pub(crate) hits_recorded: u64,
    /// Total emitted entries reporting `; fwd=<reason>`.
    #[get(type(copy))]
    pub(crate) forwards_recorded: u64,
    /// Total responses whose RFC 9211 parameters were derived from `X-Cache`/`Age`/`Cache-Control`.
    #[get(type(copy))]
    pub(crate) auto_derived: u64,
    /// Total responses appended onto an existing upstream `Cache-Status` header.
    #[get(type(copy))]
    pub(crate) upstream_preserved: u64,
    /// Total responses skipped due to disabled path rule or `only_on_cacheable_status`.
    #[get(type(copy))]
    pub(crate) skipped_status: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct CacheStatusTelemetryStripe {
    /// Total requests counter.
    pub(crate) total_requests: AtomicU64,
    /// Coalesced fast-path hit counter (`headers_injected + fast_path_hits + hits_recorded`).
    pub(crate) fast_path_hit_injected: AtomicU64,
    /// Coalesced injected hit counter (`headers_injected + hits_recorded`).
    pub(crate) injected_hits: AtomicU64,
    /// Coalesced upstream-preserved hit counter (`upstream_preserved + headers_injected + hits_recorded`).
    pub(crate) upstream_hit_injected: AtomicU64,
    /// Coalesced auto-derived hit counter (`auto_derived + headers_injected + hits_recorded`).
    pub(crate) derived_hit_injected: AtomicU64,
    /// Injected headers counter.
    pub(crate) headers_injected: AtomicU64,
    /// Pre-baked frozen fast-path counter.
    pub(crate) fast_path_hits: AtomicU64,
    /// Recorded cache hit counter.
    pub(crate) hits_recorded: AtomicU64,
    /// Recorded forward counter.
    pub(crate) forwards_recorded: AtomicU64,
    /// Auto-derived from headers counter.
    pub(crate) auto_derived: AtomicU64,
    /// Preserved upstream list counter.
    pub(crate) upstream_preserved: AtomicU64,
    /// Skipped response counter.
    pub(crate) skipped_status: AtomicU64,
}

/// Stack-backed 512-byte `MaybeUninit` RFC 9211 serializer spilling to heap only on oversized entries.
pub(crate) struct StackCacheStatusBuf {
    /// Uninitialized 512-byte inline stack storage.
    pub(crate) buf: [MaybeUninit<u8>; STACK_SERIALIZE_CAP],
    /// Number of initialized UTF-8 bytes written into `buf`.
    pub(crate) len: usize,
    /// Heap spill string allocated only when serialized length exceeds [`STACK_SERIALIZE_CAP`].
    pub(crate) overflow: Option<String>,
}

/// Precompiled frozen rule shared by both the default configuration and each path override.
pub(crate) struct CompiledCacheStatusRule {
    /// Normalized segment-bounded path prefix (`""` for default fallback rule).
    pub(crate) prefix: String,
    /// Pre-encoded RFC 8941 cache identifier (token or quoted string).
    pub(crate) formatted_name: String,
    /// Default [`CacheStatusContext`] applied when unrecorded and not derived.
    pub(crate) default_status: CacheStatusContext,
    /// Pre-baked frozen RFC 9211 header value for `default_status`.
    pub(crate) frozen_default_header: String,
    /// Whether `Cache-Status` emission is enabled for matching paths.
    pub(crate) enabled: bool,
    /// Effective `preserve_upstream` setting for this rule.
    pub(crate) preserve_upstream: bool,
    /// Effective `only_on_cacheable_status` setting for this rule.
    pub(crate) only_on_cacheable_status: bool,
}

/// Immutable compiled cache-status engine state shared across worker threads via [`Arc`].
pub(crate) struct CacheStatusEngineInner {
    /// Default compiled rule used when no path rule matches.
    pub(crate) default_rule: CompiledCacheStatusRule,
    /// Path override rules sorted by descending prefix length for longest-prefix matching.
    pub(crate) path_rules: Box<[CompiledCacheStatusRule]>,
    /// 256-bit second-byte prefilter mask for `path_rules` (`prefix[1]` after leading `'/'`).
    pub(crate) path_rule_mask: [u64; 4],
    /// Minimum normalized length across non-root `path_rules`.
    pub(crate) path_rule_min_len: usize,
    /// Whether `path_rules` contains a root `"/"` rule.
    pub(crate) path_rule_has_root: bool,
    /// Whether unrecorded responses inspect `X-Cache`, `Age`, and `Cache-Control`.
    pub(crate) auto_derive_from_headers: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[CacheStatusTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation RFC 9211 `Cache-Status` engine.
#[derive(Clone)]
pub struct CacheStatusEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<CacheStatusEngineInner>,
}

/// Process-wide lifecycle controller and per-request recording helpers for `hyperlane-plugin-cache-status`.
pub struct CacheStatusPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-121` (initializes per-request [`CacheStatusContext`] with keep-alive slot reuse).
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-121)]
pub struct CacheStatusRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-40` (serializes RFC 9211 `Cache-Status` structured header).
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-40)]
pub struct CacheStatusResponseHook;
