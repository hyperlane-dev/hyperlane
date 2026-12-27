use super::*;

/// Declarative trailing-slash normalization, open-redirect defense, and canonical header policy.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct TrailingSlashPolicy {
    /// Canonicalization mode (`Strip`, `Append`, or `Disabled`).
    #[get(type(copy))]
    pub(crate) mode: TrailingSlashMode,
    /// HTTP redirect status emitted on non-canonical paths (`301`, `302`, `307`, or `308`).
    #[get(type(copy))]
    pub(crate) status: TrailingSlashRedirectStatus,
    /// Bitmask of HTTP methods eligible for trailing-slash redirection (defaults to [`METHOD_MASK_SAFE_REDIRECT`]).
    #[get(type(copy))]
    pub(crate) enforced_methods: u16,
    /// When `true`, skips file-like paths whose final segment carries an alphanumeric extension (for example `/app.js`).
    #[get(type(copy))]
    pub(crate) skip_file_extensions: bool,
    /// When `true`, preserves incoming query parameters on redirect `Location` headers.
    #[get(type(copy))]
    pub(crate) preserve_query: bool,
    /// When `true`, rejects leading `//` open-redirect smuggling with `400 Bad Request`; when `false`, safely collapses leading slashes to `/`.
    #[get(type(copy))]
    pub(crate) block_open_redirect: bool,
    /// When `true`, emits RFC 8288 `Link: <[origin]canonical>; rel="canonical"` on normalized responses and redirects.
    #[get(type(copy))]
    pub(crate) emit_canonical_link: bool,
    /// When `true`, emits `X-Canonical-Path: <canonical_path>` on normalized responses and redirects.
    #[get(type(copy))]
    pub(crate) emit_canonical_header: bool,
    /// Optional `Cache-Control` header emitted on redirect responses (for example `"public, max-age=86400"`).
    pub(crate) cache_control: Option<String>,
}

/// Path-scoped override mapping an exact path or segment-bounded prefix to a [`TrailingSlashPolicy`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct TrailingSlashPathRule {
    /// Normalized path or segment-bounded prefix starting with `/`.
    pub(crate) pattern: String,
    /// Path matching mode (`Exact` or segment-bounded `Prefix`).
    #[get(type(copy))]
    pub(crate) match_kind: TrailingSlashPathMatch,
    /// Trailing-slash policy applied when this rule matches.
    pub(crate) policy: TrailingSlashPolicy,
}

/// Top-level declarative configuration compiled into an immutable [`TrailingSlashEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct TrailingSlashConfig {
    /// Fallback policy applied when no exact or prefix path override matches.
    pub(crate) default_policy: TrailingSlashPolicy,
    /// Ordered exact and segment-bounded prefix path override rules.
    pub(crate) rules: Vec<TrailingSlashPathRule>,
    /// Optional canonical origin prefix (`"https://example.com"`) prepended to `Link: <...>; rel="canonical"`.
    pub(crate) canonical_origin: Option<String>,
    /// When `true`, skips overwriting `Link` or `X-Canonical-Path` headers already present on responses.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
}

/// Request evaluation decision metadata exposed via [`TrailingSlashPlugin::get_decision`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct TrailingSlashDecision {
    /// Classification of the trailing-slash decision.
    #[get(type(copy))]
    pub(crate) outcome: TrailingSlashOutcome,
    /// Canonical normalized path computed for the request (empty on unsafe rejection).
    pub(crate) canonical_path: String,
    /// Full redirect `Location` target (including preserved query string) when redirected.
    pub(crate) redirect_location: Option<String>,
    /// HTTP status code (`301`/`302`/`307`/`308`) when redirected.
    #[get(type(copy))]
    pub(crate) redirect_status: Option<u16>,
    /// Whether a path override rule matched rather than the default policy.
    #[get(type(copy))]
    pub(crate) matched_override: bool,
}

/// Point-in-time telemetry snapshot summed across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct TrailingSlashMetricsSnapshot {
    /// Total requests evaluated by the request hook or [`TrailingSlashEngine::evaluate_request`].
    #[get(type(copy))]
    pub(crate) requests_evaluated: u64,
    /// Total requests whose path was already canonical (including root `/`).
    #[get(type(copy))]
    pub(crate) passed_canonical: u64,
    /// Total non-canonical requests redirected.
    #[get(type(copy))]
    pub(crate) redirected_total: u64,
    /// Total redirects performed under [`TrailingSlashMode::Strip`].
    #[get(type(copy))]
    pub(crate) redirected_strip: u64,
    /// Total redirects performed under [`TrailingSlashMode::Append`].
    #[get(type(copy))]
    pub(crate) redirected_append: u64,
    /// Total requests skipped due to a file extension in the final segment.
    #[get(type(copy))]
    pub(crate) skipped_extension: u64,
    /// Total requests skipped due to an unenforced HTTP method.
    #[get(type(copy))]
    pub(crate) skipped_method: u64,
    /// Total requests skipped because the active policy mode was `Disabled`.
    #[get(type(copy))]
    pub(crate) skipped_disabled: u64,
    /// Total requests rejected with `400 Bad Request` for unsafe path bytes or leading `//`.
    #[get(type(copy))]
    pub(crate) rejected_unsafe: u64,
    /// Total RFC 8288 canonical `Link` headers injected on responses or redirects.
    #[get(type(copy))]
    pub(crate) canonical_link_injected: u64,
    /// Total `X-Canonical-Path` headers injected on responses or redirects.
    #[get(type(copy))]
    pub(crate) canonical_header_injected: u64,
}

/// Thread-safe cloneable handle to a compiled trailing-slash normalization engine.
#[derive(Clone)]
pub struct TrailingSlashEngine {
    /// Shared immutable compiled policy tables, frozen `400` wire frames, and striped telemetry.
    pub(crate) inner: Arc<TrailingSlashEngineInner>,
}

/// Process-wide lifecycle controller and [`Context`] inspection namespace for `hyperlane-plugin-trailing-slash`.
pub struct TrailingSlashPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-138`.
#[request_middleware(-138)]
pub struct TrailingSlashRequestHook {
    /// Deferred HTTP/1.1 redirect or `400 Bad Request` wire frame to flush asynchronously.
    pub(crate) pending_wire: Option<Arc<[u8]>>,
}

/// Opt-in response middleware [`ServerHook`] registered at priority `-28`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-28)]
pub struct TrailingSlashResponseHook;

/// Lightweight matched decision slot stored inside [`Context`] with zero allocation on common bypass/root paths.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TrailingSlashContextSlot {
    /// Index into `TrailingSlashEngineInner::policies` (`0` = default, `1..` = overrides).
    pub(crate) policy_idx: usize,
    /// Whether this match came from a path override rule.
    pub(crate) matched_override: bool,
    /// Evaluation outcome for this request.
    pub(crate) outcome: TrailingSlashOutcome,
    /// Optional redirect status code when `outcome == Redirected`.
    pub(crate) redirect_status: Option<u16>,
    /// Optional owned canonical path (`None` means root `"/"` or empty for unsafe rejections).
    pub(crate) canonical_path: Option<Box<str>>,
    /// Optional owned redirect `Location` string when redirected.
    pub(crate) redirect_location: Option<Box<str>>,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct TrailingSlashTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) requests_evaluated: AtomicU64,
    /// Total canonical pass-through requests.
    pub(crate) passed_canonical: AtomicU64,
    /// Total redirects emitted.
    pub(crate) redirected_total: AtomicU64,
    /// Total `Strip` redirects emitted.
    pub(crate) redirected_strip: AtomicU64,
    /// Total `Append` redirects emitted.
    pub(crate) redirected_append: AtomicU64,
    /// Total requests skipped due to file extension.
    pub(crate) skipped_extension: AtomicU64,
    /// Total requests skipped due to unenforced HTTP method.
    pub(crate) skipped_method: AtomicU64,
    /// Total requests skipped due to `Disabled` policy.
    pub(crate) skipped_disabled: AtomicU64,
    /// Total unsafe path rejections (`400`).
    pub(crate) rejected_unsafe: AtomicU64,
    /// Total canonical `Link` headers injected.
    pub(crate) canonical_link_injected: AtomicU64,
    /// Total `X-Canonical-Path` headers injected.
    pub(crate) canonical_header_injected: AtomicU64,
}

/// Precompiled immutable policy holding static bypass/root `Context` attribute slots.
pub(crate) struct CompiledPolicy {
    /// Trailing-slash mode.
    pub(crate) mode: TrailingSlashMode,
    /// HTTP redirect status.
    pub(crate) status: TrailingSlashRedirectStatus,
    /// Bitmask of enforced HTTP methods.
    pub(crate) enforced_methods: u16,
    /// Whether file-extension paths are skipped.
    pub(crate) skip_file_extensions: bool,
    /// Whether incoming query strings are preserved on redirects.
    pub(crate) preserve_query: bool,
    /// Whether leading `//` paths are rejected with `400` rather than collapsed.
    pub(crate) block_open_redirect: bool,
    /// Whether RFC 8288 canonical `Link` headers are emitted.
    pub(crate) emit_canonical_link: bool,
    /// Whether `X-Canonical-Path` headers are emitted.
    pub(crate) emit_canonical_header: bool,
    /// Whether either response hint header is active.
    pub(crate) has_response_headers: bool,
    /// Optional validated `Cache-Control` header value for redirect responses.
    pub(crate) cache_control: Option<Box<str>>,
    /// Pre-allocated `Context` attribute slot for canonical pass-through requests (zero per-request allocation).
    pub(crate) pass_slot_attr: ArcAnySendSync,
    /// Pre-allocated `Context` attribute slot for file-extension skip requests (zero per-request allocation).
    pub(crate) skipped_ext_slot_attr: ArcAnySendSync,
    /// Pre-allocated `Context` attribute slot for `SkippedDisabled` outcomes.
    pub(crate) disabled_slot_attr: ArcAnySendSync,
    /// Pre-allocated `Context` attribute slot for `SkippedMethod` outcomes.
    pub(crate) skipped_method_slot_attr: ArcAnySendSync,
    /// Pre-allocated `Context` attribute slot for `RejectedUnsafePath` outcomes.
    pub(crate) unsafe_slot_attr: ArcAnySendSync,
}

/// Precompiled segment-bounded prefix override ordered longest-prefix first.
pub(crate) struct CompiledPrefixRule {
    /// Normalized prefix string without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Index into `TrailingSlashEngineInner::policies`.
    pub(crate) policy_idx: usize,
}

/// Shared immutable compiled state backing [`TrailingSlashEngine`].
pub(crate) struct TrailingSlashEngineInner {
    /// Compiled policies (`policies[0]` is default; `policies[1..]` are path overrides).
    pub(crate) policies: Box<[CompiledPolicy]>,
    /// `O(1)` exact-path lookup mapping normalized path -> policy index.
    pub(crate) exact_map: HashMapXxHash3_64<Box<str>, usize>,
    /// 256-bit first-segment byte prefilter mask for `exact_map`.
    pub(crate) exact_first_mask: [u64; 4],
    /// Whether root `"/"` is registered in `exact_map`.
    pub(crate) exact_has_root: bool,
    /// Minimum normalized length across non-root exact rules.
    pub(crate) exact_min_len: usize,
    /// Maximum normalized length across non-root exact rules.
    pub(crate) exact_max_len: usize,
    /// Segment-bounded prefix rules sorted longest-prefix first.
    pub(crate) prefix_rules: Box<[CompiledPrefixRule]>,
    /// 256-bit first-segment byte prefilter mask for `prefix_rules`.
    pub(crate) prefix_first_mask: [u64; 4],
    /// Whether root `"/"` is registered in `prefix_rules`.
    pub(crate) prefix_has_root: bool,
    /// Minimum normalized length across non-root prefix rules.
    pub(crate) prefix_min_len: usize,
    /// Fast flag skipping exact-map lookup when no exact rules exist.
    pub(crate) has_exact: bool,
    /// Fast flag skipping prefix scan when no prefix rules exist.
    pub(crate) has_prefixes: bool,
    /// Fast flag skipping response header attribute lookup when no policy emits `Link` or `X-Canonical-Path`.
    pub(crate) has_any_response_headers: bool,
    /// Optional validated canonical origin prefix (no trailing slash).
    pub(crate) canonical_origin: Option<Box<str>>,
    /// Whether existing `Link` or `X-Canonical-Path` response headers skip overwriting.
    pub(crate) skip_if_present: bool,
    /// Frozen HTTP/1.1 `400 Bad Request` full wire frame for unsafe paths.
    pub(crate) wire_400_full: Arc<[u8]>,
    /// Frozen HTTP/1.1 `400 Bad Request` header-only wire frame for `HEAD`.
    pub(crate) wire_400_head: Arc<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[TrailingSlashTelemetryStripe; TELEMETRY_STRIPES]>,
}
