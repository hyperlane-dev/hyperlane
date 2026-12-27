use super::*;

/// Parsed W3C Fetch Metadata headers extracted from an incoming [`Request`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, Hash, PartialEq)]
pub struct FetchMetadataHeaders {
    /// Parsed `Sec-Fetch-Site` header value, if present.
    #[get(type(copy))]
    pub(crate) site: Option<FetchSite>,
    /// Parsed `Sec-Fetch-Mode` header value, if present.
    #[get(type(copy))]
    pub(crate) mode: Option<FetchMode>,
    /// Parsed `Sec-Fetch-Dest` header value, if present.
    #[get(type(copy))]
    pub(crate) dest: Option<FetchDest>,
    /// Whether `Sec-Fetch-User` was present with structured boolean value `?1`.
    #[get(type(copy))]
    pub(crate) user_activated: bool,
}

/// Path-scoped exemption rule bypassing Fetch Metadata isolation for public endpoints, webhooks, or OAuth callbacks.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct FetchMetadataPathRule {
    /// Normalized exact path or segment-bounded prefix (must start with `/`).
    pub(crate) pattern: String,
    /// Whether `pattern` matches exact paths or segment-bounded prefixes.
    #[get(type(copy))]
    pub(crate) match_kind: FetchMetadataPathMatch,
    /// HTTP method bitmask eligible for this exemption (`METHOD_BIT_*`).
    #[get(type(copy))]
    pub(crate) methods: u16,
}

/// Explicit cross-site allow rule permitting specific `(methods, mode, dest, require_user)` combinations.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct FetchMetadataAllowRule {
    /// HTTP method bitmask permitted by this rule (`METHOD_BIT_*`).
    #[get(type(copy))]
    pub(crate) methods: u16,
    /// Optional required `Sec-Fetch-Mode` value (`None` matches any mode).
    #[get(type(copy))]
    pub(crate) mode: Option<FetchMode>,
    /// Optional required `Sec-Fetch-Dest` value (`None` matches any destination).
    #[get(type(copy))]
    pub(crate) dest: Option<FetchDest>,
    /// When `true`, requires `Sec-Fetch-User: ?1`.
    #[get(type(copy))]
    pub(crate) require_user: bool,
}

/// Declarative configuration compiled into an immutable [`FetchMetadataEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct FetchMetadataConfig {
    /// Enforcement mode (`Enforce` or `ReportOnly`).
    #[get(type(copy))]
    pub(crate) mode: FetchMetadataMode,
    /// Base W3C Fetch Metadata policy preset.
    #[get(type(copy))]
    pub(crate) preset: FetchMetadataPreset,
    /// Whether `Sec-Fetch-Site: same-site` requests are allowed.
    #[get(type(copy))]
    pub(crate) allow_same_site: bool,
    /// Whether safe cross-site top-level navigations (`GET`/`HEAD`, `navigate`, non-`object`/`embed`/`iframe`/`frame`) are allowed.
    #[get(type(copy))]
    pub(crate) allow_top_level_navigation: bool,
    /// Whether requests omitting `Sec-Fetch-Site` (for example non-browser API clients) are allowed.
    #[get(type(copy))]
    pub(crate) allow_missing_headers: bool,
    /// Whether CORS preflight `OPTIONS` requests with `Origin` and `Access-Control-Request-Method` are allowed.
    #[get(type(copy))]
    pub(crate) allow_cors_preflight: bool,
    /// Whether [`FetchMetadataResponseHook`] injects/merges `Vary: Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site`.
    #[get(type(copy))]
    pub(crate) inject_vary: bool,
    /// Ordered exact and segment-bounded prefix path exemption rules.
    pub(crate) exempt_paths: Vec<FetchMetadataPathRule>,
    /// Custom cross-site allow rules evaluated before blocking a cross-site request.
    pub(crate) custom_allow_rules: Vec<FetchMetadataAllowRule>,
    /// HTTP status code emitted when `Enforce` mode blocks a request (default `403`).
    #[get(type(copy))]
    pub(crate) reject_status: usize,
    /// `Content-Type` header emitted on rejection responses.
    pub(crate) reject_content_type: String,
    /// Plain body payload emitted on rejection responses.
    pub(crate) reject_body: String,
}

/// Aggregated lock-free telemetry snapshot summed across all 32 cache-line-aligned stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct FetchMetadataMetricsSnapshot {
    /// Total requests evaluated by [`FetchMetadataEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests allowed via `Sec-Fetch-Site: same-origin`.
    #[get(type(copy))]
    pub(crate) allowed_same_origin: u64,
    /// Total requests allowed via `Sec-Fetch-Site: same-site`.
    #[get(type(copy))]
    pub(crate) allowed_same_site: u64,
    /// Total requests allowed via `Sec-Fetch-Site: none`.
    #[get(type(copy))]
    pub(crate) allowed_direct: u64,
    /// Total requests allowed via safe top-level cross-site navigation.
    #[get(type(copy))]
    pub(crate) allowed_navigation: u64,
    /// Total requests allowed via CORS preflight exemption.
    #[get(type(copy))]
    pub(crate) allowed_preflight: u64,
    /// Total requests allowed with absent `Sec-Fetch-Site` header.
    #[get(type(copy))]
    pub(crate) allowed_missing: u64,
    /// Total requests allowed via an exempt path rule.
    #[get(type(copy))]
    pub(crate) allowed_exempt: u64,
    /// Total requests allowed via a custom cross-site allow rule.
    #[get(type(copy))]
    pub(crate) allowed_custom: u64,
    /// Total requests blocked and terminated under [`FetchMetadataMode::Enforce`].
    #[get(type(copy))]
    pub(crate) blocked_enforced: u64,
    /// Total violations observed without blocking under [`FetchMetadataMode::ReportOnly`].
    #[get(type(copy))]
    pub(crate) blocked_report_only: u64,
    /// Total responses where `Vary` was injected or updated with Fetch Metadata headers.
    #[get(type(copy))]
    pub(crate) vary_injected: u64,
}

/// Thread-safe cloneable handle to a compiled W3C Fetch Metadata policy engine.
#[derive(Clone)]
pub struct FetchMetadataEngine {
    /// Shared immutable compiled policy state.
    pub(crate) inner: Arc<FetchMetadataEngineInner>,
}

/// Process-wide lifecycle and per-request [`Context`] helper namespace for `hyperlane-plugin-fetch-metadata`.
pub struct FetchMetadataPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-122`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-122)]
pub struct FetchMetadataRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-39`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-39)]
pub struct FetchMetadataResponseHook;

/// Reusable context marker noting that `try_handle_sync` staged a Fetch Metadata rejection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct FetchMetadataRejectPending {
    /// Whether a synchronous rejection is pending async flush.
    pub(crate) pending: bool,
}

/// Cache-line-aligned atomic telemetry stripe preventing cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct FetchMetadataTelemetryStripe {
    /// Allowed same-origin requests.
    pub(crate) allowed_same_origin: AtomicU64,
    /// Allowed same-site requests.
    pub(crate) allowed_same_site: AtomicU64,
    /// Allowed direct (`none`) requests.
    pub(crate) allowed_direct: AtomicU64,
    /// Allowed safe top-level navigation requests.
    pub(crate) allowed_navigation: AtomicU64,
    /// Allowed CORS preflight requests.
    pub(crate) allowed_preflight: AtomicU64,
    /// Allowed requests missing `Sec-Fetch-Site`.
    pub(crate) allowed_missing: AtomicU64,
    /// Allowed exempt-path requests.
    pub(crate) allowed_exempt: AtomicU64,
    /// Allowed custom-rule requests.
    pub(crate) allowed_custom: AtomicU64,
    /// Blocked requests under `Enforce` mode.
    pub(crate) blocked_enforced: AtomicU64,
    /// Violations observed under `ReportOnly` mode.
    pub(crate) blocked_report_only: AtomicU64,
    /// Responses where `Vary` was injected or merged.
    pub(crate) vary_injected: AtomicU64,
}

/// Precompiled segment-bounded prefix exemption entry sorted longest-prefix first.
pub(crate) struct CompiledPrefixExempt {
    /// Normalized prefix string without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Merged HTTP method bitmask for this prefix.
    pub(crate) methods: u16,
}

/// Precompiled custom cross-site allow rule for branch-minimal hot-path matching.
#[derive(Clone, Copy)]
pub(crate) struct CompiledAllowRule {
    /// HTTP method bitmask.
    pub(crate) methods: u16,
    /// Optional required `Sec-Fetch-Mode`.
    pub(crate) mode: Option<FetchMode>,
    /// Optional required `Sec-Fetch-Dest`.
    pub(crate) dest: Option<FetchDest>,
    /// Whether `Sec-Fetch-User: ?1` is required.
    pub(crate) require_user: bool,
}

/// Shared immutable compiled state backing [`FetchMetadataEngine`].
pub(crate) struct FetchMetadataEngineInner {
    /// Enforcement mode (`Enforce` or `ReportOnly`).
    pub(crate) mode: FetchMetadataMode,
    /// Active preset identifier.
    pub(crate) preset: FetchMetadataPreset,
    /// Whether `Sec-Fetch-Site: same-site` is permitted.
    pub(crate) allow_same_site: bool,
    /// Whether safe top-level cross-site navigations are permitted.
    pub(crate) allow_top_level_navigation: bool,
    /// Whether missing `Sec-Fetch-Site` headers are permitted.
    pub(crate) allow_missing_headers: bool,
    /// Whether CORS preflight `OPTIONS` requests are permitted.
    pub(crate) allow_cors_preflight: bool,
    /// Whether response `Vary` injection/merging is enabled.
    pub(crate) inject_vary: bool,
    /// Linear small-set exact-path exemptions (`<= EXACT_LINEAR_THRESHOLD`) avoiding hashing.
    pub(crate) exact_small: Box<[(Box<str>, u16)]>,
    /// `O(1)` exact-path exemption map (`normalized_path -> method_bitmask`).
    pub(crate) exact_exempt: HashMapXxHash3_64<Box<str>, u16>,
    /// 64-bit length mask over exact exempt path byte lengths.
    pub(crate) exact_len_mask: u64,
    /// Segment-bounded prefix exemptions ordered longest-prefix first.
    pub(crate) prefix_exempt: Box<[CompiledPrefixExempt]>,
    /// Union of all HTTP method bitflags eligible for any path exemption (`0` when no exemptions).
    pub(crate) exempt_methods_union: u16,
    /// 256-bit prefilter mask over byte 1 of exempt paths and prefixes.
    pub(crate) exempt_first_mask: [u64; 4],
    /// Whether root `"/"` is covered by an exact or prefix exemption.
    pub(crate) exempt_has_root: bool,
    /// Compiled custom cross-site allow rules.
    pub(crate) custom_allow_rules: Box<[CompiledAllowRule]>,
    /// Union of all HTTP method bitflags eligible for any custom allow rule.
    pub(crate) custom_allow_methods_union: u16,
    /// HTTP rejection status code (`400..=599`).
    pub(crate) reject_status: usize,
    /// Frozen rejection `Content-Type` header value.
    pub(crate) reject_content_type: Box<str>,
    /// Frozen rejection body bytes for HTTP/2 and HTTP/3 fallback responses.
    pub(crate) reject_body: Box<[u8]>,
    /// Prebuilt frozen HTTP/1.1 wire response bytes for zero-alloc `403 Forbidden` rejections.
    pub(crate) prebuilt_reject_wire: Box<[u8]>,
    /// Prebuilt frozen HTTP/1.1 `HEAD` rejection wire response bytes.
    pub(crate) prebuilt_reject_wire_head: Box<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[FetchMetadataTelemetryStripe; TELEMETRY_STRIPES]>,
}
