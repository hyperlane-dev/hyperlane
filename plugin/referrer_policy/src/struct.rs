use super::*;

/// Path-scoped override customizing or skipping the emitted `Referrer-Policy` response header.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ReferrerPolicyPathRule {
    /// Normalized exact path or segment-bounded prefix (must start with `/`).
    pub(crate) pattern: String,
    /// Whether `pattern` matches exact paths or segment-bounded prefixes.
    #[get(type(copy))]
    pub(crate) match_kind: ReferrerPolicyPathMatch,
    /// Ordered W3C directive fallback chain applied when `skip` is `false`.
    pub(crate) directives: Vec<ReferrerPolicyDirective>,
    /// When `true`, suppresses emitting `Referrer-Policy` on matching paths.
    #[get(type(copy))]
    pub(crate) skip: bool,
}

/// Path- and method-scoped selector limiting where the inbound `Referer` origin guard applies.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ReferrerGuardPathRule {
    /// Normalized exact path or segment-bounded prefix (must start with `/`).
    pub(crate) pattern: String,
    /// Whether `pattern` matches exact paths or segment-bounded prefixes.
    #[get(type(copy))]
    pub(crate) match_kind: ReferrerPolicyPathMatch,
    /// HTTP method bitmask guarded on this path (`METHOD_BIT_*`).
    #[get(type(copy))]
    pub(crate) methods: u16,
}

/// Per-request Referrer Policy state stored in [`Context`] under [`REFERRER_POLICY_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct ReferrerPolicyContext {
    /// Normalized inbound `Referer` origin (`scheme://host[:port]`), if a valid `Referer` was present.
    pub(crate) inbound_referer_origin: Option<String>,
    /// Precompiled per-request `Referrer-Policy` header override set via [`ReferrerPolicyPlugin::override_referrer_policy`].
    pub(crate) override_header: Option<Arc<str>>,
    /// Inbound `Referer` guard evaluation decision recorded for this request.
    #[get(type(copy))]
    pub(crate) guard_decision: ReferrerGuardDecision,
}

/// Declarative configuration compiled into an immutable zero-allocation [`ReferrerPolicyEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ReferrerPolicyConfig {
    /// Default ordered W3C Referrer Policy directive fallback chain.
    pub(crate) directives: Vec<ReferrerPolicyDirective>,
    /// Ordered path-scoped directive overrides or skip rules.
    pub(crate) path_rules: Vec<ReferrerPolicyPathRule>,
    /// When `true`, leaves an already-present `Referrer-Policy` response header untouched.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
    /// When `true`, emits `Referrer-Policy` only on HTML/XHTML responses or `3xx` redirects.
    #[get(type(copy))]
    pub(crate) only_on_html_or_redirect: bool,
    /// Optional inbound `Referer` origin/hotlink guard enforcement mode.
    #[get(type(copy))]
    pub(crate) guard_mode: ReferrerGuardMode,
    /// Normalized origin allowlist (`scheme://host[:port]`) accepted by the inbound `Referer` guard.
    pub(crate) allowed_origins: Vec<String>,
    /// When `true`, allows requests that omit the `Referer` header.
    #[get(type(copy))]
    pub(crate) allow_missing_referer: bool,
    /// When `true`, automatically allows `Referer` origins whose host[:port] matches the request `Host`.
    #[get(type(copy))]
    pub(crate) allow_same_host: bool,
    /// Optional path/method rules restricting which requests are guarded (empty guards all requests).
    pub(crate) guard_paths: Vec<ReferrerGuardPathRule>,
    /// HTTP status code emitted when [`ReferrerGuardMode::Enforce`] blocks a request (default `403`).
    #[get(type(copy))]
    pub(crate) reject_status: usize,
    /// `Content-Type` header emitted on guard rejection responses.
    pub(crate) reject_content_type: String,
    /// Plain-text body emitted on guard rejection responses.
    pub(crate) reject_body: String,
}

/// Point-in-time aggregated telemetry snapshot reported by [`ReferrerPolicyEngine::metrics`] and [`ReferrerPolicyPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ReferrerPolicyMetricsSnapshot {
    /// Total requests observed by the Referrer Policy middleware.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total responses where `Referrer-Policy` was written.
    #[get(type(copy))]
    pub(crate) headers_written: u64,
    /// Total responses skipped because `Referrer-Policy` was already present.
    #[get(type(copy))]
    pub(crate) skipped_existing: u64,
    /// Total responses skipped due to `only_on_html_or_redirect`.
    #[get(type(copy))]
    pub(crate) skipped_content_type: u64,
    /// Total responses skipped by a `skip = true` path rule.
    #[get(type(copy))]
    pub(crate) skipped_path_rule: u64,
    /// Total responses using a dynamic per-request `Context` override.
    #[get(type(copy))]
    pub(crate) override_applied: u64,
    /// Total requests with a valid parsed inbound `Referer` origin.
    #[get(type(copy))]
    pub(crate) referer_parsed: u64,
    /// Total requests where the inbound `Referer` header was absent.
    #[get(type(copy))]
    pub(crate) referer_missing: u64,
    /// Total requests where the inbound `Referer` header was malformed or non-HTTP(S).
    #[get(type(copy))]
    pub(crate) referer_invalid: u64,
    /// Total requests allowed by the inbound `Referer` guard.
    #[get(type(copy))]
    pub(crate) guard_allowed: u64,
    /// Total requests rejected under [`ReferrerGuardMode::Enforce`].
    #[get(type(copy))]
    pub(crate) guard_blocked_enforced: u64,
    /// Total guard violations observed under [`ReferrerGuardMode::ReportOnly`].
    #[get(type(copy))]
    pub(crate) guard_blocked_report_only: u64,
    /// Total requests served via the zero-parse/zero-alloc fast path.
    #[get(type(copy))]
    pub(crate) fast_path_hits: u64,
}

/// Thread-safe cloneable handle to a compiled zero-allocation W3C Referrer Policy engine.
#[derive(Clone)]
pub struct ReferrerPolicyEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<ReferrerPolicyEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-referrer-policy`.
pub struct ReferrerPolicyPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-132`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-132)]
pub struct ReferrerPolicyRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-34`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-34)]
pub struct ReferrerPolicyResponseHook;

/// Zero-sized context marker indicating that `try_handle_sync` staged a guard rejection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ReferrerGuardRejectMarker;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct ReferrerPolicyTelemetryStripe {
    /// Total requests counter.
    pub(crate) total_requests: AtomicU64,
    /// Written `Referrer-Policy` response headers counter.
    pub(crate) headers_written: AtomicU64,
    /// Skipped existing response headers counter.
    pub(crate) skipped_existing: AtomicU64,
    /// Skipped non-HTML/non-redirect responses counter.
    pub(crate) skipped_content_type: AtomicU64,
    /// Skipped by path rule counter.
    pub(crate) skipped_path_rule: AtomicU64,
    /// Applied dynamic override counter.
    pub(crate) override_applied: AtomicU64,
    /// Parsed inbound `Referer` origins counter.
    pub(crate) referer_parsed: AtomicU64,
    /// Absent inbound `Referer` headers counter.
    pub(crate) referer_missing: AtomicU64,
    /// Invalid inbound `Referer` headers counter.
    pub(crate) referer_invalid: AtomicU64,
    /// Guard-allowed requests counter.
    pub(crate) guard_allowed: AtomicU64,
    /// Guard-enforced rejections counter.
    pub(crate) guard_blocked_enforced: AtomicU64,
    /// Guard report-only violations counter.
    pub(crate) guard_blocked_report_only: AtomicU64,
    /// Fast-path hits counter.
    pub(crate) fast_path_hits: AtomicU64,
}

/// Precompiled exact-path directive action (`None` skips header emission).
pub(crate) struct CompiledExactPolicyRule {
    /// Normalized exact path without trailing slash (except `"/"`).
    pub(crate) path: Box<str>,
    /// Frozen compiled `Referrer-Policy` header value, or `None` to skip emission.
    pub(crate) header: Option<Arc<str>>,
}

/// Precompiled directive action for a path rule (`None` skips header emission).
#[derive(Clone)]
pub(crate) struct CompiledPolicyPrefixRule {
    /// Normalized prefix without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Frozen compiled `Referrer-Policy` header value, or `None` to skip emission.
    pub(crate) header: Option<Arc<str>>,
}

/// Precompiled segment-bounded prefix selector for the inbound `Referer` guard.
pub(crate) struct CompiledGuardPrefixRule {
    /// Normalized prefix without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Merged HTTP method bitmask guarded under this prefix.
    pub(crate) methods: u16,
}

/// Shared immutable compiled state backing [`ReferrerPolicyEngine`].
pub(crate) struct ReferrerPolicyEngineInner {
    /// Frozen default compiled `Referrer-Policy` header value.
    pub(crate) default_header: Arc<str>,
    /// Linear exact-path policy override table used when rule count `<= SMALL_TABLE_LIMIT`.
    pub(crate) exact_policy_small: Box<[CompiledExactPolicyRule]>,
    /// `O(1)` exact-path policy override table (`None` skips header emission) for large tables.
    pub(crate) exact_policy_rules: HashMap<Box<str>, Option<Arc<str>>>,
    /// 64-bit length bitmask of compiled exact-path policy rules (`len <= 63`).
    pub(crate) exact_policy_len_mask: u64,
    /// Whether any exact-path policy rule exceeds `MAX_LEN_BITMASK` bytes.
    pub(crate) exact_policy_has_long: bool,
    /// Segment-bounded prefix policy overrides ordered longest-prefix first.
    pub(crate) prefix_policy_rules: Box<[CompiledPolicyPrefixRule]>,
    /// 256-bit second-byte prefilter mask across non-root prefix policy rules.
    pub(crate) prefix_policy_second_mask: [u64; 4],
    /// Whether a `"/"` catch-all prefix policy rule is present.
    pub(crate) prefix_policy_has_root: bool,
    /// Fast flag skipping path lookup when no policy overrides exist.
    pub(crate) has_policy_rules: bool,
    /// Whether existing response `Referrer-Policy` headers are preserved.
    pub(crate) skip_if_present: bool,
    /// Whether `Referrer-Policy` is restricted to HTML/XHTML responses or `3xx` redirects.
    pub(crate) only_on_html_or_redirect: bool,
    /// Inbound `Referer` guard enforcement mode.
    pub(crate) guard_mode: ReferrerGuardMode,
    /// Linear allowed inbound `Referer` origins table used when count `<= SMALL_TABLE_LIMIT`.
    pub(crate) allowed_origins_small: Box<[Box<str>]>,
    /// Pre-normalized allowed inbound `Referer` origins (`scheme://host[:port]`) for large sets.
    pub(crate) allowed_origins: HashSet<Box<str>>,
    /// Whether requests missing `Referer` are permitted when the guard is active.
    pub(crate) allow_missing_referer: bool,
    /// Whether same-host `Referer` origins are automatically allowed.
    pub(crate) allow_same_host: bool,
    /// Linear exact-path guard scope table used when rule count `<= SMALL_TABLE_LIMIT`.
    pub(crate) exact_guard_small: Box<[(Box<str>, u16)]>,
    /// `O(1)` exact-path guard scope table (`path -> method_bitmask`) for large tables.
    pub(crate) exact_guard_paths: HashMap<Box<str>, u16>,
    /// 64-bit length bitmask of compiled exact-path guard rules (`len <= 63`).
    pub(crate) exact_guard_len_mask: u64,
    /// Whether any exact-path guard rule exceeds `MAX_LEN_BITMASK` bytes.
    pub(crate) exact_guard_has_long: bool,
    /// Segment-bounded prefix guard scope rules ordered longest-prefix first.
    pub(crate) prefix_guard_paths: Box<[CompiledGuardPrefixRule]>,
    /// 256-bit second-byte prefilter mask across non-root prefix guard rules.
    pub(crate) prefix_guard_second_mask: [u64; 4],
    /// Whether a `"/"` catch-all prefix guard rule is present.
    pub(crate) prefix_guard_has_root: bool,
    /// Whether guard evaluation is scoped to `guard_paths` (false guards all paths).
    pub(crate) has_guard_path_scope: bool,
    /// Rejection HTTP status code (`400..=599`).
    pub(crate) reject_status: usize,
    /// Frozen rejection `Content-Type` header value.
    pub(crate) reject_content_type: Box<str>,
    /// Frozen rejection body bytes for HTTP/2 and HTTP/3 fallback responses.
    pub(crate) reject_body: Box<[u8]>,
    /// Pre-baked frozen HTTP/1.1 rejection response bytes for zero-alloc enforcement.
    pub(crate) prebuilt_reject_wire: Box<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[ReferrerPolicyTelemetryStripe; TELEMETRY_STRIPES]>,
}
