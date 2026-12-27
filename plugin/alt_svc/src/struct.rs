use super::*;

/// Single RFC 7838 alternative service entry (`protocol-id="authority"[; ma=N][; persist=1]`).
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct AltSvcEntry {
    /// ALPN protocol identifier token (e.g. `"h3"`, `"h3-29"`, `"h2"`).
    pub(crate) protocol_id: String,
    /// Alternative authority in `[host]:port` syntax (e.g. `":443"`, `"edge.example.com:8443"`).
    pub(crate) authority: String,
    /// Optional freshness lifetime (`ma=<seconds>`); omitted emits RFC 7838 default lifetime.
    #[get(type(copy))]
    pub(crate) max_age: Option<u64>,
    /// When `true`, appends `; persist=1` per RFC 7838 §3.1.
    #[get(type(copy))]
    pub(crate) persist: bool,
}

/// Path-scoped override customizing, clearing, or disabling the emitted `Alt-Svc` header.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct AltSvcPathRule {
    /// Normalized exact path or segment-bounded prefix (must start with `/`).
    pub(crate) pattern: String,
    /// Whether `pattern` matches exact paths or segment-bounded prefixes.
    #[get(type(copy))]
    pub(crate) match_kind: AltSvcPathMatch,
    /// Directive applied to matching paths (`Services`, `Clear`, or `Disabled`).
    pub(crate) directive: AltSvcDirective,
}

/// Per-request Alternative Services state stored in [`Context`] under [`ALT_SVC_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct AltSvcContext {
    /// Normalized lowercase inbound `Alt-Used` authority (`host[:port]`), if present and valid.
    pub(crate) alt_used: Option<String>,
    /// Whether the incoming request was served over HTTP/3.
    #[get(type(copy))]
    pub(crate) is_h3_request: bool,
    /// Precompiled per-request `Alt-Svc` header override set via [`AltSvcPlugin::override_alt_svc`].
    pub(crate) override_header: Option<Arc<str>>,
    /// When `true`, suppresses emitting `Alt-Svc` for this request.
    #[get(type(copy))]
    pub(crate) suppress_response: bool,
    /// Inbound `Alt-Used` guard evaluation decision recorded for this request.
    #[get(type(copy))]
    pub(crate) guard_decision: AltUsedDecision,
}

/// Declarative configuration compiled into an immutable zero-allocation [`AltSvcEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct AltSvcConfig {
    /// Default RFC 7838 `Alt-Svc` directive advertised on eligible responses.
    pub(crate) directive: AltSvcDirective,
    /// Ordered path-scoped directive overrides (`Services`, `Clear`, or `Disabled`).
    pub(crate) path_rules: Vec<AltSvcPathRule>,
    /// When `true`, leaves an already-present `Alt-Svc` response header untouched.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
    /// When `true`, skips emitting `Alt-Svc` when the request is already served over HTTP/3.
    #[get(type(copy))]
    pub(crate) skip_on_h3: bool,
    /// When `true`, emits `Alt-Svc` only on HTTPS/TLS/HTTP/3 requests (or `X-Forwarded-Proto: https`).
    #[get(type(copy))]
    pub(crate) only_on_tls: bool,
    /// When `true`, emits `Alt-Svc` only on `2xx`/`3xx` responses (`200..=399`).
    #[get(type(copy))]
    pub(crate) only_on_success: bool,
    /// Optional inbound `Alt-Used` authority allowlist guard enforcement mode.
    #[get(type(copy))]
    pub(crate) alt_used_guard_mode: AltUsedGuardMode,
    /// Normalized `host[:port]` authorities accepted by the inbound `Alt-Used` guard.
    pub(crate) allowed_alt_used_hosts: Vec<String>,
    /// When `true`, allows requests omitting the `Alt-Used` header when the guard is active.
    #[get(type(copy))]
    pub(crate) allow_missing_alt_used: bool,
    /// When `true`, allows `Alt-Used` authorities matching the request `Host` header.
    #[get(type(copy))]
    pub(crate) allow_same_host_alt_used: bool,
    /// HTTP status code emitted when [`AltUsedGuardMode::Enforce`] blocks a request (default `421`).
    #[get(type(copy))]
    pub(crate) reject_status: usize,
    /// `Content-Type` header emitted on guard rejection responses.
    pub(crate) reject_content_type: String,
    /// Plain-text body emitted on guard rejection responses.
    pub(crate) reject_body: String,
}

/// Point-in-time aggregated telemetry snapshot reported by [`AltSvcEngine::metrics`] and [`AltSvcPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct AltSvcMetricsSnapshot {
    /// Total requests observed by the `Alt-Svc` middleware.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total responses where `Alt-Svc` was written.
    #[get(type(copy))]
    pub(crate) headers_written: u64,
    /// Total responses where `Alt-Svc: clear` was written.
    #[get(type(copy))]
    pub(crate) clear_headers_written: u64,
    /// Total responses skipped because the resolved directive was [`AltSvcDirective::Disabled`].
    #[get(type(copy))]
    pub(crate) skipped_disabled: u64,
    /// Total responses skipped because `Alt-Svc` was already present.
    #[get(type(copy))]
    pub(crate) skipped_existing: u64,
    /// Total responses skipped because the request arrived over HTTP/3 (`skip_on_h3`).
    #[get(type(copy))]
    pub(crate) skipped_h3: u64,
    /// Total responses skipped because the request was not TLS/HTTPS (`only_on_tls`).
    #[get(type(copy))]
    pub(crate) skipped_non_tls: u64,
    /// Total responses skipped due to status code filtering (`only_on_success`).
    #[get(type(copy))]
    pub(crate) skipped_status: u64,
    /// Total responses skipped by a `Disabled` path rule or dynamic suppression.
    #[get(type(copy))]
    pub(crate) skipped_path_rule: u64,
    /// Total responses using a dynamic per-request `Context` override.
    #[get(type(copy))]
    pub(crate) override_applied: u64,
    /// Total requests with a valid parsed inbound `Alt-Used` authority.
    #[get(type(copy))]
    pub(crate) alt_used_parsed: u64,
    /// Total requests where the inbound `Alt-Used` header was absent.
    #[get(type(copy))]
    pub(crate) alt_used_missing: u64,
    /// Total requests where the inbound `Alt-Used` header was malformed.
    #[get(type(copy))]
    pub(crate) alt_used_invalid: u64,
    /// Total requests allowed by the inbound `Alt-Used` guard.
    #[get(type(copy))]
    pub(crate) guard_allowed: u64,
    /// Total requests rejected under [`AltUsedGuardMode::Enforce`].
    #[get(type(copy))]
    pub(crate) guard_blocked_enforced: u64,
    /// Total guard violations observed under [`AltUsedGuardMode::ReportOnly`].
    #[get(type(copy))]
    pub(crate) guard_blocked_report_only: u64,
    /// Total requests served via the zero-parse/zero-alloc fast path.
    #[get(type(copy))]
    pub(crate) fast_path_hits: u64,
}

/// Thread-safe cloneable handle to a compiled zero-allocation RFC 7838 `Alt-Svc` engine.
#[derive(Clone)]
pub struct AltSvcEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<AltSvcEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-alt-svc`.
pub struct AltSvcPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-135`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-135)]
pub struct AltSvcRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-31`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-31)]
pub struct AltSvcResponseHook;

/// Keep-alive reusable context slot indicating that `try_handle_sync` staged an `Alt-Used` guard rejection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct AltUsedRejectSlot {
    /// `true` when `try_handle_sync` staged a guard rejection pending async wire transmission.
    pub(crate) rejected: bool,
}

/// 256-bit prefilter metadata accelerating exact-path rule lookup.
pub(crate) struct AltSvcExactFilter {
    /// 256-bit 2-byte mixed prefilter mask across non-root exact paths.
    pub(crate) mask: [u64; 4],
    /// Minimum normalized length across non-root exact paths.
    pub(crate) min_len: usize,
    /// Maximum normalized length across non-root exact paths.
    pub(crate) max_len: usize,
    /// Whether root `"/"` is present.
    pub(crate) has_root: bool,
}

/// 256-bit prefilter metadata accelerating segment-bounded prefix rule lookup.
pub(crate) struct AltSvcPrefixFilter {
    /// 256-bit 2-byte mixed prefilter mask across non-root prefixes.
    pub(crate) mask: [u64; 4],
    /// Minimum normalized length across non-root prefixes.
    pub(crate) min_len: usize,
    /// Whether catch-all root `"/"` is present.
    pub(crate) has_root: bool,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct AltSvcTelemetryStripe {
    /// Total requests counter.
    pub(crate) total_requests: AtomicU64,
    /// Written `Alt-Svc` response headers counter.
    pub(crate) headers_written: AtomicU64,
    /// Written `Alt-Svc: clear` response headers counter.
    pub(crate) clear_headers_written: AtomicU64,
    /// Skipped disabled directive counter.
    pub(crate) skipped_disabled: AtomicU64,
    /// Skipped existing `Alt-Svc` response headers counter.
    pub(crate) skipped_existing: AtomicU64,
    /// Skipped HTTP/3 responses counter.
    pub(crate) skipped_h3: AtomicU64,
    /// Skipped non-TLS responses counter.
    pub(crate) skipped_non_tls: AtomicU64,
    /// Skipped status-filtered responses counter.
    pub(crate) skipped_status: AtomicU64,
    /// Skipped path-rule or dynamic suppression counter.
    pub(crate) skipped_path_rule: AtomicU64,
    /// Applied dynamic override counter.
    pub(crate) override_applied: AtomicU64,
    /// Parsed inbound `Alt-Used` authorities counter.
    pub(crate) alt_used_parsed: AtomicU64,
    /// Absent inbound `Alt-Used` headers counter.
    pub(crate) alt_used_missing: AtomicU64,
    /// Malformed inbound `Alt-Used` headers counter.
    pub(crate) alt_used_invalid: AtomicU64,
    /// Guard-allowed requests counter.
    pub(crate) guard_allowed: AtomicU64,
    /// Guard-enforced rejections counter.
    pub(crate) guard_blocked_enforced: AtomicU64,
    /// Guard report-only violations counter.
    pub(crate) guard_blocked_report_only: AtomicU64,
    /// Fast-path hits counter.
    pub(crate) fast_path_hits: AtomicU64,
}

/// Precompiled segment-bounded prefix directive rule (`None` disables header emission).
#[derive(Clone)]
pub(crate) struct CompiledAltSvcPrefixRule {
    /// Normalized prefix without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Frozen compiled `Alt-Svc` header value, or `None` when disabled.
    pub(crate) header: Option<Arc<str>>,
}

/// Shared immutable compiled state backing [`AltSvcEngine`].
pub(crate) struct AltSvcEngineInner {
    /// Frozen default compiled `Alt-Svc` header value, or `None` when disabled.
    pub(crate) default_header: Option<Arc<str>>,
    /// Linear small-table exact-path directive overrides (`<= EXACT_LINEAR_THRESHOLD`).
    pub(crate) exact_path_small: Box<[ExactPathEntry]>,
    /// `O(1)` exact-path directive override table when count `> EXACT_LINEAR_THRESHOLD`.
    pub(crate) exact_path_map: Option<HashMapXxHash3_64<Box<str>, Option<Arc<str>>>>,
    /// Total compiled exact-path rule count.
    pub(crate) exact_path_count: usize,
    /// 256-bit prefilter metadata for exact-path overrides.
    pub(crate) exact_filter: AltSvcExactFilter,
    /// Segment-bounded prefix directive overrides ordered longest-prefix first.
    pub(crate) prefix_path_rules: Box<[CompiledAltSvcPrefixRule]>,
    /// 256-bit prefilter metadata for prefix overrides.
    pub(crate) prefix_filter: AltSvcPrefixFilter,
    /// Fast flag skipping path lookup when no path rules exist.
    pub(crate) has_path_rules: bool,
    /// Whether existing response `Alt-Svc` headers are preserved.
    pub(crate) skip_if_present: bool,
    /// Whether `Alt-Svc` emission is skipped for HTTP/3 requests.
    pub(crate) skip_on_h3: bool,
    /// Whether `Alt-Svc` emission is restricted to TLS/HTTPS requests.
    pub(crate) only_on_tls: bool,
    /// Whether `Alt-Svc` emission is restricted to `2xx`/`3xx` responses.
    pub(crate) only_on_success: bool,
    /// Inbound `Alt-Used` guard enforcement mode.
    pub(crate) alt_used_guard_mode: AltUsedGuardMode,
    /// Linear small-set of pre-normalized lowercase allowed `Alt-Used` authorities (`<= ALLOWED_HOST_LINEAR_THRESHOLD`).
    pub(crate) allowed_alt_used_small: Box<[Box<str>]>,
    /// `XxHash3_64` set of pre-normalized lowercase allowed `Alt-Used` authorities (`> ALLOWED_HOST_LINEAR_THRESHOLD`).
    pub(crate) allowed_alt_used_set: Option<HashSetXxHash3_64<Box<str>>>,
    /// Total compiled allowed `Alt-Used` host count.
    pub(crate) allowed_alt_used_count: usize,
    /// Whether requests omitting `Alt-Used` are allowed when the guard is active.
    pub(crate) allow_missing_alt_used: bool,
    /// Whether `Alt-Used` matching the request `Host` header is automatically allowed.
    pub(crate) allow_same_host_alt_used: bool,
    /// Rejection HTTP status code (`400..=599`).
    pub(crate) reject_status: usize,
    /// Frozen rejection `Content-Type` header value.
    pub(crate) reject_content_type: Box<str>,
    /// Frozen rejection body bytes for HTTP/2 and HTTP/3 fallback responses.
    pub(crate) reject_body: Box<[u8]>,
    /// Pre-baked frozen HTTP/1.1 rejection response bytes for zero-alloc enforcement.
    pub(crate) prebuilt_reject_wire: Box<[u8]>,
    /// Byte length of the pre-baked HTTP/1.1 rejection head (for `HEAD` requests).
    pub(crate) prebuilt_reject_head_len: usize,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[AltSvcTelemetryStripe; TELEMETRY_STRIPES]>,
}
