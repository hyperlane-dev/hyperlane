use super::*;

/// Segment-bounded path override rule customizing header and URI budgets for a URL prefix.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct HeaderSizeGuardPathRule {
    /// Segment-bounded URL path prefix starting with `/` (for example `"/api/auth"`).
    pub(crate) prefix: String,
    /// Whether guard inspection is active for matching paths (`false` bypasses cleanly).
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Optional per-rule audit-only toggle overriding the global `monitor_only` setting.
    #[get(type(copy))]
    pub(crate) monitor_only: Option<bool>,
    /// Optional per-rule maximum header count (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_header_count: Option<usize>,
    /// Optional per-rule maximum header name byte length (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_header_name_bytes: Option<usize>,
    /// Optional per-rule maximum header value byte length (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_header_value_bytes: Option<usize>,
    /// Optional per-rule maximum total header byte budget (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_total_header_bytes: Option<usize>,
    /// Optional per-rule maximum cumulative `Cookie` header byte budget (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_cookie_bytes: Option<usize>,
    /// Optional per-rule maximum URI byte length (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_uri_bytes: Option<usize>,
    /// Optional per-rule maximum query string byte length (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_query_bytes: Option<usize>,
    /// Optional per-rule control-character smuggling guard toggle.
    #[get(type(copy))]
    pub(crate) reject_control_chars: Option<bool>,
}

/// Declarative configuration compiled into an immutable zero-allocation [`HeaderSizeGuardEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct HeaderSizeGuardConfig {
    /// Enables header and URI budget enforcement when `true`.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Audits violations without rejecting requests when `true`.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Maximum individual request header fields permitted (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_header_count: usize,
    /// Maximum byte length of any single request header name (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_header_name_bytes: usize,
    /// Maximum byte length of any single non-exempt request header value (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_header_value_bytes: usize,
    /// Maximum cumulative request header bytes (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_total_header_bytes: usize,
    /// Maximum cumulative `Cookie` header bytes (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_cookie_bytes: usize,
    /// Maximum request URI byte length (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_uri_bytes: usize,
    /// Maximum request query string byte length (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_query_bytes: usize,
    /// Rejects `NUL`, bare `CR`/`LF`, C0, and `DEL` control bytes in headers and URI when `true`.
    #[get(type(copy))]
    pub(crate) reject_control_chars: bool,
    /// Case-insensitive header names exempt from `max_header_value_bytes` (still subject to total and CTL checks).
    pub(crate) exempt_headers: Vec<String>,
    /// Emits `X-Header-Budget-Used` and `X-Header-Guard-Action` response headers when `true`.
    #[get(type(copy))]
    pub(crate) emit_diagnostic_headers: bool,
    /// Segment-bounded path override rules resolved longest-prefix first.
    pub(crate) path_rules: Vec<HeaderSizeGuardPathRule>,
    /// Exact normalized request paths excluded from inspection.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded request path prefixes excluded from inspection.
    pub(crate) excluded_prefixes: Vec<String>,
}

/// Reusable per-request header budget evaluation summary stored in [`Context`] under [`ATTR_HEADER_BUDGET_SUMMARY`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct HeaderBudgetSummary {
    /// Total evaluated individual header field occurrences.
    #[get(type(copy))]
    pub(crate) header_count: usize,
    /// Total evaluated request header bytes (including HTTP/1.1 `: ` and `\r\n` framing overhead per field).
    #[get(type(copy))]
    pub(crate) total_header_bytes: usize,
    /// Cumulative `Cookie` header value bytes evaluated.
    #[get(type(copy))]
    pub(crate) cookie_bytes: usize,
    /// Evaluated request URI byte length (path + optional `?query`).
    #[get(type(copy))]
    pub(crate) uri_bytes: usize,
    /// Evaluated request query string byte length.
    #[get(type(copy))]
    pub(crate) query_bytes: usize,
    /// Guard enforcement action taken for this request.
    #[get(type(copy))]
    pub(crate) action: HeaderSizeGuardAction,
    /// Detected violation kind, if any.
    #[get(type(copy))]
    pub(crate) violation: Option<HeaderSizeGuardViolation>,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct HeaderSizeGuardMetricsSnapshot {
    /// Total requests inspected by [`HeaderSizeGuardEngine::process_request_sync`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests passing all budgets.
    #[get(type(copy))]
    pub(crate) allowed_total: u64,
    /// Total violating requests allowed through in `monitor_only` audit mode.
    #[get(type(copy))]
    pub(crate) monitored_total: u64,
    /// Total requests rejected with `431 Request Header Fields Too Large`.
    #[get(type(copy))]
    pub(crate) rejected_431_total: u64,
    /// Total requests rejected with `414 URI Too Long`.
    #[get(type(copy))]
    pub(crate) rejected_414_total: u64,
    /// Total requests rejected with `400 Bad Request` (control-character smuggling).
    #[get(type(copy))]
    pub(crate) rejected_400_total: u64,
    /// Total requests bypassed via disabled rule or path exclusion.
    #[get(type(copy))]
    pub(crate) bypassed_total: u64,
    /// Total responses where diagnostic budget headers were emitted.
    #[get(type(copy))]
    pub(crate) diagnostic_headers_emitted: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct HeaderSizeGuardTelemetryStripe {
    /// Total requests allowed.
    pub(crate) allowed_total: AtomicU64,
    /// Total requests monitored.
    pub(crate) monitored_total: AtomicU64,
    /// Total `431` rejections.
    pub(crate) rejected_431_total: AtomicU64,
    /// Total `414` rejections.
    pub(crate) rejected_414_total: AtomicU64,
    /// Total `400` rejections.
    pub(crate) rejected_400_total: AtomicU64,
    /// Total bypassed requests.
    pub(crate) bypassed_total: AtomicU64,
    /// Total responses with diagnostic headers emitted.
    pub(crate) diagnostic_headers_emitted: AtomicU64,
}

/// Staged synchronous rejection marker carried from `try_handle_sync` to `handle`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HeaderSizeGuardRejectPending {
    /// Whether a synchronous rejection is pending async wire flush.
    pub(crate) pending: bool,
    /// Detected violation selecting `431`, `414`, or `400` wire framing.
    pub(crate) violation: HeaderSizeGuardViolation,
}

/// Precompiled budget policy bundle shared by the default configuration and each segment-bounded path rule.
pub(crate) struct CompiledBudgetRule {
    /// Normalized segment-bounded path prefix (`""` for default rule).
    pub(crate) prefix: Box<str>,
    /// Whether guard inspection is active for this rule.
    pub(crate) enabled: bool,
    /// Whether violations are audited without rejecting requests.
    pub(crate) monitor_only: bool,
    /// Maximum header field count (`0` = unlimited).
    pub(crate) max_header_count: usize,
    /// Maximum header name bytes (`0` = unlimited).
    pub(crate) max_header_name_bytes: usize,
    /// Maximum single header value bytes (`0` = unlimited).
    pub(crate) max_header_value_bytes: usize,
    /// Maximum total header bytes (`0` = unlimited).
    pub(crate) max_total_header_bytes: usize,
    /// Maximum cumulative `Cookie` bytes (`0` = unlimited).
    pub(crate) max_cookie_bytes: usize,
    /// Maximum URI bytes (`0` = unlimited).
    pub(crate) max_uri_bytes: usize,
    /// Maximum query string bytes (`0` = unlimited).
    pub(crate) max_query_bytes: usize,
    /// Whether NUL/CR/LF/CTL smuggling detection is enabled.
    pub(crate) reject_control_chars: bool,
}

/// Shared immutable compiled state backing [`HeaderSizeGuardEngine`].
pub(crate) struct HeaderSizeGuardEngineInner {
    /// Default compiled budget rule used when no path rule matches.
    pub(crate) default_rule: CompiledBudgetRule,
    /// Longest-prefix-first segment-bounded path override rules.
    pub(crate) path_rules: Box<[CompiledBudgetRule]>,
    /// 256-bit prefilter mask over byte 1 of non-root path override rules.
    pub(crate) path_rule_first_mask: [u64; 4],
    /// Whether a root `"/"` path override rule exists.
    pub(crate) has_root_path_rule: bool,
    /// Linear small-set lowercased exempt header names (`<= EXEMPT_HEADER_LINEAR_THRESHOLD`).
    pub(crate) exempt_headers_small: Box<[Box<str>]>,
    /// `XxHash3_64` set of lowercased exempt header names (`> EXEMPT_HEADER_LINEAR_THRESHOLD`).
    pub(crate) exempt_headers_set: Option<HashSetXxHash3_64<String>>,
    /// Fast flag skipping exempt header checks when empty.
    pub(crate) has_exempt_headers: bool,
    /// Whether `HeaderSizeGuardResponseHook` emits diagnostic response headers.
    pub(crate) emit_diagnostic_headers: bool,
    /// Linear small-set exact excluded paths (`<= EXACT_LINEAR_THRESHOLD`).
    pub(crate) excluded_small: Box<[Box<str>]>,
    /// `XxHash3_64` set of exact excluded paths (`> EXACT_LINEAR_THRESHOLD`).
    pub(crate) excluded_set: Option<HashSetXxHash3_64<String>>,
    /// 64-bit length prefilter mask over exact excluded path byte lengths.
    pub(crate) excluded_exact_len_mask: u64,
    /// Segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit prefilter mask over byte 1 of excluded paths and prefixes.
    pub(crate) excluded_first_mask: [u64; 4],
    /// Whether a root `"/"` exclusion exists.
    pub(crate) has_root_exclusion: bool,
    /// Fast flag skipping exclusion checks when no exclusions exist.
    pub(crate) has_exclusions: bool,
    /// Frozen HTTP/1.1 full `431 Request Header Fields Too Large` wire frame.
    pub(crate) wire_431: Box<[u8]>,
    /// Frozen HTTP/1.1 `HEAD` `431 Request Header Fields Too Large` wire frame.
    pub(crate) wire_431_head: Box<[u8]>,
    /// Frozen HTTP/1.1 full `414 URI Too Long` wire frame.
    pub(crate) wire_414: Box<[u8]>,
    /// Frozen HTTP/1.1 `HEAD` `414 URI Too Long` wire frame.
    pub(crate) wire_414_head: Box<[u8]>,
    /// Frozen HTTP/1.1 full `400 Bad Request` wire frame.
    pub(crate) wire_400: Box<[u8]>,
    /// Frozen HTTP/1.1 `HEAD` `400 Bad Request` wire frame.
    pub(crate) wire_400_head: Box<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[HeaderSizeGuardTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation HTTP Header Size Guard engine.
#[derive(Clone)]
pub struct HeaderSizeGuardEngine {
    /// Shared immutable compiled state.
    pub(crate) inner: Arc<HeaderSizeGuardEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper facade for `hyperlane-plugin-header-size-guard`.
pub struct HeaderSizeGuardPlugin;

/// Opt-in request [`ServerHook`] automatically registered at priority `-140`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-140)]
pub struct HeaderSizeGuardRequestHook;

/// Opt-in response [`ServerHook`] automatically registered at priority `-26`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-26)]
pub struct HeaderSizeGuardResponseHook;
