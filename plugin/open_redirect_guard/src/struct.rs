use super::*;

/// Segment-bounded path override rule customizing open-redirect enforcement for a URL prefix.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct OpenRedirectGuardPathRule {
    /// Segment-bounded URL path prefix starting with `/` (for example `"/auth/callback"`).
    pub(crate) prefix: String,
    /// Whether guard inspection is active for matching paths (`false` bypasses cleanly).
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Optional enforcement mode override (`Block`, `SanitizeFallback`, or `MonitorOnly`).
    #[get(type(copy))]
    pub(crate) mode: Option<OpenRedirectGuardMode>,
    /// Optional override permitting same-origin absolute redirects matching the `Host` header.
    #[get(type(copy))]
    pub(crate) allow_same_origin: Option<bool>,
    /// Optional override permitting single-slash and relative redirect paths.
    #[get(type(copy))]
    pub(crate) allow_relative_paths: Option<bool>,
    /// Optional override requiring `https:` for all absolute redirect URLs.
    #[get(type(copy))]
    pub(crate) require_https_for_absolute: Option<bool>,
    /// Optional override enabling request-phase query parameter inspection.
    #[get(type(copy))]
    pub(crate) inspect_request_queries: Option<bool>,
    /// Optional override enabling response-phase `3xx` `Location` inspection.
    #[get(type(copy))]
    pub(crate) inspect_response_location: Option<bool>,
    /// Optional safe fallback path override used in `SanitizeFallback` mode.
    #[get(type(clone))]
    pub(crate) fallback_path: Option<String>,
}

/// Declarative configuration compiled into an immutable zero-allocation [`OpenRedirectGuardEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct OpenRedirectGuardConfig {
    /// Enables request and response open-redirect validation when `true`.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Enforcement action applied when an untrusted redirect target is detected.
    #[get(type(copy))]
    pub(crate) mode: OpenRedirectGuardMode,
    /// Permits absolute redirects targeting the same hostname as the incoming `Host` header.
    #[get(type(copy))]
    pub(crate) allow_same_origin: bool,
    /// Permits safe relative redirect paths (for example `"/dashboard"` or `"settings"`).
    #[get(type(copy))]
    pub(crate) allow_relative_paths: bool,
    /// Requires `https:` on all absolute redirects (rejecting plaintext `http:`) when `true`.
    #[get(type(copy))]
    pub(crate) require_https_for_absolute: bool,
    /// Inspects configured redirect query parameters during request-phase validation when `true`.
    #[get(type(copy))]
    pub(crate) inspect_request_queries: bool,
    /// Inspects `3xx` (`301`/`302`/`303`/`307`/`308`) `Location` headers during response phase when `true`.
    #[get(type(copy))]
    pub(crate) inspect_response_location: bool,
    /// Also inspects the incoming `Referer` request header when `true`.
    #[get(type(copy))]
    pub(crate) inspect_referer_header: bool,
    /// Query parameter names validated on incoming requests (defaults to [`DEFAULT_REDIRECT_QUERY_PARAMS`]).
    pub(crate) query_params: Vec<String>,
    /// Additional case-insensitive request header names whose values are validated as redirect targets.
    pub(crate) inspect_headers: Vec<String>,
    /// Allowed destination hosts (exact `"app.example.com"` or wildcard subdomain suffix `"*.example.com"`).
    pub(crate) allowed_hosts: Vec<String>,
    /// Safe fallback relative path written into `Location` in `SanitizeFallback` mode (defaults to `"/"`).
    pub(crate) fallback_path: String,
    /// HTTP status code emitted on blocked rejections (`400` or `403`, defaults to `400`).
    #[get(type(copy))]
    pub(crate) reject_status_code: usize,
    /// Emits `X-Open-Redirect-Guard` response diagnostic header when `true`.
    #[get(type(copy))]
    pub(crate) emit_diagnostic_header: bool,
    /// Segment-bounded path override rules resolved longest-prefix first.
    pub(crate) path_rules: Vec<OpenRedirectGuardPathRule>,
    /// Exact normalized request paths excluded from inspection.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded request path prefixes excluded from inspection.
    pub(crate) excluded_prefixes: Vec<String>,
}

/// Reusable per-request evaluation summary stored in [`Context`] under [`ATTR_OPEN_REDIRECT_GUARD_SUMMARY`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct OpenRedirectGuardSummary {
    /// Enforcement outcome recorded for this request/response lifecycle.
    #[get(type(copy))]
    pub(crate) outcome: OpenRedirectOutcome,
    /// Detected open-redirect violation, if any.
    #[get(type(copy))]
    pub(crate) violation: Option<OpenRedirectViolation>,
    /// Number of request query parameters and header redirect targets inspected.
    #[get(type(copy))]
    pub(crate) checked_request_targets: usize,
    /// Whether a `3xx` response `Location` header was inspected during response phase.
    #[get(type(copy))]
    pub(crate) checked_response_location: bool,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct OpenRedirectGuardMetricsSnapshot {
    /// Total requests inspected by [`OpenRedirectGuardEngine::process_request_sync`].
    #[get(type(copy))]
    pub(crate) requests_checked: u64,
    /// Total `3xx` responses inspected by [`OpenRedirectGuardEngine::process_response_sync`].
    #[get(type(copy))]
    pub(crate) responses_checked: u64,
    /// Total incoming requests blocked due to unsafe redirect parameters or headers.
    #[get(type(copy))]
    pub(crate) blocked_requests: u64,
    /// Total outgoing `3xx` responses blocked due to unsafe `Location` headers.
    #[get(type(copy))]
    pub(crate) blocked_responses: u64,
    /// Total outgoing `3xx` responses sanitized to the safe fallback path.
    #[get(type(copy))]
    pub(crate) sanitized_responses: u64,
    /// Total request and response violations observed in `MonitorOnly` audit mode.
    #[get(type(copy))]
    pub(crate) monitored_violations: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct OpenRedirectTelemetryStripe {
    /// Total requests checked.
    pub(crate) requests_checked: AtomicU64,
    /// Total responses checked.
    pub(crate) responses_checked: AtomicU64,
    /// Total requests blocked.
    pub(crate) blocked_requests: AtomicU64,
    /// Total responses blocked.
    pub(crate) blocked_responses: AtomicU64,
    /// Total responses sanitized.
    pub(crate) sanitized_responses: AtomicU64,
    /// Total monitored violations.
    pub(crate) monitored_violations: AtomicU64,
}

/// Staged synchronous request rejection marker carried from `try_handle_sync` to `handle`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OpenRedirectRejectPending {
    /// Whether a synchronous request rejection is pending async wire flush.
    pub(crate) pending: bool,
}

/// Precompiled per-path or default open-redirect policy bundle.
pub(crate) struct CompiledRedirectRule {
    /// Normalized segment-bounded path prefix (`""` for default rule).
    pub(crate) prefix: Box<str>,
    /// Whether inspection is enabled for this rule.
    pub(crate) enabled: bool,
    /// Enforcement action mode.
    pub(crate) mode: OpenRedirectGuardMode,
    /// Permits same-origin absolute redirects matching `Host`.
    pub(crate) allow_same_origin: bool,
    /// Permits relative redirect targets.
    pub(crate) allow_relative_paths: bool,
    /// Requires `https:` for all absolute redirects.
    pub(crate) require_https_for_absolute: bool,
    /// Enables request query parameter inspection.
    pub(crate) inspect_request_queries: bool,
    /// Enables response `3xx` `Location` inspection.
    pub(crate) inspect_response_location: bool,
    /// Validated safe fallback path for `SanitizeFallback`.
    pub(crate) fallback_path: Box<str>,
}

/// Shared immutable compiled state backing [`OpenRedirectGuardEngine`].
pub(crate) struct OpenRedirectGuardEngineInner {
    /// Default compiled rule applied when no path rule matches.
    pub(crate) default_rule: CompiledRedirectRule,
    /// Longest-prefix-first segment-bounded path override rules.
    pub(crate) path_rules: Box<[CompiledRedirectRule]>,
    /// 256-bit prefilter mask over byte 1 of non-root path override rules.
    pub(crate) path_rule_first_mask: [u64; 4],
    /// Whether a root `"/"` path override rule exists.
    pub(crate) has_root_path_rule: bool,
    /// Linear small-set lowercased redirect query parameter names (`<= LINEAR_SET_THRESHOLD`).
    pub(crate) query_params_small: Box<[Box<str>]>,
    /// `XxHash3_64` set of lowercased redirect query parameter names (`> LINEAR_SET_THRESHOLD`).
    pub(crate) query_params_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit first-byte prefilter mask over configured query parameter names (case-folded).
    pub(crate) query_param_first_mask: [u64; 4],
    /// 64-bit length bitmask prefiltering configured query parameter names in O(1).
    pub(crate) query_param_len_mask: u64,
    /// Fast flag skipping query scan when no redirect query params are configured.
    pub(crate) has_query_params: bool,
    /// Lowercased request header names inspected for redirect targets (includes `referer` when enabled).
    pub(crate) inspect_headers: Box<[Box<str>]>,
    /// Linear small-set exact lowercased allowed hosts (`<= LINEAR_SET_THRESHOLD`).
    pub(crate) allowed_hosts_small: Box<[Box<str>]>,
    /// `XxHash3_64` set of exact lowercased allowed hosts (`> LINEAR_SET_THRESHOLD`).
    pub(crate) allowed_hosts_set: Option<HashSetXxHash3_64<String>>,
    /// Lowercased wildcard host suffixes including leading dot (for example `".example.com"`).
    pub(crate) allowed_host_suffixes: Box<[Box<str>]>,
    /// Fast flag indicating any configured exact or wildcard allowed host.
    pub(crate) has_allowed_hosts: bool,
    /// Effective rejection status code (`400` or `403`).
    pub(crate) reject_status_code: usize,
    /// Whether `OpenRedirectGuardResponseHook` emits `X-Open-Redirect-Guard`.
    pub(crate) emit_diagnostic_header: bool,
    /// Linear small-set exact excluded paths (`<= LINEAR_SET_THRESHOLD`).
    pub(crate) excluded_small: Box<[Box<str>]>,
    /// `XxHash3_64` set of exact excluded paths (`> LINEAR_SET_THRESHOLD`).
    pub(crate) excluded_set: Option<HashSetXxHash3_64<String>>,
    /// Segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit prefilter mask over byte 1 of excluded paths and prefixes.
    pub(crate) excluded_first_mask: [u64; 4],
    /// Whether a root `"/"` exclusion exists.
    pub(crate) has_root_exclusion: bool,
    /// Fast flag skipping exclusion checks when no exclusions exist.
    pub(crate) has_exclusions: bool,
    /// Frozen HTTP/1.1 full rejection wire frame (`400` or `403`).
    pub(crate) wire_reject: Box<[u8]>,
    /// Frozen HTTP/1.1 `HEAD` rejection wire frame (`400` or `403`).
    pub(crate) wire_reject_head: Box<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[OpenRedirectTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation Open Redirect Guard engine.
#[derive(Clone)]
pub struct OpenRedirectGuardEngine {
    /// Shared immutable compiled state.
    pub(crate) inner: Arc<OpenRedirectGuardEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper facade for `hyperlane-plugin-open-redirect-guard`.
pub struct OpenRedirectGuardPlugin;

/// Opt-in request [`ServerHook`] automatically registered at priority `-143`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-143)]
pub struct OpenRedirectGuardRequestHook;

/// Opt-in response [`ServerHook`] automatically registered at priority `-23`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-23)]
pub struct OpenRedirectGuardResponseHook;
