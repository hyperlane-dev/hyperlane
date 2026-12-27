use super::*;

/// Segment-bounded path override rule customizing clickjacking policy for a URL prefix.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ClickjackingPathRule {
    /// Segment-bounded URL path prefix starting with `/` (for example `"/embed"` or `"/admin"`).
    pub(crate) prefix: String,
    /// Whether guard protection is active for matching paths (`false` bypasses cleanly).
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Optional policy override (`Deny`, `SameOrigin`, `AllowOrigins`, `ReportOnly`, or `Disabled`).
    #[get(type(clone))]
    pub(crate) policy: Option<ClickjackingPolicy>,
    /// Optional override enabling request-phase Fetch Metadata / `Origin` / `Referer` framing inspection.
    #[get(type(copy))]
    pub(crate) inspect_request_framing: Option<bool>,
    /// Optional override switching request-phase enforcement to non-blocking `monitor_only` audit mode.
    #[get(type(copy))]
    pub(crate) monitor_only: Option<bool>,
    /// Optional override restricting response header injection to HTML responses (`text/html` / `application/xhtml+xml`).
    #[get(type(copy))]
    pub(crate) html_only: Option<bool>,
    /// Optional override replacing existing `X-Frame-Options` and CSP `frame-ancestors` headers.
    #[get(type(copy))]
    pub(crate) overwrite_existing: Option<bool>,
    /// Optional `report-to` endpoint group name override for `ReportOnly` or reporting CSP rules.
    #[get(type(clone))]
    pub(crate) report_to: Option<String>,
}

/// Declarative configuration compiled into an immutable zero-allocation [`ClickjackingGuardEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ClickjackingGuardConfig {
    /// Enables clickjacking request inspection and response header enforcement when `true`.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Primary framing protection policy (`Deny`, `SameOrigin`, `AllowOrigins`, `ReportOnly`, or `Disabled`).
    pub(crate) policy: ClickjackingPolicy,
    /// Prepends `'self'` before partner origins inside `frame-ancestors` for `AllowOrigins` and `ReportOnly`.
    #[get(type(copy))]
    pub(crate) allow_self_with_origins: bool,
    /// Emits `X-Frame-Options` on responses when supported by the active policy (`Deny`/`SameOrigin`, or legacy `AllowOrigins`).
    #[get(type(copy))]
    pub(crate) emit_x_frame_options: bool,
    /// Emits or smart-merges `Content-Security-Policy` (`frame-ancestors`) on responses.
    #[get(type(copy))]
    pub(crate) emit_csp_frame_ancestors: bool,
    /// Opt-in legacy compatibility flag emitting `X-Frame-Options: ALLOW-FROM <first-origin>` for `AllowOrigins`.
    #[get(type(copy))]
    pub(crate) emit_legacy_allow_from: bool,
    /// Inspects `Sec-Fetch-Dest`, `Sec-Fetch-Site`, `Origin`, and `Referer` on incoming requests when `true`.
    #[get(type(copy))]
    pub(crate) inspect_request_framing: bool,
    /// Audits unauthorized framing requests without blocking when `true`.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Overwrites pre-existing `X-Frame-Options` and CSP `frame-ancestors` directives when `true`.
    #[get(type(copy))]
    pub(crate) overwrite_existing: bool,
    /// Restricts response header injection to `text/html` and `application/xhtml+xml` responses when `true`.
    #[get(type(copy))]
    pub(crate) html_only: bool,
    /// Optional `report-to` endpoint group appended to `Content-Security-Policy-Report-Only` or CSP directives.
    #[get(type(clone))]
    pub(crate) report_to: Option<String>,
    /// Optional allowed origins used when [`ClickjackingPolicy::ReportOnly`] is active (empty enforces `'none'` or `'self'`).
    pub(crate) report_only_origins: Vec<String>,
    /// Emits `X-Clickjacking-Guard` response diagnostic header when `true`.
    #[get(type(copy))]
    pub(crate) emit_diagnostic_header: bool,
    /// Segment-bounded path override rules resolved longest-prefix first.
    pub(crate) path_rules: Vec<ClickjackingPathRule>,
    /// Exact normalized request paths excluded from inspection and header injection.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded request path prefixes excluded from inspection and header injection.
    pub(crate) excluded_prefixes: Vec<String>,
}

/// Reusable per-request evaluation summary stored in [`Context`] under [`ATTR_CLICKJACKING_GUARD_SUMMARY`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ClickjackingGuardSummary {
    /// Enforcement outcome recorded for this request/response lifecycle.
    #[get(type(copy))]
    pub(crate) outcome: ClickjackingOutcome,
    /// Detected framing violation during request phase, if any.
    #[get(type(copy))]
    pub(crate) violation: Option<ClickjackingViolation>,
    /// Whether the incoming request declared a frame embedding destination (`iframe`/`frame`/`embed`/`object`).
    #[get(type(copy))]
    pub(crate) frame_request_detected: bool,
    /// Whether `X-Frame-Options` was emitted or updated on the response.
    #[get(type(copy))]
    pub(crate) x_frame_options_applied: bool,
    /// Whether `Content-Security-Policy` or `Content-Security-Policy-Report-Only` was emitted or merged on the response.
    #[get(type(copy))]
    pub(crate) csp_applied: bool,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ClickjackingGuardMetricsSnapshot {
    /// Total requests inspected by [`ClickjackingGuardEngine::process_request_sync`].
    #[get(type(copy))]
    pub(crate) requests_checked: u64,
    /// Total responses inspected by [`ClickjackingGuardEngine::process_response_sync`].
    #[get(type(copy))]
    pub(crate) responses_checked: u64,
    /// Total incoming requests with a frame `Sec-Fetch-Dest` (`iframe`/`frame`/`embed`/`object`).
    #[get(type(copy))]
    pub(crate) frame_requests_detected: u64,
    /// Total unauthorized framing requests blocked with `403 Forbidden`.
    #[get(type(copy))]
    pub(crate) blocked_requests: u64,
    /// Total unauthorized framing violations audited in `monitor_only` or `ReportOnly` mode.
    #[get(type(copy))]
    pub(crate) monitored_violations: u64,
    /// Total responses that received protective `X-Frame-Options` and/or CSP `frame-ancestors` headers.
    #[get(type(copy))]
    pub(crate) headers_applied: u64,
    /// Total responses where `frame-ancestors` was merged into an existing `Content-Security-Policy` header.
    #[get(type(copy))]
    pub(crate) csp_merged: u64,
    /// Total request or response evaluations bypassed by exclusions, disabled rules, or `html_only` filtering.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct ClickjackingTelemetryStripe {
    /// Total requests checked.
    pub(crate) requests_checked: AtomicU64,
    /// Total responses checked.
    pub(crate) responses_checked: AtomicU64,
    /// Total frame requests detected.
    pub(crate) frame_requests_detected: AtomicU64,
    /// Total requests blocked.
    pub(crate) blocked_requests: AtomicU64,
    /// Total monitored violations.
    pub(crate) monitored_violations: AtomicU64,
    /// Total responses with headers applied.
    pub(crate) headers_applied: AtomicU64,
    /// Total responses with CSP smart-merged.
    pub(crate) csp_merged: AtomicU64,
    /// Total bypassed evaluations.
    pub(crate) bypassed: AtomicU64,
}

/// Staged synchronous request rejection marker carried from `try_handle_sync` to `handle`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ClickjackingRejectPending {
    /// Whether a synchronous request rejection is pending async wire flush.
    pub(crate) pending: bool,
}

/// Compiled normalized origin matcher entry for `AllowOrigins` and `ReportOnly`.
pub(crate) struct CompiledOriginRule {
    /// Whether the allowed origin requires `https:`.
    pub(crate) is_https: bool,
    /// Exact lowercase hostname or leading-dot wildcard suffix (for example `".partner.example.com"`).
    pub(crate) host_pattern: Box<str>,
    /// Optional explicit port (`None` means default port `443` for HTTPS / `80` for HTTP).
    pub(crate) port: Option<u16>,
    /// Whether `host_pattern` is a wildcard subdomain suffix.
    pub(crate) is_wildcard: bool,
}

/// Borrowed `Content-Type`, `X-Frame-Options` presence, and existing CSP value scanned in a single pass.
#[derive(Clone, Copy, Default)]
pub(crate) struct ScannedResponseHeaders<'a> {
    /// Borrowed last `Content-Type` header value, if present.
    pub(crate) content_type: Option<&'a str>,
    /// `true` when an `X-Frame-Options` response header is already present.
    pub(crate) has_xfo: bool,
    /// Borrowed last matching CSP or `Content-Security-Policy-Report-Only` header value, if present.
    pub(crate) existing_csp: Option<&'a str>,
}

/// Borrowed Fetch Metadata, `Origin`, `Referer`, and `Host` headers extracted in a single pass.
#[derive(Clone, Copy, Default)]
pub(crate) struct ScannedFrameHeaders<'a> {
    /// Borrowed last `Sec-Fetch-Dest` header value, if present.
    pub(crate) sec_fetch_dest: Option<&'a str>,
    /// Borrowed last `Sec-Fetch-Site` header value, if present.
    pub(crate) sec_fetch_site: Option<&'a str>,
    /// Borrowed last `Origin` header value, if present.
    pub(crate) origin: Option<&'a str>,
    /// Borrowed last `Referer` header value, if present.
    pub(crate) referer: Option<&'a str>,
    /// Borrowed last `Host` header value, if present.
    pub(crate) host: Option<&'a str>,
}

/// Compilation parameter bundle for [`CompiledClickjackingRule::compile`].
pub(crate) struct RuleCompileInput<'a> {
    /// Normalized path prefix (`""` for default rule).
    pub(crate) prefix: Box<str>,
    /// Rule enabled flag.
    pub(crate) enabled: bool,
    /// Active framing policy variant.
    pub(crate) policy: &'a ClickjackingPolicy,
    /// Root guard configuration providing shared toggles.
    pub(crate) config: &'a ClickjackingGuardConfig,
    /// Request-phase framing inspection flag.
    pub(crate) inspect_request_framing: bool,
    /// Monitor-only audit flag.
    pub(crate) monitor_only: bool,
    /// HTML-only response filter flag.
    pub(crate) html_only: bool,
    /// Overwrite existing response framing headers flag.
    pub(crate) overwrite_existing: bool,
    /// Optional `report-to` endpoint group name.
    pub(crate) report_to: Option<&'a str>,
}

/// Precompiled per-path or default clickjacking policy rule with frozen header payloads.
pub(crate) struct CompiledClickjackingRule {
    /// Normalized segment-bounded path prefix (`""` for default rule).
    pub(crate) prefix: Box<str>,
    /// Whether protection is active for this rule.
    pub(crate) enabled: bool,
    /// Compact policy kind.
    pub(crate) policy_kind: CompiledPolicyKind,
    /// Whether `'self'` is included when validating partner origins.
    pub(crate) allow_self: bool,
    /// Whether request-phase framing inspection is enabled.
    pub(crate) inspect_request_framing: bool,
    /// Whether request-phase enforcement operates in non-blocking audit mode.
    pub(crate) monitor_only: bool,
    /// Whether response header injection is restricted to HTML responses.
    pub(crate) html_only: bool,
    /// Whether existing `X-Frame-Options` and CSP `frame-ancestors` directives are overwritten.
    pub(crate) overwrite_existing: bool,
    /// Pre-validated allowed partner origins for `AllowOrigins` and `ReportOnly`.
    pub(crate) allowed_origins: Box<[CompiledOriginRule]>,
    /// Frozen `X-Frame-Options` header value (`None` when disabled or omitted).
    pub(crate) frozen_xfo: Option<Box<str>>,
    /// Frozen CSP `frame-ancestors` directive string (without `report-to`) for smart merging.
    pub(crate) frozen_frame_ancestors: Option<Box<str>>,
    /// Frozen full CSP or `Content-Security-Policy-Report-Only` value when no existing CSP header is present.
    pub(crate) frozen_csp_full: Option<Box<str>>,
    /// Frozen `report-to` suffix (`"; report-to <group>"`), if configured.
    pub(crate) frozen_report_to_suffix: Option<Box<str>>,
    /// Target CSP header name (`content-security-policy` or `content-security-policy-report-only`).
    pub(crate) csp_header_name: &'static str,
}

/// Shared immutable compiled state backing [`ClickjackingGuardEngine`].
pub(crate) struct ClickjackingGuardEngineInner {
    /// Default compiled rule applied when no path rule matches.
    pub(crate) default_rule: CompiledClickjackingRule,
    /// Longest-prefix-first segment-bounded path override rules.
    pub(crate) path_rules: Box<[CompiledClickjackingRule]>,
    /// 256-bit prefilter mask over byte 1 of non-root path override rules.
    pub(crate) path_rule_first_mask: [u64; 4],
    /// Whether a root `"/"` path override rule exists.
    pub(crate) has_root_path_rule: bool,
    /// Minimum byte length among configured path override rules.
    pub(crate) min_path_rule_len: usize,
    /// Whether `ClickjackingGuardResponseHook` emits `X-Clickjacking-Guard`.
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
    /// Frozen HTTP/1.1 `403 Forbidden` full rejection wire frame.
    pub(crate) wire_reject: Box<[u8]>,
    /// Frozen HTTP/1.1 `403 Forbidden` `HEAD` rejection wire frame.
    pub(crate) wire_reject_head: Box<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[ClickjackingTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation Clickjacking Guard engine.
#[derive(Clone)]
pub struct ClickjackingGuardEngine {
    /// Shared immutable compiled state.
    pub(crate) inner: Arc<ClickjackingGuardEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper facade for `hyperlane-plugin-clickjacking-guard`.
pub struct ClickjackingGuardPlugin;

/// Opt-in request [`ServerHook`] automatically registered at priority `-145`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-145)]
pub struct ClickjackingGuardRequestHook;

/// Opt-in response [`ServerHook`] automatically registered at priority `-21`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-21)]
pub struct ClickjackingGuardResponseHook;
