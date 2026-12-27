use super::*;

/// Path-scoped override customizing inbound and outbound cookie prefix enforcement.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CookiePrefixPathRule {
    /// Normalized exact path or segment-bounded prefix (must start with `/`).
    pub(crate) pattern: String,
    /// Whether `pattern` matches exact paths or segment-bounded prefixes.
    #[get(type(copy))]
    pub(crate) match_kind: CookiePrefixPathMatch,
    /// Action applied to matching paths (`Enforce`, `Bypass`, `RequestOnly`, `ResponseOnly`, `AuditOnly`).
    #[get(type(copy))]
    pub(crate) action: CookiePrefixPathAction,
}

/// Per-request cookie prefix inspection state stored in [`Context`] under [`COOKIE_PREFIX_GUARD_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct CookiePrefixState {
    /// Whether the request was classified as arriving over secure HTTPS/TLS transport.
    #[get(type(copy))]
    pub(crate) is_secure_transport: bool,
    /// Count of inbound `__Host-*` cookies observed on this request.
    #[get(type(copy))]
    pub(crate) host_prefix_cookies_seen: u32,
    /// Count of inbound `__Secure-*` cookies observed on this request.
    #[get(type(copy))]
    pub(crate) secure_prefix_cookies_seen: u32,
    /// Count of inbound `__Host-*`/`__Secure-*` cookies received over insecure plain HTTP.
    #[get(type(copy))]
    pub(crate) insecure_prefix_violations: u32,
    /// Count of malformed or CTL-containing inbound cookie pairs detected.
    #[get(type(copy))]
    pub(crate) malformed_cookie_violations: u32,
    /// Whether the request hook blocked this request with `400 Bad Request`.
    #[get(type(copy))]
    pub(crate) blocked: bool,
    /// Whether the request hook stripped one or more violating inbound cookies.
    #[get(type(copy))]
    pub(crate) stripped: bool,
    /// When `true`, suppresses outbound `Set-Cookie` processing for this request.
    #[get(type(copy))]
    pub(crate) suppress_response: bool,
    /// Most recent inbound violation kind observed, if any.
    #[get(type(copy))]
    pub(crate) last_violation: Option<CookiePrefixViolationKind>,
    /// Effective path-rule action resolved for this request.
    #[get(type(copy))]
    pub(crate) effective_action: CookiePrefixPathAction,
}

/// Declarative configuration compiled into an immutable zero-allocation [`CookiePrefixGuardEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CookiePrefixGuardConfig {
    /// Action taken when inbound `__Host-*` or `__Secure-*` cookies arrive over plain HTTP.
    #[get(type(copy))]
    pub(crate) inbound_prefix_action: InboundPrefixAction,
    /// Action taken when inbound `Cookie` headers contain malformed syntax or CTL bytes.
    #[get(type(copy))]
    pub(crate) malformed_cookie_action: MalformedCookieAction,
    /// When `true`, trusts `X-Forwarded-Proto: https` and RFC 7239 `Forwarded: proto=https`.
    #[get(type(copy))]
    pub(crate) trust_forwarded_proto: bool,
    /// When `true`, treats all requests on this server as arriving over direct TLS termination.
    #[get(type(copy))]
    pub(crate) assume_secure_transport: bool,
    /// Enforcement strategy for outbound `__Host-*` and `__Secure-*` `Set-Cookie` headers.
    #[get(type(copy))]
    pub(crate) response_prefix_mode: ResponsePrefixMode,
    /// When `true`, ensures every outbound `Set-Cookie` header carries `HttpOnly`.
    #[get(type(copy))]
    pub(crate) enforce_http_only: bool,
    /// When `true`, ensures every outbound `Set-Cookie` header carries `Secure`.
    #[get(type(copy))]
    pub(crate) enforce_secure: bool,
    /// Optional default `SameSite` attribute injected when absent (`None` also enforces `Secure`).
    #[get(type(copy))]
    pub(crate) default_same_site: Option<CookieSameSite>,
    /// Ordered path-scoped include/exclude overrides (`Exact` and segment-bounded `Prefix`).
    pub(crate) path_rules: Vec<CookiePrefixPathRule>,
}

/// Point-in-time aggregated telemetry snapshot reported by [`CookiePrefixGuardEngine::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct CookiePrefixGuardMetricsSnapshot {
    /// Total requests observed by the request hook.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Requests bypassed by path rules or disabled configuration.
    #[get(type(copy))]
    pub(crate) requests_bypassed: u64,
    /// Total inbound `__Host-*` cookies observed.
    #[get(type(copy))]
    pub(crate) host_prefix_seen: u64,
    /// Total inbound `__Secure-*` cookies observed.
    #[get(type(copy))]
    pub(crate) secure_prefix_seen: u64,
    /// Requests blocked due to `__Host-*`/`__Secure-*` cookies over plain HTTP.
    #[get(type(copy))]
    pub(crate) insecure_prefix_blocked: u64,
    /// Requests where insecure prefixed cookies were stripped.
    #[get(type(copy))]
    pub(crate) insecure_prefix_stripped: u64,
    /// Requests where insecure prefixed cookies were audited without blocking/stripping.
    #[get(type(copy))]
    pub(crate) insecure_prefix_audited: u64,
    /// Requests blocked due to malformed or CTL-containing `Cookie` headers.
    #[get(type(copy))]
    pub(crate) malformed_blocked: u64,
    /// Requests where malformed cookies were stripped.
    #[get(type(copy))]
    pub(crate) malformed_stripped: u64,
    /// Requests where malformed cookies were audited without blocking/stripping.
    #[get(type(copy))]
    pub(crate) malformed_audited: u64,
    /// Total responses evaluated by the response hook.
    #[get(type(copy))]
    pub(crate) responses_checked: u64,
    /// Responses taking the zero-allocation no-`Set-Cookie` fast path.
    #[get(type(copy))]
    pub(crate) responses_no_set_cookie_fast: u64,
    /// Responses bypassed by path rules, dynamic suppression, or disabled configuration.
    #[get(type(copy))]
    pub(crate) responses_bypassed: u64,
    /// Outbound `Set-Cookie` headers already compliant without modification.
    #[get(type(copy))]
    pub(crate) set_cookie_compliant: u64,
    /// Outbound `Set-Cookie` headers automatically hardened.
    #[get(type(copy))]
    pub(crate) set_cookie_auto_hardened: u64,
    /// Outbound `Set-Cookie` headers dropped by `RejectStrip`.
    #[get(type(copy))]
    pub(crate) set_cookie_rejected_stripped: u64,
    /// Outbound `Set-Cookie` headers flagged in `AuditOnly` mode.
    #[get(type(copy))]
    pub(crate) set_cookie_audited: u64,
    /// Count of `HttpOnly` attributes injected onto outbound `Set-Cookie` headers.
    #[get(type(copy))]
    pub(crate) set_cookie_http_only_added: u64,
    /// Count of `Secure` attributes injected onto outbound `Set-Cookie` headers.
    #[get(type(copy))]
    pub(crate) set_cookie_secure_added: u64,
    /// Count of default `SameSite` attributes injected onto outbound `Set-Cookie` headers.
    #[get(type(copy))]
    pub(crate) set_cookie_same_site_added: u64,
    /// Count of forbidden `Domain=` attributes stripped from `__Host-*` `Set-Cookie` headers.
    #[get(type(copy))]
    pub(crate) set_cookie_domain_stripped: u64,
    /// Count of missing or non-root `Path=` attributes fixed to `Path=/` on `__Host-*` headers.
    #[get(type(copy))]
    pub(crate) set_cookie_path_fixed: u64,
}

/// Thread-safe cloneable handle to a compiled zero-allocation [`CookiePrefixGuardEngine`].
#[derive(Clone)]
pub struct CookiePrefixGuardEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<CookiePrefixGuardEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-cookie-prefix-guard`.
pub struct CookiePrefixGuardPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-142`.
#[derive(Clone, Debug, Default)]
#[request_middleware(-142)]
pub struct CookiePrefixGuardRequestHook {
    /// Optional prebuilt HTTP/1.x `400 Bad Request` wire frame deferred from `try_handle_sync`.
    pub(crate) reject_wire: Option<Arc<[u8]>>,
}

/// Opt-in response middleware [`ServerHook`] registered at priority `-24`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-24)]
pub struct CookiePrefixGuardResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct CookiePrefixTelemetryStripe {
    /// Total requests observed.
    pub(crate) total_requests: AtomicU64,
    /// Requests bypassed.
    pub(crate) requests_bypassed: AtomicU64,
    /// Inbound `__Host-*` cookies seen.
    pub(crate) host_prefix_seen: AtomicU64,
    /// Inbound `__Secure-*` cookies seen.
    pub(crate) secure_prefix_seen: AtomicU64,
    /// Insecure prefixed cookies blocked.
    pub(crate) insecure_prefix_blocked: AtomicU64,
    /// Insecure prefixed cookies stripped.
    pub(crate) insecure_prefix_stripped: AtomicU64,
    /// Insecure prefixed cookies audited.
    pub(crate) insecure_prefix_audited: AtomicU64,
    /// Malformed cookies blocked.
    pub(crate) malformed_blocked: AtomicU64,
    /// Malformed cookies stripped.
    pub(crate) malformed_stripped: AtomicU64,
    /// Malformed cookies audited.
    pub(crate) malformed_audited: AtomicU64,
    /// Responses checked.
    pub(crate) responses_checked: AtomicU64,
    /// Responses taking the zero-alloc no-`Set-Cookie` fast path.
    pub(crate) responses_no_set_cookie_fast: AtomicU64,
    /// Responses bypassed.
    pub(crate) responses_bypassed: AtomicU64,
    /// Compliant `Set-Cookie` headers.
    pub(crate) set_cookie_compliant: AtomicU64,
    /// Auto-hardened `Set-Cookie` headers.
    pub(crate) set_cookie_auto_hardened: AtomicU64,
    /// Rejected/stripped `Set-Cookie` headers.
    pub(crate) set_cookie_rejected_stripped: AtomicU64,
    /// Audited `Set-Cookie` headers.
    pub(crate) set_cookie_audited: AtomicU64,
    /// `HttpOnly` attributes added.
    pub(crate) set_cookie_http_only_added: AtomicU64,
    /// `Secure` attributes added.
    pub(crate) set_cookie_secure_added: AtomicU64,
    /// Default `SameSite` attributes added.
    pub(crate) set_cookie_same_site_added: AtomicU64,
    /// Forbidden `Domain=` attributes stripped.
    pub(crate) set_cookie_domain_stripped: AtomicU64,
    /// `Path=/` attributes fixed.
    pub(crate) set_cookie_path_fixed: AtomicU64,
}

/// Precompiled segment-bounded prefix path rule.
#[derive(Clone)]
pub(crate) struct CompiledCookiePrefixRule {
    /// Normalized prefix without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Effective enforcement action for matching paths.
    pub(crate) action: CookiePrefixPathAction,
}

/// Shared immutable compiled state backing [`CookiePrefixGuardEngine`].
pub(crate) struct CookiePrefixGuardEngineInner {
    /// Action taken on insecure inbound `__Host-*`/`__Secure-*` cookies.
    pub(crate) inbound_prefix_action: InboundPrefixAction,
    /// Action taken on malformed or CTL-containing inbound `Cookie` headers.
    pub(crate) malformed_cookie_action: MalformedCookieAction,
    /// Whether forwarded HTTPS headers are trusted.
    pub(crate) trust_forwarded_proto: bool,
    /// Whether direct TLS termination is assumed for all requests.
    pub(crate) assume_secure_transport: bool,
    /// Enforcement strategy for outbound prefixed `Set-Cookie` headers.
    pub(crate) response_prefix_mode: ResponsePrefixMode,
    /// Whether `HttpOnly` is enforced on all outbound `Set-Cookie` headers.
    pub(crate) enforce_http_only: bool,
    /// Whether `Secure` is enforced on all outbound `Set-Cookie` headers.
    pub(crate) enforce_secure: bool,
    /// Optional default `SameSite` directive injected when absent.
    pub(crate) default_same_site: Option<CookieSameSite>,
    /// Whether any inbound request inspection is active.
    pub(crate) any_request_work: bool,
    /// Whether any outbound `Set-Cookie` enforcement or hardening is active.
    pub(crate) any_response_work: bool,
    /// Frozen HTTP/1.1 `400 Bad Request` wire frame for insecure prefix rejections.
    pub(crate) wire_400_insecure: Arc<[u8]>,
    /// Frozen HTTP/1.1 `400 Bad Request` wire frame for malformed cookie rejections.
    pub(crate) wire_400_malformed: Arc<[u8]>,
    /// `O(1)` exact-path action override table.
    pub(crate) exact_path_rules: HashMapXxHash3_64<Box<str>, CookiePrefixPathAction>,
    /// Optional exact-path action override for `"/"`.
    pub(crate) exact_root_action: Option<CookiePrefixPathAction>,
    /// 256-bit second-byte prefilter mask for non-root exact path rules.
    pub(crate) exact_mask: [u64; 4],
    /// 64-bit length bitmask for non-root exact path rules (`len < 64`).
    pub(crate) exact_len_mask: u64,
    /// Whether any non-root exact path rule has length `>= 64`.
    pub(crate) exact_has_long: bool,
    /// Segment-bounded prefix overrides ordered longest-prefix first.
    pub(crate) prefix_path_rules: Box<[CompiledCookiePrefixRule]>,
    /// Whether `prefix_path_rules` contains a root `"/"` rule.
    pub(crate) prefix_has_root: bool,
    /// 256-bit second-byte prefilter mask for non-root prefix path rules.
    pub(crate) prefix_mask: [u64; 4],
    /// Minimum byte length across non-root prefix path rules.
    pub(crate) prefix_min_len: usize,
    /// Fast flag skipping path rule lookup when no rules are configured.
    pub(crate) has_path_rules: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[CookiePrefixTelemetryStripe; TELEMETRY_STRIPES]>,
}
