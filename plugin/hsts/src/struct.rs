use super::*;

/// Declarative configuration compiled into an immutable zero-allocation [`HstsEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct HstsConfig {
    /// Operating mode ([`HstsMode::Enforce`] or [`HstsMode::Monitor`]).
    #[get(type(copy))]
    pub(crate) mode: HstsMode,
    /// RFC 6797 `max-age` directive value in seconds.
    #[get(type(copy))]
    pub(crate) max_age_secs: u64,
    /// Whether to append `; includeSubDomains` to `Strict-Transport-Security`.
    #[get(type(copy))]
    pub(crate) include_sub_domains: bool,
    /// Whether to append `; preload` to `Strict-Transport-Security`.
    #[get(type(copy))]
    pub(crate) preload: bool,
    /// When `true` (RFC 6797 §7.2 default), emits `Strict-Transport-Security` and `Alt-Svc` only on HTTPS requests.
    #[get(type(copy))]
    pub(crate) only_on_https: bool,
    /// When `true`, preserves an existing `Strict-Transport-Security` header set by upstream handlers.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
    /// When `true`, redirects plaintext HTTP requests to HTTPS in [`HstsRequestHook`].
    #[get(type(copy))]
    pub(crate) redirect_http_to_https: bool,
    /// HTTP status code emitted for HTTP-to-HTTPS upgrade redirects (`301` or `308`).
    #[get(type(copy))]
    pub(crate) redirect_status: HstsRedirectStatus,
    /// Target HTTPS port used in generated redirect `Location` URLs (`443` is omitted).
    #[get(type(copy))]
    pub(crate) https_port: u16,
    /// When `true`, trusts `X-Forwarded-Proto` and RFC 7239 `Forwarded` (`proto=https`) headers.
    #[get(type(copy))]
    pub(crate) trust_proxy_headers: bool,
    /// Optional RFC 7838 `Alt-Svc` header value emitted on HTTPS responses (e.g. `h3=":443"; ma=86400`).
    pub(crate) alt_svc: Option<String>,
    /// Optional allowlist of hostnames permitted for HSTS emission and HTTP-to-HTTPS redirect.
    pub(crate) allowed_hosts: Vec<String>,
    /// Hostnames excluded from HSTS emission and HTTP-to-HTTPS redirect (e.g. `localhost`, `127.0.0.1`, `[::1]`).
    pub(crate) excluded_hosts: Vec<String>,
    /// Exact request paths excluded from HSTS emission and HTTP-to-HTTPS redirect.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from HSTS emission and HTTP-to-HTTPS redirect.
    pub(crate) excluded_prefixes: Vec<String>,
}

/// Point-in-time aggregated telemetry snapshot reported by [`HstsEngine::metrics`] and [`HstsPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct HstsMetricsSnapshot {
    /// Total `Strict-Transport-Security` headers emitted.
    #[get(type(copy))]
    pub(crate) hsts_applied: u64,
    /// Total `Alt-Svc` headers emitted.
    #[get(type(copy))]
    pub(crate) alt_svc_applied: u64,
    /// Total plaintext HTTP requests redirected to HTTPS.
    #[get(type(copy))]
    pub(crate) redirected: u64,
    /// Total plaintext HTTP requests observed in [`HstsMode::Monitor`] mode.
    #[get(type(copy))]
    pub(crate) monitored_plaintext: u64,
    /// Total requests or responses bypassed due to host allowlist/denylist exclusion.
    #[get(type(copy))]
    pub(crate) excluded_host: u64,
    /// Total requests or responses bypassed due to exact-path or prefix exclusion.
    #[get(type(copy))]
    pub(crate) excluded_path: u64,
    /// Total evaluations skipped due to `skip_if_present`, `only_on_https`, `Monitor` mode, or unsafe host/path bytes.
    #[get(type(copy))]
    pub(crate) skipped: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct HstsTelemetryStripe {
    /// `Strict-Transport-Security` headers emitted counter.
    pub(crate) hsts_applied: AtomicU64,
    /// `Alt-Svc` headers emitted counter.
    pub(crate) alt_svc_applied: AtomicU64,
    /// Plaintext HTTP-to-HTTPS redirects counter.
    pub(crate) redirected: AtomicU64,
    /// Plaintext requests observed in `Monitor` mode counter.
    pub(crate) monitored_plaintext: AtomicU64,
    /// Host exclusion hits counter.
    pub(crate) excluded_host: AtomicU64,
    /// Path exclusion hits counter.
    pub(crate) excluded_path: AtomicU64,
    /// Skipped evaluations counter.
    pub(crate) skipped: AtomicU64,
}

/// Precompiled host lookup table switching from linear scan to `XxHash3_64` set above [`EXACT_SET_THRESHOLD`].
pub(crate) struct HostMatcher {
    /// Linear lowercase hostname slice used when `len <= EXACT_SET_THRESHOLD`.
    pub(crate) small: Box<[String]>,
    /// Optional `XxHash3_64` set used when `len > EXACT_SET_THRESHOLD`.
    pub(crate) set: Option<HashSetXxHash3_64<String>>,
}

/// Immutable compiled HSTS engine state shared across worker threads via [`Arc`].
pub(crate) struct HstsEngineInner {
    /// Operating mode (`Enforce` or `Monitor`).
    pub(crate) mode: HstsMode,
    /// Precompiled frozen `Strict-Transport-Security` header value.
    pub(crate) hsts_header: String,
    /// Optional precompiled frozen `Alt-Svc` header value.
    pub(crate) alt_svc_header: Option<String>,
    /// Whether `Strict-Transport-Security` and `Alt-Svc` require HTTPS.
    pub(crate) only_on_https: bool,
    /// Whether existing `Strict-Transport-Security` headers are preserved untouched.
    pub(crate) skip_if_present: bool,
    /// Whether plaintext HTTP requests trigger HTTPS upgrade redirects.
    pub(crate) redirect_http_to_https: bool,
    /// Redirect HTTP status (`301` or `308`).
    pub(crate) redirect_status: HstsRedirectStatus,
    /// Target HTTPS port for redirect `Location` URLs.
    pub(crate) https_port: u16,
    /// Whether proxy forwarding headers (`X-Forwarded-Proto`, `Forwarded`) are trusted.
    pub(crate) trust_proxy_headers: bool,
    /// Optional host allowlist (empty means all sanitized hosts are allowed).
    pub(crate) allowed_hosts: Option<HostMatcher>,
    /// Host denylist matcher.
    pub(crate) excluded_hosts: Option<HostMatcher>,
    /// Linear table of excluded exact paths when count `<= EXACT_SET_THRESHOLD`.
    pub(crate) excluded_paths_small: Box<[String]>,
    /// Optional `XxHash3_64` set of excluded exact paths when count `> EXACT_SET_THRESHOLD`.
    pub(crate) excluded_paths_set: Option<HashSetXxHash3_64<String>>,
    /// Normalized segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[String]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[HstsTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation HSTS and HTTPS redirect engine.
#[derive(Clone)]
pub struct HstsEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<HstsEngineInner>,
}

/// Process-wide lifecycle controller for [`HstsRequestHook`] and [`HstsResponseHook`].
pub struct HstsPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-113` (upgrades plaintext HTTP requests to HTTPS).
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-113)]
pub struct HstsRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-48` (emits frozen `Strict-Transport-Security` and optional `Alt-Svc` headers).
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-48)]
pub struct HstsResponseHook;
