use super::*;

/// Declarative configuration compiled into an immutable zero-allocation [`StrictOriginCheckEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct StrictOriginCheckConfig {
    /// Global enable toggle; when `false`, both middleware hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// HTTP method bitmask checked by origin verification (`METHOD_BIT_*`, default `POST`/`PUT`/`PATCH`/`DELETE`).
    #[get(type(copy))]
    pub(crate) checked_methods: u16,
    /// Explicit trusted origins (`https://app.example.com`) and wildcard subdomain rules (`https://*.example.com`).
    pub(crate) trusted_origins: Vec<String>,
    /// When `true`, permits `Sec-Fetch-Site: same-site` requests without requiring an exact same-origin match.
    #[get(type(copy))]
    pub(crate) allow_same_site: bool,
    /// When `true`, unsafe requests omitting `Origin`, `Referer`, and `Sec-Fetch-Site` are blocked unless exempted as non-browser.
    #[get(type(copy))]
    pub(crate) require_origin_on_unsafe: bool,
    /// When `true`, allows unsafe requests lacking `Origin`, `Referer`, `Sec-Fetch-Site`, and `Cookie` headers (non-browser API clients).
    #[get(type(copy))]
    pub(crate) allow_missing_when_non_browser: bool,
    /// When `true`, falls back to extracting and verifying the origin from the `Referer` header when `Origin` is absent.
    #[get(type(copy))]
    pub(crate) allow_referer_fallback: bool,
    /// When `true`, honors `X-Forwarded-Host` and `X-Forwarded-Proto` when deriving the target origin.
    #[get(type(copy))]
    pub(crate) trust_proxy_headers: bool,
    /// Optional expected target scheme (`http` or `https`) enforced when `X-Forwarded-Proto` is absent or untrusted.
    #[get(type(copy))]
    pub(crate) default_scheme: Option<OriginScheme>,
    /// Exact normalized paths bypassed from origin checks.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded normalized path prefixes bypassed from origin checks.
    pub(crate) excluded_prefixes: Vec<String>,
    /// When `true`, records policy violations and telemetry without rejecting requests.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// When `true`, stamps or merges `Vary: Origin, Sec-Fetch-Site` on responses.
    #[get(type(copy))]
    pub(crate) inject_vary: bool,
    /// When `true`, emits the diagnostic `X-Origin-Check-Action` response header.
    #[get(type(copy))]
    pub(crate) emit_action_header: bool,
    /// HTTP status code emitted on enforced rejections (`400..=599`, default `403`).
    #[get(type(copy))]
    pub(crate) reject_status: usize,
    /// `Content-Type` header emitted on rejection responses.
    pub(crate) reject_content_type: String,
    /// Response body payload emitted on rejection responses.
    pub(crate) reject_body: String,
}

/// Per-request origin verification summary stashed in [`Context`] under [`STRICT_ORIGIN_CHECK_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct StrictOriginCheckSummary {
    /// Final policy evaluation decision for the request.
    #[get(type(copy))]
    pub(crate) decision: StrictOriginCheckDecision,
    /// Parsed `Sec-Fetch-Site` token if the header was present.
    #[get(type(copy))]
    pub(crate) fetch_site: Option<FetchSiteToken>,
    /// Normalized effective origin extracted from `Origin` or fallback `Referer`, if valid.
    pub(crate) effective_origin: Option<String>,
    /// Derived target host authority (`X-Forwarded-Host` or `Host`), if present.
    pub(crate) target_host: Option<String>,
    /// Whether origin verification relied on the fallback `Referer` header.
    #[get(type(copy))]
    pub(crate) used_referer: bool,
    /// Whether `monitor_only` mode observed a violation without blocking.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Whether enforcement actively blocked this request.
    #[get(type(copy))]
    pub(crate) blocked: bool,
    /// Whether the request was manually bypassed via [`StrictOriginCheckPlugin::bypass_request`].
    #[get(type(copy))]
    pub(crate) bypassed: bool,
    /// Whether `Vary` was injected or updated during the response phase.
    #[get(type(copy))]
    pub(crate) vary_injected: bool,
}

/// Point-in-time aggregated lock-free telemetry snapshot reported by [`StrictOriginCheckEngine::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct StrictOriginCheckMetricsSnapshot {
    /// Total requests evaluated by [`StrictOriginCheckEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Requests passed through because the engine was disabled.
    #[get(type(copy))]
    pub(crate) allowed_disabled: u64,
    /// Requests allowed because their HTTP method was outside `checked_methods`.
    #[get(type(copy))]
    pub(crate) allowed_safe_method: u64,
    /// Requests allowed via `excluded_paths` or `excluded_prefixes`.
    #[get(type(copy))]
    pub(crate) allowed_excluded: u64,
    /// Requests allowed because origin matched the target same-origin.
    #[get(type(copy))]
    pub(crate) allowed_same_origin: u64,
    /// Requests allowed because origin matched a configured trusted exact or wildcard origin.
    #[get(type(copy))]
    pub(crate) allowed_trusted_origin: u64,
    /// Requests allowed via `Sec-Fetch-Site: same-site`.
    #[get(type(copy))]
    pub(crate) allowed_same_site: u64,
    /// Requests allowed as non-browser clients without origin headers or `Cookie`.
    #[get(type(copy))]
    pub(crate) allowed_non_browser: u64,
    /// Requests allowed with missing origin headers while `require_origin_on_unsafe` is `false`.
    #[get(type(copy))]
    pub(crate) allowed_missing: u64,
    /// Requests rejected and terminated under active enforcement.
    #[get(type(copy))]
    pub(crate) blocked_enforced: u64,
    /// Violations recorded without blocking under `monitor_only` mode.
    #[get(type(copy))]
    pub(crate) blocked_monitor_only: u64,
    /// Violations caused by `Origin: null`.
    #[get(type(copy))]
    pub(crate) blocked_null_origin: u64,
    /// Violations caused by cross-site or disallowed `Sec-Fetch-Site`.
    #[get(type(copy))]
    pub(crate) blocked_cross_site_fetch: u64,
    /// Violations caused by an untrusted `Origin` header.
    #[get(type(copy))]
    pub(crate) blocked_untrusted_origin: u64,
    /// Violations caused by a malformed `Origin` header.
    #[get(type(copy))]
    pub(crate) blocked_invalid_origin: u64,
    /// Violations caused by an untrusted fallback `Referer` header.
    #[get(type(copy))]
    pub(crate) blocked_untrusted_referer: u64,
    /// Violations caused by a malformed fallback `Referer` header.
    #[get(type(copy))]
    pub(crate) blocked_invalid_referer: u64,
    /// Violations caused by missing origin proof on an unsafe request.
    #[get(type(copy))]
    pub(crate) blocked_missing_origin: u64,
    /// Responses where `Vary` was injected or updated.
    #[get(type(copy))]
    pub(crate) vary_injected: u64,
    /// Responses where `X-Origin-Check-Action` was written.
    #[get(type(copy))]
    pub(crate) action_headers_written: u64,
}

/// Thread-safe cloneable handle to a compiled [`StrictOriginCheckEngine`].
#[derive(Clone)]
pub struct StrictOriginCheckEngine {
    /// Shared immutable compiled policy state.
    pub(crate) inner: Arc<StrictOriginCheckEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-strict-origin-check`.
pub struct StrictOriginCheckPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-155`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-155)]
pub struct StrictOriginCheckRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-11`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-11)]
pub struct StrictOriginCheckResponseHook;

/// Zero-sized context marker noting that `try_handle_sync` staged a wire rejection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct StrictOriginRejectPending;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct StrictOriginCheckTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) total_requests: AtomicU64,
    /// Allowed because disabled.
    pub(crate) allowed_disabled: AtomicU64,
    /// Allowed safe method.
    pub(crate) allowed_safe_method: AtomicU64,
    /// Allowed excluded path/prefix.
    pub(crate) allowed_excluded: AtomicU64,
    /// Allowed same-origin.
    pub(crate) allowed_same_origin: AtomicU64,
    /// Allowed trusted origin.
    pub(crate) allowed_trusted_origin: AtomicU64,
    /// Allowed same-site.
    pub(crate) allowed_same_site: AtomicU64,
    /// Allowed non-browser.
    pub(crate) allowed_non_browser: AtomicU64,
    /// Allowed missing origin.
    pub(crate) allowed_missing: AtomicU64,
    /// Blocked under enforcement.
    pub(crate) blocked_enforced: AtomicU64,
    /// Observed violations under `monitor_only`.
    pub(crate) blocked_monitor_only: AtomicU64,
    /// Blocked due to `Origin: null`.
    pub(crate) blocked_null_origin: AtomicU64,
    /// Blocked due to `Sec-Fetch-Site`.
    pub(crate) blocked_cross_site_fetch: AtomicU64,
    /// Blocked due to untrusted `Origin`.
    pub(crate) blocked_untrusted_origin: AtomicU64,
    /// Blocked due to invalid `Origin`.
    pub(crate) blocked_invalid_origin: AtomicU64,
    /// Blocked due to untrusted `Referer`.
    pub(crate) blocked_untrusted_referer: AtomicU64,
    /// Blocked due to invalid `Referer`.
    pub(crate) blocked_invalid_referer: AtomicU64,
    /// Blocked due to missing origin headers.
    pub(crate) blocked_missing_origin: AtomicU64,
    /// `Vary` headers injected or updated.
    pub(crate) vary_injected: AtomicU64,
    /// `X-Origin-Check-Action` headers written.
    pub(crate) action_headers_written: AtomicU64,
}

/// 256-bit first-byte prefix prefilter mask rejecting non-matching path prefixes in O(1).
#[derive(Clone, Copy, Default)]
pub(crate) struct PrefixMask256 {
    /// Four 64-bit lanes covering all 256 byte values.
    pub(crate) bits: [u64; 4],
}

/// Precompiled wildcard subdomain trusted origin rule (`scheme://*.suffix[:port]`).
pub(crate) struct CompiledWildcardOrigin {
    /// Required scheme (`http` or `https`).
    pub(crate) scheme: OriginScheme,
    /// Lowercase leading-dot domain suffix (for example `".example.com"`).
    pub(crate) dot_suffix: Box<str>,
    /// Optional non-default TCP port.
    pub(crate) port: Option<u16>,
}

/// Single-pass extracted request header references used during hot-path evaluation.
#[derive(Clone, Copy, Default)]
pub(crate) struct ExtractedOriginHeaders<'a> {
    /// Parsed `Sec-Fetch-Site` token, if present.
    pub(crate) fetch_site: Option<FetchSiteToken>,
    /// Latest `Origin` header value, if present.
    pub(crate) origin: Option<&'a str>,
    /// Latest `Referer` header value, if present.
    pub(crate) referer: Option<&'a str>,
    /// Latest `Host` header value, if present.
    pub(crate) host: Option<&'a str>,
    /// Latest `X-Forwarded-Host` header value when `trust_proxy_headers` is enabled.
    pub(crate) forwarded_host: Option<&'a str>,
    /// Latest `X-Forwarded-Proto` header value when `trust_proxy_headers` is enabled.
    pub(crate) forwarded_proto: Option<&'a str>,
    /// Whether any `Cookie` header was present on the request.
    pub(crate) has_cookie: bool,
}

/// Immutable compiled state shared across threads inside [`StrictOriginCheckEngine`].
pub(crate) struct StrictOriginCheckEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Checked HTTP method bitmask.
    pub(crate) checked_methods: u16,
    /// Whether `Sec-Fetch-Site: same-site` is allowed.
    pub(crate) allow_same_site: bool,
    /// Whether unsafe requests must prove origin.
    pub(crate) require_origin_on_unsafe: bool,
    /// Whether non-browser requests without origin or cookie headers are allowed.
    pub(crate) allow_missing_when_non_browser: bool,
    /// Whether fallback `Referer` origin verification is enabled.
    pub(crate) allow_referer_fallback: bool,
    /// Whether `X-Forwarded-Host` and `X-Forwarded-Proto` are honored.
    pub(crate) trust_proxy_headers: bool,
    /// Optional default target scheme.
    pub(crate) default_scheme: Option<OriginScheme>,
    /// Whether audit-only mode suppresses blocking.
    pub(crate) monitor_only: bool,
    /// Whether responses stamp/merge `Vary: Origin, Sec-Fetch-Site`.
    pub(crate) inject_vary: bool,
    /// Whether responses stamp `X-Origin-Check-Action`.
    pub(crate) emit_action_header: bool,
    /// Configured rejection HTTP status code.
    pub(crate) reject_status: usize,
    /// Configured rejection `Content-Type`.
    pub(crate) reject_content_type: Box<str>,
    /// Configured rejection body payload.
    pub(crate) reject_body: Box<str>,
    /// 64-bit length mask prefiltering exact trusted origin lengths in O(1).
    pub(crate) trusted_exact_len_mask: u64,
    /// Flat linear table of normalized exact trusted origins when count `<= EXACT_LINEAR_THRESHOLD`.
    pub(crate) trusted_exact_small: Box<[Box<str>]>,
    /// `XxHash3_64` hash set fallback for large exact trusted origin lists.
    pub(crate) trusted_exact_set: Option<HashSetXxHash3_64<Box<str>>>,
    /// Compiled wildcard subdomain origin rules.
    pub(crate) trusted_wildcards: Box<[CompiledWildcardOrigin]>,
    /// Whether any exact or prefix path exclusion is configured.
    pub(crate) has_exclusions: bool,
    /// Whether `"/"` itself is in `excluded_paths`.
    pub(crate) excluded_root_exact: bool,
    /// 256-bit second-byte mask prefiltering non-root exact excluded paths.
    pub(crate) excluded_exact_mask: PrefixMask256,
    /// 64-bit length mask prefiltering exact excluded path lengths in O(1).
    pub(crate) excluded_exact_len_mask: u64,
    /// Flat linear table of normalized exact excluded paths when count `<= EXACT_LINEAR_THRESHOLD`.
    pub(crate) excluded_exact_small: Box<[Box<str>]>,
    /// `XxHash3_64` hash set fallback for large exact excluded path lists.
    pub(crate) excluded_exact_set: Option<HashSetXxHash3_64<Box<str>>>,
    /// 256-bit first-byte mask prefiltering prefix exclusions after the leading `/`.
    pub(crate) excluded_prefix_mask: PrefixMask256,
    /// Whether `"/"` itself is in `excluded_prefixes`.
    pub(crate) excluded_root_prefix: bool,
    /// Normalized segment-bounded excluded path prefixes sorted longest-first.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// Frozen HTTP/1.1 full rejection response bytes (`status + headers + body`).
    pub(crate) prebuilt_reject_wire: Box<[u8]>,
    /// Frozen HTTP/1.1 `HEAD` rejection response bytes (`status + headers`, zero body).
    pub(crate) prebuilt_reject_head_wire: Box<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) stripes: Box<TelemetryStripeArray>,
}
