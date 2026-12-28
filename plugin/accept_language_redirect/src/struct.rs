use super::*;

/// Declarative configuration compiled into an immutable [`AcceptLanguageRedirectEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct AcceptLanguageRedirectConfig {
    /// Global enable toggle; when `false`, both hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Operating mode (`Redirect`, `RewriteHeaderOnly`, or `MonitorOnly`).
    #[get(type(copy))]
    pub(crate) mode: AcceptLanguageRedirectMode,
    /// Localization URL strategy (`PathPrefix` or `Subdomain`).
    #[get(type(copy))]
    pub(crate) strategy: AcceptLanguageRoutingStrategy,
    /// HTTP redirect status code emitted in `Redirect` mode (`302 Found` by default).
    #[get(type(copy))]
    pub(crate) redirect_status: AcceptLanguageRedirectStatus,
    /// Ordered list of supported BCP 47 locale tags (e.g. `["en", "zh-Hans", "ja"]`).
    pub(crate) supported_locales: Vec<String>,
    /// Canonical default locale tag used when no override or `Accept-Language` range matches.
    pub(crate) default_locale: String,
    /// Base domain used when `strategy` is [`AcceptLanguageRoutingStrategy::Subdomain`] (e.g. `"example.com"`).
    pub(crate) subdomain_base_domain: String,
    /// Scheme prepended to subdomain redirect targets (`"https"` by default).
    pub(crate) subdomain_scheme: String,
    /// Explicit user preference cookie name (`"hl_lang"` by default).
    pub(crate) cookie_name: String,
    /// When `true`, honors the configured preference cookie ahead of `Accept-Language`.
    #[get(type(copy))]
    pub(crate) enable_cookie_override: bool,
    /// When `true`, emits `Set-Cookie` to persist explicit or negotiated locale preferences.
    #[get(type(copy))]
    pub(crate) persist_cookie: bool,
    /// `Max-Age` in seconds stamped on persisted preference cookies.
    #[get(type(copy))]
    pub(crate) cookie_max_age_secs: u64,
    /// When `true`, appends `; Secure` to persisted preference cookies.
    #[get(type(copy))]
    pub(crate) cookie_secure: bool,
    /// Explicit query-parameter override name (`"lang"` by default).
    pub(crate) query_param: String,
    /// When `true`, honors the configured query parameter ahead of cookies and `Accept-Language`.
    #[get(type(copy))]
    pub(crate) enable_query_override: bool,
    /// When `true`, removes the override query parameter from the redirect `Location` URL.
    #[get(type(copy))]
    pub(crate) strip_override_query_param: bool,
    /// When `true`, preserves remaining query parameters on redirect targets.
    #[get(type(copy))]
    pub(crate) preserve_query_string: bool,
    /// When `true`, only redirects safe `GET` and `HEAD` requests (skips `POST`/`PUT`/`DELETE`).
    #[get(type(copy))]
    pub(crate) only_safe_methods: bool,
    /// When `true`, skips redirecting requests whose `User-Agent` matches a configured bot token.
    #[get(type(copy))]
    pub(crate) skip_bots: bool,
    /// Case-insensitive `User-Agent` substrings identifying search or AI crawlers.
    pub(crate) bot_tokens: Vec<String>,
    /// Segment-bounded path prefixes excluded from redirect (e.g. `"/api"`, `"/assets"`).
    pub(crate) excluded_paths: Vec<String>,
    /// Case-insensitive static asset file extensions excluded from redirect (e.g. `".css"`).
    pub(crate) excluded_extensions: Vec<String>,
    /// When `true`, merges `Accept-Language` (and `Cookie` when enabled) into response `Vary`.
    #[get(type(copy))]
    pub(crate) emit_vary: bool,
    /// When `true`, stamps `Content-Language` on outgoing responses and redirects.
    #[get(type(copy))]
    pub(crate) emit_content_language: bool,
    /// When `true`, stamps `X-Negotiated-Language` diagnostic headers on responses and redirects.
    #[get(type(copy))]
    pub(crate) emit_diagnostic_header: bool,
}

/// Per-request negotiation and redirect summary stashed in [`Context`] under [`ACCEPT_LANGUAGE_REDIRECT_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct AcceptLanguageRedirectSummary {
    /// Final decision taken for the request.
    #[get(type(copy))]
    pub(crate) decision: AcceptLanguageRedirectDecision,
    /// Source signal that selected the negotiated locale.
    #[get(type(copy))]
    pub(crate) match_source: AcceptLanguageMatchSource,
    /// Canonical BCP 47 locale tag selected for the request.
    pub(crate) negotiated_locale: String,
    /// Fixed-point quality factor (`0..=1000`) associated with the selected locale.
    #[get(type(copy))]
    pub(crate) quality_milli: u16,
    /// Target redirect URL when a redirect was issued or simulated in `MonitorOnly` mode.
    pub(crate) redirect_location: Option<String>,
    /// HTTP status code (`301`/`302`/`307`/`308`) when redirected.
    #[get(type(copy))]
    pub(crate) redirect_status: Option<usize>,
    /// `true` when the response hook should persist the locale cookie via `Set-Cookie`.
    #[get(type(copy))]
    pub(crate) should_persist_cookie: bool,
    /// `true` when processing was bypassed via disabled state, method, path, bot, or manual bypass.
    #[get(type(copy))]
    pub(crate) bypassed: bool,
}

/// Point-in-time aggregated lock-free telemetry snapshot returned by [`AcceptLanguageRedirectEngine::stats`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct AcceptLanguageRedirectStats {
    /// Total requests evaluated by [`AcceptLanguageRedirectEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total responses evaluated by [`AcceptLanguageRedirectEngine`].
    #[get(type(copy))]
    pub(crate) total_responses: u64,
    /// Redirect responses issued (`301`/`302`/`307`/`308`).
    #[get(type(copy))]
    pub(crate) redirects_issued: u64,
    /// Requests already targeting a localized URL prefix or subdomain (loop prevented).
    #[get(type(copy))]
    pub(crate) already_localized: u64,
    /// Requests handled in `RewriteHeaderOnly` mode.
    #[get(type(copy))]
    pub(crate) header_only_rewrites: u64,
    /// Negotiations resolved via explicit query-parameter override.
    #[get(type(copy))]
    pub(crate) query_overrides: u64,
    /// Negotiations resolved via explicit locale cookie override.
    #[get(type(copy))]
    pub(crate) cookie_overrides: u64,
    /// Negotiations matched from `Accept-Language` (exact, script, primary, or wildcard).
    #[get(type(copy))]
    pub(crate) accept_language_matches: u64,
    /// Negotiations falling back to `default_locale`.
    #[get(type(copy))]
    pub(crate) default_fallbacks: u64,
    /// Requests bypassed because the engine is disabled.
    #[get(type(copy))]
    pub(crate) bypass_disabled: u64,
    /// Requests bypassed because the HTTP method was non-safe.
    #[get(type(copy))]
    pub(crate) bypass_method: u64,
    /// Requests bypassed via excluded path prefix or static extension.
    #[get(type(copy))]
    pub(crate) bypass_excluded_path: u64,
    /// Requests bypassed because `User-Agent` matched a bot/crawler token.
    #[get(type(copy))]
    pub(crate) bypass_bot: u64,
    /// Requests bypassed via [`AcceptLanguageRedirectPlugin::bypass_request`].
    #[get(type(copy))]
    pub(crate) bypass_manual: u64,
    /// Redirects simulated without mutating traffic in `MonitorOnly` mode.
    #[get(type(copy))]
    pub(crate) monitor_would_redirect: u64,
    /// Preference cookies persisted via `Set-Cookie`.
    #[get(type(copy))]
    pub(crate) cookies_persisted: u64,
}

/// Thread-safe cloneable handle to a compiled [`AcceptLanguageRedirectEngine`].
#[derive(Clone)]
pub struct AcceptLanguageRedirectEngine {
    /// Shared immutable compiled configuration, lookup tables, and 32-stripe atomic telemetry.
    pub(crate) inner: Arc<AcceptLanguageRedirectEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-accept-language-redirect`.
pub struct AcceptLanguageRedirectPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-179`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-179)]
pub struct AcceptLanguageRedirectRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-87`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-87)]
pub struct AcceptLanguageRedirectResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct AcceptLanguageRedirectTelemetryStripe {
    /// Total evaluated requests.
    pub(crate) total_requests: AtomicU64,
    /// Total evaluated responses.
    pub(crate) total_responses: AtomicU64,
    /// Issued redirects.
    pub(crate) redirects_issued: AtomicU64,
    /// Already-localized URL requests.
    pub(crate) already_localized: AtomicU64,
    /// `RewriteHeaderOnly` requests.
    pub(crate) header_only_rewrites: AtomicU64,
    /// Query-parameter override matches.
    pub(crate) query_overrides: AtomicU64,
    /// Cookie override matches.
    pub(crate) cookie_overrides: AtomicU64,
    /// `Accept-Language` matches.
    pub(crate) accept_language_matches: AtomicU64,
    /// Default locale fallbacks.
    pub(crate) default_fallbacks: AtomicU64,
    /// Disabled bypasses.
    pub(crate) bypass_disabled: AtomicU64,
    /// Method bypasses.
    pub(crate) bypass_method: AtomicU64,
    /// Excluded path/extension bypasses.
    pub(crate) bypass_excluded_path: AtomicU64,
    /// Bot/crawler bypasses.
    pub(crate) bypass_bot: AtomicU64,
    /// Manual bypasses.
    pub(crate) bypass_manual: AtomicU64,
    /// `MonitorOnly` simulated redirects.
    pub(crate) monitor_would_redirect: AtomicU64,
    /// Persisted `Set-Cookie` emissions.
    pub(crate) cookies_persisted: AtomicU64,
}

/// Compiled supported BCP 47 locale entry with pre-split primary and script prefixes.
#[derive(Clone, Debug)]
pub(crate) struct CompiledLocaleEntry {
    /// Canonical display/header BCP 47 tag as configured (e.g. `"zh-Hans"`).
    pub(crate) canonical: String,
    /// Lowercase normalized BCP 47 tag used for URL slugs and matching (e.g. `"zh-hans"`).
    pub(crate) lower: String,
    /// Lowercase primary language subtag (e.g. `"zh"`).
    pub(crate) primary: String,
    /// Optional lowercase `primary-script` prefix when the locale carries an ISO 15924 script subtag (e.g. `"zh-hans"`).
    pub(crate) primary_script: Option<String>,
}

/// Compiled exclusion table accelerated by 256-bit first-byte and last-byte prefilter masks.
pub(crate) struct CompiledExclusionTable {
    /// Normalized lowercase excluded path prefixes starting with `/`.
    pub(crate) paths: Box<[String]>,
    /// 256-bit prefilter mask keyed by the byte immediately following the leading `/` (lowercased).
    pub(crate) path_first_byte_mask: [u64; 4],
    /// `true` when root `"/"` is explicitly listed in `paths`.
    pub(crate) has_root_path: bool,
    /// Normalized lowercase excluded static extensions starting with `.`.
    pub(crate) extensions: Box<[String]>,
    /// 256-bit prefilter mask keyed by the last ASCII-lowercased byte of each extension.
    pub(crate) ext_last_byte_mask: [u64; 4],
    /// Normalized lowercase bot/crawler `User-Agent` tokens.
    pub(crate) bot_tokens: Box<[String]>,
}

/// Deferred redirect payload stashed in [`Context`] when `try_handle_sync` hands off wire emission to `handle`.
#[derive(Clone, Debug)]
pub(crate) struct PendingRedirectPayload {
    /// Safe validated redirect `Location` URL.
    pub(crate) location: String,
    /// Negotiated canonical BCP 47 locale tag.
    pub(crate) locale: String,
    /// Whether to also stamp `Set-Cookie` on the redirect response.
    pub(crate) persist_cookie: bool,
}

/// Immutable compiled state shared across threads inside [`AcceptLanguageRedirectEngine`].
pub(crate) struct AcceptLanguageRedirectEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Operating mode.
    pub(crate) mode: AcceptLanguageRedirectMode,
    /// Routing strategy.
    pub(crate) strategy: AcceptLanguageRoutingStrategy,
    /// Redirect status code.
    pub(crate) redirect_status: AcceptLanguageRedirectStatus,
    /// Compiled supported locales.
    pub(crate) locales: Box<[CompiledLocaleEntry]>,
    /// 256-bit prefilter mask keyed by the first byte of each supported locale slug.
    pub(crate) locale_first_byte_mask: [u64; 4],
    /// Index of the configured default locale in `locales`.
    pub(crate) default_idx: usize,
    /// Lowercase base domain for `Subdomain` strategy.
    pub(crate) subdomain_base_domain: String,
    /// Scheme string for `Subdomain` strategy.
    pub(crate) subdomain_scheme: String,
    /// Explicit cookie override name.
    pub(crate) cookie_name: String,
    /// Cookie override toggle.
    pub(crate) enable_cookie_override: bool,
    /// Sticky cookie persistence toggle.
    pub(crate) persist_cookie: bool,
    /// Cookie `Max-Age` seconds.
    pub(crate) cookie_max_age_secs: u64,
    /// Cookie `Secure` attribute toggle.
    pub(crate) cookie_secure: bool,
    /// Explicit query override parameter name.
    pub(crate) query_param: String,
    /// Query override toggle.
    pub(crate) enable_query_override: bool,
    /// Strip override query param from redirect URL toggle.
    pub(crate) strip_override_query_param: bool,
    /// Preserve remaining query string toggle.
    pub(crate) preserve_query_string: bool,
    /// Restrict redirects to `GET`/`HEAD` toggle.
    pub(crate) only_safe_methods: bool,
    /// Skip bots/crawlers toggle.
    pub(crate) skip_bots: bool,
    /// Compiled exclusion table.
    pub(crate) exclusions: CompiledExclusionTable,
    /// `Vary` response stamping toggle.
    pub(crate) emit_vary: bool,
    /// `Content-Language` stamping toggle.
    pub(crate) emit_content_language: bool,
    /// `X-Negotiated-Language` stamping toggle.
    pub(crate) emit_diagnostic_header: bool,
    /// 32-stripe cache-line-aligned atomic telemetry array.
    pub(crate) telemetry: TelemetryStripeArray,
}
