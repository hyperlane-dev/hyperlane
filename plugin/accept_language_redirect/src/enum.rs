/// Operating mode controlling how [`AcceptLanguageRedirectEngine`](crate::AcceptLanguageRedirectEngine) acts on negotiated locales.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AcceptLanguageRedirectMode {
    /// Emit an HTTP `301`/`302`/`307`/`308` redirect to the negotiated localized URL (default).
    #[default]
    Redirect,
    /// Never redirect; stamp `Content-Language`, `X-Negotiated-Language`, and `Vary` headers on responses.
    RewriteHeaderOnly,
    /// Evaluate negotiation and record telemetry/summary without redirecting or mutating headers.
    MonitorOnly,
}

/// URL localization strategy used when constructing redirect targets and detecting already-localized requests.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AcceptLanguageRoutingStrategy {
    /// Prefix paths with `/<locale-slug>` (e.g. `/docs` -> `/en/docs`, default).
    #[default]
    PathPrefix,
    /// Route to `<locale-slug>.<base_domain>` (e.g. `example.com/docs` -> `https://en.example.com/docs`).
    Subdomain,
}

/// HTTP redirect status code emitted by [`AcceptLanguageRedirectMode::Redirect`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AcceptLanguageRedirectStatus {
    /// `302 Found` (default for language negotiation redirects).
    #[default]
    Found,
    /// `307 Temporary Redirect` preserving HTTP method and body.
    TemporaryRedirect,
    /// `301 Moved Permanently`.
    MovedPermanently,
    /// `308 Permanent Redirect` preserving HTTP method and body.
    PermanentRedirect,
}

/// Signal that determined the negotiated locale for a request.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AcceptLanguageMatchSource {
    /// Locale selected from the explicit query parameter override (e.g. `?lang=de`).
    QueryParam,
    /// Locale selected from the explicit user preference cookie (e.g. `hl_lang=fr`).
    Cookie,
    /// Exact BCP 47 tag match from the `Accept-Language` header.
    AcceptLanguageExact,
    /// Primary-plus-script subtag prefix fallback match (e.g. `zh-Hans-CN` -> `zh-Hans`).
    AcceptLanguageScriptFallback,
    /// Primary language subtag fallback match (e.g. `en-GB` -> `en`).
    AcceptLanguagePrimaryFallback,
    /// Wildcard `*` range in `Accept-Language` resolving to the default locale.
    AcceptLanguageWildcard,
    /// Configured default locale used because no header/override matched.
    #[default]
    DefaultFallback,
    /// Request URL already carried a supported locale prefix or subdomain.
    AlreadyLocalized,
}

/// Outcome recorded in [`AcceptLanguageRedirectSummary`](crate::AcceptLanguageRedirectSummary).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AcceptLanguageRedirectDecision {
    /// Request passed through unchanged without redirect or header rewrite.
    #[default]
    Passthrough,
    /// Redirect response was emitted to the negotiated localized URL.
    Redirected,
    /// Request URL was already localized; no redirect issued to prevent loops.
    AlreadyLocalized,
    /// Negotiation succeeded in `RewriteHeaderOnly` mode; response headers stamped without redirect.
    RewrittenHeaderOnly,
    /// Negotiation would have redirected, but `MonitorOnly` mode suppressed the redirect.
    MonitorWouldRedirect,
    /// Bypassed because the engine is disabled.
    BypassDisabled,
    /// Bypassed because the HTTP method is outside the safe redirect method set (`GET`/`HEAD`).
    BypassMethod,
    /// Bypassed because the request path matched an excluded prefix or static file extension.
    BypassExcludedPath,
    /// Bypassed because the `User-Agent` matched a configured bot or crawler token.
    BypassBotCrawler,
    /// Bypassed explicitly via [`AcceptLanguageRedirectPlugin::bypass_request`](crate::AcceptLanguageRedirectPlugin::bypass_request).
    BypassManual,
}

/// Five built-in enterprise configuration presets for [`AcceptLanguageRedirectConfig`](crate::AcceptLanguageRedirectConfig).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcceptLanguageRedirectPreset {
    /// Global multilingual site using `/en`, `/zh-hans`, `/ja`, `/de`, `/fr` path prefixes and `302 Found`.
    PrefixGlobalSite,
    /// E-commerce storefront persisting user locale preferences via sticky `Set-Cookie` on override/negotiation.
    CookieStickyStorefront,
    /// SEO-hardened multilingual site skipping search and AI crawlers, `robots.txt`, sitemaps, and static assets.
    BotSafeSeo,
    /// API gateway mode negotiating locale without redirects and stamping `Content-Language`, `X-Negotiated-Language`, and `Vary`.
    HeaderOnlyApi,
    /// Dry-run `MonitorOnly` preset recording full negotiation summaries and telemetry without mutating responses.
    MonitorAudit,
}

/// Configuration and lifecycle errors returned by [`AcceptLanguageRedirectEngine`](crate::AcceptLanguageRedirectEngine) and [`AcceptLanguageRedirectPlugin`](crate::AcceptLanguageRedirectPlugin).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcceptLanguageRedirectError {
    /// Configured supported locales list was empty.
    EmptySupportedLocales,
    /// A configured locale tag failed BCP 47 syntax validation.
    InvalidLocaleTag(String),
    /// Two configured locale entries normalized to the same tag or slug.
    DuplicateLocaleTag(String),
    /// Configured `default_locale` was not found among `supported_locales`.
    DefaultLocaleNotSupported(String),
    /// `Subdomain` routing was selected with an empty or invalid `base_domain`.
    InvalidSubdomainBaseDomain(String),
    /// Configured `cookie_name` was invalid when cookie override/persistence is enabled.
    InvalidCookieName(String),
    /// Configured `query_param` was invalid when query override is enabled.
    InvalidQueryParamName(String),
    /// An excluded path prefix was empty or lacked a leading `/`.
    InvalidExcludedPath(String),
    /// Global [`AcceptLanguageRedirectPlugin::init`](crate::AcceptLanguageRedirectPlugin::init) was invoked twice.
    AlreadyInitialized,
}
