/// Validation and lifecycle errors returned by [`StrictOriginCheckEngine`] and [`StrictOriginCheckPlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StrictOriginCheckError {
    /// A configured trusted origin or wildcard subdomain pattern was malformed.
    InvalidTrustedOrigin(String),
    /// A configured excluded path or prefix was empty, missing a leading `/`, or contained unsafe bytes.
    InvalidPathRule(String),
    /// A configured rejection HTTP status code fell outside `400..=599`.
    InvalidRejectStatus(usize),
    /// A configured rejection `Content-Type` header value was empty or contained unsafe control bytes.
    InvalidHeaderValue(String),
    /// The configured `checked_methods` bitmask was empty while the plugin was enabled.
    EmptyMethodMask,
    /// [`StrictOriginCheckPlugin::init`] was called more than once in the same process.
    AlreadyInitialized,
}

/// Supported HTTP origin URI schemes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum OriginScheme {
    /// Cleartext HTTP (`http`, default port `80`).
    Http,
    /// Encrypted HTTPS (`https`, default port `443`).
    Https,
}

/// Typed representation of the W3C `Sec-Fetch-Site` request header.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FetchSiteToken {
    /// Exact same scheme, host, and port (`same-origin`).
    SameOrigin,
    /// Same registrable site (`same-site`).
    SameSite,
    /// Distinct cross-site origin (`cross-site`).
    CrossSite,
    /// Direct user-initiated action (`none`).
    None,
    /// Unrecognized `Sec-Fetch-Site` value.
    Unknown,
}

/// Predefined enterprise cross-origin / CSRF origin verification profiles.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum StrictOriginCheckPreset {
    /// Strict same-origin enforcement on state-changing methods (`POST`/`PUT`/`PATCH`/`DELETE`), requiring origin proof and rejecting `same-site` and cross-site requests.
    #[default]
    StrictSameOrigin,
    /// Permits `same-origin`, `same-site`, and configured `trusted_origins` on state-changing methods while rejecting cross-site and null origins.
    SameSiteWithTrustedOrigins,
    /// Enforces strict origin checks on browser mutations while allowing non-browser API clients that send neither `Origin`/`Referer`/`Sec-Fetch-Site` nor `Cookie`.
    BrowserMutationsOnly,
    /// Audit-only mode that evaluates every rule, records telemetry, and emits `X-Origin-Check-Action` without blocking traffic.
    AuditOnly,
    /// Zero-work pass-through mode disabling request checks and response stamping.
    Disabled,
}

/// Policy evaluation decision produced by [`StrictOriginCheckEngine::evaluate`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum StrictOriginCheckDecision {
    /// Allowed because the plugin configuration is disabled.
    #[default]
    AllowDisabled,
    /// Allowed because the request HTTP method is outside `checked_methods`.
    AllowSafeMethod,
    /// Allowed because the request path matched `excluded_paths` or `excluded_prefixes`.
    AllowExcludedPath,
    /// Allowed because the active request was explicitly bypassed via [`StrictOriginCheckPlugin::bypass_request`].
    AllowBypassed,
    /// Allowed because `Origin`, `Referer`, or `Sec-Fetch-Site: same-origin` proved same-origin with the target host.
    AllowSameOrigin,
    /// Allowed because `Origin` or `Referer` matched a configured trusted exact or wildcard origin.
    AllowTrustedOrigin,
    /// Allowed because `Sec-Fetch-Site: same-site` is permitted by policy.
    AllowSameSite,
    /// Allowed because the request lacked browser origin headers and `Cookie` while `allow_missing_when_non_browser` is enabled.
    AllowNonBrowser,
    /// Allowed because origin headers were absent while `require_origin_on_unsafe` is disabled.
    AllowMissingOrigin,
    /// Blocked because the request supplied `Origin: null`.
    BlockNullOrigin,
    /// Blocked because `Sec-Fetch-Site` reported `cross-site` or disallowed `same-site` / unknown site.
    BlockCrossSiteFetch,
    /// Blocked because the `Origin` header did not match the target host or any trusted origin.
    BlockUntrustedOrigin,
    /// Blocked because the `Origin` header could not be parsed as a valid `http`/`https` origin.
    BlockInvalidOrigin,
    /// Blocked because the fallback `Referer` origin did not match the target host or any trusted origin.
    BlockUntrustedReferer,
    /// Blocked because the fallback `Referer` header could not be parsed as a valid `http`/`https` URL origin.
    BlockInvalidReferer,
    /// Blocked because an unsafe request omitted `Origin`, `Referer`, and `Sec-Fetch-Site` while origin verification is required.
    BlockMissingOrigin,
}
