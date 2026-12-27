use super::*;

/// Curated enterprise SEO presets for [`LinkCanonicalConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum LinkCanonicalPreset {
    /// Enforces HTTPS canonical URLs, strips trailing slashes (preserving `"/"`), and strips all query parameters.
    #[default]
    StrictSeoHttps,
    /// Enforces HTTPS canonical URLs, preserves trailing slashes, and strips common tracking query parameters (`utm_*`, `fbclid`, `gclid`, etc.).
    StripTrackingParams,
    /// Emits canonical `Link` headers exclusively on non-HTML responses (PDFs, images, APIs) where HTML `<link>` tags are unavailable.
    NonHtmlAssetsOnly,
    /// Computes and records canonical URLs in [`LinkCanonicalSummary`] and optional `X-Canonical-Source` without writing the `Link` header.
    AuditOnly,
    /// Pass-through disabled profile leaving all requests and responses untouched.
    Disabled,
}

/// Trailing-slash normalization mode applied to canonical URL paths.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum TrailingSlashMode {
    /// Preserves the normalized request path's trailing slash exactly as received.
    Preserve,
    /// Strips trailing slashes from non-root paths while preserving `"/"`.
    #[default]
    Strip,
    /// Appends a single trailing slash to non-root paths that do not already end with `'/'`.
    Append,
}

/// Query-parameter filtering policy applied when constructing canonical URLs.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum QueryParamMode {
    /// Drops all query parameters from canonical URLs.
    #[default]
    StripAll,
    /// Retains only query parameters matching the configured allowlist (supports exact names and trailing `*` prefixes).
    KeepAllowlist(Vec<String>),
    /// Strips query parameters matching the configured denylist (supports exact names and trailing `*` prefixes) and keeps all others.
    StripDenylist(Vec<String>),
    /// Preserves every query parameter in deterministic sorted-key order.
    PreserveAll,
}

/// Response `Content-Type` eligibility filter for stamping canonical `Link` headers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum LinkCanonicalContentTypeFilter {
    /// Stamps canonical `Link` headers regardless of response `Content-Type`.
    #[default]
    All,
    /// Stamps only on HTML, XHTML, PDF, and Office document responses.
    HtmlAndDocs,
    /// Stamps only on non-HTML responses (skipping `text/html` and `application/xhtml+xml`).
    NonHtmlOnly,
}

/// Path matching strategy for [`LinkCanonicalPathRule`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum LinkCanonicalPathMatch {
    /// Matches only the exact normalized request path.
    #[default]
    Exact,
    /// Matches the normalized prefix or any path starting with `prefix/` (segment-bounded).
    Prefix,
}

/// Resolution provenance recorded in [`LinkCanonicalSummary`] and optional `X-Canonical-Source` header.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum LinkCanonicalSource {
    /// Constructed from the default policy.
    #[default]
    Default,
    /// Constructed from a matched [`LinkCanonicalPathRule`].
    PathRule,
    /// Pinned directly from an explicit canonical URL configured on a policy or path rule.
    ExplicitUrl,
    /// Overridden dynamically via [`LinkCanonicalPlugin::override_url_for_request`].
    ManualOverride,
    /// Computed under `audit_only` mode without modifying the response `Link` header.
    AuditOnly,
    /// Request or policy was bypassed.
    Bypassed,
}

/// Validation and lifecycle errors returned by [`LinkCanonicalEngine`] and [`LinkCanonicalPlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LinkCanonicalError {
    /// A configured `base_origin` was not a valid `http://host[:port]` or `https://host[:port]` origin.
    InvalidBaseOrigin(String),
    /// A configured `canonical_host` was empty or contained invalid authority characters.
    InvalidCanonicalHost(String),
    /// A path exclusion or path rule pattern was empty, missing a leading `/`, or contained unsafe characters.
    InvalidPathRule(String),
    /// An explicit canonical URL was not a valid absolute `http(s)` URL or exceeded length limits.
    InvalidExplicitUrl(String),
    /// A query parameter allowlist/denylist entry was empty or contained unsafe characters.
    InvalidQueryParam(String),
    /// A policy status-code range was outside `100..=599` or had `min_status > max_status`.
    InvalidStatusRange(u16, u16),
    /// [`LinkCanonicalPlugin::init`] was called more than once in the same process.
    AlreadyInitialized,
}

/// Compiled query-parameter mode inside [`CompiledCanonicalPolicy`].
#[derive(Clone)]
pub(crate) enum CompiledQueryMode {
    /// Strip all query parameters.
    StripAll,
    /// Keep only parameters matching the compiled allowlist.
    KeepAllowlist(CompiledParamFilter),
    /// Strip parameters matching the compiled denylist.
    StripDenylist(CompiledParamFilter),
    /// Preserve every query parameter.
    PreserveAll,
}
