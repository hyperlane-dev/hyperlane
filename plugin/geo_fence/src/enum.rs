/// Geographic perimeter evaluation mode.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum GeoFenceMode {
    /// Permits only clients matching the configured countries, continents, or ASNs.
    AllowList,
    /// Blocks clients matching the configured countries, continents, or ASNs; permits all others.
    #[default]
    DenyList,
}

/// Enforcement action executed when a client triggers a geo-fence perimeter rule.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum GeoFenceAction {
    /// Admits the request without modification.
    Allow,
    /// Admits the request and injects `X-Geo-Fence-Status`, `X-Geo-Country`, `X-Geo-Continent`, and `X-Geo-Policy`.
    TagOnly,
    /// Redirects the client with `302`/`307` and a `Location` header to a regional endpoint.
    Redirect,
    /// Rejects the request with `403`/`451` and a configurable verification challenge header.
    Challenge,
    /// Rejects the request with `451 Unavailable For Legal Reasons` or `403 Forbidden`.
    #[default]
    Block,
}

/// Policy applied when a request carries no valid geographic identity (or arrives via an untrusted proxy).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum UnknownCountryPolicy {
    /// Allows requests with unknown geographic identity without tagging.
    #[default]
    Allow,
    /// Allows requests with unknown geographic identity and tags them with `XX`.
    TagOnly,
    /// Blocks requests with unknown geographic identity using the active policy's enforcement action.
    Block,
}

/// Seven standard geographic continent codes represented in the 7-bit continent bitmask.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum GeoContinent {
    /// Africa (`AF`).
    Af,
    /// Antarctica (`AN`).
    An,
    /// Asia (`AS`).
    As,
    /// Europe (`EU`).
    Eu,
    /// North America (`NA`).
    Na,
    /// Oceania (`OC`).
    Oc,
    /// South America (`SA`).
    Sa,
}

/// Final outcome recorded for a single request in [`crate::GeoFenceSummary`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum GeoFenceOutcome {
    /// Request permitted cleanly by the perimeter policy.
    #[default]
    Allowed,
    /// Request permitted and tagged with geographic identity headers.
    Tagged,
    /// Request redirected to a regional URL (`302`/`307`).
    Redirected,
    /// Request challenged with `403`/`451` and a custom challenge header.
    Challenged,
    /// Request blocked with `451`/`403`.
    Blocked,
    /// Request violated perimeter policy but was permitted in `monitor_only` dry-run mode.
    Monitored,
    /// Request bypassed geo-fence evaluation via an exact or prefix path exclusion.
    Excluded,
}

/// Validation and initialization errors returned by [`crate::GeoFencePlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GeoFenceError {
    /// Country code is not a valid 2-letter ASCII ISO-3166-1 alpha-2 code.
    InvalidCountryCode(String),
    /// Trusted-proxy CIDR entry is syntactically invalid.
    InvalidCidr(String),
    /// Configured header name or value contains illegal characters or is empty.
    InvalidHeader(String),
    /// Configured path or prefix rule does not start with `/` or contains control bytes.
    InvalidPath(String),
    /// Redirect action lacks a valid `redirect_url` or uses an unsupported status code.
    InvalidRedirect(String),
    /// Block or challenge status code is outside the supported set (`403` or `451`).
    InvalidStatusCode(u16),
    /// Policy name is empty or contains non-printable ASCII characters.
    InvalidPolicyName(String),
    /// Global [`crate::GeoFencePlugin`] was already initialized.
    AlreadyInitialized,
}
