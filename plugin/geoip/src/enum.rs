/// Enforcement mode governing how [`GeoIpEngine`] reacts to policy violations.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum GeoIpMode {
    /// Actively blocks violating requests with the configured frozen rejection response (`451`/`403`).
    #[default]
    Enforce,
    /// Evaluates GeoIP policy, stores [`GeoLookup`] and enriches headers, and records `MonitoredBlocked` without rejecting.
    Monitor,
    /// Performs GeoIP lookup, stores [`GeoLookup`], and enriches headers while skipping allow/deny rejection.
    EnrichOnly,
}

/// Specific policy reason explaining why a request was blocked or flagged in monitor mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GeoBlockReason {
    /// Client country matched the configured country denylist.
    CountryDenied,
    /// Client country was not present in the configured country allowlist.
    CountryNotAllowed,
    /// Client continent matched the configured continent denylist mask.
    ContinentDenied,
    /// Client continent was not present in the configured continent allowlist mask.
    ContinentNotAllowed,
    /// Client ASN matched the configured ASN denylist.
    AsnDenied,
    /// Client ASN was not present in the configured ASN allowlist.
    AsnNotAllowed,
    /// Client network risk flags intersected the configured `deny_flags` bitmask.
    RiskFlagDenied,
    /// Client IP had no matching CIDR entry in the GeoIP database while `block_unknown_geo` was enabled.
    UnknownGeo,
    /// Client IP could not be determined from peer socket or trusted headers while `block_unknown_ip` was enabled.
    UnknownClientIp,
}

/// Policy evaluation decision produced by [`GeoIpEngine::evaluate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GeoDecision {
    /// Request satisfied all configured GeoIP and ASN policies.
    Allowed,
    /// Request was skipped due to route or HTTP method scoping.
    Exempted,
    /// Request violated policy while operating in [`GeoIpMode::Monitor`].
    MonitoredBlocked(GeoBlockReason),
    /// Request violated policy while operating in [`GeoIpMode::Enforce`] and must be rejected.
    Blocked(GeoBlockReason),
}

/// Compact IPv4 or IPv6 CIDR network prefix with canonical host-bit masking.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum GeoCidr {
    /// Canonical IPv4 CIDR network (`addr` masked to `prefix_len` leading bits, `0..=32`).
    V4 {
        /// Masked big-endian IPv4 network address.
        addr: u32,
        /// Prefix length in bits (`0..=32`).
        prefix_len: u8,
    },
    /// Canonical IPv6 CIDR network (`addr` masked to `prefix_len` leading bits, `0..=128`).
    V6 {
        /// Masked big-endian IPv6 network address.
        addr: u128,
        /// Prefix length in bits (`0..=128`).
        prefix_len: u8,
    },
}

/// Configuration and initialization errors returned by [`GeoIpEngine::compile`] and [`GeoIpPlugin::init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GeoIpError {
    /// A CIDR specification failed strict IPv4/IPv6 prefix parsing.
    InvalidCidr(String),
    /// A country code was not a valid 2-character ASCII alphabetic ISO-3166-1 alpha-2 code.
    InvalidCountryCode(String),
    /// A continent code was not one of `AF`, `AN`, `AS`, `EU`, `NA`, `OC`, or `SA`.
    InvalidContinentCode(String),
    /// A configured route path or prefix did not start with `/` or contained control characters.
    InvalidPath(String),
    /// A configured enrichment header name was empty or contained invalid HTTP token bytes.
    InvalidHeaderName(String),
    /// A configured header value (such as `reject_content_type`) contained control characters.
    InvalidHeaderValue(String),
    /// Distinct [`GeoRecord`] entries exceeded [`MAX_GEO_RECORDS`].
    TooManyRecords(usize),
    /// [`GeoIpPlugin::init`] was invoked more than once.
    AlreadyInitialized,
}
