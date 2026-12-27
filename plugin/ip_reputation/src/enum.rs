use super::*;

/// Validation and initialization errors returned by [`IpReputationPlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IpReputationError {
    /// A configured CIDR block or bare IP address could not be parsed.
    InvalidCidr(String),
    /// A configured threat score exceeded [`MAX_THREAT_SCORE`] (`100`).
    InvalidScore(u8),
    /// Configured `tag`, `challenge`, or `block` score thresholds violated `tag <= challenge <= block <= 100`.
    InvalidThresholds,
    /// A configured excluded path or prefix did not start with `'/'` or contained whitespace/control bytes.
    InvalidPath(String),
    /// A configured response header value (`reject_content_type`) was empty or contained control bytes.
    InvalidHeaderValue(String),
    /// [`IpReputationPlugin::init`] was invoked after the global instance was already installed.
    AlreadyInitialized,
}

/// Tiered enforcement action resolved for an evaluated client IP address.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub enum IpReputationAction {
    /// Permit the request without modification.
    #[default]
    Allow,
    /// Permit the request after injecting `X-IP-Reputation-Score` and `X-IP-Reputation-Categories`.
    TagOnly,
    /// Short-circuit the request with a frozen challenge response (`429` or `403` + `Retry-After`).
    Challenge,
    /// Short-circuit the request with a frozen `403 Forbidden` wire response.
    Block,
}

/// HTTP status code emitted when [`IpReputationAction::Challenge`] short-circuits a request.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum IpReputationChallengeStatus {
    /// Emit `429 Too Many Requests` with `Retry-After`.
    #[default]
    TooManyRequests,
    /// Emit `403 Forbidden` with `Retry-After`.
    Forbidden,
}

/// Built-in enterprise configuration presets for [`IpReputationConfig::from_preset`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpReputationPreset {
    /// Blocks Tor/Botnet/Scanner/Abuse, challenges VPN/Proxy, tags Datacenter traffic.
    StrictApiPerimeter,
    /// Blocks Tor and Botnet nodes while challenging scanners/abuse and tagging proxies/VPNs.
    BlockTorAndBotnets,
    /// Tags anonymous proxies, Tor, VPNs, and datacenters without blocking traffic.
    TagAnonymousProxies,
    /// Aggressive checkout defense using `403` challenges and diagnostic response headers.
    HighSecurityCheckout,
    /// Non-blocking dry-run audit preset recording full telemetry and diagnostic action headers.
    MonitorAudit,
}

/// Staged short-circuit wire action passed from `try_handle_sync` to async `handle`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PendingWireAction {
    /// Emit frozen `Challenge` wire frame (`429` or `403` + `Retry-After`).
    Challenge,
    /// Emit frozen `Block` (`403 Forbidden`) wire frame.
    Block,
}

/// Compiled IPv6 threat reputation interval lookup index.
#[derive(Clone, Debug)]
pub(crate) enum V6ThreatIndex {
    /// No IPv6 threat intervals configured.
    Empty,
    /// Compact sorted disjoint interval slice (`<= V6_INLINE_THRESHOLD`).
    Inline(Box<[V6ThreatInterval]>),
    /// `/8` radix CSR table of sorted disjoint intervals (`> V6_INLINE_THRESHOLD`).
    Radix(V6ThreatRadixCsr),
}

/// Compiled IPv6 boolean CIDR membership index for allowlists and trusted proxies.
#[derive(Clone, Debug)]
pub(crate) enum V6CidrIndex {
    /// No IPv6 CIDRs configured.
    Empty,
    /// Compact sorted disjoint interval slice (`<= V6_INLINE_THRESHOLD`).
    Inline(Box<[(u128, u128)]>),
    /// `/8` radix CSR table of sorted disjoint intervals (`> V6_INLINE_THRESHOLD`).
    Radix(V6CidrRadixCsr),
}

/// Parsed CIDR network normalized into an inclusive IPv4 or IPv6 integer range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ParsedCidrRange {
    /// Inclusive IPv4 range `(start, end, prefix_len)`.
    V4(u32, u32, u8),
    /// Inclusive IPv6 range `(start, end)`.
    V6(u128, u128),
}
