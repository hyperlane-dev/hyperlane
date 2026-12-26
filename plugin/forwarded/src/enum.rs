/// Operating mode controlling header sanitization on untrusted peers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ForwardedMode {
    /// Strips spoofed forwarding headers from untrusted peers when configured.
    #[default]
    Enforce,
    /// Resolves attributes and records telemetry without mutating incoming request headers.
    Monitor,
}

/// Precedence policy deciding the order in which forwarding headers are evaluated.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ForwardedPrecedence {
    /// Evaluates RFC 7239 `Forwarded` first, falling back to `X-Forwarded-*` / `X-Real-IP`.
    #[default]
    Rfc7239First,
    /// Evaluates `X-Forwarded-*` / `X-Real-IP` first, falling back to RFC 7239 `Forwarded`.
    XForwardedFirst,
    /// Evaluates only RFC 7239 `Forwarded` headers.
    Rfc7239Only,
    /// Evaluates only legacy `X-Forwarded-*` / `X-Real-IP` headers.
    XForwardedOnly,
}

/// Built-in trusted proxy network presets compiled into IPv4/IPv6 bitmask matchers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TrustedProxyPreset {
    /// Trusts only loopback interfaces (`127.0.0.0/8`, `::1/128`).
    #[default]
    LoopbackOnly,
    /// Trusts loopback plus RFC 1918 IPv4 (`10/8`, `172.16/12`, `192.168/16`), ULA (`fc00::/7`), and link-local (`fe80::/10`).
    PrivateRfc1918,
    /// Trusts only the explicit CIDR entries supplied in `custom_cidrs`.
    CustomCidrs,
}

/// Source from which the client forwarding metadata was resolved.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ForwardedSource {
    /// No forwarding header was trusted; direct socket peer address was used.
    #[default]
    DirectPeer,
    /// Resolved from RFC 7239 `Forwarded` header.
    Rfc7239,
    /// Resolved from `X-Forwarded-For` (with optional `X-Forwarded-Proto`/`X-Forwarded-Host`).
    XForwardedFor,
    /// Resolved from `X-Real-IP` fallback (with optional `X-Forwarded-Proto`/`X-Forwarded-Host`).
    XRealIp,
}

/// Configuration validation errors returned by [`ForwardedEngine::compile`] and [`CidrRange::parse`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ForwardedError {
    /// Supplied CIDR string could not be parsed as an IP address or `ip/prefix`.
    InvalidCidr(String),
    /// Supplied CIDR prefix length exceeded `/32` (IPv4) or `/128` (IPv6).
    InvalidPrefixLength(String),
    /// Configured `max_trusted_hops` was zero.
    InvalidMaxHops,
}
