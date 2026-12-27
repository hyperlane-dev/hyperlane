use super::*;

/// RFC 7838 `Alt-Svc` directive determining what header value is advertised.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum AltSvcDirective {
    /// Advertise one or more alternative service entries (e.g. `h3=":443"; ma=86400`).
    Services(Vec<AltSvcEntry>),
    /// Emit `Alt-Svc: clear` to invalidate all cached alternative services for the origin.
    Clear,
    /// Suppress emitting the `Alt-Svc` response header.
    #[default]
    Disabled,
}

/// Curated RFC 7838 HTTP Alternative Services configuration presets.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum AltSvcPreset {
    /// Standard HTTP/3 advertisement (`h3=":443"; ma=86400`), skipping responses already on HTTP/3.
    #[default]
    Http3Standard,
    /// Long-lived persistent HTTP/3 advertisement (`h3=":443"; ma=2592000; persist=1`).
    Http3Persistent,
    /// Origin-wide cache invalidation (`Alt-Svc: clear`).
    ClearAltSvc,
    /// Disables `Alt-Svc` header emission completely.
    Disabled,
}

/// Path matching strategy for [`AltSvcPathRule`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum AltSvcPathMatch {
    /// Matches only the exact normalized request path.
    #[default]
    Exact,
    /// Matches the prefix or any path starting with `prefix/` (segment-bounded).
    Prefix,
}

/// Enforcement mode for the optional inbound `Alt-Used` authority allowlist guard.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum AltUsedGuardMode {
    /// Inbound `Alt-Used` guard is disabled (zero-overhead default).
    #[default]
    Disabled,
    /// Evaluates inbound `Alt-Used` headers and records telemetry/decisions without blocking requests.
    ReportOnly,
    /// Rejects disallowed or malformed `Alt-Used` headers with the configured status (default `421 Misdirected Request`).
    Enforce,
}

/// Decision recorded by the inbound `Alt-Used` authority guard for one request.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum AltUsedDecision {
    /// Inbound `Alt-Used` guard is disabled.
    #[default]
    GuardDisabled,
    /// Request omitted `Alt-Used` and `allow_missing_alt_used` is enabled.
    AllowedMissing,
    /// Inbound `Alt-Used` authority matched the request `Host` header.
    AllowedSameHost,
    /// Inbound `Alt-Used` authority matched an explicit entry in `allowed_alt_used_hosts`.
    AllowedListed,
    /// Inbound `Alt-Used` was missing, malformed, or disallowed under [`AltUsedGuardMode::ReportOnly`].
    BlockedReportOnly,
    /// Inbound `Alt-Used` was missing, malformed, or disallowed and terminated under [`AltUsedGuardMode::Enforce`].
    BlockedEnforced,
}

/// Validation and lifecycle errors returned by [`AltSvcEngine`] and [`AltSvcPlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AltSvcError {
    /// A [`AltSvcDirective::Services`] list was empty.
    EmptyServices,
    /// An ALPN protocol identifier was empty or contained invalid HTTP token bytes.
    InvalidProtocolId(String),
    /// An alternative service authority was missing a valid `:port` or contained invalid bytes.
    InvalidAuthority(String),
    /// A path rule was empty, missing a leading `/`, or contained unsafe bytes.
    InvalidPathRule(String),
    /// An `allowed_alt_used_hosts` entry was not a valid `host[:port]` authority.
    InvalidAllowedHost(String),
    /// A configured rejection status code fell outside `400..=599`.
    InvalidRejectStatus(usize),
    /// A configured rejection header value was empty or contained unsafe control bytes.
    InvalidHeaderValue(String),
    /// [`AltSvcPlugin::init`] was called more than once in the same process.
    AlreadyInitialized,
}
