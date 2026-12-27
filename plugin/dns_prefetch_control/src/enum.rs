use super::*;

/// Curated enterprise browser-hardening presets for [`DnsPrefetchControlConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum DnsPrefetchControlPreset {
    /// Privacy-first hardening: `X-DNS-Prefetch-Control: off`, `X-Permitted-Cross-Domain-Policies: none`,
    /// and `X-Download-Options: noopen` without overwriting existing headers.
    #[default]
    StrictPrivacy,
    /// Latency-oriented prefetch profile: `X-DNS-Prefetch-Control: on`, `X-Permitted-Cross-Domain-Policies: none`,
    /// and `X-Download-Options: noopen`.
    PerformancePrefetch,
    /// Full OWASP / Helmet browser-hardening bundle: `X-DNS-Prefetch-Control: off`,
    /// `X-Permitted-Cross-Domain-Policies: none`, `X-Download-Options: noopen`,
    /// `X-Content-Type-Options: nosniff`, and `Origin-Agent-Cluster: ?1` with `overwrite_existing = true`.
    EnterpriseFullBundle,
    /// Minimal privacy mode emitting only `X-DNS-Prefetch-Control: off`.
    MinimalOff,
    /// Pass-through disabled profile leaving all responses untouched.
    Disabled,
}

/// Value emitted for the `X-DNS-Prefetch-Control` response header.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum DnsPrefetchMode {
    /// Emits `off`, preventing browsers from speculatively resolving hyperlinks.
    #[default]
    Off,
    /// Emits `on`, allowing browsers to proactively prefetch DNS entries for linked hosts.
    On,
}

/// Value emitted for the `X-Permitted-Cross-Domain-Policies` response header.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CrossDomainPolicy {
    /// Emits `none` (disallows all Flash/PDF cross-domain policy files).
    #[default]
    None,
    /// Emits `master-only` (permits only the root `/crossdomain.xml` policy file).
    MasterOnly,
    /// Emits `by-content-type` (permits policy files served with `text/x-cross-domain-policy`).
    ByContentType,
    /// Emits `by-ftp-filename` (permits FTP policy files named `crossdomain.xml`).
    ByFtpFilename,
    /// Emits `all` (permits all cross-domain policy files).
    All,
    /// Emits `by-content-only` (permits only policy files matched by content signature).
    ByContentOnly,
}

/// Path matching strategy for [`DnsPrefetchControlPathRule`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum DnsPrefetchPathMatch {
    /// Matches only the exact normalized request path.
    #[default]
    Exact,
    /// Matches the normalized prefix or any path starting with `prefix/` (segment-bounded).
    Prefix,
}

/// Validation and lifecycle errors returned by [`DnsPrefetchControlEngine`] and [`DnsPrefetchControlPlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DnsPrefetchControlError {
    /// A path exclusion or path rule pattern was empty, missing a leading `/`, or contained unsafe characters.
    InvalidPathRule(String),
    /// A diagnostic `X-Hardening-Profile` label was empty or contained invalid header characters.
    InvalidProfileLabel(String),
    /// [`DnsPrefetchControlPlugin::init`] was called more than once in the same process.
    AlreadyInitialized,
}
