use super::*;

/// Configuration compilation and initialization errors returned by `hyperlane-plugin-clickjacking-guard`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClickjackingGuardError {
    /// A configured path rule or exclusion pattern does not start with `/` or contains unsafe ASCII bytes.
    InvalidPath(String),
    /// A configured allowed origin pattern is empty, oversized, lacks `http:`/`https:`, or has an invalid host/port.
    InvalidOrigin(String),
    /// A configured `report-to` endpoint group name is empty, oversized, or contains non-`tchar` bytes.
    InvalidReportGroup(String),
    /// [`ClickjackingPolicy::AllowOrigins`] was configured with an empty origin list.
    EmptyAllowOrigins,
    /// [`ClickjackingGuardPlugin::init`] was invoked after the global engine was already installed.
    AlreadyInitialized,
}

/// Frame-embedding protection policy enforced across request and response middleware phases.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum ClickjackingPolicy {
    /// Prohibits all framing (`X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'`).
    Deny,
    /// Permits framing only by the same origin (`X-Frame-Options: SAMEORIGIN` and `frame-ancestors 'self'`).
    #[default]
    SameOrigin,
    /// Permits framing by pre-validated partner origins merged into `frame-ancestors` (omits legacy invalid `ALLOW-FROM` unless opted in).
    AllowOrigins(Vec<String>),
    /// Emits `Content-Security-Policy-Report-Only: frame-ancestors ...` with optional `report-to` and audits framing requests without blocking.
    ReportOnly,
    /// Disables clickjacking request inspection and response header injection.
    Disabled,
}

/// Curated enterprise clickjacking protection presets for [`ClickjackingGuardConfig`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum ClickjackingGuardPreset {
    /// Strict anti-clickjacking hardening (`Deny`, request-phase blocking, diagnostic header enabled).
    StrictDeny,
    /// Balanced enterprise web default (`SameOrigin`, request-phase blocking, smart CSP merge).
    #[default]
    SameOriginDefault,
    /// Partner embedding preset (`AllowOrigins`, includes `'self'`, request-phase origin validation).
    PartnerEmbed(Vec<String>),
    /// Non-blocking audit preset (`ReportOnly`, request-phase monitoring, diagnostic header enabled).
    AuditReportOnly,
    /// Transparent no-op preset disabling all inspection and header injection.
    Disabled,
}

/// Specific clickjacking or frame-embedding violation detected during request-phase inspection.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ClickjackingViolation {
    /// Request targets a frame destination (`iframe`/`frame`/`embed`/`object`) while policy is `Deny`.
    FrameEmbeddingDenied,
    /// Cross-site or same-site frame request violated `SameOrigin` policy via `Sec-Fetch-Site`.
    CrossSiteFrameBlocked,
    /// Frame request `Origin`/`Referer` was missing or outside the configured allowlist or same-origin `Host`.
    UntrustedFrameOrigin,
}

/// Guard enforcement outcome recorded inside [`ClickjackingGuardSummary`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ClickjackingOutcome {
    /// Request passed inspection without violation and no headers were mutated.
    #[default]
    Allowed,
    /// Protective framing headers (`X-Frame-Options` and/or CSP `frame-ancestors`) were applied to the response.
    HeadersApplied,
    /// Unauthorized frame-embedding request was blocked early with `403 Forbidden`.
    BlockedRequest,
    /// Frame-embedding violation was observed in `monitor_only` or `ReportOnly` mode without blocking.
    Monitored,
    /// Guard execution was bypassed due to disabled configuration, disabled path rule, path exclusion, or `html_only` filter.
    Bypassed,
}

/// Compact `Copy` representation of [`ClickjackingPolicy`] stored inside compiled rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CompiledPolicyKind {
    /// Block all framing.
    Deny,
    /// Allow same-origin framing only.
    SameOrigin,
    /// Allow configured partner origins (plus optional `'self'`).
    AllowOrigins,
    /// Emit `Content-Security-Policy-Report-Only` and monitor framing requests.
    ReportOnly,
    /// Disabled no-op rule.
    Disabled,
}
