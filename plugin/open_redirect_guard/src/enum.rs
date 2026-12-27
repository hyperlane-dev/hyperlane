use super::*;

/// Configuration compilation and initialization errors returned by `hyperlane-plugin-open-redirect-guard`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OpenRedirectGuardError {
    /// A configured path rule or exclusion pattern does not start with `/` or contains unsafe ASCII bytes.
    InvalidPath(String),
    /// A configured allowed host or wildcard suffix pattern is empty, oversized, or syntactically invalid.
    InvalidHost(String),
    /// A configured redirect query parameter name is empty, oversized, or contains control/whitespace bytes.
    InvalidParamName(String),
    /// A configured header name is empty, oversized, or contains non-`tchar` bytes.
    InvalidHeaderName(String),
    /// A configured safe fallback path does not start with `/`, is protocol-relative, or contains unsafe bytes.
    InvalidFallbackPath(String),
    /// [`OpenRedirectGuardPlugin::init`] was invoked after the global engine was already installed.
    AlreadyInitialized,
}

/// Curated enterprise security presets for [`OpenRedirectGuardConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum OpenRedirectGuardPreset {
    /// Balanced web defaults (`Block` with `400`, same-origin + relative paths allowed, 9 default redirect params, request + `3xx` `Location` checks).
    #[default]
    StandardWeb,
    /// Strict same-origin hardening (`Block` with `403`, HTTPS required for absolute targets, `Referer` inspection, diagnostic header enabled).
    StrictSameOrigin,
    /// Multi-domain SSO mode (`SanitizeFallback` rewriting untrusted `3xx` `Location` to `"/"`, HTTPS required for absolute URLs, diagnostic header enabled).
    MultiDomainSso,
    /// Audit-only preset using `StandardWeb` rules with `MonitorOnly` mode and diagnostic response header enabled.
    AuditOnly,
    /// Transparent no-op preset disabling all request and response redirect inspection.
    Disabled,
}

/// Enforcement action executed when an open-redirect violation is detected.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum OpenRedirectGuardMode {
    /// Rejects offending requests with frozen `400`/`403` frames and converts offending `3xx` responses to `400`/`403`.
    #[default]
    Block,
    /// Rewrites offending `3xx` response `Location` headers to the configured safe fallback path (and blocks offending request parameters).
    SanitizeFallback,
    /// Records telemetry and [`OpenRedirectGuardSummary`] without blocking or rewriting redirects.
    MonitorOnly,
}

/// Specific OWASP open-redirect bypass or policy violation detected during target validation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum OpenRedirectViolation {
    /// Raw or percent-encoded control character (`NUL`, `CR`, `LF`, C0, or `DEL`) detected in the target.
    ControlCharOrCrlf,
    /// Protocol-relative or backslash-confusion bypass detected (`//`, `/\`, `\/`, `\\`, or scheme without `//`).
    ProtocolRelative,
    /// Non-HTTP(S) or dangerous executable scheme detected (`javascript:`, `data:`, `vbscript:`, `file:`, etc.).
    DangerousScheme,
    /// Authority userinfo credential spoofing detected (`https://good.com@evil.com`).
    UserinfoSpoofing,
    /// Plaintext `http:` absolute redirect rejected while `require_https_for_absolute` is active.
    InsecureScheme,
    /// Destination host did not match any configured exact/wildcard allowlist entry or same-origin `Host`.
    UntrustedHost,
    /// Relative redirect path rejected while `allow_relative_paths` is disabled.
    RelativePathDisallowed,
}

/// Guard enforcement outcome recorded inside [`OpenRedirectGuardSummary`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum OpenRedirectOutcome {
    /// Request and/or `3xx` response redirect targets satisfied the active policy.
    #[default]
    Allowed,
    /// Incoming request was blocked due to an untrusted redirect query parameter or header.
    BlockedRequest,
    /// Outgoing `3xx` response was blocked due to an untrusted `Location` header.
    BlockedResponse,
    /// Outgoing `3xx` response `Location` header was rewritten to the configured safe fallback path.
    SanitizedResponse,
    /// Violation was observed while running in `MonitorOnly` mode; traffic passed unmodified.
    Monitored,
    /// Inspection was bypassed due to disabled configuration, disabled path rule, or path exclusion.
    Bypassed,
}
