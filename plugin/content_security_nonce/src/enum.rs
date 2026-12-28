use super::*;

/// Cryptographic entropy size for generated per-request CSP nonces.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum NonceSize {
    /// 128-bit cryptographic entropy encoded as 24 ASCII Base64URL bytes.
    #[default]
    Bits128,
    /// 192-bit cryptographic entropy encoded as 32 ASCII Base64URL bytes.
    Bits192,
    /// 256-bit cryptographic entropy encoded as 44 ASCII Base64URL bytes.
    Bits256,
}

/// Enforcement mode controlling how CSP headers and HTML rewrites are applied.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum NoncePolicyMode {
    /// Emits `Content-Security-Policy` and performs configured HTML nonce rewriting.
    #[default]
    Enforce,
    /// Emits `Content-Security-Policy-Report-Only` and performs configured HTML nonce rewriting.
    ReportOnly,
    /// Generates nonces and telemetry without emitting CSP headers or mutating HTML bodies.
    MonitorOnly,
}

/// Five built-in enterprise deployment presets for [`ContentSecurityNonceConfig`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ContentSecurityNoncePreset {
    /// Strict `'nonce-...' 'strict-dynamic'` SPA header policy with 128-bit nonces and placeholder rewrite.
    StrictDynamicSpa,
    /// Full SSR HTML streaming auto-nonce stamping (`<script>` + `<style>` + `{{CSP_NONCE}}`) with 192-bit nonces.
    SsrHtmlRewrite,
    /// Non-breaking `Content-Security-Policy-Report-Only` rollout preset with `Reporting-Endpoints` and `report-to`.
    ReportOnlyRollout,
    /// Zero-body-scan API header-only CSP policy emitting `default-src 'none'` + nonce headers for non-HTML/API traffic.
    ApiHeaderOnly,
    /// Non-blocking `MonitorOnly` telemetry audit preset emitting diagnostic headers only.
    MonitorAudit,
}

/// Per-request action recorded in [`ContentSecurityNonceSummary`] and optional diagnostic headers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ContentSecurityNonceAction {
    /// Enforced `Content-Security-Policy` header was applied.
    Enforced,
    /// `Content-Security-Policy-Report-Only` header was applied.
    ReportOnly,
    /// Request was observed in `MonitorOnly` mode without mutating headers or HTML body.
    Monitored,
    /// Request was skipped due to disabled config, path exclusion, route skip, or non-HTML filter.
    #[default]
    Skipped,
    /// CSP header was applied, but HTML rewriting was bypassed because the body exceeded `max_html_body_bytes`.
    BypassedSizeCap,
}

/// Validation and initialization errors returned by [`ContentSecurityNonceEngine::compile`] and [`ContentSecurityNoncePlugin::init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ContentSecurityNonceError {
    /// HTML placeholder token was empty, oversized, or contained control bytes.
    InvalidPlaceholder,
    /// A CSP directive name or value contained disallowed CR/LF, NUL, or semicolon bytes.
    InvalidDirectiveValue(String),
    /// Reporting endpoint group token or collector URL was invalid.
    InvalidReportEndpoint(String),
    /// Configured path rule or exclusion did not start with `/` or contained control bytes.
    InvalidPathRule(String),
    /// Diagnostic HTTP header name contained invalid RFC 9110 token characters.
    InvalidHeaderName(String),
    /// `max_html_body_bytes` was zero while HTML body rewriting was enabled.
    InvalidMaxBodyBytes,
    /// Global [`ContentSecurityNoncePlugin`] singleton was already initialized.
    AlreadyInitialized,
}
