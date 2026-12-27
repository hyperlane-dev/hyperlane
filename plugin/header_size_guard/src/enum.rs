use super::*;

/// Configuration compilation and initialization errors returned by `hyperlane-plugin-header-size-guard`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HeaderSizeGuardError {
    /// A configured path rule or exclusion pattern does not start with `/` or contains unsafe ASCII bytes.
    InvalidPath(String),
    /// A configured exempt header name is empty, oversized, or contains non-`tchar` bytes.
    InvalidHeaderName(String),
    /// [`HeaderSizeGuardPlugin::init`] was invoked after the global engine was already installed.
    AlreadyInitialized,
}

/// Curated enterprise security presets for [`HeaderSizeGuardConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum HeaderSizeGuardPreset {
    /// Balanced API defaults (`64` headers, `16 KiB` total headers, `4 KiB` cookies/URI, `2 KiB` query, CTL guard on).
    #[default]
    StandardApi,
    /// Tight edge limits (`32` headers, `8 KiB` total headers, `2 KiB` cookies/URI, `1 KiB` query, diagnostics on).
    StrictEdge,
    /// Relaxed web application preset (`100` headers, `32 KiB` total headers, `16 KiB` cookies, `8 KiB` URI, `4 KiB` query).
    LargeCookieWeb,
    /// Audit-only mode using `StandardApi` budgets with `monitor_only` and diagnostic response headers enabled.
    AuditOnly,
    /// Transparent no-op preset disabling all header and URI budget enforcement.
    Disabled,
}

/// Specific RFC 9110 / OWASP budget or smuggling violation detected on an incoming request.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum HeaderSizeGuardViolation {
    /// Individual header field count exceeded `max_header_count` (`431`).
    HeaderCountExceeded,
    /// A header field name byte length exceeded `max_header_name_bytes` (`431`).
    HeaderNameTooLong,
    /// A non-exempt header field value byte length exceeded `max_header_value_bytes` (`431`).
    HeaderValueTooLong,
    /// Cumulative header bytes exceeded `max_total_header_bytes` (`431`).
    TotalHeaderBytesExceeded,
    /// Cumulative `Cookie` header bytes exceeded `max_cookie_bytes` (`431`).
    CookieBytesExceeded,
    /// Request URI (path + query) byte length exceeded `max_uri_bytes` (`414`).
    UriTooLong,
    /// Request query string byte length exceeded `max_query_bytes` (`414`).
    QueryTooLong,
    /// Forbidden control character (`NUL`, `CR`, `LF`, C0, or `DEL`) detected in headers or URI (`400`).
    ControlCharDetected,
}

/// Enforcement outcome recorded inside [`HeaderBudgetSummary`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum HeaderSizeGuardAction {
    /// Request satisfied all configured header, cookie, URI, query, and control-character checks.
    #[default]
    Allowed,
    /// Violation detected while running in `monitor_only` audit mode; request allowed through.
    Monitored,
    /// Request rejected with `431`, `414`, or `400`.
    Rejected,
    /// Request bypassed inspection due to disabled rule or path exclusion.
    Bypassed,
}
