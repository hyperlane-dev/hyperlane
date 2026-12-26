use super::*;

/// Enforcement mode governing how [`CspEngine`] emits Content-Security-Policy headers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CspMode {
    /// Emits `Content-Security-Policy` (plus optional secondary `Content-Security-Policy-Report-Only`).
    #[default]
    Enforce,
    /// Emits `Content-Security-Policy-Report-Only` instead of enforcing the primary policy.
    ReportOnly,
    /// Evaluates policies, generates nonces, and records telemetry without emitting CSP headers.
    Monitor,
}

/// Filter selecting which HTTP responses receive CSP headers based on `Content-Type`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CspContentTypeFilter {
    /// Emits CSP headers on every non-exempt response regardless of `Content-Type`.
    #[default]
    All,
    /// Emits CSP headers only when `Content-Type` is `text/html` or `application/xhtml+xml`.
    HtmlOnly,
    /// Emits CSP headers on HTML, XHTML, JavaScript, SVG, and PDF document responses.
    DocumentsAndScripts,
}

/// Outcome returned by [`CspEngine::evaluate_request`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CspDecision {
    /// Request was skipped due to exact-path, prefix, or route-rule exemption.
    Skipped,
    /// Request proceeded without needing a per-request cryptographic nonce.
    Continue,
    /// Request received a freshly generated 128-bit cryptographic nonce stored in `Context`.
    NonceGenerated(CspNonce),
    /// Request targeted the built-in CSP violation report endpoint and produced a response status.
    ViolationHandled(CspViolationStatus),
}

/// Wire response status emitted by the built-in CSP violation report collector endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CspViolationStatus {
    /// Valid violation report accepted and recorded (`204 No Content`).
    Accepted,
    /// Empty or malformed violation report JSON payload (`400 Bad Request`).
    BadRequest,
    /// Violation report payload exceeded `max_report_bytes` (`413 Payload Too Large`).
    PayloadTooLarge,
    /// Request `Content-Type` was not an accepted CSP report media type (`415 Unsupported Media Type`).
    UnsupportedMediaType,
}

/// Configuration validation and plugin initialization errors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CspConfigError {
    /// A policy contained no CSP directives.
    EmptyPolicy,
    /// A directive name, directive value, or reporting URI contained invalid or control bytes.
    InvalidDirective,
    /// A `Reporting-Endpoints` entry had an invalid group token or URL.
    InvalidEndpoint,
    /// A configured path or prefix did not start with `/` or contained control bytes.
    InvalidPath,
    /// `max_report_bytes` was zero or exceeded [`MAX_REPORT_BYTES_LIMIT`].
    InvalidReportLimit,
    /// Route override rules exceeded [`MAX_ROUTE_RULES`].
    TooManyRules,
    /// [`CspPlugin::init`] was called after an engine was already installed.
    AlreadyInitialized,
}
