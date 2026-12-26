/// Predefined W3C Reporting API and Network Error Logging configuration presets.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ReportingApiPreset {
    /// Balanced single `default` endpoint with 24-hour NEL failure reporting (`failure_fraction = 1.0`).
    #[default]
    Standard,
    /// Hardened multi-endpoint security reporting (`default`, `csp-endpoint`, `nel-endpoint`) with 30-day `include_subdomains` NEL.
    StrictSecurity,
    /// Explicitly disables reporting and clears browser NEL policies (`{"max_age":0}`).
    Disabled,
}

/// Classification of an ingested W3C browser security, policy, or network report.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum BrowserReportKind {
    /// Content-Security-Policy violation (`csp-violation` or legacy `application/csp-report`).
    CspViolation,
    /// Network Error Logging report (`network-error`).
    Nel,
    /// Browser API deprecation report (`deprecation`).
    Deprecation,
    /// Browser intervention report (`intervention`).
    Intervention,
    /// Browser renderer crash report (`crash`).
    Crash,
    /// Cross-Origin-Opener-Policy violation (`coop`).
    Coop,
    /// Cross-Origin-Embedder-Policy violation (`coep`).
    Coep,
    /// Permissions-Policy violation (`permissions-policy-violation`).
    PermissionsPolicyViolation,
    /// Document-Policy violation (`document-policy-violation`).
    DocumentPolicyViolation,
    /// Subresource Integrity-Policy violation (`integrity-violation`).
    IntegrityViolation,
    /// Custom or unrecognized browser report `type` string.
    Custom(String),
}

/// Configuration validation or initialization error returned by [`crate::ReportingApiEngine::compile`] and [`crate::ReportingApiPlugin::init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReportingApiError {
    /// A [`crate::ReportingEndpoint`] name failed RFC 8941 Structured Field key validation.
    InvalidEndpointName(String),
    /// A [`crate::ReportingEndpoint`] URL is not a valid `https://` URI or contains CRLF/control/quote characters.
    InvalidEndpointUrl(String),
    /// Two [`crate::ReportingEndpoint`] entries in the same policy share the same name.
    DuplicateEndpointName(String),
    /// A [`crate::NelConfig`] `report_to` group name failed RFC 8941 key validation.
    InvalidNelReportTo(String),
    /// A [`crate::NelConfig`] `success_fraction` or `failure_fraction` is NaN, infinite, or outside `0.0..=1.0`.
    InvalidNelFraction(String),
    /// A [`crate::NelConfig`] `request_headers` or `response_headers` entry is not a valid RFC 9110 header token.
    InvalidNelHeaderName(String),
    /// A [`crate::ReportingPathRule`] prefix does not start with `'/'` or contains control characters.
    InvalidPathPrefix(String),
    /// The configured `ingest_path` does not start with `'/'` or contains forbidden whitespace/control bytes.
    InvalidIngestPath(String),
    /// Configured `max_body_bytes` is zero.
    InvalidMaxBodyBytes,
    /// [`crate::ReportingApiPlugin::init`] was called after the global engine was already installed.
    AlreadyInitialized,
}

/// Internal classification of a staged report collector response emitted in `ReportingApiRequestHook::handle`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IngestResponseKind {
    /// Accepted report batch (`204 No Content`).
    Accepted204,
    /// Malformed or empty JSON report payload (`400 Bad Request`).
    BadRequest400,
    /// Unsupported HTTP method on the collector path (`405 Method Not Allowed`).
    MethodNotAllowed405,
    /// Report body exceeded `max_body_bytes` (`413 Payload Too Large`).
    PayloadTooLarge413,
    /// Missing or unsupported `Content-Type` header (`415 Unsupported Media Type`).
    UnsupportedMediaType415,
}
