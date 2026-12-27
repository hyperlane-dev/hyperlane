/// Validation and lifecycle errors returned by [`ResponseMaskEngine`](crate::ResponseMaskEngine) and [`ResponseMaskPlugin`](crate::ResponseMaskPlugin).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResponseMaskError {
    /// Configured `max_scan_bytes` was zero.
    InvalidMaxScanBytes,
    /// Configured path exclusion rule was empty, lacked a leading `/`, or contained unsafe bytes.
    InvalidPathRule(String),
    /// Configured MIME content-type rule was empty or contained unsafe bytes.
    InvalidContentType(String),
    /// Configured sensitive header name was empty or contained invalid RFC 9110 token bytes.
    InvalidHeaderName(String),
    /// Configured sensitive JSON field name was empty or contained control or quote bytes.
    InvalidJsonField(String),
    /// Configured redaction placeholder was empty or contained CR/LF/NUL control bytes.
    InvalidReplacement(String),
    /// [`ResponseMaskPlugin::init`](crate::ResponseMaskPlugin::init) was called more than once in the same process.
    AlreadyInitialized,
}

/// Strategy applied when a sensitive response header matches `sensitive_headers`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MaskHeaderAction {
    /// Replace every value of the matching response header with `redaction_placeholder`.
    #[default]
    Redact,
    /// Remove the matching response header completely from the response.
    Strip,
}

/// Five enterprise compliance presets compiled into [`ResponseMaskConfig`](crate::ResponseMaskConfig).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ResponseMaskPreset {
    /// PCI-DSS strict cardholder data protection: Luhn-verified PAN masking (preserving last 4), sensitive JSON card/secret fields, and `Set-Cookie`/`Authorization` redaction.
    PciDssStrict,
    /// GDPR personal data protection: email local-part masking, SSN masking (preserving last 4), PAN masking, and sensitive JSON credential fields.
    GdprPii,
    /// API secret guard: JWT bearer token scrubbing, sensitive JSON key-value redaction (`password`, `secret`, `api_key`, `token`), and stripping `X-Api-Key`/`Authorization`.
    ApiSecretGuard,
    /// Full compliance mode enabling every detector (PAN, SSN, email, JWT, sensitive JSON fields, sensitive headers) with `X-Response-Mask-Redactions` reporting.
    #[default]
    FullCompliance,
    /// Audit-only compliance telemetry mode detecting and counting all PII, PCI-DSS, and secret findings without mutating payloads or headers.
    MonitorAudit,
}

/// Policy evaluation outcome recorded on [`ResponseMaskSummary`](crate::ResponseMaskSummary).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ResponseMaskDecision {
    /// Passed through because the engine configuration is disabled.
    #[default]
    AllowDisabled,
    /// Passed through because the active request was explicitly bypassed via [`ResponseMaskPlugin::bypass_request`](crate::ResponseMaskPlugin::bypass_request).
    AllowBypassed,
    /// Passed through because the request path matched `excluded_paths` or `excluded_prefixes`.
    AllowExcludedPath,
    /// Passed through without body scanning because `Content-Type` was excluded or unmatched (headers still evaluated).
    AllowExcludedMime,
    /// Passed through without body scanning because `Content-Encoding` indicated a compressed payload.
    AllowCompressed,
    /// Passed through without body scanning because body length exceeded `max_scan_bytes`.
    AllowExceedsMaxScan,
    /// Passed through because the response body was empty and no headers matched.
    AllowEmptyBody,
    /// Passed through with zero allocations after the SIMD/SWAR prefilter or scanner found no matches.
    AllowCleanFastPath,
    /// Mutated response body and/or headers to redact one or more detected PII/secret findings.
    Redacted,
    /// Detected one or more findings under `monitor_only` mode without mutating payload or headers.
    MonitorWouldRedact,
}
