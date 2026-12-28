use super::*;

/// Configuration compilation and initialization errors returned by `hyperlane-plugin-query-limit-guard`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QueryLimitGuardError {
    /// A configured path rule or exclusion does not start with `/` or contains unsafe control bytes.
    InvalidPath(String),
    /// A configured forbidden, required, or allowlisted key is empty or contains unsafe control bytes.
    InvalidKey(String),
    /// Two path override rules normalized to the same prefix.
    DuplicatePathRule(String),
    /// [`QueryLimitGuardPlugin::init`] was invoked after the global engine was already installed.
    AlreadyInitialized,
}

/// Policy governing repeated query parameter keys (OWASP HTTP Parameter Pollution defense).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum DuplicateKeyPolicy {
    /// Permit repeated keys (for example `?tag=a&tag=b`).
    #[default]
    Allow,
    /// Reject any repeated query parameter key with `422 Unprocessable Entity`.
    Reject,
    /// Reject repeated keys unless the key is explicitly listed in `duplicate_allowlist`.
    AllowListedOnly,
}

/// Curated enterprise security presets for [`QueryLimitGuardConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum QueryLimitGuardPreset {
    /// Tight API limits (`2 KiB` query, `32` params, `64B` key, `512B` val, depth `3`, HPP `Reject`, status header on).
    #[default]
    StrictApi,
    /// Dedicated HPP defense (`4 KiB` query, `64` params, `128B` key, `1 KiB` val, depth `4`, HPP `Reject`).
    HppRejectDuplicates,
    /// Relaxed search/filter endpoints (`8 KiB` query, `128` params, `128B` key, `2 KiB` val, depth `6`, HPP `Allow`).
    SearchLenient,
    /// Gateway edge policy (`4 KiB` query, `48` params, `96B` key, `1 KiB` val, depth `4`, HPP `AllowListedOnly`, status header on).
    GatewayEdge,
    /// Audit-only preset applying strict limits in `monitor_only` mode with `X-Query-Guard-Status` enabled.
    MonitorAudit,
}

/// Specific OWASP query-string or HPP violation detected on a request.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum QueryLimitGuardViolation {
    /// Serialized query string byte length exceeded `max_query_bytes` (`414`).
    QueryTooLong,
    /// Total parameter count exceeded `max_param_count` (`422`).
    TooManyParams,
    /// A parameter key byte length exceeded `max_key_bytes` (`400`).
    KeyTooLong,
    /// A parameter value byte length exceeded `max_value_bytes` (`400`).
    ValueTooLong,
    /// Bracket nesting depth such as `a[b][c]` exceeded `max_nesting_depth` (`422`).
    NestingDepthExceeded,
    /// A duplicate parameter key violated the active [`DuplicateKeyPolicy`] (`422`).
    DuplicateKeyRejected,
    /// A parameter key matched the configured `forbidden_keys` denylist (`422`).
    ForbiddenKeyDetected,
    /// One or more configured `required_keys` were absent from the query string (`422`).
    MissingRequiredKey,
    /// Forbidden control character (`NUL`, `CR`, `LF`, C0, or `DEL`) detected in a key or value (`400`).
    ControlCharDetected,
    /// Malformed or truncated `%XX` percent-encoding detected in a key or value (`400`).
    MalformedPercentEncoding,
}

/// Enforcement verdict recorded inside [`QueryLimitSummary`] and optional `X-Query-Guard-Status` headers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum QueryLimitGuardAction {
    /// Request satisfied all configured query limits and HPP checks.
    #[default]
    Allowed,
    /// Violation detected while running in `monitor_only` audit mode; request allowed through.
    Monitored,
    /// Request rejected with `400`, `414`, or `422`.
    Rejected,
    /// Request bypassed inspection due to disabled policy or path exclusion.
    Bypassed,
}
