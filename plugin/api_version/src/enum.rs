use super::*;

/// Enforcement mode governing how [`ApiVersionEngine`] handles sunset and unsupported versions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ApiVersionMode {
    /// Rejects sunset versions with `410 Gone` and unknown/missing versions with `400`/`406`.
    #[default]
    Enforce,
    /// Evaluates version policies and records telemetry without rejecting any request.
    Monitor,
}

/// Strategy used to extract a requested API version from an incoming HTTP request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VersionSource {
    /// Extracts a version segment from the URL path prefix (e.g., `/v1/...` or `/api/v2/...`).
    PathPrefix,
    /// Extracts a version token from configured request headers (e.g., `API-Version`, `X-API-Version`).
    Header,
    /// Extracts a version token from RFC 9110 `Accept` vendor media types or parameters.
    AcceptMediaType,
    /// Extracts a version token from a configured URL query parameter (e.g., `?api-version=2`).
    QueryParam,
    /// Resolved via the configured `default_version` fallback when no request strategy matched.
    DefaultFallback,
}

/// HTTP status code emitted when a requested version is unknown or missing in `Enforce` mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum UnsupportedVersionStatus {
    /// Returns `400 Bad Request` for missing or unrecognized API versions.
    #[default]
    BadRequest,
    /// Returns `406 Not Acceptable` for missing or unrecognized API versions.
    NotAcceptable,
}

/// Lifecycle state of a registered API version policy (RFC 8594).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum VersionLifecycle {
    /// Version is actively supported with no deprecation headers emitted.
    #[default]
    Active,
    /// Version is still served while emitting RFC 8594 `Deprecation`, optional `Sunset`, and `Link` headers.
    Deprecated {
        /// Optional Unix epoch timestamp formatted as `@<seconds>` in `Deprecation` (defaults to `true`).
        deprecation_ts: Option<u64>,
        /// Optional IMF-fixdate string emitted in the `Sunset` response header.
        sunset_http_date: Option<String>,
        /// Optional successor version URI emitted as `Link: <uri>; rel="successor-version"`.
        successor_link: Option<String>,
    },
    /// Version has passed its sunset date and is rejected with `410 Gone` in `Enforce` mode.
    Sunset {
        /// Optional IMF-fixdate string emitted in the `Sunset` response header.
        sunset_http_date: Option<String>,
        /// Optional successor version URI emitted as `Link: <uri>; rel="successor-version"`.
        successor_link: Option<String>,
    },
}

/// Outcome returned by [`ApiVersionEngine::evaluate_request`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApiVersionDecision {
    /// Request was skipped due to route or HTTP method exemption.
    Skipped,
    /// Request resolved to an active or deprecated version (or was permitted in `Monitor` mode).
    Allowed(ResolvedApiVersion),
    /// Request targeted a sunset version and must be rejected with `410 Gone`.
    RejectSunset(ResolvedApiVersion),
    /// Request carried an unsupported or missing version and must be rejected with `400`/`406`.
    RejectUnsupported(Option<String>),
}

/// Configuration validation and plugin initialization errors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApiVersionConfigError {
    /// No version policies were provided.
    EmptyPolicies,
    /// Policy count exceeded [`MAX_POLICY_COUNT`].
    TooManyPolicies,
    /// No extraction strategies were configured.
    EmptyStrategies,
    /// A version identifier or alias is empty, oversized, or not an RFC 9110 token.
    InvalidVersion,
    /// Two policies or aliases resolve to the same version token.
    DuplicateVersion,
    /// `default_version` does not match any registered version or alias.
    UnknownDefaultVersion,
    /// A configured HTTP header name is empty, oversized, or not an RFC 9110 token.
    InvalidHeaderName,
    /// A configured query or `Accept` parameter name is empty, oversized, or not an RFC 9110 token.
    InvalidParamName,
    /// An RFC 8594 header value (`Sunset` or `Link`) contains control characters or exceeds bounds.
    InvalidHeaderValue,
    /// The configured `Accept` vendor media-type prefix is empty or contains invalid bytes.
    InvalidVendorPrefix,
    /// A configured path or prefix does not start with `/` or contains control bytes.
    InvalidPath,
    /// [`ApiVersionPlugin::init`] was called after an engine was already installed.
    AlreadyInitialized,
}

/// Internal compiled lifecycle kind stored on [`CompiledPolicy`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CompiledLifecycleKind {
    /// Version is active.
    Active,
    /// Version is deprecated but still served.
    Deprecated,
    /// Version is sunset and rejected in `Enforce` mode.
    Sunset,
}
