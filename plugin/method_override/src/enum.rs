use super::*;

/// Configuration compilation and initialization errors returned by `hyperlane-plugin-method-override`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MethodOverrideError {
    /// A configured header name is empty, oversized, or contains non-`tchar` bytes.
    InvalidHeaderName(String),
    /// The configured query parameter name is empty, oversized, or contains unsafe bytes.
    InvalidQueryParam(String),
    /// A path rule or exclusion pattern does not start with `/` or contains unsafe ASCII bytes.
    InvalidPath(String),
    /// Configured `allowed_source_methods` bitmask is empty.
    EmptySourceMethods,
    /// Configured `allowed_target_methods` bitmask is empty.
    EmptyTargetMethods,
    /// Configured `allowed_target_methods` includes forbidden smuggling methods (`TRACE` or `CONNECT`).
    ForbiddenTargetMethod,
    /// Enabled configuration has neither header sources nor query-parameter extraction enabled.
    NoOverrideSources,
    /// [`MethodOverridePlugin::init`] was invoked after the global engine was already installed.
    AlreadyInitialized,
}

/// Curated enterprise security presets for [`MethodOverrideConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MethodOverridePreset {
    /// `POST`-only source, `PUT | PATCH | DELETE` targets, standard 3 headers, query disabled, ignore disallowed, `Vary` enabled.
    #[default]
    RestStandard,
    /// Same as [`MethodOverridePreset::RestStandard`] plus `_method` query parameter support for HTML forms.
    RestWithQuery,
    /// `POST`-only source, `PUT | PATCH | DELETE` targets, `X-HTTP-Method-Override` only, rejects disallowed with `405`, emits `Vary` and `X-Original-Method`.
    StrictEnforce,
    /// Transparent no-op preset disabling all override inspection and header emission.
    Disabled,
}

/// Transport source that supplied a method override candidate on an incoming request.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum MethodOverrideSource {
    /// Override supplied by a configured HTTP request header (for example `X-HTTP-Method-Override`).
    Header,
    /// Override supplied by the configured URL query parameter (for example `?_method=DELETE`).
    QueryParam,
}

/// Policy action applied when a client sends an invalid, forbidden, or disallowed override token.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MethodOverrideDisallowedAction {
    /// Ignore the disallowed override and proceed with the original HTTP request method.
    #[default]
    Ignore,
    /// Reject the request immediately with HTTP `405 Method Not Allowed` and an `Allow` header.
    RejectMethodNotAllowed,
    /// Reject the request immediately with HTTP `400 Bad Request`.
    RejectBadRequest,
}

/// Per-request outcome recorded inside [`MethodOverrideState`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MethodOverrideOutcome {
    /// No override candidate was present, or the request was bypassed/excluded.
    #[default]
    NotOverridden,
    /// Request method was safely mutated to the validated target HTTP method.
    Applied,
    /// An override candidate was present but ignored (source/target disallowed, malformed, or smuggling attempt).
    IgnoredDisallowed,
    /// An override candidate was rejected with `405 Method Not Allowed` or `400 Bad Request`.
    Rejected,
}
