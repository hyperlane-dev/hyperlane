/// Path matching strategy for a [`DeprecationRule`](crate::DeprecationRule).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum DeprecationPathMatch {
    /// Matches only the exact normalized request path (`O(1)` lookup).
    Exact,
    /// Matches the normalized path and any child path on a `/` segment boundary.
    #[default]
    Prefix,
}

/// Configuration validation, dynamic marking, and initialization errors for `hyperlane-plugin-deprecation`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeprecationError {
    /// A configured rule path is empty, lacks a leading `/`, or contains control characters.
    InvalidPath(String),
    /// A Unix timestamp falls outside [`MIN_UNIX_TIMESTAMP`](crate::MIN_UNIX_TIMESTAMP)..=[`MAX_UNIX_TIMESTAMP`](crate::MAX_UNIX_TIMESTAMP).
    InvalidTimestamp(i64),
    /// A link URI or replacement path is empty or contains whitespace, control, or illegal RFC 8288 characters.
    InvalidLink(String),
    /// A configured response header value (such as `gone_content_type`) is empty or contains CTL/CRLF bytes.
    InvalidHeaderValue(String),
    /// A rule specifies neither `deprecated_at`, `sunset_at`, nor any lifecycle link.
    EmptyRule,
    /// A rule sets `sunset_at < deprecated_at`.
    SunsetBeforeDeprecation,
    /// A rule enables `enforce_sunset` without specifying `sunset_at`.
    EnforceWithoutSunset,
    /// Two rules share the same `(pattern, match_kind)` with overlapping HTTP method bitmasks.
    DuplicateRule(String),
    /// [`DeprecationPlugin::init`](crate::DeprecationPlugin::init) was invoked more than once.
    AlreadyInitialized,
}
