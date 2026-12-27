use super::*;

/// Validation and lifecycle errors returned by [`ClearSiteDataEngine`] and [`ClearSiteDataPlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClearSiteDataError {
    /// A rule or dynamic trigger specified neither standard directives nor custom directive tokens.
    EmptyDirectives,
    /// A custom directive token was empty, too long, or contained invalid non-token characters.
    InvalidDirective(String),
    /// A raw `Clear-Site-Data` header value failed W3C quoted-string list or SIMD safety validation.
    InvalidHeaderValue(String),
    /// A path rule or exclusion pattern was empty, missing a leading `/`, or contained unsafe bytes.
    InvalidPathRule(String),
    /// A path rule specified an empty HTTP method bitmask that could never match any request.
    EmptyMethodMask,
    /// A query or request header trigger name/value was empty or contained unsafe control bytes.
    InvalidTrigger(String),
    /// [`ClearSiteDataPlugin::init`] was called more than once in the same process.
    AlreadyInitialized,
}

/// Individual W3C `Clear-Site-Data` data types.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ClearSiteDataDirective {
    /// `"cache"` — clears HTTP caches associated with the origin.
    Cache,
    /// `"cookies"` — clears cookies, HTTP auth cache, and TLS session state for the origin.
    Cookies,
    /// `"storage"` — clears DOM storage (`localStorage`, `sessionStorage`, `IndexedDB`, Service Workers).
    Storage,
    /// `"executionContexts"` — reloads active browsing contexts for the origin.
    ExecutionContexts,
    /// `"clientHints"` — clears persisted W3C Client Hints preferences for the origin.
    ClientHints,
    /// `"*"` — wildcard clearing every supported storage and state bucket for the origin.
    Wildcard,
}

/// High-level W3C `Clear-Site-Data` presets for common enterprise security workflows.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ClearSiteDataPreset {
    /// Standard user logout (`"cache", "cookies", "storage"`).
    Logout,
    /// Full origin state wipe for account deletion or incident containment (`"*"`).
    FullReset,
    /// Clears HTTP caches without terminating user sessions (`"cache"`).
    CacheOnly,
    /// Revokes session cookies and client-side storage without invalidating HTTP caches (`"cookies", "storage"`).
    SessionOnly,
    /// Explicit caller-defined [`ClearSiteDataDirectives`] bitflags combination.
    Custom(ClearSiteDataDirectives),
}

/// Path matching strategy for a [`ClearSiteDataPathRule`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ClearSiteDataPathMatch {
    /// Matches only the exact normalized request path.
    Exact,
    /// Matches the prefix itself or any child path separated by `/`.
    Prefix,
}

/// Strategy used when the response already carries a `Clear-Site-Data` header.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ClearSiteDataHeaderMode {
    /// Replaces any existing `Clear-Site-Data` response header with the newly resolved value.
    #[default]
    Replace,
    /// Merges directives with any existing `Clear-Site-Data` response header, deduplicating tokens and collapsing to `"*"` when wildcard is present.
    Append,
}
