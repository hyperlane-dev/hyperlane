/// Built-in SEO and strict canonicalization presets for `hyperlane-plugin-trailing-slash`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum TrailingSlashPreset {
    /// SEO strip preset: redirects `/docs/` -> `/docs` with `301`, skips file extensions, preserves query, blocks `//` open redirects, emits canonical `Link` and `Cache-Control`.
    #[default]
    SeoStrip301,
    /// SEO append preset: redirects `/docs` -> `/docs/` with `301`, skips file extensions, preserves query, blocks `//` open redirects, emits canonical `Link` and `Cache-Control`.
    SeoAppend301,
    /// Strict method-preserving strip preset: redirects `/docs/` -> `/docs` with `308` across `GET|HEAD|POST|PUT|PATCH|DELETE`, emits canonical `Link` and `Cache-Control`.
    StrictStrip308,
    /// Disabled pass-through preset performing no redirects and emitting no canonical headers.
    Disabled,
}

/// Trailing-slash canonicalization mode applied to non-root paths.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum TrailingSlashMode {
    /// Strip trailing slashes from non-root paths (`/docs/` -> `/docs`), preserving root `/`.
    #[default]
    Strip,
    /// Append a single trailing slash to non-root paths (`/docs` -> `/docs/`), preserving root `/`.
    Append,
    /// Do not redirect; pass requests through transparently.
    Disabled,
}

/// HTTP redirect status code emitted for non-canonical trailing-slash paths.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum TrailingSlashRedirectStatus {
    /// `301 Moved Permanently` (SEO canonical default for `GET`/`HEAD`).
    #[default]
    MovedPermanently,
    /// `302 Found` (temporary redirect for `GET`/`HEAD`).
    Found,
    /// `307 Temporary Redirect` (method- and body-preserving temporary redirect).
    TemporaryRedirect,
    /// `308 Permanent Redirect` (method- and body-preserving permanent redirect).
    PermanentRedirect,
}

/// Path matching strategy for a [`TrailingSlashPathRule`](crate::TrailingSlashPathRule).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum TrailingSlashPathMatch {
    /// Matches only the exact normalized request path (`O(1)` hash lookup).
    Exact,
    /// Matches the normalized path and any descendant path on a `/` segment boundary.
    #[default]
    Prefix,
}

/// Request evaluation outcome recorded inside [`TrailingSlashDecision`](crate::TrailingSlashDecision).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum TrailingSlashOutcome {
    /// Path already conformed to the canonical trailing-slash policy (including root `/`).
    #[default]
    PassedCanonical,
    /// Request was redirected to its canonical trailing-slash `Location`.
    Redirected,
    /// Request was bypassed because the final segment has a file extension (`skip_file_extensions`).
    SkippedFileExtension,
    /// Request was bypassed because the HTTP method is excluded from `enforced_methods`.
    SkippedMethod,
    /// Request was bypassed because the active policy mode is `Disabled`.
    SkippedDisabled,
    /// Request was rejected with `400 Bad Request` due to control bytes, backslash, or `//` smuggling.
    RejectedUnsafePath,
}

/// Configuration validation and initialization errors for `hyperlane-plugin-trailing-slash`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrailingSlashError {
    /// A configured rule path is empty, lacks a leading `/`, or contains whitespace/control/backslash bytes.
    InvalidPath(String),
    /// A configured `cache_control` header value is empty, oversized, or contains control bytes.
    InvalidCacheControl(String),
    /// A configured `canonical_origin` lacks `http://`/`https://`, contains a path/query, or has invalid bytes.
    InvalidCanonicalOrigin(String),
    /// Two path override rules share the same `(pattern, match_kind)`.
    DuplicateRule(String),
    /// [`TrailingSlashPlugin::init`](crate::TrailingSlashPlugin::init) was called more than once.
    AlreadyInitialized,
}

/// Internal classification result produced by zero-allocation path canonicalization.
pub(crate) enum PathEvalKind<'a> {
    /// Path already matches canonical form with borrowed canonical slice.
    Canonical(&'a str),
    /// Path requires redirect to canonical path (`Cow::Borrowed` for strip, `Cow::Owned` for append).
    Redirect(super::Cow<'a, str>),
    /// Path was skipped due to a file extension in the final segment.
    SkippedExtension(&'a str),
    /// Path contained unsafe control characters, backslashes, or blocked leading `//`.
    Unsafe,
}
