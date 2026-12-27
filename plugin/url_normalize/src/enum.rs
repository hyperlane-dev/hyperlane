use super::*;

/// Curated enterprise presets for [`UrlNormalizeConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum UrlNormalizePreset {
    /// Emits `308 Permanent Redirect` for non-canonical paths (`//`, dot segments, `%xx`, trailing slash strip, sorted query).
    #[default]
    CanonicalRedirect,
    /// Rewrites normalized paths and query parameters in place without issuing redirects.
    SilentRewrite,
    /// Strict RFC 3986 `301 Moved Permanently` redirect with lowercase ASCII paths, trailing-slash strip, query sorting, empty-query stripping, and malformed `%XX` rejection.
    StrictRfc3986,
    /// Monitor-only mode recording normalized targets in [`UrlNormalizeSummary`] and `X-Url-Normalized: audit` without mutating or redirecting.
    AuditOnly,
    /// Zero-work pass-through disabled mode.
    Disabled,
}

/// Action taken when an incoming request URL differs from its canonical normalized form.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum UrlNormalizeAction {
    /// Rewrites the request path (and query parameters when normalized) in place before routing.
    Rewrite,
    /// Issues an HTTP `301`/`302`/`307`/`308` redirect to the canonical URL on eligible methods.
    #[default]
    Redirect,
    /// Records the normalized URL in [`UrlNormalizeSummary`] without mutating or redirecting.
    AuditOnly,
}

/// Trailing-slash canonicalization mode applied to non-root paths (root `"/"` is always preserved).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum UrlTrailingSlashPolicy {
    /// Preserves trailing slashes as received (after collapsing duplicate slashes).
    #[default]
    Preserve,
    /// Appends a single trailing slash to non-root paths that lack one.
    Add,
    /// Strips trailing slashes from non-root paths.
    Strip,
}

/// HTTP redirect status code emitted when [`UrlNormalizeAction::Redirect`] triggers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum UrlNormalizeRedirectStatus {
    /// `301 Moved Permanently`.
    MovedPermanently,
    /// `302 Found`.
    Found,
    /// `307 Temporary Redirect`.
    TemporaryRedirect,
    /// `308 Permanent Redirect` (method-preserving permanent redirect).
    #[default]
    PermanentRedirect,
}

/// Evaluation outcome recorded per request in [`UrlNormalizeSummary`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum UrlNormalizeOutcome {
    /// Incoming URL was already canonical (zero-allocation fast path).
    #[default]
    AlreadyCanonical,
    /// Non-canonical URL was rewritten in place on `Request`.
    Rewritten,
    /// Non-canonical URL triggered a `3xx` redirect response.
    Redirected,
    /// Non-canonical URL was observed in `AuditOnly` mode without mutation or redirect.
    Audited,
    /// Request was bypassed (disabled config, excluded path/prefix, or non-redirectable method).
    Bypassed,
    /// Request was rejected with `400 Bad Request` due to control bytes, backslash, or malformed percent-encoding.
    RejectedUnsafe,
}

/// Validation and lifecycle errors returned by [`UrlNormalizeEngine`] and [`UrlNormalizePlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UrlNormalizeError {
    /// A configured excluded path or prefix was empty, missing a leading `/`, or contained unsafe bytes.
    InvalidPath(String),
    /// A configured `Cache-Control` redirect header value was empty, oversized, or contained control bytes.
    InvalidCacheControl(String),
    /// [`UrlNormalizePlugin::init`] was called more than once in the same process.
    AlreadyInitialized,
}

/// Fast-path classification produced by the single-pass SIMD/SWAR canonical path scanner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PathScanStatus {
    /// Path is already canonical under the active configuration (zero heap allocations).
    Canonical,
    /// Path requires full RFC 3986 normalization.
    NeedsNormalize,
    /// Path contains forbidden control bytes or backslash (`400 Bad Request`).
    Unsafe,
}
