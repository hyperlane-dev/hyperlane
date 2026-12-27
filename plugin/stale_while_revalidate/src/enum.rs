/// Built-in enterprise deployment presets for `hyperlane-plugin-stale-while-revalidate`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SwrPreset {
    /// Long-lived immutable caching for static asset extensions with short SWR fallback for HTML/other paths.
    StaticAssets,
    /// Balanced API edge caching (`public, max-age=60, s-maxage=300, stale-while-revalidate=120, stale-if-error=86400`).
    #[default]
    ApiEdgeCache,
    /// Aggressive CDN origin shielding (`public, max-age=30, s-maxage=3600, stale-while-revalidate=600, stale-if-error=259200`).
    CdnOriginShield,
    /// Non-blocking audit mode evaluating policies and emitting `X-SWR-Rule` / `X-SWR-Action` without mutating `Cache-Control`.
    AuditOnly,
    /// Disabled transparent pass-through preset performing no inspection and emitting no headers.
    Disabled,
}

/// Cache visibility directive emitted by [`SwrDirectiveSpec`](crate::SwrDirectiveSpec).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SwrCacheVisibility {
    /// Emits `public` allowing shared CDN and proxy caches to store responses.
    #[default]
    Public,
    /// Emits `private` restricting storage to private browser caches.
    Private,
    /// Omits both `public` and `private` visibility tokens.
    None,
}

/// Path matching strategy for an [`SwrPathRule`](crate::SwrPathRule).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SwrPathMatch {
    /// Matches only the exact normalized request path.
    Exact,
    /// Matches the normalized path and any descendant path on a `/` segment boundary.
    #[default]
    Prefix,
}

/// Strategy governing how compiled directives interact with an existing response `Cache-Control` header.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SwrHeaderPolicy {
    /// Stamps full directives when absent, or merges missing `stale-while-revalidate` / `stale-if-error` onto existing headers.
    #[default]
    Merge,
    /// Replaces any existing `Cache-Control` header with the compiled directives (subject to `no-store` guard).
    Overwrite,
    /// Stamps compiled directives exclusively when no `Cache-Control` header is present on the response.
    SkipIfPresent,
}

/// Final evaluation action recorded in [`StaleWhileRevalidateSummary`](crate::StaleWhileRevalidateSummary).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SwrOutcome {
    /// Precompiled full `Cache-Control` header was stamped onto a response with no prior `Cache-Control`.
    StampedFull,
    /// Missing RFC 5861 directives were merged onto an existing `Cache-Control` header.
    Merged,
    /// Existing `Cache-Control` header was overwritten with the compiled directive bundle.
    Overwritten,
    /// Audit-only mode observed an eligible response without mutating `Cache-Control`.
    Monitored,
    /// Skipped because the HTTP request method was not allowed.
    SkippedMethod,
    /// Skipped because the HTTP response status code was not in the configured cacheable status mask.
    SkippedStatus,
    /// Skipped due to `Authorization`, `Set-Cookie`, `no-store`, `no-cache`, or `private` sensitivity guards.
    SkippedSensitive,
    /// Skipped because the response already had `Cache-Control` (`SkipIfPresent`) or already carried target RFC 5861 directives.
    SkippedExisting,
    /// Request bypassed inspection because the plugin is disabled, path is excluded, or a bypass rule matched.
    #[default]
    Bypassed,
}

/// Configuration validation and lifecycle errors for `hyperlane-plugin-stale-while-revalidate`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SwrError {
    /// A configured rule or exclusion path lacks a leading `'/'` or contains control/whitespace bytes.
    InvalidPath(String),
    /// A configured file extension is empty or contains non-token characters (`'/'`, `'.'`, whitespace, or CTLs).
    InvalidExtension(String),
    /// A configured rule name is empty or contains non-token / control bytes.
    InvalidRuleName(String),
    /// A configured HTTP status code is outside `100..=599`.
    InvalidStatusCode(usize),
    /// A non-bypass directive specification produced an empty `Cache-Control` header.
    EmptyDirectives,
    /// Two path or extension rules share the same normalized match key.
    DuplicateRule(String),
    /// [`StaleWhileRevalidatePlugin::init`](crate::StaleWhileRevalidatePlugin::init) was called more than once.
    AlreadyInitialized,
}
