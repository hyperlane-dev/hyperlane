use super::*;

/// Validation and lifecycle errors returned by [`LinkPreloadEngine`] and [`LinkPreloadPlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LinkPreloadError {
    /// Target URI was empty or contained unsafe control, whitespace, or angle-bracket bytes.
    InvalidUri(String),
    /// Link relation token was empty or contained invalid characters.
    InvalidRelation(String),
    /// A link parameter (`type`, `media`, `hreflang`, `integrity`) contained forbidden bytes.
    InvalidParameter(String),
    /// A path rule pattern was empty, missing a leading `/`, or contained unsafe bytes.
    InvalidPathRule(String),
    /// Configured `max_links_per_response` was zero.
    InvalidMaxLinks(usize),
    /// [`LinkPreloadPlugin::init`] was called more than once in the same process.
    AlreadyInitialized,
}

/// Typed RFC 8288 link relation values covering preload, resource hints, canonical, and pagination links.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum LinkRelation {
    /// `rel=preload` — high-priority declarative fetch for the current navigation.
    Preload,
    /// `rel=preconnect` — early DNS + TCP + TLS connection warm-up.
    Preconnect,
    /// `rel=dns-prefetch` — early DNS resolution for cross-origin hosts.
    DnsPrefetch,
    /// `rel=modulepreload` — ES module graph preloading.
    ModulePreload,
    /// `rel=prefetch` — low-priority fetch for likely next navigation.
    Prefetch,
    /// `rel=canonical` — canonical document URL for search engines and caches.
    Canonical,
    /// `rel=alternate` — alternate representation (language, media, feed).
    Alternate,
    /// `rel=first` — first page in an RFC 8288 paginated collection.
    First,
    /// `rel=prev` — previous page in an RFC 8288 paginated collection.
    Prev,
    /// `rel=next` — next page in an RFC 8288 paginated collection.
    Next,
    /// `rel=last` — last page in an RFC 8288 paginated collection.
    Last,
    /// Custom RFC 8288 registered or extension relation token.
    Custom(Arc<str>),
}

/// Typed Fetch specification `as` destination attribute for `rel=preload` links.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum LinkAs {
    /// `as=script`
    Script,
    /// `as=style`
    Style,
    /// `as=font`
    Font,
    /// `as=image`
    Image,
    /// `as=fetch`
    Fetch,
    /// `as=document`
    Document,
    /// `as=worker`
    Worker,
    /// `as=audio`
    Audio,
    /// `as=video`
    Video,
    /// `as=track`
    Track,
}

/// Typed CORS credentials mode emitted via the `crossorigin` link parameter.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum CrossOriginPolicy {
    /// `crossorigin` (anonymous mode, no credentials).
    Anonymous,
    /// `crossorigin=use-credentials` (sends cookies/authorization headers).
    UseCredentials,
}

/// Typed Priority Hints `fetchpriority` attribute for resource hints.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FetchPriority {
    /// `fetchpriority=high`
    High,
    /// `fetchpriority=low`
    Low,
    /// `fetchpriority=auto`
    Auto,
}

/// Matching mode for a [`LinkPathRule`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum LinkPathMatch {
    /// Matches only the exact normalized request path.
    Exact,
    /// Matches the prefix or any child path separated by `/`.
    Prefix,
}
