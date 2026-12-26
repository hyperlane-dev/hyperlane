/// Operating mode controlling whether crawler enforcement blocks requests or records telemetry only.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RobotsMode {
    /// Rejects disallowed automated crawlers with `403 Forbidden` and emits configured `X-Robots-Tag` headers.
    #[default]
    Enforce,
    /// Evaluates crawler rules and increments telemetry counters without blocking requests or mutating headers.
    Monitor,
}

/// Curated AI crawler governance presets expanded at compile time into RFC 9309 rule groups.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RobotsAiPreset {
    /// Disallows all major AI training and AI search/retrieval crawlers (`Disallow: /`).
    BlockAllAiCrawlers,
    /// Disallows AI model-training crawlers while permitting AI search/citation assistants.
    BlockTrainingCrawlers,
    /// Explicitly permits all crawlers (`User-agent: *`, `Allow: /`).
    AllowAll,
}

/// Path matching strategy used by compiled [`RobotsTagRule`] entries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RobotsPathMatchKind {
    /// Matches when the normalized request path equals the rule pattern exactly.
    Exact,
    /// Matches when the normalized request path equals or starts with the pattern on a `/` segment boundary.
    Prefix,
    /// Matches when the request path ends with the rule suffix (for example `".pdf"`).
    Suffix,
}

/// Standard and AI-governance `X-Robots-Tag` response directives.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RobotsDirective {
    /// Prevents search engines from indexing the resource (`noindex`).
    NoIndex,
    /// Prevents crawlers from following links on the resource (`nofollow`).
    NoFollow,
    /// Prevents cached/archived copies from being shown (`noarchive`).
    NoArchive,
    /// Prevents text snippets or video previews in search results (`nosnippet`).
    NoSnippet,
    /// Prevents images on the page from being indexed (`noimageindex`).
    NoImageIndex,
    /// Signals opt-out from AI/ML training and dataset ingestion (`noai`).
    NoAi,
    /// Signals opt-out from AI image dataset ingestion (`noimageai`).
    NoImageAi,
    /// Shorthand equivalent to `noindex, nofollow` (`none`).
    None,
    /// Explicitly permits indexing and serving without restrictions (`all`).
    All,
    /// Caps text snippet length in characters (`max-snippet:<N>`).
    MaxSnippet(i32),
    /// Declares an RFC 850 / RFC 822 / ISO-8601 expiration timestamp (`unavailable_after:<date>`).
    UnavailableAfter(String),
}

/// Classification outcome recorded by [`RobotsEngine`] on evaluated requests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RobotsDecision {
    /// Served the pre-serialized `/robots.txt` document (`200 OK`).
    ServedRobotsTxt,
    /// Served conditional `304 Not Modified` for a matching `/robots.txt` ETag.
    ServedNotModified,
    /// Request was allowed to proceed to downstream handlers.
    Allowed,
    /// Disallowed crawler was rejected with `403 Forbidden` in `Enforce` mode.
    Blocked,
    /// Disallowed crawler was observed and allowed in `Monitor` mode.
    Monitored,
    /// Request was bypassed due to path, prefix, or method exclusions.
    Skipped,
}

/// Validation and initialization errors returned by [`RobotsEngine::compile`] and [`RobotsPlugin::init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RobotsError {
    /// A [`RobotsGroup`] had no user-agent tokens or contained an empty/control-byte token.
    EmptyUserAgent,
    /// A configured route path or exclusion path did not start with `/` or contained control bytes.
    InvalidPath(String),
    /// A configured header value (`Cache-Control`, `unavailable_after`, bot name, or blocked body) contained illegal bytes.
    InvalidHeaderValue(String),
    /// A configured canonical host or host override key was empty or contained invalid bytes.
    InvalidHost(String),
    /// A configured sitemap URL was empty or contained control characters.
    InvalidSitemap(String),
    /// A configured `Allow` or `Disallow` rule pattern contained control bytes or lacked a leading `/`.
    InvalidRulePattern(String),
    /// Two host overrides normalized to the same lowercase hostname.
    DuplicateHostOverride(String),
    /// An `X-Robots-Tag` rule declared zero directives.
    EmptyTagDirectives,
    /// [`RobotsPlugin::init`] was called after the global engine was already installed.
    AlreadyInitialized,
}

/// Pending HTTP/1.1 frozen wire response action stashed between `try_handle_sync` and async `handle`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PendingWireAction {
    /// Flush frozen `200 OK` `/robots.txt` (`GET`) for the selected policy index (`None` = default policy).
    ServeGet(Option<usize>),
    /// Flush frozen `200 OK` `/robots.txt` (`HEAD`) for the selected policy index.
    ServeHead(Option<usize>),
    /// Flush frozen `304 Not Modified` for the selected policy index.
    ServeNotModified(Option<usize>),
    /// Flush frozen `403 Forbidden` crawler block response.
    BlockCrawler,
}
