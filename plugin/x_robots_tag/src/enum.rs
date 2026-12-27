use super::*;

/// Configuration compilation and initialization errors returned by `hyperlane-plugin-x-robots-tag`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum XRobotsTagError {
    /// A configured path rule or exclusion pattern does not start with `/` or contains unsafe ASCII bytes.
    InvalidPath(String),
    /// A configured file-extension rule is empty, oversized, or contains non-extension characters.
    InvalidExtension(String),
    /// A configured bot user-agent name is empty, oversized, or contains non-`tchar` bytes.
    InvalidBotName(String),
    /// A directive value (`max-snippet`, `max-video-preview`, or `unavailable_after`) failed validation.
    InvalidDirectiveValue(String),
    /// A configured staging host wildcard pattern is empty, oversized, or syntactically invalid.
    InvalidHostPattern(String),
    /// A configured diagnostic rule name is oversized or contains non-`tchar` characters.
    InvalidRuleName(String),
    /// An enabled policy specified neither default directives nor bot-targeted rules.
    EmptyPolicy,
    /// A bot-targeted rule specified an empty directive list.
    EmptyBotDirectives(String),
    /// [`XRobotsTagPlugin::init`] was invoked after the global engine was already installed.
    AlreadyInitialized,
}

/// Allowed values for the `max-image-preview` crawler directive.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MaxImagePreview {
    /// Do not display an image preview (`max-image-preview:none`).
    None,
    /// Display a default-sized image preview (`max-image-preview:standard`).
    #[default]
    Standard,
    /// Display a large image preview (`max-image-preview:large`).
    Large,
}

/// Structured search engine and AI crawler directive serialized into `X-Robots-Tag`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum XRobotsDirective {
    /// Do not show this resource in search results (`noindex`).
    NoIndex,
    /// Do not follow links on this resource (`nofollow`).
    NoFollow,
    /// Do not display a cached copy in search results (`noarchive`).
    NoArchive,
    /// Do not show a text snippet or video preview in search results (`nosnippet`).
    NoSnippet,
    /// Do not index images on this page (`noimageindex`).
    NoImageIndex,
    /// Do not offer translation of this page in search results (`notranslate`).
    NoTranslate,
    /// Equivalent to `noindex, nofollow` (`none`).
    None,
    /// No restrictions for indexing or serving (`all`).
    All,
    /// Maximum text snippet length in characters (`-1` = no limit, `0` = no snippet, `> 0` = char limit).
    MaxSnippet(i32),
    /// Maximum image preview size (`none`, `standard`, or `large`).
    MaxImagePreview(MaxImagePreview),
    /// Maximum video preview duration in seconds (`-1` = no limit, `0` = static image, `> 0` = seconds).
    MaxVideoPreview(i32),
    /// Do not show this resource in search results after the specified RFC 850 / RFC 1123 date/time.
    UnavailableAfter(String),
}

/// Wire serialization strategy when a policy contains global directives and/or bot-targeted rules.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum XRobotsHeaderFormat {
    /// Emit one `X-Robots-Tag` header per directive group (recommended for multi-bot policies).
    #[default]
    SeparateHeaders,
    /// Join all directive groups into a single pre-frozen comma-separated `X-Robots-Tag` header value.
    CommaJoined,
}

/// Response HTTP status-code eligibility filter controlling when `X-Robots-Tag` headers are stamped.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum XRobotsStatusFilter {
    /// Stamp `X-Robots-Tag` on all HTTP responses regardless of status code.
    All,
    /// Stamp `X-Robots-Tag` on `2xx` and `3xx` responses (default).
    #[default]
    SuccessAndRedirect,
    /// Stamp `X-Robots-Tag` only on `2xx` success responses.
    SuccessOnly,
    /// Stamp `X-Robots-Tag` on `1xx`, `2xx`, and `3xx` non-error responses.
    NonError,
}

/// Curated enterprise `X-Robots-Tag` presets for [`XRobotsTagConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum XRobotsTagPreset {
    /// Blocks all search indexing and link following (`noindex, nofollow`).
    #[default]
    NoIndexAll,
    /// Opts out major AI training crawlers (`gptbot`, `ccbot`, `google-extended`, `anthropic-ai`, `bytespider`).
    BlockAiCrawlers,
    /// Locks down staging/preview deployments (`none`, overwrites existing headers, diagnostic header enabled).
    StagingLockdown,
    /// Strict private API lockdown (`noindex, nofollow, noarchive, nosnippet` on all status codes).
    StrictPrivateApi,
    /// Transparent no-op preset disabling rule evaluation and header stamping.
    Disabled,
}

/// Rule layer that produced the active `X-Robots-Tag` decision for a request.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum XRobotsRuleSource {
    /// Root default policy applied.
    #[default]
    Default,
    /// Automatic staging-domain `Host` pattern matched.
    StagingHost,
    /// Segment-bounded [`XRobotsTagPathRule`] matched.
    PathRule,
    /// Case-insensitive [`XRobotsTagExtensionRule`] matched.
    ExtensionRule,
    /// Evaluation bypassed by exclusion, disabled config, or disabled rule.
    Bypassed,
}

/// Response-phase execution outcome recorded in [`XRobotsTagSummary`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum XRobotsOutcome {
    /// Request-phase rule matched and awaits response-phase header stamping.
    #[default]
    Pending,
    /// Pre-frozen `X-Robots-Tag` header(s) were stamped onto the response.
    Applied,
    /// Response already contained `X-Robots-Tag` and `overwrite_existing` was `false`.
    PreservedExisting,
    /// Request was bypassed by exclusions, disabled configuration, or a disabled rule.
    Bypassed,
    /// Response status code did not satisfy the active [`XRobotsStatusFilter`].
    StatusFiltered,
}

/// Precompiled staging-host wildcard pattern matcher variant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum CompiledHostPattern {
    /// Exact lowercase hostname match (for example `"staging.example.com"`).
    Exact(Box<str>),
    /// Leading wildcard subdomain suffix match (for example `"*.staging.example.com"` -> `".staging.example.com"`).
    Suffix(Box<str>),
    /// Trailing wildcard prefix match (for example `"staging.*"` -> `"staging."`).
    Prefix(Box<str>),
    /// Infix label substring match (for example `"*.staging.*"` -> `".staging."`).
    Contains(Box<str>),
}
