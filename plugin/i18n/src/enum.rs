/// Operating mode controlling whether [`I18nEngine`] mutates request/response headers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum I18nMode {
    /// Resolves locale, stores [`ResolvedLocale`] in [`Context`], and propagates configured headers.
    #[default]
    Enforce,
    /// Resolves locale, stores [`ResolvedLocale`] in [`Context`], and records telemetry without mutating headers.
    Monitor,
}

/// Signal source that produced a [`ResolvedLocale`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum LocaleSource {
    /// Resolved from the configured URL query parameter (for example `?lang=fr-FR`).
    Query,
    /// Resolved from the configured HTTP `Cookie` entry (for example `Cookie: lang=ja-JP`).
    Cookie,
    /// Resolved from the configured custom HTTP request header (for example `X-Lang: de-DE`).
    Header,
    /// Resolved from the RFC 9110 / RFC 4647 `Accept-Language` request header.
    AcceptLanguage,
    /// Fell back to the configured default locale.
    Default,
}

/// Writing direction inferred from a BCP-47 locale's script and primary language subtag.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum LocaleDirection {
    /// Left-to-right script direction (`ltr`).
    #[default]
    Ltr,
    /// Right-to-left script direction (`rtl`).
    Rtl,
}

/// Specificity tier at which a client language tag matched a configured supported locale.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum LocaleMatchKind {
    /// Full canonical BCP-47 tag matched identically (case-insensitively).
    Exact,
    /// Matched on `language-script` subtags (for example `zh-Hans-SG` -> `zh-Hans-CN`).
    LanguageScript,
    /// Matched on `language-region` subtags (for example `zh-Latn-CN` -> `zh-CN`).
    LanguageRegion,
    /// Matched on primary `language` subtag fallback (for example `en-GB` -> `en-US`).
    BaseLanguage,
    /// Fell back to the configured default locale (or wildcard `*`).
    #[default]
    Fallback,
}

/// Validation and initialization errors returned by [`I18nEngine::compile`], [`I18nCatalogBuilder::build`], and [`I18nPlugin::init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum I18nError {
    /// `supported_locales` was empty.
    EmptySupportedLocales,
    /// A configured BCP-47 locale tag failed structural validation.
    InvalidLocaleTag(String),
    /// `default_locale` did not match any entry in `supported_locales`.
    DefaultLocaleNotSupported(String),
    /// A configured HTTP header name contained invalid RFC 9110 token bytes.
    InvalidHeaderName(String),
    /// A configured query parameter or cookie name was empty or contained invalid bytes.
    InvalidParamName(String),
    /// An excluded path or prefix did not start with `/` or contained control bytes.
    InvalidPath(String),
    /// `source_order` listed the same [`LocaleSource`] more than once.
    DuplicateSource(LocaleSource),
    /// `source_order` was empty.
    EmptySourceOrder,
    /// `max_header_bytes` was zero.
    InvalidMaxHeaderBytes,
    /// `max_header_tokens` was zero.
    InvalidMaxHeaderTokens,
    /// [`I18nPlugin::init`] or [`I18nPlugin::init_engine`] was called more than once.
    AlreadyInitialized,
}
