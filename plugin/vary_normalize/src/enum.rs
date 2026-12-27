use super::*;

/// Curated CDN and reverse-proxy cache-key normalization presets.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum VaryNormalizePreset {
    /// Balanced CDN cache-hit-ratio profile: canonical `Accept-Encoding` list, primary `Accept-Language`,
    /// `Save-Data` normalization, `User-Agent` device-class bucketing (`x-device-class`), and canonical
    /// Title-Case `Vary` deduplication/sorting stripping `User-Agent`, `Cookie`, and `Authorization`.
    #[default]
    CdnOptimal,
    /// Lightweight encoding-only profile collapsing `Accept-Encoding` to the single best encoding
    /// and ensuring canonical `Vary: Accept-Encoding`.
    EncodingOnly,
    /// Maximum cache-hit-ratio profile collapsing `Accept-Encoding` to a single encoding, primary
    /// `Accept-Language`, `Save-Data` normalization, device-class bucketing, and lowercase `Vary`
    /// stripping `User-Agent`, `Cookie`, `Authorization`, `Accept`, and `Referer`.
    StrictCacheKey,
    /// Pass-through disabled profile leaving all request and response headers untouched.
    Disabled,
}

/// Strategy normalizing inbound `Accept-Encoding` request headers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum AcceptEncodingMode {
    /// Emits accepted supported encodings in deterministic priority order (e.g. `"br, gzip"`).
    #[default]
    CanonicalList,
    /// Collapses accepted supported encodings to the single highest-priority encoding (e.g. `"br"`).
    BestSingle,
    /// Leaves inbound `Accept-Encoding` untouched.
    Disabled,
}

/// Strategy normalizing inbound `Accept-Language` request headers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum AcceptLanguageMode {
    /// Collapses to the highest-weighted lowercase primary language subtag (e.g. `"en-US,fr;q=0.5"` -> `"en"`).
    #[default]
    PrimaryTag,
    /// Matches against the configured `allowed_languages` list respecting q-values and fallback.
    Allowlist,
    /// Leaves inbound `Accept-Language` untouched.
    Disabled,
}

/// Strategy normalizing inbound `Save-Data` request headers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SaveDataMode {
    /// Normalizes `"on"` (case-insensitive) to `"on"` and strips any other value.
    #[default]
    NormalizeOrStrip,
    /// Strips the `Save-Data` request header unconditionally.
    StripAll,
    /// Leaves inbound `Save-Data` untouched.
    Disabled,
}

/// Coarse device class bucket derived from an inbound `User-Agent` request header.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum DeviceClass {
    /// Standard desktop browser or unrecognized client.
    #[default]
    Desktop,
    /// Mobile handset client.
    Mobile,
    /// Tablet client (iPad, Android tablet, Silk, Kindle).
    Tablet,
    /// Automated crawler, bot, or CLI HTTP client.
    Bot,
}

/// Case formatting applied to normalized outbound `Vary` header tokens.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum VaryCaseStyle {
    /// Canonical HTTP Title-Case (e.g. `Accept-Encoding, Accept-Language, Origin`).
    #[default]
    CanonicalTitle,
    /// Lowercase HTTP/2 and HTTP/3 wire style (e.g. `accept-encoding, accept-language, origin`).
    Lowercase,
}

/// Path matching strategy for [`VaryNormalizePathRule`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum VaryNormalizePathMatch {
    /// Matches only the exact normalized request path.
    #[default]
    Exact,
    /// Matches the prefix or any path starting with `prefix/` (segment-bounded).
    Prefix,
}

/// Per-path normalization action selected by a [`VaryNormalizePathRule`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum VaryNormalizePathAction {
    /// Run both request cache-key normalization and outbound `Vary` normalization.
    #[default]
    Normalize,
    /// Skip both request and response normalization on matching paths.
    Bypass,
    /// Run inbound request normalization only; leave outbound `Vary` untouched.
    RequestOnly,
    /// Skip inbound request normalization; still normalize outbound `Vary`.
    ResponseOnly,
}

/// Validation and lifecycle errors returned by [`VaryNormalizeEngine`] and [`VaryNormalizePlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VaryNormalizeError {
    /// A path rule pattern was empty, missing a leading `/`, or contained unsafe characters.
    InvalidPathRule(String),
    /// A configured header or `Vary` token name was empty or contained invalid HTTP token bytes.
    InvalidHeaderName(String),
    /// A configured language tag was empty or contained invalid BCP 47 tag bytes.
    InvalidLanguageTag(String),
    /// An `encoding_priority` entry was not one of `br`, `zstd`, `gzip`, `deflate`.
    InvalidEncodingPriority(String),
    /// [`VaryNormalizePlugin::init`] was called more than once in the same process.
    AlreadyInitialized,
}

/// Compact emitted `Vary` header value avoiding heap allocation on frozen static combinations.
pub(crate) enum VaryEmittedValue {
    /// Frozen static string slice for common single, dual, or triple canonical combinations.
    Static(&'static str),
    /// Heap-allocated string for arbitrary custom or multi-token `Vary` lists.
    Owned(String),
}
