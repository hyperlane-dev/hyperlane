use super::*;

/// Predefined W3C `Surrogate-Control` and browser `Cache-Control` presets for rapid configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SurrogatePreset {
    /// Prevents shared surrogate caching (`Surrogate-Control: no-store`, `Cache-Control: private, no-store`).
    Private,
    /// Long CDN edge TTL (`Surrogate-Control: max-age=3600`) with browser revalidation (`Cache-Control: no-cache`).
    EdgeOnly,
    /// Resilient CDN edge caching (`max-age=300, stale-while-revalidate=60, stale-if-error=86400`) with short browser TTL (`max-age=60`).
    StaleEdge,
    /// Prohibits storage at both CDN edge and browser (`Surrogate-Control: no-store`, `CDN-Cache-Control: no-store`, `Cache-Control: no-store`).
    NoStore,
}

/// Configuration validation and plugin lifecycle errors for `hyperlane-plugin-surrogate-control`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SurrogateConfigError {
    /// A configured path rule prefix did not start with `/`, exceeded length limits, or contained unsafe bytes.
    InvalidPrefix,
    /// A configured `Surrogate-Key` / `Cache-Tag` token was empty, oversized, or contained unsafe delimiter/control bytes.
    InvalidSurrogateKey,
    /// A configured `content="..."` capability token was empty, oversized, or contained unsafe bytes.
    InvalidCapabilityToken,
    /// A configured `CDN-Cache-Control` or browser `Cache-Control` header value was empty, oversized, or contained control bytes.
    InvalidHeaderValue,
    /// [`SurrogateControlPlugin::init`] was called after an engine was already installed.
    AlreadyInitialized,
}
