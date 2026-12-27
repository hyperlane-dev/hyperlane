use super::*;

/// Standardized RFC 9211 §2.2 `fwd` reason tokens explaining why a cache forwarded a request.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum CacheForwardReason {
    /// Cache configured not to handle this request (`fwd=bypass`).
    Bypass,
    /// Request method is not understood or cacheable (`fwd=method`).
    Method,
    /// No stored response matched the request target URI (`fwd=uri-miss`).
    UriMiss,
    /// Stored responses existed for the URI, but none matched `Vary` headers (`fwd=vary-miss`).
    VaryMiss,
    /// Generic cache miss (`fwd=miss`).
    Miss,
    /// Client request directives (e.g. `Cache-Control: no-cache`) required forwarding (`fwd=request`).
    Request,
    /// A stored response existed but was stale and required validation (`fwd=stale`).
    Stale,
    /// Only a partial response was stored and could not satisfy the request (`fwd=partial`).
    Partial,
}

/// Predefined RFC 9211 `Cache-Status` operational presets for rapid configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheStatusPreset {
    /// Emits `<cache>; fwd=bypass` by default for uncached origin tiers.
    OriginBypass,
    /// Emits `<cache>; fwd=uri-miss; stored` by default when no explicit hit is recorded.
    EdgeMiss,
    /// Emits `<cache>; hit` by default for static edge caches.
    EdgeHit,
    /// Automatically derives status from `X-Cache`, `Age`, and `Cache-Control`, falling back to `<cache>; fwd=miss`.
    AutoDerive,
}

/// Configuration validation and plugin lifecycle errors for `hyperlane-plugin-cache-status`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CacheStatusConfigError {
    /// Configured cache name was empty, oversized, or contained non-printable ASCII bytes.
    InvalidCacheName,
    /// Configured path rule prefix did not start with `/`, exceeded limits, or contained unsafe bytes.
    InvalidPrefix,
    /// Configured `key` parameter exceeded length limits or contained non-printable ASCII bytes.
    InvalidKey,
    /// Configured `detail` parameter exceeded length limits or contained non-printable ASCII bytes.
    InvalidDetail,
    /// Configured `fwd-status` HTTP status code fell outside `100..=599`.
    InvalidForwardStatus,
    /// [`CacheStatusPlugin::init`] was called after an engine was already installed.
    AlreadyInitialized,
}
