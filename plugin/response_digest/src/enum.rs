use super::*;

/// Curated enterprise RFC 9530 response integrity presets for [`ResponseDigestConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ResponseDigestPreset {
    /// Emits `Repr-Digest: sha-256=:<base64>:` on eligible responses and honors `Want-Repr-Digest` / `Want-Content-Digest` negotiation.
    #[default]
    Sha256ReprDigest,
    /// Emits both `Repr-Digest` and `Content-Digest` with SHA-256 by default and honors client preference headers.
    DualContentAndRepr,
    /// High-assurance profile emitting SHA-512 on both `Repr-Digest` and `Content-Digest` while honoring client preferences.
    Sha512HighAssurance,
    /// Emits `Repr-Digest` or `Content-Digest` exclusively when the client explicitly negotiates via `Want-Repr-Digest` or `Want-Content-Digest`.
    NegotiatedOnly,
    /// Pass-through disabled profile leaving all requests and responses untouched.
    Disabled,
}

/// Digest algorithm selection for RFC 9530 response stamping.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ResponseDigestAlgorithm {
    /// Computes and emits `sha-256`.
    #[default]
    Sha256,
    /// Computes and emits `sha-512`.
    Sha512,
    /// Computes and emits both `sha-256` and `sha-512` in deterministic order.
    Both,
}

/// Path matching strategy for [`ResponseDigestPathRule`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ResponseDigestPathMatch {
    /// Matches only the exact normalized request path.
    #[default]
    Exact,
    /// Matches the normalized prefix or any path starting with `prefix/` (segment-bounded).
    Prefix,
}

/// Outcome reason recorded in [`ResponseDigestSummary`] explaining why stamping succeeded or was skipped.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ResponseDigestSkipReason {
    /// Digest headers were stamped normally (or no skip occurred).
    #[default]
    None,
    /// The plugin was globally disabled.
    Disabled,
    /// The request matched an exclusion, bypass policy, or manual bypass.
    Bypassed,
    /// The HTTP response status code was not in the configured status bitmask.
    StatusNotEligible,
    /// The response `Content-Type` failed allowlist or matched exclusion rules.
    ContentTypeNotEligible,
    /// The response body length was smaller than `min_body_bytes`.
    BodyTooSmall,
    /// The response body length exceeded `max_body_bytes`.
    BodyTooLarge,
    /// Existing `Repr-Digest` / `Content-Digest` headers were preserved because `overwrite_existing` was `false`.
    ExistingHeaderPreserved,
    /// Client `Want-*` negotiation selected no supported algorithm with weight `> 0` (or `negotiated_only` had no `Want-*` header).
    NoNegotiatedAlgorithm,
    /// `monitor_only` computed digests and updated telemetry without modifying response headers.
    MonitorOnly,
}

/// Validation and lifecycle errors returned by [`ResponseDigestEngine`] and [`ResponseDigestPlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResponseDigestError {
    /// A path exclusion or path rule pattern was empty, missing a leading `/`, or contained unsafe characters.
    InvalidPathRule(String),
    /// A `Content-Type` allowlist or exclusion entry was empty or contained invalid characters.
    InvalidContentType(String),
    /// An eligible HTTP status code fell outside `100..=599`.
    InvalidStatusCode(u16),
    /// Configured `min_body_bytes` exceeded `max_body_bytes`.
    InvalidBodyBounds(usize, usize),
    /// A rule diagnostic label was empty, exceeded length limits, or contained unsafe header bytes.
    InvalidRuleName(String),
    /// [`ResponseDigestPlugin::init`] was called more than once in the same process.
    AlreadyInitialized,
}
