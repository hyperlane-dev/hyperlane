/// Supported RFC 9530 cryptographic digest algorithms.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DigestAlgorithm {
    /// FIPS 180-4 SHA-256 (`sha-256`, 32 raw bytes, 44 Base64 bytes).
    #[default]
    Sha256,
    /// FIPS 180-4 SHA-512 (`sha-512`, 64 raw bytes, 88 Base64 bytes).
    Sha512,
}

/// RFC 9530 HTTP digest header target (`Content-Digest`, `Repr-Digest`, or both).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DigestFieldKind {
    /// Applies to `Content-Digest` / `Want-Content-Digest`.
    #[default]
    ContentDigest,
    /// Applies to `Repr-Digest` / `Want-Repr-Digest`.
    ReprDigest,
    /// Applies to both `Content-Digest` and `Repr-Digest`.
    Both,
}

/// Operating mode of [`HttpDigestEngine`](crate::HttpDigestEngine).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DigestMode {
    /// Applies configured [`DigestFailureAction`](crate::DigestFailureAction) on verification failures and signs responses.
    #[default]
    Enforce,
    /// Verifies digests, records telemetry and context reports, and never rejects incoming requests.
    Monitor,
}

/// Policy determining which incoming requests require a valid digest header.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum RequestDigestPolicy {
    /// Verifies `Content-Digest`/`Repr-Digest` only when present on the request.
    VerifyIfPresent,
    /// Requires a valid digest header on every non-excluded request.
    RequireAll,
    /// Requires a valid digest header on mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`) and verifies if present on others.
    #[default]
    RequireMutating,
    /// Requires a valid digest header on matching segment-bounded path prefixes and verifies if present elsewhere.
    RequirePrefixes(Vec<String>),
}

/// Action taken when incoming request digest verification fails or a required digest is missing.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DigestFailureAction {
    /// Rejects the request with a frozen `400 Bad Request` JSON response and `Want-Content-Digest` hint.
    #[default]
    Reject400,
    /// Rejects the request with a frozen `401 Unauthorized` JSON response and `Want-Content-Digest` hint.
    Reject401,
    /// Allows the request to continue while recording the failure in telemetry and context attributes.
    Monitor,
}

/// Policy controlling outgoing response digest generation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ResponseSigningPolicy {
    /// Disables automatic response digest signing.
    Disabled,
    /// Emits `sha-256` by default, honoring `Want-Content-Digest`/`Want-Repr-Digest` negotiation.
    #[default]
    Sha256,
    /// Emits `sha-512` by default, honoring `Want-Content-Digest`/`Want-Repr-Digest` negotiation.
    Sha512,
    /// Emits both `sha-256` and `sha-512` unless narrowed by a client `Want-*-Digest` preference.
    Both,
    /// Signs responses only when the incoming request includes a matching `Want-*-Digest` header with non-zero weight.
    NegotiateOnly,
}

/// Outcome classification of incoming request digest verification.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DigestVerifyStatus {
    /// At least one supported digest member matched the request body in constant time.
    Verified,
    /// Present digest header was malformed, carried no verifiable match, or mismatched the body.
    Failed,
    /// Policy required a digest header, but none was provided.
    Missing,
    /// Request was bypassed (excluded path/method, body above cap, or absent header under `VerifyIfPresent`).
    #[default]
    Skipped,
}

/// Configuration, parsing, and lifecycle errors for [`HttpDigestEngine`](crate::HttpDigestEngine) and [`HttpDigestPlugin`](crate::HttpDigestPlugin).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HttpDigestError {
    /// Configured path or prefix did not start with `/`.
    InvalidPath(String),
    /// Configured `min_body_bytes` exceeded `max_body_bytes`.
    InvalidBodyBounds,
    /// Configured `max_body_bytes` was zero.
    ZeroMaxBodyBytes,
    /// Input string was not a valid RFC 8941 byte-sequence digest dictionary.
    MalformedDigest,
    /// [`HttpDigestPlugin::init`](crate::HttpDigestPlugin::init) was called more than once.
    AlreadyInitialized,
}
