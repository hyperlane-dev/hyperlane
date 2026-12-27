use super::*;

/// Curated enterprise configuration presets for [`crate::JwksVerifierConfig`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JwksVerifierPreset {
    /// Strict production API profile: asymmetric `RS256`/`ES256`/`EdDSA` only, required `exp` and `sub`, `30s` skew, `OPTIONS` bypass, `WWW-Authenticate` enabled.
    StrictApi,
    /// OAuth 2.0 / OIDC resource-server profile: `RS256`/`PS256`/`ES256`/`EdDSA`, `60s` skew, `300s` rotation grace window, 64-shard token cache, `OPTIONS` bypass.
    Oauth2Oidc,
    /// Zero-trust east-west service mesh profile: `EdDSA`/`ES256`/`HS256`, tight `15s` skew, `60s` grace window, custom `x-service-jwt` header + `Bearer`, token cache enabled.
    ServiceMesh,
    /// Multi-tenant SaaS profile: asymmetric `RS256`/`ES256`/`EdDSA`, mandatory `kid`, `600s` key rotation grace window, `WWW-Authenticate` and diagnostic headers enabled.
    MultiTenant,
    /// Non-blocking audit rollout profile: `monitor_only = true`, all five algorithms permitted, diagnostic headers enabled, full telemetry without rejecting traffic.
    MonitorAudit,
}

/// Supported JWS / JWT signature verification algorithms.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum JwksAlgorithm {
    /// HMAC using SHA-256 (`HS256`).
    Hs256,
    /// RSASSA-PKCS1-v1_5 using SHA-256 (`RS256`).
    Rs256,
    /// RSASSA-PSS using SHA-256 and MGF1-SHA-256 (`PS256`).
    Ps256,
    /// ECDSA using P-256 and SHA-256 (`ES256`).
    Es256,
    /// EdDSA using Ed25519 (`EdDSA`).
    EdDsa,
}

/// Classification of the final verification decision recorded in [`crate::JwksVerifySummary`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum JwksVerifyOutcome {
    /// Request was bypassed via disabled engine, manual bypass, or path/method bypass rule.
    #[default]
    Bypassed,
    /// Token was cryptographically verified and satisfied all claim/scope policies.
    Verified,
    /// Token matched a live entry in the 64-shard verified-token cache without re-verifying cryptography.
    VerifiedCached,
    /// Token was cryptographically verified using a retired key still within its rotation grace window.
    VerifiedGraceKey,
    /// Token failed verification or policy checks and was rejected with `401` or `403`.
    Rejected,
    /// Token failed verification or policy checks while `monitor_only` was active; request continued.
    MonitorOnlyRejected,
}

/// Specific reason a token failed verification or authorization policy checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JwksRejectReason {
    /// No token was found in `Authorization: Bearer`, custom header, or configured cookie.
    MissingToken,
    /// Raw token exceeded `max_token_bytes` or was malformed (not 3 dot-separated parts or invalid Base64URL/JSON).
    MalformedToken,
    /// Token header specified `alg: "none"`, which is unconditionally forbidden.
    AlgNoneForbidden,
    /// Token header `alg` is unsupported or disabled by `allowed_algorithms_mask`.
    AlgorithmNotAllowed,
    /// Token `alg` conflicted with the resolved JWK key type (`kty`) or key `alg` (algorithm-confusion attack guard).
    AlgorithmConfusion,
    /// Token header omitted `kid` while `require_kid` was enabled or multiple keys were ambiguous.
    MissingKid,
    /// No matching JWK existed in the 64-shard keyset cache for the requested `kid`.
    UnknownKid,
    /// Matching JWK was retired and its `rotation_grace_secs` window had elapsed.
    KeyRetired,
    /// Cryptographic signature verification failed.
    InvalidSignature,
    /// Token `exp` claim was missing (when required) or expired beyond `clock_skew_secs`.
    TokenExpired,
    /// Token `nbf` or `iat` claim lay in the future beyond `clock_skew_secs` or exceeded `max_token_age_secs`.
    TokenNotYetValid,
    /// Token `iss` claim did not match any configured allowed issuer.
    InvalidIssuer,
    /// Token `aud` claim did not intersect any configured allowed audience.
    InvalidAudience,
    /// Token `sub` claim was missing or empty while `require_subject` was enabled.
    MissingSubject,
    /// Token lacked one or more required OAuth2/OIDC scopes (`403 Forbidden`).
    MissingScope,
    /// Token lacked one or more required exact claim values (`403 Forbidden`).
    MissingRequiredClaim,
}

/// Configuration and JWKS parsing/compilation errors returned by [`crate::JwksVerifierEngine`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JwksVerifierError {
    /// Global [`crate::JwksVerifierPlugin`] was already initialized.
    AlreadyInitialized,
    /// No signature algorithms were enabled in `allowed_algorithms_mask`.
    EmptyAlgorithmAllowlist,
    /// Configured `max_token_bytes` was zero.
    InvalidMaxTokenBytes,
    /// Configured `WWW-Authenticate` realm, custom header name, or cookie name contained invalid bytes.
    InvalidHeaderOrRealm(String),
    /// Configured bypass path or prefix did not start with `/` or contained unsafe bytes.
    InvalidBypassPath(String),
    /// Supplied JWKS JSON document or JWK object was malformed or missing required fields.
    InvalidJwksJson(String),
    /// Supplied JWK key material (Base64URL secret, RSA `n`/`e`, EC `x`/`y`, or Ed25519 `x`) was invalid.
    InvalidJwkMaterial(String),
}

/// Internal parsed cryptographic verification key material stored per JWK entry.
#[derive(Clone)]
pub(crate) enum CompiledJwkMaterial {
    /// Symmetric HMAC-SHA256 key (`kty = "oct"`).
    HmacSha256(Key),
    /// DER-encoded RSA RSAPublicKey bytes (`kty = "RSA"`, usable for `RS256` and `PS256`).
    RsaPkcs1Der(Box<[u8]>),
    /// Uncompressed 65-byte SEC1 P-256 public key (`0x04 || x || y`, `kty = "EC"`, `crv = "P-256"`).
    EcP256Uncompressed([u8; 65]),
    /// Raw 32-byte Ed25519 public key (`kty = "OKP"`, `crv = "Ed25519"`).
    Ed25519([u8; 32]),
}

/// Internal classification of frozen rejection wire frame buckets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WireRejectBucket {
    /// `401 Unauthorized` for missing token.
    UnauthorizedMissing,
    /// `401 Unauthorized` for invalid token / signature / claim failure.
    UnauthorizedInvalid,
    /// `403 Forbidden` for missing required scope or claim.
    ForbiddenScope,
}
