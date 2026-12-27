use super::*;

/// Supported RFC 9421 cryptographic signature algorithms.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpSignatureAlgorithm {
    /// RFC 9421 §3.3.3 HMAC using SHA-256 (`hmac-sha256`).
    HmacSha256,
    /// RFC 9421 HMAC using SHA-512 (`hmac-sha512`).
    HmacSha512,
    /// RFC 9421 §3.3.6 EdDSA using curve edwards25519 (`ed25519`).
    Ed25519,
}

/// Request verification enforcement policy for [`crate::HttpSignatureEngine`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HttpSignatureMode {
    /// Rejects missing or invalid signatures with `401 Unauthorized` (`WWW-Authenticate: Signature`).
    #[default]
    Enforce,
    /// Evaluates signatures and records telemetry without blocking requests.
    Monitor,
    /// Allows unsigned requests through, but enforces verification when `Signature` or `Signature-Input` is present.
    VerifyIfPresent,
}

/// Structured rejection reason emitted when RFC 9421 signature verification fails.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpSignatureRejectReason {
    /// Required `Signature` or `Signature-Input` header was absent.
    MissingHeader,
    /// `Signature` or `Signature-Input` failed RFC 8941 / RFC 9421 structured parsing.
    MalformedHeader,
    /// The `keyid` parameter did not match any key in the active key ring.
    UnknownKey,
    /// The declared `alg` parameter conflicted with the key's configured algorithm.
    AlgorithmMismatch,
    /// The key expired, `created` fell outside the allowed window, or `expires` already elapsed.
    ExpiredOrFuture,
    /// The `(keyid, nonce)` tuple was already observed within the replay window.
    ReplayedNonce,
    /// A required or declared covered component was absent from the HTTP message.
    MissingComponent,
    /// Constant-time HMAC or Ed25519 cryptographic signature verification failed.
    InvalidSignature,
}

/// Configuration and lifecycle errors returned by [`crate::HttpSignatureEngine`] and [`crate::HttpSignaturesPlugin`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpSignatureError {
    /// A key entry had an empty `key_id`.
    EmptyKeyId,
    /// A key entry contained forbidden quotes, backslashes, or control characters in `key_id`.
    InvalidKeyId,
    /// Two keys in the same key ring shared the same `key_id`.
    DuplicateKeyId,
    /// An HMAC key had empty secret bytes.
    EmptyKeyMaterial,
    /// An Ed25519 public key or seed did not have length 32 bytes.
    InvalidEd25519Key,
    /// A configured signature label was not a valid RFC 8941 dictionary key.
    InvalidLabel,
    /// A configured covered or required component identifier was invalid.
    InvalidComponent,
    /// A configured path prefix did not start with `'/'` or contained control bytes.
    InvalidPrefix,
    /// Response signing referenced an unknown or verify-only key ID.
    InvalidResponseSigningKey,
    /// [`crate::HttpSignaturesPlugin::init`] was called more than once in the same process.
    AlreadyInitialized,
}

/// Precompiled cryptographic key material eliminating impossible `None` states and per-request key setup.
pub(crate) enum CompiledKeyMaterial {
    /// Precomputed HMAC-SHA256 key schedule.
    HmacSha256(Key),
    /// Precomputed HMAC-SHA512 key schedule.
    HmacSha512(Key),
    /// Verify-only 32-byte Ed25519 public key.
    Ed25519Verify([u8; ED25519_PUBLIC_KEY_LEN]),
    /// Sign-and-verify 32-byte Ed25519 public key plus precompiled key pair.
    Ed25519SignVerify([u8; ED25519_PUBLIC_KEY_LEN], Arc<Ed25519KeyPair>),
}

/// Precompiled signing-only key material guaranteed to be signing-capable for response signing.
pub(crate) enum CompiledSigningMaterial {
    /// Precomputed HMAC-SHA256 key schedule.
    HmacSha256(Key),
    /// Precomputed HMAC-SHA512 key schedule.
    HmacSha512(Key),
    /// Precompiled Ed25519 signing key pair.
    Ed25519(Arc<Ed25519KeyPair>),
}
