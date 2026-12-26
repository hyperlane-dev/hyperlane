/// Enforcement mode governing [`SigningPlugin`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SigningMode {
    /// Rejects invalid or replayed requests with `401 Unauthorized`.
    #[default]
    Block,
    /// Evaluates signatures and records telemetry without blocking requests.
    Monitor,
}

/// Evaluation outcome produced by [`SigningPlugin`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SigningOutcome {
    /// Signature, timestamp, key validity, and nonce replay checks all passed.
    Verified,
    /// Required signature, key ID, timestamp, or nonce header was missing or malformed.
    RejectedMissing,
    /// Provided key ID was not found in the active rotation ring.
    RejectedUnknownKey,
    /// Matched signing key was expired or request timestamp fell outside the skew window.
    RejectedExpired,
    /// Request nonce was already observed for the same key within the replay window.
    RejectedReplay,
    /// Constant-time HMAC-SHA256 verification failed.
    RejectedSignature,
    /// Request bypassed verification via method mask, include list, or exempt prefix.
    Bypassed,
}

/// Configuration validation errors returned by [`SigningPlugin::compile`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SigningError {
    /// A [`SigningKey`] was registered with an empty `key_id`.
    EmptyKeyId,
    /// A [`SigningKey`] was registered with an empty secret.
    EmptyKeySecret,
    /// Two [`SigningKey`] entries shared the same `key_id`.
    DuplicateKeyId,
    /// [`SigningConfig`] contained zero signing keys.
    NoKeysConfigured,
    /// [`SigningConfig::max_skew_secs`] was zero.
    InvalidMaxSkew,
    /// One of the configured header names was empty.
    EmptyHeaderName,
    /// An include or exempt path prefix was empty.
    EmptyPathPrefix,
}
