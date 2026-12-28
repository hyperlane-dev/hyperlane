/// Operating mode governing how [`PayloadEncryptEngine`] enforces request decryption and response encryption.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PayloadEncryptMode {
    /// Rejects unencrypted requests on protected routes (`400`), decrypts valid requests, and encrypts responses.
    #[default]
    RequireEncrypted,
    /// Decrypts requests carrying an envelope and encrypts their responses; passes plaintext requests through.
    Opportunistic,
    /// Leaves incoming requests untouched and encrypts all outgoing responses on protected routes.
    EncryptResponseOnly,
    /// Evaluates envelopes, AEAD tags, and replay checks without blocking or mutating failed requests.
    MonitorOnly,
}

/// Wire encoding format used for HTTP ciphertext bodies (`ciphertext || poly1305_tag`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PayloadWireMode {
    /// Raw binary `ciphertext || tag16` body bytes (zero encoding expansion).
    #[default]
    Binary,
    /// Unpadded RFC 4648 URL-safe Base64 ASCII encoding of `ciphertext || tag16`.
    Base64Url,
}

/// Enterprise configuration presets constructing opinionated [`PayloadEncryptConfig`] profiles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PayloadEncryptPreset {
    /// Strict PCI-DSS profile: `RequireEncrypted`, `Binary`, tenant AAD binding, 256 KiB cap, 120 s replay guard.
    PciStrict,
    /// Zero-downtime key-rotation profile: `RequireEncrypted` with active + grace keys and status header echo.
    KeyRotationGrace,
    /// Outbound-only sealing profile: `EncryptResponseOnly` sealing responses with active key.
    ResponseSealOnly,
    /// Dual-mode migration gateway: `Opportunistic` + `Base64Url` supporting plaintext and encrypted clients.
    OpportunisticGateway,
    /// Non-blocking rollout auditing profile: `MonitorOnly` recording adoption and validation failures.
    MonitorAudit,
}

/// Granular per-request decision recorded inside [`PayloadEncryptSummary`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PayloadEncryptDecision {
    /// Request payload was authenticated and decrypted in place.
    Decrypted,
    /// Outbound response payload was sealed (in `EncryptResponseOnly` or after decryption).
    EncryptedResponse,
    /// Plaintext request passed through untouched (e.g. `Opportunistic` without envelope).
    #[default]
    PassedPlaintext,
    /// Middleware was disabled via configuration.
    BypassDisabled,
    /// Request path matched an exempt route or prefix.
    BypassExemptRoute,
    /// Request path did not match configured protected routes.
    BypassUnprotectedRoute,
    /// Protected request lacked required encryption headers (`400 Bad Request`).
    RejectedMissingEnvelope,
    /// Envelope header or nonce header was malformed (`400 Bad Request`).
    RejectedMalformedEnvelope,
    /// Envelope referenced an unknown key identifier (`401 Unauthorized`).
    RejectedUnknownKey,
    /// Poly1305 AEAD tag verification failed (`401 Unauthorized`).
    RejectedAuthFailed,
    /// Nonce replay detected within the sliding anti-replay window (`401 Unauthorized`).
    RejectedReplayNonce,
    /// Incoming encrypted body exceeded `max_ciphertext_bytes` (`413 Payload Too Large`).
    RejectedTooLarge,
    /// Wire body failed decoding or was shorter than the 16-byte AEAD tag (`422 Unprocessable Entity`).
    RejectedInvalidWire,
    /// Policy failure observed non-blockingly under `MonitorOnly` mode.
    MonitoredViolation,
}

/// Configuration validation and lifecycle errors returned by [`PayloadEncryptEngine::compile`] and [`PayloadEncryptPlugin::init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PayloadEncryptError {
    /// Active key `kid` was empty.
    EmptyActiveKid,
    /// Key `kid` contained non-token bytes or exceeded [`MAX_KID_LEN`].
    InvalidKid(String),
    /// Duplicate `kid` appeared in the active + grace key ring.
    DuplicateKid(String),
    /// A 256-bit key was all zeros.
    ZeroKey(String),
    /// Configured HTTP header name was empty or contained invalid RFC 9110 token characters.
    InvalidHeaderName(String),
    /// Configured HTTP header value was empty or contained control characters.
    InvalidHeaderValue(String),
    /// Configured protected or exempt path rule did not start with `/` or contained unsafe bytes.
    InvalidRouteRule(String),
    /// `max_ciphertext_bytes` was smaller than [`AEAD_TAG_LEN`].
    InvalidMaxCiphertextBytes,
    /// Replay protection was enabled with zero window duration or zero shard capacity.
    InvalidReplayWindow,
    /// Global [`PayloadEncryptPlugin`] singleton was already initialized.
    AlreadyInitialized,
}

/// Synchronous rejection kind staged in [`Context`] for `try_handle_sync -> handle` wire emission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PendingRejectKind {
    /// `400 Bad Request`.
    BadRequest,
    /// `401 Unauthorized`.
    Unauthorized,
    /// `413 Payload Too Large`.
    PayloadTooLarge,
    /// `422 Unprocessable Entity`.
    UnprocessableEntity,
}
