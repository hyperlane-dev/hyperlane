use super::*;

/// Request ID generation strategy used when minting fresh correlation identifiers.
#[derive(Clone)]
pub enum RequestIdStrategy {
    /// RFC 9562 time-ordered 36-byte UUIDv7 with thread-local monotonic 12-bit sub-millisecond counter.
    UuidV7,
    /// 26-byte Crockford Base32 monotonic ULID.
    Ulid,
    /// Compact Base62 ID prefixed with a static label (for example `req_...`).
    PrefixedBase62 {
        /// Static ASCII prefix prepended before the random Base62 characters.
        prefix: String,
        /// Number of random Base62 characters generated after `prefix`.
        random_len: usize,
    },
    /// Lowercase hexadecimal ID prefixed with a static label (for example `req_...`).
    PrefixedHex {
        /// Static ASCII prefix prepended before the random hex characters.
        prefix: String,
        /// Number of random lowercase hex characters generated after `prefix`.
        random_len: usize,
    },
    /// User-supplied thread-safe generator closure.
    Custom(RequestIdGenerator),
}

/// Incoming request header trust and sanitization policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RequestIdTrustPolicy {
    /// Ignore any caller-supplied header and always generate a fresh request ID.
    AlwaysGenerate,
    /// Trust and propagate valid incoming IDs; replace absent or malformed IDs with a newly generated ID.
    #[default]
    TrustValidOrGenerate,
    /// Trust valid incoming IDs, generate when absent, and reject malformed incoming IDs with `400 Bad Request`.
    TrustValidOrReject400,
}

/// Operating mode controlling whether invalid IDs under `TrustValidOrReject400` block or only record telemetry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RequestIdMode {
    /// Actively reject malformed incoming IDs with `400 Bad Request` under `TrustValidOrReject400`.
    #[default]
    Enforce,
    /// Record `invalid_rejected` telemetry without blocking, falling back to a freshly generated ID.
    Monitor,
}

/// Outcome recorded in [`hyperlane::Context`] by [`crate::RequestIdRequestHook`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestIdDecision {
    /// A fresh request ID was generated because no incoming header was present or `AlwaysGenerate` was active.
    Generated,
    /// A valid caller-supplied request ID was validated and propagated.
    Propagated,
    /// An invalid caller-supplied request ID was sanitized and replaced with a freshly generated ID.
    InvalidReplaced,
    /// An invalid caller-supplied request ID triggered rejection (`400 Bad Request` in `Enforce` mode).
    InvalidRejected,
    /// The request matched an excluded path, prefix, or HTTP method and was bypassed.
    Skipped,
}

/// Configuration or initialization error returned by [`crate::RequestIdEngine::try_new`] and [`crate::RequestIdPlugin::init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequestIdError {
    /// Configured request, fallback, or response header name is empty or contains invalid characters.
    InvalidHeaderName(String),
    /// Configured `Context` attribute key is empty or contains quotes or control bytes.
    InvalidAttributeKey,
    /// Configured `min_length` / `max_length` bounds are inconsistent or exceed `1024`.
    InvalidLengthBounds,
    /// Configured prefixed strategy has an invalid prefix, zero random length, or exceeds `max_length`.
    InvalidStrategy,
    /// Configured excluded path or prefix does not start with `'/'` or contains control characters.
    InvalidPath(String),
    /// [`crate::RequestIdPlugin::init`] was invoked after the process-wide singleton was already initialized.
    AlreadyInitialized,
}
