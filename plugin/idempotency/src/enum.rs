use super::*;

/// Result of attempting to acquire or replay an `Idempotency-Key` in an [`IdempotencyStore`].
#[derive(Clone, Debug)]
pub enum IdempotencyLookup {
    /// No prior entry existed; this caller acquired the exclusive `InFlight` slot.
    Acquired,
    /// Another request with the same key and fingerprint is currently executing (`409 Conflict`).
    InFlight,
    /// A prior or in-flight entry exists under the same key with a different request fingerprint (`422`).
    FingerprintMismatch,
    /// A completed cached response matched both key and fingerprint and is ready for zero-copy replay.
    Replayed(Arc<StoredIdempotentResponse>),
}

/// Internal shard slot state stored inside [`InMemoryIdempotencyStore`].
#[derive(Clone)]
pub(crate) enum IdempotencySlotState {
    /// Request is currently executing in a route handler.
    InFlight,
    /// Request finished and its response is cached for zero-copy replay.
    Completed(Arc<StoredIdempotentResponse>),
}

/// Stashed rejection or cached replay decision computed synchronously in `try_handle_sync`.
#[derive(Clone)]
pub(crate) enum IdempotencyPendingReject {
    /// Missing required key or malformed key (`400 Bad Request`).
    BadKey,
    /// Identical key is currently in flight (`409 Conflict`).
    InFlight,
    /// Key reused with a different request fingerprint (`422 Unprocessable Entity`).
    FingerprintMismatch,
    /// Cached response ready for zero-copy wire replay.
    Replayed(Arc<StoredIdempotentResponse>),
}
