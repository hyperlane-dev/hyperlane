use super::*;

/// Reason why a concurrency acquisition was shed (`503 Service Unavailable`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShedReason {
    /// Global in-flight limit (or adaptive effective limit) was saturated.
    GlobalLimitExceeded,
    /// Matched route-prefix in-flight limit was saturated.
    PrefixLimitExceeded,
    /// Bounded wait timeout expired before a concurrency slot became available.
    WaitTimedOut,
}

/// Limiter ownership reference avoiding `Arc::clone`/`Arc::drop` contention for the global singleton.
pub(crate) enum LimiterRef {
    /// Inactive pooled permit slot holding no reference.
    Empty,
    /// Zero-refcount borrowed reference to the process-wide [`ConcurrencyPlugin`] limiter.
    Static(&'static ConcurrencyLimiterInner),
    /// Reference-counted ownership for standalone [`ConcurrencyLimiter`] instances.
    Shared(Arc<ConcurrencyLimiterInner>),
}

/// Synchronous hook acquisition decision preventing double-counting and enabling semaphore fast paths.
pub(crate) enum HookAcquireOutcome {
    /// Request admitted synchronously; tuple holds `(sem_permits, acquired_at_us_plus_one, prefix_slot)`.
    Admitted(Option<Box<Mutex<Option<HeldSemaphorePermits>>>>, u64, u32),
    /// Request shed immediately with `total_shed` already incremented once.
    Shed,
    /// Semaphore capacity is saturated and requires the async bounded wait queue.
    NeedsWaitQueue,
}
