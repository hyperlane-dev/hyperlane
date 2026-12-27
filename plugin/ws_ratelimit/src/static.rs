use super::*;

/// Process-wide singleton holding the initialized [`WsRateLimitEngine`].
pub(crate) static GLOBAL_WS_RATELIMIT_ENGINE: OnceLock<WsRateLimitEngine> = OnceLock::new();

/// Process-wide monotonic nanosecond clock anchor.
pub(crate) static MONOTONIC_EPOCH: OnceLock<Instant> = OnceLock::new();

/// Monotonic counter assigning stable thread-local telemetry stripe indices (`0..32`).
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread cache-line-isolated telemetry stripe index in `0..32`.
    pub(crate) static THREAD_TELEMETRY_STRIPE: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
