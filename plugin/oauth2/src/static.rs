use super::*;

/// Process-wide singleton holding the initialized [`OAuth2Engine`].
pub(crate) static OAUTH2_ENGINE: OnceLock<OAuth2Engine> = OnceLock::new();

/// Global stripe assignment counter for per-thread atomic telemetry counters.
pub(crate) static OAUTH2_TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Monotonic wall-clock anchor avoiding repeated `SystemTime::now()` syscalls on hot cache hits.
pub(crate) static OAUTH2_CLOCK_ANCHOR: OnceLock<OAuth2ClockAnchor> = OnceLock::new();

thread_local! {
    /// Stable per-thread index (`0..SHARD_COUNT`) eliminating atomic counter contention.
    pub(crate) static OAUTH2_THREAD_STRIPE: usize =
        OAUTH2_TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) & (SHARD_COUNT - 1);
}
