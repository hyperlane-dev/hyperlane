use super::*;

/// Process-wide compiled [`BandwidthLimitEngine`] singleton installed by [`BandwidthLimitPlugin::init`].
pub(crate) static GLOBAL_ENGINE: OnceLock<BandwidthLimitEngine> = OnceLock::new();

/// Process-wide monotonic counter assigning each worker thread to a cache-line-isolated telemetry stripe.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Process-wide monotonic epoch anchor for lock-free integer nanosecond GCRA timestamps.
pub(crate) static MONOTONIC_EPOCH: OnceLock<Instant> = OnceLock::new();

thread_local! {
    /// Stable per-thread telemetry stripe index in `0..STRIPE_COUNT`.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) & STRIPE_MASK;
}
