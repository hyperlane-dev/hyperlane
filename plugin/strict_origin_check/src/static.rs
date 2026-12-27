use super::*;

/// Process-wide compiled [`StrictOriginCheckEngine`] singleton installed by [`StrictOriginCheckPlugin::init`].
pub(crate) static GLOBAL_ENGINE: OnceLock<StrictOriginCheckEngine> = OnceLock::new();

/// Process-wide monotonic counter assigning each worker thread to a cache-line-isolated telemetry stripe.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Preallocated zero-sized rejection marker shared across contexts when `try_handle_sync` stages a wire rejection.
pub(crate) static REJECT_PENDING_ARC: OnceLock<ArcAnySendSync> = OnceLock::new();

thread_local! {
    /// Stable per-thread telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
