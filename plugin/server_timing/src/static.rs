use super::*;

/// Process-wide compiled W3C Server Timing engine installed via [`ServerTimingPlugin::init`].
pub(crate) static SERVER_TIMING_ENGINE: OnceLock<ServerTimingEngine> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a cache-line-isolated telemetry stripe.
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Calling thread's assigned telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
    pub(crate) static THREAD_TELEMETRY_STRIPE: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPE_COUNT - 1);
}
