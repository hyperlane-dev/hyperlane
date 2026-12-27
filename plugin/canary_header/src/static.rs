use super::*;

/// Process-wide singleton holding the initialized [`CanaryHeaderPlugin`].
pub(crate) static CANARY_HEADER_PLUGIN: OnceLock<CanaryHeaderPlugin> = OnceLock::new();

/// Monotonic atomic counter assigning cache-line-isolated telemetry stripe indices to worker threads.
pub(crate) static CANARY_NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Thread-local telemetry stripe index in `0..CANARY_STATS_STRIPES`.
    pub(crate) static CANARY_THREAD_STRIPE: usize =
        CANARY_NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) & CANARY_STATS_STRIPE_MASK;
}
