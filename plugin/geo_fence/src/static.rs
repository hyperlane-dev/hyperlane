use super::*;

/// Process-wide singleton holding the initialized [`GeoFencePlugin`].
pub(crate) static GEO_FENCE_PLUGIN: OnceLock<GeoFencePlugin> = OnceLock::new();

/// Monotonic counter assigning cache-line-isolated telemetry stripe indices to worker threads.
pub(crate) static GEO_FENCE_NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Thread-local telemetry stripe index in `0..GEO_FENCE_STATS_STRIPES`.
    pub(crate) static GEO_FENCE_THREAD_STRIPE: usize =
        GEO_FENCE_NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) & GEO_FENCE_STATS_STRIPE_MASK;
}
