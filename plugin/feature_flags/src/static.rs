use super::*;

/// Process-wide singleton holding the active [`FeatureFlagsPlugin`] instance.
pub(crate) static FEATURE_FLAGS_PLUGIN: OnceLock<FeatureFlagsPlugin> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a dedicated metric cache line.
pub(crate) static FEATURE_FLAGS_NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread metric stripe index (`0..FEATURE_FLAGS_METRIC_STRIPES`) eliminating cross-core cache-line bouncing.
    pub(crate) static FEATURE_FLAGS_THREAD_STRIPE: usize =
        FEATURE_FLAGS_NEXT_STRIPE.fetch_add(1, Ordering::Relaxed)
            & (FEATURE_FLAGS_METRIC_STRIPES - 1);
}
