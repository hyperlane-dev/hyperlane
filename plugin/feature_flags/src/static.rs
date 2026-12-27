use super::*;

/// Process-wide singleton holding the active [`FeatureFlagsPlugin`] instance.
pub(crate) static FEATURE_FLAGS_PLUGIN: OnceLock<FeatureFlagsPlugin> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a dedicated metric cache line.
pub(crate) static FEATURE_FLAGS_NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

/// Monotonic identifier generator assigning unique IDs to [`FeatureFlagsPlugin`] instances.
pub(crate) static FEATURE_FLAGS_NEXT_ENGINE_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// Per-thread metric stripe index (`0..FEATURE_FLAGS_METRIC_STRIPES`) eliminating cross-core cache-line bouncing.
    pub(crate) static FEATURE_FLAGS_THREAD_STRIPE: usize =
        FEATURE_FLAGS_NEXT_STRIPE.fetch_add(1, Ordering::Relaxed)
            & (FEATURE_FLAGS_METRIC_STRIPES - 1);

    /// Per-thread cached immutable [`FlagSnapshot`] keyed by `(engine_id, generation)` avoiding `RwLock` & `Arc` RMWs.
    pub(crate) static FEATURE_FLAGS_SNAPSHOT_CACHE: RefCell<ThreadSnapshotCache> = const {
        RefCell::new(ThreadSnapshotCache {
            engine_id: 0,
            generation: 0,
            snapshot: None,
        })
    };
}
