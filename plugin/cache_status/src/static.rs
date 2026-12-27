use super::*;

/// Process-wide compiled cache-status engine installed via [`CacheStatusPlugin::init`].
pub(crate) static GLOBAL_CACHE_STATUS_ENGINE: OnceLock<CacheStatusEngine> = OnceLock::new();

/// Monotonic counter assigning deterministic telemetry stripe slots to worker threads.
pub(crate) static TELEMETRY_THREAD_COUNTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread telemetry stripe index eliminating false sharing across workers.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        TELEMETRY_THREAD_COUNTER.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
