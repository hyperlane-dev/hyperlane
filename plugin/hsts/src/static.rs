use super::*;

/// Process-wide compiled HSTS engine installed via [`HstsPlugin::init`].
pub(crate) static GLOBAL_HSTS_ENGINE: OnceLock<HstsEngine> = OnceLock::new();

/// Monotonic counter assigning deterministic telemetry stripe slots to worker threads.
pub(crate) static TELEMETRY_THREAD_COUNTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread telemetry stripe index avoiding atomic contention across workers.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        TELEMETRY_THREAD_COUNTER.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
