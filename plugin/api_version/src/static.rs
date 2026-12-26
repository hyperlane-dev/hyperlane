use super::*;

/// Process-wide compiled API versioning engine installed via [`ApiVersionPlugin::init`].
pub(crate) static GLOBAL_API_VERSION_ENGINE: OnceLock<ApiVersionEngine> = OnceLock::new();

/// Monotonic counter assigning deterministic stripe slots to worker threads.
pub(crate) static TELEMETRY_THREAD_COUNTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread telemetry stripe index avoiding atomic contention across workers.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        TELEMETRY_THREAD_COUNTER.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
