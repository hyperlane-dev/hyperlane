use super::*;

/// Process-wide compiled surrogate-control engine installed via [`SurrogateControlPlugin::init`].
pub(crate) static GLOBAL_SURROGATE_ENGINE: OnceLock<SurrogateControlEngine> = OnceLock::new();

/// Monotonic counter assigning deterministic telemetry stripe slots to worker threads.
pub(crate) static TELEMETRY_THREAD_COUNTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread telemetry stripe index eliminating false sharing across workers.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        TELEMETRY_THREAD_COUNTER.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
