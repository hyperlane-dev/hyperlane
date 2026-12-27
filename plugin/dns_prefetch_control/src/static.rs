use super::*;

/// Global process-wide [`DnsPrefetchControlEngine`] initialized via [`DnsPrefetchControlPlugin::init`].
pub(crate) static GLOBAL_ENGINE: OnceLock<DnsPrefetchControlEngine> = OnceLock::new();

/// Monotonic round-robin stripe allocator assigning each worker thread a fixed telemetry stripe.
pub(crate) static STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Cached telemetry stripe index (`0..32`) for the current worker thread.
    pub(crate) static THREAD_STRIPE: usize =
        STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
