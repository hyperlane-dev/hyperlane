use super::*;

/// Global compiled TUS engine installed once via [`TusPlugin::init`].
pub(crate) static TUS_ENGINE: OnceLock<TusEngine> = OnceLock::new();

/// Global counter assigning worker threads to distinct cache-line-aligned telemetry stripes.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Worker-local stripe index into [`TusEngineInner::telemetry`].
    pub(crate) static TELEMETRY_STRIPE_IDX: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) % TELEMETRY_STRIPE_COUNT;
}
