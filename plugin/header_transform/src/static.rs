use super::*;

/// Global compiled header-transform engine installed once via [`HeaderTransformPlugin::init`].
pub(crate) static HEADER_TRANSFORM_ENGINE: OnceLock<HeaderTransformEngine> = OnceLock::new();

/// Global counter assigning worker threads to distinct cache-line-aligned telemetry stripes.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Worker-local stripe index into [`HeaderTransformEngineInner::telemetry`].
    pub(crate) static TELEMETRY_STRIPE_IDX: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) % TELEMETRY_STRIPE_COUNT;
}
