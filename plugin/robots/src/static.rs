use super::*;

/// Global compiled [`RobotsEngine`] installed once via [`RobotsPlugin::init`].
pub(crate) static GLOBAL_ROBOTS: OnceLock<RobotsEngine> = OnceLock::new();

/// Global round-robin counter assigning worker threads to distinct cache-line-aligned telemetry stripes.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Worker-local stripe index into [`RobotsEngineInner::telemetry`].
    pub(crate) static TELEMETRY_STRIPE_IDX: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) % TELEMETRY_STRIPE_COUNT;
}
