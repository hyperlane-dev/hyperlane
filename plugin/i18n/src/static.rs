use super::*;

/// Global compiled [`I18nEngine`] installed once via [`I18nPlugin::init`].
pub(crate) static GLOBAL_I18N: OnceLock<I18nEngine> = OnceLock::new();

/// Global round-robin counter assigning worker threads to distinct cache-line-aligned telemetry stripes.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Worker-local stripe index into [`I18nEngineInner::telemetry`].
    pub(crate) static TELEMETRY_STRIPE_IDX: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) % TELEMETRY_STRIPE_COUNT;
}
