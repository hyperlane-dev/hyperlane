use super::*;

/// Global process-wide [`AdaptiveTimeoutEngine`] singleton initialized via [`AdaptiveTimeoutPlugin::init`].
pub(crate) static GLOBAL_ADAPTIVE_TIMEOUT: OnceLock<AdaptiveTimeoutEngine> = OnceLock::new();

/// Atomic round-robin counter assigning collision-free telemetry stripe indices to worker threads.
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Worker-local telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static TELEMETRY_STRIPE_IDX: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPES - 1);
}
