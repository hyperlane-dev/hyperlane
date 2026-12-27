use super::*;

/// Process-wide singleton compiled engine initialized via [`ClearSiteDataPlugin::init`].
pub(crate) static GLOBAL_CLEAR_SITE_DATA_ENGINE: OnceLock<ClearSiteDataEngine> = OnceLock::new();

/// Monotonic stripe counter distributing worker threads across [`TELEMETRY_STRIPES`].
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Thread-local telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
