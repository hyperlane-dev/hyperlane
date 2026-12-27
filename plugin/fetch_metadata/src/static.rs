use super::*;

/// Process-wide singleton compiled engine initialized via [`FetchMetadataPlugin::init`].
pub(crate) static GLOBAL_FETCH_METADATA_ENGINE: OnceLock<FetchMetadataEngine> = OnceLock::new();

/// Monotonic stripe counter distributing worker threads across [`TELEMETRY_STRIPES`].
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Thread-local telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
