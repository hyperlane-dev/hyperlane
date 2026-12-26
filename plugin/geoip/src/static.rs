use super::*;

/// Process-wide compiled [`GeoIpEngine`] installed once by [`GeoIpPlugin::init`].
pub(crate) static GEOIP_ENGINE: OnceLock<GeoIpEngine> = OnceLock::new();

/// Monotonic stripe counter assigning each worker thread a distinct telemetry stripe.
pub(crate) static NEXT_STRIPE_ID: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Worker-local telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
    pub(crate) static WORKER_STRIPE_IDX: usize =
        NEXT_STRIPE_ID.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPE_COUNT - 1);
}
