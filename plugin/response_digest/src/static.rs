use super::*;

/// Process-wide singleton [`ResponseDigestEngine`] initialized via [`ResponseDigestPlugin::init`].
pub(crate) static GLOBAL_ENGINE: OnceLock<ResponseDigestEngine> = OnceLock::new();

/// Monotonic counter assigning each worker thread a stable telemetry stripe index.
pub(crate) static NEXT_STRIPE_IDX: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Worker-thread-local telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static THREAD_STRIPE_IDX: usize =
        NEXT_STRIPE_IDX.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPES - 1);
}
