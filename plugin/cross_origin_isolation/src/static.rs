use super::*;

/// Process-wide compiled cross-origin isolation engine installed via [`CrossOriginIsolationPlugin::init`].
pub(crate) static GLOBAL_COI_ENGINE: OnceLock<CrossOriginIsolationEngine> = OnceLock::new();

/// Monotonic thread counter assigning each worker thread a stable telemetry stripe index.
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
