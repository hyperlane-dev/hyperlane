use super::*;

/// Process-wide compiled deprecation governance engine installed via [`DeprecationPlugin::init`].
pub(crate) static GLOBAL_DEPRECATION_ENGINE: OnceLock<DeprecationEngine> = OnceLock::new();

/// Process-wide monotonic clock anchor avoiding repeated `SystemTime::now()` syscalls.
pub(crate) static DEPRECATION_CLOCK_ANCHOR: OnceLock<DeprecationClockAnchor> = OnceLock::new();

/// Monotonic thread counter assigning each worker thread a stable telemetry stripe index.
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
