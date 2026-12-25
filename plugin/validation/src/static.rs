use super::*;

/// Global process-wide [`ValidationPlugin`] singleton initialized once before server startup.
pub(crate) static VALIDATION_PLUGIN: OnceLock<ValidationPlugin> = OnceLock::new();

/// Round-robin counter assigning each worker thread a stable telemetry stripe.
pub(crate) static VALIDATION_STRIPE_ASSIGN: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread telemetry stripe index in `0..VALIDATION_METRIC_STRIPES`.
    pub(crate) static VALIDATION_THREAD_STRIPE: usize =
        VALIDATION_STRIPE_ASSIGN.fetch_add(1, Ordering::Relaxed) & VALIDATION_STRIPE_MASK;
}
