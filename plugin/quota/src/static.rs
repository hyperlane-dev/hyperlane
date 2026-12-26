use super::*;

/// Global process-wide [`QuotaPlugin`] singleton.
pub(crate) static QUOTA_PLUGIN: OnceLock<QuotaPlugin> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a dedicated telemetry cache line.
pub(crate) static QUOTA_NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread telemetry stripe index (`0..QUOTA_METRIC_STRIPES`).
    pub(crate) static QUOTA_THREAD_STRIPE: usize =
        QUOTA_NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) & (QUOTA_METRIC_STRIPES - 1);
}
