use super::*;

/// Process-wide [`DedupPlugin`] singleton initialized once before server startup.
pub(crate) static GLOBAL_DEDUP_PLUGIN: OnceLock<DedupPlugin> = OnceLock::new();

/// Shared static attribute marker stamped on requests that bypassed coalescing.
pub(crate) static DEDUP_BYPASSED_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Round-robin thread counter assigning each worker thread a stable telemetry stripe.
pub(crate) static DEDUP_STRIPE_ASSIGN: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread telemetry stripe index in `0..DEDUP_METRIC_STRIPES`.
    pub(crate) static DEDUP_THREAD_STRIPE: usize =
        DEDUP_STRIPE_ASSIGN.fetch_add(1, Ordering::Relaxed) & (DEDUP_METRIC_STRIPES - 1);
}
