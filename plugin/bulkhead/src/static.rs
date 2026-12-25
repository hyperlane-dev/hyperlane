use super::*;

/// Process-wide [`BulkheadPlugin`] singleton initialized once before server startup.
pub(crate) static GLOBAL_BULKHEAD_PLUGIN: OnceLock<BulkheadPlugin> = OnceLock::new();

/// Shared static context attribute marker noting a synchronous immediate bulkhead rejection.
pub(crate) static BULKHEAD_REJECT_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a dedicated metric cache line.
pub(crate) static BULKHEAD_NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread metric stripe index (`0..BULKHEAD_METRIC_STRIPES`) eliminating cross-core bouncing.
    pub(crate) static BULKHEAD_THREAD_STRIPE: usize =
        BULKHEAD_NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) & (BULKHEAD_METRIC_STRIPES - 1);
}
