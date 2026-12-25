use super::*;

/// Process-wide singleton holding the initialized [`WafPlugin`].
pub(crate) static GLOBAL_WAF_PLUGIN: OnceLock<WafPlugin> = OnceLock::new();

/// Shared static attribute marker stamped when a WAF rejection is staged synchronously.
pub(crate) static WAF_REJECTED_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a dedicated metric cache line.
pub(crate) static WAF_NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread metric stripe index (`0..WAF_METRIC_STRIPES`) eliminating cross-core cache-line bouncing.
    pub(crate) static WAF_THREAD_STRIPE: usize =
        WAF_NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) & (WAF_METRIC_STRIPES - 1);
}
