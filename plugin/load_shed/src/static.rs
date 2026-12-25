use super::*;

/// Global process-wide [`LoadShedPlugin`] singleton initialized once before server startup.
pub(crate) static LOAD_SHED_PLUGIN: OnceLock<LoadShedPlugin> = OnceLock::new();

/// Shared static attribute marker stashed when `try_handle_sync` sheds a request.
pub(crate) static LOAD_SHED_REJECT_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Round-robin thread counter assigning each worker thread a stable telemetry stripe.
pub(crate) static LOAD_SHED_STRIPE_ASSIGN: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread telemetry stripe index in `0..LOAD_SHED_METRIC_STRIPES`.
    pub(crate) static LOAD_SHED_THREAD_STRIPE: usize =
        LOAD_SHED_STRIPE_ASSIGN.fetch_add(1, Ordering::Relaxed) & LOAD_SHED_STRIPE_MASK;
    /// Per-thread monotonic sequence counter driving lock-free deterministic RED hashing.
    pub(crate) static LOAD_SHED_RED_SEQ: Cell<u64> =
        Cell::new((LOAD_SHED_STRIPE_ASSIGN.load(Ordering::Relaxed) as u64).wrapping_mul(SPLITMIX64_GAMMA));
}
