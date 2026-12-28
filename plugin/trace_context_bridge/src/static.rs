use super::*;

/// Global process-wide compiled [`TraceContextBridgeEngine`] singleton.
pub(crate) static TRACE_CONTEXT_BRIDGE_ENGINE: OnceLock<TraceContextBridgeEngine> = OnceLock::new();

/// Monotonic counter assigning stable telemetry stripes across worker threads.
pub(crate) static TRACE_BRIDGE_NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

/// Monotonic counter contributing per-thread RNG seed uniqueness.
pub(crate) static TRACE_BRIDGE_RNG_SEED_SEQ: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// Per-thread telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static TRACE_BRIDGE_THREAD_STRIPE: usize =
        TRACE_BRIDGE_NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
    /// Per-thread SplitMix64 state for lock-free non-zero 128-bit trace ID and 64-bit span ID generation.
    pub(crate) static TRACE_BRIDGE_THREAD_RNG: Cell<u64> = Cell::new(init_thread_rng_seed());
}
