use super::*;

/// Global process-wide [`TracingPlugin`] singleton initialized via [`TracingPlugin::init`].
pub(crate) static TRACING_PLUGIN: OnceLock<TracingPlugin> = OnceLock::new();

/// Lock-free monotonic counter feeding non-blocking trace and span ID generation.
pub(crate) static TRACE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Process-unique entropy seed initialized once on first ID generation.
pub(crate) static TRACE_SEED: OnceLock<u64> = OnceLock::new();

thread_local! {
    /// Per-thread xoroshiro128++ PRNG state eliminating global atomic and `OnceLock` loads on ID minting.
    pub(crate) static LOCAL_TRACE_RNG: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}
