use super::*;

/// Process-wide compiled Zipkin B3 propagation engine installed via [`B3PropagationPlugin::init`].
pub(crate) static B3_PROPAGATION_ENGINE: OnceLock<B3PropagationEngine> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a cache-line-isolated telemetry stripe.
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

/// Monotonic thread seed counter ensuring distinct per-thread `SplitMix64` PRNG streams.
pub(crate) static NEXT_RNG_SEED_COUNTER: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// Calling thread's assigned telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
    pub(crate) static THREAD_TELEMETRY_STRIPE: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPE_COUNT - 1);

    /// Lock-free per-thread `SplitMix64` PRNG state (8 bytes, `<= 64B` alignment for macOS x86_64 TLS).
    pub(crate) static THREAD_B3_RNG: Cell<u64> = Cell::new(seed_thread_rng());
}
