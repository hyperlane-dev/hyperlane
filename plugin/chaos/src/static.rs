use super::*;

/// Global compiled chaos engine installed once via [`ChaosPlugin::init`].
pub(crate) static CHAOS_ENGINE: OnceLock<ChaosEngine> = OnceLock::new();

/// Global counter assigning worker threads to distinct cache-line-aligned telemetry stripes.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Global counter assigning distinct initial seeds to per-thread `xoroshiro128++` generators.
pub(crate) static RNG_SEED_COUNTER: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// Worker-local stripe index into [`ChaosEngineInner::telemetry`].
    pub(crate) static TELEMETRY_STRIPE_IDX: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) % TELEMETRY_STRIPE_COUNT;

    /// Worker-local zero-lock `xoroshiro128++` PRNG for basis-point sampling and bounded jitter delays.
    pub(crate) static CHAOS_RNG: Cell<Xoroshiro128PlusPlus> = Cell::new(
        Xoroshiro128PlusPlus::from_seed(
            RNG_SEED_COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_mul(RNG_SEED_BASE)
        )
    );
}
