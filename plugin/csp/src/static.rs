use super::*;

/// Process-wide compiled CSP engine installed via [`CspPlugin::init`].
pub(crate) static GLOBAL_CSP_ENGINE: OnceLock<CspEngine> = OnceLock::new();

/// Monotonic counter assigning deterministic telemetry stripe slots to worker threads.
pub(crate) static TELEMETRY_THREAD_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Monotonic counter mixed into each thread's ChaCha20 CSPRNG seed for guaranteed domain separation.
pub(crate) static NONCE_SEED_COUNTER: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// Per-thread telemetry stripe index avoiding atomic contention across workers.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        TELEMETRY_THREAD_COUNTER.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;

    /// Per-thread RFC 8439 ChaCha20 CSPRNG seeded from OS entropy for zero-syscall nonce generation.
    pub(crate) static THREAD_NONCE_RNG: RefCell<ChaCha20Rng> = RefCell::new(seed_chacha20_rng());
}
