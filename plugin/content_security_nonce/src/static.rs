use super::*;

/// Process-wide [`ContentSecurityNonceEngine`] singleton installed by [`ContentSecurityNoncePlugin::init`].
pub(crate) static GLOBAL_CSP_NONCE_ENGINE: OnceLock<ContentSecurityNonceEngine> = OnceLock::new();

/// Monotonic counter assigning cache-line-isolated telemetry stripes to worker threads.
pub(crate) static TELEMETRY_STRIPE_ASSIGNER: AtomicUsize = AtomicUsize::new(0);

/// Monotonic domain-separation counter mixed into each thread-local ChaCha20 CSPRNG seed.
pub(crate) static NONCE_SEED_COUNTER: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// Thread-local telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static THREAD_TELEMETRY_STRIPE: usize =
        TELEMETRY_STRIPE_ASSIGNER.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPES - 1);

    /// Thread-local OS-seeded ChaCha20/SplitMix64 CSPRNG emitting zero-syscall cryptographic nonces.
    pub(crate) static THREAD_NONCE_RNG: RefCell<ChaChaNonceRng> =
        RefCell::new(seed_chacha_nonce_rng());
}
