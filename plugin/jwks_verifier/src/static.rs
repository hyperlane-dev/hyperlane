use super::*;

/// Process-wide singleton holding the initialized [`JwksVerifierEngine`].
pub(crate) static GLOBAL_JWKS_VERIFIER_ENGINE: OnceLock<JwksVerifierEngine> = OnceLock::new();

/// Monotonic counter assigning each worker thread a cache-line-isolated telemetry stripe.
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Cached telemetry stripe index for the current worker thread.
    pub(crate) static THREAD_TELEMETRY_STRIPE: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
