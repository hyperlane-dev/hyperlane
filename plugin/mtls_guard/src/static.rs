use super::*;

/// Global compiled [`MtlsGuardEngine`] singleton installed via [`MtlsGuardPlugin::init`].
pub(crate) static GLOBAL_MTLS_GUARD_ENGINE: OnceLock<MtlsGuardEngine> = OnceLock::new();

/// Round-robin thread counter assigning each OS thread to a cache-line-aligned telemetry stripe.
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Cached telemetry stripe index for the current thread.
    pub(crate) static THREAD_TELEMETRY_STRIPE: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
