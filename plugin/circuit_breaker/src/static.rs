use super::*;

/// Global process-wide [`CircuitBreakerPlugin`] singleton initialized via [`CircuitBreakerPlugin::init`].
pub(crate) static CIRCUIT_BREAKER_PLUGIN: OnceLock<CircuitBreakerPlugin> = OnceLock::new();

/// Round-robin thread stripe allocator spreading threads uniformly across cache-line stripes.
pub(crate) static CIRCUIT_BREAKER_NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Cached per-thread stripe identifier avoiding atomic contention on hot window updates.
    pub(crate) static CIRCUIT_BREAKER_THREAD_STRIPE: usize =
        CIRCUIT_BREAKER_NEXT_STRIPE.fetch_add(1, Ordering::Relaxed);
}
