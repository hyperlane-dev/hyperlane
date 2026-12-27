use super::*;

/// Process-wide compiled RFC 9421 HTTP Signatures engine installed by [`HttpSignaturesPlugin::init`].
pub(crate) static HTTP_SIGNATURES_ENGINE: OnceLock<HttpSignatureEngine> = OnceLock::new();

/// Monotonic wall-clock anchor initialized once to avoid per-request `SystemTime::now()` syscalls.
pub(crate) static CLOCK_ANCHOR: OnceLock<ClockAnchor> = OnceLock::new();

/// Monotonic generator assigning unique IDs to compiled engines for thread-local key-ring caching.
pub(crate) static NEXT_ENGINE_ID: AtomicU64 = AtomicU64::new(1);

/// Monotonic counter assigning deterministic response-signing nonces.
pub(crate) static RESPONSE_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Monotonic stripe allocator assigning each worker thread a cache-line-isolated telemetry stripe.
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Calling thread's assigned telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
    pub(crate) static THREAD_TELEMETRY_STRIPE: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPE_COUNT - 1);

    /// Calling thread's lock-free cached key-ring snapshot keyed by `(engine_id, generation)`.
    pub(crate) static THREAD_KEY_RING_CACHE: RefCell<ThreadKeyRingCache> = const {
        RefCell::new(ThreadKeyRingCache {
            engine_id: 0,
            generation: 0,
            ring: None,
        })
    };
}
