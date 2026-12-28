use super::*;

/// Process-wide [`PayloadEncryptEngine`] singleton backing [`PayloadEncryptRequestHook`] and [`PayloadEncryptResponseHook`].
pub(crate) static GLOBAL_PAYLOAD_ENCRYPT: OnceLock<PayloadEncryptEngine> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a cache-line-isolated telemetry stripe.
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Cached per-thread telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPE_COUNT - 1);
}
