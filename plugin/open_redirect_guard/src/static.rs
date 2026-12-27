use super::*;

/// Process-wide compiled Open Redirect Guard engine installed via [`OpenRedirectGuardPlugin::init`].
pub(crate) static OPEN_REDIRECT_GUARD_ENGINE: OnceLock<OpenRedirectGuardEngine> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a cache-line-isolated telemetry stripe.
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Calling thread's assigned telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
    pub(crate) static THREAD_TELEMETRY_STRIPE: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
