use super::*;

/// Process-wide compiled [`AcceptLanguageRedirectEngine`] singleton installed by [`AcceptLanguageRedirectPlugin::init`].
pub(crate) static GLOBAL_ENGINE: OnceLock<AcceptLanguageRedirectEngine> = OnceLock::new();

/// Process-wide monotonic counter assigning each worker thread to a cache-line-isolated telemetry stripe.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Stable per-thread telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, atomic::Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
