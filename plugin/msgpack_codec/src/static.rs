use super::*;

/// Process-wide compiled [`MsgPackCodecEngine`] singleton installed by [`MsgPackCodecPlugin::init`].
pub(crate) static GLOBAL_ENGINE: OnceLock<MsgPackCodecEngine> = OnceLock::new();

/// Process-wide monotonic counter assigning each worker thread to a cache-line-isolated telemetry stripe.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Stable per-thread telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
