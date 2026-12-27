use super::*;

/// Process-wide compiled [`BaggageEngine`] installed via [`BaggagePlugin::init`].
pub(crate) static GLOBAL_BAGGAGE_ENGINE: OnceLock<BaggageEngine> = OnceLock::new();

/// Monotonic counter assigning deterministic telemetry stripes to worker threads.
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

/// Reusable zero-sized rejection marker `Arc` avoiding per-reject heap allocation.
pub(crate) static REJECT_MARKER_ARC: OnceLock<ArcAnySendSync> = OnceLock::new();

thread_local! {
    /// Cached per-thread telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`), keeping TLS alignment `<= 8B`.
    pub(crate) static THREAD_TELEMETRY_STRIPE: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
