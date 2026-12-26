use super::*;

/// Global compiled content negotiation engine installed once via [`ContentNegotiationPlugin::init`].
pub(crate) static CONTENT_NEGOTIATION_ENGINE: OnceLock<ContentNegotiationEngine> = OnceLock::new();

/// Monotonic thread-stripe assigner distributing worker threads across 32 cache-line stripes.
pub(crate) static TELEMETRY_STRIPE_NEXT: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Worker-local telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
    pub(crate) static TELEMETRY_STRIPE_IDX: usize =
        TELEMETRY_STRIPE_NEXT.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPE_COUNT - 1);
}
