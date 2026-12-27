use super::*;

/// Process-wide singleton holding the initialized [`GraphQlDepthEngine`].
pub(crate) static GRAPHQL_DEPTH_ENGINE: OnceLock<GraphQlDepthEngine> = OnceLock::new();

/// Monotonic atomic counter assigning cache-line-isolated telemetry stripes to worker threads.
pub(crate) static GRAPHQL_DEPTH_NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Thread-local telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static GRAPHQL_DEPTH_THREAD_STRIPE: usize =
        GRAPHQL_DEPTH_NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
