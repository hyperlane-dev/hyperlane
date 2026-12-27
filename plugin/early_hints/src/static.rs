use super::*;

/// Process-wide initialized [`EarlyHintsEngine`] consulted by [`EarlyHintsRequestHook`] and [`EarlyHintsResponseHook`].
pub(crate) static GLOBAL_EARLY_HINTS: OnceLock<EarlyHintsEngine> = OnceLock::new();

/// Monotonic round-robin stripe counter distributing telemetry updates across cache lines.
pub(crate) static NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread stable telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPE_COUNT - 1);
}
