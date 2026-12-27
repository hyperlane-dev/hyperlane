use super::*;

/// Process-wide global compiled [`IpReputationPlugin`] slot initialized once via [`IpReputationPlugin::init`].
pub(crate) static GLOBAL_IP_REPUTATION: OnceLock<IpReputationPlugin> = OnceLock::new();

/// Monotonic thread counter assigning each worker thread a deterministic cache-line-isolated telemetry stripe.
pub(crate) static NEXT_STATS_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Cached per-thread telemetry stripe index in `0..STATS_STRIPES`.
    pub(crate) static THREAD_STATS_STRIPE: usize =
        NEXT_STATS_STRIPE.fetch_add(1, Ordering::Relaxed) & STATS_STRIPE_MASK;
}
