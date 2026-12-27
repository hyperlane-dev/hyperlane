use super::*;

/// Global process-wide [`RedirectEngine`] installed by [`RedirectPlugin::init`].
pub(crate) static GLOBAL_REDIRECT: OnceLock<RedirectEngine> = OnceLock::new();

/// Lock-free round-robin counter assigning cache-line-isolated telemetry stripes.
pub(crate) static NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

/// Pre-allocated shared [`ArcAnySendSync`] for untouched [`RedirectDecision`] (`RedirectReason::None`).
pub(crate) static DECISION_NONE_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Pre-allocated shared [`ArcAnySendSync`] for excluded [`RedirectDecision`] (`RedirectReason::Skipped`).
pub(crate) static DECISION_SKIPPED_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Pre-allocated shared [`ArcAnySendSync`] for loop-prevented [`RedirectDecision`].
pub(crate) static DECISION_LOOP_PREVENTED_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

thread_local! {
    /// Per-thread telemetry stripe index avoiding atomic contention across workers.
    pub(crate) static THREAD_TELEMETRY_STRIPE: usize =
        NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPE_COUNT - 1);
}
