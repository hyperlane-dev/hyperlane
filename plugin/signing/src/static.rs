use super::*;

/// Process-wide initialized [`SigningEngine`] consulted by [`SigningRequestHook`].
pub(crate) static GLOBAL_SIGNING: OnceLock<SigningEngine> = OnceLock::new();

/// Process-wide monotonic wall-clock anchor eliminating per-request `SystemTime::now()` syscalls.
pub(crate) static SIGNING_CLOCK_ANCHOR: OnceLock<SigningClockAnchor> = OnceLock::new();

/// Monotonic round-robin stripe counter distributing telemetry updates across cache lines.
pub(crate) static NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

/// Shared static [`ArcAnySendSync`] marker for [`SigningOutcome::Verified`].
pub(crate) static OUTCOME_VERIFIED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared static [`ArcAnySendSync`] marker for [`SigningOutcome::RejectedMissing`].
pub(crate) static OUTCOME_REJECTED_MISSING: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared static [`ArcAnySendSync`] marker for [`SigningOutcome::RejectedUnknownKey`].
pub(crate) static OUTCOME_REJECTED_UNKNOWN_KEY: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared static [`ArcAnySendSync`] marker for [`SigningOutcome::RejectedExpired`].
pub(crate) static OUTCOME_REJECTED_EXPIRED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared static [`ArcAnySendSync`] marker for [`SigningOutcome::RejectedReplay`].
pub(crate) static OUTCOME_REJECTED_REPLAY: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared static [`ArcAnySendSync`] marker for [`SigningOutcome::RejectedSignature`].
pub(crate) static OUTCOME_REJECTED_SIGNATURE: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared static [`ArcAnySendSync`] marker for [`SigningOutcome::Bypassed`].
pub(crate) static OUTCOME_BYPASSED: OnceLock<ArcAnySendSync> = OnceLock::new();

thread_local! {
    /// Per-thread telemetry stripe index avoiding atomic contention across workers.
    pub(crate) static THREAD_TELEMETRY_STRIPE: usize =
        NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
