use super::*;

/// Process-wide compiled [`EarlyDataEngine`] installed via [`EarlyDataPlugin::init`].
pub(crate) static EARLY_DATA_ENGINE: OnceLock<EarlyDataEngine> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a fixed cache-line-isolated telemetry slot.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Shared zero-allocation marker stored in [`Context`] when [`EarlyDataRequestHook`] defers a `425` send.
pub(crate) static PENDING_REJECT_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared pre-allocated `Arc<EarlyDataDecision>` for `NotEarlyData`.
pub(crate) static DECISION_NOT_EARLY_DATA: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared pre-allocated `Arc<EarlyDataDecision>` for `AllowedSafe`.
pub(crate) static DECISION_ALLOWED_SAFE: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared pre-allocated `Arc<EarlyDataDecision>` for `AllowedByRule`.
pub(crate) static DECISION_ALLOWED_BY_RULE: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared pre-allocated `Arc<EarlyDataDecision>` for `RejectedTooEarly`.
pub(crate) static DECISION_REJECTED_TOO_EARLY: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared pre-allocated `Arc<EarlyDataDecision>` for `RejectedMalformed`.
pub(crate) static DECISION_REJECTED_MALFORMED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared pre-allocated `Arc<EarlyDataDecision>` for `MonitoredUnsafe`.
pub(crate) static DECISION_MONITORED_UNSAFE: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared pre-allocated `Arc<EarlyDataDecision>` for `MonitoredMalformed`.
pub(crate) static DECISION_MONITORED_MALFORMED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared pre-allocated `Arc<EarlyDataDecision>` for `Bypassed`.
pub(crate) static DECISION_BYPASSED: OnceLock<ArcAnySendSync> = OnceLock::new();

thread_local! {
    /// Calling thread's assigned telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
    pub(crate) static THREAD_TELEMETRY_STRIPE: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPE_COUNT - 1);
}
