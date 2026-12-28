use super::*;

/// Process-wide [`RequestIdEngine`] singleton initialized by [`RequestIdPlugin::init`].
pub(crate) static GLOBAL_REQUEST_ID_ENGINE: OnceLock<RequestIdEngine> = OnceLock::new();

/// Monotonic thread stripe assignment counter ensuring balanced cache-line distribution.
pub(crate) static NEXT_STRIPE_ID: AtomicUsize = AtomicUsize::new(0);

/// Monotonic counter mixed into every thread-local PRNG seed for cross-thread uniqueness.
pub(crate) static RNG_SEED_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Monotonic wall-clock anchor (`(Instant, unix_millis)`) avoiding per-request `SystemTime::now()` syscalls.
pub(crate) static CLOCK_ANCHOR: OnceLock<(Instant, u64)> = OnceLock::new();

/// Shared static [`ArcAnySendSync`] marker for [`RequestIdDecision::Generated`].
pub(crate) static DECISION_GENERATED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared static [`ArcAnySendSync`] marker for [`RequestIdDecision::Propagated`].
pub(crate) static DECISION_PROPAGATED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared static [`ArcAnySendSync`] marker for [`RequestIdDecision::InvalidReplaced`].
pub(crate) static DECISION_INVALID_REPLACED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared static [`ArcAnySendSync`] marker for [`RequestIdDecision::InvalidRejected`].
pub(crate) static DECISION_INVALID_REJECTED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared static [`ArcAnySendSync`] marker for [`RequestIdDecision::Skipped`].
pub(crate) static DECISION_SKIPPED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared static [`ArcAnySendSync`] marker indicating a staged `400 Bad Request` rejection.
pub(crate) static PENDING_REJECT_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

thread_local! {
    /// Cached per-thread telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
    pub(crate) static THREAD_STRIPE_INDEX: usize =
        NEXT_STRIPE_ID.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPE_COUNT - 1);
    /// Per-thread monotonic `xoroshiro128++` PRNG and UUIDv7/ULID state.
    pub(crate) static THREAD_RNG_STATE: RefCell<RequestIdRngState> = RefCell::new(RequestIdRngState::seeded());
}
