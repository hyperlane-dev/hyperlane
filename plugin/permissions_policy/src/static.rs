use super::*;

/// Process-wide compiled [`PermissionsPolicyEngine`] installed via [`PermissionsPolicyPlugin::init`].
pub(crate) static PERMISSIONS_POLICY_ENGINE: OnceLock<PermissionsPolicyEngine> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a fixed cache-line-isolated telemetry slot.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Shared zero-allocation marker stored in [`Context`] when [`PermissionsPolicyRequestHook`] defers a `403` send.
pub(crate) static PENDING_REJECT_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared pre-allocated `Arc<PermissionsPolicyDecision>` for `FetchMetadataAllowed`.
pub(crate) static DECISION_FETCH_ALLOWED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared pre-allocated `Arc<PermissionsPolicyDecision>` for `FetchMetadataBlocked`.
pub(crate) static DECISION_FETCH_BLOCKED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared pre-allocated `Arc<PermissionsPolicyDecision>` for `FetchMetadataMonitored`.
pub(crate) static DECISION_FETCH_MONITORED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared pre-allocated `Arc<PermissionsPolicyDecision>` for `Applied`.
pub(crate) static DECISION_APPLIED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared pre-allocated `Arc<PermissionsPolicyDecision>` for `Overridden`.
pub(crate) static DECISION_OVERRIDDEN: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared pre-allocated `Arc<PermissionsPolicyDecision>` for `Skipped`.
pub(crate) static DECISION_SKIPPED: OnceLock<ArcAnySendSync> = OnceLock::new();

thread_local! {
    /// Calling thread's assigned telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
    pub(crate) static THREAD_TELEMETRY_STRIPE: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPE_COUNT - 1);
}
