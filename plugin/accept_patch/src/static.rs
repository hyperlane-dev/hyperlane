use super::*;

/// Process-wide compiled `Accept-Patch` engine installed via [`AcceptPatchPlugin::init`].
pub(crate) static GLOBAL_ACCEPT_PATCH_ENGINE: OnceLock<AcceptPatchEngine> = OnceLock::new();

/// Monotonic thread counter assigning each worker thread a cache-line-isolated telemetry stripe.
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
