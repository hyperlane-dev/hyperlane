use super::*;

/// Global process-wide [`RbacPlugin`] singleton initialized once before server startup.
pub(crate) static RBAC_PLUGIN: OnceLock<RbacPlugin> = OnceLock::new();

/// Round-robin counter assigning each worker thread a stable telemetry stripe.
pub(crate) static RBAC_STRIPE_ASSIGN: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread telemetry stripe index in `0..RBAC_METRIC_STRIPES`.
    pub(crate) static RBAC_THREAD_STRIPE: usize =
        RBAC_STRIPE_ASSIGN.fetch_add(1, Ordering::Relaxed) & RBAC_STRIPE_MASK;
}
