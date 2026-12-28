use super::*;

/// Process-global initialized [`SubresourceIntegrityPlugin`] singleton.
pub(crate) static GLOBAL_PLUGIN: OnceLock<SubresourceIntegrityPlugin> = OnceLock::new();

/// Round-robin thread stripe allocator for lock-free 32-stripe atomic telemetry.
pub(crate) static NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Fixed telemetry stripe index (`0..TELEMETRY_STRIPES`) assigned once per OS thread.
    pub(crate) static THREAD_STRIPE_IDX: usize =
        NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPES - 1);
}
