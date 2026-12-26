use super::*;

/// Process-wide singleton compiled forwarded-header engine.
pub(crate) static GLOBAL_FORWARDED_ENGINE: OnceLock<ForwardedEngine> = OnceLock::new();

/// Round-robin counter assigning each worker thread to one of the 32 telemetry stripes.
pub(crate) static TELEMETRY_STRIPE_CURSOR: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Cached per-thread telemetry stripe index avoiding atomic contention on hot paths.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        TELEMETRY_STRIPE_CURSOR.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
