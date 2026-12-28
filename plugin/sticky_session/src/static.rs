use super::*;

/// Process-wide singleton [`StickySessionEngine`] initialized via [`StickySessionPlugin::init`].
pub(crate) static GLOBAL_STICKY_SESSION_ENGINE: OnceLock<StickySessionEngine> = OnceLock::new();

/// Process-wide monotonic wall-clock anchor avoiding per-request `SystemTime::now()` syscalls.
pub(crate) static STICKY_CLOCK_ANCHOR: OnceLock<StickyClockAnchor> = OnceLock::new();

/// Monotonic counter assigning each worker thread a dedicated telemetry stripe.
pub(crate) static NEXT_STRIPE_IDX: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Worker-thread-local telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static THREAD_STRIPE_IDX: usize =
        NEXT_STRIPE_IDX.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPES - 1);
}
