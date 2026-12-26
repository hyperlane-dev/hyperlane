use super::*;

/// Process-wide compiled signed-cookies engine initialized once via [`SignedCookiesPlugin::init`].
pub(crate) static GLOBAL_SIGNED_COOKIES_ENGINE: OnceLock<SignedCookiesEngine> = OnceLock::new();

/// Process-wide monotonic wall-clock anchor avoiding per-cookie `SystemTime::now()` syscalls.
pub(crate) static CLOCK_ANCHOR: OnceLock<SignedCookiesClockAnchor> = OnceLock::new();

/// Monotonically incremented counter assigning each OS thread a stable telemetry stripe index.
pub(crate) static NEXT_STRIPE_ID: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static THREAD_STRIPE_IDX: usize =
        NEXT_STRIPE_ID.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPES - 1);
}
