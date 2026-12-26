use super::*;

/// Process-wide compiled HTTP Digest engine initialized once via [`HttpDigestPlugin::init`].
pub(crate) static GLOBAL_HTTP_DIGEST_ENGINE: OnceLock<HttpDigestEngine> = OnceLock::new();

/// Monotonically incremented counter assigning each OS thread a stable telemetry stripe index.
pub(crate) static NEXT_STRIPE_ID: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static THREAD_STRIPE_IDX: usize =
        NEXT_STRIPE_ID.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPES - 1);
}
