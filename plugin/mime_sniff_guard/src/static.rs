use super::*;

/// Process-wide compiled MIME-sniffing and polyglot guard engine installed via [`MimeSniffGuardPlugin::init`].
pub(crate) static GLOBAL_MIME_SNIFF_ENGINE: OnceLock<MimeSniffGuardEngine> = OnceLock::new();

/// Monotonic thread counter assigning each worker thread a cache-line-isolated telemetry stripe.
pub(crate) static NEXT_TELEMETRY_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static TELEMETRY_STRIPE_INDEX: usize =
        NEXT_TELEMETRY_STRIPE.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
