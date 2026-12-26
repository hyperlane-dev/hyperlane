use super::*;

/// Process-wide compiled [`ReportingApiEngine`] installed via [`ReportingApiPlugin::init`].
pub(crate) static REPORTING_API_ENGINE: OnceLock<ReportingApiEngine> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a fixed cache-line-isolated telemetry slot.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Calling thread's assigned telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
    pub(crate) static THREAD_TELEMETRY_STRIPE: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPE_COUNT - 1);
}
