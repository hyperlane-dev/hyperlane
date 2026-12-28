use super::*;

/// Process-wide singleton holding the initialized [`BlueGreenEngine`].
pub(crate) static BLUE_GREEN_ENGINE: OnceLock<BlueGreenEngine> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a fixed telemetry stripe (`0..32`).
pub(crate) static BLUE_GREEN_NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Calling worker thread's fixed cache-line-isolated telemetry stripe index (`0..32`).
    pub(crate) static BLUE_GREEN_THREAD_STRIPE: usize =
        BLUE_GREEN_NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) & TELEMETRY_STRIPE_MASK;
}
