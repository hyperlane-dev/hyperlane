use super::*;

/// Process-wide compiled [`ClientHintsEngine`] installed via [`ClientHintsPlugin::init`].
pub(crate) static CLIENT_HINTS_ENGINE: OnceLock<ClientHintsEngine> = OnceLock::new();

/// Shared empty placeholder swapped into a `Context` attribute slot during zero-alloc keep-alive reuse.
pub(crate) static EMPTY_ATTR_SENTINEL: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a fixed cache-line-isolated telemetry slot.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Calling thread's assigned telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
    pub(crate) static THREAD_TELEMETRY_STRIPE: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPE_COUNT - 1);
}
