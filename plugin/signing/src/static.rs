use super::*;

/// Process-wide initialized [`SigningEngine`] consulted by [`SigningRequestHook`].
pub(crate) static GLOBAL_SIGNING: OnceLock<SigningEngine> = OnceLock::new();

/// Process-wide monotonic wall-clock anchor eliminating per-request `SystemTime::now()` syscalls.
pub(crate) static SIGNING_CLOCK_ANCHOR: OnceLock<SigningClockAnchor> = OnceLock::new();

/// Monotonic round-robin stripe counter distributing telemetry updates across cache lines.
pub(crate) static NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);
