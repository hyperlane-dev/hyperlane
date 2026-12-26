use super::*;

/// Process-wide initialized [`EarlyHintsEngine`] consulted by [`EarlyHintsRequestHook`] and [`EarlyHintsResponseHook`].
pub(crate) static GLOBAL_EARLY_HINTS: OnceLock<EarlyHintsEngine> = OnceLock::new();

/// Monotonic round-robin stripe counter distributing telemetry updates across cache lines.
pub(crate) static NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);
