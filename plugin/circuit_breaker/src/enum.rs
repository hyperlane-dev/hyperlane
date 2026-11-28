use super::*;

/// Operational state of a route-scoped HTTP circuit breaker.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CircuitState {
    /// Traffic flows normally while sliding-window failures are tracked.
    #[default]
    Closed,
    /// Traffic is short-circuited immediately with `503 Service Unavailable`.
    Open,
    /// Limited probe traffic is admitted to test upstream/handler recovery.
    HalfOpen,
}

/// Request tracking token stored in Hyperlane [`Context`] between request and response hooks.
#[derive(Clone)]
pub enum BreakerPermit {
    /// Request admitted while the matched breaker was `Closed` (zero heap allocation).
    Closed {
        /// Index of the matched compiled breaker slot.
        slot_idx: usize,
    },
    /// Probe request admitted while `HalfOpen`, carrying an RAII probe-slot release guard.
    HalfOpenProbe(HalfOpenProbeGuard),
}
