use super::*;

/// Non-blocking lifecycle observer notified on TUS upload creation, chunk append, completion, termination, and rejection.
pub trait TusObserver: Send + Sync {
    /// Receives a TUS lifecycle event without blocking the request hot path.
    ///
    /// # Arguments
    ///
    /// - `&TusEvent` - Details of the TUS protocol operation or rejection.
    fn on_tus_event(&self, event: &TusEvent);
}
