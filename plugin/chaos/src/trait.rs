use super::*;

/// Optional non-blocking observer notified whenever a chaos fault triggers.
pub trait ChaosObserver: Send + Sync + 'static {
    /// Observes a triggered [`ChaosEvent`] without blocking the request pipeline.
    ///
    /// # Arguments
    ///
    /// - `&ChaosEvent` - Event describing the triggered chaos decision and request metadata.
    fn on_chaos_event(&self, event: &ChaosEvent);
}
