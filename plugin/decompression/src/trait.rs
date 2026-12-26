use super::*;

/// Non-blocking observer notified when [`DecompressionEngine`] decompresses or rejects a request.
pub trait DecompressionObserver: Send + Sync {
    /// Receives a decompression or rejection event without blocking the request hot path.
    ///
    /// # Arguments
    ///
    /// - `&DecompressionEvent` - Details of the decompression outcome.
    fn on_decompression_event(&self, event: &DecompressionEvent);
}
