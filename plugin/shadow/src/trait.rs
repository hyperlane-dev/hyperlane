use super::*;

/// Optional non-blocking observer invoked immediately before a mirrored [`ShadowRequest`] is enqueued.
pub trait ShadowSink: Send + Sync + 'static {
    /// Observes a prepared [`ShadowRequest`] without blocking the primary request pipeline.
    ///
    /// # Arguments
    ///
    /// - `&ShadowRequest` - Transformed shadow request ready for dispatch.
    fn on_shadow_request(&self, request: &ShadowRequest);
}
