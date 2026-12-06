use super::*;

/// Global process-wide [`WebSocketPlugin`] singleton initialized via [`WebSocketPlugin::init`].
pub(crate) static WEBSOCKET_PLUGIN: OnceLock<WebSocketPlugin> = OnceLock::new();

/// Shared static pre-framed empty RFC 6455 text frame avoiding per-call `Arc` allocation.
pub(crate) static WS_EMPTY_TEXT_FRAME_ARC: OnceLock<Arc<[u8]>> = OnceLock::new();

thread_local! {
    /// Worker-local pool of reusable WebSocket frame coalescing buffers avoiding idle retention.
    pub(crate) static WS_COALESCE_BUF_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}
