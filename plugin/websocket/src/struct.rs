use super::*;

/// Stack-backed `fmt::Write` cursor for zero-allocation broadcast key formatting.
pub(crate) struct StackKeyWriter<'a> {
    /// Destination stack byte buffer.
    pub(crate) buf: &'a mut [u8],
    /// Current number of written UTF-8 bytes.
    pub(crate) len: usize,
}

/// Represents a WebSocket instance.
///
/// This struct manages broadcast capabilities and holds the internal broadcast map
/// responsible for handling message distribution to various WebSocket connections.
#[derive(Clone, Data, Debug, Default)]
pub struct WebSocket {
    /// The internal broadcast map.
    ///
    /// This map is used for managing WebSocket message distribution.
    pub(crate) broadcast_map: BroadcastMap<Vec<u8>>,
}

/// Process-wide [`WebSocketPlugin`] singleton holding a shared [`WebSocket`] room hub.
#[derive(Clone, Debug, Default)]
pub struct WebSocketPlugin {
    /// Shared WebSocket broadcast hub.
    pub(crate) websocket: WebSocket,
}

/// Configuration for a WebSocket connection.
///
/// This struct encapsulates all necessary parameters for setting up and managing
/// a WebSocket connection, including context, buffer sizes, capacity, broadcast type,
/// and hook handlers for different lifecycle events.
///
/// # Type Parameters
///
/// - `B`: The type used for broadcast keys, which must implement `BroadcastTypeTrait`.
#[derive(Data)]
pub struct WebSocketConfig<'a, B: BroadcastTypeTrait> {
    /// The underlying stream for this WebSocket connection.
    #[set(skip)]
    pub(crate) stream: &'a mut Stream,
    /// The Hyperlane context.
    ///
    /// This context is associated with this WebSocket connection.
    #[set(skip)]
    pub(crate) context: &'a mut Context,
    /// The capacity.
    ///
    /// This is the capacity of the broadcast sender channel.
    #[get(type(copy))]
    #[set(skip)]
    pub(crate) capacity: Capacity,
    /// The broadcast type.
    ///
    /// This defines the type of broadcast this WebSocket connection will participate in
    /// (point-to-point or point-to-group).
    #[set(skip)]
    pub(crate) broadcast_type: BroadcastType<B>,
    /// The connected hook handler.
    ///
    /// This hook is executed when the WebSocket connection is established.
    #[set(skip)]
    pub(crate) connected_hook: ServerHookHandler,
    /// The request hook handler.
    ///
    /// This hook is executed when a new request is received on the WebSocket.
    #[set(skip)]
    pub(crate) request_hook: ServerHookHandler,
    /// The sended hook handler.
    ///
    /// This hook is executed after a message has been successfully sent over the WebSocket.
    #[set(skip)]
    pub(crate) sended_hook: ServerHookHandler,
    /// The closed hook handler.
    ///
    /// This hook is executed when the WebSocket connection is closed.
    #[set(skip)]
    pub(crate) closed_hook: ServerHookHandler,
}
