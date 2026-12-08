use super::*;

#[derive(CustomDebug, Data, DisplayDebug)]
pub struct Stream {
    /// The bidirectional byte pipe the request/response cycle runs over.
    ///
    /// The concrete type is erased behind `Transport`, so a plain TCP socket, a
    /// TLS session and a per-request duplex stream are interchangeable here.
    /// Address metadata comes from the transport itself, so a transport without
    /// a socket identity reports an error instead of a fabricated address.
    pub(crate) stream: Box<dyn Transport>,
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) request_config: RequestConfig,
    #[get(type(copy))]
    #[get_mut(pub(super))]
    pub(super) closed: bool,
    /// Whether a WebSocket peer frame has arrived since the last idle ping probe (stored in struct padding).
    #[get(skip)]
    #[get_mut(skip)]
    #[set(skip)]
    pub(super) ws_client_response: bool,
    /// Cached result of `Transport::supports_direct_response` avoiding per-response vtable dispatch.
    #[get(skip)]
    #[get_mut(skip)]
    #[set(skip)]
    pub(super) supports_direct_response: bool,
    /// Precomputed HTTP/1.x keep-alive decision from the fast header parser, if available.
    #[get(skip)]
    #[get_mut(skip)]
    #[set(skip)]
    pub(super) parsed_keep_alive: Option<bool>,
    /// Connection-local recycled header/query entries avoiding per-request thread-local pool borrows.
    #[get(skip)]
    #[get_mut(skip)]
    #[set(skip)]
    pub(super) recycled_headers: Vec<(String, VecDeque<String>)>,
    /// Bytes read ahead of the current request, already consumed from the
    /// transport but not yet parsed into a request.
    ///
    /// A single read can deliver bytes belonging to the next pipelined
    /// request. Those bytes are carried here between requests so
    /// HTTP pipelining is not silently dropped.
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) leftover: Vec<u8>,
    /// Offset of the first unconsumed byte in `leftover`.
    #[get(type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) leftover_start: usize,
    /// Offset one past the last valid byte in `leftover`.
    #[get(type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) leftover_end: usize,
    /// The buffer the request line is read into.
    ///
    /// It lives with the connection rather than with the request, so a
    /// keep-alive connection reads its second, third and later request lines
    /// into the same allocation instead of a fresh one per request.
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) line_buffer: String,
    /// The buffer the header lines are read into, kept for the same reason as
    /// the request line buffer.
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) header_line_buffer: String,
    /// Lazily allocated WebSocket parsing state retained only across partial/fragmented/pipelined frames.
    #[get(pub(super), type(ref))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) websocket_state: Option<Box<WebSocketReadState>>,
    /// Reusable read-timeout sleep timer or shared WebSocket heartbeat receiver.
    #[get(skip)]
    #[get_mut(skip)]
    #[set(skip)]
    pub(super) read_timer: StreamTimer,
    /// Reusable outbound buffer for zero-allocation response serialization and pipelined write coalescing.
    #[get(pub(super))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) write_buffer: Vec<u8>,
    /// Start byte offset of the parsed request target inside `line_buffer` (`0` when unindexed).
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) line_target_start: usize,
    /// End byte offset of the parsed request target inside `line_buffer` (`0` when unindexed).
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) line_target_end: usize,
    /// Lazily cached peer socket address avoiding per-request `getpeername` syscalls.
    #[get(pub(super))]
    #[get_mut(skip)]
    #[set(skip)]
    pub(super) cached_peer_addr: OnceLock<SocketAddr>,
    /// Lazily cached local socket address avoiding per-request `getsockname` syscalls.
    #[get(pub(super))]
    #[get_mut(skip)]
    #[set(skip)]
    pub(super) cached_local_addr: OnceLock<SocketAddr>,
}

/// Shared staggered multi-bucket heartbeat wheel driving idle WebSocket ping timeouts from one timer.
pub(crate) struct WsHeartbeatWheel {
    /// Staggered watch channels notified one bucket per step to prevent thundering-herd pings.
    pub(crate) buckets: Box<[Sender<u64>]>,
    /// Rotating phase cursor advanced once per step by the shared background ticker task.
    pub(crate) phase: AtomicUsize,
}

/// Partial WebSocket input that must survive selection of an outbound message.
#[derive(Clone, Data, Debug)]
pub(super) struct WebSocketReadState {
    /// Wire bytes not yet consumed by a complete frame.
    #[get(pub(super), type(ref))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) buffer: Vec<u8>,
    /// Start offset of unconsumed wire bytes within `buffer`.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) cursor: usize,
    /// Payload accumulated from a message spanning multiple frames.
    #[get(pub(super))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) full_frame: Vec<u8>,
    /// Data opcode of the currently active fragmented message, if any.
    #[get(pub(super), type(ref))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) fragment_opcode: Option<WebSocketOpcode>,
}

/// A buffered reader over a transport with a reusable read buffer.
///
/// This reader batches reads into an internal buffer to reduce syscall count,
/// and returns drained buffers to a thread-local pool while waiting for more
/// input so idle keep-alive connections do not each retain a read buffer.
#[derive(Data, New)]
pub(crate) struct PooledReader<'a> {
    /// The underlying transport being read.
    #[get(pub(super))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) stream: &'a mut Box<dyn Transport>,
    /// The reusable read buffer holding unconsumed bytes in `start..end`.
    #[get(pub(super))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) buffer: Vec<u8>,
    /// The required buffer length when the transport becomes readable.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) capacity: usize,
    /// The index of the first unconsumed byte in the buffer.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    #[new(skip)]
    pub(super) start: usize,
    /// The index one past the last valid byte in the buffer.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    #[new(skip)]
    pub(super) end: usize,
}
