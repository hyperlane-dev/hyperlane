use super::*;

/// Internal state of a direct HTTP/2 response transport.
#[derive(Data, Debug)]
pub(crate) struct H2DirectState {
    /// The response half, used once to emit the HEADERS frame.
    #[get(skip)]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) send_response: Option<SendResponse<H2BodyBuf>>,
    /// The data stream half, used to emit DATA frames and EOS.
    #[get(skip)]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) send_stream: Option<h2::SendStream<H2BodyBuf>>,
    /// Buffered bytes accumulated only when a response head spans multiple writes.
    #[get(pub(super))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) pending_head: Vec<u8>,
    /// Buffered trailing body bytes extracted after a split head completes.
    #[get(pub(super))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) pending_body: Vec<u8>,
    /// Read cursor inside `pending_body`.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) pending_body_offset: usize,
    /// Whether the response head has already been emitted.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) head_sent: bool,
    /// Whether body bytes must be suppressed (e.g. HEAD, 204, 304, 1xx).
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) suppress_body: bool,
    /// Whether the incoming request method was `HEAD`.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) is_head: bool,
    /// The validated content length announced in the head, if any.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) announced_len: Option<usize>,
    /// Total body bytes forwarded so far.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) body_len: usize,
    /// Whether the end-of-stream flag has already been emitted.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) finished: bool,
    /// Whether framing encountered an unrecoverable protocol error.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) failed: bool,
    /// Whether a direct `poll_write_response` call is currently draining backpressured body bytes.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) direct_inflight: bool,
    /// Cleared `HeaderMap` recycled from the incoming HTTP/2 request to avoid per-response allocation.
    #[get(skip)]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) recycled_headers: HeaderMap,
    /// Per-stream reusable `BytesMut` slab supplying zero-alloc `Bytes` DATA frames without pool borrows.
    #[get(skip)]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) wire_slab: BytesMut,
}

/// Direct `Transport` implementation that frames responses straight onto an
/// HTTP/2 stream without a duplex pipe, `Arc`, or `Mutex`.
pub(crate) struct H2DirectTransport {
    /// The local and remote addresses of the carrying TCP connection.
    pub(super) peers: StreamPeers,
    /// Direct framing state owned inline and accessed exclusively via `&mut self`.
    pub(super) state: H2DirectState,
}

/// Heap-allocated reusable per-stream state kept to one pointer inside HTTP/2 request futures.
pub(crate) struct H2ReusableSlot {
    /// Pooled request/response context retained in place across requests on the connection.
    pub(super) ctx: Context,
    /// Pooled wire target buffer retained in place across requests on the connection.
    pub(super) target: String,
    /// Pooled HTTP/2 direct stream wrapper retained in place across requests on the connection.
    pub(super) stream: Option<Stream>,
    /// Connection-local header/query entry pool avoiding thread-local borrows per request.
    pub(super) recycled_headers: Vec<(String, VecDeque<String>)>,
    /// Reusable read-timeout sleep timer shared across requests on the connection.
    pub(super) read_timer: Option<Pin<Box<Sleep>>>,
    /// Last validated `:authority` string on this connection, skipping repeated syntax validation.
    pub(super) last_valid_authority: String,
}

/// RAII guard borrowing a pooled boxed HTTP/2 `Stream` and returning it on drop.
pub(crate) struct H2StreamGuard {
    /// Pooled HTTP/2 `Stream` released back to [`H2_STREAM_POOL`] on finish or drop.
    pub(super) inner: ManuallyDrop<Stream>,
    /// Whether `finish` has already taken and recycled `inner`.
    pub(super) recycled: bool,
}
