use super::*;

/// Outbound flow-control state tracked only for active streaming or backpressured HTTP/2 responses.
pub(crate) struct H2SendStreamEntry {
    /// HTTP/2 stream identifier.
    pub(crate) stream_id: u32,
    /// Remaining peer flow-control send window for this stream.
    pub(crate) send_window: i64,
    /// Whether the peer or server has reset this stream.
    pub(crate) reset: bool,
    /// Task waker notified when stream send window grows or stream resets.
    pub(crate) waker: Option<Waker>,
}

/// Inbound body state tracked only for HTTP/2 requests carrying `DATA` frames (`!END_STREAM`).
pub(crate) struct H2RecvStreamEntry {
    /// HTTP/2 stream identifier.
    pub(crate) stream_id: u32,
    /// Buffered incoming `DATA` payload bytes awaiting consumption by the request task.
    pub(crate) body: Vec<u8>,
    /// Whether `END_STREAM` has been received from the client.
    pub(crate) end_stream: bool,
    /// Whether the stream was reset or the connection closed prematurely.
    pub(crate) reset: bool,
    /// Remaining server receive flow-control window for this stream.
    pub(crate) recv_window: usize,
    /// Bytes consumed since the last stream `WINDOW_UPDATE` frame.
    pub(crate) recv_consumed: usize,
    /// Task waker notified when new `DATA`, `END_STREAM`, or `RST_STREAM` arrives.
    pub(crate) waker: Option<Waker>,
}

/// Connection-wide HTTP/2 framing, flow-control, and coalesced write buffer state.
///
/// Allocated once per TCP/TLS connection inside an `Arc<Mutex<H2ConnShared>>` so
/// steady-state streams perform zero per-request heap allocations while batching
/// multiplexed response frames into a single contiguous `out_buf` flush.
pub(crate) struct H2ConnShared {
    /// Coalesced outbound HTTP/2 wire frame buffer flushed to the socket in one write.
    pub(crate) out_buf: Vec<u8>,
    /// Cursor of the first unwritten byte inside `out_buf`.
    pub(crate) out_pos: usize,
    /// Remaining connection-level peer send flow-control window.
    pub(crate) conn_send_window: i64,
    /// Peer's advertised `SETTINGS_INITIAL_WINDOW_SIZE` for newly opened streams.
    pub(crate) peer_initial_window_size: i32,
    /// Peer's advertised `SETTINGS_MAX_FRAME_SIZE`.
    pub(crate) peer_max_frame_size: usize,
    /// Remaining server connection-level receive flow-control window.
    pub(crate) conn_recv_window: usize,
    /// Unacknowledged received connection bytes awaiting connection `WINDOW_UPDATE`.
    pub(crate) conn_recv_consumed: usize,
    /// Active streaming/backpressured outbound streams (empty for fast single-shot responses).
    pub(crate) send_streams: Vec<H2SendStreamEntry>,
    /// Active inbound request body streams (empty for `GET`/`HEAD` requests with `END_STREAM`).
    pub(crate) recv_streams: Vec<H2RecvStreamEntry>,
    /// Wakers waiting on connection send window or outbound buffer drainage.
    pub(crate) conn_send_waiters: Vec<Waker>,
    /// Connection-local pool of reusable request body buffers avoiding heap churn on `POST`.
    pub(crate) body_pool: Vec<Vec<u8>>,
    /// Whether the underlying connection has closed or suffered a fatal protocol error.
    pub(crate) closed: bool,
}

/// Lock-free single-task owner cell protecting [`H2ConnShared`] with zero atomic RMWs
/// while [`serve_h2_connection`] holds [`H2ConnOwnerGuard`], and atomic CAS fallback otherwise.
pub(crate) struct H2ConnCell {
    /// Non-zero per-thread tag of the exclusive owner, or `0` when unowned.
    pub(super) owner_thread: AtomicUsize,
    /// Reentrancy flag accessed exclusively by the owning thread.
    pub(super) borrowed: UnsafeCell<bool>,
    /// Underlying HTTP/2 framing, flow-control, and coalesced write buffer state.
    pub(super) inner: UnsafeCell<H2ConnShared>,
}

/// RAII guard pinning exclusive thread ownership of [`H2ConnCell`] across one connection poll.
pub(crate) struct H2ConnOwnerGuard<'a> {
    /// Borrowed cell whose `owner_thread` is cleared on drop.
    pub(super) cell: &'a H2ConnCell,
}

/// RAII guard providing mutable access to [`H2ConnShared`] inside [`H2ConnCell`].
pub(crate) struct H2ConnLockGuard<'a> {
    /// Borrowed cell being accessed.
    pub(super) cell: &'a H2ConnCell,
    /// Whether this guard acquired `owner_thread` and must release it on drop.
    pub(super) acquired_owner: bool,
}

/// Active HTTP/2 server connection state produced by [`handshake_h2`] and driven by [`serve_h2_connection`].
pub(crate) struct H2Connection<T> {
    /// Underlying async transport (`TcpStream`, `TlsTransport`, or test `DuplexStream`).
    pub(crate) io: T,
    /// Reusable inbound wire read buffer (`read_pos..read_len` unread).
    pub(crate) read_buf: Vec<u8>,
    /// Cursor of the first unread byte in `read_buf`.
    pub(crate) read_pos: usize,
    /// Total valid bytes currently buffered in `read_buf`.
    pub(crate) read_len: usize,
    /// Per-connection RFC 7541 HPACK dynamic header table.
    pub(crate) hpack: HpackDynamicTable,
    /// Shared coalesced outbound buffer and flow-control state.
    pub(crate) shared: Arc<H2ConnCell>,
    /// Advertised `SETTINGS_MAX_HEADER_LIST_SIZE` enforced on decoded requests.
    pub(crate) max_header_list_size: usize,
    /// Highest valid client-initiated stream identifier accepted so far.
    pub(crate) last_peer_stream_id: u32,
    /// Stream identifier awaiting `CONTINUATION` frames, or `0` when idle.
    pub(crate) expecting_continuation_stream: u32,
    /// Whether the incomplete `HEADERS` frame starting a `CONTINUATION` sequence carried `END_STREAM`.
    pub(crate) continuation_end_stream: bool,
    /// Whether the incomplete `HEADERS` frame is a trailing header block on an open stream.
    pub(crate) continuation_is_trailer: bool,
    /// Accumulated HPACK fragment bytes across `HEADERS` + `CONTINUATION` frames.
    pub(crate) continuation_buf: Vec<u8>,
    /// Whether the client's mandatory initial `SETTINGS` frame has been received.
    pub(crate) settings_received: bool,
    /// Whether this server has already sent `GOAWAY`.
    pub(crate) goaway_sent: bool,
    /// Whether the peer sent `GOAWAY`.
    pub(crate) peer_goaway: bool,
    /// Whether the peer reached clean EOF on the read half.
    pub(crate) peer_eof: bool,
    /// Whether a fatal connection error requires draining `GOAWAY` and closing immediately.
    pub(crate) fatal_close: bool,
}

/// Internal state of a zero-allocation direct HTTP/2 response transport.
#[derive(Data)]
pub(crate) struct H2DirectState {
    /// Shared connection write buffer and flow-control state.
    #[get(skip)]
    #[get_mut(skip)]
    #[set(pub(crate))]
    pub(crate) conn: Arc<H2ConnCell>,
    /// Active HTTP/2 stream identifier.
    #[get(pub(crate), type(copy))]
    #[get_mut(skip)]
    #[set(pub(crate))]
    pub(crate) stream_id: u32,
    /// Buffered head bytes accumulated only when an HTTP/1.1 head spans multiple writes.
    #[get(pub(crate))]
    #[get_mut(pub(crate))]
    #[set(pub(crate))]
    pub(crate) pending_head: Vec<u8>,
    /// Buffered trailing body bytes extracted after a split head or backpressured direct response.
    #[get(pub(crate))]
    #[get_mut(pub(crate))]
    #[set(pub(crate))]
    pub(crate) pending_body: Vec<u8>,
    /// Read cursor inside `pending_body`.
    #[get(pub(crate), type(copy))]
    #[get_mut(pub(crate))]
    #[set(pub(crate))]
    pub(crate) pending_body_offset: usize,
    /// Reusable scratch buffer for HPACK response head encoding.
    #[get(skip)]
    #[get_mut(pub(crate))]
    #[set(pub(crate))]
    pub(crate) hpack_scratch: Vec<u8>,
    /// Whether the response `HEADERS` frame has already been queued.
    #[get(pub(crate), type(copy))]
    #[get_mut(pub(crate))]
    #[set(pub(crate))]
    pub(crate) head_sent: bool,
    /// Whether body bytes must be suppressed (`HEAD`, `1xx`, `204`, `304`).
    #[get(pub(crate), type(copy))]
    #[get_mut(pub(crate))]
    #[set(pub(crate))]
    pub(crate) suppress_body: bool,
    /// Whether the incoming request method was `HEAD`.
    #[get(pub(crate), type(copy))]
    #[get_mut(pub(crate))]
    #[set(pub(crate))]
    pub(crate) is_head: bool,
    /// Validated `content-length` announced in the response head, if any.
    #[get(pub(crate), type(copy))]
    #[get_mut(pub(crate))]
    #[set(pub(crate))]
    pub(crate) announced_len: Option<usize>,
    /// Total response body bytes framed onto the HTTP/2 stream so far.
    #[get(pub(crate), type(copy))]
    #[get_mut(pub(crate))]
    #[set(pub(crate))]
    pub(crate) body_len: usize,
    /// Whether `END_STREAM` or `RST_STREAM` has already been emitted.
    #[get(pub(crate), type(copy))]
    #[get_mut(pub(crate))]
    #[set(pub(crate))]
    pub(crate) finished: bool,
    /// Whether framing encountered an unrecoverable error.
    #[get(pub(crate), type(copy))]
    #[get_mut(pub(crate))]
    #[set(pub(crate))]
    pub(crate) failed: bool,
    /// Whether a direct `poll_write_response` call is currently draining backpressured body bytes.
    #[get(pub(crate), type(copy))]
    #[get_mut(pub(crate))]
    #[set(pub(crate))]
    pub(crate) direct_inflight: bool,
    /// Whether `stream_id` is currently registered in `H2ConnShared::send_streams`.
    #[get(pub(crate), type(copy))]
    #[get_mut(pub(crate))]
    #[set(pub(crate))]
    pub(crate) registered_send: bool,
}

/// Direct `Transport` implementation framing HTTP/2 responses straight into [`H2ConnShared::out_buf`].
pub(crate) struct H2DirectTransport {
    /// Local and remote addresses of the carrying TCP connection.
    pub(crate) peers: StreamPeers,
    /// Direct framing state owned inline and accessed exclusively via `&mut self`.
    pub(crate) state: H2DirectState,
}

/// Heap-allocated reusable per-stream state kept to one pointer inside HTTP/2 request futures.
pub(crate) struct H2ReusableSlot {
    /// Pooled request/response context retained in place across requests on the connection.
    pub(crate) ctx: Context,
    /// Pooled wire target buffer retained in place across requests on the connection.
    pub(crate) target: String,
    /// Pooled HTTP/2 direct stream wrapper retained in place across requests on the connection.
    pub(crate) stream: Option<Stream>,
    /// Connection-local header/query entry pool avoiding thread-local borrows per request.
    pub(crate) recycled_headers: Vec<(String, VecDeque<String>)>,
    /// Reusable read-timeout sleep timer shared across requests on the connection.
    pub(crate) read_timer: Option<Pin<Box<Sleep>>>,
    /// Last validated `:authority` string on this connection, skipping repeated syntax validation.
    pub(crate) last_valid_authority: String,
}

/// Utility namespace managing pooled HTTP/2 [`Stream`] wrappers.
pub(crate) struct H2StreamGuard;
