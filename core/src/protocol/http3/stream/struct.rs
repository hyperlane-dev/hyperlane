use super::*;

/// Internal state of a direct `quinn-proto`-native HTTP/3 response transport.
#[derive(Data)]
pub(crate) struct H3DirectState {
    /// The underlying direct `quinn-proto` send stream handle retained across requests.
    #[get(skip)]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) send_stream: Option<H3QuicSendStream>,
    /// Reusable wire buffer holding any backpressured encoded HTTP/3 frame bytes.
    #[get(pub(super))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) pending_wire: Vec<u8>,
    /// Offset of the first unwritten byte in `pending_wire`.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) pending_wire_offset: usize,
    /// Buffered head bytes accumulated only when a response head spans multiple writes.
    #[get(pub(super))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) pending_head: Vec<u8>,
    /// Whether the response HEADERS frame has already been encoded and queued.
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
    /// Total body bytes queued so far.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) body_len: usize,
    /// Whether the QUIC send stream has been finished or reset.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) finished: bool,
    /// Whether framing encountered an unrecoverable protocol error.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) failed: bool,
    /// Whether a direct `poll_write_response` call is currently draining backpressured wire bytes.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) direct_inflight: bool,
    /// Whether the direct in-flight write completes the stream once `pending_wire` drains.
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) direct_complete: bool,
    /// Vectored HTTP/3 frame chunks queued for zero-copy `H3QuicSendStream::poll_write_chunks`.
    #[get(skip)]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) pending_chunks: [Bytes; 2],
    /// Index of the first unwritten chunk in `pending_chunks` (`H3_PENDING_CHUNKS_EMPTY` when empty).
    #[get(pub(super), type(copy))]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) pending_chunks_start: u8,
    /// Per-stream reusable `BytesMut` slab supplying zero-alloc `Bytes` chunks directly to Quinn.
    #[get(skip)]
    #[get_mut(pub(super))]
    #[set(pub(super))]
    pub(super) wire_slab: BytesMut,
}

/// Direct `Transport` implementation that encodes responses straight into
/// HTTP/3 `HEADERS` and `DATA` frames on a `quinn-proto` send stream without mutexes.
pub(crate) struct H3DirectTransport {
    /// The local and remote addresses of the carrying QUIC connection.
    pub(super) peers: StreamPeers,
    /// Direct framing state owned inline and accessed exclusively via `&mut self`.
    pub(super) state: H3DirectState,
}

/// Heap-allocated reusable per-stream state kept to one pointer inside HTTP/3 request futures.
pub(crate) struct H3ReusableSlot {
    /// Pooled request/response context retained in place across requests on the connection.
    pub(super) ctx: Context,
    /// Pooled wire target buffer retained in place across requests on the connection.
    pub(super) target: String,
    /// Pooled HTTP/3 direct stream wrapper retained in place across requests on the connection.
    pub(super) stream: Option<Stream>,
    /// Reusable QPACK Huffman name decode scratch buffer.
    pub(super) huffman_name: Vec<u8>,
    /// Reusable QPACK Huffman value decode scratch buffer.
    pub(super) huffman_val: Vec<u8>,
    /// Connection-local header/query entry pool avoiding thread-local borrows per request.
    pub(super) recycled_headers: Vec<(String, VecDeque<String>)>,
    /// Reusable read-timeout sleep timer shared across requests on the connection.
    pub(super) read_timer: Option<Pin<Box<Sleep>>>,
    /// Last validated `:authority` string on this connection, skipping repeated syntax validation.
    pub(super) last_valid_authority: String,
    /// Raw QPACK wire bytes of `last_valid_authority`, bypassing Huffman decode on repeat requests.
    pub(super) last_authority_raw: StackBuf<u8, 64>,
    /// Connection-local direct-mapped Huffman decode cache for repeated QPACK literal strings.
    pub(super) huffman_cache: H3HuffmanCache,
    /// Connection-shared rolling `64 KiB` wire slab lent to this stream during response framing.
    pub(super) wire_slab: BytesMut,
}

/// RAII guard borrowing a pooled boxed HTTP/3 `Stream` and returning it on drop.
pub(crate) struct H3StreamGuard {
    /// Pooled HTTP/3 `Stream` released back to [`H3_STREAM_POOL`] on drop.
    pub(super) inner: ManuallyDrop<Stream>,
    /// Whether `finish` has already released and recycled `inner`.
    pub(super) recycled: bool,
}

/// Shared per-connection atomic flags tracking peer-initiated HTTP/3 critical streams.
#[derive(Default)]
pub(crate) struct H3ControlState {
    /// Set immediately upon recognizing the peer's unidirectional control stream (`0x00`).
    pub(super) control_seen: AtomicBool,
    /// Set immediately upon recognizing the peer's QPACK encoder stream (`0x02`).
    pub(super) qpack_enc_seen: AtomicBool,
    /// Set immediately upon recognizing the peer's QPACK decoder stream (`0x03`).
    pub(super) qpack_dec_seen: AtomicBool,
}
