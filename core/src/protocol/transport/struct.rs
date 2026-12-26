use super::*;

/// One-direction TLS 1.3 AEAD key, static IV, and record sequence counter.
pub(crate) struct Tls13Cipher {
    /// Pre-expanded `ring` AEAD key (`AES-128-GCM`, `AES-256-GCM`, or `ChaCha20-Poly1305`).
    pub(super) key: LessSafeKey,
    /// Static 96-bit TLS 1.3 traffic IV XORed with the big-endian sequence number.
    pub(super) iv: [u8; 12],
    /// Next 64-bit TLS record sequence number.
    pub(super) seq: u64,
}

/// Zero-allocation in-place TLS 1.3 record engine backed by `ring::aead` and [`KernelConnection`].
pub(crate) struct Tls13Direct {
    /// Rustls kernel connection managing TLS 1.3 traffic key updates.
    pub(super) kernel: KernelConnection<ServerConnectionData>,
    /// Transmit direction AEAD state.
    pub(super) tx: Tls13Cipher,
    /// Receive direction AEAD state.
    pub(super) rx: Tls13Cipher,
    /// Maximum records encrypted under one TX key before automatic TLS 1.3 `KeyUpdate`.
    pub(super) tx_limit: u64,
    /// Negotiated ALPN protocol saved before extracting secrets.
    pub(super) alpn: Option<Vec<u8>>,
}

/// Wraps a negotiated TLS session driven through [`TlsSession`]
/// with worker-local pooled record buffers and zero-allocation in-place I/O.
pub(crate) struct TlsTransport<T = TcpStream> {
    /// Underlying accepted stream transport (Tokio `TcpStream` or Linux `io_uring` transport).
    pub(super) tcp: T,
    /// Active TLS record processing backend (in-place TLS 1.3 AEAD or unbuffered rustls fallback).
    pub(super) session: TlsSession,
    /// Incoming encrypted TLS record buffer (`in_pos..in_len` valid).
    pub(super) in_buf: Vec<u8>,
    /// Cursor of the first unread ciphertext byte in `in_buf`.
    pub(super) in_pos: usize,
    /// Total valid ciphertext bytes stored in `in_buf`.
    pub(super) in_len: usize,
    /// Decrypted plaintext bytes awaiting consumption by `poll_read`.
    pub(super) plain_buf: Vec<u8>,
    /// Cursor of the first unread byte in `plain_buf`.
    pub(super) plain_pos: usize,
    /// Outgoing encrypted TLS bytes awaiting transmission (`out_pos..out_len`).
    pub(super) out_buf: Vec<u8>,
    /// Cursor of the first untransmitted byte in `out_buf`.
    pub(super) out_pos: usize,
    /// Total valid encrypted bytes in `out_buf`.
    pub(super) out_len: usize,
    /// Whether the peer has sent `close_notify`.
    pub(super) peer_closed: bool,
    /// Whether this side has already queued `close_notify`.
    pub(super) write_closed: bool,
    /// Whether rustls still has pending internal state to process when `in_len == 0`.
    pub(super) needs_process: bool,
}

/// Shared immutable server state owned once per listener and cloned via a single `Arc`.
#[repr(align(128))]
pub(crate) struct ConnectionShared {
    /// The server whose pipeline serves each request.
    pub(crate) server: Server,
    /// Pre-compiled inline hook dispatch table built once at server startup.
    pub(crate) pipeline: CompiledPipeline,
    /// The parsing limits and read timeouts for the connection.
    pub(crate) request_config: RequestConfig,
    /// The protocol served on this connection.
    pub(crate) protocol: ServerProtocol,
    /// Optional validated rustls server configuration for stream listeners.
    pub(crate) tls_config: Option<Arc<rustls::ServerConfig>>,
}

/// The server, compiled pipeline, limits, and protocol owned by an accepted connection.
#[derive(Clone)]
pub(crate) struct ConnectionEnv {
    /// Shared immutable listener state.
    pub(crate) shared: Arc<ConnectionShared>,
}

/// The real socket addresses of the connection carrying a request stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StreamPeers {
    /// The local address of the carrying connection.
    pub(crate) local: SocketAddr,
    /// The remote address of the carrying connection.
    pub(crate) remote: SocketAddr,
}
