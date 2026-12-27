use super::*;

/// Mutable per-connection `quinn-proto` state and stream wait queues protected by [`H3ConnCell`].
pub(crate) struct H3ConnInner {
    /// Underlying sans-I/O QUIC protocol state machine.
    pub(crate) proto: Connection,
    /// Task wakers parked on blocked receive streams.
    pub(crate) blocked_readers: HashMap<StreamId, Waker>,
    /// Task wakers parked on backpressured send streams.
    pub(crate) blocked_writers: HashMap<StreamId, Waker>,
    /// Task waker waiting for newly opened peer bidirectional streams.
    pub(crate) accept_bi_waker: Option<Waker>,
    /// Task waker waiting for newly opened peer unidirectional streams.
    pub(crate) accept_uni_waker: Option<Waker>,
    /// Endpoint driver task waker notified when out-of-band I/O queues outbound packets.
    pub(crate) endpoint_waker: Option<Waker>,
    /// Whether the QUIC connection has been lost or closed.
    pub(crate) closed: bool,
    /// Whether outbound frames were queued and need `poll_transmit`.
    pub(crate) dirty_transmit: bool,
}

/// Lock-free single-task owner cell protecting [`H3ConnInner`] with zero atomic RMWs
/// while the connection driver holds [`H3ConnOwnerGuard`], and atomic CAS fallback otherwise.
pub(crate) struct H3ConnCell {
    /// Non-zero per-thread tag of the exclusive owner, or `0` when unowned.
    pub(super) owner_thread: AtomicUsize,
    /// Lock-free notification flag set when peer unidirectional stream events arrive.
    pub(crate) uni_ready: AtomicBool,
    /// Lock-free flag recording whether `serve_h3_connection` has suspended in-flight request futures.
    pub(crate) driver_busy: AtomicBool,
    /// Protected QUIC connection protocol state.
    pub(super) inner: UnsafeCell<H3ConnInner>,
}

/// RAII guard pinning exclusive thread ownership of [`H3ConnCell`] across one driver turn.
pub(crate) struct H3ConnOwnerGuard<'a> {
    /// Borrowed cell whose `owner_thread` is cleared on drop.
    pub(super) cell: &'a H3ConnCell,
}

/// RAII guard providing mutable access to [`H3ConnInner`] inside [`H3ConnCell`].
pub(crate) struct H3ConnLockGuard<'a> {
    /// Borrowed cell being accessed.
    pub(super) cell: &'a H3ConnCell,
    /// Whether this guard acquired `owner_thread` and must release it on drop.
    pub(super) acquired_owner: bool,
}

/// Lightweight cloneable handle to a direct `quinn-proto` QUIC connection.
#[derive(Clone)]
pub(crate) struct H3QuicConn {
    /// Shared lock-free connection cell.
    pub(crate) cell: Arc<H3ConnCell>,
}

/// Direct `quinn-proto` QUIC send stream bypassing `quinn::SendStream` mutexes and wrappers.
pub(crate) struct H3QuicSendStream {
    /// Owning lock-free connection cell.
    pub(crate) cell: Arc<H3ConnCell>,
    /// QUIC stream identifier.
    pub(crate) id: StreamId,
    /// Whether `finish()` or `reset()` has already been issued.
    pub(crate) finished: bool,
}

/// Direct `quinn-proto` QUIC receive stream bypassing `quinn::RecvStream` mutexes and wrappers.
pub(crate) struct H3QuicRecvStream {
    /// Owning lock-free connection cell.
    pub(crate) cell: Arc<H3ConnCell>,
    /// QUIC stream identifier.
    pub(crate) id: StreamId,
    /// Whether all stream bytes were read or `stop()` was issued.
    pub(crate) finished: bool,
}

/// Single queued UDP datagram descriptor inside [`H3TxQueueState`].
pub(crate) struct H3TxQueued {
    /// Protocol transmit metadata (destination, ECN, GSO, source IP, payload size).
    pub(crate) transmit: Transmit,
    /// Start byte offset inside [`H3TxQueueState::payloads`].
    pub(crate) offset: usize,
}

/// Reusable per-connection scratch buffers for polling and batching `quinn-proto` UDP transmits.
pub(crate) struct H3ConnTxScratch {
    /// Temporary single-transmit output buffer passed to `Connection::poll_transmit`.
    pub(crate) send_buf: Vec<u8>,
    /// Secondary probe buffer allowing single-packet turns to transmit directly without copying.
    pub(crate) second_buf: Vec<u8>,
    /// Staged transmit descriptors collected during one connection turn.
    pub(crate) metas: Vec<H3TxQueued>,
    /// Contiguous staged payload bytes for [`H3ConnTxScratch::metas`].
    pub(crate) payloads: Vec<u8>,
}

/// Compact aligned storage (28 bytes vs 128-byte `sockaddr_storage`) holding `sockaddr_in` or `sockaddr_in6`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[repr(C, align(4))]
pub(super) struct H3RawSockAddr {
    /// Raw storage large enough for both `sockaddr_in` and `sockaddr_in6`.
    pub(super) bytes: [u8; mem::size_of::<sockaddr_in6>()],
}

/// XNU `msghdr_x` layout matching Apple's `sendmsg_x(2)` kernel ABI.
#[cfg(target_os = "macos")]
#[repr(C)]
pub(super) struct H3MsghdrX {
    /// Destination socket address pointer.
    pub(super) msg_name: *mut c_void,
    /// Length of the destination socket address in bytes.
    pub(super) msg_namelen: socklen_t,
    /// Scatter-gather I/O vector pointer.
    pub(super) msg_iov: *mut iovec,
    /// Number of I/O vectors.
    pub(super) msg_iovlen: c_int,
    /// Optional ancillary control data pointer (null on the zero-cmsg fast path).
    pub(super) msg_control: *mut c_void,
    /// Length of ancillary control data in bytes.
    pub(super) msg_controllen: socklen_t,
    /// Message flags.
    pub(super) msg_flags: c_int,
    /// Total datagram byte length for this message.
    pub(super) msg_datalen: usize,
}

/// Persistent heap-pinned macOS `recvmsg_x(2)` descriptor tables avoiding per-call re-initialization.
#[cfg(target_os = "macos")]
pub(super) struct H3MacosRecvScratch {
    /// Stationary peer address storage slots populated by `recvmsg_x`.
    pub(super) addrs: Box<[MaybeUninit<sockaddr_storage>; H3_UDP_BATCH_SIZE]>,
    /// Stationary I/O vector descriptors pointing into `recv_buf`.
    pub(super) _raw_iovs: Box<[MaybeUninit<iovec>; H3_UDP_BATCH_SIZE]>,
    /// Stationary `msghdr_x` headers pointing into `addrs` and `raw_iovs`.
    pub(super) hdrs: Box<[MaybeUninit<H3MsghdrX>; H3_UDP_BATCH_SIZE]>,
    /// Number of slots written by the previous `recvmsg_x` call that need `msg_namelen`/`msg_flags` reset.
    pub(super) dirty_count: usize,
}

/// Flat-combining single-flusher TX batch state eliminating concurrent kernel UDP socket lock contention.
pub(crate) struct H3TxQueueState {
    /// Whether one worker thread is currently executing UDP transmit syscalls on this socket.
    pub(crate) flushing: bool,
    /// Queued transmit descriptors waiting for the active flusher.
    pub(crate) metas: Vec<H3TxQueued>,
    /// Contiguous backing byte buffer for queued payloads.
    pub(crate) payloads: Vec<u8>,
    /// Reusable swap metadata buffer keeping steady-state heap allocations at zero.
    pub(crate) spare_metas: Vec<H3TxQueued>,
    /// Reusable swap payload buffer keeping steady-state heap allocations at zero.
    pub(crate) spare_payloads: Vec<u8>,
}

/// Shared UDP socket and platform GRO/GSO state accessed directly by the endpoint and connection tasks.
pub(crate) struct H3SharedUdp {
    /// Bound async Tokio UDP socket.
    pub(crate) socket: UdpSocket,
    /// Platform-accelerated `quinn-udp` GRO/GSO socket state.
    pub(crate) udp_state: UdpSocketState,
    /// Cached local bound UDP address.
    pub(crate) local_addr: SocketAddr,
    /// Maximum GSO datagram segments per transmit.
    pub(crate) max_gso: usize,
    /// Socket-level default ECN codepoint configured via `IP_TOS` / `IPV6_TCLASS`, enabling zero-`cmsg` `sendto`.
    pub(crate) default_ecn: Option<EcnCodepoint>,
    /// Flat-combining single-flusher TX queue serializing UDP transmit syscalls across worker threads.
    pub(crate) tx_queue: Mutex<H3TxQueueState>,
}

/// Bound exclusive UDP socket paired with a direct `quinn-proto` server endpoint.
pub(crate) struct H3QuicEndpoint {
    /// Shared UDP socket and platform GRO/GSO state.
    pub(crate) udp: Arc<H3SharedUdp>,
    /// Sans-I/O QUIC server endpoint state machine.
    pub(crate) endpoint: Endpoint,
}

/// Reusable lock-minimal event inbox delivering batched `ConnectionEvent`s to one connection task.
pub(crate) struct H3ConnInboxState {
    /// Queued protocol events swapped into the connection task without heap churn.
    pub(crate) events: Vec<ConnectionEvent>,
    /// Whether the endpoint requested immediate graceful close of this connection.
    pub(crate) force_close: bool,
    /// Whether the parked task waker has already been notified since the last drain.
    pub(crate) notified: bool,
    /// Persistent connection task waker notified via `wake_by_ref` without per-wakeup clones.
    pub(crate) waker: Option<Waker>,
    /// Endpoint receive timestamp stamped when delivering batched events to skip redundant clock reads.
    pub(crate) last_recv_time: Option<time::Instant>,
}

/// Thread-safe handle to a connection's reusable event inbox.
pub(crate) struct H3ConnInbox {
    /// Protected inbox queue and waker.
    pub(crate) state: Mutex<H3ConnInboxState>,
}

/// Endpoint-owned connection routing slot pairing the shared inbox with a lock-free staging batch.
pub(super) struct H3EndpointConn {
    /// Thread-safe inbox shared with the connection's driver task.
    pub(super) inbox: Arc<H3ConnInbox>,
    /// Endpoint-private inbound event batch flushed once per UDP receive batch.
    pub(super) staged: Vec<ConnectionEvent>,
}

/// Reusable event inbox delivering rare `EndpointEvent`s (CID rotation / drain) back to the endpoint task.
pub(crate) struct H3EndpointInboxState {
    /// Queued `(ConnectionHandle, EndpointEvent)` tuples.
    pub(crate) events: Vec<(ConnectionHandle, EndpointEvent)>,
    /// Endpoint task waker notified when events arrive.
    pub(crate) waker: Option<Waker>,
}

/// Thread-safe handle to the endpoint's reusable event inbox.
pub(crate) struct H3EndpointInbox {
    /// Fast atomic flag indicating whether any endpoint events are queued.
    pub(crate) has_events: AtomicBool,
    /// Protected endpoint event queue and waker.
    pub(crate) state: Mutex<H3EndpointInboxState>,
}

/// Parameters required to spawn one merged per-connection HTTP/3 driver task.
pub(super) struct H3ProtoConnSpawn {
    /// Shared server state, compiled pipeline, and request limits.
    pub(super) env: ConnectionEnv,
    /// Shared UDP socket for direct parallel packet transmission.
    pub(super) udp: Arc<H3SharedUdp>,
    /// Endpoint connection handle for forwarding `EndpointEvent`s.
    pub(super) handle: ConnectionHandle,
    /// Local and remote UDP peer addresses.
    pub(super) peers: StreamPeers,
    /// Accepted sans-I/O `quinn-proto` connection.
    pub(super) proto: Connection,
    /// Inbound `ConnectionEvent` inbox fed by the endpoint demuxer.
    pub(super) inbox: Arc<H3ConnInbox>,
    /// Outbound `EndpointEvent` inbox read by the endpoint demuxer.
    pub(super) ep_inbox: Arc<H3EndpointInbox>,
}
