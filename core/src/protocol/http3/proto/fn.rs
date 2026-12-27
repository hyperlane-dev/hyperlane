use super::*;

/// Returns the calling thread's unique non-zero [`H3ConnCell`] ownership tag.
///
/// # Returns
///
/// - `usize` - Non-zero per-thread ownership tag.
#[inline(always)]
pub(crate) fn current_h3_thread_tag() -> usize {
    H3_THREAD_TAG.with(|tag: &usize| *tag)
}

/// Stores `waker` into `slot` without cloning when the existing waker already matches.
///
/// # Arguments
///
/// - `&mut Option<Waker>` - Destination waker slot.
/// - `&Waker` - Current task waker.
#[inline(always)]
pub(crate) fn store_waker(slot: &mut Option<Waker>, waker: &Waker) {
    if let Some(existing) = slot.as_ref()
        && existing.will_wake(waker)
    {
        return;
    }
    *slot = Some(waker.clone());
}

/// Converts a `quinn-udp` ECN codepoint into the `quinn-proto` equivalent.
///
/// # Arguments
///
/// - `quinn_udp::EcnCodepoint` - Platform UDP ECN codepoint.
///
/// # Returns
///
/// - `EcnCodepoint` - Protocol ECN codepoint.
#[inline(always)]
pub(crate) fn proto_ecn(ecn: quinn_udp::EcnCodepoint) -> EcnCodepoint {
    match ecn {
        quinn_udp::EcnCodepoint::Ect0 => EcnCodepoint::Ect0,
        quinn_udp::EcnCodepoint::Ect1 => EcnCodepoint::Ect1,
        quinn_udp::EcnCodepoint::Ce => EcnCodepoint::Ce,
    }
}

/// Converts a `quinn-proto` ECN codepoint into the `quinn-udp` equivalent.
///
/// # Arguments
///
/// - `EcnCodepoint` - Protocol ECN codepoint.
///
/// # Returns
///
/// - `quinn_udp::EcnCodepoint` - Platform UDP ECN codepoint.
#[inline(always)]
pub(crate) fn udp_ecn(ecn: EcnCodepoint) -> quinn_udp::EcnCodepoint {
    match ecn {
        EcnCodepoint::Ect0 => quinn_udp::EcnCodepoint::Ect0,
        EcnCodepoint::Ect1 => quinn_udp::EcnCodepoint::Ect1,
        EcnCodepoint::Ce => quinn_udp::EcnCodepoint::Ce,
    }
}

/// Builds a `quinn-udp` transmit view from a `quinn-proto` transmit and payload slice.
///
/// # Arguments
///
/// - `&Transmit` - Protocol transmit descriptor.
/// - `&'a [u8]` - Encoded datagram bytes.
///
/// # Returns
///
/// - `quinn_udp::Transmit<'a>` - Socket transmit view.
#[inline(always)]
pub(crate) fn build_udp_transmit<'a>(
    transmit: &Transmit,
    contents: &'a [u8],
) -> quinn_udp::Transmit<'a> {
    quinn_udp::Transmit {
        destination: transmit.destination,
        ecn: transmit.ecn.map(udp_ecn),
        contents,
        segment_size: transmit.segment_size,
        src_ip: transmit.src_ip,
    }
}

/// Attempts a direct non-blocking OS UDP transmit without Tokio readiness contention.
///
/// Uses a zero-`cmsg` raw `sendto` fast path for single-segment datagrams without explicit
/// `src_ip` or ECN bits, avoiding `quinn-udp`'s 4.5 KiB `msghdr_x`/`cmsg` stack zeroing,
/// and delegates GSO/ECN/src-ip transmits to `quinn-udp`.
///
/// # Arguments
///
/// - `&H3SharedUdp` - Shared UDP socket and platform GSO/ECN state.
/// - `&Transmit` - Protocol transmit descriptor.
/// - `&[u8]` - Encoded datagram bytes.
///
/// # Returns
///
/// - `io::Result<()>` - `Ok(())` on send, or `WouldBlock`/I/O error.
#[inline(always)]
pub(super) fn try_send_udp(
    udp: &H3SharedUdp,
    transmit: &Transmit,
    payload: &[u8],
) -> io::Result<()> {
    if transmit.segment_size.is_none() && transmit.src_ip.is_none() && transmit.ecn.is_none() {
        let sock_ref: SockRef<'_> = SockRef::from(&udp.socket);
        return sock_ref
            .send_to(payload, &transmit.destination.into())
            .map(|_: usize| ());
    }
    let udp_tx: quinn_udp::Transmit<'_> = build_udp_transmit(transmit, payload);
    udp.udp_state.send((&udp.socket).into(), &udp_tx)
}

/// Sends an optional `quinn-proto` response datagram when present.
///
/// # Arguments
///
/// - `&H3SharedUdp` - Shared UDP socket and platform GSO/ECN state.
/// - `Option<&Transmit>` - Optional transmit descriptor.
/// - `&[u8]` - Backing response buffer containing encoded datagram bytes.
#[inline(always)]
pub(super) fn send_optional_udp(udp: &H3SharedUdp, transmit: Option<&Transmit>, buf: &[u8]) {
    if let Some(tx) = transmit {
        let _: io::Result<()> = try_send_udp(udp, tx, &buf[..tx.size]);
    }
}

/// Returns how many individual UDP datagrams a `quinn-proto` transmit represents (accounting for GSO).
///
/// # Arguments
///
/// - `&Transmit` - Protocol transmit descriptor.
///
/// # Returns
///
/// - `usize` - Number of UDP datagrams in the transmit.
#[inline(always)]
pub(super) fn transmit_datagram_count(transmit: &Transmit) -> usize {
    match transmit.segment_size {
        None => 1,
        Some(seg) => transmit.size.div_ceil(seg),
    }
}

/// Returns the earlier of two optional monotonic deadlines.
///
/// # Arguments
///
/// - `Option<time::Instant>` - First candidate deadline.
/// - `Option<time::Instant>` - Second candidate deadline.
///
/// # Returns
///
/// - `Option<time::Instant>` - Earliest active deadline, if any.
#[inline(always)]
pub(super) fn select_next_deadline(
    first: Option<time::Instant>,
    second: Option<time::Instant>,
) -> Option<time::Instant> {
    match (first, second) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Lazily arms or resets a connection sleep timer only when `earliest` moves earlier or expired.
///
/// # Arguments
///
/// - `&mut Option<Pin<Box<Sleep>>>` - Reusable connection timer future.
/// - `&mut Option<time::Instant>` - Currently armed monotonic deadline.
/// - `Option<time::Instant>` - Next required deadline.
/// - `time::Instant` - Current monotonic timestamp.
/// - `&mut task::Context<'_>` - Task context used to register wakeup.
#[inline(always)]
pub(super) fn arm_conn_timer(
    timer: &mut Option<Pin<Box<Sleep>>>,
    armed_deadline: &mut Option<time::Instant>,
    earliest: Option<time::Instant>,
    now: time::Instant,
    cx: &mut task::Context<'_>,
) {
    let Some(deadline) = earliest else {
        *armed_deadline = None;
        return;
    };
    let need_rearm: bool = match *armed_deadline {
        None => true,
        Some(armed) => {
            deadline < armed
                || now >= armed
                || timer
                    .as_ref()
                    .is_some_and(|sleep_timer: &Pin<Box<Sleep>>| sleep_timer.is_elapsed())
        }
    };
    if need_rearm {
        let target: Instant = Instant::from_std(deadline);
        let sleep_timer: &mut Pin<Box<Sleep>> =
            timer.get_or_insert_with(|| Box::pin(sleep_until(target)));
        sleep_timer.as_mut().reset(target);
        *armed_deadline = Some(deadline);
        if sleep_timer.as_mut().poll(cx).is_ready() {
            *armed_deadline = None;
            cx.waker().wake_by_ref();
        }
    }
}

/// Reports whether a `quinn-proto` connection negotiated the HTTP/3 (`h3`) ALPN identifier.
///
/// # Arguments
///
/// - `&Connection` - The QUIC connection after handshake data is ready.
///
/// # Returns
///
/// - `bool` - `true` when `h3` was negotiated.
pub(crate) fn proto_alpn_is_h3(proto: &Connection) -> bool {
    proto
        .crypto_session()
        .handshake_data()
        .and_then(|data: Box<dyn Any>| data.downcast::<HandshakeData>().ok())
        .is_some_and(|hs: Box<HandshakeData>| {
            hs.protocol.as_deref() == Some(ServerProtocol::Http3.get_alpn_protocol())
        })
}

/// Shared zero-copy chunk read helper operating directly on `&H3ConnCell` and `StreamId`.
///
/// # Arguments
///
/// - `&H3ConnCell` - Owning lock-free connection cell.
/// - `StreamId` - Receive stream identifier.
/// - `&mut task::Context<'_>` - Task context.
/// - `&mut [Bytes]` - Destination chunk slice.
///
/// # Returns
///
/// - `Poll<Result<(usize, bool), io::Error>>` - `(chunk_count, fin_seen)` or error.
#[inline(always)]
pub(crate) fn poll_read_chunks_with_fin_cell(
    cell: &H3ConnCell,
    id: StreamId,
    cx: &mut task::Context<'_>,
    bufs: &mut [Bytes],
) -> Poll<Result<(usize, bool), io::Error>> {
    let mut inner: H3ConnLockGuard<'_> = cell.lock();
    let (read_result, should_tx): (Result<(usize, bool, bool), io::Error>, bool) = {
        let mut should_tx: bool = false;
        let res: Result<(usize, bool, bool), io::Error> =
            match inner.proto.recv_stream(id).read(true) {
                Ok(mut chunks) => {
                    let mut count: usize = 0;
                    let mut fin_seen: bool = false;
                    let mut blocked: bool = false;
                    let mut reset_err: Option<io::Error> = None;
                    while count < bufs.len() {
                        match chunks.next(usize::MAX) {
                            Ok(Some(chunk)) => {
                                bufs[count] = chunk.bytes;
                                count += 1;
                            }
                            Ok(None) => {
                                fin_seen = true;
                                break;
                            }
                            Err(ReadError::Blocked) => {
                                blocked = true;
                                break;
                            }
                            Err(ReadError::Reset(_)) => {
                                reset_err = Some(io::Error::other(H3_PROTO_STREAM_RESET));
                                break;
                            }
                        }
                    }
                    should_tx = chunks.finalize().should_transmit();
                    if let Some(err) = reset_err {
                        Err(err)
                    } else if count == 0 && blocked {
                        Ok((0, false, true))
                    } else {
                        Ok((count, fin_seen, false))
                    }
                }
                Err(ReadableError::ClosedStream | ReadableError::IllegalOrderedRead) => {
                    Ok((0, true, false))
                }
            };
        (res, should_tx)
    };
    if should_tx {
        inner.dirty_transmit = true;
    }
    match read_result {
        Ok((0, false, true)) => {
            if inner.closed {
                return Poll::Ready(Err(io::Error::other(H3_PROTO_CONNECTION_CLOSED)));
            }
            inner.blocked_readers.insert(id, cx.waker().clone());
            Poll::Pending
        }
        Ok((count, fin_seen, _)) => Poll::Ready(Ok((count, fin_seen))),
        Err(err) => Poll::Ready(Err(err)),
    }
}

/// Copies a received UDP datagram slice into a rotating ring of `BytesMut` slabs with zero heap churn.
///
/// Advances across [`H3_RECV_SLAB_COUNT`] 64 KiB slabs, probing the ring for a reclaimable slab
/// before allocating a fresh backing buffer so multi-core workers reclaim in place without mallocs.
///
/// # Arguments
///
/// - `&mut [BytesMut; H3_RECV_SLAB_COUNT]` - Ring of reusable receive slabs.
/// - `&mut usize` - Index of the currently active slab in `slabs`.
/// - `&[u8]` - Raw received datagram payload bytes.
///
/// # Returns
///
/// - `BytesMut` - Owned `BytesMut` slice backed by the active slab.
#[inline(always)]
pub(super) fn copy_into_recv_slab_ring(
    slabs: &mut [BytesMut; H3_RECV_SLAB_COUNT],
    active_idx: &mut usize,
    src: &[u8],
) -> BytesMut {
    let need: usize = src.len();
    if slabs[*active_idx].capacity() < need {
        let cap: usize = H3_RECV_SLAB_CAPACITY.max(need);
        let mut found: Option<usize> = None;
        for step in 1..H3_RECV_SLAB_COUNT {
            let idx: usize = (*active_idx + step) % H3_RECV_SLAB_COUNT;
            if slabs[idx].try_reclaim(cap) || slabs[idx].capacity() >= need {
                found = Some(idx);
                break;
            }
        }
        if let Some(idx) = found {
            *active_idx = idx;
        } else {
            *active_idx = (*active_idx + 1) % H3_RECV_SLAB_COUNT;
            slabs[*active_idx] = BytesMut::with_capacity(cap);
        }
    }
    let slab: &mut BytesMut = &mut slabs[*active_idx];
    slab.extend_from_slice(src);
    slab.split()
}

/// Wakes `waker` only when it targets a different task than `current`, avoiding redundant self-polls.
///
/// # Arguments
///
/// - `Waker` - Parked waker to notify.
/// - `&Waker` - Waker of the currently executing task.
#[inline(always)]
pub(super) fn wake_if_external(waker: Waker, current: &Waker) {
    if !waker.will_wake(current) {
        waker.wake();
    }
}

/// Pushes one `ConnectionEvent` into a connection's reusable inbox, returning its waker if waiting.
///
/// # Arguments
///
/// - `&H3ConnInbox` - Target connection inbox.
/// - `ConnectionEvent` - Incoming protocol event.
///
/// # Returns
///
/// - `Option<Waker>` - Parked connection task waker to notify after the receive batch completes.
#[inline(always)]
pub(super) fn enqueue_conn_event(inbox: &H3ConnInbox, event: ConnectionEvent) -> Option<Waker> {
    let mut guard: MutexGuard<'_, H3ConnInboxState> =
        inbox.state.lock().unwrap_or_else(PoisonError::into_inner);
    guard.events.push(event);
    guard.waker.take()
}

/// Pushes one `ConnectionEvent` into a connection's reusable inbox and wakes its task immediately.
///
/// # Arguments
///
/// - `&H3ConnInbox` - Target connection inbox.
/// - `ConnectionEvent` - Incoming protocol event.
#[inline(always)]
pub(super) fn push_conn_event(inbox: &H3ConnInbox, event: ConnectionEvent) {
    if let Some(waker) = enqueue_conn_event(inbox, event) {
        waker.wake();
    }
}

/// Signals immediate graceful shutdown to a connection task and wakes it.
///
/// # Arguments
///
/// - `&H3ConnInbox` - Target connection inbox.
#[inline(always)]
pub(super) fn signal_conn_close(inbox: &H3ConnInbox) {
    let waker: Option<Waker> = {
        let mut guard: MutexGuard<'_, H3ConnInboxState> =
            inbox.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.force_close = true;
        guard.waker.take()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
}

/// Forwards one `EndpointEvent` back to the endpoint demuxer and wakes it.
///
/// # Arguments
///
/// - `&H3EndpointInbox` - Shared endpoint event inbox.
/// - `ConnectionHandle` - Originating connection handle.
/// - `EndpointEvent` - Endpoint event to deliver.
#[inline(always)]
fn push_endpoint_event(ep_inbox: &H3EndpointInbox, handle: ConnectionHandle, event: EndpointEvent) {
    let waker: Option<Waker> = {
        let mut guard: MutexGuard<'_, H3EndpointInboxState> = ep_inbox
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.events.push((handle, event));
        guard.waker.take()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
}

/// Flushes queued `quinn-proto` transmits for one connection directly onto [`H3SharedUdp`].
///
/// # Arguments
///
/// - `&mut Connection` - Active QUIC protocol connection.
/// - `time::Instant` - Current monotonic timestamp.
/// - `&H3SharedUdp` - Shared UDP socket and platform GSO/ECN state.
/// - `&mut Vec<u8>` - Reusable outbound datagram scratch buffer.
#[inline(always)]
pub(super) fn flush_conn_transmits(
    proto: &mut Connection,
    now: time::Instant,
    udp: &H3SharedUdp,
    send_buf: &mut Vec<u8>,
) {
    let mut sent_datagrams: usize = 0;
    while sent_datagrams < H3_MAX_TRANSMIT_DATAGRAMS {
        send_buf.clear();
        send_buf.reserve(usize::from(proto.current_mtu()));
        let Some(transmit) = proto.poll_transmit(now, udp.max_gso, send_buf) else {
            break;
        };
        let datagrams: usize = transmit_datagram_count(&transmit);
        if try_send_udp(udp, &transmit, &send_buf[..transmit.size]).is_err() {
            break;
        }
        sent_datagrams += datagrams;
    }
}

/// Runs one merged per-connection `quinn-proto` + HTTP/3 task on any Tokio worker thread.
///
/// Executes QUIC AES-GCM decryption, HTTP/3 QPACK framing, Hyperlane route dispatch,
/// QUIC encryption, and direct UDP transmit in a single task with zero cross-task hops
/// and zero mutex locks on the HTTP/3 stream hot path.
///
/// # Arguments
///
/// - `H3ProtoConnSpawn` - Connection protocol state, shared UDP handle, and event inboxes.
async fn drive_h3_proto_connection(args: H3ProtoConnSpawn) {
    let H3ProtoConnSpawn {
        env,
        udp,
        handle,
        peers,
        proto,
        inbox,
        ep_inbox,
    } = args;
    let cell: Arc<H3ConnCell> = Arc::new(H3ConnCell::new(proto));
    let mut local_events: Vec<ConnectionEvent> = Vec::with_capacity(16);
    let mut send_buf: Vec<u8> = Vec::with_capacity(16 * 1024);
    let handshake_timeout_ms: u64 = env.shared.request_config.get_read_timeout_ms();
    let mut handshake_deadline: Option<time::Instant> = if handshake_timeout_ms == NO_TIMEOUT_MS {
        None
    } else {
        Some(time::Instant::now() + Duration::from_millis(handshake_timeout_ms))
    };
    let mut next_timeout: Option<time::Instant> = None;
    let mut armed_deadline: Option<time::Instant> = None;
    let mut timer: Option<Pin<Box<Sleep>>> = None;
    let mut driver: Option<Pin<Box<dyn Future<Output = ()> + Send>>> = None;
    poll_fn(|cx: &mut task::Context<'_>| -> Poll<()> {
        let now: time::Instant = time::Instant::now();
        let close_requested: bool = {
            let mut guard: MutexGuard<'_, H3ConnInboxState> =
                inbox.state.lock().unwrap_or_else(PoisonError::into_inner);
            mem::swap(&mut local_events, &mut guard.events);
            store_waker(&mut guard.waker, cx.waker());
            guard.force_close
        };
        let mut owner: H3ConnOwnerGuard<'_> = cell.acquire_owner();
        {
            let inner: &mut H3ConnInner = owner.get_mut();
            store_waker(&mut inner.endpoint_waker, cx.waker());
            if close_requested {
                handshake_deadline = None;
                if !inner.closed {
                    inner.closed = true;
                    inner.proto.close(
                        now,
                        VarInt::from_u32(QUIC_CLOSE_CODE),
                        Bytes::from_static(QUIC_CLOSE_REASON),
                    );
                    inner.wake_all();
                }
                driver = None;
            }
            for ev in local_events.drain(..) {
                inner.proto.handle_event(ev);
            }
            if let Some(hs_dl) = handshake_deadline
                && now >= hs_dl
            {
                handshake_deadline = None;
                inner.closed = true;
                inner.proto.close(
                    now,
                    VarInt::from_u32(QUIC_CLOSE_CODE),
                    Bytes::from_static(QUIC_CLOSE_REASON),
                );
                inner.wake_all();
            }
            if let Some(t) = next_timeout
                && now >= t
            {
                inner.proto.handle_timeout(now);
            }
            let cur_waker: &Waker = cx.waker();
            while let Some(event) = inner.proto.poll() {
                match event {
                    Event::HandshakeDataReady => {
                        if !proto_alpn_is_h3(&inner.proto) {
                            handshake_deadline = None;
                            inner.closed = true;
                            inner.proto.close(
                                now,
                                VarInt::from_u32(QUIC_CLOSE_CODE),
                                Bytes::from_static(QUIC_CLOSE_REASON),
                            );
                            inner.dirty_transmit = true;
                        }
                    }
                    Event::Connected => {
                        handshake_deadline = None;
                        let conn_handle: H3QuicConn = H3QuicConn::from_cell(Arc::clone(&cell));
                        driver = Some(Box::pin(serve_h3_connection(
                            env.clone(),
                            peers,
                            conn_handle,
                        )));
                    }
                    Event::Stream(StreamEvent::Opened { dir: Dir::Bi }) => {
                        if let Some(waker) = inner.accept_bi_waker.take() {
                            wake_if_external(waker, cur_waker);
                        }
                    }
                    Event::Stream(StreamEvent::Opened { dir: Dir::Uni }) => {
                        inner.uni_ready = true;
                        if let Some(waker) = inner.accept_uni_waker.take() {
                            wake_if_external(waker, cur_waker);
                        }
                    }
                    Event::Stream(StreamEvent::Readable { id }) => {
                        if id.dir() == Dir::Uni {
                            inner.uni_ready = true;
                        }
                        if let Some(waker) = inner.blocked_readers.remove(&id) {
                            wake_if_external(waker, cur_waker);
                        }
                    }
                    Event::Stream(StreamEvent::Writable { id })
                    | Event::Stream(StreamEvent::Stopped { id, .. }) => {
                        if let Some(waker) = inner.blocked_writers.remove(&id) {
                            wake_if_external(waker, cur_waker);
                        }
                    }
                    Event::ConnectionLost { .. } => {
                        handshake_deadline = None;
                        inner.closed = true;
                        inner.wake_all();
                    }
                    Event::Stream(StreamEvent::Available { .. })
                    | Event::Stream(StreamEvent::Finished { .. })
                    | Event::DatagramReceived
                    | Event::DatagramsUnblocked => {}
                }
            }
        }
        if let Some(h3_driver) = driver.as_mut()
            && h3_driver.as_mut().poll(cx).is_ready()
        {
            driver = None;
        }
        let mut drained: bool = false;
        {
            let inner: &mut H3ConnInner = owner.get_mut();
            while let Some(ep_ev) = inner.proto.poll_endpoint_events() {
                if ep_ev.is_drained() {
                    drained = true;
                }
                push_endpoint_event(&ep_inbox, handle, ep_ev);
            }
            inner.dirty_transmit = false;
            flush_conn_transmits(&mut inner.proto, now, &udp, &mut send_buf);
            next_timeout = inner.proto.poll_timeout();
        }
        drop(owner);
        if drained || close_requested {
            return Poll::Ready(());
        }
        let earliest: Option<time::Instant> =
            select_next_deadline(next_timeout, handshake_deadline);
        arm_conn_timer(&mut timer, &mut armed_deadline, earliest, now, cx);
        Poll::Pending
    })
    .await;
}

/// Drives a direct `quinn-proto` + `quinn-udp` HTTP/3 endpoint demuxer until `shutdown_receiver` fires.
///
/// Receives batched UDP datagrams into a ping-pong `BytesMut` slab with zero per-packet heap
/// allocations and dispatches connection events directly to merged per-connection HTTP/3 tasks
/// executing in parallel across all Tokio worker threads.
///
/// # Arguments
///
/// - `ConnectionEnv` - Shared server state, compiled pipeline, and request limits.
/// - `H3QuicEndpoint` - Bound exclusive UDP socket and `quinn-proto` endpoint.
/// - `Receiver<()>` - Graceful shutdown signal.
pub(crate) async fn drive_h3_proto_endpoint(
    env: ConnectionEnv,
    h3_endpoint: H3QuicEndpoint,
    mut shutdown_receiver: Receiver<()>,
) {
    let H3QuicEndpoint { udp, mut endpoint } = h3_endpoint;
    let gro_segments: usize = udp.udp_state.gro_segments().max(1);
    let max_udp: usize = usize::try_from(endpoint.config().get_max_udp_payload_size())
        .unwrap_or(H3_MAX_UDP_PAYLOAD_CAP);
    let slot_len: usize = max_udp.min(H3_MAX_UDP_PAYLOAD_CAP) * gro_segments;
    let mut recv_buf: Box<[u8]> = vec![0u8; slot_len * H3_UDP_BATCH_SIZE].into_boxed_slice();
    let mut recv_slabs: [BytesMut; H3_RECV_SLAB_COUNT] =
        array::from_fn(|_: usize| BytesMut::with_capacity(H3_RECV_SLAB_CAPACITY));
    let mut recv_slab_idx: usize = 0;
    let mut response_buf: Vec<u8> = Vec::with_capacity(2048);
    let mut connections: HashMap<ConnectionHandle, Arc<H3ConnInbox>> = HashMap::new();
    let mut conn_tasks: Vec<JoinHandle<()>> = Vec::new();
    let ep_inbox: Arc<H3EndpointInbox> = Arc::new(H3EndpointInbox {
        state: Mutex::new(H3EndpointInboxState {
            events: Vec::with_capacity(16),
            waker: None,
        }),
    });
    let mut local_ep_events: Vec<(ConnectionHandle, EndpointEvent)> = Vec::with_capacity(16);
    let mut pending_wakers: Vec<Waker> = Vec::with_capacity(H3_UDP_BATCH_SIZE);
    let mut shutdown_fut: Pin<&mut _> = pin!(shutdown_receiver.changed());
    let mut metas: [RecvMeta; H3_UDP_BATCH_SIZE] = [RecvMeta::default(); H3_UDP_BATCH_SIZE];
    poll_fn(|cx: &mut task::Context<'_>| -> Poll<()> {
        if shutdown_fut.as_mut().poll(cx).is_ready() {
            for inbox in connections.values() {
                signal_conn_close(inbox);
            }
            connections.clear();
            return Poll::Ready(());
        }
        {
            let mut guard: MutexGuard<'_, H3EndpointInboxState> = ep_inbox
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            mem::swap(&mut local_ep_events, &mut guard.events);
            store_waker(&mut guard.waker, cx.waker());
        }
        for (ch, ep_ev) in local_ep_events.drain(..) {
            if ep_ev.is_drained() {
                let _: Option<Arc<H3ConnInbox>> = connections.remove(&ch);
                let _: Option<ConnectionEvent> = endpoint.handle_event(ch, ep_ev);
            } else if let Some(conn_ev) = endpoint.handle_event(ch, ep_ev) {
                push_conn_event(&connections[&ch], conn_ev);
            }
        }
        let now: time::Instant = time::Instant::now();
        let mut total_msgs: usize = 0;
        let mut chunks: slice::ChunksMut<'_, u8> = recv_buf.chunks_mut(slot_len);
        let mut iovs: [IoSliceMut<'_>; H3_UDP_BATCH_SIZE] =
            array::from_fn(|_: usize| IoSliceMut::new(chunks.next().unwrap_or(&mut [])));
        while total_msgs < H3_RECV_MAX_DATAGRAMS {
            match udp.socket.poll_recv_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(_)) | Poll::Pending => break,
            }
            let recv_res: io::Result<usize> = udp.socket.try_io(Interest::READABLE, || {
                udp.udp_state
                    .recv((&udp.socket).into(), &mut iovs, &mut metas)
            });
            let Ok(msgs) = recv_res else {
                total_msgs += 1;
                continue;
            };
            total_msgs += msgs;
            for (meta, iov) in metas.iter().zip(iovs.iter()).take(msgs) {
                let mut data: BytesMut =
                    copy_into_recv_slab_ring(&mut recv_slabs, &mut recv_slab_idx, &iov[..meta.len]);
                let stride: usize = meta.stride.max(1);
                while !data.is_empty() {
                    let take: usize = stride.min(data.len());
                    let pkt: BytesMut = data.split_to(take);
                    response_buf.clear();
                    match endpoint.handle(
                        now,
                        meta.addr,
                        meta.dst_ip,
                        meta.ecn.map(proto_ecn),
                        pkt,
                        &mut response_buf,
                    ) {
                        Some(DatagramEvent::NewConnection(incoming)) => {
                            let remote: SocketAddr = incoming.remote_address();
                            response_buf.clear();
                            match endpoint.accept(incoming, now, &mut response_buf, None) {
                                Ok((ch, proto_conn)) => {
                                    let inbox: Arc<H3ConnInbox> = Arc::new(H3ConnInbox {
                                        state: Mutex::new(H3ConnInboxState {
                                            events: Vec::with_capacity(16),
                                            force_close: false,
                                            waker: None,
                                        }),
                                    });
                                    connections.insert(ch, Arc::clone(&inbox));
                                    let spawn_args: H3ProtoConnSpawn = H3ProtoConnSpawn {
                                        env: env.clone(),
                                        udp: Arc::clone(&udp),
                                        handle: ch,
                                        peers: StreamPeers {
                                            local: udp.local_addr,
                                            remote,
                                        },
                                        proto: proto_conn,
                                        inbox,
                                        ep_inbox: Arc::clone(&ep_inbox),
                                    };
                                    conn_tasks.retain(|h: &JoinHandle<()>| !h.is_finished());
                                    conn_tasks.push(spawn(drive_h3_proto_connection(spawn_args)));
                                }
                                Err(err) => {
                                    send_optional_udp(&udp, err.response.as_ref(), &response_buf);
                                }
                            }
                        }
                        Some(DatagramEvent::ConnectionEvent(ch, conn_ev)) => {
                            if let Some(waker) = enqueue_conn_event(&connections[&ch], conn_ev) {
                                pending_wakers.push(waker);
                            }
                        }
                        Some(DatagramEvent::Response(tx)) => {
                            send_optional_udp(&udp, Some(&tx), &response_buf);
                        }
                        None => {}
                    }
                }
            }
            for waker in pending_wakers.drain(..) {
                waker.wake();
            }
        }
        if total_msgs >= H3_RECV_MAX_DATAGRAMS {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await;
    for task in conn_tasks {
        let _: Result<(), JoinError> = task.await;
    }
}
