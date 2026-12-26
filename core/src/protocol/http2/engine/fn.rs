use super::*;

/// Computes the advertised `SETTINGS_MAX_HEADER_LIST_SIZE` from [`RequestConfig`].
///
/// # Arguments
///
/// - `&RequestConfig` - Active request parsing limits.
///
/// # Returns
///
/// - `u32` - Clamped `SETTINGS_MAX_HEADER_LIST_SIZE` value.
pub(crate) fn compute_max_header_list_size(request_config: &RequestConfig) -> u32 {
    let max_header_count: usize = request_config.get_max_header_count();
    let max_header_key_size: usize = request_config.get_max_header_key_size();
    let max_header_value_size: usize = request_config.get_max_header_value_size();
    let is_low_security: bool = max_header_count == DEFAULT_LOW_SECURITY_MAX_HEADER_COUNT
        || max_header_key_size == DEFAULT_LOW_SECURITY_MAX_HEADER_KEY_SIZE
        || max_header_value_size == DEFAULT_LOW_SECURITY_MAX_HEADER_VALUE_SIZE;
    if is_low_security {
        H2_MAX_HEADER_LIST_SIZE_CAP
    } else {
        let per_header: usize = max_header_key_size
            .saturating_add(max_header_value_size)
            .saturating_add(HPACK_ENTRY_OVERHEAD);
        let budget: usize = max_header_count
            .saturating_mul(per_header)
            .saturating_add(request_config.get_max_path_size());
        u32::try_from(budget)
            .unwrap_or(H2_MAX_HEADER_LIST_SIZE_CAP)
            .clamp(H2_MIN_MAX_HEADER_LIST_SIZE, H2_MAX_HEADER_LIST_SIZE_CAP)
    }
}

/// Performs the RFC 9113 HTTP/2 server connection preface handshake over `io`.
///
/// Writes the server's initial `SETTINGS` + connection `WINDOW_UPDATE` while reading and
/// validating the 24-byte client connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`),
/// preserving any trailing frames already received in `read_buf`.
///
/// # Arguments
///
/// - `T` - Accepted async stream (`TcpStream`, `TlsTransport`, or test `DuplexStream`).
/// - `&RequestConfig` - Active request limits used to size `SETTINGS_MAX_HEADER_LIST_SIZE`.
///
/// # Returns
///
/// - `Result<H2Connection<T>, String>` - Ready HTTP/2 connection or handshake error message.
pub(crate) async fn handshake_h2<T>(
    mut io: T,
    request_config: &RequestConfig,
) -> Result<H2Connection<T>, String>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let max_header_list_size: u32 = compute_max_header_list_size(request_config);
    let shared: Arc<Mutex<H2ConnShared>> =
        Arc::new(Mutex::new(H2ConnShared::new(max_header_list_size)));
    let mut read_buf: Vec<u8> = vec![0u8; H2_READ_BUF_CAP];
    let mut read_len: usize = 0;
    poll_fn(|cx: &mut task::Context<'_>| -> Poll<Result<(), String>> {
        {
            let mut guard: MutexGuard<'_, H2ConnShared> =
                shared.lock().unwrap_or_else(PoisonError::into_inner);
            while guard.out_pos < guard.out_buf.len() {
                let start: usize = guard.out_pos;
                match Pin::new(&mut io).poll_write(cx, &guard.out_buf[start..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(H2_INVALID_PREFACE.to_owned()));
                    }
                    Poll::Ready(Ok(n)) => {
                        guard.out_pos += n;
                    }
                    Poll::Ready(Err(err)) => {
                        return Poll::Ready(Err(err.to_string()));
                    }
                    Poll::Pending => break,
                }
            }
            if guard.out_pos == guard.out_buf.len() {
                guard.out_buf.clear();
                guard.out_pos = 0;
            }
        }
        while read_len < H2_CLIENT_PREFACE.len() {
            let mut buf: ReadBuf<'_> = ReadBuf::new(&mut read_buf[read_len..]);
            match Pin::new(&mut io).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) => {
                    let n: usize = buf.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(H2_INVALID_PREFACE.to_owned()));
                    }
                    read_len += n;
                    let check_len: usize = read_len.min(H2_CLIENT_PREFACE.len());
                    if read_buf[..check_len] != H2_CLIENT_PREFACE[..check_len] {
                        return Poll::Ready(Err(H2_INVALID_PREFACE.to_owned()));
                    }
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err.to_string())),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    })
    .await?;
    Ok(H2Connection {
        io,
        read_buf,
        read_pos: H2_CLIENT_PREFACE.len(),
        read_len,
        hpack: HpackDynamicTable::new(HPACK_DEFAULT_TABLE_SIZE),
        shared,
        max_header_list_size: max_header_list_size as usize,
        last_peer_stream_id: 0,
        expecting_continuation_stream: 0,
        continuation_end_stream: false,
        continuation_is_trailer: false,
        continuation_buf: Vec::new(),
        settings_received: false,
        goaway_sent: false,
        peer_goaway: false,
        peer_eof: false,
        fatal_close: false,
    })
}

/// Recycles a boxed HTTP/2 request slot back to worker-local pools.
///
/// # Arguments
///
/// - `Box<H2ReusableSlot>` - Heap-allocated slot to dismantle into worker pools.
#[cold]
pub(crate) fn recycle_h2_slot(slot: Box<H2ReusableSlot>) {
    let H2ReusableSlot {
        ctx,
        target,
        stream,
        recycled_headers,
        read_timer: _,
        last_valid_authority: _,
    } = *slot;
    return_pooled_context(ctx);
    return_target_buffer(target);
    if !recycled_headers.is_empty() {
        let _: Option<()> = PROTOCOL_HEADER_POOL
            .try_with(|pool: &RefCell<Vec<(String, VecDeque<String>)>>| {
                let mut pool_guard: RefMut<'_, Vec<(String, VecDeque<String>)>> = pool.borrow_mut();
                for entry in recycled_headers {
                    push_protocol_entry_to_pool(&mut pool_guard, entry);
                }
            })
            .ok();
    }
    if let Some(stream) = stream {
        H2StreamGuard::recycle_stream(stream);
    }
}

/// Stores a finished HTTP/2 request slot in the connection-local stack cache or returns it to worker pools.
///
/// # Arguments
///
/// - `&mut [Option<Box<H2ReusableSlot>>; H2_CONN_CACHED_SLOTS]` - Connection-local stack slot cache.
/// - `&mut usize` - Active count of cached slots.
/// - `Box<H2ReusableSlot>` - Clean boxed slot returned by a completed request.
#[inline(always)]
pub(crate) fn store_or_recycle_h2_slot(
    cached: &mut [Option<Box<H2ReusableSlot>>; H2_CONN_CACHED_SLOTS],
    cached_len: &mut usize,
    slot: Box<H2ReusableSlot>,
) {
    if *cached_len < H2_CONN_CACHED_SLOTS {
        cached[*cached_len] = Some(slot);
        *cached_len += 1;
    } else {
        recycle_h2_slot(slot);
    }
}

/// Takes a reusable HTTP/2 request slot from the connection cache or builds one from worker pools.
///
/// # Arguments
///
/// - `&mut [Option<Box<H2ReusableSlot>>; H2_CONN_CACHED_SLOTS]` - Connection-local stack slot cache.
/// - `&mut usize` - Active count of cached slots.
///
/// # Returns
///
/// - `Box<H2ReusableSlot>` - Pointer-sized reusable slot ready for one HTTP/2 request.
#[inline(always)]
pub(crate) fn take_h2_slot(
    cached: &mut [Option<Box<H2ReusableSlot>>; H2_CONN_CACHED_SLOTS],
    cached_len: &mut usize,
) -> Box<H2ReusableSlot> {
    let slot: Option<Box<H2ReusableSlot>> = if *cached_len > 0 {
        *cached_len -= 1;
        cached[*cached_len].take()
    } else {
        None
    };
    slot.unwrap_or_else(|| {
        Box::new(H2ReusableSlot {
            ctx: take_pooled_context(),
            target: take_target_buffer(),
            stream: None,
            recycled_headers: Vec::new(),
            read_timer: None,
            last_valid_authority: String::new(),
        })
    })
}

/// Flushes coalesced outbound frames in `shared.out_buf` to `io`, returning `(had_error, woke_waiters, out_empty)`.
///
/// # Arguments
///
/// - `&mut T` - Underlying async stream.
/// - `&Arc<Mutex<H2ConnShared>>` - Shared connection outbound buffer state.
/// - `&mut task::Context<'_>` - Current poll task context.
///
/// # Returns
///
/// - `(bool, bool, bool)` - `(io_error_occurred, waiters_were_woken, out_buf_is_empty)`.
#[inline(always)]
pub(crate) fn poll_flush_h2_out<T>(
    io: &mut T,
    shared: &Arc<Mutex<H2ConnShared>>,
    cx: &mut task::Context<'_>,
) -> (bool, bool, bool)
where
    T: AsyncWrite + Unpin,
{
    let mut guard: MutexGuard<'_, H2ConnShared> =
        shared.lock().unwrap_or_else(PoisonError::into_inner);
    if guard.out_pos >= guard.out_buf.len() {
        return (false, false, true);
    }
    let had_waiters: bool = !guard.conn_send_waiters.is_empty();
    let mut wrote_any: bool = false;
    while guard.out_pos < guard.out_buf.len() {
        let start: usize = guard.out_pos;
        match Pin::new(&mut *io).poll_write(cx, &guard.out_buf[start..]) {
            Poll::Ready(Ok(0)) => {
                guard.mark_closed();
                return (true, false, false);
            }
            Poll::Ready(Ok(n)) => {
                guard.out_pos += n;
                wrote_any = true;
            }
            Poll::Ready(Err(_)) => {
                guard.mark_closed();
                return (true, false, false);
            }
            Poll::Pending => break,
        }
    }
    if guard.out_pos >= guard.out_buf.len() {
        guard.out_buf.clear();
        guard.out_pos = 0;
        if had_waiters {
            guard.wake_conn_senders();
            return (false, true, true);
        }
        return (false, false, true);
    }
    if wrote_any && guard.out_buf.len() - guard.out_pos < H2_MAX_SEND_BUFFER_SIZE / 2 && had_waiters
    {
        guard.wake_conn_senders();
        return (false, true, false);
    }
    (false, false, false)
}

/// Applies a validated client `SETTINGS` frame payload to `shared` and queues `SETTINGS ACK`.
///
/// # Arguments
///
/// - `&[u8]` - `SETTINGS` payload bytes.
/// - `u8` - Frame flags byte.
/// - `&Arc<Mutex<H2ConnShared>>` - Shared connection state.
///
/// # Returns
///
/// - `Result<(), u32>` - `Ok(())` on success, or RFC 9113 connection error code.
pub(crate) fn handle_h2_settings_frame(
    payload: &[u8],
    flags: u8,
    shared: &Arc<Mutex<H2ConnShared>>,
) -> Result<(), u32> {
    if (flags & H2_FLAG_ACK) != 0 {
        if !payload.is_empty() {
            return Err(H2_ERR_FRAME_SIZE_ERROR);
        }
        return Ok(());
    }
    if !payload.len().is_multiple_of(6) {
        return Err(H2_ERR_FRAME_SIZE_ERROR);
    }
    let mut guard: MutexGuard<'_, H2ConnShared> =
        shared.lock().unwrap_or_else(PoisonError::into_inner);
    let mut idx: usize = 0;
    while idx + 6 <= payload.len() {
        let id: u16 = u16::from_be_bytes([payload[idx], payload[idx + 1]]);
        let val: u32 = u32::from_be_bytes([
            payload[idx + 2],
            payload[idx + 3],
            payload[idx + 4],
            payload[idx + 5],
        ]);
        idx += 6;
        match id {
            H2_SETTING_ENABLE_PUSH => {
                if val > 1 {
                    return Err(H2_ERR_PROTOCOL_ERROR);
                }
            }
            H2_SETTING_INITIAL_WINDOW_SIZE => {
                if i64::from(val) > H2_MAX_WINDOW_SIZE {
                    return Err(H2_ERR_FLOW_CONTROL_ERROR);
                }
                let old_win: i64 = i64::from(guard.peer_initial_window_size);
                let new_win: i64 = i64::from(val);
                let delta: i64 = new_win - old_win;
                guard.peer_initial_window_size = val as i32;
                if !guard.apply_peer_initial_window_delta(delta) {
                    return Err(H2_ERR_FLOW_CONTROL_ERROR);
                }
            }
            H2_SETTING_MAX_FRAME_SIZE => {
                let sz: usize = val as usize;
                if !(H2_MIN_MAX_FRAME_SIZE..=H2_MAX_ALLOWED_FRAME_SIZE).contains(&sz) {
                    return Err(H2_ERR_PROTOCOL_ERROR);
                }
                guard.peer_max_frame_size = sz;
            }
            _ => {}
        }
    }
    guard.write_settings_ack();
    Ok(())
}

/// Applies a `WINDOW_UPDATE` frame to connection or stream send flow control.
///
/// # Arguments
///
/// - `u32` - Target stream identifier (`0` for connection level).
/// - `&[u8]` - 4-byte `WINDOW_UPDATE` payload.
/// - `u32` - Highest client stream identifier opened so far.
/// - `&Arc<Mutex<H2ConnShared>>` - Shared connection state.
///
/// # Returns
///
/// - `Result<(), u32>` - `Ok(())` on success, or RFC 9113 connection error code.
pub(crate) fn handle_h2_window_update(
    stream_id: u32,
    payload: &[u8],
    last_peer_stream_id: u32,
    shared: &Arc<Mutex<H2ConnShared>>,
) -> Result<(), u32> {
    if payload.len() != 4 {
        return Err(H2_ERR_FRAME_SIZE_ERROR);
    }
    let inc: u32 =
        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7FFF_FFFF;
    let mut guard: MutexGuard<'_, H2ConnShared> =
        shared.lock().unwrap_or_else(PoisonError::into_inner);
    if stream_id == 0 {
        if inc == 0 {
            return Err(H2_ERR_PROTOCOL_ERROR);
        }
        let next: i64 = guard.conn_send_window + i64::from(inc);
        if next > H2_MAX_WINDOW_SIZE {
            return Err(H2_ERR_FLOW_CONTROL_ERROR);
        }
        guard.conn_send_window = next;
        guard.wake_conn_senders();
        return Ok(());
    }
    if stream_id > last_peer_stream_id {
        return Err(H2_ERR_PROTOCOL_ERROR);
    }
    if inc == 0 {
        guard.write_rst_stream(stream_id, H2_ERR_PROTOCOL_ERROR);
        guard.mark_stream_reset(stream_id);
        return Ok(());
    }
    if let Some(entry) = guard
        .send_streams
        .iter_mut()
        .find(|entry: &&mut H2SendStreamEntry| entry.stream_id == stream_id)
    {
        let next: i64 = entry.send_window + i64::from(inc);
        if next > H2_MAX_WINDOW_SIZE {
            guard.write_rst_stream(stream_id, H2_ERR_FLOW_CONTROL_ERROR);
            guard.mark_stream_reset(stream_id);
            return Ok(());
        }
        entry.send_window = next;
        if let Some(waker) = entry.waker.take() {
            waker.wake();
        }
    }
    Ok(())
}

/// Processes an incoming `DATA` frame, updating connection/stream receive windows and buffering body bytes.
///
/// # Arguments
///
/// - `u32` - Stream identifier.
/// - `u8` - Frame flags byte.
/// - `&[u8]` - Raw frame payload bytes (including optional padding).
/// - `u32` - Highest opened client stream identifier.
/// - `&Arc<Mutex<H2ConnShared>>` - Shared connection state.
///
/// # Returns
///
/// - `Result<(), u32>` - `Ok(())` on success, or RFC 9113 connection error code.
pub(crate) fn handle_h2_data_frame(
    stream_id: u32,
    flags: u8,
    payload: &[u8],
    last_peer_stream_id: u32,
    shared: &Arc<Mutex<H2ConnShared>>,
) -> Result<(), u32> {
    if stream_id == 0 || stream_id > last_peer_stream_id {
        return Err(H2_ERR_PROTOCOL_ERROR);
    }
    let data: &[u8] = if (flags & H2_FLAG_PADDED) != 0 {
        let Some(&pad_len_u8) = payload.first() else {
            return Err(H2_ERR_FRAME_SIZE_ERROR);
        };
        let pad_len: usize = usize::from(pad_len_u8);
        if pad_len >= payload.len() {
            return Err(H2_ERR_PROTOCOL_ERROR);
        }
        &payload[1..payload.len() - pad_len]
    } else {
        payload
    };
    let wire_len: usize = payload.len();
    let end_stream: bool = (flags & H2_FLAG_END_STREAM) != 0;
    let mut guard: MutexGuard<'_, H2ConnShared> =
        shared.lock().unwrap_or_else(PoisonError::into_inner);
    if wire_len > guard.conn_recv_window {
        return Err(H2_ERR_FLOW_CONTROL_ERROR);
    }
    guard.conn_recv_window -= wire_len;
    guard.conn_recv_consumed += wire_len;
    let conn_threshold: usize = (H2_INITIAL_CONNECTION_WINDOW_SIZE as usize) / 2;
    if guard.conn_recv_consumed >= conn_threshold {
        let inc: u32 = guard.conn_recv_consumed as u32;
        guard.conn_recv_window += guard.conn_recv_consumed;
        guard.conn_recv_consumed = 0;
        guard.write_window_update(0, inc);
    }
    let Some(entry_pos) = guard
        .recv_streams
        .iter()
        .position(|entry: &H2RecvStreamEntry| entry.stream_id == stream_id)
    else {
        return Ok(());
    };
    if wire_len > guard.recv_streams[entry_pos].recv_window {
        guard.write_rst_stream(stream_id, H2_ERR_FLOW_CONTROL_ERROR);
        guard.mark_stream_reset(stream_id);
        return Ok(());
    }
    let entry: &mut H2RecvStreamEntry = &mut guard.recv_streams[entry_pos];
    entry.recv_window -= wire_len;
    entry.recv_consumed += wire_len;
    if !data.is_empty() {
        entry.body.extend_from_slice(data);
    }
    if end_stream {
        entry.end_stream = true;
    }
    if let Some(waker) = entry.waker.take() {
        waker.wake();
    }
    let stream_threshold: usize = (H2_INITIAL_STREAM_WINDOW_SIZE as usize) / 2;
    if !end_stream && entry.recv_consumed >= stream_threshold {
        let inc: u32 = entry.recv_consumed as u32;
        entry.recv_window += entry.recv_consumed;
        entry.recv_consumed = 0;
        guard.write_window_update(stream_id, inc);
    }
    Ok(())
}

/// Extracts the HPACK header fragment slice from a `HEADERS` frame payload, stripping padding and priority.
///
/// # Arguments
///
/// - `u32` - Target stream identifier.
/// - `u8` - Frame flags byte.
/// - `&[u8]` - Raw `HEADERS` frame payload.
///
/// # Returns
///
/// - `Result<&[u8], u32>` - The HPACK header block fragment, or RFC 9113 error code.
#[inline(always)]
pub(crate) fn extract_h2_headers_fragment(
    stream_id: u32,
    flags: u8,
    payload: &[u8],
) -> Result<&[u8], u32> {
    let mut start: usize = 0;
    let mut end: usize = payload.len();
    if (flags & H2_FLAG_PADDED) != 0 {
        let Some(&pad_len_u8) = payload.first() else {
            return Err(H2_ERR_FRAME_SIZE_ERROR);
        };
        let pad_len: usize = usize::from(pad_len_u8);
        start = 1;
        if start + pad_len > end {
            return Err(H2_ERR_PROTOCOL_ERROR);
        }
        end -= pad_len;
    }
    if (flags & H2_FLAG_PRIORITY) != 0 {
        if start + 5 > end {
            return Err(H2_ERR_FRAME_SIZE_ERROR);
        }
        let dep: u32 = u32::from_be_bytes([
            payload[start],
            payload[start + 1],
            payload[start + 2],
            payload[start + 3],
        ]) & 0x7FFF_FFFF;
        if dep == stream_id {
            return Err(H2_ERR_PROTOCOL_ERROR);
        }
        start += 5;
    }
    Ok(&payload[start..end])
}

/// Serves one HTTP/2 connection until it closes or completes graceful shutdown.
///
/// Reads frames, decodes HPACK directly into pooled request slots, polls multiplexed
/// request futures alongside the connection driver in a single Tokio task, and flushes
/// all completed streams' response frames in coalesced outbound writes.
///
/// # Arguments
///
/// - `ConnectionEnv` - Shared server, compiled pipeline, limits, and protocol.
/// - `StreamPeers` - Local and remote addresses of the connection.
/// - `Result<H2Connection<T>, String>` - Negotiated HTTP/2 connection, or handshake error.
/// - `Receiver<()>` - Graceful shutdown signal.
pub(crate) async fn serve_h2_connection<T>(
    env: ConnectionEnv,
    peers: StreamPeers,
    connection: Result<H2Connection<T>, String>,
    mut shutdown_receiver: Receiver<()>,
) where
    T: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    let mut conn: H2Connection<T> = match connection {
        Ok(conn) => conn,
        Err(_) => return,
    };
    let shared: &ConnectionShared = &env.shared;
    let slot0: Pin<&mut Option<_>> = pin!(None);
    let slot1: Pin<&mut Option<_>> = pin!(None);
    let slot2: Pin<&mut Option<_>> = pin!(None);
    let slot3: Pin<&mut Option<_>> = pin!(None);
    let slot4: Pin<&mut Option<_>> = pin!(None);
    let slot5: Pin<&mut Option<_>> = pin!(None);
    let slot6: Pin<&mut Option<_>> = pin!(None);
    let slot7: Pin<&mut Option<_>> = pin!(None);
    let slot8: Pin<&mut Option<_>> = pin!(None);
    let slot9: Pin<&mut Option<_>> = pin!(None);
    let slot10: Pin<&mut Option<_>> = pin!(None);
    let slot11: Pin<&mut Option<_>> = pin!(None);
    let slot12: Pin<&mut Option<_>> = pin!(None);
    let slot13: Pin<&mut Option<_>> = pin!(None);
    let slot14: Pin<&mut Option<_>> = pin!(None);
    let slot15: Pin<&mut Option<_>> = pin!(None);
    let mut inline_slots: [Pin<&mut Option<_>>; 16] = [
        slot0, slot1, slot2, slot3, slot4, slot5, slot6, slot7, slot8, slot9, slot10, slot11,
        slot12, slot13, slot14, slot15,
    ];
    let mut active_mask: u16 = 0;
    let mut requests: Option<FuturesUnordered<_>> = None;
    let mut cached_slots: [Option<Box<H2ReusableSlot>>; H2_CONN_CACHED_SLOTS] =
        [const { None }; H2_CONN_CACHED_SLOTS];
    let mut cached_len: usize = 0;
    let mut shutdown_fut: Pin<&mut _> = pin!(shutdown_receiver.changed());
    let conn_shared: &Arc<Mutex<H2ConnShared>> = &conn.shared;
    let mut out_empty: bool = {
        let guard: MutexGuard<'_, H2ConnShared> =
            conn_shared.lock().unwrap_or_else(PoisonError::into_inner);
        guard.out_pos >= guard.out_buf.len()
    };
    poll_fn(|cx: &mut task::Context<'_>| -> Poll<()> {
        let mut shutdown_checked: bool = false;
        let mut ticks: usize = 0;
        loop {
            let mut made_progress: bool = false;
            if !conn.goaway_sent && !shutdown_checked {
                shutdown_checked = true;
                if shutdown_fut.as_mut().poll(cx).is_ready() {
                    conn.goaway_sent = true;
                    let mut guard: MutexGuard<'_, H2ConnShared> =
                        conn_shared.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.write_goaway(conn.last_peer_stream_id, H2_ERR_NO_ERROR);
                    out_empty = false;
                }
            }
            if !out_empty {
                let (write_err, woke_pre, now_empty): (bool, bool, bool) =
                    poll_flush_h2_out(&mut conn.io, conn_shared, cx);
                if write_err {
                    return Poll::Ready(());
                }
                out_empty = now_empty;
                if woke_pre {
                    made_progress = true;
                }
            }
            if !conn.peer_eof && !conn.fatal_close {
                if conn.read_pos >= conn.read_len {
                    conn.read_pos = 0;
                    conn.read_len = 0;
                } else if conn.read_pos > 0 && conn.read_buf.len() - conn.read_len < 4096 {
                    conn.read_buf.copy_within(conn.read_pos..conn.read_len, 0);
                    conn.read_len -= conn.read_pos;
                    conn.read_pos = 0;
                }
                let mut buf: ReadBuf<'_> = ReadBuf::new(&mut conn.read_buf[conn.read_len..]);
                match Pin::new(&mut conn.io).poll_read(cx, &mut buf) {
                    Poll::Ready(Ok(())) => {
                        let n: usize = buf.filled().len();
                        if n == 0 {
                            conn.peer_eof = true;
                            let mut guard: MutexGuard<'_, H2ConnShared> =
                                conn.shared.lock().unwrap_or_else(PoisonError::into_inner);
                            for recv in guard.recv_streams.iter_mut() {
                                recv.reset = true;
                                if let Some(waker) = recv.waker.take() {
                                    waker.wake();
                                }
                            }
                        } else {
                            conn.read_len += n;
                            made_progress = true;
                        }
                    }
                    Poll::Ready(Err(_)) => {
                        conn.shared
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .mark_closed();
                        return Poll::Ready(());
                    }
                    Poll::Pending => {}
                }
            }
            let mut frames_processed: usize = 0;
            while !conn.fatal_close
                && conn.read_len - conn.read_pos >= H2_FRAME_HEADER_LEN
                && frames_processed < 128
            {
                let hdr_pos: usize = conn.read_pos;
                let frame_len: usize = ((conn.read_buf[hdr_pos] as usize) << 16)
                    | ((conn.read_buf[hdr_pos + 1] as usize) << 8)
                    | (conn.read_buf[hdr_pos + 2] as usize);
                let frame_type: u8 = conn.read_buf[hdr_pos + 3];
                let flags: u8 = conn.read_buf[hdr_pos + 4];
                let stream_id: u32 = u32::from_be_bytes([
                    conn.read_buf[hdr_pos + 5],
                    conn.read_buf[hdr_pos + 6],
                    conn.read_buf[hdr_pos + 7],
                    conn.read_buf[hdr_pos + 8],
                ]) & 0x7FFF_FFFF;
                if frame_len > H2_MAX_FRAME_SIZE as usize {
                    conn.shared
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .write_goaway(conn.last_peer_stream_id, H2_ERR_FRAME_SIZE_ERROR);
                    conn.goaway_sent = true;
                    conn.fatal_close = true;
                    break;
                }
                let total_frame: usize = H2_FRAME_HEADER_LEN + frame_len;
                if conn.read_len - hdr_pos < total_frame {
                    break;
                }
                let payload_start: usize = hdr_pos + H2_FRAME_HEADER_LEN;
                let payload_end: usize = payload_start + frame_len;
                conn.read_pos = payload_end;
                frames_processed += 1;
                if !conn.settings_received {
                    if frame_type != H2_FRAME_SETTINGS
                        || stream_id != 0
                        || (flags & H2_FLAG_ACK) != 0
                    {
                        conn.shared
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .write_goaway(conn.last_peer_stream_id, H2_ERR_PROTOCOL_ERROR);
                        conn.goaway_sent = true;
                        conn.fatal_close = true;
                        break;
                    }
                    conn.settings_received = true;
                }
                if conn.expecting_continuation_stream != 0
                    && (frame_type != H2_FRAME_CONTINUATION
                        || stream_id != conn.expecting_continuation_stream)
                {
                    conn.shared
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .write_goaway(conn.last_peer_stream_id, H2_ERR_PROTOCOL_ERROR);
                    conn.goaway_sent = true;
                    conn.fatal_close = true;
                    break;
                }
                let mut completed_header_block: Option<H2CompletedHeaderBlock> = None;
                match frame_type {
                    H2_FRAME_DATA => {
                        if let Err(err_code) = handle_h2_data_frame(
                            stream_id,
                            flags,
                            &conn.read_buf[payload_start..payload_end],
                            conn.last_peer_stream_id,
                            &conn.shared,
                        ) {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_goaway(conn.last_peer_stream_id, err_code);
                            conn.goaway_sent = true;
                            conn.fatal_close = true;
                            break;
                        }
                    }
                    H2_FRAME_HEADERS => {
                        if stream_id == 0 || (stream_id & 1) == 0 {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_goaway(conn.last_peer_stream_id, H2_ERR_PROTOCOL_ERROR);
                            conn.goaway_sent = true;
                            conn.fatal_close = true;
                            break;
                        }
                        let is_trailer: bool = if stream_id <= conn.last_peer_stream_id {
                            let open_recv: bool = {
                                let guard: MutexGuard<'_, H2ConnShared> =
                                    conn.shared.lock().unwrap_or_else(PoisonError::into_inner);
                                guard.recv_streams.iter().any(|entry: &H2RecvStreamEntry| {
                                    entry.stream_id == stream_id && !entry.end_stream
                                })
                            };
                            if !open_recv || (flags & H2_FLAG_END_STREAM) == 0 {
                                conn.shared
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .write_goaway(conn.last_peer_stream_id, H2_ERR_STREAM_CLOSED);
                                conn.goaway_sent = true;
                                conn.fatal_close = true;
                                break;
                            }
                            true
                        } else {
                            false
                        };
                        let frag: &[u8] = match extract_h2_headers_fragment(
                            stream_id,
                            flags,
                            &conn.read_buf[payload_start..payload_end],
                        ) {
                            Ok(frag) => frag,
                            Err(err_code) => {
                                conn.shared
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .write_goaway(conn.last_peer_stream_id, err_code);
                                conn.goaway_sent = true;
                                conn.fatal_close = true;
                                break;
                            }
                        };
                        let end_stream: bool = (flags & H2_FLAG_END_STREAM) != 0;
                        if (flags & H2_FLAG_END_HEADERS) != 0 {
                            let frag_offset: usize =
                                frag.as_ptr() as usize - conn.read_buf.as_ptr() as usize;
                            let frag_len: usize = frag.len();
                            completed_header_block = Some((
                                stream_id,
                                end_stream,
                                is_trailer,
                                Some((frag_offset, frag_len)),
                            ));
                        } else {
                            conn.continuation_buf.clear();
                            conn.continuation_buf.extend_from_slice(frag);
                            conn.expecting_continuation_stream = stream_id;
                            conn.continuation_end_stream = end_stream;
                            conn.continuation_is_trailer = is_trailer;
                        }
                    }
                    H2_FRAME_CONTINUATION => {
                        if conn.expecting_continuation_stream == 0 {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_goaway(conn.last_peer_stream_id, H2_ERR_PROTOCOL_ERROR);
                            conn.goaway_sent = true;
                            conn.fatal_close = true;
                            break;
                        }
                        if conn.continuation_buf.len() + frame_len > conn.max_header_list_size {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_goaway(conn.last_peer_stream_id, H2_ERR_COMPRESSION_ERROR);
                            conn.goaway_sent = true;
                            conn.fatal_close = true;
                            break;
                        }
                        conn.continuation_buf
                            .extend_from_slice(&conn.read_buf[payload_start..payload_end]);
                        if (flags & H2_FLAG_END_HEADERS) != 0 {
                            let cont_sid: u32 = conn.expecting_continuation_stream;
                            let cont_end: bool = conn.continuation_end_stream;
                            let cont_trailer: bool = conn.continuation_is_trailer;
                            conn.expecting_continuation_stream = 0;
                            completed_header_block = Some((cont_sid, cont_end, cont_trailer, None));
                        }
                    }
                    H2_FRAME_PRIORITY => {
                        if stream_id == 0 {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_goaway(conn.last_peer_stream_id, H2_ERR_PROTOCOL_ERROR);
                            conn.goaway_sent = true;
                            conn.fatal_close = true;
                            break;
                        }
                        if frame_len != 5 {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_goaway(conn.last_peer_stream_id, H2_ERR_FRAME_SIZE_ERROR);
                            conn.goaway_sent = true;
                            conn.fatal_close = true;
                            break;
                        }
                        let dep: u32 = u32::from_be_bytes([
                            conn.read_buf[payload_start],
                            conn.read_buf[payload_start + 1],
                            conn.read_buf[payload_start + 2],
                            conn.read_buf[payload_start + 3],
                        ]) & 0x7FFF_FFFF;
                        if dep == stream_id {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_rst_stream(stream_id, H2_ERR_PROTOCOL_ERROR);
                        }
                    }
                    H2_FRAME_RST_STREAM => {
                        if stream_id == 0 || stream_id > conn.last_peer_stream_id {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_goaway(conn.last_peer_stream_id, H2_ERR_PROTOCOL_ERROR);
                            conn.goaway_sent = true;
                            conn.fatal_close = true;
                            break;
                        }
                        if frame_len != 4 {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_goaway(conn.last_peer_stream_id, H2_ERR_FRAME_SIZE_ERROR);
                            conn.goaway_sent = true;
                            conn.fatal_close = true;
                            break;
                        }
                        conn.shared
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .mark_stream_reset(stream_id);
                    }
                    H2_FRAME_SETTINGS => {
                        if stream_id != 0 {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_goaway(conn.last_peer_stream_id, H2_ERR_PROTOCOL_ERROR);
                            conn.goaway_sent = true;
                            conn.fatal_close = true;
                            break;
                        }
                        if let Err(err_code) = handle_h2_settings_frame(
                            &conn.read_buf[payload_start..payload_end],
                            flags,
                            &conn.shared,
                        ) {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_goaway(conn.last_peer_stream_id, err_code);
                            conn.goaway_sent = true;
                            conn.fatal_close = true;
                            break;
                        }
                    }
                    H2_FRAME_PUSH_PROMISE => {
                        conn.shared
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .write_goaway(conn.last_peer_stream_id, H2_ERR_PROTOCOL_ERROR);
                        conn.goaway_sent = true;
                        conn.fatal_close = true;
                        break;
                    }
                    H2_FRAME_PING => {
                        if stream_id != 0 {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_goaway(conn.last_peer_stream_id, H2_ERR_PROTOCOL_ERROR);
                            conn.goaway_sent = true;
                            conn.fatal_close = true;
                            break;
                        }
                        if frame_len != 8 {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_goaway(conn.last_peer_stream_id, H2_ERR_FRAME_SIZE_ERROR);
                            conn.goaway_sent = true;
                            conn.fatal_close = true;
                            break;
                        }
                        if (flags & H2_FLAG_ACK) == 0 {
                            let opaque: [u8; 8] = [
                                conn.read_buf[payload_start],
                                conn.read_buf[payload_start + 1],
                                conn.read_buf[payload_start + 2],
                                conn.read_buf[payload_start + 3],
                                conn.read_buf[payload_start + 4],
                                conn.read_buf[payload_start + 5],
                                conn.read_buf[payload_start + 6],
                                conn.read_buf[payload_start + 7],
                            ];
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_ping_ack(&opaque);
                        }
                    }
                    H2_FRAME_GOAWAY => {
                        if stream_id != 0 {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_goaway(conn.last_peer_stream_id, H2_ERR_PROTOCOL_ERROR);
                            conn.goaway_sent = true;
                            conn.fatal_close = true;
                            break;
                        }
                        if frame_len < 8 {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_goaway(conn.last_peer_stream_id, H2_ERR_FRAME_SIZE_ERROR);
                            conn.goaway_sent = true;
                            conn.fatal_close = true;
                            break;
                        }
                        conn.peer_goaway = true;
                    }
                    H2_FRAME_WINDOW_UPDATE => {
                        if let Err(err_code) = handle_h2_window_update(
                            stream_id,
                            &conn.read_buf[payload_start..payload_end],
                            conn.last_peer_stream_id,
                            &conn.shared,
                        ) {
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_goaway(conn.last_peer_stream_id, err_code);
                            conn.goaway_sent = true;
                            conn.fatal_close = true;
                            break;
                        }
                    }
                    _ => {}
                }
                if let Some((hdr_sid, hdr_end, hdr_trailer, inline_span)) = completed_header_block {
                    let block_slice: &[u8] = match inline_span {
                        Some((off, len)) => &conn.read_buf[off..off + len],
                        None => &conn.continuation_buf,
                    };
                    if hdr_trailer {
                        match decode_hpack_trailers(block_slice, &mut conn.hpack) {
                            Ok(()) => {
                                let mut guard: MutexGuard<'_, H2ConnShared> =
                                    conn.shared.lock().unwrap_or_else(PoisonError::into_inner);
                                if let Some(entry) = guard.recv_streams.iter_mut().find(
                                    |entry: &&mut H2RecvStreamEntry| entry.stream_id == hdr_sid,
                                ) {
                                    entry.end_stream = true;
                                    if let Some(waker) = entry.waker.take() {
                                        waker.wake();
                                    }
                                }
                            }
                            Err(HpackDecodeError::Compression) => {
                                conn.shared
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .write_goaway(
                                        conn.last_peer_stream_id,
                                        H2_ERR_COMPRESSION_ERROR,
                                    );
                                conn.goaway_sent = true;
                                conn.fatal_close = true;
                                break;
                            }
                            Err(HpackDecodeError::Request(_)) => {
                                let mut guard: MutexGuard<'_, H2ConnShared> =
                                    conn.shared.lock().unwrap_or_else(PoisonError::into_inner);
                                guard.write_rst_stream(hdr_sid, H2_ERR_PROTOCOL_ERROR);
                                guard.mark_stream_reset(hdr_sid);
                            }
                        }
                    } else {
                        let active_count: usize = (active_mask.count_ones() as usize)
                            + requests.as_ref().map_or(0, FuturesUnordered::len);
                        if conn.goaway_sent || active_count >= H2_MAX_CONCURRENT_STREAMS as usize {
                            let _: Result<(), HpackDecodeError> =
                                decode_hpack_trailers(block_slice, &mut conn.hpack);
                            conn.shared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .write_rst_stream(hdr_sid, H2_ERR_REFUSED_STREAM);
                        } else {
                            conn.last_peer_stream_id = hdr_sid;
                            let mut req_slot: Box<H2ReusableSlot> =
                                take_h2_slot(&mut cached_slots, &mut cached_len);
                            let decode_res: Result<H2DecodedRequestMeta, HpackDecodeError> =
                                decode_hpack_request(
                                    block_slice,
                                    &shared.request_config,
                                    conn.max_header_list_size,
                                    &mut conn.hpack,
                                    (
                                        req_slot.ctx.get_mut_request(),
                                        &mut req_slot.target,
                                        &mut req_slot.recycled_headers,
                                    ),
                                    &mut req_slot.last_valid_authority,
                                );
                            match decode_res {
                                Err(HpackDecodeError::Compression) => {
                                    store_or_recycle_h2_slot(
                                        &mut cached_slots,
                                        &mut cached_len,
                                        req_slot,
                                    );
                                    conn.shared
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner)
                                        .write_goaway(
                                            conn.last_peer_stream_id,
                                            H2_ERR_COMPRESSION_ERROR,
                                        );
                                    conn.goaway_sent = true;
                                    conn.fatal_close = true;
                                    break;
                                }
                                Ok(meta) => {
                                    if !hdr_end {
                                        let mut guard: MutexGuard<'_, H2ConnShared> = conn
                                            .shared
                                            .lock()
                                            .unwrap_or_else(PoisonError::into_inner);
                                        let body_buf: Vec<u8> = guard.take_body_buf();
                                        guard.recv_streams.push(H2RecvStreamEntry {
                                            stream_id: hdr_sid,
                                            body: body_buf,
                                            end_stream: false,
                                            reset: false,
                                            recv_window: H2_INITIAL_STREAM_WINDOW_SIZE as usize,
                                            recv_consumed: 0,
                                            waker: None,
                                        });
                                    }
                                    if active_mask != u16::MAX {
                                        let idx: usize = (!active_mask).trailing_zeros() as usize;
                                        inline_slots[idx].set(Some(h2_request_task(
                                            shared,
                                            peers,
                                            conn_shared,
                                            hdr_sid,
                                            !hdr_end,
                                            Ok(meta),
                                            req_slot,
                                        )));
                                        if hdr_end {
                                            let completed: Option<Box<H2ReusableSlot>> =
                                                inline_slots[idx].as_mut().as_pin_mut().and_then(
                                                    |f: Pin<&mut _>| match Future::poll(f, cx) {
                                                        Poll::Ready(ret) => Some(ret),
                                                        Poll::Pending => None,
                                                    },
                                                );
                                            if let Some(returned) = completed {
                                                inline_slots[idx].set(None);
                                                store_or_recycle_h2_slot(
                                                    &mut cached_slots,
                                                    &mut cached_len,
                                                    returned,
                                                );
                                            } else {
                                                active_mask |= 1u16 << idx;
                                            }
                                        } else {
                                            active_mask |= 1u16 << idx;
                                        }
                                    } else {
                                        requests.get_or_insert_with(FuturesUnordered::new).push(
                                            h2_request_task(
                                                shared,
                                                peers,
                                                conn_shared,
                                                hdr_sid,
                                                !hdr_end,
                                                Ok(meta),
                                                req_slot,
                                            ),
                                        );
                                    }
                                    out_empty = false;
                                }
                                Err(HpackDecodeError::Request(req_err)) => {
                                    if active_mask != u16::MAX {
                                        let idx: usize = (!active_mask).trailing_zeros() as usize;
                                        inline_slots[idx].set(Some(h2_request_task(
                                            shared,
                                            peers,
                                            conn_shared,
                                            hdr_sid,
                                            false,
                                            Err(req_err),
                                            req_slot,
                                        )));
                                        active_mask |= 1u16 << idx;
                                    } else {
                                        requests.get_or_insert_with(FuturesUnordered::new).push(
                                            h2_request_task(
                                                shared,
                                                peers,
                                                conn_shared,
                                                hdr_sid,
                                                false,
                                                Err(req_err),
                                                req_slot,
                                            ),
                                        );
                                    }
                                    out_empty = false;
                                }
                            }
                        }
                    }
                    if inline_span.is_none() {
                        conn.continuation_buf.clear();
                    }
                }
            }
            if frames_processed > 0 {
                made_progress = true;
                out_empty = false;
            }
            let mut polled_tasks: bool = false;
            let mut pending_mask: u16 = active_mask;
            while pending_mask != 0 {
                polled_tasks = true;
                let idx: usize = pending_mask.trailing_zeros() as usize;
                pending_mask &= pending_mask - 1;
                let slot: &mut Pin<&mut Option<_>> = &mut inline_slots[idx];
                let completed: Option<Box<H2ReusableSlot>> =
                    slot.as_mut().as_pin_mut().and_then(|fut: Pin<&mut _>| {
                        match Future::poll(fut, cx) {
                            Poll::Ready(returned) => Some(returned),
                            Poll::Pending => None,
                        }
                    });
                if let Some(returned) = completed {
                    slot.set(None);
                    active_mask &= !(1u16 << idx);
                    store_or_recycle_h2_slot(&mut cached_slots, &mut cached_len, returned);
                    made_progress = true;
                }
            }
            let mut completed_extra: usize = 0;
            if let Some(queue) = requests.as_mut() {
                if !queue.is_empty() {
                    polled_tasks = true;
                }
                while !queue.is_empty() && completed_extra < 64 {
                    match queue.poll_next_unpin(cx) {
                        Poll::Ready(Some(returned)) => {
                            store_or_recycle_h2_slot(&mut cached_slots, &mut cached_len, returned);
                            completed_extra += 1;
                            made_progress = true;
                        }
                        Poll::Ready(None) | Poll::Pending => break,
                    }
                }
            }
            let needs_flush: bool = !out_empty || polled_tasks;
            if needs_flush || conn.fatal_close {
                let (write_err_post, woke_post, now_empty): (bool, bool, bool) =
                    poll_flush_h2_out(&mut conn.io, conn_shared, cx);
                if write_err_post {
                    return Poll::Ready(());
                }
                out_empty = now_empty;
                if woke_post {
                    made_progress = true;
                }
            }
            if conn.fatal_close {
                if out_empty {
                    conn_shared
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .mark_closed();
                    return Poll::Ready(());
                }
                return Poll::Pending;
            }
            let queue_empty: bool = requests
                .as_ref()
                .is_none_or(|queue: &FuturesUnordered<_>| queue.is_empty());
            let conn_closing: bool = conn.peer_eof || conn.peer_goaway;
            if (conn_closing || conn.goaway_sent) && active_mask == 0 && queue_empty && out_empty {
                return Poll::Ready(());
            }
            if !made_progress {
                return Poll::Pending;
            }
            ticks += 1;
            if ticks >= 64 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
    })
    .await;
    for slot in cached_slots[..cached_len]
        .iter_mut()
        .filter_map(Option::take)
    {
        recycle_h2_slot(slot);
    }
}

/// Runs the framework lifecycle over one HTTP/2 request stream with zero per-stream heap allocation.
///
/// # Arguments
///
/// - `&ConnectionShared` - Shared server, compiled pipeline, and request limits.
/// - `StreamPeers` - Connection socket addresses.
/// - `&Arc<Mutex<H2ConnShared>>` - Shared coalesced outbound buffer and flow-control state.
/// - `u32` - HTTP/2 stream identifier.
/// - `bool` - Whether the client has not yet sent `END_STREAM` and body `DATA` frames follow.
/// - `Result<H2DecodedRequestMeta, RequestError>` - Decoded request metadata or header error.
/// - `Box<H2ReusableSlot>` - Reusable slot owning context, target, and transport in place.
///
/// # Returns
///
/// - `Box<H2ReusableSlot>` - Cleaned slot ready for immediate reuse on the connection.
pub(crate) async fn h2_request_task(
    shared: &ConnectionShared,
    peers: StreamPeers,
    conn: &Arc<Mutex<H2ConnShared>>,
    stream_id: u32,
    has_body_stream: bool,
    decoded: Result<H2DecodedRequestMeta, RequestError>,
    mut slot: Box<H2ReusableSlot>,
) -> Box<H2ReusableSlot> {
    let server: &Server = &shared.server;
    let request_config: RequestConfig = shared.request_config;
    let meta: H2DecodedRequestMeta = match decoded {
        Ok(meta) => meta,
        Err(error) => {
            slot.target.clear();
            Box::pin(h2_fail_request(
                shared,
                peers,
                conn,
                stream_id,
                &mut slot,
                HttpVersion::Http2,
                error,
            ))
            .await;
            let _: Option<String> = reset_pooled_context(&mut slot.ctx);
            return slot;
        }
    };
    let needs_body_read: bool =
        has_body_stream || !matches!(meta.declared_content_length, None | Some(0));
    if needs_body_read {
        let body_res: Result<(), RequestError> = match try_collect_h2_body_fast(
            conn,
            stream_id,
            &request_config,
            meta.declared_content_length,
            meta.expect_continue,
            slot.ctx.get_mut_request().get_mut_body(),
        ) {
            Some(done) => done,
            None => {
                Box::pin(collect_h2_body_with_timer(
                    conn,
                    stream_id,
                    &request_config,
                    meta.declared_content_length,
                    meta.expect_continue,
                    slot.ctx.get_mut_request().get_mut_body(),
                    &mut slot.read_timer,
                ))
                .await
            }
        };
        if let Err(error) = body_res {
            conn.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove_recv_stream(stream_id);
            slot.target.clear();
            Box::pin(h2_fail_request(
                shared,
                peers,
                conn,
                stream_id,
                &mut slot,
                HttpVersion::Http2,
                error,
            ))
            .await;
            let _: Option<String> = reset_pooled_context(&mut slot.ctx);
            return slot;
        }
    }
    let target: String = mem::take(&mut slot.target);
    let H2ReusableSlot {
        ctx,
        stream: stream_slot,
        recycled_headers: slot_header_pool,
        ..
    } = &mut *slot;
    let stream: &mut Stream = H2StreamGuard::bind_slot(
        stream_slot,
        conn,
        stream_id,
        peers,
        request_config,
        meta.is_head,
    );
    server
        .run_protocol_lifecycle_in_place(&shared.pipeline, stream, ctx, target)
        .await;
    if !H2StreamGuard::finish_bound_sync(stream) {
        Box::pin(H2StreamGuard::finish_bound_slow(stream)).await;
    }
    slot.target = reset_protocol_slot_context(ctx, slot_header_pool)
        .filter(|buf: &String| buf.capacity() <= MAX_POOLED_STRING_CAPACITY)
        .unwrap_or_default();
    slot
}

/// Answers a request that failed before a handler could run.
///
/// # Arguments
///
/// - `&ConnectionShared` - Shared server and request limits.
/// - `StreamPeers` - Connection socket addresses.
/// - `&Arc<Mutex<H2ConnShared>>` - Shared HTTP/2 connection state.
/// - `u32` - HTTP/2 stream identifier.
/// - `&mut H2ReusableSlot` - Reusable slot carrying context and stream storage.
/// - `HttpVersion` - Real protocol version to stamp on the error context.
/// - `RequestError` - Failure that stopped the request.
#[cold]
pub(crate) async fn h2_fail_request(
    shared: &ConnectionShared,
    peers: StreamPeers,
    conn: &Arc<Mutex<H2ConnShared>>,
    stream_id: u32,
    slot: &mut H2ReusableSlot,
    version: HttpVersion,
    error: RequestError,
) {
    let H2ReusableSlot {
        ctx,
        stream: stream_slot,
        ..
    } = slot;
    ctx.get_mut_request().reset().set_version(version.clone());
    ctx.get_mut_response().reset().set_version(version.clone());
    ctx.clear_route_params();
    ctx.reset_request_attributes();
    let stream: &mut Stream = H2StreamGuard::bind_slot(
        stream_slot,
        conn,
        stream_id,
        peers,
        shared.request_config,
        false,
    );
    let _: Option<PanicData> = catch_connection_panic(reply_to_request_error(
        &shared.server,
        stream,
        ctx,
        &error,
        Some(version),
    ))
    .await;
    H2StreamGuard::finish_bound_slow(stream).await;
}

/// Validates a declared HTTP/2 `content-length` against the final collected body length.
///
/// # Arguments
///
/// - `Option<usize>` - Declared `content-length`, if present.
/// - `usize` - Total collected body byte length.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` when matching, or a mismatch error.
#[inline(always)]
fn check_h2_declared_length(declared: Option<usize>, body_len: usize) -> Result<(), RequestError> {
    match declared {
        None => Ok(()),
        Some(expected) if body_len == expected => Ok(()),
        Some(_) => Err(RequestError::Request(CONTENT_LENGTH_MISMATCH.to_owned())),
    }
}

/// Validates and appends buffered `DATA` bytes from `src` into `body`, enforcing size and declared length.
///
/// # Arguments
///
/// - `usize` - Maximum allowed request body size.
/// - `Option<usize>` - Declared `content-length`, if present.
/// - `&mut Vec<u8>` - Destination request body buffer.
/// - `&mut Vec<u8>` - Source buffered `DATA` bytes (cleared after copying).
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` when accepted, or size/mismatch error.
#[inline(always)]
pub(crate) fn drain_h2_body_bytes(
    max_body_size: usize,
    declared: Option<usize>,
    body: &mut Vec<u8>,
    src: &mut Vec<u8>,
) -> Result<(), RequestError> {
    if src.is_empty() {
        return Ok(());
    }
    let data_len: usize = src.len();
    if let Some(expected) = declared
        && data_len > expected.saturating_sub(body.len())
    {
        src.clear();
        return Err(RequestError::Request(CONTENT_LENGTH_MISMATCH.to_owned()));
    }
    if max_body_size != DEFAULT_LOW_SECURITY_MAX_BODY_SIZE
        && data_len > max_body_size.saturating_sub(body.len())
    {
        src.clear();
        return Err(RequestError::ContentLengthTooLarge(
            HttpStatus::PayloadTooLarge,
        ));
    }
    body.extend_from_slice(src);
    src.clear();
    Ok(())
}

/// Attempts to collect an already-complete HTTP/2 request body synchronously without async timer setup.
///
/// # Arguments
///
/// - `&Arc<Mutex<H2ConnShared>>` - Shared HTTP/2 connection state.
/// - `u32` - HTTP/2 stream identifier.
/// - `&RequestConfig` - Parsing limits to enforce.
/// - `Option<usize>` - Declared `content-length`, if present.
/// - `bool` - Whether `100 Continue` was requested.
/// - `&mut Vec<u8>` - Destination request body buffer.
///
/// # Returns
///
/// - `Option<Result<(), RequestError>>` - Completed result, or `None` to fall back to async waiting.
#[inline(always)]
pub(crate) fn try_collect_h2_body_fast(
    conn: &Arc<Mutex<H2ConnShared>>,
    stream_id: u32,
    request_config: &RequestConfig,
    declared: Option<usize>,
    expect_continue: bool,
    body: &mut Vec<u8>,
) -> Option<Result<(), RequestError>> {
    if expect_continue {
        return None;
    }
    let max_body_size: usize = request_config.get_max_body_size();
    let mut guard: MutexGuard<'_, H2ConnShared> =
        conn.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(pos) = guard
        .recv_streams
        .iter()
        .position(|entry: &H2RecvStreamEntry| entry.stream_id == stream_id)
    else {
        return Some(check_h2_declared_length(declared, body.len()));
    };
    if !guard.recv_streams[pos].end_stream && !guard.recv_streams[pos].reset {
        return None;
    }
    let mut entry: H2RecvStreamEntry = guard.recv_streams.swap_remove(pos);
    let res: Result<(), RequestError> = if entry.reset && !entry.end_stream {
        Err(RequestError::Request(H2_STREAM_RESET_BY_PEER.to_owned()))
    } else {
        drain_h2_body_bytes(max_body_size, declared, body, &mut entry.body)
            .and_then(|()| check_h2_declared_length(declared, body.len()))
    };
    guard.return_body_buf(entry.body);
    Some(res)
}

/// Collects a streaming HTTP/2 request body into `body` with optional `100 Continue` and read timeout.
///
/// # Arguments
///
/// - `&Arc<Mutex<H2ConnShared>>` - Shared HTTP/2 connection state.
/// - `u32` - HTTP/2 stream identifier.
/// - `&RequestConfig` - Parsing limits and read timeout.
/// - `Option<usize>` - Declared `content-length`, if present.
/// - `bool` - Whether `100 Continue` must be emitted before awaiting body frames.
/// - `&mut Vec<u8>` - Destination request body buffer.
/// - `&mut Option<Pin<Box<Sleep>>>` - Reusable read-timeout sleep timer.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` once the body completes, or the request failure.
pub(crate) async fn collect_h2_body_with_timer(
    conn: &Arc<Mutex<H2ConnShared>>,
    stream_id: u32,
    request_config: &RequestConfig,
    declared: Option<usize>,
    expect_continue: bool,
    body: &mut Vec<u8>,
    read_timer: &mut Option<Pin<Box<Sleep>>>,
) -> Result<(), RequestError> {
    let max_body_size: usize = request_config.get_max_body_size();
    if let Some(expected) = declared
        && expected > 0
    {
        body.reserve(expected.min(MAX_POOLED_BUFFER_CAPACITY));
    }
    if expect_continue {
        let mut guard: MutexGuard<'_, H2ConnShared> =
            conn.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.closed {
            return Err(RequestError::Request(H2_STREAM_RESET_BY_PEER.to_owned()));
        }
        guard.write_headers_block(stream_id, HPACK_BLOCK_CONTINUE, false);
    }
    let read_timeout_ms: u64 = request_config.get_read_timeout_ms();
    if read_timeout_ms == DEFAULT_LOW_SECURITY_READ_TIMEOUT_MS {
        collect_h2_body_until_end(conn, stream_id, max_body_size, declared, body).await?;
    } else {
        let mut reading: Pin<&mut _> = pin!(collect_h2_body_until_end(
            conn,
            stream_id,
            max_body_size,
            declared,
            body,
        ));
        let bound: Duration = Duration::from_millis(read_timeout_ms);
        match poll_with_reused_timeout(reading.as_mut(), read_timer, bound).await {
            Some(collected) => collected?,
            None => return Err(RequestError::ReadTimeout(HttpStatus::RequestTimeout)),
        }
    }
    check_h2_declared_length(declared, body.len())
}

/// Polls `conn.recv_streams` for `stream_id` until `END_STREAM`, reset, or limit violation.
///
/// # Arguments
///
/// - `&Arc<Mutex<H2ConnShared>>` - Shared HTTP/2 connection state.
/// - `u32` - HTTP/2 stream identifier.
/// - `usize` - Maximum allowed body byte length.
/// - `Option<usize>` - Declared `content-length`, if present.
/// - `&mut Vec<u8>` - Destination request body buffer.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` on `END_STREAM`, or a request error.
async fn collect_h2_body_until_end(
    conn: &Arc<Mutex<H2ConnShared>>,
    stream_id: u32,
    max_body_size: usize,
    declared: Option<usize>,
    body: &mut Vec<u8>,
) -> Result<(), RequestError> {
    poll_fn(
        |cx: &mut task::Context<'_>| -> Poll<Result<(), RequestError>> {
            let mut guard: MutexGuard<'_, H2ConnShared> =
                conn.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(pos) = guard
                .recv_streams
                .iter()
                .position(|entry: &H2RecvStreamEntry| entry.stream_id == stream_id)
            else {
                return Poll::Ready(Ok(()));
            };
            let drain_res: Result<(), RequestError> = {
                let entry: &mut H2RecvStreamEntry = &mut guard.recv_streams[pos];
                drain_h2_body_bytes(max_body_size, declared, body, &mut entry.body)
            };
            if let Err(err) = drain_res {
                let removed: H2RecvStreamEntry = guard.recv_streams.swap_remove(pos);
                guard.return_body_buf(removed.body);
                return Poll::Ready(Err(err));
            }
            if guard.recv_streams[pos].end_stream {
                let removed: H2RecvStreamEntry = guard.recv_streams.swap_remove(pos);
                guard.return_body_buf(removed.body);
                return Poll::Ready(Ok(()));
            }
            if guard.recv_streams[pos].reset || guard.closed {
                let removed: H2RecvStreamEntry = guard.recv_streams.swap_remove(pos);
                guard.return_body_buf(removed.body);
                return Poll::Ready(Err(RequestError::Request(
                    H2_STREAM_RESET_BY_PEER.to_owned(),
                )));
            }
            guard.recv_streams[pos].waker = Some(cx.waker().clone());
            Poll::Pending
        },
    )
    .await
}
