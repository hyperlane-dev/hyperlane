use super::*;

/// Takes a recycled HTTP/3 byte buffer from the worker-local pool.
///
/// # Returns
///
/// - `Vec<u8>` - An empty byte vector retaining pooled capacity when available.
#[inline(always)]
pub(crate) fn take_h3_buffer() -> Vec<u8> {
    H3_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| {
        let mut buf: Vec<u8> = pool
            .borrow_mut()
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(H3_READ_CHUNK_SIZE));
        buf.clear();
        buf
    })
}

/// Returns a reusable HTTP/3 byte buffer to the worker-local pool.
///
/// # Arguments
///
/// - `Vec<u8>` - The buffer to recycle.
#[inline(always)]
pub(crate) fn return_h3_buffer(mut buffer: Vec<u8>) {
    if buffer.capacity() == 0 || buffer.capacity() > MAX_POOLED_BUFFER_CAPACITY {
        return;
    }
    buffer.clear();
    let _: Option<()> = H3_BUFFER_POOL
        .try_with(|pool: &RefCell<Vec<Vec<u8>>>| {
            let mut pool: RefMut<'_, Vec<Vec<u8>>> = pool.borrow_mut();
            if pool.len() < MAX_POOLED_H3_BUFFERS {
                pool.push(buffer);
            }
        })
        .ok();
}

/// Reports whether an HTTP/3 frame type is a reserved GREASE type (`0x1f * N + 0x21`).
///
/// # Arguments
///
/// - `u64` - The decoded frame type identifier.
///
/// # Returns
///
/// - `bool` - `true` when the frame must be ignored.
#[inline(always)]
pub(super) fn is_grease_id(id: u64) -> bool {
    id >= 0x21 && (id - 0x21).is_multiple_of(0x1f)
}

/// Reports whether a frame type is reserved from HTTP/2 and forbidden in HTTP/3 (RFC 9114 §7.2.8).
///
/// # Arguments
///
/// - `u64` - The decoded frame type identifier.
///
/// # Returns
///
/// - `bool` - `true` when receiving the frame must close the connection with `H3_FRAME_UNEXPECTED`.
#[inline(always)]
pub(super) fn is_reserved_h2_frame(id: u64) -> bool {
    let low_reserved: bool = id == 0x02 || id == 0x06;
    let high_reserved: bool = id == 0x08 || id == 0x09;
    low_reserved || high_reserved
}

/// Accepts and drives all peer unidirectional HTTP/3 streams inline inside [`serve_h3_connection`].
///
/// # Arguments
///
/// - `&H3QuicConn` - The active direct `quinn-proto` QUIC connection.
/// - `&H3ControlState` - Atomic critical-stream tracking flags.
pub(super) async fn drive_h3_uni_streams(connection: &H3QuicConn, control_state: &H3ControlState) {
    let mut active: FuturesUnordered<_> = FuturesUnordered::new();
    poll_fn(|cx: &mut task::Context<'_>| -> Poll<()> {
        loop {
            let mut progressed: bool = false;
            while !active.is_empty() {
                match active.poll_next_unpin(cx) {
                    Poll::Ready(Some(())) => {
                        progressed = true;
                    }
                    Poll::Ready(None) | Poll::Pending => break,
                }
            }
            let mut accepted: usize = 0;
            while accepted < 8 {
                match connection.poll_accept_uni(cx) {
                    Poll::Ready(Ok(recv)) => {
                        active.push(handle_h3_uni_stream(connection, recv, control_state));
                        accepted += 1;
                        progressed = true;
                    }
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Pending => break,
                }
            }
            if !progressed {
                return Poll::Pending;
            }
        }
    })
    .await;
}

/// Recycles a boxed HTTP/3 request slot back to worker-local pools.
///
/// # Arguments
///
/// - `Box<H3ReusableSlot>` - Heap-allocated slot to dismantle into worker pools.
#[cold]
pub(super) fn recycle_h3_slot(slot: Box<H3ReusableSlot>) {
    let H3ReusableSlot {
        ctx,
        target,
        stream,
        huffman_name,
        huffman_val,
        recycled_headers,
        read_timer: _,
        last_valid_authority: _,
        last_authority_raw: _,
        huffman_cache: _,
        wire_slab: _,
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
        H3StreamGuard::recycle_stream(stream);
    }
    return_h3_buffer(huffman_name);
    return_h3_buffer(huffman_val);
}

/// Stores a finished HTTP/3 request slot in the connection-local stack cache and returns its rolling wire slab.
///
/// Swaps to `standby_slab` and reclaims it in place whenever the active slab drops below
/// [`H3_SLAB_MAX_WRITE`], preventing heap allocations while the most recent response chunk is still
/// awaiting QUIC acknowledgement.
///
/// # Arguments
///
/// - `&mut [Option<Box<H3ReusableSlot>>; H3_CONN_CACHED_SLOTS]` - Connection-local stack slot cache.
/// - `&mut usize` - Active count of cached slots.
/// - `&mut BytesMut` - Active rolling wire slab.
/// - `&mut BytesMut` - Standby rolling wire slab swapped in when the active slab nears exhaustion.
/// - `Box<H3ReusableSlot>` - Clean boxed slot returned by a completed request.
#[inline(always)]
pub(super) fn store_or_recycle_h3_slot(
    cached: &mut [Option<Box<H3ReusableSlot>>; H3_CONN_CACHED_SLOTS],
    cached_len: &mut usize,
    shared_slab: &mut BytesMut,
    standby_slab: &mut BytesMut,
    mut slot: Box<H3ReusableSlot>,
) {
    if slot.wire_slab.capacity() > shared_slab.capacity() {
        mem::swap(&mut slot.wire_slab, shared_slab);
    }
    if shared_slab.capacity() < H3_SLAB_MAX_WRITE {
        mem::swap(shared_slab, standby_slab);
        let _: bool = shared_slab.try_reclaim(H3_WIRE_SLAB_CAPACITY);
    }
    if *cached_len < H3_CONN_CACHED_SLOTS {
        cached[*cached_len] = Some(slot);
        *cached_len += 1;
    } else {
        recycle_h3_slot(slot);
    }
}

/// Takes a reusable HTTP/3 request slot from the connection cache and attaches the rolling wire slab.
///
/// # Arguments
///
/// - `&mut [Option<Box<H3ReusableSlot>>; H3_CONN_CACHED_SLOTS]` - Connection-local stack slot cache.
/// - `&mut usize` - Active count of cached slots.
/// - `&mut BytesMut` - Connection-shared rolling `64 KiB` wire slab.
///
/// # Returns
///
/// - `Box<H3ReusableSlot>` - Pointer-sized reusable slot ready for one HTTP/3 request.
#[inline(always)]
pub(super) fn take_h3_slot(
    cached: &mut [Option<Box<H3ReusableSlot>>; H3_CONN_CACHED_SLOTS],
    cached_len: &mut usize,
    shared_slab: &mut BytesMut,
) -> Box<H3ReusableSlot> {
    let mut slot: Box<H3ReusableSlot> = if *cached_len > 0 {
        *cached_len -= 1;
        cached[*cached_len].take()
    } else {
        None
    }
    .unwrap_or_else(|| {
        Box::new(H3ReusableSlot {
            ctx: take_pooled_context(),
            target: take_target_buffer(),
            stream: None,
            huffman_name: Vec::new(),
            huffman_val: Vec::new(),
            recycled_headers: Vec::new(),
            read_timer: None,
            last_valid_authority: String::new(),
            last_authority_raw: StackBuf::new(),
            huffman_cache: new_h3_huffman_cache(),
            wire_slab: BytesMut::new(),
        })
    });
    if shared_slab.capacity() > slot.wire_slab.capacity() {
        mem::swap(&mut slot.wire_slab, shared_slab);
    }
    slot
}

/// Finishes an HTTP/3 fast-path slot synchronously when possible, returning `Err(slot)` if slow shutdown is needed.
///
/// # Arguments
///
/// - `Box<H3ReusableSlot>` - Slot whose request pipeline just completed cleanly.
///
/// # Returns
///
/// - `Result<Box<H3ReusableSlot>, Box<H3ReusableSlot>>` - `Ok(slot)` when finished and reset inline, or `Err(slot)` for async shutdown.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn finalize_h3_fast_slot_sync(
    mut slot: Box<H3ReusableSlot>,
) -> Result<Box<H3ReusableSlot>, Box<H3ReusableSlot>> {
    let H3ReusableSlot {
        ctx,
        stream: stream_slot,
        recycled_headers: slot_header_pool,
        wire_slab,
        ..
    } = &mut *slot;
    let finished_sync: bool = stream_slot.as_mut().is_some_and(|stream: &mut Stream| {
        H3StreamGuard::finish_bound_sync_with_slab(stream, wire_slab)
    });
    if !finished_sync {
        return Err(slot);
    }
    slot.target = reset_protocol_slot_context(ctx, slot_header_pool)
        .filter(|buf: &String| buf.capacity() <= MAX_POOLED_STRING_CAPACITY)
        .unwrap_or_default();
    Ok(slot)
}

/// Outlined slow task finishing async stream shutdown or panic hooks for a fast-path HTTP/3 slot.
///
/// # Arguments
///
/// - `&ConnectionShared` - Shared server holding optional task panic hooks.
/// - `Box<H3ReusableSlot>` - Slot owning the active context and bound HTTP/3 stream.
/// - `Option<PanicData>` - Captured panic payload when the handler unwound.
///
/// # Returns
///
/// - `Box<H3ReusableSlot>` - Cleaned slot ready for connection-local reuse.
#[cold]
pub(crate) async fn h3_finish_slow_or_panic(
    shared: &ConnectionShared,
    mut slot: Box<H3ReusableSlot>,
    panic: Option<PanicData>,
) -> Box<H3ReusableSlot> {
    let H3ReusableSlot {
        ctx,
        stream: stream_slot,
        recycled_headers: slot_header_pool,
        wire_slab,
        ..
    } = &mut *slot;
    if let Some(stream) = stream_slot.as_mut() {
        if let Some(panic_data) = panic {
            shared
                .server
                .run_protocol_panic_hooks(stream, ctx, panic_data)
                .await;
        }
        if !H3StreamGuard::finish_bound_sync_with_slab(stream, wire_slab) {
            H3StreamGuard::finish_bound_slow(stream).await;
            H3StreamGuard::swap_wire_slab(stream, wire_slab);
        }
    }
    slot.target = reset_protocol_slot_context(ctx, slot_header_pool)
        .filter(|buf: &String| buf.capacity() <= MAX_POOLED_STRING_CAPACITY)
        .unwrap_or_default();
    slot
}

/// Starts and performs the first poll of a zero-overhead HTTP/3 request directly in `fast_slot`.
///
/// Eliminates the outer `h3_request_task_with_slot`, `run_protocol_lifecycle_in_place`, and
/// `catch_connection_panic` future state machines when a request completes synchronously on its first poll.
///
/// # Arguments
///
/// - `(&'a ConnectionShared, StreamPeers, &H3QuicConn)` - Shared server, peers, and QUIC connection.
/// - `(StreamId, bool)` - Active QUIC stream identifier and whether the method was `HEAD`.
/// - `Box<H3ReusableSlot>` - Reusable slot owning context, target, stream, and rolling wire slab.
/// - `&mut Option<Box<H3ReusableSlot>>` - Stationary slot-box storage for index `idx`.
/// - `&mut Pin<&mut InlineRequestFuture<'a>>` - Pinned inline pipeline future slot.
/// - `&mut task::Context<'_>` - Current connection task context.
///
/// # Returns
///
/// - `H3DirectPollOutcome` - `None` if pending, `Some(Ok(slot))` if completed synchronously, or `Some(Err((slot, panic)))` if slow cleanup is needed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn start_h3_direct_slot<'a>(
    conn_ctx: (&'a ConnectionShared, StreamPeers, &H3QuicConn),
    stream_info: (StreamId, bool),
    slot: Box<H3ReusableSlot>,
    slot_box: &mut Option<Box<H3ReusableSlot>>,
    fast_slot: &mut Pin<&mut InlineRequestFuture<'a>>,
    cx: &mut task::Context<'_>,
) -> H3DirectPollOutcome {
    let (shared, peers, connection): (&'a ConnectionShared, StreamPeers, &H3QuicConn) = conn_ctx;
    let (stream_id, is_head): (StreamId, bool) = stream_info;
    let slot_ref: &mut H3ReusableSlot = slot_box.insert(slot);
    if slot_ref.huffman_name.capacity() > MAX_POOLED_BUFFER_CAPACITY {
        slot_ref.huffman_name = Vec::new();
    }
    if slot_ref.huffman_val.capacity() > MAX_POOLED_BUFFER_CAPACITY {
        slot_ref.huffman_val = Vec::new();
    }
    let target: String = mem::take(&mut slot_ref.target);
    let H3ReusableSlot {
        ctx,
        stream: stream_slot,
        wire_slab,
        ..
    } = slot_ref;
    let stream: &mut Stream = H3StreamGuard::bind_slot_id_with_slab(
        stream_slot,
        connection,
        stream_id,
        peers,
        shared.request_config,
        is_head,
        wire_slab,
    );
    let stream_ptr: RawPtr<Stream> = RawPtr::from_mut(stream);
    let ctx_ptr: RawPtr<Context> = RawPtr::from_mut(ctx);
    let poll_res: Result<Poll<bool>, Box<dyn Any + Send>> =
        catch_unwind(AssertUnwindSafe(|| -> Poll<bool> {
            fast_slot
                .as_mut()
                .reset_protocol(stream_ptr, ctx_ptr, target);
            Future::poll(fast_slot.as_mut(), cx)
        }));
    match poll_res {
        Ok(Poll::Ready(_)) => {
            let done_slot: Box<H3ReusableSlot> = slot_box.take()?;
            match finalize_h3_fast_slot_sync(done_slot) {
                Ok(clean) => Some(Ok(clean)),
                Err(slow) => Some(Err((slow, None))),
            }
        }
        Ok(Poll::Pending) => None,
        Err(payload) => {
            fast_slot.as_mut().clear_active_state();
            let done_slot: Box<H3ReusableSlot> = slot_box.take()?;
            let panic_data: PanicData = panic_data_from_payload(payload);
            Some(Err((done_slot, Some(panic_data))))
        }
    }
}

/// Enqueues a boxed slow-path HTTP/3 finish or panic task outside the hot connection loop.
///
/// # Arguments
///
/// - `&mut Option<H3SlowTaskQueue<'a>>` - Lazy slow-task queue.
/// - `&'a ConnectionShared` - Shared server holding optional task panic hooks.
/// - `Box<H3ReusableSlot>` - Slot owning the active context and stream.
/// - `Option<PanicData>` - Captured panic payload, if any.
#[cold]
#[inline(never)]
fn push_h3_finish_slow_or_panic<'a>(
    extra_reqs: &mut Option<H3SlowTaskQueue<'a>>,
    shared: &'a ConnectionShared,
    slot: Box<H3ReusableSlot>,
    panic: Option<PanicData>,
) {
    extra_reqs
        .get_or_insert_with(FuturesUnordered::new)
        .push(Box::pin(h3_finish_slow_or_panic(shared, slot, panic)));
}

/// Enqueues a boxed slow-path prefetched HTTP/3 request task outside the hot connection loop.
///
/// # Arguments
///
/// - `&mut Option<H3SlowTaskQueue<'a>>` - Lazy slow-task queue.
/// - `(&'a ConnectionShared, StreamPeers, &'a H3QuicConn)` - Shared connection context.
/// - `StreamId` - Bidirectional stream identifier.
/// - `Option<Result<Option<(H3DecodedRequestMeta, bool)>, RequestError>>` - Prefetched read result.
/// - `(Option<Vec<u8>>, usize)` - Optional leftover read buffer and cursor.
/// - `Box<H3ReusableSlot>` - Reusable request slot.
#[cold]
#[inline(never)]
fn push_h3_prefetched_task<'a>(
    extra_reqs: &mut Option<H3SlowTaskQueue<'a>>,
    conn_ctx: (&'a ConnectionShared, StreamPeers, &'a H3QuicConn),
    stream_id: StreamId,
    prefetched: Option<Result<Option<(H3DecodedRequestMeta, bool)>, RequestError>>,
    read_state: (Option<Vec<u8>>, usize),
    slot: Box<H3ReusableSlot>,
) {
    let (shared, peers, connection): (&'a ConnectionShared, StreamPeers, &'a H3QuicConn) = conn_ctx;
    extra_reqs
        .get_or_insert_with(FuturesUnordered::new)
        .push(Box::pin(h3_request_task_prefetched(
            shared, peers, connection, stream_id, prefetched, read_state, slot,
        )));
}

/// Dispatches a ready HTTP/3 request into an available inline direct slot and routes its outcome.
///
/// # Arguments
///
/// - `(&'a ConnectionShared, StreamPeers, &H3QuicConn)` - Shared server, peers, and QUIC connection.
/// - `(StreamId, bool)` - Active QUIC stream identifier and whether the method was `HEAD`.
/// - `Box<H3ReusableSlot>` - Reusable slot owning context, target, stream, and wire slab.
/// - `H3InlineSlotState<'a, 'b, 'c>` - Inline slot arrays and active bitmask.
/// - `H3RecycleSlotState<'a, 'b>` - Connection slot cache, rolling slabs, and slow task queue.
/// - `&mut task::Context<'_>` - Current connection task context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn dispatch_h3_direct_slot<'a, 'b, 'c>(
    conn_ctx: (&'a ConnectionShared, StreamPeers, &H3QuicConn),
    stream_info: (StreamId, bool),
    req_slot: Box<H3ReusableSlot>,
    inline_state: H3InlineSlotState<'a, 'b, 'c>,
    recycle_state: H3RecycleSlotState<'a, 'b>,
    cx: &mut task::Context<'_>,
) {
    let (slot_boxes, inline_slots, active_mask): H3InlineSlotState<'a, 'b, 'c> = inline_state;
    let (cached_slots, cached_len, shared_wire_slab, standby_wire_slab, extra_reqs): H3RecycleSlotState<'a, 'b> =
        recycle_state;
    let idx: usize = (!*active_mask).trailing_zeros() as usize;
    match start_h3_direct_slot(
        conn_ctx,
        stream_info,
        req_slot,
        &mut slot_boxes[idx],
        &mut inline_slots[idx],
        cx,
    ) {
        Some(Ok(returned)) => {
            store_or_recycle_h3_slot(
                cached_slots,
                cached_len,
                shared_wire_slab,
                standby_wire_slab,
                returned,
            );
        }
        Some(Err((slow_slot, panic))) => {
            push_h3_finish_slow_or_panic(extra_reqs, conn_ctx.0, slow_slot, panic);
        }
        None => {
            *active_mask |= 1u16 << idx;
        }
    }
}

/// Completes a slow-path HTTP/3 request after an initial accept+read step yielded pending, partial, or error state.
///
/// # Arguments
///
/// - `&ConnectionShared` - Shared server state, compiled pipeline, and request limits.
/// - `StreamPeers` - Local and remote addresses of the QUIC connection.
/// - `&H3QuicConn` - Active QUIC connection.
/// - `StreamId` - Bidirectional stream identifier.
/// - `Option<Result<Option<(H3DecodedRequestMeta, bool)>, RequestError>>` - Prefetched fast-read outcome.
/// - `(Option<Vec<u8>>, usize)` - Optional leftover read buffer and cursor from the initial read.
/// - `Box<H3ReusableSlot>` - Reusable request slot.
///
/// # Returns
///
/// - `Box<H3ReusableSlot>` - Cleaned slot ready for connection-local reuse.
#[cold]
async fn h3_request_task_prefetched(
    shared: &ConnectionShared,
    peers: StreamPeers,
    connection: &H3QuicConn,
    stream_id: StreamId,
    fast_read: Option<Result<Option<(H3DecodedRequestMeta, bool)>, RequestError>>,
    read_state: (Option<Vec<u8>>, usize),
    mut slot: Box<H3ReusableSlot>,
) -> Box<H3ReusableSlot> {
    let server: &Server = &shared.server;
    let request_config: RequestConfig = shared.request_config;
    let (mut read_buf, mut read_pos): (Option<Vec<u8>>, usize) = read_state;
    let read_result: Result<Option<H3DecodedRequestMeta>, RequestError> = match fast_read {
        Some(Ok(Some((meta, true)))) => Ok(Some(meta)),
        Some(Ok(None)) => Ok(None),
        Some(Err(error)) => Err(error),
        Some(Ok(Some((meta, false)))) => {
            let mut recv_stream: H3QuicRecvStream = connection.recv_stream(stream_id);
            Box::pin(read_h3_request_slow(
                connection,
                stream_id,
                &mut recv_stream,
                (&mut read_buf, &mut read_pos),
                &request_config,
                Some(meta),
                &mut slot,
            ))
            .await
        }
        None => {
            let mut recv_stream: H3QuicRecvStream = connection.recv_stream(stream_id);
            Box::pin(read_h3_request_slow(
                connection,
                stream_id,
                &mut recv_stream,
                (&mut read_buf, &mut read_pos),
                &request_config,
                None,
                &mut slot,
            ))
            .await
        }
    };
    if let Some(buf) = read_buf {
        return_h3_buffer(buf);
    }
    if slot.huffman_name.capacity() > MAX_POOLED_BUFFER_CAPACITY {
        slot.huffman_name = Vec::new();
    }
    if slot.huffman_val.capacity() > MAX_POOLED_BUFFER_CAPACITY {
        slot.huffman_val = Vec::new();
    }
    let meta: H3DecodedRequestMeta = match read_result {
        Ok(Some(meta)) => {
            if let Some(declared) = meta.declared_content_length
                && slot.ctx.get_request().get_body().len() != declared
            {
                connection.stop_recv_id(stream_id, VarInt::from_u32(H3_NO_ERROR));
                slot.target.clear();
                Box::pin(h3_fail_request(
                    shared,
                    peers,
                    connection,
                    stream_id,
                    &mut slot,
                    HttpVersion::Http3,
                    RequestError::Request(CONTENT_LENGTH_MISMATCH.to_owned()),
                ))
                .await;
                let _: Option<String> = reset_pooled_context(&mut slot.ctx);
                return slot;
            }
            meta
        }
        Ok(None) => {
            slot.target.clear();
            let _: Option<String> = reset_pooled_context(&mut slot.ctx);
            return slot;
        }
        Err(error) => {
            connection.stop_recv_id(stream_id, VarInt::from_u32(H3_NO_ERROR));
            slot.target.clear();
            Box::pin(h3_fail_request(
                shared,
                peers,
                connection,
                stream_id,
                &mut slot,
                HttpVersion::Http3,
                error,
            ))
            .await;
            let _: Option<String> = reset_pooled_context(&mut slot.ctx);
            return slot;
        }
    };
    let target: String = mem::take(&mut slot.target);
    let H3ReusableSlot {
        ctx,
        stream: stream_slot,
        recycled_headers: slot_header_pool,
        wire_slab,
        ..
    } = &mut *slot;
    let stream: &mut Stream = H3StreamGuard::bind_slot_id_with_slab(
        stream_slot,
        connection,
        stream_id,
        peers,
        request_config,
        meta.is_head,
        wire_slab,
    );
    server
        .run_protocol_lifecycle_in_place(&shared.pipeline, stream, ctx, target)
        .await;
    if !H3StreamGuard::finish_bound_sync_with_slab(stream, wire_slab) {
        Box::pin(H3StreamGuard::finish_bound_slow(stream)).await;
        H3StreamGuard::swap_wire_slab(stream, wire_slab);
    }
    slot.target = reset_protocol_slot_context(ctx, slot_header_pool)
        .filter(|buf: &String| buf.capacity() <= MAX_POOLED_STRING_CAPACITY)
        .unwrap_or_default();
    slot
}

/// Serves one direct `quinn-proto` QUIC connection speaking HTTP/3 until it closes.
///
/// Opens the server unidirectional control stream with a pre-encoded empty
/// `SETTINGS` frame and polls incoming bidirectional request streams,
/// unidirectional peer streams (only when unidirectional events arrive), and
/// active request futures concurrently within a single task without per-stream
/// or per-connection `tokio::spawn` overhead.
///
/// # Arguments
///
/// - `ConnectionEnv` - The shared server, compiled pipeline, limits and protocol.
/// - `StreamPeers` - The local and remote addresses of the QUIC connection.
/// - `H3QuicConn` - The established direct `quinn-proto` QUIC connection.
pub(crate) async fn serve_h3_connection(
    env: ConnectionEnv,
    peers: StreamPeers,
    connection: H3QuicConn,
) {
    let mut control_stream: Option<H3QuicSendStream> = match connection.open_uni() {
        Ok(mut send) => {
            if send.write_all(H3_SERVER_CONTROL_SETTINGS).await.is_err() {
                return;
            }
            Some(send)
        }
        Err(_) => return,
    };
    let shared: &ConnectionShared = &env.shared;
    let pipeline: &CompiledPipeline = &shared.pipeline;
    let control_state: H3ControlState = H3ControlState::default();
    let mut uni_driver: Pin<&mut _> = pin!(drive_h3_uni_streams(&connection, &control_state));
    let mut uni_primed: bool = false;
    let mut slot_boxes: [Option<Box<H3ReusableSlot>>; 16] = [const { None }; 16];
    let slot0: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let slot1: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let slot2: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let slot3: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let slot4: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let slot5: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let slot6: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let slot7: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let slot8: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let slot9: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let slot10: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let slot11: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let slot12: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let slot13: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let slot14: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let slot15: Pin<&mut InlineRequestFuture<'_>> = pin!(InlineRequestFuture::idle(pipeline));
    let mut inline_slots: [Pin<&mut InlineRequestFuture<'_>>; 16] = [
        slot0, slot1, slot2, slot3, slot4, slot5, slot6, slot7, slot8, slot9, slot10, slot11,
        slot12, slot13, slot14, slot15,
    ];
    let mut active_mask: u16 = 0;
    let mut extra_reqs: Option<H3SlowTaskQueue<'_>> = None;
    let mut cached_slots: [Option<Box<H3ReusableSlot>>; H3_CONN_CACHED_SLOTS] =
        [const { None }; H3_CONN_CACHED_SLOTS];
    let mut cached_len: usize = 0;
    let mut shared_wire_slab: BytesMut = BytesMut::with_capacity(H3_WIRE_SLAB_CAPACITY);
    let mut standby_wire_slab: BytesMut = BytesMut::with_capacity(H3_WIRE_SLAB_CAPACITY);
    poll_fn(|cx: &mut task::Context<'_>| -> Poll<()> {
        if !uni_primed || connection.take_uni_ready() {
            uni_primed = true;
            if Future::poll(uni_driver.as_mut(), cx).is_ready() {
                return Poll::Ready(());
            }
        }
        loop {
            let pre_existing_active: u16 = active_mask;
            let mut completed_inline: usize = 0;
            let mut pending_mask: u16 = active_mask;
            while pending_mask != 0 {
                let idx: usize = pending_mask.trailing_zeros() as usize;
                pending_mask &= pending_mask - 1;
                let slot: &mut Pin<&mut InlineRequestFuture<'_>> = &mut inline_slots[idx];
                let poll_res: Result<Poll<bool>, Box<dyn Any + Send>> =
                    catch_unwind(AssertUnwindSafe(|| -> Poll<bool> {
                        Future::poll(slot.as_mut(), cx)
                    }));
                match poll_res {
                    Ok(Poll::Ready(_)) => {
                        active_mask &= !(1u16 << idx);
                        let _: Option<()> =
                            slot_boxes[idx]
                                .take()
                                .map(|done_slot: Box<H3ReusableSlot>| {
                                    match finalize_h3_fast_slot_sync(done_slot) {
                                        Ok(clean) => {
                                            store_or_recycle_h3_slot(
                                                &mut cached_slots,
                                                &mut cached_len,
                                                &mut shared_wire_slab,
                                                &mut standby_wire_slab,
                                                clean,
                                            );
                                        }
                                        Err(slow_slot) => {
                                            push_h3_finish_slow_or_panic(
                                                &mut extra_reqs,
                                                shared,
                                                slow_slot,
                                                None,
                                            );
                                        }
                                    }
                                });
                        completed_inline += 1;
                    }
                    Ok(Poll::Pending) => {}
                    Err(payload) => {
                        slot.as_mut().clear_active_state();
                        active_mask &= !(1u16 << idx);
                        let _: Option<()> =
                            slot_boxes[idx]
                                .take()
                                .map(|done_slot: Box<H3ReusableSlot>| {
                                    let panic_data: PanicData = panic_data_from_payload(payload);
                                    push_h3_finish_slow_or_panic(
                                        &mut extra_reqs,
                                        shared,
                                        done_slot,
                                        Some(panic_data),
                                    );
                                });
                        completed_inline += 1;
                    }
                }
            }
            let mut completed_reqs: usize = 0;
            if let Some(queue) = extra_reqs.as_mut() {
                while !queue.is_empty() {
                    match queue.poll_next_unpin(cx) {
                        Poll::Ready(Some(returned)) => {
                            store_or_recycle_h3_slot(
                                &mut cached_slots,
                                &mut cached_len,
                                &mut shared_wire_slab,
                                &mut standby_wire_slab,
                                returned,
                            );
                            completed_reqs += 1;
                        }
                        Poll::Ready(None) | Poll::Pending => break,
                    }
                }
            }
            let mut accepted_bi: usize = 0;
            let mut pushed_extra: bool = false;
            let mut chunks: [Bytes; 3] = [Bytes::new(), Bytes::new(), Bytes::new()];
            loop {
                match connection.poll_accept_bi_and_read_fast(cx, &mut chunks) {
                    Poll::Ready(Ok((stream_id, read_res))) => {
                        let mut req_slot: Box<H3ReusableSlot> =
                            take_h3_slot(&mut cached_slots, &mut cached_len, &mut shared_wire_slab);
                        let mut read_buf: Option<Vec<u8>> = None;
                        let mut read_pos: usize = 0;
                        let fast_step: Poll<H3FastReadResult> = {
                            let H3ReusableSlot {
                                ctx,
                                target,
                                huffman_name,
                                huffman_val,
                                recycled_headers,
                                last_valid_authority,
                                last_authority_raw,
                                huffman_cache,
                                ..
                            } = &mut *req_slot;
                            poll_read_h3_head_fast_step_chunks(
                                read_res,
                                &mut chunks,
                                (&mut read_buf, &mut read_pos),
                                &shared.request_config,
                                (ctx.get_mut_request(), target, recycled_headers),
                                (huffman_name, huffman_val),
                                (last_valid_authority, last_authority_raw, huffman_cache),
                            )
                        };
                        match fast_step {
                            Poll::Ready(Ok(Some(Some((meta, true)))))
                                if meta.declared_content_length.is_none_or(
                                    |declared: usize| {
                                        req_slot.ctx.get_request().get_body().len() == declared
                                    },
                                ) && active_mask != u16::MAX =>
                            {
                                dispatch_h3_direct_slot(
                                    (shared, peers, &connection),
                                    (stream_id, meta.is_head),
                                    req_slot,
                                    (&mut slot_boxes, &mut inline_slots, &mut active_mask),
                                    (
                                        &mut cached_slots,
                                        &mut cached_len,
                                        &mut shared_wire_slab,
                                        &mut standby_wire_slab,
                                        &mut extra_reqs,
                                    ),
                                    cx,
                                );
                            }
                            Poll::Ready(Ok(Some(None))) => {
                                req_slot.target.clear();
                                let _: Option<String> = reset_pooled_context(&mut req_slot.ctx);
                                store_or_recycle_h3_slot(
                                    &mut cached_slots,
                                    &mut cached_len,
                                    &mut shared_wire_slab,
                                    &mut standby_wire_slab,
                                    req_slot,
                                );
                            }
                            other => {
                                let prefetched: Option<
                                    Result<Option<(H3DecodedRequestMeta, bool)>, RequestError>,
                                > = match other {
                                    Poll::Ready(Ok(Some(done))) => Some(Ok(done)),
                                    Poll::Ready(Err(error)) => Some(Err(error)),
                                    Poll::Ready(Ok(None)) | Poll::Pending => None,
                                };
                                push_h3_prefetched_task(
                                    &mut extra_reqs,
                                    (shared, peers, &connection),
                                    stream_id,
                                    prefetched,
                                    (read_buf, read_pos),
                                    req_slot,
                                );
                                pushed_extra = true;
                            }
                        }
                        accepted_bi += 1;
                    }
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Pending => break,
                }
            }
            let need_loop: bool = completed_reqs > 0
                || completed_inline > 0
                || pushed_extra
                || (accepted_bi > 0 && pre_existing_active != 0);
            if !need_loop {
                let busy: bool = active_mask != 0
                    || extra_reqs
                        .as_ref()
                        .is_some_and(|queue: &H3SlowTaskQueue<'_>| !queue.is_empty());
                connection.set_driver_busy(busy);
                return Poll::Pending;
            }
        }
    })
    .await;
    for slot in cached_slots[..cached_len]
        .iter_mut()
        .filter_map(Option::take)
    {
        recycle_h3_slot(slot);
    }
    let _: Option<H3QuicSendStream> = control_stream.take();
}

/// Validates an HTTP/3 `SETTINGS` frame payload per RFC 9114 §7.2.4.
///
/// # Arguments
///
/// - `&[u8]` - The `SETTINGS` frame payload bytes.
///
/// # Returns
///
/// - `Result<(), u32>` - `Ok(())` when valid, or the RFC 9114 HTTP/3 error code to close with.
pub(super) fn validate_h3_settings_payload(payload: &[u8]) -> Result<(), u32> {
    let mut pos: usize = 0;
    let mut seen: [u64; 16] = [0; 16];
    let mut seen_len: usize = 0;
    let mut overflow: Option<HashSet<u64>> = None;
    while pos < payload.len() {
        let Some((id, id_len)) = decode_varint(&payload[pos..]) else {
            return Err(H3_FRAME_ERROR);
        };
        pos += id_len;
        let Some((_, val_len)) = decode_varint(&payload[pos..]) else {
            return Err(H3_FRAME_ERROR);
        };
        pos += val_len;
        if (0x02..=0x05).contains(&id) {
            return Err(H3_SETTINGS_ERROR);
        }
        if seen[..seen_len].contains(&id) {
            return Err(H3_SETTINGS_ERROR);
        }
        if seen_len < seen.len() {
            seen[seen_len] = id;
            seen_len += 1;
        } else {
            let set: &mut HashSet<u64> = overflow.get_or_insert_with(HashSet::new);
            if !set.insert(id) {
                return Err(H3_SETTINGS_ERROR);
            }
        }
    }
    Ok(())
}

/// Compacts consumed leading bytes from an HTTP/3 read buffer so `buf` stays bounded.
///
/// # Arguments
///
/// - `&mut Vec<u8>` - The pooled HTTP/3 read buffer.
/// - `&mut usize` - Read cursor inside `buf`.
#[inline(always)]
pub(super) fn compact_h3_buffer(buf: &mut Vec<u8>, pos: &mut usize) {
    if *pos == 0 {
        return;
    }
    if *pos >= buf.len() {
        buf.clear();
        *pos = 0;
    } else if *pos >= H3_READ_CHUNK_SIZE {
        buf.drain(..*pos);
        *pos = 0;
    }
}

/// Validates and drains the peer's HTTP/3 unidirectional control stream per RFC 9114 §6.2.1.
///
/// # Arguments
///
/// - `&H3QuicConn` - The owning QUIC connection closed on any control-stream violation.
/// - `&mut H3QuicRecvStream` - The peer's control stream after its stream-type varint.
async fn drive_h3_control_stream(connection: &H3QuicConn, recv: &mut H3QuicRecvStream) {
    let mut buf: Vec<u8> = take_h3_buffer();
    let mut pos: usize = 0;
    let mut settings_seen: bool = false;
    let mut skipped_total: usize = 0;
    loop {
        compact_h3_buffer(&mut buf, &mut pos);
        let header: Option<(u64, usize)> =
            match read_h3_frame_header(recv, &mut buf, &mut pos).await {
                Ok(Some(pair)) => Some(pair),
                Ok(None) => None,
                Err(_) => {
                    return_h3_buffer(buf);
                    connection.close(
                        VarInt::from_u32(H3_FRAME_ERROR),
                        H3_REASON_MALFORMED_CONTROL,
                    );
                    return;
                }
            };
        let Some((frame_type, payload_len)) = header else {
            return_h3_buffer(buf);
            connection.close(
                VarInt::from_u32(H3_CLOSED_CRITICAL_STREAM),
                H3_REASON_CONTROL_CLOSED,
            );
            return;
        };
        if !settings_seen {
            if frame_type != H3_FRAME_SETTINGS {
                return_h3_buffer(buf);
                connection.close(
                    VarInt::from_u32(H3_MISSING_SETTINGS),
                    H3_REASON_MISSING_SETTINGS,
                );
                return;
            }
            if payload_len > H3_MAX_SETTINGS_FRAME_LEN {
                return_h3_buffer(buf);
                connection.close(
                    VarInt::from_u32(H3_FRAME_ERROR),
                    H3_REASON_SETTINGS_TOO_LARGE,
                );
                return;
            }
            match ensure_h3_bytes(recv, &mut buf, pos, payload_len).await {
                Ok(true) => {}
                Ok(false) => {
                    return_h3_buffer(buf);
                    connection.close(
                        VarInt::from_u32(H3_CLOSED_CRITICAL_STREAM),
                        H3_REASON_SETTINGS_TRUNCATED,
                    );
                    return;
                }
                Err(_) => {
                    return_h3_buffer(buf);
                    connection.close(VarInt::from_u32(H3_FRAME_ERROR), H3_REASON_CONTROL_READ);
                    return;
                }
            }
            let end: usize = pos + payload_len;
            if let Err(code) = validate_h3_settings_payload(&buf[pos..end]) {
                return_h3_buffer(buf);
                connection.close(VarInt::from_u32(code), H3_REASON_INVALID_SETTINGS);
                return;
            }
            pos = end;
            settings_seen = true;
            continue;
        }
        match frame_type {
            H3_FRAME_SETTINGS | H3_FRAME_DATA | H3_FRAME_HEADERS | H3_FRAME_PUSH_PROMISE => {
                return_h3_buffer(buf);
                connection.close(
                    VarInt::from_u32(H3_FRAME_UNEXPECTED),
                    H3_REASON_UNEXPECTED_CONTROL,
                );
                return;
            }
            other if is_reserved_h2_frame(other) => {
                return_h3_buffer(buf);
                connection.close(
                    VarInt::from_u32(H3_FRAME_UNEXPECTED),
                    H3_REASON_RESERVED_FRAME,
                );
                return;
            }
            _ => {
                if skip_h3_payload(recv, &mut buf, &mut pos, payload_len, &mut skipped_total)
                    .await
                    .is_err()
                {
                    return_h3_buffer(buf);
                    connection.close(
                        VarInt::from_u32(H3_CLOSED_CRITICAL_STREAM),
                        H3_REASON_CONTROL_TRUNCATED,
                    );
                    return;
                }
            }
        }
    }
}

/// Identifies and enforces RFC 9114 §6.2 rules on an incoming unidirectional peer stream.
///
/// # Arguments
///
/// - `&H3QuicConn` - The owning QUIC connection for closing on fatal stream errors.
/// - `H3QuicRecvStream` - The incoming unidirectional stream.
/// - `&H3ControlState` - Atomic flags recording peer critical streams immediately.
pub(super) async fn handle_h3_uni_stream(
    connection: &H3QuicConn,
    mut recv: H3QuicRecvStream,
    state: &H3ControlState,
) {
    let mut header_buf: [u8; 8] = [0; 8];
    if recv.read_exact(&mut header_buf[..1]).await.is_err() {
        return;
    }
    let need: usize = 1usize << (header_buf[0] >> 6);
    if need > 1 && recv.read_exact(&mut header_buf[1..need]).await.is_err() {
        return;
    }
    let (stream_type, _): (u64, usize) = decode_varint(&header_buf[..need]).unwrap_or((0, need));
    match stream_type {
        H3_STREAM_CONTROL => {
            if state
                .control_seen
                .swap(true, sync::atomic::Ordering::AcqRel)
            {
                connection.close(
                    VarInt::from_u32(H3_STREAM_CREATION_ERROR),
                    H3_REASON_DUPLICATE_CONTROL,
                );
                return;
            }
            drive_h3_control_stream(connection, &mut recv).await;
        }
        H3_STREAM_QPACK_ENCODER => {
            if state
                .qpack_enc_seen
                .swap(true, sync::atomic::Ordering::AcqRel)
            {
                connection.close(
                    VarInt::from_u32(H3_STREAM_CREATION_ERROR),
                    H3_REASON_DUPLICATE_ENCODER,
                );
                return;
            }
            let mut buf: [u8; 64] = [0; 64];
            loop {
                match recv.read(&mut buf).await {
                    Ok(None) => {
                        connection.close(
                            VarInt::from_u32(H3_CLOSED_CRITICAL_STREAM),
                            H3_REASON_ENCODER_CLOSED,
                        );
                        return;
                    }
                    Ok(Some(n)) => {
                        if buf[..n].iter().any(|b: &u8| *b != QPACK_SET_CAPACITY_ZERO) {
                            connection.close(
                                VarInt::from_u32(H3_QPACK_ENCODER_STREAM_ERROR),
                                H3_REASON_QPACK_DYNAMIC_UNSUPPORTED,
                            );
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
        }
        H3_STREAM_QPACK_DECODER => {
            if state
                .qpack_dec_seen
                .swap(true, sync::atomic::Ordering::AcqRel)
            {
                connection.close(
                    VarInt::from_u32(H3_STREAM_CREATION_ERROR),
                    H3_REASON_DUPLICATE_DECODER,
                );
                return;
            }
            let mut buf: [u8; 64] = [0; 64];
            let mut in_cancel_continuation: bool = false;
            let mut cancel_cont_bytes: u8 = 0;
            loop {
                match recv.read(&mut buf).await {
                    Ok(None) => {
                        connection.close(
                            VarInt::from_u32(H3_CLOSED_CRITICAL_STREAM),
                            H3_REASON_DECODER_CLOSED,
                        );
                        return;
                    }
                    Ok(Some(n)) => {
                        for &byte in &buf[..n] {
                            if in_cancel_continuation {
                                cancel_cont_bytes += 1;
                                if cancel_cont_bytes > H3_MAX_QPACK_INT_CONTINUATIONS {
                                    connection.close(
                                        VarInt::from_u32(H3_QPACK_DECODER_STREAM_ERROR),
                                        H3_REASON_QPACK_DECODER_INVALID,
                                    );
                                    return;
                                }
                                if (byte & 0x80) == 0 {
                                    in_cancel_continuation = false;
                                    cancel_cont_bytes = 0;
                                }
                            } else if (byte & 0xc0) == 0x40 {
                                if (byte & 0x3f) == 0x3f {
                                    in_cancel_continuation = true;
                                    cancel_cont_bytes = 0;
                                }
                            } else {
                                connection.close(
                                    VarInt::from_u32(H3_QPACK_DECODER_STREAM_ERROR),
                                    H3_REASON_QPACK_DECODER_INVALID,
                                );
                                return;
                            }
                        }
                    }
                    Err(_) => return,
                }
            }
        }
        H3_STREAM_PUSH => {
            connection.close(
                VarInt::from_u32(H3_STREAM_CREATION_ERROR),
                H3_REASON_CLIENT_PUSH,
            );
        }
        _ => {
            recv.stop(VarInt::from_u32(H3_NO_ERROR));
        }
    }
}

/// Ensures at least `needed` unread bytes are buffered in `buf[pos..]`, returning `false` on EOF.
///
/// # Arguments
///
/// - `&mut H3QuicRecvStream` - The QUIC receive stream.
/// - `&mut Vec<u8>` - The pooled read buffer.
/// - `usize` - Current unread cursor inside `buf`.
/// - `usize` - Minimum unread bytes required.
///
/// # Returns
///
/// - `Result<bool, RequestError>` - `Ok(true)` when `needed` bytes are available, `Ok(false)` on clean EOF.
#[inline(always)]
async fn ensure_h3_bytes(
    recv: &mut H3QuicRecvStream,
    buf: &mut Vec<u8>,
    pos: usize,
    needed: usize,
) -> Result<bool, RequestError> {
    while buf.len() - pos < needed {
        let grow: usize = H3_READ_CHUNK_SIZE.max(needed - (buf.len() - pos));
        let chunk_res: Result<Option<Chunk>, io::Error> = recv.read_chunk(grow).await;
        match chunk_res {
            Ok(Some(chunk)) => {
                buf.extend_from_slice(&chunk.bytes);
            }
            Ok(None) => {
                return Ok(false);
            }
            Err(error) => {
                return Err(RequestError::Request(error.to_string()));
            }
        }
    }
    Ok(true)
}

/// Reads one required QUIC variable-length integer from `buf` / `recv`.
///
/// # Arguments
///
/// - `&mut H3QuicRecvStream` - The QUIC receive stream.
/// - `&mut Vec<u8>` - The pooled read buffer.
/// - `&mut usize` - Read cursor inside `buf`, advanced past the decoded integer.
///
/// # Returns
///
/// - `Result<u64, RequestError>` - The decoded varint, or bad request on premature EOF.
async fn read_h3_varint_required(
    recv: &mut H3QuicRecvStream,
    buf: &mut Vec<u8>,
    pos: &mut usize,
) -> Result<u64, RequestError> {
    if !ensure_h3_bytes(recv, buf, *pos, 1).await? {
        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
    }
    let need: usize = 1usize << (buf[*pos] >> 6);
    if !ensure_h3_bytes(recv, buf, *pos, need).await? {
        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
    }
    let (val, consumed): (u64, usize) = decode_varint(&buf[*pos..]).unwrap_or((0, need));
    *pos += consumed;
    Ok(val)
}

/// Reads the next HTTP/3 frame header `(frame_type, payload_len)` from `buf` / `recv`.
///
/// # Arguments
///
/// - `&mut H3QuicRecvStream` - The QUIC receive stream.
/// - `&mut Vec<u8>` - The pooled read buffer.
/// - `&mut usize` - Read cursor inside `buf`, advanced past the frame header.
///
/// # Returns
///
/// - `Result<Option<(u64, usize)>, RequestError>` - `None` on clean stream EOF before a frame.
pub(super) async fn read_h3_frame_header(
    recv: &mut H3QuicRecvStream,
    buf: &mut Vec<u8>,
    pos: &mut usize,
) -> Result<Option<(u64, usize)>, RequestError> {
    if !ensure_h3_bytes(recv, buf, *pos, 1).await? {
        return Ok(None);
    }
    let frame_type: u64 = read_h3_varint_required(recv, buf, pos).await?;
    let payload_len_u64: u64 = read_h3_varint_required(recv, buf, pos).await?;
    let payload_len: usize = usize::try_from(payload_len_u64).unwrap_or(usize::MAX);
    Ok(Some((frame_type, payload_len)))
}

/// Skips `remaining` payload bytes belonging to an ignored GREASE or trailer frame.
///
/// # Arguments
///
/// - `&mut H3QuicRecvStream` - The QUIC receive stream.
/// - `&mut Vec<u8>` - The pooled read buffer.
/// - `&mut usize` - Read cursor inside `buf`.
/// - `usize` - Number of bytes to discard.
/// - `&mut usize` - Running total of skipped bytes on this stream.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` once discarded, or bad request if the skip budget is exceeded.
pub(super) async fn skip_h3_payload(
    recv: &mut H3QuicRecvStream,
    buf: &mut Vec<u8>,
    pos: &mut usize,
    mut remaining: usize,
    skipped_total: &mut usize,
) -> Result<(), RequestError> {
    let next_total: usize =
        skipped_total.saturating_add(remaining.max(H3_SKIP_FRAME_OVERHEAD_BYTES));
    if next_total > H3_MAX_SKIP_PAYLOAD_BYTES {
        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
    }
    *skipped_total = next_total;
    while remaining > 0 {
        let avail: usize = buf.len() - *pos;
        if avail > 0 {
            let take: usize = avail.min(remaining);
            *pos += take;
            remaining -= take;
            continue;
        }
        buf.clear();
        *pos = 0;
        if !ensure_h3_bytes(recv, buf, 0, 1).await? {
            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
        }
    }
    Ok(())
}

/// Reads and decodes the initial HTTP/3 `HEADERS` frame directly into `request` and `target`.
///
/// # Arguments
///
/// - `&H3QuicConn` - The owning QUIC connection closed on connection-level frame violations.
/// - `&mut H3QuicRecvStream` - The QUIC receive stream.
/// - `&mut Vec<u8>` - The pooled read buffer.
/// - `&mut usize` - Read cursor inside `buf`.
/// - `&RequestConfig` - Security limits.
/// - `&mut Request` - The destination framework request.
/// - `&mut String` - The destination target buffer.
///
/// # Returns
///
/// - `Result<Option<H3DecodedRequestMeta>, RequestError>` - `None` if peer closed before sending headers.
#[cfg(test)]
pub(super) async fn read_h3_request_headers(
    connection: &H3QuicConn,
    recv: &mut H3QuicRecvStream,
    buf: &mut Vec<u8>,
    pos: &mut usize,
    config: &RequestConfig,
    request: &mut Request,
    target: &mut String,
) -> Result<Option<H3DecodedRequestMeta>, RequestError> {
    let mut huffman_name: Vec<u8> = Vec::new();
    let mut huffman_val: Vec<u8> = Vec::new();
    let mut local_pool: Vec<(String, VecDeque<String>)> = Vec::new();
    let mut last_valid_authority: String = String::new();
    read_h3_request_headers_with_scratch(
        connection,
        recv,
        (buf, pos),
        config,
        (request, target, &mut local_pool),
        (&mut huffman_name, &mut huffman_val),
        &mut last_valid_authority,
    )
    .await
}

/// Reads and decodes the initial HTTP/3 `HEADERS` frame using caller-owned Huffman scratch buffers.
///
/// # Arguments
///
/// - `&H3QuicConn` - The owning QUIC connection closed on connection-level frame violations.
/// - `&mut H3QuicRecvStream` - The QUIC receive stream.
/// - `(&mut Vec<u8>, &mut usize)` - The pooled read buffer and read cursor inside it.
/// - `&RequestConfig` - Security limits.
/// - `H3DecodeDest<'_>` - The destination framework request, target buffer, and local header pool.
/// - `(&mut Vec<u8>, &mut Vec<u8>)` - Reusable QPACK Huffman name and value scratch buffers.
/// - `&mut String` - Connection-local cached last validated `:authority` value.
///
/// # Returns
///
/// - `Result<Option<H3DecodedRequestMeta>, RequestError>` - `None` if peer closed before sending headers.
pub(super) async fn read_h3_request_headers_with_scratch(
    connection: &H3QuicConn,
    recv: &mut H3QuicRecvStream,
    buf_cursor: (&mut Vec<u8>, &mut usize),
    config: &RequestConfig,
    dest: H3DecodeDest<'_>,
    huffman_scratch: (&mut Vec<u8>, &mut Vec<u8>),
    last_valid_authority: &mut String,
) -> Result<Option<H3DecodedRequestMeta>, RequestError> {
    let (buf, pos): (&mut Vec<u8>, &mut usize) = buf_cursor;
    let (request, target, local_pool): (
        &mut Request,
        &mut String,
        &mut Vec<(String, VecDeque<String>)>,
    ) = dest;
    let (huffman_name, huffman_val): (&mut Vec<u8>, &mut Vec<u8>) = huffman_scratch;
    let mut skipped_total: usize = 0;
    loop {
        compact_h3_buffer(buf, pos);
        let Some((frame_type, payload_len)) = read_h3_frame_header(recv, buf, pos).await? else {
            return Ok(None);
        };
        if frame_type != H3_FRAME_HEADERS {
            let forbidden: bool =
                frame_type == H3_FRAME_DATA || H3_FORBIDDEN_REQUEST_FRAMES.contains(&frame_type);
            if forbidden || is_reserved_h2_frame(frame_type) {
                let reason: &[u8] = if is_reserved_h2_frame(frame_type) {
                    H3_REASON_RESERVED_FRAME
                } else {
                    H3_REASON_UNEXPECTED_REQUEST_FRAME
                };
                connection.close(VarInt::from_u32(H3_FRAME_UNEXPECTED), reason);
                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
            }
            skip_h3_payload(recv, buf, pos, payload_len, &mut skipped_total).await?;
            continue;
        }
        if payload_len > H3_MAX_HEADERS_FRAME_LEN {
            return Err(RequestError::HeaderValueTooLong(
                HttpStatus::RequestHeaderFieldsTooLarge,
            ));
        }
        if !ensure_h3_bytes(recv, buf, *pos, payload_len).await? {
            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
        }
        let payload_end: usize = *pos + payload_len;
        let meta: H3DecodedRequestMeta = decode_qpack_request_cached(
            &buf[*pos..payload_end],
            config,
            (request, target, local_pool),
            (huffman_name, huffman_val),
            last_valid_authority,
        )?;
        *pos = payload_end;
        return Ok(Some(meta));
    }
}

/// Collects HTTP/3 `DATA` frames into `body` while enforcing size limits.
///
/// # Arguments
///
/// - `&H3QuicConn` - The owning QUIC connection closed on connection-level frame violations.
/// - `&mut H3QuicRecvStream` - The receive stream carrying `DATA` frames.
/// - `&mut Vec<u8>` - The pooled read buffer containing any bytes already read after `HEADERS`.
/// - `&mut usize` - Read cursor inside `buf`.
/// - `usize` - Maximum permitted body length.
/// - `Option<usize>` - Declared `content-length`, if present.
/// - `&mut Vec<u8>` - Destination request body buffer.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` when the request stream ends cleanly.
pub(super) async fn collect_h3_data_frames(
    connection: &H3QuicConn,
    recv: &mut H3QuicRecvStream,
    buf: &mut Vec<u8>,
    pos: &mut usize,
    max_body_size: usize,
    declared: Option<usize>,
    body: &mut Vec<u8>,
) -> Result<(), RequestError> {
    let mut trailers_seen: bool = false;
    let mut skipped_total: usize = 0;
    loop {
        compact_h3_buffer(buf, pos);
        let Some((frame_type, payload_len)) = read_h3_frame_header(recv, buf, pos).await? else {
            return Ok(());
        };
        match frame_type {
            H3_FRAME_DATA => {
                if trailers_seen {
                    connection.close(
                        VarInt::from_u32(H3_FRAME_UNEXPECTED),
                        H3_REASON_FRAME_AFTER_TRAILERS,
                    );
                    return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                }
                if let Some(expected) = declared
                    && payload_len > expected.saturating_sub(body.len())
                {
                    recv.stop(VarInt::from_u32(H3_NO_ERROR));
                    return Err(RequestError::Request(CONTENT_LENGTH_MISMATCH.to_owned()));
                }
                if max_body_size != DEFAULT_LOW_SECURITY_MAX_BODY_SIZE
                    && payload_len > max_body_size.saturating_sub(body.len())
                {
                    recv.stop(VarInt::from_u32(H3_NO_ERROR));
                    return Err(RequestError::ContentLengthTooLarge(
                        HttpStatus::PayloadTooLarge,
                    ));
                }
                let mut remaining: usize = payload_len;
                while remaining > 0 {
                    let avail: usize = buf.len() - *pos;
                    if avail > 0 {
                        let take: usize = avail.min(remaining);
                        body.extend_from_slice(&buf[*pos..*pos + take]);
                        *pos += take;
                        remaining -= take;
                        continue;
                    }
                    let chunk_len: usize = remaining.min(MAX_POOLED_BUFFER_CAPACITY);
                    let chunk_res: Result<Option<Chunk>, io::Error> =
                        recv.read_chunk(chunk_len).await;
                    match chunk_res {
                        Ok(Some(chunk)) => {
                            body.extend_from_slice(&chunk.bytes);
                            remaining -= chunk.bytes.len();
                        }
                        Ok(None) => {
                            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                        }
                        Err(error) => {
                            return Err(RequestError::Request(error.to_string()));
                        }
                    }
                }
            }
            H3_FRAME_HEADERS => {
                if trailers_seen {
                    connection.close(
                        VarInt::from_u32(H3_FRAME_UNEXPECTED),
                        H3_REASON_FRAME_AFTER_TRAILERS,
                    );
                    return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                }
                trailers_seen = true;
                skip_h3_payload(recv, buf, pos, payload_len, &mut skipped_total).await?;
            }
            other if is_grease_id(other) => {
                skip_h3_payload(recv, buf, pos, payload_len, &mut skipped_total).await?;
            }
            H3_FRAME_SETTINGS
            | H3_FRAME_GOAWAY
            | H3_FRAME_CANCEL_PUSH
            | H3_FRAME_PUSH_PROMISE
            | H3_FRAME_MAX_PUSH_ID => {
                connection.close(
                    VarInt::from_u32(H3_FRAME_UNEXPECTED),
                    H3_REASON_UNEXPECTED_REQUEST_FRAME,
                );
                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
            }
            other if is_reserved_h2_frame(other) => {
                connection.close(
                    VarInt::from_u32(H3_FRAME_UNEXPECTED),
                    H3_REASON_RESERVED_FRAME,
                );
                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
            }
            _ => {
                skip_h3_payload(recv, buf, pos, payload_len, &mut skipped_total).await?;
            }
        }
    }
}

/// Attempts to decode an HTTP/3 request head directly from the first QUIC chunk without a scratch buffer.
///
/// # Arguments
///
/// - `&H3QuicConn` - The owning QUIC connection closed on connection-level frame violations.
/// - `&mut H3QuicRecvStream` - The QUIC receive stream.
/// - `&mut Option<Vec<u8>>` - Lazily-allocated pooled buffer populated only when trailing bytes or multi-chunk reads occur.
/// - `&mut usize` - Read cursor inside the optional buffer.
/// - `&RequestConfig` - Security limits.
/// - `&mut Request` - The destination framework request.
/// - `&mut String` - The destination target buffer.
///
/// # Returns
///
/// - `Result<Option<H3DecodedRequestMeta>, RequestError>` - Decoded head metadata, `None` on clean idle EOF, or error.
#[cfg(test)]
pub(super) async fn read_h3_request_headers_fast(
    connection: &H3QuicConn,
    recv: &mut H3QuicRecvStream,
    read_buf: &mut Option<Vec<u8>>,
    read_pos: &mut usize,
    config: &RequestConfig,
    request: &mut Request,
    target: &mut String,
) -> Result<Option<H3DecodedRequestMeta>, RequestError> {
    let mut huffman_name: Vec<u8> = Vec::new();
    let mut huffman_val: Vec<u8> = Vec::new();
    let mut local_pool: Vec<(String, VecDeque<String>)> = Vec::new();
    let mut last_valid_authority: String = String::new();
    Ok(read_h3_request_headers_fast_with_scratch(
        connection,
        recv,
        (read_buf, read_pos),
        config,
        (request, target, &mut local_pool),
        (&mut huffman_name, &mut huffman_val),
        &mut last_valid_authority,
    )
    .await?
    .map(|(meta, _): (H3DecodedRequestMeta, bool)| meta))
}

/// Validates and copies a single complete inline HTTP/3 `DATA` frame across up to two slices directly into `body`.
///
/// # Arguments
///
/// - `&[u8]` - First slice carrying the `DATA` frame header and optional body prefix.
/// - `&[u8]` - Optional second slice carrying remaining `DATA` payload bytes.
/// - `H3DecodedRequestMeta` - Decoded request head metadata.
/// - `usize` - Maximum permitted body length.
/// - `&mut Vec<u8>` - Destination request body buffer.
///
/// # Returns
///
/// - `Option<Result<(), RequestError>>` - `Some(Ok(()))` on inline match, `Some(Err)` on limit violation, or `None` to spill.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn try_parse_h3_inline_data(
    frame_head: &[u8],
    frame_tail: &[u8],
    meta: H3DecodedRequestMeta,
    max_body_size: usize,
    body: &mut Vec<u8>,
) -> Option<Result<(), RequestError>> {
    let (frame_type, type_len): (u64, usize) = decode_varint(frame_head)?;
    if frame_type != H3_FRAME_DATA {
        return None;
    }
    let (data_len_u64, len_bytes): (u64, usize) = decode_varint(&frame_head[type_len..])?;
    let data_start: usize = type_len + len_bytes;
    let head_body_len: usize = frame_head.len() - data_start;
    let rem_len: usize = head_body_len + frame_tail.len();
    if data_len_u64 != rem_len as u64 {
        return None;
    }
    if let Some(expected) = meta.declared_content_length
        && rem_len > expected
    {
        return Some(Err(RequestError::Request(
            CONTENT_LENGTH_MISMATCH.to_owned(),
        )));
    }
    if max_body_size != DEFAULT_LOW_SECURITY_MAX_BODY_SIZE && rem_len > max_body_size {
        return Some(Err(RequestError::ContentLengthTooLarge(
            HttpStatus::PayloadTooLarge,
        )));
    }
    if head_body_len > 0 {
        body.extend_from_slice(&frame_head[data_start..]);
    }
    if !frame_tail.is_empty() {
        body.extend_from_slice(frame_tail);
    }
    Some(Ok(()))
}

/// Outlined cold path spilling leftover HTTP/3 tail slices into a pooled buffer for slow-path body reads.
///
/// # Arguments
///
/// - `&mut Option<Vec<u8>>` - Lazy pooled read buffer slot.
/// - `&mut usize` - Read cursor reset to `0`.
/// - `&[u8]` - First trailing slice.
/// - `&[u8]` - Optional second trailing slice.
#[cold]
#[inline(never)]
fn spill_h3_tail_slices(
    read_buf: &mut Option<Vec<u8>>,
    read_pos: &mut usize,
    tail0: &[u8],
    tail1: &[u8],
) {
    let buf: &mut Vec<u8> = read_buf.get_or_insert_with(take_h3_buffer);
    buf.extend_from_slice(tail0);
    if !tail1.is_empty() {
        buf.extend_from_slice(tail1);
    }
    *read_pos = 0;
}

/// Outlined cold path spilling all pre-read QUIC chunks into a pooled buffer when fast head parsing cannot complete.
///
/// # Arguments
///
/// - `&mut Option<Vec<u8>>` - Lazy pooled read buffer slot.
/// - `&mut usize` - Read cursor reset to `0`.
/// - `&[Bytes]` - Pre-read QUIC chunks to concatenate.
#[cold]
#[inline(never)]
fn spill_h3_all_chunks(read_buf: &mut Option<Vec<u8>>, read_pos: &mut usize, chunks: &[Bytes]) {
    let buf: &mut Vec<u8> = read_buf.get_or_insert_with(take_h3_buffer);
    for chunk in chunks {
        buf.extend_from_slice(chunk.as_ref());
    }
    *read_pos = 0;
}

/// Decodes an HTTP/3 request head (and optional inline `DATA` frame) from pre-read QUIC chunks.
///
/// # Arguments
///
/// - `&[Bytes]` - Pre-read QUIC chunk slices belonging to the request stream.
/// - `bool` - Whether the peer closed the receive stream with `FIN` on this read.
/// - `(&mut Option<Vec<u8>>, &mut usize)` - Lazily-allocated pooled buffer and its read cursor.
/// - `&RequestConfig` - Request size and header limits.
/// - `H3DecodeDest<'_>` - Destination request, target scratch string, and header recycle pool.
/// - `(&mut Vec<u8>, &mut Vec<u8>)` - Reusable QPACK Huffman name and value scratch buffers.
/// - `(&mut String, &mut StackBuf<u8, 64>, &mut H3HuffmanCache)` - Connection-local cached last validated `:authority` string, raw QPACK wire bytes, and Huffman decode cache.
///
/// # Returns
///
/// - `Poll<H3FastReadResult>` - Fast-path decode result or `Ok(None)` to continue with slow reader.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(super) fn decode_h3_head_from_chunks(
    chunks: &[Bytes],
    fin_seen: bool,
    read_state: (&mut Option<Vec<u8>>, &mut usize),
    config: &RequestConfig,
    dest: H3DecodeDest<'_>,
    huffman_scratch: (&mut Vec<u8>, &mut Vec<u8>),
    auth_cache: (&mut String, &mut StackBuf<u8, 64>, &mut H3HuffmanCache),
) -> Poll<H3FastReadResult> {
    let (read_buf, read_pos): (&mut Option<Vec<u8>>, &mut usize) = read_state;
    let (request, target, local_pool): (
        &mut Request,
        &mut String,
        &mut Vec<(String, VecDeque<String>)>,
    ) = dest;
    let (huffman_name, huffman_val): (&mut Vec<u8>, &mut Vec<u8>) = huffman_scratch;
    let (last_valid_authority, last_authority_raw, huffman_cache): (
        &mut String,
        &mut StackBuf<u8, 64>,
        &mut H3HuffmanCache,
    ) = auth_cache;
    let max_body_size: usize = config.get_max_body_size();
    let chunk_count: usize = chunks.len();
    if chunk_count == 0 {
        return Poll::Ready(Ok(Some(None)));
    }
    let first_bytes: &[u8] = chunks[0].as_ref();
    if let Some((frame_type, type_len)) = decode_varint(first_bytes)
        && frame_type == H3_FRAME_HEADERS
        && let Some((payload_len_u64, len_bytes)) = decode_varint(&first_bytes[type_len..])
    {
        let payload_len: usize = usize::try_from(payload_len_u64).unwrap_or(usize::MAX);
        if payload_len > H3_MAX_HEADERS_FRAME_LEN {
            return Poll::Ready(Err(RequestError::HeaderValueTooLong(
                HttpStatus::RequestHeaderFieldsTooLarge,
            )));
        }
        let header_start: usize = type_len + len_bytes;
        let frame_end: usize = header_start + payload_len;
        let head_in_first: bool = frame_end <= first_bytes.len();
        let exact_first: bool = frame_end == first_bytes.len();
        let fast_shape: bool = head_in_first
            && (chunk_count == 1 || chunk_count == 2 || (chunk_count == 3 && exact_first));
        if fast_shape {
            let meta: H3DecodedRequestMeta = match decode_qpack_request_cached_full(
                &first_bytes[header_start..frame_end],
                config,
                (request, target, local_pool),
                (huffman_name, huffman_val),
                last_valid_authority,
                last_authority_raw,
                huffman_cache,
            ) {
                Ok(meta) => meta,
                Err(error) => return Poll::Ready(Err(error)),
            };
            let body: &mut Vec<u8> = request.get_mut_body();
            body.clear();
            let (tail0, tail1): (&[u8], &[u8]) = if chunk_count == 1 {
                (&first_bytes[frame_end..], &[])
            } else if exact_first {
                let second: &[u8] = chunks[1].as_ref();
                let third: &[u8] = if chunk_count == 3 {
                    chunks[2].as_ref()
                } else {
                    &[]
                };
                (second, third)
            } else {
                (&first_bytes[frame_end..], chunks[1].as_ref())
            };
            if tail0.len() + tail1.len() == 0 {
                return Poll::Ready(Ok(Some(Some((meta, fin_seen)))));
            }
            if fin_seen
                && !meta.expect_continue
                && let Some(data_res) =
                    try_parse_h3_inline_data(tail0, tail1, meta, max_body_size, body)
            {
                return Poll::Ready(data_res.map(|()| Some(Some((meta, true)))));
            }
            spill_h3_tail_slices(read_buf, read_pos, tail0, tail1);
            return Poll::Ready(Ok(Some(Some((meta, false)))));
        }
    }
    spill_h3_all_chunks(read_buf, read_pos, chunks);
    Poll::Ready(Ok(None))
}

/// Processes one pre-read QUIC chunk batch into an HTTP/3 request head (and optional inline `DATA`
/// frame) and resets consumed chunk slots in place.
///
/// # Arguments
///
/// - `Poll<Result<(usize, bool), io::Error>>` - Result returned by `poll_read_chunks_with_fin`.
/// - `&mut [Bytes; 3]` - Chunk array populated by `poll_read_chunks_with_fin` and cleared on return.
/// - `(&mut Option<Vec<u8>>, &mut usize)` - Lazily-allocated pooled buffer and its read cursor.
/// - `&RequestConfig` - Request size and header limits.
/// - `H3DecodeDest<'_>` - Destination request, target scratch string, and header recycle pool.
/// - `(&mut Vec<u8>, &mut Vec<u8>)` - Reusable QPACK Huffman name and value scratch buffers.
/// - `(&mut String, &mut StackBuf<u8, 64>, &mut H3HuffmanCache)` - Connection-local cached last validated `:authority` string, raw QPACK wire bytes, and Huffman decode cache.
///
/// # Returns
///
/// - `Poll<H3FastReadResult>` - Fast-path decode result, `Ok(None)` to continue with slow reader, or `Pending`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn poll_read_h3_head_fast_step_chunks(
    chunks_res: Poll<Result<(usize, bool), io::Error>>,
    chunks: &mut [Bytes; 3],
    read_state: (&mut Option<Vec<u8>>, &mut usize),
    config: &RequestConfig,
    dest: H3DecodeDest<'_>,
    huffman_scratch: (&mut Vec<u8>, &mut Vec<u8>),
    auth_cache: (&mut String, &mut StackBuf<u8, 64>, &mut H3HuffmanCache),
) -> Poll<H3FastReadResult> {
    let (chunk_count, fin_seen): (usize, bool) = match chunks_res {
        Poll::Ready(Ok(pair)) => pair,
        Poll::Ready(Err(error)) => {
            return Poll::Ready(Err(RequestError::Request(error.to_string())));
        }
        Poll::Pending => return Poll::Pending,
    };
    let res: Poll<H3FastReadResult> = decode_h3_head_from_chunks(
        &chunks[..chunk_count],
        fin_seen,
        read_state,
        config,
        dest,
        huffman_scratch,
        auth_cache,
    );
    for chunk_slot in &mut chunks[..chunk_count] {
        *chunk_slot = Bytes::new();
    }
    res
}

/// Attempts to decode an HTTP/3 request head (and optional single inline `DATA` frame) directly
/// from a stack read buffer without `Bytes` allocation, buffer pooling, or a second FIN poll.
///
/// # Arguments
///
/// - `&H3QuicConn` - The owning QUIC connection closed on connection-level frame violations.
/// - `&mut H3QuicRecvStream` - The QUIC receive stream.
/// - `(&mut Option<Vec<u8>>, &mut usize)` - Lazily-allocated pooled buffer and its read cursor.
/// - `&RequestConfig` - Security limits.
/// - `H3DecodeDest<'_>` - The destination framework request, target buffer, and local header pool.
/// - `(&mut Vec<u8>, &mut Vec<u8>)` - Reusable QPACK Huffman name and value scratch buffers.
/// - `&mut String` - Connection-local cached last validated `:authority` value.
///
/// # Returns
///
/// - `Result<Option<(H3DecodedRequestMeta, bool)>, RequestError>` - `(meta, stream_finished)` on decode, `None` on clean idle EOF, or error.
#[cfg(test)]
pub(super) async fn read_h3_request_headers_fast_with_scratch(
    connection: &H3QuicConn,
    recv: &mut H3QuicRecvStream,
    read_state: (&mut Option<Vec<u8>>, &mut usize),
    config: &RequestConfig,
    dest: H3DecodeDest<'_>,
    huffman_scratch: (&mut Vec<u8>, &mut Vec<u8>),
    last_valid_authority: &mut String,
) -> Result<Option<(H3DecodedRequestMeta, bool)>, RequestError> {
    let (read_buf, read_pos): (&mut Option<Vec<u8>>, &mut usize) = read_state;
    let (request, target, local_pool): (
        &mut Request,
        &mut String,
        &mut Vec<(String, VecDeque<String>)>,
    ) = dest;
    let (huffman_name, huffman_val): (&mut Vec<u8>, &mut Vec<u8>) = huffman_scratch;
    let mut last_authority_raw: StackBuf<u8, 64> = StackBuf::new();
    let mut huffman_cache: H3HuffmanCache = new_h3_huffman_cache();
    let fast_outcome: Option<Option<(H3DecodedRequestMeta, bool)>> =
        poll_fn(|cx: &mut task::Context<'_>| -> Poll<H3FastReadResult> {
            let mut chunks: [Bytes; 3] = [Bytes::new(), Bytes::new(), Bytes::new()];
            let res: Poll<Result<(usize, bool), io::Error>> =
                recv.poll_read_chunks_with_fin(cx, &mut chunks);
            poll_read_h3_head_fast_step_chunks(
                res,
                &mut chunks,
                (read_buf, read_pos),
                config,
                (request, target, local_pool),
                (huffman_name, huffman_val),
                (
                    last_valid_authority,
                    &mut last_authority_raw,
                    &mut huffman_cache,
                ),
            )
        })
        .await?;
    if let Some(done) = fast_outcome {
        return Ok(done);
    }
    Ok(Box::pin(read_h3_request_headers_with_scratch(
        connection,
        recv,
        (read_buf.get_or_insert_with(take_h3_buffer), read_pos),
        config,
        (request, target, local_pool),
        (huffman_name, huffman_val),
        last_valid_authority,
    ))
    .await?
    .map(|meta: H3DecodedRequestMeta| (meta, false)))
}

/// Test helper running one HTTP/3 request task with a freshly taken reusable slot.
///
/// # Arguments
///
/// - `&ConnectionShared` - Shared server state, compiled pipeline and request limits.
/// - `StreamPeers` - Local and remote addresses of the QUIC connection.
/// - `&H3QuicConn` - The owning QUIC connection closed on connection-level frame violations.
/// - `H3QuicSendStream` - The QUIC send stream for the response.
/// - `H3QuicRecvStream` - The QUIC receive stream for the request.
#[cfg(test)]
pub(crate) async fn h3_request_task(
    shared: &ConnectionShared,
    peers: StreamPeers,
    connection: &H3QuicConn,
    mut send_stream: H3QuicSendStream,
    mut recv_stream: H3QuicRecvStream,
) {
    let stream_id: StreamId = send_stream.id;
    send_stream.finished = true;
    recv_stream.finished = true;
    let mut cache: [Option<Box<H3ReusableSlot>>; H3_CONN_CACHED_SLOTS] =
        [const { None }; H3_CONN_CACHED_SLOTS];
    let mut cache_len: usize = 0;
    let mut shared_slab: BytesMut = BytesMut::new();
    let slot: Box<H3ReusableSlot> = take_h3_slot(&mut cache, &mut cache_len, &mut shared_slab);
    let returned: Box<H3ReusableSlot> =
        h3_request_task_with_slot(shared, peers, connection, stream_id, slot).await;
    recycle_h3_slot(returned);
}

/// Runs the framework lifecycle directly over one QUIC bidirectional stream speaking HTTP/3.
///
/// Attempts a zero-timer, zero-boxed single-packet head/body decode on the first poll before
/// falling back to the outlined [`read_h3_request_slow`] future for multi-packet or delayed streams.
///
/// # Arguments
///
/// - `&ConnectionShared` - Shared server state, compiled pipeline and request limits.
/// - `StreamPeers` - Local and remote addresses of the QUIC connection.
/// - `&H3QuicConn` - The owning QUIC connection closed on connection-level frame violations.
/// - `StreamId` - Bidirectional request stream identifier.
/// - `Box<H3ReusableSlot>` - Pointer-sized reusable slot owning context, target, stream, and QPACK scratch.
///
/// # Returns
///
/// - `Box<H3ReusableSlot>` - Cleaned slot ready for immediate reuse on the connection.
#[cfg(test)]
pub(crate) async fn h3_request_task_with_slot(
    shared: &ConnectionShared,
    peers: StreamPeers,
    connection: &H3QuicConn,
    stream_id: StreamId,
    mut slot: Box<H3ReusableSlot>,
) -> Box<H3ReusableSlot> {
    let request_config: RequestConfig = shared.request_config;
    let mut read_buf: Option<Vec<u8>> = None;
    let mut read_pos: usize = 0;
    let fast_read: Option<Result<Option<(H3DecodedRequestMeta, bool)>, RequestError>> = {
        let H3ReusableSlot {
            ctx,
            target,
            huffman_name,
            huffman_val,
            recycled_headers,
            last_valid_authority,
            last_authority_raw,
            huffman_cache,
            ..
        } = &mut *slot;
        poll_fn(|cx: &mut task::Context<'_>| {
            let mut chunks: [Bytes; 3] = [Bytes::new(), Bytes::new(), Bytes::new()];
            let res: Poll<Result<(usize, bool), io::Error>> =
                connection.poll_read_chunks_with_fin_id(stream_id, cx, &mut chunks);
            match poll_read_h3_head_fast_step_chunks(
                res,
                &mut chunks,
                (&mut read_buf, &mut read_pos),
                &request_config,
                (ctx.get_mut_request(), target, recycled_headers),
                (huffman_name, huffman_val),
                (last_valid_authority, last_authority_raw, huffman_cache),
            ) {
                Poll::Ready(Ok(Some(done))) => Poll::Ready(Some(Ok(done))),
                Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
                Poll::Ready(Ok(None)) | Poll::Pending => Poll::Ready(None),
            }
        })
        .await
    };
    h3_request_task_prefetched(
        shared,
        peers,
        connection,
        stream_id,
        fast_read,
        (read_buf, read_pos),
        slot,
    )
    .await
}

/// Outlined slow path finishing multi-packet HTTP/3 headers, body collection, and read timeout enforcement.
///
/// # Arguments
///
/// - `&H3QuicConn` - The owning QUIC connection closed on connection-level frame violations.
/// - `StreamId` - Bidirectional request stream identifier for optional `100 Continue` emission.
/// - `&mut H3QuicRecvStream` - The QUIC receive stream.
/// - `(&mut Option<Vec<u8>>, &mut usize)` - Optional pooled leftover buffer and its read cursor.
/// - `&RequestConfig` - Security limits and read timeout configuration.
/// - `Option<H3DecodedRequestMeta>` - Already-decoded head metadata when only the body remains.
/// - `&mut H3ReusableSlot` - Reusable request slot carrying context, target, scratch, and timer.
///
/// # Returns
///
/// - `Result<Option<H3DecodedRequestMeta>, RequestError>` - Decoded head metadata, `None` on idle EOF, or error.
#[cold]
async fn read_h3_request_slow(
    connection: &H3QuicConn,
    stream_id: StreamId,
    recv_stream: &mut H3QuicRecvStream,
    read_state: (&mut Option<Vec<u8>>, &mut usize),
    request_config: &RequestConfig,
    initial_meta: Option<H3DecodedRequestMeta>,
    slot: &mut H3ReusableSlot,
) -> Result<Option<H3DecodedRequestMeta>, RequestError> {
    let read_timeout_ms: u64 = request_config.get_read_timeout_ms();
    let max_body_size: usize = request_config.get_max_body_size();
    let (read_buf, read_pos): (&mut Option<Vec<u8>>, &mut usize) = read_state;
    let H3ReusableSlot {
        ctx,
        target,
        huffman_name,
        huffman_val,
        recycled_headers,
        read_timer,
        last_valid_authority,
        ..
    } = slot;
    let mut reading: Pin<&mut _> = pin!(async {
        let meta: H3DecodedRequestMeta = match initial_meta {
            Some(meta) => meta,
            None => {
                let Some(meta) = read_h3_request_headers_with_scratch(
                    connection,
                    recv_stream,
                    (read_buf.get_or_insert_with(take_h3_buffer), read_pos),
                    request_config,
                    (ctx.get_mut_request(), target, recycled_headers),
                    (huffman_name, huffman_val),
                    last_valid_authority,
                )
                .await?
                else {
                    return Ok(None);
                };
                meta
            }
        };
        read_h3_remaining_body(
            connection,
            stream_id,
            recv_stream,
            (read_buf, read_pos),
            max_body_size,
            meta,
            ctx.get_mut_request().get_mut_body(),
        )
        .await?;
        Ok(Some(meta))
    });
    if read_timeout_ms == DEFAULT_LOW_SECURITY_READ_TIMEOUT_MS {
        reading.await
    } else {
        match poll_with_reused_timeout(
            reading.as_mut(),
            read_timer,
            Duration::from_millis(read_timeout_ms),
        )
        .await
        {
            Some(done) => done,
            None => Err(RequestError::ReadTimeout(HttpStatus::RequestTimeout)),
        }
    }
}

/// Outlined slow path collecting remaining HTTP/3 body frames when FIN was not present in the first read.
///
/// # Arguments
///
/// - `&H3QuicConn` - The owning QUIC connection closed on connection-level frame violations.
/// - `StreamId` - Bidirectional stream identifier for optional `100 Continue` emission.
/// - `&mut H3QuicRecvStream` - The QUIC receive stream.
/// - `(&mut Option<Vec<u8>>, &mut usize)` - Optional pooled leftover buffer and its read cursor.
/// - `usize` - Maximum permitted body length.
/// - `H3DecodedRequestMeta` - Decoded request framing metadata.
/// - `&mut Vec<u8>` - Destination request body buffer.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` once the body completes cleanly.
#[cold]
async fn read_h3_remaining_body(
    connection: &H3QuicConn,
    stream_id: StreamId,
    recv_stream: &mut H3QuicRecvStream,
    read_state: (&mut Option<Vec<u8>>, &mut usize),
    max_body_size: usize,
    meta: H3DecodedRequestMeta,
    body: &mut Vec<u8>,
) -> Result<(), RequestError> {
    let (read_buf, read_pos): (&mut Option<Vec<u8>>, &mut usize) = read_state;
    body.clear();
    if let Some(expected) = meta.declared_content_length
        && expected > 0
    {
        body.reserve(expected.min(MAX_POOLED_BUFFER_CAPACITY));
    }
    if meta.expect_continue {
        let mut send_stream: H3QuicSendStream = connection.send_stream(stream_id);
        send_stream.finished = true;
        send_stream
            .write_all(H3_CONTINUE_FRAME)
            .await
            .map_err(|error: io::Error| RequestError::Request(error.to_string()))?;
    }
    if read_buf.is_none()
        && !meta.expect_continue
        && matches!(meta.declared_content_length, None | Some(0))
    {
        match recv_stream.read_chunk(H3_READ_CHUNK_SIZE).await {
            Ok(None) => return Ok(()),
            Ok(Some(chunk)) => {
                let buf: &mut Vec<u8> = read_buf.get_or_insert_with(take_h3_buffer);
                buf.extend_from_slice(&chunk.bytes);
                *read_pos = 0;
            }
            Err(error) => return Err(RequestError::Request(error.to_string())),
        }
    }
    let buf: &mut Vec<u8> = read_buf.get_or_insert_with(take_h3_buffer);
    collect_h3_data_frames(
        connection,
        recv_stream,
        buf,
        read_pos,
        max_body_size,
        meta.declared_content_length,
        body,
    )
    .await
}

/// Answers an HTTP/3 request that failed before a handler could run.
///
/// # Arguments
///
/// - `&ConnectionShared` - Shared server state, compiled pipeline, and request limits.
/// - `StreamPeers` - The connection's socket addresses.
/// - `&H3QuicConn` - The owning QUIC connection.
/// - `StreamId` - Bidirectional stream identifier for the error response.
/// - `&mut H3ReusableSlot` - Reusable slot carrying context and stream storage.
/// - `HttpVersion` - The real protocol version to stamp on the error context.
/// - `RequestError` - The failure that stopped the request.
#[cold]
pub(crate) async fn h3_fail_request(
    shared: &ConnectionShared,
    peers: StreamPeers,
    connection: &H3QuicConn,
    stream_id: StreamId,
    slot: &mut H3ReusableSlot,
    version: HttpVersion,
    error: RequestError,
) {
    let server: &Server = &shared.server;
    let request_config: RequestConfig = shared.request_config;
    let H3ReusableSlot {
        ctx,
        stream: stream_slot,
        wire_slab,
        ..
    } = slot;
    ctx.get_mut_request().reset().set_version(version.clone());
    ctx.get_mut_response().reset().set_version(version.clone());
    ctx.clear_route_params();
    ctx.reset_request_attributes();
    let stream: &mut Stream = H3StreamGuard::bind_slot_id_with_slab(
        stream_slot,
        connection,
        stream_id,
        peers,
        request_config,
        false,
        wire_slab,
    );
    let _: Option<PanicData> = catch_connection_panic(reply_to_request_error(
        server,
        stream,
        ctx,
        &error,
        Some(version),
    ))
    .await;
    let _: Result<(), io::Error> = stream.get_mut_stream().shutdown().await;
    if !H3StreamGuard::finish_bound_sync_with_slab(stream, wire_slab) {
        H3StreamGuard::finish_bound_slow(stream).await;
        H3StreamGuard::swap_wire_slab(stream, wire_slab);
    }
}
