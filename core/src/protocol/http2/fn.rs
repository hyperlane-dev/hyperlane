use super::*;

/// Recycles a boxed HTTP/2 request slot back to worker-local pools.
///
/// # Arguments
///
/// - `Box<H2ReusableSlot>` - Heap-allocated slot to dismantle into worker pools.
#[cold]
pub(super) fn recycle_h2_slot(slot: Box<H2ReusableSlot>) {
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
fn store_or_recycle_h2_slot(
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
fn take_h2_slot(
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

/// Serves one HTTP/2 connection until it closes or completes graceful shutdown.
///
/// The connection half stays polled for the whole lifetime of the connection:
/// it owns flow control and the settings exchange for every stream, so parking
/// it while a handler runs would stall the other requests multiplexed onto the
/// same connection. Independent request futures are polled alongside the
/// connection driver without allocating a separate Tokio task for each stream.
///
/// # Arguments
///
/// - `ConnectionEnv` - The server, limits and protocol of the connection.
/// - `StreamPeers` - The addresses of the connection.
/// - `Result<ConnectionH2<T>, String>` - The negotiated HTTP/2 connection, or its handshake error.
/// - `Receiver<()>` - Graceful shutdown signal.
pub(crate) async fn serve_h2_connection<T>(
    env: ConnectionEnv,
    peers: StreamPeers,
    connection: Result<ConnectionH2<T>, String>,
    mut shutdown_receiver: Receiver<()>,
) where
    T: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    let mut connection: ConnectionH2<T> = match connection {
        Ok(connection) => connection,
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
    let mut shutdown_sent: bool = false;
    let mut accepting: bool = true;
    poll_fn(|cx: &mut task::Context<'_>| -> Poll<()> {
        let mut shutdown_checked: bool = false;
        loop {
            if !shutdown_sent && !shutdown_checked {
                shutdown_checked = true;
                if shutdown_fut.as_mut().poll(cx).is_ready() {
                    shutdown_sent = true;
                    connection.graceful_shutdown();
                }
            }
            let mut pending_mask: u16 = active_mask;
            while pending_mask != 0 {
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
                }
            }
            let pre_existing_active: u16 = active_mask;
            let mut accepted_batch: usize = 0;
            let mut pushed_extra: bool = false;
            let mut just_closed_accept: bool = false;
            while accepting && accepted_batch < 64 {
                match connection.poll_accept(cx) {
                    Poll::Ready(Some(Ok((request, send_response)))) => {
                        let req_slot: Box<H2ReusableSlot> =
                            take_h2_slot(&mut cached_slots, &mut cached_len);
                        if active_mask != u16::MAX {
                            let idx: usize = (!active_mask).trailing_zeros() as usize;
                            let slot: &mut Pin<&mut Option<_>> = &mut inline_slots[idx];
                            slot.set(Some(h2_request_task(
                                shared,
                                peers,
                                request,
                                send_response,
                                req_slot,
                            )));
                            let completed: Option<Box<H2ReusableSlot>> = slot
                                .as_mut()
                                .as_pin_mut()
                                .and_then(|fut: Pin<&mut _>| match Future::poll(fut, cx) {
                                    Poll::Ready(returned) => Some(returned),
                                    Poll::Pending => None,
                                });
                            if let Some(returned) = completed {
                                slot.set(None);
                                store_or_recycle_h2_slot(
                                    &mut cached_slots,
                                    &mut cached_len,
                                    returned,
                                );
                            } else {
                                active_mask |= 1u16 << idx;
                            }
                        } else {
                            requests.get_or_insert_with(FuturesUnordered::new).push(
                                h2_request_task(shared, peers, request, send_response, req_slot),
                            );
                            pushed_extra = true;
                        }
                        accepted_batch += 1;
                    }
                    Poll::Ready(None) => {
                        accepting = false;
                        just_closed_accept = true;
                        break;
                    }
                    Poll::Ready(Some(Err(_))) => return Poll::Ready(()),
                    Poll::Pending => break,
                }
            }
            let mut completed_batch: usize = 0;
            if let Some(queue) = requests.as_mut() {
                while !queue.is_empty() && completed_batch < 64 {
                    match queue.poll_next_unpin(cx) {
                        Poll::Ready(Some(returned)) => {
                            store_or_recycle_h2_slot(&mut cached_slots, &mut cached_len, returned);
                            completed_batch += 1;
                        }
                        Poll::Ready(None) | Poll::Pending => break,
                    }
                }
            }
            let queue_empty: bool = requests
                .as_ref()
                .is_none_or(|queue: &FuturesUnordered<_>| queue.is_empty());
            if !accepting && active_mask == 0 && queue_empty {
                return Poll::Ready(());
            }
            if accepted_batch == 64 || completed_batch == 64 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let need_loop: bool = completed_batch > 0
                || pushed_extra
                || (accepted_batch > 0 && pre_existing_active != 0)
                || just_closed_accept;
            if !need_loop {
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

/// Runs the framework lifecycle over one HTTP/2 request stream.
///
/// Writes from the handler and middleware are framed directly onto the HTTP/2
/// stream through [`H2DirectTransport`], avoiding duplex pipe allocation,
/// cross-task scheduling, and intermediate response head cloning.
///
/// # Arguments
///
/// - `&ConnectionShared` - The shared server, compiled pipeline and request limits.
/// - `StreamPeers` - The connection addresses.
/// - `http::Request<h2::RecvStream>` - The decoded protocol request.
/// - `SendResponse<H2BodyBuf>` - The response half of the stream.
/// - `Box<H2ReusableSlot>` - Pointer-sized reusable slot owning context, target, and stream in place.
///
/// # Returns
///
/// - `Box<H2ReusableSlot>` - Cleaned slot ready for immediate reuse on the connection.
pub(crate) async fn h2_request_task(
    shared: &ConnectionShared,
    peers: StreamPeers,
    request: http::Request<h2::RecvStream>,
    mut send_response: SendResponse<H2BodyBuf>,
    mut slot: Box<H2ReusableSlot>,
) -> Box<H2ReusableSlot> {
    let server: &Server = &shared.server;
    let request_config: RequestConfig = shared.request_config;
    let (mut parts, mut recv_stream): (Parts, h2::RecvStream) = request.into_parts();
    let has_body_stream: bool = !recv_stream.is_end_stream();
    let prepared: H2PreparedRequest = match prepare_h2_request_with_pool(
        &request_config,
        &mut parts,
        has_body_stream,
        slot.ctx.get_mut_request(),
        &mut slot.target,
        &mut slot.recycled_headers,
        &mut slot.last_valid_authority,
    ) {
        Ok(prepared) => prepared,
        Err(error) => {
            slot.target.clear();
            Box::pin(h2_fail_request(
                server,
                request_config,
                peers,
                send_response,
                &mut slot,
                HttpVersion::Http2,
                error,
            ))
            .await;
            let _: Option<String> = reset_pooled_context(&mut slot.ctx);
            return slot;
        }
    };
    let recycled_headers: HeaderMap = mem::take(&mut parts.headers);
    drop(parts);
    slot.ctx.get_mut_request().get_mut_body().clear();
    let needs_body_read: bool =
        has_body_stream || !matches!(prepared.declared_content_length, None | Some(0));
    if needs_body_read {
        let body_res: Result<(), RequestError> = match try_collect_h2_body_fast(
            &mut recv_stream,
            &request_config,
            prepared.declared_content_length,
            prepared.expect_continue,
            slot.ctx.get_mut_request().get_mut_body(),
        )
        .await
        {
            Some(done) => done,
            None => {
                Box::pin(collect_h2_body_with_timer(
                    &mut send_response,
                    &mut recv_stream,
                    &request_config,
                    prepared.declared_content_length,
                    prepared.expect_continue,
                    slot.ctx.get_mut_request().get_mut_body(),
                    &mut slot.read_timer,
                ))
                .await
            }
        };
        if let Err(error) = body_res {
            slot.target.clear();
            Box::pin(h2_fail_request(
                server,
                request_config,
                peers,
                send_response,
                &mut slot,
                HttpVersion::Http2,
                error,
            ))
            .await;
            let _: Option<String> = reset_pooled_context(&mut slot.ctx);
            return slot;
        }
    }
    drop(recv_stream);
    if let Some(error) = prepared.deferred_error {
        slot.target.clear();
        Box::pin(h2_fail_request(
            server,
            request_config,
            peers,
            send_response,
            &mut slot,
            HttpVersion::Http2,
            error,
        ))
        .await;
        let _: Option<String> = reset_pooled_context(&mut slot.ctx);
        return slot;
    }
    let is_head: bool = slot.ctx.get_request().get_method().is_head();
    let target: String = mem::take(&mut slot.target);
    let H2ReusableSlot {
        ctx,
        stream: stream_slot,
        recycled_headers: slot_header_pool,
        ..
    } = &mut *slot;
    let stream: &mut Stream = H2StreamGuard::bind_slot(
        stream_slot,
        send_response,
        peers,
        request_config,
        is_head,
        recycled_headers,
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
/// - `&Server` - The server owning the request error hooks.
/// - `RequestConfig` - The parsing limits and read timeout.
/// - `StreamPeers` - The connection's socket addresses.
/// - `SendResponse<H2BodyBuf>` - The response half of the stream.
/// - `&mut H2ReusableSlot` - Reusable slot carrying context and stream storage.
/// - `HttpVersion` - The real protocol version to stamp on the error context.
/// - `RequestError` - The failure that stopped the request.
#[cold]
pub(crate) async fn h2_fail_request(
    server: &Server,
    request_config: RequestConfig,
    peers: StreamPeers,
    send_response: SendResponse<H2BodyBuf>,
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
        send_response,
        peers,
        request_config,
        false,
        HeaderMap::new(),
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
    H2StreamGuard::finish_bound(stream).await;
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

/// Validates and appends one HTTP/2 DATA frame chunk and releases its flow-control window.
///
/// # Arguments
///
/// - `&mut h2::RecvStream` - The receive half of the request stream.
/// - `usize` - Maximum allowed request body size.
/// - `Option<usize>` - Declared `content-length`, if present.
/// - `&mut Vec<u8>` - Destination request body buffer.
/// - `Bytes` - Newly received DATA frame payload.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` on acceptance, or a size/mismatch error.
#[inline(always)]
fn append_h2_body_chunk(
    recv_stream: &mut h2::RecvStream,
    max_body_size: usize,
    declared: Option<usize>,
    body: &mut Vec<u8>,
    data: Bytes,
) -> Result<(), RequestError> {
    let data_len: usize = data.len();
    if let Some(expected) = declared
        && data_len > expected.saturating_sub(body.len())
    {
        let _: Result<(), h2::Error> = recv_stream.flow_control().release_capacity(data_len);
        return Err(RequestError::Request(CONTENT_LENGTH_MISMATCH.to_owned()));
    }
    let collected: Result<(), RequestError> = push_bounded_body(max_body_size, body, data);
    let _: Result<(), h2::Error> = recv_stream.flow_control().release_capacity(data_len);
    collected
}

/// Attempts to collect a single-frame HTTP/2 request body inline without boxing or timer setup.
///
/// Returns `Some(result)` when the body already completed or failed on the first non-blocking poll,
/// or `None` when multi-frame streaming, `100-continue`, or pending data requires the slow path.
///
/// # Arguments
///
/// - `&mut h2::RecvStream` - The receive half of the request stream.
/// - `&RequestConfig` - The parsing limits to enforce.
/// - `Option<usize>` - Validated `content-length` header value when declared.
/// - `bool` - Whether the peer requested a `100 Continue` interim response.
/// - `&mut Vec<u8>` - The buffer to collect the body into.
///
/// # Returns
///
/// - `Option<Result<(), RequestError>>` - Completed result, or `None` to fall back to `collect_h2_body_with_timer`.
#[inline(always)]
pub(super) async fn try_collect_h2_body_fast(
    recv_stream: &mut h2::RecvStream,
    request_config: &RequestConfig,
    declared: Option<usize>,
    expect_continue: bool,
    body: &mut Vec<u8>,
) -> Option<Result<(), RequestError>> {
    if expect_continue || recv_stream.is_end_stream() {
        return None;
    }
    let max_body_size: usize = request_config.get_max_body_size();
    let step: Poll<Option<Result<Bytes, h2::Error>>> =
        poll_fn(|cx: &mut task::Context<'_>| Poll::Ready(recv_stream.poll_data(cx))).await;
    match step {
        Poll::Ready(Some(Ok(data))) => {
            if let Err(error) =
                append_h2_body_chunk(recv_stream, max_body_size, declared, body, data)
            {
                return Some(Err(error));
            }
            if recv_stream.is_end_stream() {
                return Some(check_h2_declared_length(declared, body.len()));
            }
        }
        Poll::Ready(Some(Err(error))) => return Some(Err(h2_request_error(error))),
        Poll::Ready(None) => return Some(check_h2_declared_length(declared, body.len())),
        Poll::Pending => {}
    }
    None
}

/// Converts an HTTP/2 transport error into a framework [`RequestError`].
///
/// # Arguments
///
/// - `h2::Error` - The underlying HTTP/2 protocol or stream error.
///
/// # Returns
///
/// - `RequestError` - The wrapped request read error.
fn h2_request_error(error: h2::Error) -> RequestError {
    RequestError::Request(error.to_string())
}

/// Test helper collecting an HTTP/2 request body with a fresh timer slot.
///
/// # Arguments
///
/// - `&mut SendResponse<H2BodyBuf>` - The response sender for an optional interim response.
/// - `&mut h2::RecvStream` - The receive half of the request stream.
/// - `&RequestConfig` - The parsing limits to enforce.
/// - `Option<usize>` - Validated `content-length` header value when declared.
/// - `bool` - Whether the peer requested a `100 Continue` interim response.
/// - `&mut Vec<u8>` - The buffer to collect the body into.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` once the body is complete, or the failure.
#[cfg(test)]
pub(super) async fn collect_h2_body(
    send_response: &mut SendResponse<H2BodyBuf>,
    recv_stream: &mut h2::RecvStream,
    request_config: &RequestConfig,
    declared: Option<usize>,
    expect_continue: bool,
    body: &mut Vec<u8>,
) -> Result<(), RequestError> {
    let mut read_timer: Option<Pin<Box<Sleep>>> = None;
    collect_h2_body_with_timer(
        send_response,
        recv_stream,
        request_config,
        declared,
        expect_continue,
        body,
        &mut read_timer,
    )
    .await
}

/// Collects an HTTP/2 request body into a bounded buffer using a reusable read timer.
///
/// # Arguments
///
/// - `&mut SendResponse<H2BodyBuf>` - The response sender for an optional interim response.
/// - `&mut h2::RecvStream` - The receive half of the request stream.
/// - `&RequestConfig` - The parsing limits to enforce.
/// - `Option<usize>` - Validated `content-length` header value when declared.
/// - `bool` - Whether the peer requested a `100 Continue` interim response.
/// - `&mut Vec<u8>` - The buffer to collect the body into.
/// - `&mut Option<Pin<Box<Sleep>>>` - Reusable read-timeout timer slot.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` once the body is complete, or the failure.
pub(super) async fn collect_h2_body_with_timer(
    send_response: &mut SendResponse<H2BodyBuf>,
    recv_stream: &mut h2::RecvStream,
    request_config: &RequestConfig,
    declared: Option<usize>,
    expect_continue: bool,
    body: &mut Vec<u8>,
    read_timer: &mut Option<Pin<Box<Sleep>>>,
) -> Result<(), RequestError> {
    if recv_stream.is_end_stream() {
        return check_h2_declared_length(declared, body.len());
    }
    let max_body_size: usize = request_config.get_max_body_size();
    if let Some(expected) = declared
        && expected > 0
    {
        body.reserve(expected.min(MAX_POOLED_BUFFER_CAPACITY));
    }
    if expect_continue {
        send_response
            .send_informational(continue_response())
            .map_err(h2_request_error)?;
    }
    let read_timeout_ms: u64 = request_config.get_read_timeout_ms();
    if read_timeout_ms == DEFAULT_LOW_SECURITY_READ_TIMEOUT_MS {
        collect_h2_body_until_end(recv_stream, max_body_size, declared, body).await?;
    } else {
        let mut reading: Pin<&mut _> = pin!(collect_h2_body_until_end(
            recv_stream,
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

/// Drains an HTTP/2 request stream until end of body or a limit is violated.
///
/// # Arguments
///
/// - `&mut h2::RecvStream` - The receive half of the request stream.
/// - `usize` - The maximum number of body bytes to accept.
/// - `Option<usize>` - Declared `content-length`, if present.
/// - `&mut Vec<u8>` - The buffer to collect the body into.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` once the body is complete, or the failure.
async fn collect_h2_body_until_end(
    recv_stream: &mut h2::RecvStream,
    max_body_size: usize,
    declared: Option<usize>,
    body: &mut Vec<u8>,
) -> Result<(), RequestError> {
    loop {
        let received: Option<Result<Bytes, h2::Error>> = recv_stream.data().await;
        let Some(received) = received else {
            return Ok(());
        };
        let data: Bytes = received.map_err(h2_request_error)?;
        append_h2_body_chunk(recv_stream, max_body_size, declared, body, data)?;
    }
}
