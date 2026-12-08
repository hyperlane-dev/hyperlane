use super::*;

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
    let mut inline_slots: [Pin<&mut Option<_>>; 8] =
        [slot0, slot1, slot2, slot3, slot4, slot5, slot6, slot7];
    let mut active_mask: u8 = 0;
    let mut requests: Option<FuturesUnordered<_>> = None;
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
            if active_mask != 0 {
                for (idx, slot) in inline_slots.iter_mut().enumerate() {
                    if let Some(fut) = slot.as_mut().as_pin_mut()
                        && Future::poll(fut, cx).is_ready()
                    {
                        slot.set(None);
                        active_mask &= !(1u8 << idx);
                    }
                }
            }
            let mut accepted_batch: usize = 0;
            let mut just_closed_accept: bool = false;
            while accepting && accepted_batch < 64 {
                match connection.poll_accept(cx) {
                    Poll::Ready(Some(Ok((request, send_response)))) => {
                        if active_mask != u8::MAX {
                            let idx: usize = (!active_mask).trailing_zeros() as usize;
                            let slot: &mut Pin<&mut Option<_>> = &mut inline_slots[idx];
                            slot.set(Some(
                                AssertUnwindSafe(h2_request_task(
                                    shared,
                                    peers,
                                    request,
                                    send_response,
                                ))
                                .catch_unwind(),
                            ));
                            let ready: bool = slot
                                .as_mut()
                                .as_pin_mut()
                                .is_some_and(|fut: Pin<&mut _>| Future::poll(fut, cx).is_ready());
                            if ready {
                                slot.set(None);
                            } else {
                                active_mask |= 1u8 << idx;
                            }
                        } else {
                            requests.get_or_insert_with(FuturesUnordered::new).push(
                                AssertUnwindSafe(h2_request_task(
                                    shared,
                                    peers,
                                    request,
                                    send_response,
                                ))
                                .catch_unwind(),
                            );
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
                        Poll::Ready(Some(_)) => {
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
                || (accepted_batch > 0 && active_mask != 0)
                || just_closed_accept;
            if !need_loop {
                return Poll::Pending;
            }
        }
    })
    .await;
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
pub(crate) async fn h2_request_task(
    shared: &ConnectionShared,
    peers: StreamPeers,
    request: http::Request<h2::RecvStream>,
    mut send_response: SendResponse<H2BodyBuf>,
) {
    let server: &Server = &shared.server;
    let request_config: RequestConfig = shared.request_config;
    let (mut parts, mut recv_stream): (Parts, h2::RecvStream) = request.into_parts();
    let mut ctx: Context = take_pooled_context();
    let mut target: String = take_target_buffer();
    let has_body_stream: bool = !recv_stream.is_end_stream();
    let prepared: H2PreparedRequest = match prepare_h2_request(
        &request_config,
        &mut parts,
        has_body_stream,
        ctx.get_mut_request(),
        &mut target,
    ) {
        Ok(prepared) => prepared,
        Err(error) => {
            return_target_buffer(target);
            h2_fail_request(
                server,
                request_config,
                peers,
                send_response,
                &mut ctx,
                HttpVersion::Http2,
                error,
            )
            .await;
            return_pooled_context(ctx);
            return;
        }
    };
    ctx.get_mut_request().get_mut_body().clear();
    let needs_body_read: bool =
        has_body_stream || !matches!(prepared.declared_content_length, None | Some(0));
    if needs_body_read
        && let Err(error) = collect_h2_body(
            &mut send_response,
            &mut recv_stream,
            &request_config,
            prepared.declared_content_length,
            prepared.expect_continue,
            ctx.get_mut_request().get_mut_body(),
        )
        .await
    {
        return_target_buffer(target);
        h2_fail_request(
            server,
            request_config,
            peers,
            send_response,
            &mut ctx,
            HttpVersion::Http2,
            error,
        )
        .await;
        return_pooled_context(ctx);
        return;
    }
    if let Some(error) = prepared.deferred_error {
        return_target_buffer(target);
        h2_fail_request(
            server,
            request_config,
            peers,
            send_response,
            &mut ctx,
            HttpVersion::Http2,
            error,
        )
        .await;
        return_pooled_context(ctx);
        return;
    }
    let mut recycled_headers: HeaderMap = mem::take(&mut parts.headers);
    recycled_headers.clear();
    let is_head: bool = ctx.get_request().get_method().is_head();
    let mut stream_guard: H2StreamGuard = H2StreamGuard::take(
        send_response,
        peers,
        request_config,
        is_head,
        recycled_headers,
    );
    let stream: &mut Stream = stream_guard.stream_mut();
    server
        .run_protocol_lifecycle_in_place(&shared.pipeline, stream, &mut ctx, target)
        .await;
    stream_guard.finish().await;
    return_pooled_context(ctx);
}

/// Answers a request that failed before a handler could run.
///
/// # Arguments
///
/// - `&Server` - The server owning the request error hooks.
/// - `RequestConfig` - The parsing limits and read timeout.
/// - `StreamPeers` - The connection's socket addresses.
/// - `SendResponse<H2BodyBuf>` - The response half of the stream.
/// - `&mut Context` - The context passed to error hooks.
/// - `HttpVersion` - The real protocol version to stamp on the error context.
/// - `RequestError` - The failure that stopped the request.
#[cold]
pub(crate) async fn h2_fail_request(
    server: &Server,
    request_config: RequestConfig,
    peers: StreamPeers,
    send_response: SendResponse<H2BodyBuf>,
    ctx: &mut Context,
    version: HttpVersion,
    error: RequestError,
) {
    ctx.get_mut_request().reset().set_version(version.clone());
    ctx.get_mut_response().reset().set_version(version.clone());
    ctx.clear_route_params();
    ctx.reset_request_attributes();
    let mut stream_guard: H2StreamGuard = H2StreamGuard::take(
        send_response,
        peers,
        request_config,
        false,
        HeaderMap::new(),
    );
    let stream: &mut Stream = stream_guard.stream_mut();
    reply_to_request_error(server, stream, ctx, &error, Some(version)).await;
    let _: Result<(), io::Error> = stream.get_mut_stream().shutdown().await;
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

/// Collects an HTTP/2 request body into a bounded buffer.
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
pub(super) async fn collect_h2_body(
    send_response: &mut SendResponse<H2BodyBuf>,
    recv_stream: &mut h2::RecvStream,
    request_config: &RequestConfig,
    declared: Option<usize>,
    expect_continue: bool,
    body: &mut Vec<u8>,
) -> Result<(), RequestError> {
    if recv_stream.is_end_stream() {
        return match declared {
            None | Some(0) => Ok(()),
            Some(_) => Err(RequestError::Request(CONTENT_LENGTH_MISMATCH.to_owned())),
        };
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
        match poll_with_timeout_protocol(reading.as_mut(), bound).await {
            Some(collected) => collected?,
            None => return Err(RequestError::ReadTimeout(HttpStatus::RequestTimeout)),
        }
    }
    match declared {
        None => Ok(()),
        Some(declared) => match body.len().cmp(&declared) {
            Ordering::Equal => Ok(()),
            _ => Err(RequestError::Request(CONTENT_LENGTH_MISMATCH.to_owned())),
        },
    }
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
        let data_len: usize = data.len();
        if let Some(expected) = declared
            && data_len > expected.saturating_sub(body.len())
        {
            let _: Result<(), h2::Error> = recv_stream.flow_control().release_capacity(data_len);
            return Err(RequestError::Request(CONTENT_LENGTH_MISMATCH.to_owned()));
        }
        let collected: Result<(), RequestError> = push_bounded_body(max_body_size, body, data);
        let _: Result<(), h2::Error> = recv_stream.flow_control().release_capacity(data_len);
        collected?;
    }
}
