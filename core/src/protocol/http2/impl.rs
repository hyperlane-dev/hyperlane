use super::*;

/// Inherent implementation of [`H2BodyBuf`].
impl H2BodyBuf {
    /// Creates an empty HTTP/2 DATA payload buffer.
    ///
    /// # Returns
    ///
    /// - `Self` - An empty [`H2BodyBuf`].
    #[inline(always)]
    pub(super) fn empty() -> Self {
        Self::Empty
    }

    /// Copies a response body slice into an inline, slab-backed, or pooled HTTP/2 DATA buffer.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The response body slice to copy.
    /// - `&mut BytesMut` - Per-stream reusable slab for zero-alloc medium payloads.
    ///
    /// # Returns
    ///
    /// - `Self` - An inline, slab-backed, or pooled buffer.
    #[inline(always)]
    pub(super) fn from_slice_with_slab(bytes: &[u8], wire_slab: &mut BytesMut) -> Self {
        let len: usize = bytes.len();
        if len == 0 {
            return Self::Empty;
        }
        if len <= H2_INLINE_BODY_CAP {
            let mut data: [MaybeUninit<u8>; H2_INLINE_BODY_CAP] =
                [const { MaybeUninit::uninit() }; H2_INLINE_BODY_CAP];
            // SAFETY: `len <= H2_INLINE_BODY_CAP` and `MaybeUninit<u8>` has identical layout to `u8`.
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr(), data.as_mut_ptr().cast::<u8>(), len);
            }
            return Self::Inline {
                data,
                len: len as u8,
                pos: 0,
            };
        }
        if len <= H2_SLAB_MAX_WRITE {
            if wire_slab.capacity() < len {
                wire_slab.reserve(H2_WIRE_SLAB_CAPACITY);
            }
            wire_slab.extend_from_slice(bytes);
            return Self::Slab(wire_slab.split().freeze());
        }
        Self::from_pooled_slice(bytes)
    }

    /// Copies a response body slice into an inline or pooled HTTP/2 DATA buffer.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The response body slice to copy.
    ///
    /// # Returns
    ///
    /// - `Self` - An inline buffer for small payloads or a pooled buffer for larger ones.
    #[cfg(test)]
    #[inline(always)]
    pub(super) fn from_slice(bytes: &[u8]) -> Self {
        let len: usize = bytes.len();
        if len == 0 {
            return Self::Empty;
        }
        if len <= H2_INLINE_BODY_CAP {
            let mut data: [MaybeUninit<u8>; H2_INLINE_BODY_CAP] =
                [const { MaybeUninit::uninit() }; H2_INLINE_BODY_CAP];
            // SAFETY: `len <= H2_INLINE_BODY_CAP` and `MaybeUninit<u8>` has identical layout to `u8`.
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr(), data.as_mut_ptr().cast::<u8>(), len);
            }
            return Self::Inline {
                data,
                len: len as u8,
                pos: 0,
            };
        }
        Self::from_pooled_slice(bytes)
    }

    /// Copies a large response body slice into a worker-local pooled vector.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The response body slice to copy.
    ///
    /// # Returns
    ///
    /// - `Self` - A pooled heap buffer returned to [`H2_BODY_POOL`] on drop.
    #[inline]
    fn from_pooled_slice(bytes: &[u8]) -> Self {
        let len: usize = bytes.len();
        let mut buf: Vec<u8> = H2_BODY_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| {
            pool.borrow_mut()
                .pop()
                .unwrap_or_else(|| Vec::with_capacity(len))
        });
        buf.clear();
        buf.extend_from_slice(bytes);
        Self::Pooled { buf, pos: 0 }
    }
}

/// Implements [`Buf`] for [`H2BodyBuf`].
impl Buf for H2BodyBuf {
    /// Reports the number of unread bytes remaining in this buffer.
    ///
    /// # Returns
    ///
    /// - `usize` - Remaining byte count.
    #[inline(always)]
    fn remaining(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Inline { len, pos, .. } => usize::from(*len) - usize::from(*pos),
            Self::Slab(bytes) => bytes.len(),
            Self::Pooled { buf, pos } => buf.len() - *pos,
        }
    }

    /// Returns the currently readable contiguous slice.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Remaining bytes ready for HTTP/2 framing.
    #[inline(always)]
    fn chunk(&self) -> &[u8] {
        match self {
            Self::Empty => &[],
            Self::Inline { data, len, pos } => {
                // SAFETY: Indices `0..usize::from(*len)` were initialized in `from_slice*`, and `*pos <= *len`.
                let init: &[u8] =
                    unsafe { RawCast::uninit_slice_assume_init(data, usize::from(*len)) };
                &init[usize::from(*pos)..]
            }
            Self::Slab(bytes) => bytes.as_ref(),
            Self::Pooled { buf, pos } => &buf[*pos..],
        }
    }

    /// Advances the internal read cursor by `cnt` bytes.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of bytes consumed by the HTTP/2 framer.
    #[inline(always)]
    fn advance(&mut self, cnt: usize) {
        match self {
            Self::Empty => {}
            Self::Inline { len, pos, .. } => {
                let step: usize = cnt.min(usize::from(*len) - usize::from(*pos));
                *pos += step as u8;
            }
            Self::Slab(bytes) => {
                let step: usize = cnt.min(bytes.len());
                bytes.advance(step);
            }
            Self::Pooled { buf, pos } => {
                let step: usize = cnt.min(buf.len() - *pos);
                *pos += step;
            }
        }
    }
}

/// Implements [`fmt::Debug`] for [`H2BodyBuf`].
impl fmt::Debug for H2BodyBuf {
    /// Formats the remaining payload length for diagnostics.
    ///
    /// # Arguments
    ///
    /// - `&mut fmt::Formatter<'_>` - The destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("H2BodyBuf")
            .field("remaining", &self.remaining())
            .finish()
    }
}

/// Returns pooled heap storage back to [`H2_BODY_POOL`] when a large DATA buffer drops.
impl Drop for H2BodyBuf {
    /// Recycles bounded backing vectors into the worker-local pool.
    fn drop(&mut self) {
        if let Self::Pooled { buf, .. } = self {
            let mut owned: Vec<u8> = mem::take(buf);
            if owned.capacity() > 0 && owned.capacity() <= MAX_POOLED_BUFFER_CAPACITY {
                owned.clear();
                let _: Option<()> = H2_BODY_POOL
                    .try_with(|pool: &RefCell<Vec<Vec<u8>>>| {
                        let mut pool: RefMut<'_, Vec<Vec<u8>>> = pool.borrow_mut();
                        if pool.len() < MAX_POOLED_H2_BODIES {
                            pool.push(owned);
                        }
                    })
                    .ok();
            }
        }
    }
}

/// Inherent implementation of [`H2DirectState`].
impl H2DirectState {
    /// Reinitializes pooled state for a new HTTP/2 request stream while retaining buffer capacity.
    ///
    /// # Arguments
    ///
    /// - `SendResponse<H2BodyBuf>` - The response half of the new HTTP/2 stream.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    /// - `HeaderMap` - Cleared `HeaderMap` recycled from the incoming request.
    #[inline(always)]
    pub(super) fn reinit(
        &mut self,
        send_response: SendResponse<H2BodyBuf>,
        is_head: bool,
        mut incoming_headers: HeaderMap,
    ) {
        self.set_send_response(Some(send_response));
        self.set_send_stream(None);
        self.get_mut_pending_head().clear();
        self.get_mut_pending_body().clear();
        self.set_pending_body_offset(0);
        self.set_head_sent(false);
        self.set_suppress_body(is_head);
        self.set_is_head(is_head);
        self.set_announced_len(None);
        self.set_body_len(0);
        self.set_finished(false);
        self.set_failed(false);
        self.set_direct_inflight(false);
        let inc_cap: usize = incoming_headers.capacity();
        if inc_cap > 0 && inc_cap <= H2_RECYCLED_HEADER_CAP {
            incoming_headers.clear();
            self.set_recycled_headers(incoming_headers);
        }
    }

    /// Cleans up stream handles and trims oversized buffers before returning state to the pool.
    #[inline(always)]
    pub(super) fn release(&mut self) {
        if !self.get_finished() {
            self.reset();
        }
        let _: Option<SendResponse<H2BodyBuf>> = self.get_mut_send_response().take();
        let _: Option<h2::SendStream<H2BodyBuf>> = self.get_mut_send_stream().take();
        if self.get_pending_head().capacity() > MAX_POOLED_BUFFER_CAPACITY {
            self.set_pending_head(Vec::new());
        } else {
            self.get_mut_pending_head().clear();
        }
        if self.get_pending_body().capacity() > MAX_POOLED_BUFFER_CAPACITY {
            self.set_pending_body(Vec::new());
        } else {
            self.get_mut_pending_body().clear();
        }
        self.set_pending_body_offset(0);
        self.set_direct_inflight(false);
        let recycled: &mut HeaderMap = self.get_mut_recycled_headers();
        if recycled.capacity() > H2_RECYCLED_HEADER_CAP {
            *recycled = HeaderMap::new();
        } else {
            recycled.clear();
        }
    }

    /// Resets the underlying HTTP/2 stream after a framing error or truncation.
    pub(super) fn reset(&mut self) {
        if let Some(mut send_response) = self.get_mut_send_response().take() {
            send_response.send_reset(Reason::INTERNAL_ERROR);
        }
        if let Some(mut send_stream) = self.get_mut_send_stream().take() {
            send_stream.send_reset(Reason::INTERNAL_ERROR);
        }
        self.set_finished(true);
    }

    /// Marks the stream failed, resets it, and builds an I/O error.
    ///
    /// # Arguments
    ///
    /// - `&str` - The error message to report.
    ///
    /// # Returns
    ///
    /// - `io::Error` - The wrapped framing error.
    pub(super) fn fail(&mut self, message: &str) -> io::Error {
        self.set_failed(true);
        self.reset();
        io::Error::other(message.to_owned())
    }

    /// Sends one HTTP/2 DATA frame on `send_stream` and updates stream progress state.
    ///
    /// # Arguments
    ///
    /// - `&mut h2::SendStream<H2BodyBuf>` - Active HTTP/2 send stream.
    /// - `H2BodyBuf` - The payload buffer to transmit.
    /// - `usize` - Number of payload bytes in the frame.
    /// - `bool` - Whether this frame completes the response stream.
    ///
    /// # Returns
    ///
    /// - `io::Result<usize>` - Number of bytes accepted, or a transport error.
    #[inline(always)]
    pub(super) fn send_h2_chunk_on_stream(
        &mut self,
        send_stream: &mut h2::SendStream<H2BodyBuf>,
        chunk: H2BodyBuf,
        take: usize,
        is_final: bool,
    ) -> io::Result<usize> {
        if let Err(error) = send_stream.send_data(chunk, is_final) {
            return Err(self.fail(&error.to_string()));
        }
        self.set_body_len(self.get_body_len() + take);
        if is_final {
            self.set_finished(true);
        }
        Ok(take)
    }

    /// Sends one HTTP/2 DATA frame and updates stream progress state.
    ///
    /// # Arguments
    ///
    /// - `H2BodyBuf` - The payload buffer to transmit.
    /// - `usize` - Number of payload bytes in the frame.
    /// - `bool` - Whether this frame completes the response stream.
    ///
    /// # Returns
    ///
    /// - `io::Result<usize>` - Number of bytes accepted, or a transport error.
    #[inline(always)]
    pub(super) fn send_h2_chunk_and_advance(
        &mut self,
        chunk: H2BodyBuf,
        take: usize,
        is_final: bool,
    ) -> io::Result<usize> {
        let Some(mut send_stream) = self.get_mut_send_stream().take() else {
            return Err(self.fail(MISSING_SEND_CAPACITY));
        };
        let res: io::Result<usize> =
            self.send_h2_chunk_on_stream(&mut send_stream, chunk, take, is_final);
        if res.is_err() || !is_final {
            self.set_send_stream(Some(send_stream));
        }
        res
    }

    /// Reserves flow-control capacity and sends the next prefix of a body slice.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The task context for flow-control backpressure.
    /// - `&[u8]` - The non-empty body bytes to transmit.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - Ready with bytes transmitted, or pending on flow control.
    #[inline(always)]
    pub(super) fn poll_send_body_chunk(
        &mut self,
        context: &mut task::Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let announced_len: Option<usize> = self.try_get_announced_len();
        let body_len: usize = self.get_body_len();
        let Some(send_stream) = self.get_mut_send_stream().as_mut() else {
            return Poll::Ready(Err(self.fail(MISSING_SEND_CAPACITY)));
        };
        send_stream.reserve_capacity(bytes.len());
        match send_stream.poll_capacity(context) {
            Poll::Ready(capacity) => {
                let Some(capacity) = capacity.and_then(Result::ok) else {
                    return Poll::Ready(Err(self.fail(MISSING_SEND_CAPACITY)));
                };
                let take: usize = capacity.min(bytes.len());
                let is_final: bool = announced_len == Some(body_len + take);
                let chunk: H2BodyBuf =
                    H2BodyBuf::from_slice_with_slab(&bytes[..take], self.get_mut_wire_slab());
                Poll::Ready(self.send_h2_chunk_and_advance(chunk, take, is_final))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Continues draining an in-flight direct response body.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The task context for flow-control backpressure.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - Ready once the in-flight direct response completes.
    #[inline(always)]
    pub(super) fn poll_direct_inflight(
        &mut self,
        context: &mut task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        match self.poll_drain_pending_body(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(res) => {
                self.set_direct_inflight(false);
                Poll::Ready(res)
            }
        }
    }

    /// Drains any buffered trailing body bytes extracted after a split head.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The task context for flow-control backpressure.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - Ready once all buffered body bytes are sent.
    pub(super) fn poll_drain_pending_body(
        &mut self,
        context: &mut task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.get_pending_body_offset() >= self.get_pending_body().len() {
            return Poll::Ready(Ok(()));
        }
        if self.get_suppress_body() {
            self.get_mut_pending_body().clear();
            self.set_pending_body_offset(0);
            return Poll::Ready(Ok(()));
        }
        let mut pending: Vec<u8> = mem::take(self.get_mut_pending_body());
        while self.get_pending_body_offset() < pending.len() {
            let offset: usize = self.get_pending_body_offset();
            match self.poll_send_body_chunk(context, &pending[offset..]) {
                Poll::Ready(Ok(take)) => {
                    self.set_pending_body_offset(offset + take);
                }
                Poll::Ready(Err(error)) => {
                    self.set_pending_body(pending);
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => {
                    self.set_pending_body(pending);
                    return Poll::Pending;
                }
            }
        }
        pending.clear();
        self.set_pending_body(pending);
        self.set_pending_body_offset(0);
        Poll::Ready(Ok(()))
    }

    /// Emits an already-parsed response head, optionally forwarding inline body bytes.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The task context for flow-control backpressure.
    /// - `ParsedProtocolHead` - The parsed and validated protocol response head.
    /// - `&[u8]` - Any body bytes already present in the same write.
    ///
    /// # Returns
    ///
    /// - `io::Result<usize>` - Number of inline body bytes consumed directly.
    #[inline(always)]
    pub(super) fn emit_parsed_head_and_inline_body(
        &mut self,
        context: &mut task::Context<'_>,
        parsed: ParsedProtocolHead,
        body_bytes: &[u8],
    ) -> io::Result<usize> {
        self.set_announced_len(parsed.announced_len);
        self.set_suppress_body(parsed.suppress_body);
        let Some(mut send_response) = self.get_mut_send_response().take() else {
            return Err(self.fail(RESPONSE_HEAD_ALREADY_SENT));
        };
        if parsed.suppress_body {
            if let Err(error) = send_response.send_response(parsed.response, true) {
                return Err(self.fail(&error.to_string()));
            }
            self.set_head_sent(true);
            self.set_finished(true);
            return Ok(body_bytes.len());
        }
        if check_body_budget(self.try_get_announced_len(), 0, body_bytes.len()) {
            send_response.send_reset(Reason::INTERNAL_ERROR);
            return Err(self.fail(OVERFLOWING_RESPONSE_BODY));
        }
        if parsed.announced_len == Some(0) {
            if let Err(error) = send_response.send_response(parsed.response, true) {
                return Err(self.fail(&error.to_string()));
            }
            self.set_head_sent(true);
            self.set_finished(true);
            return Ok(0);
        }
        let mut send_stream: h2::SendStream<H2BodyBuf> =
            match send_response.send_response(parsed.response, false) {
                Ok(stream) => stream,
                Err(error) => return Err(self.fail(&error.to_string())),
            };
        self.set_head_sent(true);
        if body_bytes.is_empty() {
            self.set_send_stream(Some(send_stream));
            return Ok(0);
        }
        if parsed.announced_len == Some(body_bytes.len())
            && body_bytes.len() <= H2_DIRECT_SEND_BODY_LIMIT
        {
            let chunk: H2BodyBuf =
                H2BodyBuf::from_slice_with_slab(body_bytes, self.get_mut_wire_slab());
            return self.send_h2_chunk_on_stream(&mut send_stream, chunk, body_bytes.len(), true);
        }
        self.set_send_stream(Some(send_stream));
        match self.poll_send_body_chunk(context, body_bytes) {
            Poll::Ready(result) => result,
            Poll::Pending => Ok(0),
        }
    }

    /// Parses and emits the response head, optionally forwarding inline body bytes.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The task context for flow-control backpressure.
    /// - `&[u8]` - The serialized head bytes up to and including the blank line.
    /// - `&[u8]` - Any body bytes already present in the same write.
    ///
    /// # Returns
    ///
    /// - `io::Result<usize>` - Number of inline body bytes consumed directly.
    pub(super) fn emit_head_and_inline_body(
        &mut self,
        context: &mut task::Context<'_>,
        head_bytes: &[u8],
        body_bytes: &[u8],
    ) -> io::Result<usize> {
        let is_head: bool = self.get_is_head();
        let parsed: ParsedProtocolHead = match parse_protocol_response_head(
            head_bytes,
            is_head,
            self.get_mut_recycled_headers(),
        ) {
            Ok(parsed) => parsed,
            Err(error) => return Err(self.fail(&error.to_string())),
        };
        self.emit_parsed_head_and_inline_body(context, parsed, body_bytes)
    }
}

/// Inherent implementation of [`H2DirectTransport`].
impl H2DirectTransport {
    /// Creates a direct HTTP/2 transport owning its framing state inline.
    ///
    /// # Arguments
    ///
    /// - `StreamPeers` - Local and remote addresses of the carrying TCP connection.
    /// - `H2DirectState` - Direct framing state for this stream.
    ///
    /// # Returns
    ///
    /// - `Self` - The direct HTTP/2 transport.
    #[inline(always)]
    pub(crate) fn new(peers: StreamPeers, state: H2DirectState) -> Self {
        Self { peers, state }
    }

    /// Reinitializes this transport in place for a new HTTP/2 request stream.
    ///
    /// # Arguments
    ///
    /// - `SendResponse<H2BodyBuf>` - The response half of the new stream.
    /// - `StreamPeers` - Local and remote addresses of the carrying TCP connection.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    /// - `HeaderMap` - Cleared `HeaderMap` recycled from the incoming request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when socket peer addresses changed and cached `Stream` addresses must be cleared.
    #[inline(always)]
    pub(super) fn reinit(
        &mut self,
        send_response: SendResponse<H2BodyBuf>,
        peers: StreamPeers,
        is_head: bool,
        recycled_headers: HeaderMap,
    ) -> bool {
        let Self {
            peers: slot_peers,
            state,
        } = self;
        let peers_changed: bool = *slot_peers != peers;
        *slot_peers = peers;
        state.reinit(send_response, is_head, recycled_headers);
        peers_changed
    }
}

// SAFETY: `H2DirectTransport` is `Send`, and every `&self` method (`Debug`, `peer_addr`,
// `local_addr`, `supports_direct_response`) accesses only `self.peers` (`Copy + Send + Sync`);
// `self.state` is accessed exclusively through `&mut self`.
unsafe impl Sync for H2DirectTransport {}

/// Implements [`fmt::Debug`] for [`H2DirectTransport`].
impl fmt::Debug for H2DirectTransport {
    /// Formats the direct HTTP/2 transport without touching mutable framing state.
    ///
    /// # Arguments
    ///
    /// - `&mut fmt::Formatter<'_>` - The formatter to write into.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - The formatting result.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("H2DirectTransport")
            .field("peers", &self.peers)
            .finish()
    }
}

/// Inherent implementation of [`H2StreamGuard`].
impl H2StreamGuard {
    /// Releases the underlying [`H2DirectState`] owned by a pooled HTTP/2 `Stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Pooled stream wrapping an [`H2DirectTransport`].
    #[inline(always)]
    pub(crate) fn release_transport(stream: &mut Stream) {
        let _: Option<()> = stream
            .get_mut_stream()
            .as_any_mut()
            .and_then(|any: &mut dyn Any| any.downcast_mut::<H2DirectTransport>())
            .map(|transport: &mut H2DirectTransport| {
                transport.state.release();
            });
    }

    /// Allocates a fresh boxed HTTP/2 `Stream` wrapping a direct transport.
    ///
    /// # Arguments
    ///
    /// - `SendResponse<H2BodyBuf>` - The response half of the HTTP/2 stream.
    /// - `StreamPeers` - The local and remote addresses of the carrying TCP connection.
    /// - `RequestConfig` - The active request limits for the stream.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    /// - `HeaderMap` - Cleared `HeaderMap` recycled from the incoming request.
    ///
    /// # Returns
    ///
    /// - `Stream` - The newly constructed direct HTTP/2 stream wrapper.
    #[inline(always)]
    fn new_stream(
        send_response: SendResponse<H2BodyBuf>,
        peers: StreamPeers,
        request_config: RequestConfig,
        is_head: bool,
        mut recycled_headers: HeaderMap,
    ) -> Stream {
        let retained: HeaderMap = if recycled_headers.capacity() <= H2_RECYCLED_HEADER_CAP {
            recycled_headers.clear();
            recycled_headers
        } else {
            HeaderMap::new()
        };
        Stream::from_transport(
            H2DirectTransport::new(
                peers,
                H2DirectState {
                    send_response: Some(send_response),
                    send_stream: None,
                    pending_head: Vec::new(),
                    pending_body: Vec::new(),
                    pending_body_offset: 0,
                    head_sent: false,
                    suppress_body: is_head,
                    is_head,
                    announced_len: None,
                    body_len: 0,
                    finished: false,
                    failed: false,
                    direct_inflight: false,
                    recycled_headers: retained,
                    wire_slab: BytesMut::new(),
                },
            ),
            request_config,
            false,
        )
    }

    /// Reinitializes an existing boxed HTTP/2 `Stream` for a new request stream.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Existing HTTP/2 stream wrapper to rebind.
    /// - `SendResponse<H2BodyBuf>` - The response half of the HTTP/2 stream.
    /// - `StreamPeers` - The local and remote addresses of the carrying TCP connection.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    /// - `HeaderMap` - Cleared `HeaderMap` recycled from the incoming request.
    #[inline(always)]
    fn reinit_stream(
        stream: &mut Stream,
        send_response: SendResponse<H2BodyBuf>,
        peers: StreamPeers,
        is_head: bool,
        recycled_headers: HeaderMap,
    ) {
        let peers_changed: bool = stream
            .get_mut_stream()
            .as_any_mut()
            .and_then(|any: &mut dyn Any| any.downcast_mut::<H2DirectTransport>())
            .is_some_and(|transport: &mut H2DirectTransport| {
                transport.reinit(send_response, peers, is_head, recycled_headers)
            });
        if peers_changed {
            stream.clear_cached_addrs();
        }
        stream.set_closed(false);
    }

    /// Pops a matching pooled HTTP/2 `Stream` or constructs a new one.
    ///
    /// # Arguments
    ///
    /// - `SendResponse<H2BodyBuf>` - The response half of the HTTP/2 stream.
    /// - `StreamPeers` - The local and remote addresses of the carrying TCP connection.
    /// - `RequestConfig` - The active request limits for the stream.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    /// - `HeaderMap` - Cleared `HeaderMap` recycled from the incoming request.
    ///
    /// # Returns
    ///
    /// - `Stream` - Bound HTTP/2 stream wrapper ready for handling.
    #[inline(always)]
    fn take_stream(
        send_response: SendResponse<H2BodyBuf>,
        peers: StreamPeers,
        request_config: RequestConfig,
        is_head: bool,
        recycled_headers: HeaderMap,
    ) -> Stream {
        let pooled: Option<Stream> =
            H2_STREAM_POOL.with(|pool: &RefCell<Vec<PooledH2Stream>>| pool.borrow_mut().pop());
        match pooled {
            Some(mut stream) if *stream.get_request_config() == request_config => {
                Self::reinit_stream(&mut stream, send_response, peers, is_head, recycled_headers);
                stream
            }
            _ => Self::new_stream(
                send_response,
                peers,
                request_config,
                is_head,
                recycled_headers,
            ),
        }
    }

    /// Binds an in-place optional HTTP/2 `Stream` slot to a new request stream without moving `Stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Option<Stream>` - Reusable slot owning the boxed HTTP/2 stream wrapper.
    /// - `SendResponse<H2BodyBuf>` - The response half of the HTTP/2 stream.
    /// - `StreamPeers` - The local and remote addresses of the carrying TCP connection.
    /// - `RequestConfig` - The active request limits for the stream.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    /// - `HeaderMap` - Cleared `HeaderMap` recycled from the incoming request.
    ///
    /// # Returns
    ///
    /// - `&mut Stream` - Mutable reference to the bound stream inside `slot`.
    #[inline(always)]
    pub(crate) fn bind_slot(
        slot: &mut Option<Stream>,
        send_response: SendResponse<H2BodyBuf>,
        peers: StreamPeers,
        request_config: RequestConfig,
        is_head: bool,
        recycled_headers: HeaderMap,
    ) -> &mut Stream {
        match slot {
            Some(stream) => {
                Self::reinit_stream(stream, send_response, peers, is_head, recycled_headers);
                stream
            }
            None => slot.insert(Self::take_stream(
                send_response,
                peers,
                request_config,
                is_head,
                recycled_headers,
            )),
        }
    }

    /// Attempts to finalize and release a bound HTTP/2 `Stream` synchronously without creating an async state.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active HTTP/2 stream bound via [`Self::bind_slot`].
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the stream had already completed cleanly and was released inline.
    #[inline(always)]
    pub(crate) fn finish_bound_sync(stream: &mut Stream) -> bool {
        let already_finished: bool = stream
            .get_mut_stream()
            .as_any_mut()
            .and_then(|any: &mut dyn Any| any.downcast_mut::<H2DirectTransport>())
            .is_some_and(|transport: &mut H2DirectTransport| {
                if transport.state.finished && !transport.state.failed {
                    transport.state.release();
                    true
                } else {
                    false
                }
            });
        if already_finished {
            stream.set_closed(false);
        }
        already_finished
    }

    /// Shuts down and releases a bound HTTP/2 `Stream` that did not finish synchronously during handling.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active HTTP/2 stream bound via [`Self::bind_slot`].
    #[cold]
    pub(crate) async fn finish_bound_slow(stream: &mut Stream) {
        let _: Result<(), io::Error> = stream.get_mut_stream().shutdown().await;
        Self::release_transport(stream);
        stream.set_closed(false);
    }

    /// Finalizes and releases a bound HTTP/2 `Stream` in place without moving it out of its slot.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active HTTP/2 stream bound via [`Self::bind_slot`].
    #[inline(always)]
    pub(crate) async fn finish_bound(stream: &mut Stream) {
        if !Self::finish_bound_sync(stream) {
            Self::finish_bound_slow(stream).await;
        }
    }

    /// Returns a released HTTP/2 `Stream` to [`H2_STREAM_POOL`] when capacity remains.
    ///
    /// # Arguments
    ///
    /// - `Stream` - Released HTTP/2 stream wrapper.
    #[inline(always)]
    pub(crate) fn recycle_stream(mut stream: Stream) {
        stream.set_closed(false);
        let _: Option<()> = H2_STREAM_POOL
            .try_with(|pool: &RefCell<Vec<PooledH2Stream>>| {
                let mut pool: RefMut<'_, Vec<Stream>> = pool.borrow_mut();
                if pool.len() < MAX_POOLED_CONTEXTS {
                    pool.push(stream);
                }
            })
            .ok();
    }

    /// Takes a pooled boxed HTTP/2 `Stream` (or allocates one on first use) and binds it to the request stream.
    ///
    /// # Arguments
    ///
    /// - `SendResponse<H2BodyBuf>` - The response half of the HTTP/2 stream.
    /// - `StreamPeers` - The local and remote addresses of the carrying TCP connection.
    /// - `RequestConfig` - The active request limits for the stream.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    /// - `HeaderMap` - Cleared `HeaderMap` recycled from the incoming request.
    ///
    /// # Returns
    ///
    /// - `Self` - Guard owning the ready `Stream` until dropped.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn take(
        send_response: SendResponse<H2BodyBuf>,
        peers: StreamPeers,
        request_config: RequestConfig,
        is_head: bool,
        recycled_headers: HeaderMap,
    ) -> Self {
        let stream: Stream = Self::take_stream(
            send_response,
            peers,
            request_config,
            is_head,
            recycled_headers,
        );
        Self {
            inner: ManuallyDrop::new(stream),
            recycled: false,
        }
    }

    /// Finalizes the HTTP/2 stream if end-of-stream was not yet emitted, then recycles it.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) async fn finish(mut self) {
        let Self { inner, recycled } = &mut self;
        *recycled = true;
        // SAFETY: `recycled` is `true`, so `Drop::drop` will not access `inner`.
        let mut stream: Stream = unsafe { ManuallyDrop::take(inner) };
        Self::finish_bound(&mut stream).await;
        Self::recycle_stream(stream);
    }
}

/// Returns the pooled HTTP/2 `Stream` to [`H2_STREAM_POOL`] after releasing stream handles.
impl Drop for H2StreamGuard {
    /// Resets any unfinished stream and recycles the boxed `Stream` wrapper.
    fn drop(&mut self) {
        let Self { inner, recycled } = self;
        if *recycled {
            return;
        }
        // SAFETY: `recycled` is `false`, so `Drop` owns `inner` exclusively.
        let mut stream: Stream = unsafe { ManuallyDrop::take(inner) };
        Self::release_transport(&mut stream);
        Self::recycle_stream(stream);
    }
}

/// Ensures an unfinished HTTP/2 stream is reset if dropped before shutdown.
impl Drop for H2DirectTransport {
    /// Resets the stream when dropped before end-of-stream was emitted.
    fn drop(&mut self) {
        let Self { state, .. } = self;
        if !state.finished {
            state.reset();
        }
    }
}

/// Implements [`Transport`] for [`H2DirectTransport`].
impl Transport for H2DirectTransport {
    /// Reports the remote address of the carrying TCP connection.
    ///
    /// # Returns
    ///
    /// - `Result<SocketAddr, io::Error>` - The peer socket address.
    #[inline(always)]
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        let Self { peers, .. } = self;
        Ok(peers.remote)
    }

    /// Reports the local address of the carrying TCP connection.
    ///
    /// # Returns
    ///
    /// - `Result<SocketAddr, io::Error>` - The local socket address.
    #[inline(always)]
    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        let Self { peers, .. } = self;
        Ok(peers.local)
    }

    /// Exposes a mutable dynamic reference for pooled transport reuse.
    ///
    /// # Returns
    ///
    /// - `Option<&mut dyn Any>` - Mutable reference to `self`.
    #[inline(always)]
    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }

    /// Reports support for direct structured [`Response`] emission without HTTP/1.1 serialization.
    ///
    /// # Returns
    ///
    /// - `bool` - Always `true` for [`H2DirectTransport`].
    #[inline(always)]
    fn supports_direct_response(&self) -> bool {
        true
    }

    /// Directly frames a [`Response`] onto the HTTP/2 stream without HTTP/1.1 wire serialization.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned transport.
    /// - `&mut task::Context<'_>` - The task context for flow-control backpressure.
    /// - `&mut Response` - The response to emit directly.
    /// - `bool` - Whether only the response head must be transmitted.
    ///
    /// # Returns
    ///
    /// - `Option<Poll<io::Result<()>>>` - Direct framing result, or `None` to fall back to wire serialization.
    fn poll_write_response(
        self: Pin<&mut Self>,
        context: &mut task::Context<'_>,
        response: &mut Response,
        is_head_call: bool,
    ) -> Option<Poll<io::Result<()>>> {
        let state: &mut H2DirectState = &mut self.get_mut().state;
        if state.failed {
            return Some(Poll::Ready(Err(io::Error::other(MISSING_SEND_CAPACITY))));
        }
        if state.direct_inflight {
            return Some(state.poll_direct_inflight(context));
        }
        if state.head_sent || !state.pending_head.is_empty() {
            return None;
        }
        let req_is_head: bool = state.is_head;
        let parsed: ParsedProtocolHead = match build_h2_direct_head(
            response,
            is_head_call,
            req_is_head,
            &mut state.recycled_headers,
        )? {
            Ok(parsed) => parsed,
            Err(error) => return Some(Poll::Ready(Err(state.fail(&error.to_string())))),
        };
        let body: &[u8] = if parsed.suppress_body {
            &[]
        } else {
            response.get_body().as_slice()
        };
        let consumed: usize = match state.emit_parsed_head_and_inline_body(context, parsed, body) {
            Ok(consumed) => consumed,
            Err(error) => return Some(Poll::Ready(Err(error))),
        };
        if consumed < body.len() {
            state.pending_body.clear();
            state.pending_body.extend_from_slice(&body[consumed..]);
            state.pending_body_offset = 0;
            state.direct_inflight = true;
            return Some(state.poll_direct_inflight(context));
        }
        Some(Poll::Ready(Ok(())))
    }
}

/// Implements [`AsyncRead`] for [`H2DirectTransport`].
impl AsyncRead for H2DirectTransport {
    /// Immediately signals EOF because request bodies are collected beforehand.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned transport.
    /// - `&mut task::Context<'_>` - The task context.
    /// - `&mut ReadBuf<'_>` - The destination read buffer.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - Ready with zero bytes read.
    fn poll_read(
        self: Pin<&mut Self>,
        _context: &mut task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        buffer.advance(0);
        Poll::Ready(Ok(()))
    }
}

/// Implements [`AsyncWrite`] for [`H2DirectTransport`].
impl AsyncWrite for H2DirectTransport {
    /// Parses and frames written HTTP/1.1 bytes directly onto the HTTP/2 stream.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned transport.
    /// - `&mut task::Context<'_>` - The task context.
    /// - `&[u8]` - The bytes written by the handler or middleware.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - The number of bytes consumed.
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut task::Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let state: &mut H2DirectState = &mut self.get_mut().state;
        if state.failed {
            return Poll::Ready(Err(io::Error::other(MISSING_SEND_CAPACITY)));
        }
        if !state.head_sent {
            if bytes.is_empty() {
                return Poll::Ready(Ok(0));
            }
            if state.pending_head.is_empty() {
                let is_head: bool = state.is_head;
                if let Some((parsed, body_start)) =
                    try_parse_fast_200_wire(bytes, is_head, &mut state.recycled_headers)
                {
                    let consumed_body: usize = match state.emit_parsed_head_and_inline_body(
                        context,
                        parsed,
                        &bytes[body_start..],
                    ) {
                        Ok(consumed) => consumed,
                        Err(error) => return Poll::Ready(Err(error)),
                    };
                    return Poll::Ready(Ok(body_start + consumed_body));
                }
                if let Some(body_start) = find_head_end(bytes) {
                    if body_start > RESPONSE_HEAD_MAX {
                        return Poll::Ready(Err(state.fail(RESPONSE_HEAD_TOO_LONG)));
                    }
                    let consumed_body: usize = match state.emit_head_and_inline_body(
                        context,
                        &bytes[..body_start],
                        &bytes[body_start..],
                    ) {
                        Ok(consumed) => consumed,
                        Err(error) => return Poll::Ready(Err(error)),
                    };
                    return Poll::Ready(Ok(body_start + consumed_body));
                }
                if bytes.len() > RESPONSE_HEAD_MAX {
                    return Poll::Ready(Err(state.fail(RESPONSE_HEAD_TOO_LONG)));
                }
                state.pending_head.extend_from_slice(bytes);
                return Poll::Ready(Ok(bytes.len()));
            }
            let accepted: usize = bytes
                .len()
                .min(RESPONSE_HEAD_MAX - state.pending_head.len());
            if accepted == 0 {
                return Poll::Ready(Err(state.fail(RESPONSE_HEAD_TOO_LONG)));
            }
            state.pending_head.extend_from_slice(&bytes[..accepted]);
            let Some(body_start) = find_head_end(&state.pending_head) else {
                return Poll::Ready(Ok(accepted));
            };
            let pending_head: Vec<u8> = mem::take(&mut state.pending_head);
            let consumed_body: usize = match state.emit_head_and_inline_body(
                context,
                &pending_head[..body_start],
                &pending_head[body_start..],
            ) {
                Ok(consumed) => consumed,
                Err(error) => return Poll::Ready(Err(error)),
            };
            let trailing_start: usize = body_start + consumed_body;
            if !state.suppress_body && trailing_start < pending_head.len() {
                state
                    .pending_body
                    .extend_from_slice(&pending_head[trailing_start..]);
            }
            return Poll::Ready(Ok(accepted));
        }
        if state.pending_body_offset < state.pending_body.len() {
            match state.poll_drain_pending_body(context) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if state.suppress_body {
            return Poll::Ready(Ok(bytes.len()));
        }
        if check_body_budget(state.announced_len, state.body_len, bytes.len()) {
            return Poll::Ready(Err(state.fail(OVERFLOWING_RESPONSE_BODY)));
        }
        state.poll_send_body_chunk(context, bytes)
    }

    /// Flushes any buffered trailing body bytes onto the HTTP/2 stream.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned transport.
    /// - `&mut task::Context<'_>` - The task context.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - Ready once flushed.
    fn poll_flush(self: Pin<&mut Self>, context: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        let state: &mut H2DirectState = &mut self.get_mut().state;
        if state.failed {
            return Poll::Ready(Err(io::Error::other(MISSING_SEND_CAPACITY)));
        }
        state.poll_drain_pending_body(context)
    }

    /// Validates the completed response and emits the final EOS flag if needed.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned transport.
    /// - `&mut task::Context<'_>` - The task context.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - Ready once finalized or reset on protocol violation.
    fn poll_shutdown(
        self: Pin<&mut Self>,
        context: &mut task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        let state: &mut H2DirectState = &mut self.get_mut().state;
        if state.failed {
            state.reset();
            return Poll::Ready(Err(io::Error::other(MISSING_SEND_CAPACITY)));
        }
        match state.poll_drain_pending_body(context) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        if !state.head_sent {
            return Poll::Ready(Err(state.fail(MISSING_RESPONSE_HEAD)));
        }
        if !state.suppress_body
            && let Some(announced) = state.announced_len
            && state.body_len != announced
        {
            return Poll::Ready(Err(state.fail(TRUNCATED_RESPONSE_BODY)));
        }
        if !state.finished
            && let Err(error) = state.send_h2_chunk_and_advance(H2BodyBuf::empty(), 0, true)
        {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(()))
    }
}
