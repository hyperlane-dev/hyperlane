use super::*;

/// Implementation of `From` trait for converting `usize` address into `&Stream`.
impl From<usize> for &'static Stream {
    /// Converts a memory address into a reference to `Stream`.
    ///
    /// # Arguments
    ///
    /// - `usize` - The memory address of the `Stream` instance.
    ///
    /// # Returns
    ///
    /// - `&'static Stream` - A reference to the `Stream` at the given address.
    ///
    /// # Safety
    ///
    /// - The address is guaranteed to be a valid `Stream` instance
    ///   that was previously converted from a reference and is managed by the runtime.
    #[inline(always)]
    fn from(address: usize) -> &'static Stream {
        unsafe { RawAddr::ref_from_addr::<Stream>(address) }
    }
}

/// Implementation of `From` trait for converting `usize` address into `&mut Stream`.
impl<'a> From<usize> for &'a mut Stream {
    /// Converts a memory address into a mutable reference to `Stream`.
    ///
    /// # Arguments
    ///
    /// - `usize` - The memory address of the `Stream` instance.
    ///
    /// # Returns
    ///
    /// - `&'a mut Stream` - A mutable reference to the `Stream` at the given address.
    ///
    /// # Safety
    ///
    /// - The address is guaranteed to be a valid `Stream` instance
    ///   that was previously converted from a reference and is managed by the runtime.
    #[inline(always)]
    fn from(address: usize) -> &'a mut Stream {
        unsafe { RawAddr::mut_from_addr::<Stream>(address) }
    }
}

/// Implementation of `From` trait for converting `&Stream` into `usize` address.
impl From<&Stream> for usize {
    /// Converts a reference to `Stream` into its memory address.
    ///
    /// # Arguments
    ///
    /// - `&Stream` - The reference to the `Stream` instance.
    ///
    /// # Returns
    ///
    /// - `usize` - The memory address of the `Stream` instance.
    #[inline(always)]
    fn from(stream: &Stream) -> Self {
        RawAddr::addr_from_ref(stream)
    }
}

/// Implementation of `From` trait for converting `&mut Stream` into `usize` address.
impl From<&mut Stream> for usize {
    /// Converts a mutable reference to `Stream` into its memory address.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - The mutable reference to the `Stream` instance.
    ///
    /// # Returns
    ///
    /// - `usize` - The memory address of the `Stream` instance.
    #[inline(always)]
    fn from(stream: &mut Stream) -> Self {
        RawAddr::addr_from_mut(stream)
    }
}

/// Implementation of `AsRef` trait for `Stream`.
impl AsRef<Stream> for Stream {
    /// Returns a shared reference to the `Stream` instance.
    ///
    /// # Returns
    ///
    /// - `&Self` - A reference to the `Stream` instance.
    #[inline(always)]
    fn as_ref(&self) -> &Self {
        self
    }
}

/// Implementation of `AsMut` trait for `Stream`.
impl AsMut<Stream> for Stream {
    /// Returns a mutable reference to the `Stream` instance.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to the `Stream` instance.
    #[inline(always)]
    fn as_mut(&mut self) -> &mut Self {
        self
    }
}

/// Implementation of `Lifetime` trait for `Stream`.
impl Lifetime for Stream {
    /// Converts a reference to the stream into a `'static` reference.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - A reference to the stream with a `'static` lifetime.
    ///
    /// # Safety
    ///
    /// - The address is guaranteed to be a valid `Self` instance
    ///   that was previously converted from a reference and is managed by the runtime.
    #[inline(always)]
    unsafe fn leak(&self) -> &'static Self {
        unsafe { RawAddr::extend_lifetime(self) }
    }

    /// Converts a reference to the stream into a `'static` mutable reference.
    ///
    /// # Returns
    ///
    /// - `&'static mut Self` - A mutable reference to the stream with a `'static` lifetime.
    ///
    /// # Safety
    ///
    /// - The address is guaranteed to be a valid `Self` instance
    ///   that was previously converted from a reference and is managed by the runtime.
    #[inline(always)]
    unsafe fn leak_mut(&self) -> &'static mut Self {
        unsafe { RawAddr::extend_lifetime_mut_from_ref(self) }
    }
}

/// Implementation of `Transport` trait for the plain TCP socket.
///
/// The socket is the reference transport: it already carries a socket
/// identity, so its addresses are reported directly.
impl Transport for TcpStream {
    /// Reports the address of the remote end of the socket.
    ///
    /// # Returns
    ///
    /// - `Result<SocketAddr, io::Error>` - The peer address of the socket.
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        TcpStream::peer_addr(self)
    }

    /// Reports the address of the local end of the socket.
    ///
    /// # Returns
    ///
    /// - `Result<SocketAddr, io::Error>` - The local address of the socket.
    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        TcpStream::local_addr(self)
    }
}

/// Implements [`Drop`] for [`PooledReader`].
impl Drop for PooledReader<'_> {
    /// Releases the buffer back to the pool for reuse by later requests.
    fn drop(&mut self) {
        let buffer: Vec<u8> = mem::take(self.get_mut_buffer());
        return_read_buffer(buffer);
    }
}

/// Implements non-blocking buffered reads for `PooledReader`.
///
/// Buffered bytes are served first; once drained, reads are delegated
/// directly to the underlying stream.
impl AsyncRead for PooledReader<'_> {
    /// Polls to read data into the provided buffer.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned reader.
    /// - `&mut Context<'_>` - The task context.
    /// - `&mut ReadBuf<'_>` - The destination buffer.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - Ready when data was read or an error occurred.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this: &mut Self = self.get_mut();
        if this.get_start() < this.get_end() {
            let available: usize = this.get_end() - this.get_start();
            let amount: usize = available.min(buf.remaining());
            let end: usize = this.get_start() + amount;
            buf.put_slice(&this.get_buffer()[this.get_start()..end]);
            this.set_start(end);
            return Poll::Ready(Ok(()));
        }
        return_read_buffer(mem::take(this.get_mut_buffer()));
        Pin::new(&mut **this.get_mut_stream()).poll_read(cx, buf)
    }
}

/// Implements buffered-read support for `PooledReader`.
///
/// The internal buffer is refilled from the stream only when fully
/// consumed, so a single socket read serves multiple line parses.
impl AsyncBufRead for PooledReader<'_> {
    /// Polls to fill the internal buffer and returns the available data.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned reader.
    /// - `&mut Context<'_>` - The task context.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<&[u8]>>` - Ready with the unconsumed bytes, or an error.
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this: &mut Self = self.get_mut();
        let PooledReader {
            stream,
            buffer,
            capacity,
            start,
            end,
        } = this;
        if *start >= *end {
            *start = 0;
            *end = 0;
            if buffer.is_empty() {
                *buffer = take_read_buffer(*capacity);
            }
            let mut read_buf: ReadBuf<'_> = ReadBuf::new(buffer);
            match Pin::new(&mut **stream).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    *end = read_buf.filled().len();
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {
                    return_read_buffer(mem::take(buffer));
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(Ok(&buffer[*start..*end]))
    }

    /// Marks the given number of bytes as consumed.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned reader.
    /// - `usize` - The number of bytes to consume.
    fn consume(self: Pin<&mut Self>, amount: usize) {
        let this: &mut Self = self.get_mut();
        let new_start: usize = (this.get_start() + amount).min(this.get_end());
        this.set_start(new_start);
    }
}

/// Inherent implementation of [`WsHeartbeatWheel`].
impl WsHeartbeatWheel {
    /// Creates a new staggered heartbeat wheel with `bucket_count` watch channels.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of phase buckets.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized active heartbeat wheel.
    pub(crate) fn new(bucket_count: usize) -> Self {
        let mut buckets: Vec<Sender<u64>> = Vec::with_capacity(bucket_count);
        for _ in 0..bucket_count {
            let (tx, _): (Sender<u64>, Receiver<u64>) = watch::channel(0u64);
            buckets.push(tx);
        }
        Self {
            buckets: buckets.into_boxed_slice(),
            phase: AtomicUsize::new(0),
        }
    }

    /// Subscribes to the phase bucket farthest from the next tick.
    ///
    /// # Returns
    ///
    /// - `Receiver<u64>` - Watch receiver positioned on the most recently ticked phase bucket.
    #[inline]
    pub(crate) fn subscribe_staggered(&self) -> Receiver<u64> {
        let Self { buckets, phase, .. } = self;
        let len: usize = buckets.len();
        let cur: usize = phase.load(Ordering::Acquire);
        let bucket_idx: usize = (cur.wrapping_add(len - 1)) % len;
        let mut rx: Receiver<u64> = buckets[bucket_idx].subscribe();
        let _: u64 = *rx.borrow_and_update();
        rx
    }

    /// Counts active WebSocket heartbeat receivers across all phase buckets.
    ///
    /// # Returns
    ///
    /// - `usize` - Total live receivers subscribed to this wheel.
    #[inline]
    pub(crate) fn total_receivers(&self) -> usize {
        let Self { buckets, .. } = self;
        let mut total: usize = 0;
        for bucket in buckets.iter() {
            total += bucket.receiver_count();
        }
        total
    }
}

/// Default construction for [`WebSocketReadState`].
impl Default for WebSocketReadState {
    /// Initializes empty WebSocket parsing state.
    ///
    /// # Returns
    ///
    /// - `Self` - The initial WebSocket read state.
    #[inline(always)]
    fn default() -> Self {
        Self {
            buffer: Vec::new(),
            cursor: 0,
            full_frame: Vec::new(),
            fragment_opcode: None,
        }
    }
}

/// Releases connection-local recycled entries and read buffers back to worker pools on drop.
impl Drop for Stream {
    /// Returns connection-local buffers to their thread-local pools when the stream closes.
    fn drop(&mut self) {
        let Self {
            recycled_headers,
            leftover,
            write_buffer,
            ..
        } = self;
        if !recycled_headers.is_empty() {
            return_header_entries(mem::take(recycled_headers));
        }
        if !leftover.is_empty() {
            return_read_buffer(mem::take(leftover));
        }
        if write_buffer.capacity() > 0 {
            return_write_buffer(mem::take(write_buffer));
        }
    }
}

/// Inherent implementation of [`Stream`].
impl Stream {
    /// Boxes a transport into a `Stream` for the request pipeline.
    ///
    /// This is the single construction path: a plain TCP socket, a TLS session
    /// and a per-request duplex stream all enter here, so nothing above the
    /// transport line has to know which one it is serving. The transport is
    /// type erased immediately, which keeps `Stream` a fixed size regardless of
    /// the concrete protocol adapter behind it.
    ///
    /// # Arguments
    ///
    /// - `T` - The transport type to serve the request cycle over.
    /// - `RequestConfig` - The parsing limits and read timeout for the cycle.
    /// - `bool` - Whether the connection starts already closed.
    ///
    /// # Returns
    ///
    /// - `Self` - A stream serving bytes through the boxed transport.
    pub fn from_transport<T>(transport: T, request_config: RequestConfig, closed: bool) -> Self
    where
        T: Transport + 'static,
    {
        let supports_direct_response: bool = transport.supports_direct_response();
        Self {
            stream: Box::new(transport),
            request_config,
            closed,
            ws_client_response: true,
            supports_direct_response,
            parsed_keep_alive: None,
            recycled_headers: Vec::new(),
            leftover: Vec::new(),
            leftover_start: 0,
            leftover_end: 0,
            line_buffer: String::new(),
            header_line_buffer: String::new(),
            websocket_state: None,
            read_timer: StreamTimer::None,
            write_buffer: Vec::new(),
            line_target_start: 0,
            line_target_end: 0,
            cached_peer_addr: OnceLock::new(),
            cached_local_addr: OnceLock::new(),
        }
    }

    /// Returns the precomputed HTTP/1.x keep-alive decision from the last parsed request head, if available.
    ///
    /// # Returns
    ///
    /// - `Option<bool>` - Precomputed keep-alive eligibility, or `None` when parsed on a fallback path.
    #[inline(always)]
    pub fn get_parsed_keep_alive(&self) -> Option<bool> {
        let Self {
            parsed_keep_alive, ..
        } = self;
        *parsed_keep_alive
    }

    /// Boxes a TCP socket into a `Stream` for the request pipeline.
    ///
    /// Kept as the socket-facing constructor so the accept loop keeps its
    /// existing call shape; it delegates to `from_transport`, so there is one
    /// construction path rather than two.
    ///
    /// # Arguments
    ///
    /// - `TcpStream` - The accepted socket to serve the request cycle over.
    /// - `RequestConfig` - The parsing limits and read timeout for the cycle.
    /// - `bool` - Whether the connection starts already closed.
    ///
    /// # Returns
    ///
    /// - `Self` - A stream serving bytes through the boxed socket.
    pub fn new(stream: TcpStream, request_config: RequestConfig, closed: bool) -> Self {
        Self::from_transport(stream, request_config, closed)
    }

    /// Clears any lazily cached peer and local socket addresses so recycled transports report fresh endpoints.
    #[inline(always)]
    pub fn clear_cached_addrs(&mut self) {
        let Self {
            cached_peer_addr,
            cached_local_addr,
            ..
        } = self;
        let _: Option<SocketAddr> = cached_peer_addr.take();
        let _: Option<SocketAddr> = cached_local_addr.take();
    }

    /// Reports the address of the remote end of the transport.
    ///
    /// Delegates to the transport itself, so a transport without a socket
    /// identity answers with an error rather than a fabricated address.
    ///
    /// # Returns
    ///
    /// - `Result<SocketAddr, io::Error>` - The peer address reported by the transport.
    #[inline(always)]
    pub fn get_peer_addr(&self) -> Result<SocketAddr, io::Error> {
        if let Some(&addr) = self.get_cached_peer_addr().get() {
            return Ok(addr);
        }
        let addr: SocketAddr = self.get_stream().peer_addr()?;
        let _: Result<(), SocketAddr> = self.get_cached_peer_addr().set(addr);
        Ok(addr)
    }

    /// Reports the address of the local end of the transport.
    ///
    /// Delegates to the transport itself, so a transport without a socket
    /// identity answers with an error rather than a fabricated address.
    ///
    /// # Returns
    ///
    /// - `Result<SocketAddr, io::Error>` - The local address reported by the transport.
    #[inline(always)]
    pub fn get_local_addr(&self) -> Result<SocketAddr, io::Error> {
        if let Some(&addr) = self.get_cached_local_addr().get() {
            return Ok(addr);
        }
        let addr: SocketAddr = self.get_stream().local_addr()?;
        let _: Result<(), SocketAddr> = self.get_cached_local_addr().set(addr);
        Ok(addr)
    }

    /// Returns the parsed HTTP/1.x request target subslice inside `line_buffer`, if indexed.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - The raw wire request target slice without re-scanning `line_buffer`.
    #[inline(always)]
    pub fn get_request_target_slice(&self) -> Option<&str> {
        let start: usize = self.get_line_target_start();
        let end: usize = self.get_line_target_end();
        let line: &str = self.get_line_buffer().as_str();
        if end > start && end <= line.len() {
            line.get(start..end)
        } else {
            None
        }
    }

    /// Flushes any coalesced outbound bytes to the underlying transport.
    ///
    /// # Returns
    ///
    /// - `Result<(), io::Error>` - Ok when buffered bytes were written (or buffer was empty).
    #[inline(always)]
    async fn flush_write_buffer_io(&mut self) -> Result<(), io::Error> {
        if self.get_write_buffer().is_empty() {
            return Ok(());
        }
        let Self {
            stream,
            write_buffer,
            ..
        } = self;
        let result: Result<(), io::Error> = stream.write_all(write_buffer).await;
        write_buffer.clear();
        if write_buffer.capacity() > MAX_RETAINED_WRITE_BUFFER_CAPACITY {
            write_buffer.shrink_to(DEFAULT_RETAINED_WRITE_BUFFER_CAPACITY);
        }
        result
    }

    /// Writes a serialized head stored in `write_buffer` followed by `body` using vectored I/O.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Uncompressed response body bytes transmitted directly without copying.
    ///
    /// # Returns
    ///
    /// - `Result<(), ResponseError>` - Ok once both head and body are fully written.
    async fn write_vectored_head_and_body(&mut self, body: &[u8]) -> Result<(), ResponseError> {
        let Self {
            stream,
            write_buffer,
            ..
        } = self;
        let head_len: usize = write_buffer.len();
        let total_len: usize = head_len + body.len();
        let mut written_total: usize = 0;
        let result: io::Result<()> = future::poll_fn(|cx: &mut Context<'_>| {
            while written_total < total_len {
                let poll: Poll<io::Result<usize>> = if written_total < head_len {
                    let slices: [IoSlice<'_>; 2] = [
                        IoSlice::new(&write_buffer[written_total..]),
                        IoSlice::new(body),
                    ];
                    Pin::new(&mut **stream).poll_write_vectored(cx, &slices)
                } else {
                    Pin::new(&mut **stream).poll_write(cx, &body[written_total - head_len..])
                };
                match poll {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(written)) => {
                        written_total += written;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            Poll::Ready(Ok(()))
        })
        .await;
        write_buffer.clear();
        Ok(result?)
    }

    /// Flushes any coalesced outbound bytes accumulated during HTTP pipelining.
    ///
    /// # Returns
    ///
    /// - `Result<(), ResponseError>` - Ok on success or when nothing is buffered.
    #[inline(always)]
    pub async fn try_flush_write_buffer(&mut self) -> Result<(), ResponseError> {
        Ok(self.flush_write_buffer_io().await?)
    }

    /// Shuts the transport down.
    ///
    /// The transport itself is crate-internal, so a caller that needs to
    /// close the connection reaches it through this method rather than
    /// through the field.
    ///
    /// # Returns
    ///
    /// - `Result<(), io::Error>` - Whether the transport shut down.
    #[inline(always)]
    pub async fn shutdown(&mut self) -> Result<(), io::Error> {
        self.flush_write_buffer_io().await?;
        self.get_mut_stream().shutdown().await
    }

    /// Checks if the connection should be kept alive.
    ///
    /// This method evaluates whether the connection should remain open based on
    /// the closed state and the keep_alive parameter.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether keep-alive is enabled for the request.
    ///
    /// # Returns
    ///
    /// - `bool` - True if the connection should be kept alive, otherwise false.
    #[inline(always)]
    pub fn is_keep_alive(&self, keep_alive: bool) -> bool {
        !self.get_closed() && keep_alive
    }

    /// Copies `src` into a pooled read buffer at byte offset `offset`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Minimum requested buffer capacity.
    /// - `usize` - Destination offset inside the pooled buffer.
    /// - `&[u8]` - Source bytes to copy.
    ///
    /// # Returns
    ///
    /// - `Vec<u8>` - Pooled read buffer containing `src` at `offset..offset + src.len()`.
    #[cold]
    #[inline(never)]
    fn copy_to_pooled_read_buf(buffer_size: usize, offset: usize, src: &[u8]) -> Vec<u8> {
        let mut pooled: Vec<u8> = take_read_buffer(buffer_size.max(offset + src.len()));
        pooled[offset..offset + src.len()].copy_from_slice(src);
        pooled
    }

    /// Parses the HTTP request content from the stream into the given request.
    ///
    /// The request is reset first, then filled in place so its existing
    /// allocations are reused across keep-alive requests.
    ///
    /// # Arguments
    ///
    /// - `&mut Request` - The request object to fill.
    /// - `Option<RequestFraming>` - Pre-parsed request framing from leftover bytes, if any.
    ///
    /// # Returns
    ///
    /// - `Result<(), RequestError>` - Ok on success, or an error if parsing fails.
    async fn fill_http_from_stream(
        &mut self,
        request: &mut Request,
        pre_parsed_framing: Option<RequestFraming>,
    ) -> Result<(), RequestError> {
        if pre_parsed_framing.is_none() {
            let Stream {
                recycled_headers,
                parsed_keep_alive,
                ..
            } = self;
            request.reset_preserving_headers(recycled_headers);
            *parsed_keep_alive = None;
        }
        let config: RequestConfig = *self.get_request_config();
        let buffer_size: usize = config.get_buffer_size();
        // Fast path: when no pipelined leftover bytes exist, read directly into an
        // uninitialized stack buffer inside `poll_fn` (zero future size overhead,
        // zero idle connection memory, zero `READ_BUFFER_POOL` TLS churn).
        let start: usize = self.get_leftover_start();
        let end: usize = self.get_leftover_end();
        if pre_parsed_framing.is_none() && start >= end {
            if !self.get_write_buffer().is_empty() {
                self.flush_write_buffer_io().await?;
            }
            let read_cap: usize = if buffer_size >= DEFAULT_BUFFER_SIZE {
                STACK_READ_BUF_SIZE
            } else {
                buffer_size.clamp(1, STACK_READ_BUF_SIZE)
            };
            let fast_outcome: FastHttpRead = {
                let Stream {
                    stream,
                    line_buffer,
                    line_target_start,
                    line_target_end,
                    parsed_keep_alive,
                    recycled_headers,
                    ..
                } = self;
                line_buffer.clear();
                *line_target_start = 0;
                *line_target_end = 0;
                future::poll_fn(|cx: &mut Context<'_>| {
                    let mut stack_buf: [MaybeUninit<u8>; STACK_READ_BUF_SIZE] =
                        [const { MaybeUninit::uninit() }; STACK_READ_BUF_SIZE];
                    let mut read_buf: ReadBuf<'_> = ReadBuf::uninit(&mut stack_buf[..read_cap]);
                    match Pin::new(&mut **stream).poll_read(cx, &mut read_buf) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Err(error)) => Poll::Ready(Err(RequestError::from(error))),
                        Poll::Ready(Ok(())) => {
                            let filled: &[u8] = read_buf.filled();
                            let filled_len: usize = filled.len();
                            if filled_len == 0 {
                                return Poll::Ready(Err(RequestError::ClientClosedConnection(
                                    HttpStatus::BadRequest,
                                )));
                            }
                            match request.parse_http_head_from_slice(
                                filled,
                                &config,
                                line_buffer,
                                recycled_headers,
                            ) {
                                Err(error) => Poll::Ready(Err(error)),
                                Ok(Some((
                                    RequestFraming::Fixed(content_size),
                                    consumed,
                                    t_start,
                                    t_end,
                                    keep_alive,
                                ))) => {
                                    *line_target_start = t_start;
                                    *line_target_end = t_end;
                                    *parsed_keep_alive = Some(keep_alive);
                                    let avail: usize = filled_len - consumed;
                                    if content_size <= avail {
                                        if content_size > 0 {
                                            let body: &mut Vec<u8> = request.get_mut_body();
                                            body.clear();
                                            body.extend_from_slice(
                                                &filled[consumed..consumed + content_size],
                                            );
                                        }
                                        let after_body: usize = consumed + content_size;
                                        if after_body < filled_len {
                                            let pooled: Vec<u8> = Self::copy_to_pooled_read_buf(
                                                buffer_size,
                                                after_body,
                                                &filled[after_body..filled_len],
                                            );
                                            Poll::Ready(Ok(FastHttpRead::CompleteWithLeftover(
                                                pooled, after_body, filled_len,
                                            )))
                                        } else {
                                            Poll::Ready(Ok(FastHttpRead::Complete))
                                        }
                                    } else {
                                        let pooled: Vec<u8> = if avail > 0 {
                                            Self::copy_to_pooled_read_buf(
                                                buffer_size,
                                                0,
                                                &filled[consumed..filled_len],
                                            )
                                        } else {
                                            Vec::new()
                                        };
                                        Poll::Ready(Ok(FastHttpRead::BodyPending(
                                            RequestFraming::Fixed(content_size),
                                            pooled,
                                            avail,
                                        )))
                                    }
                                }
                                Ok(Some((
                                    RequestFraming::Chunked,
                                    consumed,
                                    t_start,
                                    t_end,
                                    keep_alive,
                                ))) => {
                                    *line_target_start = t_start;
                                    *line_target_end = t_end;
                                    *parsed_keep_alive = Some(keep_alive);
                                    let avail: usize = filled_len - consumed;
                                    let pooled: Vec<u8> = if avail > 0 {
                                        Self::copy_to_pooled_read_buf(
                                            buffer_size,
                                            0,
                                            &filled[consumed..filled_len],
                                        )
                                    } else {
                                        Vec::new()
                                    };
                                    Poll::Ready(Ok(FastHttpRead::BodyPending(
                                        RequestFraming::Chunked,
                                        pooled,
                                        avail,
                                    )))
                                }
                                Ok(None) => {
                                    let pooled: Vec<u8> =
                                        Self::copy_to_pooled_read_buf(buffer_size, 0, filled);
                                    Poll::Ready(Ok(FastHttpRead::IncompleteHead(
                                        pooled, filled_len,
                                    )))
                                }
                            }
                        }
                    }
                })
                .await?
            };
            match fast_outcome {
                FastHttpRead::Complete => return Ok(()),
                FastHttpRead::CompleteWithLeftover(pooled, leftover_start, leftover_end) => {
                    self.set_leftover(pooled);
                    self.set_leftover_start(leftover_start);
                    self.set_leftover_end(leftover_end);
                    return Ok(());
                }
                FastHttpRead::BodyPending(framing, pooled, avail) => {
                    return Box::pin(self.fill_http_from_stream_slow(
                        request,
                        Some(framing),
                        pooled,
                        0,
                        avail,
                    ))
                    .await;
                }
                FastHttpRead::IncompleteHead(pooled, filled_len) => {
                    return Box::pin(
                        self.fill_http_from_stream_slow(request, None, pooled, 0, filled_len),
                    )
                    .await;
                }
            }
        }
        let buffer: Vec<u8> = mem::take(self.get_mut_leftover());
        self.set_leftover_start(0);
        self.set_leftover_end(0);
        Box::pin(self.fill_http_from_stream_slow(request, pre_parsed_framing, buffer, start, end))
            .await
    }

    /// Outlined slow path for multi-read HTTP/1.1 heads, chunked transfers, and streaming request bodies.
    ///
    /// Keeping this fallback behind `Box::pin` shrinks the hot keep-alive connection future so
    /// single-read requests stay compact in L1 cache.
    ///
    /// # Arguments
    ///
    /// - `&mut Request` - The request object to fill.
    /// - `Option<RequestFraming>` - Pre-parsed framing when the head already completed.
    /// - `Vec<u8>` - Pooled read buffer carrying any buffered bytes.
    /// - `usize` - Start offset of unread bytes in `buffer`.
    /// - `usize` - End offset of unread bytes in `buffer`.
    ///
    /// # Returns
    ///
    /// - `Result<(), RequestError>` - Ok on success, or an error if parsing fails.
    #[cold]
    async fn fill_http_from_stream_slow(
        &mut self,
        request: &mut Request,
        mut pre_parsed_framing: Option<RequestFraming>,
        mut buffer: Vec<u8>,
        mut start: usize,
        mut end: usize,
    ) -> Result<(), RequestError> {
        let config: RequestConfig = *self.get_request_config();
        let buffer_size: usize = config.get_buffer_size();
        let max_path_size: usize = config.get_max_path_size();
        if pre_parsed_framing.is_none() {
            if !self.get_write_buffer().is_empty() {
                self.flush_write_buffer_io().await?;
            }
            if start > 0 {
                buffer.copy_within(start..end, 0);
                end -= start;
                start = 0;
            }
            let target_len: usize = if buffer_size >= DEFAULT_BUFFER_SIZE {
                STACK_READ_BUF_SIZE
            } else {
                buffer_size.max(1)
            };
            if buffer.len() < target_len {
                buffer.resize(target_len, 0);
            }
            if end < buffer.len() {
                let stream_ref: &mut Box<dyn Transport> = self.get_mut_stream();
                let filled_delta: usize = future::poll_fn(|cx: &mut Context<'_>| {
                    let mut read_buf: ReadBuf<'_> = ReadBuf::new(&mut buffer[end..]);
                    match Pin::new(&mut **stream_ref).poll_read(cx, &mut read_buf) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Err(error)) => Poll::Ready(Err(RequestError::from(error))),
                        Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
                    }
                })
                .await?;
                if filled_delta > 0 {
                    end += filled_delta;
                    let Stream {
                        line_buffer,
                        line_target_start,
                        line_target_end,
                        parsed_keep_alive,
                        recycled_headers,
                        ..
                    } = self;
                    line_buffer.clear();
                    *line_target_start = 0;
                    *line_target_end = 0;
                    match request.parse_http_head_from_slice(
                        &buffer[..end],
                        &config,
                        line_buffer,
                        recycled_headers,
                    )? {
                        Some((
                            RequestFraming::Fixed(content_size),
                            consumed,
                            t_start,
                            t_end,
                            keep_alive,
                        )) => {
                            *line_target_start = t_start;
                            *line_target_end = t_end;
                            *parsed_keep_alive = Some(keep_alive);
                            let avail: usize = end - consumed;
                            if content_size <= avail {
                                if content_size > 0 {
                                    let body: &mut Vec<u8> = request.get_mut_body();
                                    body.clear();
                                    body.extend_from_slice(
                                        &buffer[consumed..consumed + content_size],
                                    );
                                }
                                let next_start: usize = consumed + content_size;
                                if next_start < end {
                                    self.set_leftover(buffer);
                                    self.set_leftover_start(next_start);
                                    self.set_leftover_end(end);
                                } else {
                                    return_read_buffer(buffer);
                                }
                                return Ok(());
                            }
                            start = consumed;
                            pre_parsed_framing = Some(RequestFraming::Fixed(content_size));
                        }
                        Some((RequestFraming::Chunked, consumed, t_start, t_end, keep_alive)) => {
                            *line_target_start = t_start;
                            *line_target_end = t_end;
                            *parsed_keep_alive = Some(keep_alive);
                            start = consumed;
                            pre_parsed_framing = Some(RequestFraming::Chunked);
                        }
                        None => {}
                    }
                }
            }
        }
        // Any fallback past this point may await socket reads; flush buffered responses first.
        if !self.get_write_buffer().is_empty() {
            self.flush_write_buffer_io().await?;
        }
        // Split the borrow of the stream: the reader takes the transport, the
        // line buffers are separate fields, so both can be held at once.
        let Stream {
            stream,
            line_buffer,
            header_line_buffer,
            line_target_start,
            line_target_end,
            ..
        } = self;
        let mut reader: PooledReader<'_> = PooledReader::new(stream, buffer, buffer_size);
        reader.set_start(start);
        reader.set_end(end);
        let framing: RequestFraming = match pre_parsed_framing {
            Some(framing) => framing,
            None => {
                line_buffer.clear();
                *line_target_start = 0;
                *line_target_end = 0;
                let max_request_line: usize = if max_path_size == DEFAULT_LOW_SECURITY_MAX_PATH_SIZE
                {
                    usize::MAX
                } else {
                    max_path_size.saturating_add(HTTP_REQUEST_LINE_OVERHEAD)
                };
                let _: usize = read_http_line_bounded(
                    &mut reader,
                    line_buffer,
                    max_request_line,
                    RequestError::RequestTooLong(HttpStatus::URITooLong),
                )
                .await?;
                let (method, path, version): (Method, &str, HttpVersion) =
                    Request::get_http_first_line(line_buffer)?;
                Request::check_http_path_size(path, max_path_size)?;
                let (query_index, hash_index): (Option<usize>, Option<usize>) =
                    Request::find_path_separators(path);
                let query: &str = Request::get_http_query(path, query_index, hash_index);
                let max_query_count: usize = if max_path_size == DEFAULT_LOW_SECURITY_MAX_PATH_SIZE
                {
                    usize::MAX
                } else {
                    HTTP_MAX_QUERY_PARAM_COUNT
                };
                Request::fill_http_querys(query, request.get_mut_querys(), max_query_count)?;
                let path_slice: &str = Request::get_http_path(path, query_index, hash_index);
                request.get_mut_path().push_str(path_slice);
                request.set_version(version);
                let framing: RequestFraming = request
                    .get_http_headers(&mut reader, &config, header_line_buffer)
                    .await?;
                request.set_method(method);
                framing
            }
        };
        match framing {
            RequestFraming::Fixed(0) => {}
            RequestFraming::Fixed(content_size) => {
                let buffered: usize = reader.get_end() - reader.get_start();
                if content_size <= buffered {
                    let body: &mut Vec<u8> = request.get_mut_body();
                    body.clear();
                    let body_start: usize = reader.get_start();
                    body.extend_from_slice(
                        &reader.get_buffer()[body_start..body_start + content_size],
                    );
                    reader.set_start(body_start + content_size);
                } else {
                    if expects_http_continue(request) {
                        let transport: &mut Box<dyn Transport> = reader.get_mut_stream();
                        transport.write_all(HTTP_CONTINUE_RESPONSE).await?;
                        transport.flush().await?;
                    }
                    Request::fill_http_body(&mut reader, request.get_mut_body(), content_size)
                        .await?;
                }
            }
            RequestFraming::Chunked => {
                Box::pin(fill_chunked_request(&mut reader, request, &config)).await?;
            }
        }
        // Preserve bytes read ahead for the next pipelined request: they have
        // already left the socket and cannot be read again.
        let reader_start: usize = reader.get_start();
        let reader_end: usize = reader.get_end();
        let pending: Vec<u8> = if reader_start < reader_end {
            mem::take(reader.get_mut_buffer())
        } else {
            Vec::new()
        };
        drop(reader);
        let pending_start: usize = if pending.is_empty() { 0 } else { reader_start };
        let pending_end: usize = if pending.is_empty() { 0 } else { reader_end };
        self.set_leftover(pending);
        self.set_leftover_start(pending_start);
        self.set_leftover_end(pending_end);
        Ok(())
    }

    /// Attempts to parse one complete fixed-length HTTP/1.1 request synchronously from `leftover`.
    ///
    /// Avoids timer swapping and async state transitions on pipelined requests already in memory.
    ///
    /// # Arguments
    ///
    /// - `&mut Request` - The request object to reset and fill.
    ///
    /// # Returns
    ///
    /// - `Result<Option<RequestFraming>, RequestError>` - Completed or partial framing from leftover bytes, or `None` when head is incomplete.
    #[inline(always)]
    fn try_fill_http_from_leftover(
        &mut self,
        request: &mut Request,
    ) -> Result<Option<RequestFraming>, RequestError> {
        let start: usize = self.get_leftover_start();
        let end: usize = self.get_leftover_end();
        if start >= end {
            return Ok(None);
        }
        let config: RequestConfig = *self.get_request_config();
        let Stream {
            leftover,
            leftover_start,
            leftover_end,
            line_buffer,
            line_target_start,
            line_target_end,
            parsed_keep_alive,
            recycled_headers,
            ..
        } = self;
        request.reset_preserving_headers(recycled_headers);
        *parsed_keep_alive = None;
        line_buffer.clear();
        *line_target_start = 0;
        *line_target_end = 0;
        let slice: &[u8] = &leftover[start..end];
        match request.parse_http_head_from_slice(slice, &config, line_buffer, recycled_headers)? {
            Some((RequestFraming::Fixed(content_size), consumed, t_start, t_end, keep_alive)) => {
                *line_target_start = t_start;
                *line_target_end = t_end;
                *parsed_keep_alive = Some(keep_alive);
                let body_start: usize = start + consumed;
                let avail: usize = end - body_start;
                if content_size > avail {
                    *leftover_start = body_start;
                    return Ok(Some(RequestFraming::Fixed(content_size)));
                }
                if content_size > 0 {
                    let body: &mut Vec<u8> = request.get_mut_body();
                    body.clear();
                    body.extend_from_slice(&leftover[body_start..body_start + content_size]);
                }
                let next_start: usize = body_start + content_size;
                if next_start < end {
                    *leftover_start = next_start;
                } else {
                    *leftover_start = 0;
                    *leftover_end = 0;
                    return_read_buffer(mem::take(leftover));
                }
                Ok(Some(RequestFraming::Fixed(0)))
            }
            Some((RequestFraming::Chunked, consumed, t_start, t_end, keep_alive)) => {
                *line_target_start = t_start;
                *line_target_end = t_end;
                *parsed_keep_alive = Some(keep_alive);
                *leftover_start = start + consumed;
                Ok(Some(RequestFraming::Chunked))
            }
            None => Ok(None),
        }
    }

    /// Parses an HTTP request from a TCP stream into the given request.
    ///
    /// The request is reset and filled in place, reusing its allocations.
    /// An HTTP/1.1 continue expectation can write an interim response after
    /// header validation and before waiting for the body. A chunked body is
    /// decoded, with trailers discarded and its content length normalized.
    /// If the timeout is DEFAULT_LOW_SECURITY_READ_TIMEOUT_MS, no timeout is applied.
    ///
    /// # Arguments
    ///
    /// - `&mut Request` - The request object to reset and fill.
    ///
    /// # Returns
    ///
    /// - `Result<(), RequestError>` - Ok on success, or an error if parsing fails.
    pub async fn try_fill_http_request(
        &mut self,
        request: &mut Request,
    ) -> Result<(), RequestError> {
        if self.get_closed() {
            return Err(RequestError::ServerClosedConnection(HttpStatus::BadRequest));
        }
        let pre_parsed_framing: Option<RequestFraming> =
            match self.try_fill_http_from_leftover(request)? {
                Some(RequestFraming::Fixed(0)) => return Ok(()),
                other => other,
            };
        let timeout_ms: u64 = self.get_request_config().get_read_timeout_ms();
        if timeout_ms == DEFAULT_LOW_SECURITY_READ_TIMEOUT_MS {
            return self
                .fill_http_from_stream(request, pre_parsed_framing)
                .await;
        }
        let duration: Duration = Duration::from_millis(timeout_ms);
        let mut timer_slot: Option<Pin<Box<Sleep>>> = {
            let Stream { read_timer, .. } = self;
            match mem::replace(read_timer, StreamTimer::None) {
                StreamTimer::Sleep(sleep) => Some(sleep),
                StreamTimer::None | StreamTimer::WsHeartbeat(_) => None,
            }
        };
        let outcome: Option<Result<(), RequestError>> = {
            let mut reading: Pin<&mut _> =
                pin!(self.fill_http_from_stream(request, pre_parsed_framing));
            poll_with_timeout(reading.as_mut(), &mut timer_slot, duration).await
        };
        let Stream { read_timer, .. } = self;
        *read_timer = match timer_slot {
            Some(sleep) => StreamTimer::Sleep(sleep),
            None => StreamTimer::None,
        };
        match outcome {
            Some(result) => result,
            None => Err(RequestError::ReadTimeout(HttpStatus::RequestTimeout)),
        }
    }

    /// Parses an HTTP request from a TCP stream.
    ///
    /// Wraps the stream in a buffered reader and delegates to `http_from_reader`.
    /// If the timeout is DEFAULT_LOW_SECURITY_READ_TIMEOUT_MS, no timeout is applied.
    ///
    /// # Returns
    ///
    /// - `Result<Request, RequestError>` - The parsed request or an error.
    pub async fn try_get_http_request(&mut self) -> Result<Request, RequestError> {
        let mut request: Request = Request::default();
        self.try_fill_http_request(&mut request).await?;
        Ok(request)
    }

    /// Sends an RFC 6455 Pong frame using a zero-allocation stack buffer.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Unmasked Ping payload bytes (`<= 125` bytes per RFC 6455).
    ///
    /// # Returns
    ///
    /// - `Result<(), RequestError>` - `Ok(())` on write and flush, or transport error.
    #[cold]
    async fn send_ws_pong(&mut self, payload: &[u8]) -> Result<(), RequestError> {
        let len: usize = payload.len();
        let mut pong: [u8; WS_PONG_STACK_CAP] = [0u8; WS_PONG_STACK_CAP];
        pong[0] = WS_PONG_FIRST_BYTE;
        pong[1] = len as u8;
        pong[2..2 + len].copy_from_slice(payload);
        self.try_send(&pong[..2 + len]).await?;
        self.try_flush().await?;
        Ok(())
    }

    /// Parses a WebSocket request from a TCP stream.
    ///
    /// Uses a zero-idle-buffer pooled read fast path and a runtime-shared staggered heartbeat wheel
    /// for long-lived idle connections while preserving RFC 6455 framing, ping/pong, and timeouts.
    ///
    /// # Returns
    ///
    /// - `Result<Vec<u8>, RequestError>` - The parsed WebSocket request or an error.
    pub async fn try_get_websocket_request(&mut self) -> Result<Vec<u8>, RequestError> {
        if self.get_closed() {
            return self.reset_websocket_state_on_error(Err(RequestError::ServerClosedConnection(
                HttpStatus::BadRequest,
            )));
        }
        if !self.get_write_buffer().is_empty() {
            let flush_res: Result<(), RequestError> = self
                .flush_write_buffer_io()
                .await
                .map_err(RequestError::from);
            self.reset_websocket_state_on_error(flush_res)?;
        }
        if self.get_line_buffer().capacity() > 0 {
            self.set_line_buffer(String::new());
        }
        if self.get_header_line_buffer().capacity() > 0 {
            self.set_header_line_buffer(String::new());
        }
        let leftover_start: usize = self.get_leftover_start();
        let leftover_end: usize = self.get_leftover_end();
        if leftover_start < leftover_end {
            let leftover: Vec<u8> = mem::take(self.get_mut_leftover());
            self.set_leftover_start(0);
            self.set_leftover_end(0);
            let unread: Vec<u8> = leftover[leftover_start..leftover_end].to_vec();
            return_read_buffer(leftover);
            self.set_websocket_state(Some(Box::new(WebSocketReadState {
                buffer: unread,
                ..WebSocketReadState::default()
            })));
        }
        let read_timeout_ms: u64 = self.get_request_config().get_read_timeout_ms();
        let adjusted_timeout_opt: Option<u64> =
            if read_timeout_ms == DEFAULT_LOW_SECURITY_READ_TIMEOUT_MS {
                None
            } else {
                Some((read_timeout_ms >> 1) + (read_timeout_ms & 1))
            };
        loop {
            let parsed: Result<WebSocketParseStep, RequestError> =
                self.try_parse_websocket_request();
            match self.reset_websocket_state_on_error(parsed)? {
                WebSocketParseStep::Message(body) => return Ok(body),
                WebSocketParseStep::Ping(payload) => {
                    let send_res: Result<(), RequestError> =
                        Box::pin(self.send_ws_pong(&payload)).await;
                    self.reset_websocket_state_on_error(send_res)?;
                    continue;
                }
                WebSocketParseStep::NeedMore | WebSocketParseStep::Eof => {}
            }
            let step: Result<WebSocketParseStep, RequestError> =
                self.read_next_websocket_step(adjusted_timeout_opt).await;
            match self.reset_websocket_state_on_error(step)? {
                WebSocketParseStep::Message(body) => return Ok(body),
                WebSocketParseStep::Ping(payload) => {
                    let send_res: Result<(), RequestError> =
                        Box::pin(self.send_ws_pong(&payload)).await;
                    self.reset_websocket_state_on_error(send_res)?;
                }
                WebSocketParseStep::NeedMore => {}
                WebSocketParseStep::Eof => {
                    return self.reset_websocket_state_on_error(Err(
                        RequestError::IncompleteWebSocketFrame(HttpStatus::BadRequest),
                    ));
                }
            }
        }
    }

    /// Discards cached parsing state only after an operation completes with an error.
    ///
    /// # Arguments
    ///
    /// - `Result<T, RequestError>` - The completed parsing or reading operation.
    ///
    /// # Returns
    ///
    /// - `Result<T, RequestError>` - The unchanged result after releasing failed parsing state.
    #[inline(always)]
    fn reset_websocket_state_on_error<T>(
        &mut self,
        result: Result<T, RequestError>,
    ) -> Result<T, RequestError> {
        if result.is_err() {
            let Stream {
                websocket_state,
                ws_client_response,
                ..
            } = self;
            drop(websocket_state.take());
            *ws_client_response = true;
        }
        result
    }

    /// Parses buffered frames without discarding incomplete or subsequent input.
    ///
    /// Enforces RFC 6455 control frame constraints, continuation sequencing, UTF-8 validity
    /// for text messages, close-code validity, and the configured `max_body_size` cap.
    ///
    /// # Returns
    ///
    /// - `Result<WebSocketParseStep, RequestError>` - A complete message, a ping requiring pong, pending input, or a protocol error.
    fn try_parse_websocket_request(&mut self) -> Result<WebSocketParseStep, RequestError> {
        let max_body_size: usize = self.get_request_config().get_max_body_size();
        let Stream {
            websocket_state,
            ws_client_response,
            ..
        } = self;
        loop {
            let next_frame: Option<WebSocketFrame> = {
                let Some(state) = websocket_state.as_deref_mut() else {
                    return Ok(WebSocketParseStep::NeedMore);
                };
                let WebSocketReadState { buffer, cursor, .. }: &mut WebSocketReadState = state;
                match WebSocketFrame::decode_ws_frame_checked(&buffer[*cursor..], max_body_size)? {
                    Some((frame, consumed)) => {
                        *ws_client_response = true;
                        *cursor += consumed;
                        if *cursor >= buffer.len() {
                            *cursor = 0;
                            *buffer = Vec::new();
                        } else if *cursor >= MAX_POOLED_READ_BUFFER_SIZE {
                            buffer.drain(..*cursor);
                            *cursor = 0;
                        }
                        Some(frame)
                    }
                    None => None,
                }
            };
            let Some(frame) = next_frame else {
                release_empty_ws_state(websocket_state);
                return Ok(WebSocketParseStep::NeedMore);
            };
            if let Some(step) = process_ws_frame(frame, max_body_size, websocket_state)? {
                release_empty_ws_state(websocket_state);
                return Ok(step);
            }
        }
    }

    /// Handles a short sub-second WebSocket read timeout using a connection-scoped `Sleep` timer.
    ///
    /// Kept cold and boxed out of the primary future so idle WebSocket tasks do not reserve inline `Sleep` space.
    ///
    /// # Arguments
    ///
    /// - `Duration` - Adjusted short timeout interval (`< 1000` ms).
    ///
    /// # Returns
    ///
    /// - `Result<WebSocketParseStep, RequestError>` - Parsed step, heartbeat probe, or timeout error.
    #[cold]
    async fn read_ws_step_short_timeout(
        &mut self,
        duration: Duration,
    ) -> Result<WebSocketParseStep, RequestError> {
        let mut timer_slot: Option<Pin<Box<Sleep>>> = {
            let Stream { read_timer, .. } = self;
            match mem::replace(read_timer, StreamTimer::None) {
                StreamTimer::Sleep(sleep) => Some(sleep),
                StreamTimer::None | StreamTimer::WsHeartbeat(_) => None,
            }
        };
        let outcome: Option<Result<WebSocketParseStep, RequestError>> = {
            let Stream {
                stream,
                request_config,
                websocket_state,
                ws_client_response,
                ..
            } = self;
            let mut reading: Pin<&mut _> = pin!(future::poll_fn(|cx: &mut Context<'_>| {
                poll_websocket_transport_step(
                    stream,
                    request_config,
                    websocket_state,
                    ws_client_response,
                    cx,
                )
            }));
            poll_with_timeout(reading.as_mut(), &mut timer_slot, duration).await
        };
        let Stream { read_timer, .. } = self;
        *read_timer = match timer_slot {
            Some(sleep) => StreamTimer::Sleep(sleep),
            None => StreamTimer::None,
        };
        match outcome {
            Some(result) => result,
            None => self.handle_ws_heartbeat_tick().await,
        }
    }

    /// Sends an RFC 6455 Ping probe on idle timeout, or fails with [`RequestError::ReadTimeout`].
    ///
    /// Kept cold and boxed out of the primary read future to minimize idle WebSocket future size.
    ///
    /// # Returns
    ///
    /// - `Result<WebSocketParseStep, RequestError>` - `NeedMore` after ping, or `ReadTimeout`.
    #[cold]
    async fn handle_ws_heartbeat_tick(&mut self) -> Result<WebSocketParseStep, RequestError> {
        let Stream {
            ws_client_response, ..
        } = self;
        if !*ws_client_response {
            return Err(RequestError::ReadTimeout(HttpStatus::RequestTimeout));
        }
        *ws_client_response = false;
        self.try_send(&PING_FRAME).await?;
        Ok(WebSocketParseStep::NeedMore)
    }

    /// Reads the next WebSocket step with optional shared-wheel or short-timeout heartbeat handling.
    ///
    /// # Arguments
    ///
    /// - `Option<u64>` - Adjusted ping timeout interval in milliseconds, or `None` when disabled.
    ///
    /// # Returns
    ///
    /// - `Result<WebSocketParseStep, RequestError>` - Parsed step, heartbeat probe, EOF, or error.
    async fn read_next_websocket_step(
        &mut self,
        adjusted_timeout_opt: Option<u64>,
    ) -> Result<WebSocketParseStep, RequestError> {
        if let Some(timeout_ms) = adjusted_timeout_opt
            && timeout_ms < WS_HEARTBEAT_MIN_WHEEL_MS
        {
            return Box::pin(self.read_ws_step_short_timeout(Duration::from_millis(timeout_ms)))
                .await;
        }
        {
            let Stream {
                stream,
                request_config,
                websocket_state,
                ws_client_response,
                read_timer,
                ..
            } = self;
            let mut reading: Pin<&mut _> = pin!(future::poll_fn(|cx: &mut Context<'_>| {
                poll_websocket_transport_step(
                    stream,
                    request_config,
                    websocket_state,
                    ws_client_response,
                    cx,
                )
            }));
            let Some(timeout_ms) = adjusted_timeout_opt else {
                return reading.await;
            };
            match read_timer {
                StreamTimer::WsHeartbeat(rx) => {
                    select! {
                        biased;
                        step = reading.as_mut() => return step,
                        _ = rx.changed() => {}
                    }
                }
                slot => {
                    let mut rx: Receiver<u64> = subscribe_ws_heartbeat(timeout_ms);
                    select! {
                        biased;
                        step = reading.as_mut() => {
                            *slot = StreamTimer::WsHeartbeat(rx);
                            return step;
                        }
                        _ = rx.changed() => {}
                    }
                    *slot = StreamTimer::WsHeartbeat(rx);
                }
            }
        }
        Box::pin(self.handle_ws_heartbeat_tick()).await
    }

    /// Sends data over the stream.
    ///
    /// # Arguments
    ///
    /// - `D` - The data to send, which must implement `AsRef<[u8]>`.
    ///
    /// # Returns
    ///
    /// - `Result<(), ResponseError>` - Result indicating success or failure.
    pub async fn try_send<D>(&mut self, data: D) -> Result<(), ResponseError>
    where
        D: AsRef<[u8]>,
    {
        if self.get_closed() {
            return Err(ResponseError::ConnectionClosed);
        }
        let bytes: &[u8] = data.as_ref();
        let has_pipelined: bool = self.get_leftover_start() < self.get_leftover_end();
        if has_pipelined
            && self.get_write_buffer().len().saturating_add(bytes.len())
                <= PIPELINED_WRITE_FLUSH_THRESHOLD
        {
            self.get_mut_write_buffer().extend_from_slice(bytes);
            return Ok(());
        }
        if !self.get_write_buffer().is_empty() {
            self.get_mut_write_buffer().extend_from_slice(bytes);
            return Box::pin(self.try_flush_write_buffer()).await;
        }
        Ok(self.get_mut_stream().write_all(bytes).await?)
    }

    /// Sends data over the stream.
    ///
    /// # Arguments
    ///
    /// - `D` - The data to send, which must implement `AsRef<[u8]>`.
    ///
    /// # Panics
    ///
    /// Panics if the write operation fails.
    pub async fn send<D>(&mut self, data: D)
    where
        D: AsRef<[u8]>,
    {
        self.try_send(data).await.unwrap();
    }

    /// Serializes and sends an HTTP [`Response`] using the stream's reusable outbound buffer.
    ///
    /// Avoids per-response `Vec<u8>` heap allocation and coalesces writes across
    /// pipelined HTTP/1.1 requests already buffered in `leftover`.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - The response to serialize and send.
    ///
    /// # Returns
    ///
    /// - `Result<(), ResponseError>` - Result indicating success or failure.
    #[inline(always)]
    pub async fn try_send_response(
        &mut self,
        response: &mut Response,
    ) -> Result<(), ResponseError> {
        if self.get_closed() {
            return Err(ResponseError::ConnectionClosed);
        }
        let supports_direct: bool = {
            let Self {
                supports_direct_response,
                ..
            } = self;
            *supports_direct_response
        };
        if supports_direct && self.get_write_buffer().is_empty() {
            let direct: Option<io::Result<()>> = future::poll_fn(|cx: &mut Context<'_>| {
                match Pin::new(&mut **self.get_mut_stream())
                    .poll_write_response(cx, response, false)
                {
                    Some(Poll::Ready(res)) => Poll::Ready(Some(res)),
                    Some(Poll::Pending) => Poll::Pending,
                    None => Poll::Ready(None),
                }
            })
            .await;
            if let Some(res) = direct {
                return Ok(res?);
            }
        }
        let has_pipelined: bool = self.get_leftover_start() < self.get_leftover_end();
        if !has_pipelined && self.get_write_buffer().is_empty() {
            let mut stack_buf: [MaybeUninit<u8>; STACK_RESPONSE_BUF_CAP] =
                [const { MaybeUninit::uninit() }; STACK_RESPONSE_BUF_CAP];
            if let Some(written) = response.try_write_fast_http11_200_into_slice(&mut stack_buf) {
                // SAFETY: `0..written` bytes were initialized by `try_write_fast_http11_200_into_slice`.
                let wire: &[u8] = unsafe { RawCast::uninit_slice_assume_init(&stack_buf, written) };
                return Ok(self.get_mut_stream().write_all(wire).await?);
            }
            if response.get_body().len() >= VECTORED_BODY_THRESHOLD
                && self.get_stream().is_write_vectored()
                && response.try_build_head_for_vectored(self.get_mut_write_buffer())
            {
                return self.write_vectored_head_and_body(response.get_body()).await;
            }
        }
        if self.get_write_buffer().capacity() == 0
            && let Some(pooled) = take_write_buffer()
        {
            self.set_write_buffer(pooled);
        }
        response.build_into(self.get_mut_write_buffer());
        if has_pipelined && self.get_write_buffer().len() < PIPELINED_WRITE_FLUSH_THRESHOLD {
            return Ok(());
        }
        self.try_flush_write_buffer().await
    }

    /// Serializes and sends the header-only `HEAD` form of [`Response`] using the stream's reusable buffer.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - The response whose status line and headers will be sent.
    ///
    /// # Returns
    ///
    /// - `Result<(), ResponseError>` - Result indicating success or failure.
    #[inline(always)]
    pub async fn try_send_response_head(
        &mut self,
        response: &mut Response,
    ) -> Result<(), ResponseError> {
        if self.get_closed() {
            return Err(ResponseError::ConnectionClosed);
        }
        let supports_direct: bool = {
            let Self {
                supports_direct_response,
                ..
            } = self;
            *supports_direct_response
        };
        if supports_direct && self.get_write_buffer().is_empty() {
            let direct: Option<io::Result<()>> = future::poll_fn(|cx: &mut Context<'_>| {
                match Pin::new(&mut **self.get_mut_stream()).poll_write_response(cx, response, true)
                {
                    Some(Poll::Ready(res)) => Poll::Ready(Some(res)),
                    Some(Poll::Pending) => Poll::Pending,
                    None => Poll::Ready(None),
                }
            })
            .await;
            if let Some(res) = direct {
                return Ok(res?);
            }
        }
        if self.get_write_buffer().capacity() == 0
            && let Some(pooled) = take_write_buffer()
        {
            self.set_write_buffer(pooled);
        }
        response.build_head_into(self.get_mut_write_buffer());
        let has_pipelined: bool = self.get_leftover_start() < self.get_leftover_end();
        if has_pipelined && self.get_write_buffer().len() < PIPELINED_WRITE_FLUSH_THRESHOLD {
            return Ok(());
        }
        self.try_flush_write_buffer().await
    }

    /// Sends multiple data.
    ///
    /// # Arguments
    ///
    /// - `I` - The data list to send, which must implement `IntoIterator<Item = D>` with
    ///   `D` requiring the `AsRef<[u8]>` bound.
    ///
    /// # Returns
    ///
    /// - `Result<(), ResponseError>` - Result indicating success or failure.
    pub async fn try_send_list<I, D>(&mut self, data_iter: I) -> Result<(), ResponseError>
    where
        I: IntoIterator<Item = D>,
        D: AsRef<[u8]>,
    {
        if self.get_closed() {
            return Err(ResponseError::ConnectionClosed);
        }
        self.try_flush_write_buffer().await?;
        let stream: &mut Box<dyn Transport> = self.get_mut_stream();
        for data in data_iter {
            stream.write_all(data.as_ref()).await?;
        }
        Ok(())
    }

    /// Sends multiple data.
    ///
    /// # Arguments
    ///
    /// - `I` - The data list to send, which must implement `IntoIterator<Item = D>` with
    ///   `D` requiring the `AsRef<[u8]>` bound.
    ///
    /// # Panics
    ///
    /// Panics if any write operation fails.
    pub async fn send_list<I, D>(&mut self, data_iter: I)
    where
        I: IntoIterator<Item = D>,
        D: AsRef<[u8]>,
    {
        self.try_send_list(data_iter).await.unwrap();
    }

    /// Flushes all buffered data to the stream.
    ///
    /// # Returns
    ///
    /// - `Result<(), ResponseError>` - Result indicating success or failure.
    pub async fn try_flush(&mut self) -> Result<(), ResponseError> {
        if self.get_closed() {
            return Err(ResponseError::ConnectionClosed);
        }
        self.try_flush_write_buffer().await?;
        Ok(self.get_mut_stream().flush().await?)
    }

    /// Flushes all buffered data to the stream.
    ///
    /// # Panics
    ///
    /// Panics if the flush operation fails.
    pub async fn flush(&mut self) {
        self.try_flush().await.unwrap();
    }

    /// Returns whether lazy WebSocket frame-parser state is currently allocated.
    #[cfg(test)]
    pub(crate) fn has_websocket_state(&self) -> bool {
        self.websocket_state.is_some()
    }
}
