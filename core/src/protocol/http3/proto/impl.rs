use super::*;

/// Inherent implementation of [`H3ConnCell`].
impl H3ConnCell {
    /// Creates a new unowned lock-free cell wrapping a `quinn-proto` connection.
    ///
    /// # Arguments
    ///
    /// - `Connection` - Accepted `quinn-proto` QUIC connection.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready lock-free QUIC connection cell.
    pub(crate) fn new(proto: Connection) -> Self {
        Self {
            owner_thread: AtomicUsize::new(0),
            uni_ready: AtomicBool::new(false),
            driver_busy: AtomicBool::new(false),
            inner: UnsafeCell::new(H3ConnInner {
                proto,
                blocked_readers: HashMap::new(),
                blocked_writers: HashMap::new(),
                accept_bi_waker: None,
                accept_uni_waker: None,
                endpoint_waker: None,
                closed: false,
                dirty_transmit: false,
            }),
        }
    }

    /// Cold contention fallback spinning until `owner_thread` transitions from `0` to `tid`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Current thread tag attempting to claim ownership.
    #[cold]
    #[inline(never)]
    fn acquire_owner_slow(&self, tid: usize) {
        let Self { owner_thread, .. } = self;
        while owner_thread
            .compare_exchange_weak(
                0,
                tid,
                sync::atomic::Ordering::Acquire,
                sync::atomic::Ordering::Relaxed,
            )
            .is_err()
        {
            thread::yield_now();
        }
    }

    /// Acquires exclusive thread ownership for the duration of one endpoint driver turn.
    ///
    /// # Returns
    ///
    /// - `H3ConnOwnerGuard<'_>` - RAII guard clearing `owner_thread` on drop.
    #[inline(always)]
    pub(crate) fn acquire_owner(&self) -> H3ConnOwnerGuard<'_> {
        let Self { owner_thread, .. } = self;
        let tid: usize = current_h3_thread_tag();
        if owner_thread
            .compare_exchange(
                0,
                tid,
                sync::atomic::Ordering::Acquire,
                sync::atomic::Ordering::Relaxed,
            )
            .is_err()
        {
            self.acquire_owner_slow(tid);
        }
        H3ConnOwnerGuard { cell: self }
    }

    /// Acquires mutable access to [`H3ConnInner`], bypassing atomic RMWs when already owned by this thread.
    ///
    /// # Returns
    ///
    /// - `H3ConnLockGuard<'_>` - Mutable guard over the underlying [`H3ConnInner`].
    #[inline(always)]
    pub(crate) fn lock(&self) -> H3ConnLockGuard<'_> {
        let Self { owner_thread, .. } = self;
        let tid: usize = current_h3_thread_tag();
        let acquired_owner: bool = if owner_thread.load(sync::atomic::Ordering::Relaxed) == tid {
            false
        } else {
            self.acquire_owner_slow(tid);
            true
        };
        H3ConnLockGuard {
            cell: self,
            acquired_owner,
        }
    }

    /// Outlined cold path releasing out-of-band cell ownership and waking the endpoint driver when needed.
    #[cold]
    #[inline(never)]
    pub(super) fn release_owner_slow(&self) {
        let Self {
            owner_thread,
            inner,
            ..
        } = self;
        // SAFETY: Caller acquired exclusive `owner_thread` ownership before invoking this helper.
        let wake_ep: Option<Waker> = unsafe {
            let state: &mut H3ConnInner = &mut *inner.get();
            if state.dirty_transmit {
                state.endpoint_waker.clone()
            } else {
                None
            }
        };
        owner_thread.store(0, sync::atomic::Ordering::Release);
        if let Some(waker) = wake_ep {
            waker.wake();
        }
    }
}

// SAFETY: `H3ConnCell` synchronizes exclusive thread access through `owner_thread` (`Acquire`/`Release`)
// before any dereference of `borrowed` or `inner`.
unsafe impl Send for H3ConnCell {}
// SAFETY: `H3ConnCell` synchronizes exclusive thread access through `owner_thread` (`Acquire`/`Release`)
// before any dereference of `borrowed` or `inner`.
unsafe impl Sync for H3ConnCell {}

// SAFETY: `H3MacosRecvScratch` is owned exclusively by one endpoint driver task; its internal pointers
// reference only heap-pinned allocations (`addrs`, `raw_iovs`, and sibling `recv_buf`) owned by that task.
#[cfg(target_os = "macos")]
unsafe impl Send for H3MacosRecvScratch {}

/// Inherent implementation of [`H3ConnOwnerGuard`].
impl H3ConnOwnerGuard<'_> {
    /// Returns direct mutable access to [`H3ConnInner`] while no stream futures are being polled.
    ///
    /// # Returns
    ///
    /// - `&mut H3ConnInner` - Exclusive mutable reference to the connection state.
    #[inline(always)]
    pub(crate) fn get_mut(&mut self) -> &mut H3ConnInner {
        let Self { cell } = self;
        // SAFETY: `H3ConnOwnerGuard` holds exclusive thread ownership of `cell`, and `&mut self`
        // prevents any overlapping borrow inside the endpoint driver.
        unsafe { &mut *cell.inner.get() }
    }
}

/// Releases thread ownership of [`H3ConnCell`] when exiting a driver turn.
impl Drop for H3ConnOwnerGuard<'_> {
    /// Clears `owner_thread` with `Release` ordering.
    #[inline(always)]
    fn drop(&mut self) {
        let Self { cell } = self;
        cell.owner_thread.store(0, sync::atomic::Ordering::Release);
    }
}

/// Implements [`Deref`] for [`H3ConnLockGuard`].
impl Deref for H3ConnLockGuard<'_> {
    type Target = H3ConnInner;

    /// Returns a shared reference to the protected [`H3ConnInner`].
    ///
    /// # Returns
    ///
    /// - `&Self::Target` - Shared reference to connection state.
    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        let Self { cell, .. } = self;
        // SAFETY: This guard exclusively owns mutable access while live.
        unsafe { &*cell.inner.get() }
    }
}

/// Implements [`DerefMut`] for [`H3ConnLockGuard`].
impl DerefMut for H3ConnLockGuard<'_> {
    /// Returns a mutable reference to the protected [`H3ConnInner`].
    ///
    /// # Returns
    ///
    /// - `&mut Self::Target` - Mutable reference to connection state.
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        let Self { cell, .. } = self;
        // SAFETY: This guard exclusively owns mutable access while live.
        unsafe { &mut *cell.inner.get() }
    }
}

/// Releases [`H3ConnLockGuard`] and wakes the endpoint driver if out-of-band I/O queued transmits.
impl Drop for H3ConnLockGuard<'_> {
    /// Clears `borrowed` and releases `owner_thread` if acquired by this guard.
    #[inline(always)]
    fn drop(&mut self) {
        let Self {
            cell,
            acquired_owner,
        } = self;
        if *acquired_owner {
            cell.release_owner_slow();
        }
    }
}

/// Inherent implementation of [`H3ConnInner`].
impl H3ConnInner {
    /// Wakes every parked reader, writer, and stream acceptor waker on connection close.
    pub(crate) fn wake_all(&mut self) {
        let Self {
            blocked_readers,
            blocked_writers,
            accept_bi_waker,
            accept_uni_waker,
            ..
        } = self;
        for (_, waker) in blocked_readers.drain() {
            waker.wake();
        }
        for (_, waker) in blocked_writers.drain() {
            waker.wake();
        }
        if let Some(waker) = accept_bi_waker.take() {
            waker.wake();
        }
        if let Some(waker) = accept_uni_waker.take() {
            waker.wake();
        }
    }
}

/// Inherent implementation of [`H3QuicConn`].
impl H3QuicConn {
    /// Wraps an existing [`Arc<H3ConnCell>`] as an [`H3QuicConn`] handle.
    ///
    /// # Arguments
    ///
    /// - `Arc<H3ConnCell>` - Shared connection cell.
    ///
    /// # Returns
    ///
    /// - `Self` - Lightweight connection handle.
    #[inline(always)]
    pub(crate) fn from_cell(cell: Arc<H3ConnCell>) -> Self {
        Self { cell }
    }

    /// Closes the QUIC connection immediately with an application error code and reason.
    ///
    /// # Arguments
    ///
    /// - `VarInt` - HTTP/3 application error code.
    /// - `&[u8]` - UTF-8 diagnostic close reason.
    pub(crate) fn close(&self, code: VarInt, reason: &[u8]) {
        let Self { cell } = self;
        let mut inner: H3ConnLockGuard<'_> = cell.lock();
        if !inner.closed {
            inner.closed = true;
            inner
                .proto
                .close(time::Instant::now(), code, Bytes::copy_from_slice(reason));
            inner.dirty_transmit = true;
            inner.wake_all();
        }
    }

    /// Opens a server-initiated unidirectional QUIC stream (used for the HTTP/3 control stream).
    ///
    /// # Returns
    ///
    /// - `Result<H3QuicSendStream, io::Error>` - Opened unidirectional send stream, or closed error.
    pub(crate) fn open_uni(&self) -> Result<H3QuicSendStream, io::Error> {
        let Self { cell } = self;
        let mut inner: H3ConnLockGuard<'_> = cell.lock();
        if inner.closed {
            return Err(io::Error::other(H3_PROTO_CONNECTION_CLOSED));
        }
        let Some(id) = inner.proto.streams().open(Dir::Uni) else {
            return Err(io::Error::other(H3_PROTO_STREAM_CLOSED));
        };
        Ok(H3QuicSendStream {
            cell: Arc::clone(cell),
            id,
            finished: false,
        })
    }

    /// Accepts the next peer bidirectional stream and reads its initial chunks under one cell lock.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - Task context.
    /// - `&mut [Bytes]` - Destination chunk array for the immediate zero-copy fast read.
    ///
    /// # Returns
    ///
    /// - `H3AcceptBiReadPoll` - Accepted stream ID paired with its immediate read result.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn poll_accept_bi_and_read_fast(
        &self,
        cx: &mut task::Context<'_>,
        bufs: &mut [Bytes],
    ) -> H3AcceptBiReadPoll {
        let Self { cell } = self;
        let mut inner: H3ConnLockGuard<'_> = cell.lock();
        if let Some(id) = inner.proto.streams().accept(Dir::Bi) {
            let read_poll: H3ReadChunksPoll = read_chunks_with_fin_locked(&mut inner, id, cx, bufs);
            return Poll::Ready(Ok((id, read_poll)));
        }
        if inner.closed {
            return Poll::Ready(Err(io::Error::other(H3_PROTO_CONNECTION_CLOSED)));
        }
        store_waker(&mut inner.accept_bi_waker, cx.waker());
        Poll::Pending
    }

    /// Polls for the next peer-initiated bidirectional QUIC stream ID without cloning `Arc`s.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - Task context.
    ///
    /// # Returns
    ///
    /// - `Poll<Result<StreamId, io::Error>>` - Accepted stream ID, `Pending`, or closed error.
    #[cfg(test)]
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn poll_accept_bi_id(
        &self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<StreamId, io::Error>> {
        let Self { cell } = self;
        let mut inner: H3ConnLockGuard<'_> = cell.lock();
        if let Some(id) = inner.proto.streams().accept(Dir::Bi) {
            return Poll::Ready(Ok(id));
        }
        if inner.closed {
            return Poll::Ready(Err(io::Error::other(H3_PROTO_CONNECTION_CLOSED)));
        }
        store_waker(&mut inner.accept_bi_waker, cx.waker());
        Poll::Pending
    }

    /// Polls for the next peer-initiated unidirectional QUIC stream.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - Task context.
    ///
    /// # Returns
    ///
    /// - `Poll<Result<H3QuicRecvStream, io::Error>>` - Accepted receive stream, `Pending`, or closed error.
    #[inline(always)]
    pub(crate) fn poll_accept_uni(
        &self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<H3QuicRecvStream, io::Error>> {
        let Self { cell } = self;
        let mut inner: H3ConnLockGuard<'_> = cell.lock();
        if let Some(id) = inner.proto.streams().accept(Dir::Uni) {
            return Poll::Ready(Ok(H3QuicRecvStream {
                cell: Arc::clone(cell),
                id,
                finished: false,
            }));
        }
        if inner.closed {
            return Poll::Ready(Err(io::Error::other(H3_PROTO_CONNECTION_CLOSED)));
        }
        store_waker(&mut inner.accept_uni_waker, cx.waker());
        Poll::Pending
    }

    /// Reports and clears whether peer unidirectional stream activity arrived since the last check.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when unidirectional streams should be polled.
    #[inline(always)]
    pub(crate) fn take_uni_ready(&self) -> bool {
        let Self { cell } = self;
        if !cell.uni_ready.load(sync::atomic::Ordering::Relaxed) {
            return false;
        }
        cell.uni_ready.store(false, sync::atomic::Ordering::Relaxed);
        true
    }

    /// Records whether the HTTP/3 connection driver has suspended in-flight request tasks.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` when at least one request future remains pending on the connection.
    #[inline(always)]
    pub(crate) fn set_driver_busy(&self, busy: bool) {
        let Self { cell } = self;
        cell.driver_busy
            .store(busy, sync::atomic::Ordering::Relaxed);
    }

    /// Creates a lightweight send-stream handle bound to `id` on this connection.
    ///
    /// # Arguments
    ///
    /// - `StreamId` - Bidirectional stream identifier.
    ///
    /// # Returns
    ///
    /// - `H3QuicSendStream` - Send half handle.
    #[inline(always)]
    pub(crate) fn send_stream(&self, id: StreamId) -> H3QuicSendStream {
        let Self { cell } = self;
        H3QuicSendStream {
            cell: Arc::clone(cell),
            id,
            finished: false,
        }
    }

    /// Performs one zero-copy fast-path read directly on `id` without cloning `Arc<H3ConnCell>`.
    ///
    /// # Arguments
    ///
    /// - `StreamId` - Bidirectional stream identifier.
    /// - `&mut task::Context<'_>` - Task context.
    /// - `&mut [Bytes]` - Destination chunk array.
    ///
    /// # Returns
    ///
    /// - `Poll<Result<(usize, bool), io::Error>>` - `(chunk_count, fin_seen)` or error.
    #[cfg(test)]
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn poll_read_chunks_with_fin_id(
        &self,
        id: StreamId,
        cx: &mut task::Context<'_>,
        bufs: &mut [Bytes],
    ) -> Poll<Result<(usize, bool), io::Error>> {
        let Self { cell } = self;
        poll_read_chunks_with_fin_cell(cell, id, cx, bufs)
    }

    /// Sends `STOP_SENDING` directly on `id` without constructing an owned [`H3QuicRecvStream`].
    ///
    /// # Arguments
    ///
    /// - `StreamId` - Bidirectional stream identifier.
    /// - `VarInt` - HTTP/3 application error code.
    pub(crate) fn stop_recv_id(&self, id: StreamId, error_code: VarInt) {
        let Self { cell } = self;
        let mut inner: H3ConnLockGuard<'_> = cell.lock();
        if !inner.blocked_readers.is_empty() {
            inner.blocked_readers.remove(&id);
        }
        if !inner.closed {
            let _: Result<(), _> = inner.proto.recv_stream(id).stop(error_code);
            inner.dirty_transmit = true;
        }
    }

    /// Creates a lightweight receive-stream handle bound to `id` on this connection.
    ///
    /// # Arguments
    ///
    /// - `StreamId` - Bidirectional stream identifier.
    ///
    /// # Returns
    ///
    /// - `H3QuicRecvStream` - Receive half handle.
    #[inline(always)]
    pub(crate) fn recv_stream(&self, id: StreamId) -> H3QuicRecvStream {
        let Self { cell } = self;
        H3QuicRecvStream {
            cell: Arc::clone(cell),
            id,
            finished: false,
        }
    }

    /// Accepts one peer-initiated bidirectional stream as `(H3QuicSendStream, H3QuicRecvStream)`.
    ///
    /// # Returns
    ///
    /// - `Result<(H3QuicSendStream, H3QuicRecvStream), io::Error>` - Accepted bidirectional stream pair.
    #[cfg(test)]
    pub(crate) async fn accept_bi(
        &self,
    ) -> Result<(H3QuicSendStream, H3QuicRecvStream), io::Error> {
        let id: StreamId = poll_fn(|cx: &mut task::Context<'_>| self.poll_accept_bi_id(cx)).await?;
        Ok((self.send_stream(id), self.recv_stream(id)))
    }

    /// Accepts one peer-initiated unidirectional stream.
    ///
    /// # Returns
    ///
    /// - `Result<H3QuicRecvStream, io::Error>` - Accepted unidirectional receive stream.
    #[cfg(test)]
    pub(crate) async fn accept_uni(&self) -> Result<H3QuicRecvStream, io::Error> {
        poll_fn(|cx: &mut task::Context<'_>| self.poll_accept_uni(cx)).await
    }

    /// Waits until the underlying QUIC connection transitions to closed.
    #[cfg(test)]
    pub(crate) async fn closed(&self) {
        poll_fn(|cx: &mut task::Context<'_>| -> Poll<()> {
            let Self { cell } = self;
            let mut inner: H3ConnLockGuard<'_> = cell.lock();
            if inner.closed {
                return Poll::Ready(());
            }
            store_waker(&mut inner.accept_bi_waker, cx.waker());
            Poll::Pending
        })
        .await;
    }
}

/// Inherent implementation of [`H3QuicSendStream`].
impl H3QuicSendStream {
    /// Rebinds this send handle in place to a new `StreamId` on the same connection without cloning `Arc`.
    ///
    /// # Arguments
    ///
    /// - `StreamId` - New QUIC stream identifier.
    #[inline(always)]
    pub(crate) fn rebind_same_conn(&mut self, id: StreamId) {
        let Self {
            id: slot_id,
            finished,
            ..
        } = self;
        *slot_id = id;
        *finished = false;
    }

    /// Reports whether this send handle belongs to the same [`H3ConnCell`] as `other`.
    ///
    /// # Arguments
    ///
    /// - `&Arc<H3ConnCell>` - Candidate connection cell.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when pointing to the same connection allocation.
    #[inline(always)]
    pub(crate) fn same_conn(&self, other: &Arc<H3ConnCell>) -> bool {
        let Self { cell, .. } = self;
        Arc::ptr_eq(cell, other)
    }

    /// Writes one complete `Bytes` chunk and sends QUIC `FIN` under a single cell lock and stream lookup.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - Task context for flow-control backpressure.
    /// - `&mut [Bytes; 1]` - Single wire chunk to transmit completely.
    ///
    /// # Returns
    ///
    /// - `Poll<Result<(), io::Error>>` - `Ready(Ok(()))` once written and finished, `Pending` on backpressure, or error.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn poll_write_single_chunk_and_finish(
        &mut self,
        cx: &mut task::Context<'_>,
        single: &mut [Bytes; 1],
    ) -> Poll<Result<(), io::Error>> {
        let Self { cell, id, finished } = self;
        let mut inner: H3ConnLockGuard<'_> = cell.lock();
        if inner.closed {
            return Poll::Ready(Err(io::Error::other(H3_PROTO_CONNECTION_CLOSED)));
        }
        let mut send: SendStream<'_> = inner.proto.send_stream(*id);
        let mut dirty: bool = false;
        let res: Poll<Result<(), io::Error>> = loop {
            match send.write_chunks(single) {
                Ok(written) => {
                    dirty = true;
                    if written.chunks == 1 {
                        let _: Result<(), _> = send.finish();
                        *finished = true;
                        break Poll::Ready(Ok(()));
                    }
                }
                Err(WriteError::Blocked) => break Poll::Pending,
                Err(WriteError::Stopped(_)) => {
                    break Poll::Ready(Err(io::Error::other(H3_PROTO_STREAM_STOPPED)));
                }
                Err(WriteError::ClosedStream) => {
                    break Poll::Ready(Err(io::Error::other(H3_PROTO_STREAM_CLOSED)));
                }
            }
        };
        if dirty {
            inner.dirty_transmit = true;
        }
        if res.is_pending() {
            inner.blocked_writers.insert(*id, cx.waker().clone());
        }
        res
    }

    /// Polls a zero-copy vectored chunk write directly onto `quinn_proto::SendStream::write_chunks`.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - Task context for flow-control backpressure.
    /// - `&mut [Bytes]` - Vectored wire chunks to write.
    ///
    /// # Returns
    ///
    /// - `Poll<Result<Written, io::Error>>` - Written count, `Pending` on flow-control block, or I/O error.
    #[inline(always)]
    pub(crate) fn poll_write_chunks(
        &mut self,
        cx: &mut task::Context<'_>,
        bufs: &mut [Bytes],
    ) -> Poll<Result<Written, io::Error>> {
        let Self { cell, id, .. } = self;
        let mut inner: H3ConnLockGuard<'_> = cell.lock();
        if inner.closed {
            return Poll::Ready(Err(io::Error::other(H3_PROTO_CONNECTION_CLOSED)));
        }
        match inner.proto.send_stream(*id).write_chunks(bufs) {
            Ok(written) => {
                inner.dirty_transmit = true;
                Poll::Ready(Ok(written))
            }
            Err(WriteError::Blocked) => {
                inner.blocked_writers.insert(*id, cx.waker().clone());
                Poll::Pending
            }
            Err(WriteError::Stopped(_)) => {
                Poll::Ready(Err(io::Error::other(H3_PROTO_STREAM_STOPPED)))
            }
            Err(WriteError::ClosedStream) => {
                Poll::Ready(Err(io::Error::other(H3_PROTO_STREAM_CLOSED)))
            }
        }
    }

    /// Writes `buf` completely onto this QUIC send stream.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Bytes to transmit.
    ///
    /// # Returns
    ///
    /// - `Result<(), io::Error>` - `Ok(())` once all bytes are queued, or I/O error.
    pub(crate) async fn write_all(&mut self, buf: &[u8]) -> Result<(), io::Error> {
        let mut offset: usize = 0;
        let total: usize = buf.len();
        poll_fn(
            |cx: &mut task::Context<'_>| -> Poll<Result<(), io::Error>> {
                while offset < total {
                    let Self { cell, id, .. } = self;
                    let mut inner: H3ConnLockGuard<'_> = cell.lock();
                    if inner.closed {
                        return Poll::Ready(Err(io::Error::other(H3_PROTO_CONNECTION_CLOSED)));
                    }
                    match inner.proto.send_stream(*id).write(&buf[offset..]) {
                        Ok(n) => {
                            inner.dirty_transmit = true;
                            offset += n;
                        }
                        Err(WriteError::Blocked) => {
                            inner.blocked_writers.insert(*id, cx.waker().clone());
                            return Poll::Pending;
                        }
                        Err(WriteError::Stopped(_)) => {
                            return Poll::Ready(Err(io::Error::other(H3_PROTO_STREAM_STOPPED)));
                        }
                        Err(WriteError::ClosedStream) => {
                            return Poll::Ready(Err(io::Error::other(H3_PROTO_STREAM_CLOSED)));
                        }
                    }
                }
                Poll::Ready(Ok(()))
            },
        )
        .await
    }

    /// Sends a QUIC `FIN` bit on this stream without dropping the handle.
    #[inline(always)]
    pub(crate) fn finish(&mut self) {
        let Self { cell, id, finished } = self;
        if *finished {
            return;
        }
        *finished = true;
        let mut inner: H3ConnLockGuard<'_> = cell.lock();
        if !inner.closed {
            let _: Result<(), _> = inner.proto.send_stream(*id).finish();
            inner.dirty_transmit = true;
        }
    }

    /// Resets this send stream with `code`.
    ///
    /// # Arguments
    ///
    /// - `VarInt` - HTTP/3 reset error code.
    pub(crate) fn reset(&mut self, code: VarInt) {
        let Self { cell, id, finished } = self;
        if *finished {
            return;
        }
        *finished = true;
        let mut inner: H3ConnLockGuard<'_> = cell.lock();
        if !inner.blocked_writers.is_empty() {
            inner.blocked_writers.remove(id);
        }
        if !inner.closed {
            let _: Result<(), _> = inner.proto.send_stream(*id).reset(code);
            inner.dirty_transmit = true;
        }
    }
}

/// Ensures an unfinished send stream sends `FIN` when dropped.
impl Drop for H3QuicSendStream {
    /// Finalizes the stream if not already finished or reset.
    #[inline(always)]
    fn drop(&mut self) {
        self.finish();
    }
}

/// Inherent implementation of [`H3QuicRecvStream`].
impl H3QuicRecvStream {
    /// Performs a single zero-copy poll reading up to `bufs.len()` chunks plus immediate `FIN` status.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - Task context.
    /// - `&mut [Bytes]` - Destination chunk array.
    ///
    /// # Returns
    ///
    /// - `Poll<Result<(usize, bool), io::Error>>` - `(chunk_count, fin_seen)` or error.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn poll_read_chunks_with_fin(
        &mut self,
        cx: &mut task::Context<'_>,
        bufs: &mut [Bytes],
    ) -> Poll<Result<(usize, bool), io::Error>> {
        let Self { cell, id, finished } = self;
        if *finished {
            return Poll::Ready(Ok((0, true)));
        }
        match poll_read_chunks_with_fin_cell(cell, *id, cx, bufs) {
            Poll::Ready(Ok((count, fin_seen))) => {
                if fin_seen {
                    *finished = true;
                }
                Poll::Ready(Ok((count, fin_seen)))
            }
            Poll::Ready(Err(err)) => {
                *finished = true;
                Poll::Ready(Err(err))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Reads the next single chunk up to `max_length` bytes asynchronously.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum chunk byte length.
    ///
    /// # Returns
    ///
    /// - `Result<Option<Chunk>, io::Error>` - Next chunk, `None` on FIN, or I/O error.
    pub(crate) async fn read_chunk(
        &mut self,
        max_length: usize,
    ) -> Result<Option<Chunk>, io::Error> {
        poll_fn(
            |cx: &mut task::Context<'_>| -> Poll<Result<Option<Chunk>, io::Error>> {
                let Self { cell, id, finished } = self;
                if *finished {
                    return Poll::Ready(Ok(None));
                }
                let mut inner: H3ConnLockGuard<'_> = cell.lock();
                let (step, should_tx): (Result<Option<Option<Chunk>>, io::Error>, bool) = {
                    let mut should_tx: bool = false;
                    let res: Result<Option<Option<Chunk>>, io::Error> =
                        match inner.proto.recv_stream(*id).read(true) {
                            Ok(mut chunks) => {
                                let out: Result<Option<Option<Chunk>>, io::Error> =
                                    match chunks.next(max_length) {
                                        Ok(Some(chunk)) => Ok(Some(Some(chunk))),
                                        Ok(None) => Ok(Some(None)),
                                        Err(ReadError::Blocked) => Ok(None),
                                        Err(ReadError::Reset(_)) => {
                                            Err(io::Error::other(H3_PROTO_STREAM_RESET))
                                        }
                                    };
                                should_tx = chunks.finalize().should_transmit();
                                out
                            }
                            Err(
                                ReadableError::ClosedStream | ReadableError::IllegalOrderedRead,
                            ) => Ok(Some(None)),
                        };
                    (res, should_tx)
                };
                if should_tx {
                    inner.dirty_transmit = true;
                }
                match step {
                    Ok(Some(Some(chunk))) => Poll::Ready(Ok(Some(chunk))),
                    Ok(Some(None)) => {
                        *finished = true;
                        Poll::Ready(Ok(None))
                    }
                    Ok(None) => {
                        if inner.closed {
                            *finished = true;
                            return Poll::Ready(Err(io::Error::other(H3_PROTO_CONNECTION_CLOSED)));
                        }
                        inner.blocked_readers.insert(*id, cx.waker().clone());
                        Poll::Pending
                    }
                    Err(err) => {
                        *finished = true;
                        Poll::Ready(Err(err))
                    }
                }
            },
        )
        .await
    }

    /// Reads available bytes into `buf`, returning `Ok(None)` on clean FIN.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination slice.
    ///
    /// # Returns
    ///
    /// - `Result<Option<usize>, io::Error>` - Bytes read, `None` on FIN, or I/O error.
    pub(crate) async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, io::Error> {
        match self.read_chunk(buf.len()).await? {
            Some(chunk) => {
                let len: usize = chunk.bytes.len();
                buf[..len].copy_from_slice(&chunk.bytes);
                Ok(Some(len))
            }
            None => Ok(None),
        }
    }

    /// Reads exactly `buf.len()` bytes or returns an error on premature EOF.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination slice to fill completely.
    ///
    /// # Returns
    ///
    /// - `Result<(), io::Error>` - `Ok(())` when filled, or I/O error.
    pub(crate) async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), io::Error> {
        let mut offset: usize = 0;
        while offset < buf.len() {
            let Some(n) = self.read(&mut buf[offset..]).await? else {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    H3_PROTO_STREAM_CLOSED,
                ));
            };
            offset += n;
        }
        Ok(())
    }

    /// Sends `STOP_SENDING` with `error_code` and discards any buffered unread data.
    ///
    /// # Arguments
    ///
    /// - `VarInt` - HTTP/3 application error code.
    pub(crate) fn stop(&mut self, error_code: VarInt) {
        let Self { cell, id, finished } = self;
        if *finished {
            return;
        }
        *finished = true;
        let mut inner: H3ConnLockGuard<'_> = cell.lock();
        if !inner.blocked_readers.is_empty() {
            inner.blocked_readers.remove(id);
        }
        if !inner.closed {
            let _: Result<(), _> = inner.proto.recv_stream(*id).stop(error_code);
            inner.dirty_transmit = true;
        }
    }
}

/// Ensures an abandoned receive stream releases its flow-control state cleanly on drop.
impl Drop for H3QuicRecvStream {
    /// Issues `STOP_SENDING(0)` when dropped before reading to EOF.
    #[inline(always)]
    fn drop(&mut self) {
        let Self { finished, .. } = self;
        if !*finished {
            self.stop(VarInt::from_u32(0));
        }
    }
}
