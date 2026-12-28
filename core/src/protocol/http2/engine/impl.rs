use super::*;

/// Inherent implementation of [`H2ConnCell`].
impl H2ConnCell {
    /// Creates a new unowned lock-free cell wrapping `shared`.
    ///
    /// # Arguments
    ///
    /// - `H2ConnShared` - Initial HTTP/2 connection shared state.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready lock-free HTTP/2 connection cell.
    pub(crate) fn new(shared: H2ConnShared) -> Self {
        Self {
            owner_thread: AtomicUsize::new(0),
            inner: UnsafeCell::new(shared),
        }
    }

    /// Cold contention fallback spinning until `owner_thread` transitions from `0` to `tid`.
    ///
    /// Outlined so hot `acquire_owner` and `lock` call sites stay compact in L1 instruction cache.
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

    /// Acquires exclusive thread ownership for the duration of one `serve_h2_connection` poll.
    ///
    /// # Returns
    ///
    /// - `H2ConnOwnerGuard<'_>` - RAII guard clearing `owner_thread` on drop.
    #[inline(always)]
    pub(crate) fn acquire_owner(&self) -> H2ConnOwnerGuard<'_> {
        let Self { owner_thread, .. } = self;
        let tid: usize = current_h2_thread_tag();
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
        H2ConnOwnerGuard { cell: self }
    }

    /// Acquires mutable access to [`H2ConnShared`], bypassing atomic RMWs when already owned by this thread.
    ///
    /// # Returns
    ///
    /// - `H2ConnLockGuard<'_>` - Mutable guard over the underlying [`H2ConnShared`].
    #[inline(always)]
    pub(crate) fn lock(&self) -> H2ConnLockGuard<'_> {
        let Self { owner_thread, .. } = self;
        let tid: usize = current_h2_thread_tag();
        let acquired_owner: bool = if owner_thread.load(sync::atomic::Ordering::Relaxed) == tid {
            false
        } else {
            self.acquire_owner_slow(tid);
            true
        };
        H2ConnLockGuard {
            cell: self,
            acquired_owner,
        }
    }
}

// SAFETY: `H2ConnCell` synchronizes exclusive thread access through `owner_thread` (`Acquire`/`Release`)
// before any dereference of `borrowed` or `inner`.
unsafe impl Send for H2ConnCell {}
// SAFETY: `H2ConnCell` synchronizes exclusive thread access through `owner_thread` (`Acquire`/`Release`)
// before any dereference of `borrowed` or `inner`.
unsafe impl Sync for H2ConnCell {}

/// Inherent implementation of [`H2ConnOwnerGuard`].
impl H2ConnOwnerGuard<'_> {
    /// Returns direct mutable access to [`H2ConnShared`] while no stream futures are being polled.
    ///
    /// # Returns
    ///
    /// - `&mut H2ConnShared` - Exclusive mutable reference to the shared connection state.
    #[inline(always)]
    pub(crate) fn get_mut(&mut self) -> &mut H2ConnShared {
        let Self { cell } = self;
        // SAFETY: `H2ConnOwnerGuard` holds exclusive thread ownership of `cell`, and `&mut self`
        // prevents any overlapping borrow inside `serve_h2_connection`.
        unsafe { &mut *cell.inner.get() }
    }
}

/// Releases thread ownership of [`H2ConnCell`] when exiting a `serve_h2_connection` poll.
impl Drop for H2ConnOwnerGuard<'_> {
    /// Clears `owner_thread` with `Release` ordering.
    #[inline(always)]
    fn drop(&mut self) {
        let Self { cell } = self;
        cell.owner_thread.store(0, sync::atomic::Ordering::Release);
    }
}

/// Implements [`Deref`] for [`H2ConnLockGuard`].
impl Deref for H2ConnLockGuard<'_> {
    type Target = H2ConnShared;

    /// Returns a shared reference to the protected [`H2ConnShared`].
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

/// Implements [`DerefMut`] for [`H2ConnLockGuard`].
impl DerefMut for H2ConnLockGuard<'_> {
    /// Returns a mutable reference to the protected [`H2ConnShared`].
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

/// Releases the mutable borrow (and thread ownership if acquired by this guard).
impl Drop for H2ConnLockGuard<'_> {
    /// Clears the borrow flag and releases `owner_thread` when this guard acquired it.
    #[inline(always)]
    fn drop(&mut self) {
        let Self {
            cell,
            acquired_owner,
        } = self;
        if *acquired_owner {
            cell.owner_thread.store(0, sync::atomic::Ordering::Release);
        }
    }
}

/// Inherent implementation of [`H2ConnShared`].
impl H2ConnShared {
    /// Creates a new shared HTTP/2 connection state pre-loaded with the server `SETTINGS`
    /// frame and initial connection-level `WINDOW_UPDATE`.
    ///
    /// # Arguments
    ///
    /// - `u32` - Advertised `SETTINGS_MAX_HEADER_LIST_SIZE`.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready connection shared state.
    pub(crate) fn new(max_header_list_size: u32) -> Self {
        let mut shared: Self = Self {
            out_buf: Vec::with_capacity(H2_OUT_BUF_INIT_CAP),
            out_pos: 0,
            conn_send_window: i64::from(H2_DEFAULT_WINDOW_SIZE),
            peer_initial_window_size: H2_DEFAULT_WINDOW_SIZE,
            peer_max_frame_size: H2_MIN_MAX_FRAME_SIZE,
            conn_recv_window: H2_INITIAL_CONNECTION_WINDOW_SIZE as usize,
            conn_recv_consumed: 0,
            send_streams: Vec::new(),
            recv_streams: Vec::new(),
            conn_send_waiters: Vec::new(),
            body_pool: Vec::new(),
            closed: false,
        };
        shared.write_initial_server_preface(max_header_list_size);
        shared
    }

    /// Appends a 9-byte HTTP/2 frame header to `out_buf`.
    ///
    /// # Arguments
    ///
    /// - `usize` - 24-bit payload length in bytes.
    /// - `u8` - Frame type byte.
    /// - `u8` - Frame flags byte.
    /// - `u32` - 31-bit stream identifier.
    #[inline(always)]
    pub(crate) fn write_frame_header(
        &mut self,
        len: usize,
        frame_type: u8,
        flags: u8,
        stream_id: u32,
    ) {
        let Self { out_buf, .. } = self;
        let len_u32: u32 = len as u32;
        let sid: u32 = stream_id & 0x7FFF_FFFF;
        let header: [u8; H2_FRAME_HEADER_LEN] = [
            ((len_u32 >> 16) & 0xFF) as u8,
            ((len_u32 >> 8) & 0xFF) as u8,
            (len_u32 & 0xFF) as u8,
            frame_type,
            flags,
            ((sid >> 24) & 0xFF) as u8,
            ((sid >> 16) & 0xFF) as u8,
            ((sid >> 8) & 0xFF) as u8,
            (sid & 0xFF) as u8,
        ];
        out_buf.extend_from_slice(&header);
    }

    /// Writes the server's initial `SETTINGS` frame and connection `WINDOW_UPDATE` into `out_buf`.
    ///
    /// # Arguments
    ///
    /// - `u32` - Advertised `SETTINGS_MAX_HEADER_LIST_SIZE`.
    fn write_initial_server_preface(&mut self, max_header_list_size: u32) {
        let settings: [(u16, u32); 4] = [
            (H2_SETTING_MAX_CONCURRENT_STREAMS, H2_MAX_CONCURRENT_STREAMS),
            (
                H2_SETTING_INITIAL_WINDOW_SIZE,
                H2_INITIAL_STREAM_WINDOW_SIZE,
            ),
            (H2_SETTING_MAX_FRAME_SIZE, H2_MAX_FRAME_SIZE),
            (H2_SETTING_MAX_HEADER_LIST_SIZE, max_header_list_size),
        ];
        self.write_frame_header(settings.len() * 6, H2_FRAME_SETTINGS, 0, 0);
        {
            let Self { out_buf, .. } = self;
            for (id, val) in settings {
                out_buf.extend_from_slice(&id.to_be_bytes());
                out_buf.extend_from_slice(&val.to_be_bytes());
            }
        }
        let conn_delta: u32 =
            H2_INITIAL_CONNECTION_WINDOW_SIZE.saturating_sub(H2_DEFAULT_WINDOW_SIZE as u32);
        self.write_window_update(0, conn_delta);
    }

    /// Appends an empty `SETTINGS` ACK frame to `out_buf`.
    #[cold]
    #[inline(never)]
    pub(crate) fn write_settings_ack(&mut self) {
        self.write_frame_header(0, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0);
    }

    /// Appends a `PING` ACK frame echoing the peer's 8-byte opaque payload.
    ///
    /// # Arguments
    ///
    /// - `&[u8; 8]` - Opaque ping payload from the client.
    #[cold]
    #[inline(never)]
    pub(crate) fn write_ping_ack(&mut self, opaque: &[u8; 8]) {
        self.write_frame_header(8, H2_FRAME_PING, H2_FLAG_ACK, 0);
        let Self { out_buf, .. } = self;
        out_buf.extend_from_slice(opaque);
    }

    /// Appends a `WINDOW_UPDATE` frame for `stream_id` (`0` for connection level).
    ///
    /// # Arguments
    ///
    /// - `u32` - Target stream identifier (`0` for connection).
    /// - `u32` - Positive 31-bit window increment.
    #[inline(always)]
    pub(crate) fn write_window_update(&mut self, stream_id: u32, increment: u32) {
        self.write_frame_header(4, H2_FRAME_WINDOW_UPDATE, 0, stream_id);
        let Self { out_buf, .. } = self;
        out_buf.extend_from_slice(&(increment & 0x7FFF_FFFF).to_be_bytes());
    }

    /// Appends a `RST_STREAM` frame for `stream_id`.
    ///
    /// # Arguments
    ///
    /// - `u32` - Target stream identifier.
    /// - `u32` - RFC 9113 error code.
    #[cold]
    #[inline(never)]
    pub(crate) fn write_rst_stream(&mut self, stream_id: u32, error_code: u32) {
        self.write_frame_header(4, H2_FRAME_RST_STREAM, 0, stream_id);
        let Self { out_buf, .. } = self;
        out_buf.extend_from_slice(&error_code.to_be_bytes());
    }

    /// Appends a `GOAWAY` frame announcing `last_stream_id` and `error_code`.
    ///
    /// # Arguments
    ///
    /// - `u32` - Highest processed client stream identifier.
    /// - `u32` - RFC 9113 error code.
    #[cold]
    #[inline(never)]
    pub(crate) fn write_goaway(&mut self, last_stream_id: u32, error_code: u32) {
        self.write_frame_header(8, H2_FRAME_GOAWAY, 0, 0);
        let Self { out_buf, .. } = self;
        out_buf.extend_from_slice(&(last_stream_id & 0x7FFF_FFFF).to_be_bytes());
        out_buf.extend_from_slice(&error_code.to_be_bytes());
    }

    /// Appends a `HEADERS` frame (splitting into `CONTINUATION` frames if `block` exceeds `peer_max_frame_size`).
    ///
    /// # Arguments
    ///
    /// - `u32` - Target stream identifier.
    /// - `&[u8]` - Encoded HPACK header block bytes.
    /// - `bool` - Whether `END_STREAM` must be set on the `HEADERS` frame.
    #[inline(always)]
    pub(crate) fn write_headers_block(&mut self, stream_id: u32, block: &[u8], end_stream: bool) {
        let max_frame: usize = {
            let Self {
                peer_max_frame_size,
                ..
            } = self;
            *peer_max_frame_size
        };
        let end_flag: u8 = if end_stream { H2_FLAG_END_STREAM } else { 0 };
        if block.len() <= max_frame {
            self.write_frame_header(
                block.len(),
                H2_FRAME_HEADERS,
                H2_FLAG_END_HEADERS | end_flag,
                stream_id,
            );
            let Self { out_buf, .. } = self;
            out_buf.extend_from_slice(block);
            return;
        }
        self.write_frame_header(max_frame, H2_FRAME_HEADERS, end_flag, stream_id);
        {
            let Self { out_buf, .. } = self;
            out_buf.extend_from_slice(&block[..max_frame]);
        }
        let mut offset: usize = max_frame;
        while offset < block.len() {
            let take: usize = (block.len() - offset).min(max_frame);
            let flags: u8 = if offset + take == block.len() {
                H2_FLAG_END_HEADERS
            } else {
                0
            };
            self.write_frame_header(take, H2_FRAME_CONTINUATION, flags, stream_id);
            let Self { out_buf, .. } = self;
            out_buf.extend_from_slice(&block[offset..offset + take]);
            offset += take;
        }
    }

    /// Pops a recycled body buffer from the connection-local pool or creates an empty `Vec`.
    ///
    /// # Returns
    ///
    /// - `Vec<u8>` - Cleared byte buffer ready for request body collection.
    #[inline(always)]
    pub(crate) fn take_body_buf(&mut self) -> Vec<u8> {
        let Self { body_pool, .. } = self;
        let mut buf: Vec<u8> = body_pool.pop().unwrap_or_default();
        buf.clear();
        buf
    }

    /// Returns a bounded body buffer back to the connection-local pool.
    ///
    /// # Arguments
    ///
    /// - `Vec<u8>` - Buffer to recycle.
    #[inline(always)]
    pub(crate) fn return_body_buf(&mut self, mut buf: Vec<u8>) {
        let Self { body_pool, .. } = self;
        if buf.capacity() > 0
            && buf.capacity() <= MAX_POOLED_BUFFER_CAPACITY
            && body_pool.len() < H2_CONN_BODY_POOL_CAP
        {
            buf.clear();
            body_pool.push(buf);
        }
    }

    /// Registers a newly opened streaming or backpressured outbound stream.
    ///
    /// # Arguments
    ///
    /// - `u32` - HTTP/2 stream identifier.
    #[inline(always)]
    pub(crate) fn register_send_stream(&mut self, stream_id: u32) {
        let Self {
            send_streams,
            peer_initial_window_size,
            ..
        } = self;
        send_streams.push(H2SendStreamEntry {
            stream_id,
            send_window: i64::from(*peer_initial_window_size),
            reset: false,
            waker: None,
        });
    }

    /// Removes `stream_id` from `send_streams` once completed or reset.
    ///
    /// # Arguments
    ///
    /// - `u32` - HTTP/2 stream identifier.
    #[inline(always)]
    pub(crate) fn remove_send_stream(&mut self, stream_id: u32) {
        let Self { send_streams, .. } = self;
        if let Some(pos) = send_streams
            .iter()
            .position(|entry: &H2SendStreamEntry| entry.stream_id == stream_id)
        {
            let _: H2SendStreamEntry = send_streams.swap_remove(pos);
        }
    }

    /// Removes `stream_id` from `recv_streams` and recycles its body buffer.
    ///
    /// # Arguments
    ///
    /// - `u32` - HTTP/2 stream identifier.
    #[inline(always)]
    pub(crate) fn remove_recv_stream(&mut self, stream_id: u32) {
        let removed: Option<Vec<u8>> = {
            let Self { recv_streams, .. } = self;
            recv_streams
                .iter()
                .position(|entry: &H2RecvStreamEntry| entry.stream_id == stream_id)
                .map(|pos: usize| recv_streams.swap_remove(pos).body)
        };
        if let Some(buf) = removed {
            self.return_body_buf(buf);
        }
    }

    /// Applies a `SETTINGS_INITIAL_WINDOW_SIZE` delta to all active outbound streams.
    ///
    /// # Arguments
    ///
    /// - `i64` - Signed difference (`new_initial - old_initial`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when all updated windows remain `<= H2_MAX_WINDOW_SIZE`.
    #[cold]
    #[inline(never)]
    pub(crate) fn apply_peer_initial_window_delta(&mut self, delta: i64) -> bool {
        let Self { send_streams, .. } = self;
        for entry in send_streams.iter_mut() {
            let next: i64 = entry.send_window + delta;
            if next > H2_MAX_WINDOW_SIZE {
                return false;
            }
            entry.send_window = next;
            if delta > 0
                && let Some(waker) = entry.waker.take()
            {
                waker.wake();
            }
        }
        true
    }

    /// Wakes all tasks waiting on connection send window or outbound buffer drainage.
    #[cold]
    #[inline(never)]
    pub(crate) fn wake_conn_senders(&mut self) {
        let Self {
            conn_send_waiters, ..
        } = self;
        for waker in conn_send_waiters.drain(..) {
            waker.wake();
        }
    }

    /// Marks `stream_id` reset by peer and wakes any waiting reader or writer task.
    ///
    /// # Arguments
    ///
    /// - `u32` - Reset HTTP/2 stream identifier.
    pub(crate) fn mark_stream_reset(&mut self, stream_id: u32) {
        let Self {
            recv_streams,
            send_streams,
            ..
        } = self;
        if let Some(recv) = recv_streams
            .iter_mut()
            .find(|entry: &&mut H2RecvStreamEntry| entry.stream_id == stream_id)
        {
            recv.reset = true;
            if let Some(waker) = recv.waker.take() {
                waker.wake();
            }
        }
        if let Some(send) = send_streams
            .iter_mut()
            .find(|entry: &&mut H2SendStreamEntry| entry.stream_id == stream_id)
        {
            send.reset = true;
            if let Some(waker) = send.waker.take() {
                waker.wake();
            }
        }
    }

    /// Marks the connection closed and wakes every pending stream reader and writer.
    pub(crate) fn mark_closed(&mut self) {
        let Self {
            closed,
            recv_streams,
            send_streams,
            conn_send_waiters,
            ..
        } = self;
        *closed = true;
        for recv in recv_streams.iter_mut() {
            recv.reset = true;
            if let Some(waker) = recv.waker.take() {
                waker.wake();
            }
        }
        for send in send_streams.iter_mut() {
            send.reset = true;
            if let Some(waker) = send.waker.take() {
                waker.wake();
            }
        }
        for waker in conn_send_waiters.drain(..) {
            waker.wake();
        }
    }

    /// Frames up to `data.len()` response bytes as `DATA` frames respecting connection and stream windows.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - Task context used to register wakers on backpressure.
    /// - `u32` - Active outbound stream identifier.
    /// - `&[u8]` - Payload bytes to frame (may be empty when emitting bare `END_STREAM`).
    /// - `bool` - Whether `END_STREAM` must be set once all of `data` is written.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - Number of payload bytes accepted, or `Pending` on flow control.
    pub(crate) fn poll_write_data(
        &mut self,
        cx: &mut task::Context<'_>,
        stream_id: u32,
        data: &[u8],
        is_final: bool,
    ) -> Poll<io::Result<usize>> {
        let is_closed: bool = {
            let Self { closed, .. } = self;
            *closed
        };
        if is_closed {
            return Poll::Ready(Err(io::Error::other(MISSING_SEND_CAPACITY)));
        }
        if data.is_empty() {
            if is_final {
                self.write_frame_header(0, H2_FRAME_DATA, H2_FLAG_END_STREAM, stream_id);
                self.remove_send_stream(stream_id);
            }
            return Poll::Ready(Ok(0));
        }
        let pending_out: usize = {
            let Self {
                out_buf, out_pos, ..
            } = self;
            out_buf.len().saturating_sub(*out_pos)
        };
        if pending_out >= H2_MAX_SEND_BUFFER_SIZE {
            let Self {
                conn_send_waiters, ..
            } = self;
            conn_send_waiters.push(cx.waker().clone());
            return Poll::Pending;
        }
        let Some(entry_pos) = ({
            let Self { send_streams, .. } = self;
            send_streams
                .iter()
                .position(|entry: &H2SendStreamEntry| entry.stream_id == stream_id)
        }) else {
            return Poll::Ready(Err(io::Error::other(MISSING_SEND_CAPACITY)));
        };
        let (stream_reset, stream_window): (bool, i64) = {
            let Self { send_streams, .. } = self;
            let entry: &H2SendStreamEntry = &send_streams[entry_pos];
            (entry.reset, entry.send_window)
        };
        if stream_reset {
            self.remove_send_stream(stream_id);
            return Poll::Ready(Err(io::Error::other(MISSING_SEND_CAPACITY)));
        }
        let conn_window: i64 = {
            let Self {
                conn_send_window, ..
            } = self;
            *conn_send_window
        };
        if stream_window <= 0 {
            let Self { send_streams, .. } = self;
            send_streams[entry_pos].waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if conn_window <= 0 {
            let Self {
                conn_send_waiters, ..
            } = self;
            conn_send_waiters.push(cx.waker().clone());
            return Poll::Pending;
        }
        let out_budget: usize = H2_MAX_SEND_BUFFER_SIZE - pending_out;
        let window_budget: usize = (conn_window.min(stream_window)) as usize;
        let total_take: usize = data.len().min(window_budget).min(out_budget.max(1));
        let max_frame: usize = {
            let Self {
                peer_max_frame_size,
                ..
            } = self;
            *peer_max_frame_size
        };
        let mut offset: usize = 0;
        while offset < total_take {
            let chunk_len: usize = (total_take - offset).min(max_frame);
            let is_last_chunk: bool = is_final && (offset + chunk_len == data.len());
            let flags: u8 = if is_last_chunk { H2_FLAG_END_STREAM } else { 0 };
            self.write_frame_header(chunk_len, H2_FRAME_DATA, flags, stream_id);
            let Self { out_buf, .. } = self;
            out_buf.extend_from_slice(&data[offset..offset + chunk_len]);
            offset += chunk_len;
        }
        {
            let Self {
                conn_send_window,
                send_streams,
                ..
            } = self;
            *conn_send_window -= total_take as i64;
            send_streams[entry_pos].send_window -= total_take as i64;
        }
        if is_final && total_take == data.len() {
            self.remove_send_stream(stream_id);
        }
        Poll::Ready(Ok(total_take))
    }
}

/// Inherent implementation of [`H2DirectState`].
impl H2DirectState {
    /// Reinitializes pooled state for a new HTTP/2 request stream while keeping buffer capacities.
    ///
    /// # Arguments
    ///
    /// - `&Arc<H2ConnCell>` - Shared connection state for the active TCP/TLS session.
    /// - `u32` - Newly accepted HTTP/2 stream identifier.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    #[inline(always)]
    pub(crate) fn reinit(&mut self, conn: &Arc<H2ConnCell>, stream_id: u32, is_head: bool) {
        let same_conn: bool = {
            let Self {
                conn: current_conn, ..
            } = self;
            Arc::ptr_eq(current_conn, conn)
        };
        if !same_conn {
            self.set_conn(Arc::clone(conn));
        }
        self.set_stream_id(stream_id);
        if !self.get_pending_head().is_empty() {
            self.get_mut_pending_head().clear();
        }
        if !self.get_pending_body().is_empty() {
            self.get_mut_pending_body().clear();
        }
        self.set_pending_body_offset(0);
        if !self.get_mut_hpack_scratch().is_empty() {
            self.get_mut_hpack_scratch().clear();
        }
        self.set_head_sent(false);
        self.set_suppress_body(is_head);
        self.set_is_head(is_head);
        self.set_announced_len(None);
        self.set_body_len(0);
        self.set_finished(false);
        self.set_failed(false);
        self.set_direct_inflight(false);
        self.set_registered_send(false);
    }

    /// Outlined cold path trimming oversized staging buffers on stream release.
    #[cold]
    #[inline(never)]
    fn trim_oversized_buffers(&mut self) {
        if self.get_pending_head().capacity() > MAX_POOLED_BUFFER_CAPACITY {
            self.set_pending_head(Vec::new());
        }
        if self.get_pending_body().capacity() > MAX_POOLED_BUFFER_CAPACITY {
            self.set_pending_body(Vec::new());
        }
        if self.get_mut_hpack_scratch().capacity() > H2_HPACK_SCRATCH_MAX_CAP {
            self.set_hpack_scratch(Vec::new());
        }
    }

    /// Cleans up stream registration and trims oversized buffers before returning state to the pool.
    #[inline(always)]
    pub(crate) fn release(&mut self) {
        if !self.get_finished() {
            self.reset();
        }
        let max_pending_cap: usize = self
            .get_pending_head()
            .capacity()
            .max(self.get_pending_body().capacity());
        let scratch_cap: usize = self.get_mut_hpack_scratch().capacity();
        if (max_pending_cap > MAX_POOLED_BUFFER_CAPACITY) | (scratch_cap > H2_HPACK_SCRATCH_MAX_CAP)
        {
            self.trim_oversized_buffers();
        }
        if !self.get_pending_head().is_empty() {
            self.get_mut_pending_head().clear();
        }
        if !self.get_pending_body().is_empty() {
            self.get_mut_pending_body().clear();
        }
        if !self.get_mut_hpack_scratch().is_empty() {
            self.get_mut_hpack_scratch().clear();
        }
        self.set_pending_body_offset(0);
        self.set_direct_inflight(false);
        self.set_registered_send(false);
    }

    /// Emits `RST_STREAM(INTERNAL_ERROR)` and removes any active send registration for this stream.
    #[cold]
    #[inline(never)]
    pub(crate) fn reset(&mut self) {
        let stream_id: u32 = self.get_stream_id();
        let registered: bool = self.get_registered_send();
        {
            let Self { conn, .. } = self;
            let mut guard: H2ConnLockGuard<'_> = conn.lock();
            if registered {
                guard.remove_send_stream(stream_id);
            }
            if !guard.closed && stream_id != 0 {
                guard.write_rst_stream(stream_id, H2_ERR_INTERNAL_ERROR);
            }
        }
        self.set_registered_send(false);
        self.set_finished(true);
    }

    /// Marks the stream failed, resets it, and builds an I/O error.
    ///
    /// # Arguments
    ///
    /// - `&str` - Failure description.
    ///
    /// # Returns
    ///
    /// - `io::Error` - Wrapped framing error.
    #[cold]
    #[inline(never)]
    pub(crate) fn fail(&mut self, message: &str) -> io::Error {
        self.set_failed(true);
        self.reset();
        io::Error::other(message.to_owned())
    }

    /// Writes a response body slice via [`H2ConnShared::poll_write_data`] and updates stream progress.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - Task context for flow-control backpressure.
    /// - `&[u8]` - Non-empty response body bytes to transmit.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - Bytes framed, or `Pending` under flow control.
    #[inline(always)]
    pub(crate) fn poll_send_body_chunk(
        &mut self,
        context: &mut task::Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream_id: u32 = self.get_stream_id();
        let announced_len: Option<usize> = self.try_get_announced_len();
        let body_len: usize = self.get_body_len();
        let is_final: bool = announced_len == Some(body_len + bytes.len());
        let write_res: Poll<io::Result<usize>> = {
            let Self { conn, .. } = self;
            let mut guard: H2ConnLockGuard<'_> = conn.lock();
            guard.poll_write_data(context, stream_id, bytes, is_final)
        };
        match write_res {
            Poll::Ready(Ok(take)) => {
                let next_len: usize = body_len + take;
                self.set_body_len(next_len);
                if is_final && take == bytes.len() {
                    self.set_finished(true);
                    self.set_registered_send(false);
                }
                Poll::Ready(Ok(take))
            }
            Poll::Ready(Err(error)) => {
                self.set_failed(true);
                self.set_finished(true);
                self.set_registered_send(false);
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Continues draining an in-flight direct response body.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - Task context for flow-control backpressure.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - Ready once the direct response completes.
    #[inline(always)]
    pub(crate) fn poll_direct_inflight(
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

    /// Drains any buffered trailing body bytes extracted after a split head or backpressured direct write.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - Task context for flow-control backpressure.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - Ready once all buffered body bytes are framed.
    pub(crate) fn poll_drain_pending_body(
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

    /// Fused zero-copy fast path emitting a canonical `200 OK` `HEADERS` + optional `DATA` frame
    /// straight into `H2ConnShared::out_buf` via one contiguous reservation without intermediate copies.
    ///
    /// # Arguments
    ///
    /// - `usize` - Announced response body length.
    /// - `&[u8]` - ASCII decimal digits of `length` (empty when `static_zero_block` is used).
    /// - `&[u8]` - Pre-encoded HPACK tail fields (`content-type` or gRPC headers).
    /// - `Option<&[u8]>` - Optional pre-encoded zero-body HPACK block when `length == 0`.
    /// - `&[u8]` - Inline body bytes to transmit (ignored when `is_head`).
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Consumed body byte count when emitted immediately, or `None` to fall back.
    #[inline]
    pub(crate) fn try_emit_fast_200_frames(
        &mut self,
        length: usize,
        digits: &[u8],
        tail_fields: &[u8],
        static_zero_block: Option<&[u8]>,
        body_bytes: &[u8],
    ) -> Option<usize> {
        let is_head: bool = self.get_is_head();
        let stream_id: u32 = self.get_stream_id();
        let sid: u32 = stream_id & 0x7FFF_FFFF;
        let emit_body: bool = !is_head && length > 0;
        if emit_body && body_bytes.len() != length {
            return None;
        }
        let emitted: bool = {
            let Self { conn, .. } = self;
            let mut guard: H2ConnLockGuard<'_> = conn.lock();
            if guard.closed
                || guard.out_buf.len().saturating_sub(guard.out_pos) >= H2_MAX_SEND_BUFFER_SIZE
            {
                false
            } else if !emit_body {
                if let Some(zero_block) = static_zero_block {
                    let hpack_len: usize = zero_block.len();
                    let hdr: [u8; H2_FRAME_HEADER_LEN] = [
                        ((hpack_len >> 16) & 0xFF) as u8,
                        ((hpack_len >> 8) & 0xFF) as u8,
                        (hpack_len & 0xFF) as u8,
                        H2_FRAME_HEADERS,
                        H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                        ((sid >> 24) & 0xFF) as u8,
                        ((sid >> 16) & 0xFF) as u8,
                        ((sid >> 8) & 0xFF) as u8,
                        (sid & 0xFF) as u8,
                    ];
                    let total: usize = H2_FRAME_HEADER_LEN + hpack_len;
                    let mut writer: VecSpareWriter<'_> =
                        VecSpareWriter::with_reserved(&mut guard.out_buf, total);
                    // SAFETY: `writer` reserved exact `total` bytes matching all writes below.
                    unsafe {
                        writer.write_bytes_unchecked(&hdr);
                        writer.write_bytes_unchecked(zero_block);
                    }
                    let _: usize = writer.finish();
                } else {
                    let hpack_len: usize = 4 + digits.len() + tail_fields.len();
                    let hdr: [u8; H2_FRAME_HEADER_LEN + 4] = [
                        ((hpack_len >> 16) & 0xFF) as u8,
                        ((hpack_len >> 8) & 0xFF) as u8,
                        (hpack_len & 0xFF) as u8,
                        H2_FRAME_HEADERS,
                        H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                        ((sid >> 24) & 0xFF) as u8,
                        ((sid >> 16) & 0xFF) as u8,
                        ((sid >> 8) & 0xFF) as u8,
                        (sid & 0xFF) as u8,
                        HPACK_IDX_STATUS_200,
                        HPACK_LIT_CONTENT_LENGTH_NAME[0],
                        HPACK_LIT_CONTENT_LENGTH_NAME[1],
                        digits.len() as u8,
                    ];
                    let total: usize = H2_FRAME_HEADER_LEN + hpack_len;
                    let mut writer: VecSpareWriter<'_> =
                        VecSpareWriter::with_reserved(&mut guard.out_buf, total);
                    // SAFETY: `writer` reserved exact `total` bytes matching all writes below.
                    unsafe {
                        writer.write_bytes_unchecked(&hdr);
                        writer.write_bytes_unchecked(digits);
                        writer.write_bytes_unchecked(tail_fields);
                    }
                    let _: usize = writer.finish();
                }
                true
            } else if length <= guard.peer_max_frame_size
                && (length as i64) <= guard.conn_send_window
                && (length as i64) <= i64::from(guard.peer_initial_window_size)
            {
                let hpack_len: usize = 4 + digits.len() + tail_fields.len();
                let hdr_prefix: [u8; H2_FRAME_HEADER_LEN + 4] = [
                    ((hpack_len >> 16) & 0xFF) as u8,
                    ((hpack_len >> 8) & 0xFF) as u8,
                    (hpack_len & 0xFF) as u8,
                    H2_FRAME_HEADERS,
                    H2_FLAG_END_HEADERS,
                    ((sid >> 24) & 0xFF) as u8,
                    ((sid >> 16) & 0xFF) as u8,
                    ((sid >> 8) & 0xFF) as u8,
                    (sid & 0xFF) as u8,
                    HPACK_IDX_STATUS_200,
                    HPACK_LIT_CONTENT_LENGTH_NAME[0],
                    HPACK_LIT_CONTENT_LENGTH_NAME[1],
                    digits.len() as u8,
                ];
                let data_hdr: [u8; H2_FRAME_HEADER_LEN] = [
                    ((length >> 16) & 0xFF) as u8,
                    ((length >> 8) & 0xFF) as u8,
                    (length & 0xFF) as u8,
                    H2_FRAME_DATA,
                    H2_FLAG_END_STREAM,
                    ((sid >> 24) & 0xFF) as u8,
                    ((sid >> 16) & 0xFF) as u8,
                    ((sid >> 8) & 0xFF) as u8,
                    (sid & 0xFF) as u8,
                ];
                let total: usize = H2_FRAME_HEADER_LEN + hpack_len + H2_FRAME_HEADER_LEN + length;
                let mut writer: VecSpareWriter<'_> =
                    VecSpareWriter::with_reserved(&mut guard.out_buf, total);
                // SAFETY: `writer` reserved exact `total` bytes matching all writes below.
                unsafe {
                    writer.write_bytes_unchecked(&hdr_prefix);
                    writer.write_bytes_unchecked(digits);
                    writer.write_bytes_unchecked(tail_fields);
                    writer.write_bytes_unchecked(&data_hdr);
                    writer.write_bytes_unchecked(body_bytes);
                }
                let _: usize = writer.finish();
                guard.conn_send_window -= length as i64;
                true
            } else {
                false
            }
        };
        if !emitted {
            return None;
        }
        self.set_announced_len(if is_head { None } else { Some(length) });
        self.set_suppress_body(is_head);
        self.set_head_sent(true);
        if emit_body {
            self.set_body_len(length);
        }
        self.set_finished(true);
        Some(if is_head { body_bytes.len() } else { length })
    }

    /// Emits an encoded HPACK header block plus optional inline body straight into `H2ConnShared::out_buf`.
    ///
    /// Uses a single-lock zero-registration fast path for complete responses that fit within
    /// `peer_max_frame_size`, `peer_initial_window_size`, and `conn_send_window`.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - Task context for flow-control backpressure.
    /// - `H2EncodedResponseMeta` - Extracted response framing metadata.
    /// - `&[u8]` - Raw HPACK header block bytes.
    /// - `&[u8]` - Optional body bytes present in the same write.
    ///
    /// # Returns
    ///
    /// - `io::Result<usize>` - Number of inline body bytes consumed directly.
    #[inline(always)]
    pub(crate) fn emit_encoded_head_and_inline_body(
        &mut self,
        context: &mut task::Context<'_>,
        meta: H2EncodedResponseMeta,
        hpack_block: &[u8],
        body_bytes: &[u8],
    ) -> io::Result<usize> {
        self.set_announced_len(meta.announced_len);
        self.set_suppress_body(meta.suppress_body);
        if self.get_head_sent() {
            return Err(self.fail(RESPONSE_HEAD_ALREADY_SENT));
        }
        let stream_id: u32 = self.get_stream_id();
        if !meta.suppress_body && check_body_budget(meta.announced_len, 0, body_bytes.len()) {
            return Err(self.fail(OVERFLOWING_RESPONSE_BODY));
        }
        let immediate_outcome: Result<Option<usize>, ()> = {
            let Self { conn, .. } = self;
            let mut guard: H2ConnLockGuard<'_> = conn.lock();
            if guard.closed {
                Err(())
            } else if meta.suppress_body {
                guard.write_headers_block(stream_id, hpack_block, true);
                Ok(Some(body_bytes.len()))
            } else if meta.announced_len == Some(0) {
                guard.write_headers_block(stream_id, hpack_block, true);
                Ok(Some(0))
            } else if !body_bytes.is_empty()
                && meta.announced_len == Some(body_bytes.len())
                && body_bytes.len() <= guard.peer_max_frame_size
                && (body_bytes.len() as i64) <= guard.conn_send_window
                && (body_bytes.len() as i64) <= i64::from(guard.peer_initial_window_size)
                && guard.out_buf.len().saturating_sub(guard.out_pos) < H2_MAX_SEND_BUFFER_SIZE
            {
                guard.write_headers_block(stream_id, hpack_block, false);
                guard.write_frame_header(
                    body_bytes.len(),
                    H2_FRAME_DATA,
                    H2_FLAG_END_STREAM,
                    stream_id,
                );
                guard.out_buf.extend_from_slice(body_bytes);
                guard.conn_send_window -= body_bytes.len() as i64;
                Ok(Some(body_bytes.len()))
            } else {
                guard.write_headers_block(stream_id, hpack_block, false);
                guard.register_send_stream(stream_id);
                Ok(None)
            }
        };
        match immediate_outcome {
            Err(()) => {
                self.set_failed(true);
                self.set_finished(true);
                Err(io::Error::other(MISSING_SEND_CAPACITY))
            }
            Ok(Some(consumed)) => {
                self.set_head_sent(true);
                if !meta.suppress_body {
                    self.set_body_len(consumed);
                }
                self.set_finished(true);
                Ok(consumed)
            }
            Ok(None) => {
                self.set_head_sent(true);
                self.set_registered_send(true);
                if body_bytes.is_empty() {
                    return Ok(0);
                }
                match self.poll_send_body_chunk(context, body_bytes) {
                    Poll::Ready(result) => result,
                    Poll::Pending => Ok(0),
                }
            }
        }
    }

    /// Parses and encodes a serialized HTTP response head and emits it with any inline body bytes.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - Task context for flow-control backpressure.
    /// - `&[u8]` - Serialized head bytes up to and including `\r\n\r\n`.
    /// - `&[u8]` - Optional body bytes already present in the same write.
    ///
    /// # Returns
    ///
    /// - `io::Result<usize>` - Number of inline body bytes consumed directly.
    pub(crate) fn emit_head_and_inline_body(
        &mut self,
        context: &mut task::Context<'_>,
        head_bytes: &[u8],
        body_bytes: &[u8],
    ) -> io::Result<usize> {
        let is_head: bool = self.get_is_head();
        let mut scratch: Vec<u8> = mem::take(self.get_mut_hpack_scratch());
        scratch.clear();
        let meta: H2EncodedResponseMeta =
            match encode_hpack_response_head(head_bytes, is_head, &mut scratch) {
                Ok(meta) => meta,
                Err(error) => {
                    self.set_hpack_scratch(scratch);
                    return Err(self.fail(&error.to_string()));
                }
            };
        let res: io::Result<usize> =
            self.emit_encoded_head_and_inline_body(context, meta, &scratch, body_bytes);
        scratch.clear();
        self.set_hpack_scratch(scratch);
        res
    }

    /// Outlined slow path for [`H2DirectTransport::poll_write`] handling non-fast heads,
    /// partial headers, flow-controlled bodies, and post-head body chunks.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - Task context for flow-control backpressure.
    /// - `&[u8]` - Bytes written by the handler or middleware.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - Number of caller bytes consumed.
    #[inline(never)]
    pub(crate) fn poll_write_slow(
        &mut self,
        context: &mut task::Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.get_failed() {
            return Poll::Ready(Err(io::Error::other(MISSING_SEND_CAPACITY)));
        }
        if !self.get_head_sent() {
            if bytes.is_empty() {
                return Poll::Ready(Ok(0));
            }
            if self.get_pending_head().is_empty() {
                let is_head: bool = self.get_is_head();
                let mut stack_hpack: [MaybeUninit<u8>; 80] = [MaybeUninit::uninit(); 80];
                if let Some((meta, hpack_len, body_start)) =
                    try_encode_fast_h2_200_wire_stack(bytes, is_head, &mut stack_hpack)
                {
                    // SAFETY: `try_encode_fast_h2_200_wire_stack` initialized `0..hpack_len` bytes.
                    let hpack_slice: &[u8] =
                        unsafe { RawCast::uninit_slice_assume_init(&stack_hpack, hpack_len) };
                    let res: io::Result<usize> = self.emit_encoded_head_and_inline_body(
                        context,
                        meta,
                        hpack_slice,
                        &bytes[body_start..],
                    );
                    return match res {
                        Ok(consumed_body) => Poll::Ready(Ok(body_start + consumed_body)),
                        Err(error) => Poll::Ready(Err(error)),
                    };
                }
                if let Some(body_start) = find_head_end(bytes) {
                    if body_start > RESPONSE_HEAD_MAX {
                        return Poll::Ready(Err(self.fail(RESPONSE_HEAD_TOO_LONG)));
                    }
                    let consumed_body: usize = match self.emit_head_and_inline_body(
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
                    return Poll::Ready(Err(self.fail(RESPONSE_HEAD_TOO_LONG)));
                }
                self.get_mut_pending_head().extend_from_slice(bytes);
                return Poll::Ready(Ok(bytes.len()));
            }
            let accepted: usize = bytes
                .len()
                .min(RESPONSE_HEAD_MAX - self.get_pending_head().len());
            if accepted == 0 {
                return Poll::Ready(Err(self.fail(RESPONSE_HEAD_TOO_LONG)));
            }
            self.get_mut_pending_head()
                .extend_from_slice(&bytes[..accepted]);
            let Some(body_start) = find_head_end(self.get_pending_head()) else {
                return Poll::Ready(Ok(accepted));
            };
            let pending_head: Vec<u8> = mem::take(self.get_mut_pending_head());
            let consumed_body: usize = match self.emit_head_and_inline_body(
                context,
                &pending_head[..body_start],
                &pending_head[body_start..],
            ) {
                Ok(consumed) => consumed,
                Err(error) => return Poll::Ready(Err(error)),
            };
            let trailing_start: usize = body_start + consumed_body;
            if !self.get_suppress_body() && trailing_start < pending_head.len() {
                self.get_mut_pending_body()
                    .extend_from_slice(&pending_head[trailing_start..]);
            }
            return Poll::Ready(Ok(accepted));
        }
        if self.get_pending_body_offset() < self.get_pending_body().len() {
            match self.poll_drain_pending_body(context) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.get_suppress_body() {
            return Poll::Ready(Ok(bytes.len()));
        }
        if check_body_budget(
            self.try_get_announced_len(),
            self.get_body_len(),
            bytes.len(),
        ) {
            return Poll::Ready(Err(self.fail(OVERFLOWING_RESPONSE_BODY)));
        }
        self.poll_send_body_chunk(context, bytes)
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
    /// - `&Arc<H2ConnCell>` - Shared connection state.
    /// - `u32` - Active stream identifier.
    /// - `StreamPeers` - Local and remote addresses of the carrying TCP connection.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when socket peer addresses changed and cached `Stream` addresses must be cleared.
    #[inline(always)]
    pub(crate) fn reinit(
        &mut self,
        conn: &Arc<H2ConnCell>,
        stream_id: u32,
        peers: StreamPeers,
        is_head: bool,
    ) -> bool {
        let Self {
            peers: slot_peers,
            state,
        } = self;
        let peers_changed: bool = *slot_peers != peers;
        *slot_peers = peers;
        state.reinit(conn, stream_id, is_head);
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
    /// - `&mut fmt::Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct(H2_DIRECT_TRANSPORT_DEBUG_NAME)
            .field(H2_DIRECT_TRANSPORT_PEERS_FIELD, &self.peers)
            .finish()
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
    /// - `&Arc<H2ConnCell>` - Shared connection state.
    /// - `u32` - Active stream identifier.
    /// - `StreamPeers` - Local and remote addresses of the carrying TCP connection.
    /// - `RequestConfig` - Active request limits for the stream.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    ///
    /// # Returns
    ///
    /// - `Stream` - Newly constructed direct HTTP/2 stream wrapper.
    #[inline(always)]
    fn new_stream(
        conn: &Arc<H2ConnCell>,
        stream_id: u32,
        peers: StreamPeers,
        request_config: RequestConfig,
        is_head: bool,
    ) -> Stream {
        Stream::from_transport(
            H2DirectTransport::new(
                peers,
                H2DirectState {
                    conn: Arc::clone(conn),
                    stream_id,
                    pending_head: Vec::new(),
                    pending_body: Vec::new(),
                    pending_body_offset: 0,
                    hpack_scratch: Vec::new(),
                    head_sent: false,
                    suppress_body: is_head,
                    is_head,
                    announced_len: None,
                    body_len: 0,
                    finished: false,
                    failed: false,
                    direct_inflight: false,
                    registered_send: false,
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
    /// - `&Arc<H2ConnCell>` - Shared connection state.
    /// - `u32` - Active stream identifier.
    /// - `StreamPeers` - Local and remote addresses of the carrying TCP connection.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    #[inline(always)]
    fn reinit_stream(
        stream: &mut Stream,
        conn: &Arc<H2ConnCell>,
        stream_id: u32,
        peers: StreamPeers,
        is_head: bool,
    ) {
        let peers_changed: bool = stream
            .get_mut_stream()
            .as_any_mut()
            .and_then(|any: &mut dyn Any| any.downcast_mut::<H2DirectTransport>())
            .is_some_and(|transport: &mut H2DirectTransport| {
                transport.reinit(conn, stream_id, peers, is_head)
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
    /// - `&Arc<H2ConnCell>` - Shared connection state.
    /// - `u32` - Active stream identifier.
    /// - `StreamPeers` - Local and remote addresses of the carrying TCP connection.
    /// - `RequestConfig` - Active request limits for the stream.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    ///
    /// # Returns
    ///
    /// - `Stream` - Bound HTTP/2 stream wrapper ready for handling.
    #[inline(always)]
    fn take_stream(
        conn: &Arc<H2ConnCell>,
        stream_id: u32,
        peers: StreamPeers,
        request_config: RequestConfig,
        is_head: bool,
    ) -> Stream {
        let pooled: Option<Stream> =
            H2_STREAM_POOL.with(|pool: &RefCell<Vec<Stream>>| pool.borrow_mut().pop());
        match pooled {
            Some(mut stream) if *stream.get_request_config() == request_config => {
                Self::reinit_stream(&mut stream, conn, stream_id, peers, is_head);
                stream
            }
            _ => Self::new_stream(conn, stream_id, peers, request_config, is_head),
        }
    }

    /// Binds an in-place optional HTTP/2 `Stream` slot to a new request stream without moving `Stream`.
    ///
    /// # Arguments
    ///
    /// - `&'a mut Option<Stream>` - Reusable slot owning the boxed HTTP/2 stream wrapper.
    /// - `&Arc<H2ConnCell>` - Shared connection state.
    /// - `u32` - Active stream identifier.
    /// - `StreamPeers` - Local and remote addresses of the carrying TCP connection.
    /// - `RequestConfig` - Active request limits for the stream.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    ///
    /// # Returns
    ///
    /// - `&'a mut Stream` - Mutable reference to the bound stream inside `slot`.
    #[inline(always)]
    pub(crate) fn bind_slot<'a>(
        slot: &'a mut Option<Stream>,
        conn: &Arc<H2ConnCell>,
        stream_id: u32,
        peers: StreamPeers,
        request_config: RequestConfig,
        is_head: bool,
    ) -> &'a mut Stream {
        match slot {
            Some(stream) => {
                Self::reinit_stream(stream, conn, stream_id, peers, is_head);
                stream
            }
            None => slot.insert(Self::take_stream(
                conn,
                stream_id,
                peers,
                request_config,
                is_head,
            )),
        }
    }

    /// Attempts to finalize and release a bound HTTP/2 `Stream` synchronously.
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

    /// Shuts down and releases a bound HTTP/2 `Stream` that did not finish synchronously.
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

    /// Returns a released HTTP/2 `Stream` to [`H2_STREAM_POOL`] when capacity remains.
    ///
    /// # Arguments
    ///
    /// - `Stream` - Released HTTP/2 stream wrapper.
    #[inline(always)]
    pub(crate) fn recycle_stream(mut stream: Stream) {
        stream.set_closed(false);
        let _: Option<()> = H2_STREAM_POOL
            .try_with(|pool: &RefCell<Vec<Stream>>| {
                let mut pool: RefMut<'_, Vec<Stream>> = pool.borrow_mut();
                if pool.len() < MAX_POOLED_CONTEXTS {
                    pool.push(stream);
                }
            })
            .ok();
    }
}

/// Implements [`Transport`] for [`H2DirectTransport`].
impl Transport for H2DirectTransport {
    /// Reports the remote address of the carrying TCP connection.
    ///
    /// # Returns
    ///
    /// - `Result<SocketAddr, io::Error>` - Peer socket address.
    #[inline(always)]
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        let Self { peers, .. } = self;
        Ok(peers.remote)
    }

    /// Reports the local address of the carrying TCP connection.
    ///
    /// # Returns
    ///
    /// - `Result<SocketAddr, io::Error>` - Local socket address.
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

    /// Directly encodes and frames a [`Response`] onto the HTTP/2 connection buffer.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - Pinned transport.
    /// - `&mut task::Context<'_>` - Task context for flow-control backpressure.
    /// - `&mut Response` - Response to emit directly.
    /// - `bool` - Whether only the response head must be transmitted.
    ///
    /// # Returns
    ///
    /// - `Option<Poll<io::Result<()>>>` - Direct framing result, or `None` to fall back.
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
        if let Some((ct_field, zero_block)) = match_fast_h2_200_ct(response, is_head_call) {
            let body: &[u8] = response.get_body().as_slice();
            let body_len: usize = body.len();
            let mut digits_buf: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
            let (digits, zero_opt): (&[u8], Option<&[u8]>) = if body_len == 0 {
                (&[], Some(zero_block))
            } else {
                (format_usize_digits(body_len, &mut digits_buf), None)
            };
            if state
                .try_emit_fast_200_frames(body_len, digits, ct_field, zero_opt, body)
                .is_some()
            {
                return Some(Poll::Ready(Ok(())));
            }
        }
        let req_is_head: bool = state.is_head;
        let mut scratch: Vec<u8> = mem::take(state.get_mut_hpack_scratch());
        scratch.clear();
        let meta_res: Option<Result<H2EncodedResponseMeta, ResponseError>> =
            encode_hpack_response_direct(response, is_head_call, req_is_head, &mut scratch);
        let Some(meta_res) = meta_res else {
            state.set_hpack_scratch(scratch);
            return None;
        };
        let meta: H2EncodedResponseMeta = match meta_res {
            Ok(meta) => meta,
            Err(error) => {
                state.set_hpack_scratch(scratch);
                return Some(Poll::Ready(Err(state.fail(&error.to_string()))));
            }
        };
        let body: &[u8] = if meta.suppress_body {
            &[]
        } else {
            response.get_body().as_slice()
        };
        let consumed: io::Result<usize> =
            state.emit_encoded_head_and_inline_body(context, meta, &scratch, body);
        scratch.clear();
        state.set_hpack_scratch(scratch);
        let consumed: usize = match consumed {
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
    /// - `Pin<&mut Self>` - Pinned transport.
    /// - `&mut task::Context<'_>` - Task context.
    /// - `&mut ReadBuf<'_>` - Destination read buffer.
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
    /// Parses and frames written HTTP response bytes straight into [`H2ConnShared::out_buf`].
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - Pinned transport.
    /// - `&mut task::Context<'_>` - Task context for flow-control backpressure.
    /// - `&[u8]` - Bytes written by the handler or middleware.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - Number of caller bytes consumed.
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut task::Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let state: &mut H2DirectState = &mut self.get_mut().state;
        if !state.failed
            && !state.head_sent
            && state.pending_head.is_empty()
            && !bytes.is_empty()
            && let Some((length, digits, body_start, is_grpc)) = try_parse_fast_h2_200_wire(bytes)
        {
            let tail_fields: &[u8] = if is_grpc {
                HPACK_FIELDS_GRPC_OK
            } else {
                HPACK_FIELD_CT_HTML_UTF8
            };
            let zero_opt: Option<&[u8]> = if !is_grpc && length == 0 {
                Some(H2_STATIC_200_ZERO_HTML)
            } else {
                None
            };
            if let Some(consumed_body) = state.try_emit_fast_200_frames(
                length,
                digits,
                tail_fields,
                zero_opt,
                &bytes[body_start..],
            ) {
                return Poll::Ready(Ok(body_start + consumed_body));
            }
        }
        state.poll_write_slow(context, bytes)
    }

    /// Flushes any buffered trailing body bytes onto the HTTP/2 stream.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - Pinned transport.
    /// - `&mut task::Context<'_>` - Task context.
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

    /// Validates the completed response and emits the final `END_STREAM` frame if needed.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - Pinned transport.
    /// - `&mut task::Context<'_>` - Task context.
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
        if !state.finished {
            let stream_id: u32 = state.get_stream_id();
            let mut guard: H2ConnLockGuard<'_> = state.conn.lock();
            if guard.closed {
                state.failed = true;
                state.finished = true;
                state.registered_send = false;
                return Poll::Ready(Err(io::Error::other(MISSING_SEND_CAPACITY)));
            }
            guard.write_frame_header(0, H2_FRAME_DATA, H2_FLAG_END_STREAM, stream_id);
            guard.remove_send_stream(stream_id);
            state.finished = true;
            state.registered_send = false;
        }
        Poll::Ready(Ok(()))
    }
}
