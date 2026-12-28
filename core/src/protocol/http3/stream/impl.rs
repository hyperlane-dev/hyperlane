use super::*;

/// Inherent implementation of [`H3DirectState`].
impl H3DirectState {
    /// Reinitializes pooled state for a new QUIC send stream while retaining `pending_wire` capacity.
    ///
    /// # Arguments
    ///
    /// - `H3QuicSendStream` - The QUIC send half of the new request stream.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    #[cfg(test)]
    #[inline(always)]
    pub(super) fn reinit(&mut self, send_stream: H3QuicSendStream, is_head: bool) {
        self.set_send_stream(Some(send_stream));
        self.reset_framing_fields(is_head);
    }

    /// Reinitializes pooled state in place for a new `StreamId` on `connection` without cloning `Arc`.
    ///
    /// # Arguments
    ///
    /// - `&H3QuicConn` - Active QUIC connection handle.
    /// - `StreamId` - Bidirectional request stream identifier.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    #[inline(always)]
    pub(super) fn reinit_id(&mut self, connection: &H3QuicConn, id: StreamId, is_head: bool) {
        let reused: bool =
            self.get_mut_send_stream()
                .as_mut()
                .is_some_and(|existing: &mut H3QuicSendStream| {
                    if existing.same_conn(&connection.cell) {
                        existing.rebind_same_conn(id);
                        true
                    } else {
                        false
                    }
                });
        if !reused {
            self.set_send_stream(Some(connection.send_stream(id)));
        }
        self.reset_framing_fields(is_head);
    }

    /// Resets per-request HTTP/3 framing flags and buffers while keeping backing allocations warm.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether the incoming request method was `HEAD`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn reset_framing_fields(&mut self, is_head: bool) {
        self.get_mut_pending_wire().clear();
        self.set_pending_wire_offset(0);
        self.get_mut_pending_head().clear();
        self.set_head_sent(false);
        self.set_suppress_body(is_head);
        self.set_is_head(is_head);
        self.set_announced_len(None);
        self.set_body_len(0);
        self.set_finished(false);
        self.set_failed(false);
        self.set_direct_inflight(false);
        self.set_direct_complete(false);
        if self.get_pending_chunks_start() < H3_PENDING_CHUNKS_EMPTY {
            self.set_pending_chunks([Bytes::new(), Bytes::new()]);
            self.set_pending_chunks_start(H3_PENDING_CHUNKS_EMPTY);
        }
    }

    /// Outlined cold path trimming oversized HTTP/3 staging buffers on stream release.
    #[cold]
    #[inline(never)]
    fn trim_oversized_buffers(&mut self) {
        if self.get_pending_wire().capacity() > MAX_POOLED_BUFFER_CAPACITY {
            self.set_pending_wire(Vec::new());
        }
        if self.get_pending_head().capacity() > MAX_POOLED_BUFFER_CAPACITY {
            self.set_pending_head(Vec::new());
        }
    }

    /// Cleans up stream handles and trims oversized buffers before returning state to the pool.
    ///
    /// # Arguments
    ///
    /// - `bool` - When `true`, keeps the cached `H3QuicSendStream` handle (already finished) for same-connection reuse.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(super) fn release_with_retention(&mut self, retain_conn: bool) {
        if !self.get_finished() {
            self.reset();
        }
        if !retain_conn {
            let _: Option<H3QuicSendStream> = self.get_mut_send_stream().take();
        }
        let max_cap: usize = self
            .get_pending_wire()
            .capacity()
            .max(self.get_pending_head().capacity());
        if max_cap > MAX_POOLED_BUFFER_CAPACITY {
            self.trim_oversized_buffers();
        }
        self.get_mut_pending_wire().clear();
        self.get_mut_pending_head().clear();
        self.set_pending_wire_offset(0);
        self.set_direct_inflight(false);
        self.set_direct_complete(false);
        if self.get_pending_chunks_start() < H3_PENDING_CHUNKS_EMPTY {
            self.set_pending_chunks([Bytes::new(), Bytes::new()]);
            self.set_pending_chunks_start(H3_PENDING_CHUNKS_EMPTY);
        }
    }

    /// Cleans up stream handles and trims oversized buffers before returning state to the worker pool.
    #[inline(always)]
    pub(super) fn release(&mut self) {
        self.release_with_retention(false);
    }

    /// Resets the underlying QUIC send stream with `H3_INTERNAL_ERROR`.
    #[cold]
    #[inline(never)]
    pub(super) fn reset(&mut self) {
        if let Some(stream) = self.get_mut_send_stream().as_mut() {
            stream.reset(VarInt::from_u32(H3_INTERNAL_ERROR));
        }
        self.set_finished(true);
    }

    /// Marks the stream failed, resets it, and constructs an I/O error.
    ///
    /// # Arguments
    ///
    /// - `&str` - The error message to report.
    ///
    /// # Returns
    ///
    /// - `io::Error` - The wrapped framing error.
    #[cold]
    #[inline(never)]
    pub(super) fn fail(&mut self, message: &str) -> io::Error {
        self.set_failed(true);
        self.reset();
        io::Error::other(message.to_owned())
    }

    /// Marks the QUIC send stream finished while retaining its `Arc<H3ConnCell>` for same-connection reuse.
    #[inline(always)]
    pub(super) fn mark_finished(&mut self) {
        self.set_finished(true);
        if let Some(stream) = self.get_mut_send_stream().as_mut() {
            stream.finish();
        }
    }

    /// Drains an in-flight direct response wire buffer and finalizes completion state.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The task context.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - Ready once drained or failed, or pending on backpressure.
    #[inline(always)]
    pub(super) fn poll_direct_inflight(
        &mut self,
        context: &mut task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        match self.poll_drain_pending_wire(context) {
            Poll::Pending => {
                self.set_direct_inflight(true);
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                self.set_direct_inflight(false);
                if self.get_direct_complete() {
                    self.mark_finished();
                }
                self.set_direct_complete(false);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                self.set_direct_inflight(false);
                self.set_direct_complete(false);
                Poll::Ready(Err(error))
            }
        }
    }

    /// Attempts to write all remaining vectored `pending_chunks` onto the QUIC send stream.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The task context.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - `Ready(Ok(()))` when all chunks are transmitted, or `Pending` under backpressure.
    #[inline(never)]
    pub(super) fn poll_drain_pending_chunks(
        &mut self,
        context: &mut task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.get_pending_chunks_start() < H3_PENDING_CHUNKS_EMPTY {
            let start: usize = usize::from(self.get_pending_chunks_start());
            let Self {
                send_stream,
                pending_chunks,
                pending_chunks_start,
                ..
            } = self;
            let Some(stream) = send_stream.as_mut() else {
                return Poll::Ready(Err(self.fail(MISSING_SEND_CAPACITY)));
            };
            let active: &mut [Bytes] = &mut pending_chunks[start..];
            let poll_res: Poll<Result<usize, io::Error>> =
                match stream.poll_write_chunks(context, active) {
                    Poll::Ready(Ok(written)) => Poll::Ready(Ok(written.chunks)),
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Pending => Poll::Pending,
                };
            match poll_res {
                Poll::Ready(Ok(chunks)) => {
                    *pending_chunks_start += chunks as u8;
                }
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(self.fail(&error.to_string())));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Writes a single slab-backed `Bytes` chunk and sends QUIC `FIN` under one lock,
    /// spilling to `pending_chunks` only under QUIC flow-control backpressure.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The task context.
    /// - `Bytes` - Encoded HTTP/3 wire chunk completing the response.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - `Ready(Ok(()))` once accepted and finished, or `Pending` under backpressure.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(super) fn poll_write_single_chunk_and_finish(
        &mut self,
        context: &mut task::Context<'_>,
        chunk: Bytes,
    ) -> Poll<io::Result<()>> {
        let mut single: [Bytes; 1] = [chunk];
        let Self { send_stream, .. } = self;
        let Some(stream) = send_stream.as_mut() else {
            return Poll::Ready(Err(self.fail(MISSING_SEND_CAPACITY)));
        };
        match stream.poll_write_single_chunk_and_finish(context, &mut single) {
            Poll::Ready(Ok(())) => {
                self.set_finished(true);
                Poll::Ready(Ok(()))
            }
            Poll::Pending => {
                let [rem]: [Bytes; 1] = single;
                self.set_pending_chunks([Bytes::new(), rem]);
                self.set_pending_chunks_start(1);
                Poll::Pending
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.fail(&error.to_string()))),
        }
    }

    /// Writes a single slab-backed `Bytes` chunk directly via `SendStream::write_chunks`, spilling to
    /// `pending_chunks` only under QUIC flow-control backpressure.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The task context.
    /// - `Bytes` - Encoded HTTP/3 wire chunk.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - `Ready(Ok(()))` once accepted, or `Pending` under backpressure.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(super) fn poll_write_single_chunk(
        &mut self,
        context: &mut task::Context<'_>,
        chunk: Bytes,
    ) -> Poll<io::Result<()>> {
        let mut single: [Bytes; 1] = [chunk];
        let Self { send_stream, .. } = self;
        let Some(stream) = send_stream.as_mut() else {
            return Poll::Ready(Err(self.fail(MISSING_SEND_CAPACITY)));
        };
        let poll_res: Poll<Result<(), io::Error>> = loop {
            match stream.poll_write_chunks(context, &mut single) {
                Poll::Ready(Ok(written)) if written.chunks == 1 => break Poll::Ready(Ok(())),
                Poll::Ready(Ok(_)) => {}
                Poll::Pending => break Poll::Pending,
                Poll::Ready(Err(error)) => break Poll::Ready(Err(error)),
            }
        };
        match poll_res {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Pending => {
                let [rem]: [Bytes; 1] = single;
                self.set_pending_chunks([Bytes::new(), rem]);
                self.set_pending_chunks_start(1);
                Poll::Pending
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.fail(&error.to_string()))),
        }
    }

    /// Appends an HTTP/3 `DATA` frame header and queues `body`, coalescing `HEADERS` + `DATA`
    /// into one contiguous `wire_slab` `Bytes` chunk whenever the combined payload fits within
    /// [`H3_WIRE_SLAB_CAPACITY`].
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Non-empty response body payload slice.
    #[inline(always)]
    pub(super) fn queue_data_body(&mut self, body: &[u8]) {
        let body_len: usize = body.len();
        let mut varint_buf: [MaybeUninit<u8>; 8] = [const { MaybeUninit::uninit() }; 8];
        let varint_len: usize = if body_len < 64 {
            varint_buf[0].write(body_len as u8);
            1
        } else {
            encode_varint_stack(body_len as u64, &mut varint_buf)
        };
        let data_hdr_len: usize = 1 + varint_len;
        let head_len: usize = self.get_pending_wire().len();
        let total_len: usize = head_len + data_hdr_len + body_len;
        if total_len <= H3_SINGLE_CHUNK_COALESCE_MAX {
            let chunk: Bytes = {
                let Self {
                    pending_wire,
                    wire_slab,
                    ..
                } = self;
                wire_slab.clear();
                if wire_slab.capacity() < total_len {
                    wire_slab.reserve(H3_WIRE_SLAB_CAPACITY);
                }
                let dst: *mut u8 = wire_slab.spare_capacity_mut().as_mut_ptr().cast::<u8>();
                // SAFETY: `wire_slab` was cleared, has capacity `>= total_len`, and `varint_buf[..varint_len]` is initialized.
                unsafe {
                    if head_len > 0 {
                        ptr::copy_nonoverlapping(pending_wire.as_ptr(), dst, head_len);
                    }
                    dst.add(head_len).write(H3_FRAME_DATA as u8);
                    ptr::copy_nonoverlapping(
                        varint_buf.as_ptr().cast::<u8>(),
                        dst.add(head_len + 1),
                        varint_len,
                    );
                    ptr::copy_nonoverlapping(
                        body.as_ptr(),
                        dst.add(head_len + data_hdr_len),
                        body_len,
                    );
                    wire_slab.set_len(total_len);
                }
                pending_wire.clear();
                wire_slab.split().freeze()
            };
            self.set_pending_wire_offset(0);
            self.set_pending_chunks([Bytes::new(), chunk]);
            self.set_pending_chunks_start(1);
        } else {
            let head_total: usize = head_len + data_hdr_len;
            let head_chunk: Bytes = {
                let Self {
                    pending_wire,
                    wire_slab,
                    ..
                } = self;
                wire_slab.clear();
                if wire_slab.capacity() < head_total {
                    wire_slab.reserve(H3_WIRE_SLAB_CAPACITY.max(head_total));
                }
                let dst: *mut u8 = wire_slab.spare_capacity_mut().as_mut_ptr().cast::<u8>();
                // SAFETY: `wire_slab` was cleared, has capacity `>= head_total`, and `varint_buf[..varint_len]` is initialized.
                unsafe {
                    if head_len > 0 {
                        ptr::copy_nonoverlapping(pending_wire.as_ptr(), dst, head_len);
                    }
                    dst.add(head_len).write(H3_FRAME_DATA as u8);
                    ptr::copy_nonoverlapping(
                        varint_buf.as_ptr().cast::<u8>(),
                        dst.add(head_len + 1),
                        varint_len,
                    );
                    wire_slab.set_len(head_total);
                }
                pending_wire.clear();
                wire_slab.split().freeze()
            };
            self.set_pending_wire_offset(0);
            self.set_pending_chunks([head_chunk, Bytes::copy_from_slice(body)]);
            self.set_pending_chunks_start(0);
        }
    }

    /// Attempts to write all remaining bytes in `pending_chunks` and `pending_wire` onto the QUIC send stream.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The task context.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - `Ready(Ok(()))` when fully flushed, or `Pending` under backpressure.
    #[inline(never)]
    pub(super) fn poll_drain_pending_wire(
        &mut self,
        context: &mut task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.get_pending_chunks_start() < H3_PENDING_CHUNKS_EMPTY {
            match self.poll_drain_pending_chunks(context) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        while self.get_pending_wire_offset() < self.get_pending_wire().len() {
            let wire_offset: usize = self.get_pending_wire_offset();
            let wire_len: usize = self.get_pending_wire().len();
            let take: usize = (wire_len - wire_offset).min(H3_SLAB_MAX_WRITE);
            let chunk: Bytes = {
                let Self {
                    pending_wire,
                    wire_slab,
                    ..
                } = self;
                let rem: &[u8] = &pending_wire[wire_offset..wire_offset + take];
                wire_slab.clear();
                if wire_slab.capacity() < take {
                    wire_slab.reserve(H3_WIRE_SLAB_CAPACITY);
                }
                let dst: *mut u8 = wire_slab.spare_capacity_mut().as_mut_ptr().cast::<u8>();
                // SAFETY: `wire_slab` was cleared and has capacity `>= take == rem.len()`.
                unsafe {
                    ptr::copy_nonoverlapping(rem.as_ptr(), dst, take);
                    wire_slab.set_len(take);
                }
                wire_slab.split().freeze()
            };
            let next_offset: usize = wire_offset + take;
            if next_offset >= wire_len {
                self.get_mut_pending_wire().clear();
                self.set_pending_wire_offset(0);
            } else {
                self.set_pending_wire_offset(next_offset);
            }
            match self.poll_write_single_chunk(context, chunk) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Finishes framing and transmitting an already-encoded HTTP/3 `HEADERS` frame plus optional inline body.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The task context.
    /// - `H3EncodedResponseMeta` - Extracted framing metadata for the encoded head.
    /// - `&[u8]` - Optional trailing body bytes already present in the same write.
    /// - `usize` - Caller byte count corresponding to head + `body_bytes`.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - Number of caller bytes accepted, or framing error.
    #[inline(always)]
    pub(super) fn poll_emit_encoded_head(
        &mut self,
        context: &mut task::Context<'_>,
        meta: H3EncodedResponseMeta,
        body_bytes: &[u8],
        caller_len: usize,
    ) -> Poll<io::Result<usize>> {
        self.set_announced_len(meta.announced_len);
        self.set_suppress_body(meta.suppress_body);
        self.set_head_sent(true);
        let head_body: &[u8] = if meta.suppress_body { &[] } else { body_bytes };
        let accepted_body: usize = head_body.len().min(MAX_POOLED_BUFFER_CAPACITY);
        if accepted_body > 0 && check_body_budget(self.try_get_announced_len(), 0, accepted_body) {
            return Poll::Ready(Err(self.fail(OVERFLOWING_RESPONSE_BODY)));
        }
        let consumed: usize = if meta.suppress_body {
            caller_len
        } else {
            caller_len - body_bytes.len() + accepted_body
        };
        if accepted_body > 0 {
            self.queue_data_body(&head_body[..accepted_body]);
            self.set_body_len(accepted_body);
        } else {
            self.set_pending_wire_offset(0);
        }
        let is_complete: bool =
            meta.suppress_body || self.try_get_announced_len() == Some(accepted_body);
        match self.poll_drain_pending_wire(context) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                if is_complete {
                    self.mark_finished();
                }
                Poll::Ready(Ok(consumed))
            }
            Poll::Pending => Poll::Ready(Ok(consumed)),
        }
    }

    /// Outlined cold path reserving rolling wire-slab capacity on first use or rollover.
    ///
    /// # Arguments
    ///
    /// - `&mut BytesMut` - Rolling HTTP/3 wire slab to grow.
    #[cold]
    #[inline(never)]
    fn reserve_h3_wire_slab(slab: &mut BytesMut) {
        slab.reserve(H3_WIRE_SLAB_CAPACITY);
    }

    /// Attempts to encode and transmit a canonical `200 OK` HTTP/1.1/3 wire buffer straight into
    /// `wire_slab` in a single copy, bypassing `pending_wire` when the body fits under the vectored threshold.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The task context.
    /// - `&[u8]` - Candidate serialized response bytes (head + optional body).
    ///
    /// # Returns
    ///
    /// - `Option<Poll<io::Result<usize>>>` - Accepted byte count when matched, or `None` to fall back.
    #[inline(always)]
    pub(super) fn try_poll_emit_fast_200_wire_slab(
        &mut self,
        context: &mut task::Context<'_>,
        bytes: &[u8],
    ) -> Option<Poll<io::Result<usize>>> {
        let (prefix_len, rest): (usize, &[u8]) =
            if let Some(after) = bytes.strip_prefix(FAST_PROTOCOL_H3_200_PREFIX) {
                (FAST_PROTOCOL_H3_200_PREFIX.len(), after)
            } else {
                let after: &[u8] = bytes.strip_prefix(FAST_PROTOCOL_H11_200_PREFIX)?;
                (FAST_PROTOCOL_H11_200_PREFIX.len(), after)
            };
        let max_digits: usize = rest.len().min(20);
        let mut digits_len: usize = 0;
        let mut length: usize = 0;
        while digits_len < max_digits {
            let byte: u8 = rest[digits_len];
            if !byte.is_ascii_digit() {
                break;
            }
            length = length
                .checked_mul(10)?
                .checked_add((byte - ZERO_STR_U8) as usize)?;
            digits_len += 1;
        }
        if digits_len == 0 || !rest[digits_len..].starts_with(FAST_PROTOCOL_DEFAULT_SUFFIX) {
            return None;
        }
        let body_start: usize = prefix_len + digits_len + FAST_PROTOCOL_DEFAULT_SUFFIX.len();
        let body_slice: &[u8] = &bytes[body_start..];
        let is_head: bool = self.get_is_head();
        let emit_body: bool = !is_head && !body_slice.is_empty();
        if emit_body
            && (body_slice.len() > length || body_slice.len() > H3_FAST_SINGLE_CHUNK_BODY_MAX)
        {
            return None;
        }
        let digits: &[u8] = &rest[..digits_len];
        let is_zero: bool = digits == b"0";
        let chunk: Bytes = if is_zero {
            Bytes::from_static(H3_STATIC_200_ZERO_HTML)
        } else {
            let block_len: usize = 6 + digits_len;
            let body_len: usize = if emit_body { body_slice.len() } else { 0 };
            let mut varint_buf: [MaybeUninit<u8>; 8] = [const { MaybeUninit::uninit() }; 8];
            let data_hdr_len: usize = if emit_body {
                if body_len < 64 {
                    varint_buf[0].write(body_len as u8);
                    2
                } else {
                    1 + encode_varint_stack(body_len as u64, &mut varint_buf)
                }
            } else {
                0
            };
            let hdr_len: usize = 8 + digits_len + data_hdr_len;
            let total_wire: usize = hdr_len + body_len;
            let slab: &mut BytesMut = self.get_mut_wire_slab();
            slab.clear();
            if slab.capacity() < total_wire {
                Self::reserve_h3_wire_slab(slab);
            }
            let prefix: [u8; 7] = [
                H3_FRAME_HEADERS as u8,
                block_len as u8,
                0x00,
                0x00,
                0xC0 | 25,
                0x50 | 4,
                digits_len as u8,
            ];
            let spare: &mut [MaybeUninit<u8>] = slab.spare_capacity_mut();
            let dst: *mut u8 = spare.as_mut_ptr().cast::<u8>();
            // SAFETY: `slab` was cleared, `slab.capacity() >= total_wire`, and `varint_buf[..data_hdr_len - 1]` is initialized when `emit_body`.
            unsafe {
                ptr::copy_nonoverlapping(prefix.as_ptr(), dst, 7);
                ptr::copy_nonoverlapping(digits.as_ptr(), dst.add(7), digits_len);
                let mut pos: usize = 7 + digits_len;
                dst.add(pos).write(0xC0 | 52);
                pos += 1;
                if emit_body {
                    dst.add(pos).write(H3_FRAME_DATA as u8);
                    pos += 1;
                    let vlen: usize = data_hdr_len - 1;
                    ptr::copy_nonoverlapping(varint_buf.as_ptr().cast::<u8>(), dst.add(pos), vlen);
                    pos += vlen;
                    ptr::copy_nonoverlapping(body_slice.as_ptr(), dst.add(pos), body_len);
                }
                slab.set_len(total_wire);
            }
            slab.split().freeze()
        };
        self.set_announced_len(if is_head { None } else { Some(length) });
        self.set_suppress_body(is_head);
        self.set_head_sent(true);
        if emit_body {
            self.set_body_len(body_slice.len());
        }
        let is_complete: bool = is_head || body_slice.len() == length;
        let caller_len: usize = bytes.len();
        if is_complete {
            return Some(
                match self.poll_write_single_chunk_and_finish(context, chunk) {
                    Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(caller_len)),
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                },
            );
        }
        Some(match self.poll_write_single_chunk(context, chunk) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(caller_len)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        })
    }

    /// Encodes the HTTP/3 `HEADERS` frame plus optional coalesced `DATA` frame and writes once.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The task context.
    /// - `&[u8]` - Serialized HTTP/1.1 head bytes up to and including `\r\n\r\n`.
    /// - `&[u8]` - Optional trailing body bytes already present in the same write.
    /// - `usize` - Caller byte count corresponding to `head_bytes` + `body_bytes`.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - Number of caller bytes accepted, or framing error.
    pub(super) fn poll_emit_head(
        &mut self,
        context: &mut task::Context<'_>,
        head_bytes: &[u8],
        body_bytes: &[u8],
        caller_len: usize,
    ) -> Poll<io::Result<usize>> {
        let is_head: bool = self.get_is_head();
        let wire: &mut Vec<u8> = self.get_mut_pending_wire();
        wire.clear();
        let meta: H3EncodedResponseMeta = match encode_h3_response_head(head_bytes, is_head, wire) {
            Ok(meta) => meta,
            Err(error) => return Poll::Ready(Err(self.fail(&error.to_string()))),
        };
        self.poll_emit_encoded_head(context, meta, body_bytes, caller_len)
    }

    /// Outlined slow path for [`H3DirectTransport::poll_write`] handling pending drains,
    /// non-fast heads, partial headers, and post-head body chunks.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The task context.
    /// - `&[u8]` - The bytes written by the handler or middleware.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - The number of bytes accepted.
    #[inline(never)]
    pub(super) fn poll_write_slow(
        &mut self,
        context: &mut task::Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.get_failed() {
            return Poll::Ready(Err(io::Error::other(MISSING_SEND_CAPACITY)));
        }
        if self.get_pending_wire_offset() < self.get_pending_wire().len()
            || self.get_pending_chunks_start() < H3_PENDING_CHUNKS_EMPTY
        {
            match self.poll_drain_pending_wire(context) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !self.get_head_sent() {
            if self.get_pending_head().is_empty() {
                let is_head: bool = self.get_is_head();
                let wire: &mut Vec<u8> = self.get_mut_pending_wire();
                wire.clear();
                if let Some((meta, body_start)) = try_encode_fast_h3_200_wire(bytes, is_head, wire)
                {
                    return self.poll_emit_encoded_head(
                        context,
                        meta,
                        &bytes[body_start..],
                        bytes.len(),
                    );
                }
                if let Some(body_start) = find_head_end(bytes) {
                    if body_start > RESPONSE_HEAD_MAX {
                        return Poll::Ready(Err(self.fail(RESPONSE_HEAD_TOO_LONG)));
                    }
                    return self.poll_emit_head(
                        context,
                        &bytes[..body_start],
                        &bytes[body_start..],
                        bytes.len(),
                    );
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
            return self.poll_emit_head(
                context,
                &pending_head[..body_start],
                &pending_head[body_start..],
                accepted,
            );
        }
        if self.get_suppress_body() {
            return Poll::Ready(Ok(bytes.len()));
        }
        let accepted: usize = bytes.len().min(MAX_POOLED_BUFFER_CAPACITY);
        if check_body_budget(self.try_get_announced_len(), self.get_body_len(), accepted) {
            return Poll::Ready(Err(self.fail(OVERFLOWING_RESPONSE_BODY)));
        }
        let next_body_len: usize = self.get_body_len() + accepted;
        self.set_body_len(next_body_len);
        self.get_mut_pending_wire().clear();
        self.queue_data_body(&bytes[..accepted]);
        let is_complete: bool = self.try_get_announced_len() == Some(next_body_len);
        match self.poll_drain_pending_wire(context) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                if is_complete {
                    self.mark_finished();
                }
                Poll::Ready(Ok(accepted))
            }
            Poll::Pending => Poll::Ready(Ok(accepted)),
        }
    }
}

/// Inherent implementation of [`H3DirectTransport`].
impl H3DirectTransport {
    /// Creates a direct HTTP/3 transport owning its framing state inline.
    ///
    /// # Arguments
    ///
    /// - `StreamPeers` - Local and remote addresses of the carrying QUIC connection.
    /// - `H3DirectState` - Direct framing state for this stream.
    ///
    /// # Returns
    ///
    /// - `Self` - The direct HTTP/3 transport.
    #[inline(always)]
    pub(crate) fn new(peers: StreamPeers, state: H3DirectState) -> Self {
        Self { peers, state }
    }

    /// Reinitializes this transport in place for a new QUIC send stream.
    ///
    /// # Arguments
    ///
    /// - `H3QuicSendStream` - The QUIC send half of the new request stream.
    /// - `StreamPeers` - Local and remote addresses of the carrying QUIC connection.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when socket peer addresses changed and cached `Stream` addresses must be cleared.
    #[cfg(test)]
    #[inline(always)]
    pub(super) fn reinit(
        &mut self,
        send_stream: H3QuicSendStream,
        peers: StreamPeers,
        is_head: bool,
    ) -> bool {
        let Self {
            peers: slot_peers,
            state,
        } = self;
        let peers_changed: bool = *slot_peers != peers;
        *slot_peers = peers;
        state.reinit(send_stream, is_head);
        peers_changed
    }

    /// Reinitializes this transport in place for a new `StreamId` on `connection` without cloning `Arc`.
    ///
    /// # Arguments
    ///
    /// - `&H3QuicConn` - Active QUIC connection handle.
    /// - `StreamId` - Bidirectional stream identifier.
    /// - `StreamPeers` - Local and remote addresses of the carrying QUIC connection.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when socket peer addresses changed and cached `Stream` addresses must be cleared.
    #[inline(always)]
    pub(super) fn reinit_id(
        &mut self,
        connection: &H3QuicConn,
        id: StreamId,
        peers: StreamPeers,
        is_head: bool,
    ) -> bool {
        let Self {
            peers: slot_peers,
            state,
        } = self;
        let peers_changed: bool = *slot_peers != peers;
        *slot_peers = peers;
        state.reinit_id(connection, id, is_head);
        peers_changed
    }
}

// SAFETY: `H3DirectTransport` is `Send`, and every `&self` method (`Debug`, `peer_addr`,
// `local_addr`, `supports_direct_response`) accesses only `self.peers` (`Copy + Send + Sync`);
// `self.state` is accessed exclusively through `&mut self`.
unsafe impl Sync for H3DirectTransport {}

/// Inherent implementation of [`H3StreamGuard`].
impl H3StreamGuard {
    /// Allocates a fresh boxed HTTP/3 `Stream` wrapping a direct transport.
    ///
    /// # Arguments
    ///
    /// - `H3QuicSendStream` - The QUIC send half of the bidirectional request stream.
    /// - `StreamPeers` - The local and remote addresses of the carrying QUIC connection.
    /// - `RequestConfig` - The active request limits for the stream.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    ///
    /// # Returns
    ///
    /// - `Stream` - The newly constructed direct HTTP/3 stream wrapper.
    #[inline(always)]
    fn new_stream(
        send_stream: H3QuicSendStream,
        peers: StreamPeers,
        request_config: RequestConfig,
        is_head: bool,
    ) -> Stream {
        Stream::from_transport(
            H3DirectTransport::new(
                peers,
                H3DirectState {
                    send_stream: Some(send_stream),
                    pending_wire: Vec::new(),
                    pending_wire_offset: 0,
                    pending_head: Vec::new(),
                    head_sent: false,
                    suppress_body: is_head,
                    is_head,
                    announced_len: None,
                    body_len: 0,
                    finished: false,
                    failed: false,
                    direct_inflight: false,
                    direct_complete: false,
                    pending_chunks: [Bytes::new(), Bytes::new()],
                    pending_chunks_start: H3_PENDING_CHUNKS_EMPTY,
                    wire_slab: BytesMut::new(),
                },
            ),
            request_config,
            false,
        )
    }

    /// Releases the inner [`H3DirectTransport`] handles inside a pooled `Stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - The pooled HTTP/3 stream wrapper.
    #[inline(always)]
    fn release_transport(stream: &mut Stream) {
        let _: Option<()> = stream
            .get_mut_stream()
            .as_any_mut()
            .and_then(|any: &mut dyn Any| any.downcast_mut::<H3DirectTransport>())
            .map(|transport: &mut H3DirectTransport| transport.state.release());
    }

    /// Returns a released HTTP/3 `Stream` back to the worker-local pool when capacity remains.
    ///
    /// # Arguments
    ///
    /// - `Stream` - The released stream wrapper to recycle.
    #[inline(always)]
    pub(crate) fn recycle_stream(mut stream: Stream) {
        Self::release_transport(&mut stream);
        stream.set_closed(false);
        let _: Option<()> = H3_STREAM_POOL
            .try_with(|pool: &RefCell<Vec<PooledH3Stream>>| {
                let mut pool: RefMut<'_, Vec<Stream>> = pool.borrow_mut();
                if pool.len() < MAX_POOLED_CONTEXTS {
                    pool.push(stream);
                }
            })
            .ok();
    }

    /// Reinitializes an existing boxed HTTP/3 `Stream` for a new `StreamId` on `connection` and swaps in `wire_slab`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Existing HTTP/3 stream wrapper to rebind.
    /// - `&H3QuicConn` - Active QUIC connection handle.
    /// - `StreamId` - Bidirectional stream identifier.
    /// - `StreamPeers` - The local and remote addresses of the carrying QUIC connection.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    /// - `&mut BytesMut` - Connection-shared rolling wire slab swapped in place.
    #[inline(always)]
    fn reinit_stream_id_with_slab(
        stream: &mut Stream,
        connection: &H3QuicConn,
        id: StreamId,
        peers: StreamPeers,
        is_head: bool,
        slab: &mut BytesMut,
    ) {
        let peers_changed: bool = stream
            .get_mut_stream()
            .as_any_mut()
            .and_then(|any: &mut dyn Any| any.downcast_mut::<H3DirectTransport>())
            .is_some_and(|transport: &mut H3DirectTransport| {
                let changed: bool = transport.reinit_id(connection, id, peers, is_head);
                mem::swap(transport.state.get_mut_wire_slab(), slab);
                changed
            });
        if peers_changed {
            stream.clear_cached_addrs();
        }
        stream.set_closed(false);
    }

    /// Binds an in-place optional HTTP/3 `Stream` slot to a new `StreamId` on `connection` without cloning `Arc`.
    ///
    /// # Arguments
    ///
    /// - `&'a mut Option<Stream>` - Reusable slot owning the boxed HTTP/3 stream wrapper.
    /// - `&H3QuicConn` - Active QUIC connection handle.
    /// - `StreamId` - Bidirectional stream identifier.
    /// - `StreamPeers` - The local and remote addresses of the carrying QUIC connection.
    /// - `RequestConfig` - The active request limits for the stream.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    /// - `&mut BytesMut` - Connection-shared rolling wire slab swapped in place.
    ///
    /// # Returns
    ///
    /// - `&'a mut Stream` - Mutable reference to the bound stream inside `slot`.
    #[inline(always)]
    pub(crate) fn bind_slot_id_with_slab<'a>(
        slot: &'a mut Option<Stream>,
        connection: &H3QuicConn,
        id: StreamId,
        peers: StreamPeers,
        request_config: RequestConfig,
        is_head: bool,
        slab: &mut BytesMut,
    ) -> &'a mut Stream {
        match slot {
            Some(stream) => {
                Self::reinit_stream_id_with_slab(stream, connection, id, peers, is_head, slab);
                stream
            }
            None => {
                let pooled: Option<Stream> = H3_STREAM_POOL
                    .with(|pool: &RefCell<Vec<PooledH3Stream>>| pool.borrow_mut().pop());
                let stream: Stream = match pooled {
                    Some(mut stream) if *stream.get_request_config() == request_config => {
                        Self::reinit_stream_id_with_slab(
                            &mut stream,
                            connection,
                            id,
                            peers,
                            is_head,
                            slab,
                        );
                        stream
                    }
                    _ => {
                        let mut fresh: Stream = Self::new_stream(
                            connection.send_stream(id),
                            peers,
                            request_config,
                            is_head,
                        );
                        Self::swap_wire_slab(&mut fresh, slab);
                        fresh
                    }
                };
                slot.insert(stream)
            }
        }
    }

    /// Attempts to finalize and release a bound HTTP/3 `Stream` synchronously while reclaiming `wire_slab`
    /// and retaining the connection handle inside `slot` for zero-refcount reuse.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active HTTP/3 stream bound via [`Self::bind_slot_id_with_slab`].
    /// - `&mut BytesMut` - Connection-shared rolling wire slab reclaimed on synchronous finish.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the stream had already completed cleanly and was released inline.
    #[inline(always)]
    pub(crate) fn finish_bound_sync_with_slab(stream: &mut Stream, slab: &mut BytesMut) -> bool {
        let already_finished: bool = stream
            .get_mut_stream()
            .as_any_mut()
            .and_then(|any: &mut dyn Any| any.downcast_mut::<H3DirectTransport>())
            .is_some_and(|transport: &mut H3DirectTransport| {
                if transport.state.finished && !transport.state.failed {
                    transport.state.release_with_retention(true);
                    mem::swap(transport.state.get_mut_wire_slab(), slab);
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

    /// Swaps the active `wire_slab` inside a bound HTTP/3 `Stream` with `slab`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active HTTP/3 stream wrapper.
    /// - `&mut BytesMut` - Connection-shared rolling wire slab.
    #[inline(always)]
    pub(crate) fn swap_wire_slab(stream: &mut Stream, slab: &mut BytesMut) {
        let _: Option<()> = stream
            .get_mut_stream()
            .as_any_mut()
            .and_then(|any: &mut dyn Any| any.downcast_mut::<H3DirectTransport>())
            .map(|transport: &mut H3DirectTransport| {
                mem::swap(transport.state.get_mut_wire_slab(), slab);
            });
    }

    /// Shuts down and releases a bound HTTP/3 `Stream` that did not finish synchronously during handling.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active HTTP/3 stream bound via [`Self::bind_slot_with_slab`].
    #[cold]
    pub(crate) async fn finish_bound_slow(stream: &mut Stream) {
        let _: Result<(), io::Error> = stream.get_mut_stream().shutdown().await;
        Self::release_transport(stream);
        stream.set_closed(false);
    }

    /// Takes a pooled boxed HTTP/3 `Stream` (or allocates one on first use) and binds it to the send stream.
    ///
    /// # Arguments
    ///
    /// - `H3QuicSendStream` - The QUIC send half of the bidirectional request stream.
    /// - `StreamPeers` - The local and remote addresses of the carrying QUIC connection.
    /// - `RequestConfig` - The active request limits for the stream.
    /// - `bool` - Whether the incoming request method was `HEAD`.
    ///
    /// # Returns
    ///
    /// - `Self` - Guard owning the ready `Stream` until dropped.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn take(
        send_stream: H3QuicSendStream,
        peers: StreamPeers,
        request_config: RequestConfig,
        is_head: bool,
    ) -> Self {
        let pooled: Option<Stream> =
            H3_STREAM_POOL.with(|pool: &RefCell<Vec<PooledH3Stream>>| pool.borrow_mut().pop());
        let stream: Stream = match pooled {
            Some(mut stream) if *stream.get_request_config() == request_config => {
                let peers_changed: bool = stream
                    .get_mut_stream()
                    .as_any_mut()
                    .and_then(|any: &mut dyn Any| any.downcast_mut::<H3DirectTransport>())
                    .is_some_and(|transport: &mut H3DirectTransport| {
                        transport.reinit(send_stream, peers, is_head)
                    });
                if peers_changed {
                    stream.clear_cached_addrs();
                }
                stream.set_closed(false);
                stream
            }
            _ => Self::new_stream(send_stream, peers, request_config, is_head),
        };
        Self {
            inner: ManuallyDrop::new(stream),
            recycled: false,
        }
    }

    /// Returns a mutable reference to the pooled `Stream`.
    ///
    /// # Returns
    ///
    /// - `&mut Stream` - The active HTTP/3 stream wrapper.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn stream_mut(&mut self) -> &mut Stream {
        let Self { inner, .. } = self;
        inner
    }

    /// Finalizes the QUIC send stream if not yet finished, then recycles the pooled `Stream`.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) async fn finish(mut self) {
        let Self { inner, recycled } = &mut self;
        *recycled = true;
        // SAFETY: `recycled` is now `true`, so `Drop` will not touch `inner`.
        let mut stream: Stream = unsafe { ManuallyDrop::take(inner) };
        Self::finish_bound_slow(&mut stream).await;
        Self::recycle_stream(stream);
    }
}

/// Returns the pooled HTTP/3 `Stream` to [`H3_STREAM_POOL`] after releasing stream handles.
impl Drop for H3StreamGuard {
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

/// Implements [`fmt::Debug`] for [`H3DirectTransport`].
impl fmt::Debug for H3DirectTransport {
    /// Formats the direct HTTP/3 transport for diagnostic output.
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
            .debug_struct(H3_DIRECT_TRANSPORT_DEBUG_NAME)
            .field(H3_DIRECT_TRANSPORT_PEERS_FIELD, &self.peers)
            .finish()
    }
}

/// Ensures an unfinished QUIC send stream is reset and pooled wire storage is returned on drop.
impl Drop for H3DirectTransport {
    /// Resets the stream when dropped before finishing cleanly and recycles its wire buffer.
    fn drop(&mut self) {
        let Self { state, .. } = self;
        if !state.finished {
            state.reset();
        }
        let wire: Vec<u8> = mem::take(state.get_mut_pending_wire());
        return_h3_buffer(wire);
    }
}

/// Implements [`Transport`] for [`H3DirectTransport`].
impl Transport for H3DirectTransport {
    /// Reports the remote address of the carrying QUIC connection.
    ///
    /// # Returns
    ///
    /// - `Result<SocketAddr, io::Error>` - The peer socket address.
    #[inline(always)]
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        let Self { peers, .. } = self;
        Ok(peers.remote)
    }

    /// Reports the local address of the carrying QUIC connection.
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
    /// - `bool` - Always `true` for [`H3DirectTransport`].
    #[inline(always)]
    fn supports_direct_response(&self) -> bool {
        true
    }

    /// Directly encodes and writes a [`Response`] into HTTP/3 `HEADERS` and `DATA` frames.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned transport.
    /// - `&mut task::Context<'_>` - The task context.
    /// - `&mut Response` - The response to emit directly.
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
        let state: &mut H3DirectState = &mut self.get_mut().state;
        if state.failed {
            return Some(Poll::Ready(Err(io::Error::other(MISSING_SEND_CAPACITY))));
        }
        if state.direct_inflight {
            return Some(state.poll_direct_inflight(context));
        }
        if state.head_sent
            || !state.pending_head.is_empty()
            || response.get_body().len() > MAX_POOLED_BUFFER_CAPACITY
        {
            return None;
        }
        let req_is_head: bool = state.is_head;
        let body_slice: &[u8] = response.get_body().as_slice();
        let fast_ct_byte: Option<u8> = if response.get_status_code() == HttpStatus::Ok.code()
            && !is_head_call
            && body_slice.len() <= H3_FAST_SINGLE_CHUNK_BODY_MAX
        {
            let resp_headers: &ResponseHeaders = response.get_headers();
            if resp_headers.is_empty() {
                Some(QPACK_STATIC_CT_HTML)
            } else if resp_headers.len() == 1 {
                resp_headers
                    .iter()
                    .next()
                    .and_then(|(name, vals): (&String, &VecDeque<String>)| {
                        if name.len() == 12
                            && name.eq_ignore_ascii_case(CONTENT_TYPE)
                            && vals.len() == 1
                        {
                            match vals[0].trim().as_bytes() {
                                QPACK_CONTENT_TYPE_HTML => Some(QPACK_STATIC_CT_HTML),
                                QPACK_CONTENT_TYPE_PLAIN => Some(QPACK_STATIC_CT_PLAIN),
                                QPACK_CONTENT_TYPE_PLAIN_UTF8 => Some(QPACK_STATIC_CT_PLAIN_UTF8),
                                QPACK_CONTENT_TYPE_JSON => Some(QPACK_STATIC_CT_JSON),
                                _ => None,
                            }
                        } else {
                            None
                        }
                    })
            } else {
                None
            }
        } else {
            None
        };
        if let Some(ct_byte) = fast_ct_byte {
            let body_len: usize = body_slice.len();
            let chunk: Bytes = if body_len == 0 {
                let static_frame: &'static [u8] = match ct_byte {
                    QPACK_STATIC_CT_HTML => H3_STATIC_200_ZERO_HTML,
                    QPACK_STATIC_CT_PLAIN => H3_STATIC_200_ZERO_PLAIN,
                    QPACK_STATIC_CT_JSON => H3_STATIC_200_ZERO_JSON,
                    _ => &[
                        0x01,
                        0x05,
                        0x00,
                        0x00,
                        0xD9,
                        0xC4,
                        QPACK_STATIC_CT_PLAIN_UTF8,
                    ],
                };
                Bytes::from_static(static_frame)
            } else {
                let mut digits_buf: [MaybeUninit<u8>; B_20] =
                    [const { MaybeUninit::uninit() }; B_20];
                let digits: &[u8] = format_usize_digits(body_len, &mut digits_buf);
                let digits_len: usize = digits.len();
                let block_len: usize = 6 + digits_len;
                let emit_body: bool = !req_is_head;
                let mut varint_buf: [MaybeUninit<u8>; 8] = [const { MaybeUninit::uninit() }; 8];
                let data_hdr_len: usize = if emit_body {
                    if body_len < 64 {
                        varint_buf[0].write(body_len as u8);
                        2
                    } else {
                        1 + encode_varint_stack(body_len as u64, &mut varint_buf)
                    }
                } else {
                    0
                };
                let total_wire: usize =
                    8 + digits_len + data_hdr_len + if emit_body { body_len } else { 0 };
                let slab: &mut BytesMut = state.get_mut_wire_slab();
                slab.clear();
                if slab.capacity() < total_wire {
                    slab.reserve(H3_WIRE_SLAB_CAPACITY);
                }
                let prefix: [u8; 7] = [
                    H3_FRAME_HEADERS as u8,
                    block_len as u8,
                    0x00,
                    0x00,
                    0xC0 | 25,
                    0x50 | 4,
                    digits_len as u8,
                ];
                let dst: *mut u8 = slab.spare_capacity_mut().as_mut_ptr().cast::<u8>();
                // SAFETY: `slab` was cleared, `slab.capacity() >= total_wire`, and `varint_buf[..data_hdr_len - 1]` is initialized when `emit_body`.
                unsafe {
                    ptr::copy_nonoverlapping(prefix.as_ptr(), dst, 7);
                    ptr::copy_nonoverlapping(digits.as_ptr(), dst.add(7), digits_len);
                    let mut pos: usize = 7 + digits_len;
                    dst.add(pos).write(ct_byte);
                    pos += 1;
                    if emit_body {
                        dst.add(pos).write(H3_FRAME_DATA as u8);
                        pos += 1;
                        let vlen: usize = data_hdr_len - 1;
                        ptr::copy_nonoverlapping(
                            varint_buf.as_ptr().cast::<u8>(),
                            dst.add(pos),
                            vlen,
                        );
                        pos += vlen;
                        ptr::copy_nonoverlapping(body_slice.as_ptr(), dst.add(pos), body_len);
                    }
                    slab.set_len(total_wire);
                }
                slab.split().freeze()
            };
            if !req_is_head && body_len > 0 {
                state.body_len = body_len;
            }
            state.announced_len = if req_is_head { None } else { Some(body_len) };
            state.suppress_body = req_is_head;
            state.head_sent = true;
            return Some(
                match state.poll_write_single_chunk_and_finish(context, chunk) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
                    Poll::Pending => {
                        state.direct_inflight = true;
                        state.direct_complete = true;
                        Poll::Pending
                    }
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                },
            );
        }
        let wire: &mut Vec<u8> = state.get_mut_pending_wire();
        wire.clear();
        let meta: H3EncodedResponseMeta =
            match encode_h3_response_direct(response, is_head_call, req_is_head, wire)? {
                Ok(meta) => meta,
                Err(error) => return Some(Poll::Ready(Err(state.fail(&error.to_string())))),
            };
        state.announced_len = meta.announced_len;
        state.suppress_body = meta.suppress_body;
        state.head_sent = true;
        let body: &[u8] = if meta.suppress_body {
            &[]
        } else {
            response.get_body().as_slice()
        };
        if !body.is_empty() {
            state.queue_data_body(body);
            state.body_len = body.len();
        } else {
            state.pending_wire_offset = 0;
        }
        state.direct_complete = meta.suppress_body || state.announced_len == Some(body.len());
        Some(state.poll_direct_inflight(context))
    }
}

/// Implements [`AsyncRead`] for [`H3DirectTransport`].
impl AsyncRead for H3DirectTransport {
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

/// Implements [`AsyncWrite`] for [`H3DirectTransport`].
impl AsyncWrite for H3DirectTransport {
    /// Encodes written HTTP/1.1 bytes directly into HTTP/3 frames on the QUIC send stream.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned transport.
    /// - `&mut task::Context<'_>` - The task context.
    /// - `&[u8]` - The bytes written by the handler or middleware.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - The number of bytes accepted.
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut task::Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let state: &mut H3DirectState = &mut self.get_mut().state;
        if !state.failed
            && !state.head_sent
            && state.pending_head.is_empty()
            && !bytes.is_empty()
            && let Some(fast_res) = state.try_poll_emit_fast_200_wire_slab(context, bytes)
        {
            return fast_res;
        }
        state.poll_write_slow(context, bytes)
    }

    /// Flushes any backpressured HTTP/3 frame bytes onto the QUIC send stream.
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
        let state: &mut H3DirectState = &mut self.get_mut().state;
        if state.failed {
            return Poll::Ready(Err(io::Error::other(MISSING_SEND_CAPACITY)));
        }
        state.poll_drain_pending_wire(context)
    }

    /// Validates the completed response and synchronously finishes the QUIC send stream.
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
        let state: &mut H3DirectState = &mut self.get_mut().state;
        if state.failed {
            state.reset();
            return Poll::Ready(Err(io::Error::other(MISSING_SEND_CAPACITY)));
        }
        match state.poll_drain_pending_wire(context) {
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
            state.mark_finished();
        }
        Poll::Ready(Ok(()))
    }
}
