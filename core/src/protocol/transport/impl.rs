use super::*;

/// Inherent implementation of [`TlsTransport`].
impl<T> TlsTransport<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    /// Returns the ALPN protocol negotiated during the TLS handshake, if any.
    ///
    /// # Returns
    ///
    /// - `Option<&[u8]>` - The negotiated ALPN protocol bytes.
    #[inline(always)]
    pub(crate) fn alpn_protocol(&self) -> Option<&[u8]> {
        let Self { conn, .. } = self;
        conn.alpn_protocol()
    }

    /// Returns the retained capacities of `[in_buf, out_buf, plain_buf]` for idle-memory tests.
    #[cfg(test)]
    pub(crate) fn retained_buffer_capacities(&self) -> [usize; 3] {
        let Self {
            in_buf,
            out_buf,
            plain_buf,
            ..
        } = self;
        [in_buf.capacity(), out_buf.capacity(), plain_buf.capacity()]
    }

    /// Discards `count` consumed bytes from the front of `in_buf` and recycles it once empty.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of leading bytes to drop.
    #[inline(always)]
    pub(super) fn discard_incoming(&mut self, count: usize) {
        if count == 0 {
            return;
        }
        let Self {
            in_buf,
            in_pos,
            in_len,
            ..
        } = self;
        let next_pos: usize = in_pos.saturating_add(count);
        if next_pos >= *in_len {
            *in_pos = 0;
            *in_len = 0;
            return_tls_buffer(mem::take(in_buf));
        } else {
            *in_pos = next_pos;
        }
    }

    /// Flushes any pending encrypted bytes in `out_buf[out_pos..out_len]` and recycles `out_buf` once drained.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The current task context.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - `Ready(Ok(()))` once `out_buf` is fully written.
    #[inline(always)]
    fn poll_flush_out(&mut self, context: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        let Self {
            tcp,
            out_buf,
            out_pos,
            out_len,
            ..
        } = self;
        if *out_pos >= *out_len {
            return Poll::Ready(Ok(()));
        }
        while *out_pos < *out_len {
            match Pin::new(&mut *tcp).poll_write(context, &out_buf[*out_pos..*out_len]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        TLS_FLUSH_WRITE_ZERO,
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    *out_pos += written;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        *out_pos = 0;
        *out_len = 0;
        return_tls_buffer(mem::take(out_buf));
        Poll::Ready(Ok(()))
    }

    /// Encrypts one plaintext slice or close-notify alert into `out_buf`, resizing up to `max_out`.
    ///
    /// # Arguments
    ///
    /// - `&mut WriteTraffic<'_, ServerConnectionData>` - Active rustls encryption state.
    /// - `&[u8]` - Plaintext bytes to encrypt when `close_notify` is `false`.
    /// - `bool` - Whether to emit a TLS `close_notify` alert instead of application data.
    /// - `&mut Vec<u8>` - Destination ciphertext buffer.
    /// - `usize` - Current valid byte count in `out_buf`.
    /// - `usize` - Maximum permitted buffer length.
    ///
    /// # Returns
    ///
    /// - `io::Result<usize>` - Number of ciphertext bytes appended to `out_buf`.
    #[inline(always)]
    pub(super) fn encrypt_tls_record_into(
        wt: &mut WriteTraffic<'_, ServerConnectionData>,
        chunk: &[u8],
        close_notify: bool,
        out_buf: &mut Vec<u8>,
        out_len: usize,
        max_out: usize,
    ) -> io::Result<usize> {
        let first: Result<usize, EncryptError> = if close_notify {
            wt.queue_close_notify(&mut out_buf[out_len..])
        } else {
            wt.encrypt(chunk, &mut out_buf[out_len..])
        };
        if let Err(EncryptError::InsufficientSize(need)) = first {
            let next_len: usize = out_len.saturating_add(need.required_size);
            if next_len > max_out {
                return Err(io::Error::other(TLS_OUTGOING_BUFFER_EXCEEDED));
            }
            out_buf.resize(next_len, 0);
            let retry: Result<usize, EncryptError> = if close_notify {
                wt.queue_close_notify(&mut out_buf[out_len..])
            } else {
                wt.encrypt(chunk, &mut out_buf[out_len..])
            };
            retry.map_err(io::Error::other)
        } else {
            first.map_err(io::Error::other)
        }
    }

    /// Writes an already-encrypted stack slice to `tcp`, spilling unwritten tail bytes to `out_buf`.
    ///
    /// # Arguments
    ///
    /// - `&mut T` - Underlying async stream.
    /// - `&mut task::Context<'_>` - Current task context.
    /// - `&mut Vec<u8>` - Spillover outgoing ciphertext buffer.
    /// - `&mut usize` - Read cursor in `out_buf`.
    /// - `&mut usize` - Valid length in `out_buf`.
    /// - `&[u8]` - Encrypted TLS record slice on the stack.
    /// - `usize` - Number of plaintext bytes encrypted into `encrypted`.
    ///
    /// # Returns
    ///
    /// - `io::Result<Poll<usize>>` - Accepted plaintext byte count, or I/O error.
    #[inline(always)]
    fn write_encrypted_stack_slice(
        tcp: &mut T,
        context: &mut task::Context<'_>,
        out_buf: &mut Vec<u8>,
        out_pos: &mut usize,
        out_len: &mut usize,
        encrypted: &[u8],
        plaintext_len: usize,
    ) -> io::Result<Poll<usize>> {
        let encrypted_len: usize = encrypted.len();
        match Pin::new(&mut *tcp).poll_write(context, encrypted) {
            Poll::Ready(Ok(0)) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                TLS_TRANSMIT_WRITE_ZERO,
            )),
            Poll::Ready(Ok(written)) => {
                if written < encrypted_len {
                    let rem: usize = encrypted_len - written;
                    *out_buf = take_tls_buffer(TLS_RECORD_BUFFER_SIZE.max(rem));
                    out_buf[..rem].copy_from_slice(&encrypted[written..encrypted_len]);
                    *out_pos = 0;
                    *out_len = rem;
                }
                Ok(Poll::Ready(plaintext_len))
            }
            Poll::Pending => {
                *out_buf = take_tls_buffer(TLS_RECORD_BUFFER_SIZE.max(encrypted_len));
                out_buf[..encrypted_len].copy_from_slice(encrypted);
                *out_pos = 0;
                *out_len = encrypted_len;
                Ok(Poll::Ready(plaintext_len))
            }
            Poll::Ready(Err(error)) => Err(error),
        }
    }

    /// Outlined slow path for TLS writes exceeding [`TLS_SMALL_STACK_WRITE_PLAINTEXT_CAP`] or `close_notify`.
    ///
    /// Keeping the larger 576-byte stack buffer and pool fallback out of [`Self::poll_encrypt_and_write_inner`]
    /// shrinks the hot `<= 192 B` TLS write stack frame to 256 bytes for better L1 cache residency.
    ///
    /// # Arguments
    ///
    /// - `&mut T` - Underlying async stream.
    /// - `&mut task::Context<'_>` - Current task context.
    /// - `&mut WriteTraffic<'_, ServerConnectionData>` - Active rustls encryption state.
    /// - `&[u8]` - Plaintext chunk (`<= TLS_MAX_PLAINTEXT_CHUNK`).
    /// - `bool` - Whether to emit close notification instead of application data.
    /// - `(&mut Vec<u8>, &mut usize, &mut usize, &mut bool)` - Outgoing ciphertext buffer, read cursor, valid length, and write-closed flag.
    ///
    /// # Returns
    ///
    /// - `io::Result<Poll<usize>>` - Accepted plaintext byte count, or I/O error.
    #[inline(never)]
    fn encrypt_and_write_large_or_close(
        tcp: &mut T,
        context: &mut task::Context<'_>,
        wt: &mut WriteTraffic<'_, ServerConnectionData>,
        chunk: &[u8],
        close_notify: bool,
        out_state: (&mut Vec<u8>, &mut usize, &mut usize, &mut bool),
    ) -> io::Result<Poll<usize>> {
        let (out_buf, out_pos, out_len, write_closed): (
            &mut Vec<u8>,
            &mut usize,
            &mut usize,
            &mut bool,
        ) = out_state;
        if !close_notify && chunk.len() <= TLS_STACK_WRITE_PLAINTEXT_CAP {
            let mut stack_out: [u8; TLS_STACK_WRITE_BUF_SIZE] = [0; TLS_STACK_WRITE_BUF_SIZE];
            let encrypted_len: usize = wt
                .encrypt(chunk, &mut stack_out)
                .map_err(io::Error::other)?;
            return Self::write_encrypted_stack_slice(
                tcp,
                context,
                out_buf,
                out_pos,
                out_len,
                &stack_out[..encrypted_len],
                chunk.len(),
            );
        }
        *out_buf = take_tls_buffer(TLS_RECORD_BUFFER_SIZE);
        let encrypted_len: usize = Self::encrypt_tls_record_into(
            wt,
            chunk,
            close_notify,
            out_buf,
            *out_len,
            TLS_MAX_OUTGOING_BUFFER,
        )?;
        *out_len += encrypted_len;
        *write_closed = close_notify;
        match Pin::new(&mut *tcp).poll_write(context, &out_buf[*out_pos..*out_len]) {
            Poll::Ready(Ok(0)) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                TLS_TRANSMIT_WRITE_ZERO,
            )),
            Poll::Ready(Ok(written)) => {
                *out_pos += written;
                if *out_pos >= *out_len {
                    *out_pos = 0;
                    *out_len = 0;
                    return_tls_buffer(mem::take(out_buf));
                }
                Ok(Poll::Ready(chunk.len()))
            }
            Poll::Pending => Ok(Poll::Ready(chunk.len())),
            Poll::Ready(Err(error)) => Err(error),
        }
    }

    /// Inner error-propagating implementation of [`Self::poll_encrypt_and_write`].
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The current task context.
    /// - `&[u8]` - Plaintext bytes (up to `TLS_MAX_PLAINTEXT_CHUNK`).
    /// - `bool` - Whether to emit close notification instead of application data.
    ///
    /// # Returns
    ///
    /// - `io::Result<Poll<usize>>` - Number of plaintext bytes accepted or `Poll::Pending`.
    #[inline(always)]
    fn poll_encrypt_and_write_inner(
        &mut self,
        context: &mut task::Context<'_>,
        plaintext: &[u8],
        close_notify: bool,
    ) -> io::Result<Poll<usize>> {
        let Self { write_closed, .. } = self;
        if *write_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                TLS_WRITE_SIDE_CLOSED,
            ));
        }
        match self.poll_flush_out(context) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Err(error),
            Poll::Pending => return Ok(Poll::Pending),
        }
        if plaintext.is_empty() && !close_notify {
            return Ok(Poll::Ready(0));
        }
        let chunk: &[u8] = &plaintext[..plaintext.len().min(TLS_MAX_PLAINTEXT_CHUNK)];
        loop {
            let Self {
                tcp,
                conn,
                out_buf,
                out_pos,
                out_len,
                write_closed,
                ..
            } = self;
            let UnbufferedStatus { state, .. } = conn.process_tls_records(&mut []);
            let state: ConnectionState<'_, '_, ServerConnectionData> =
                state.map_err(io::Error::other)?;
            match state {
                ConnectionState::WriteTraffic(mut wt) => {
                    if !close_notify && chunk.len() <= TLS_SMALL_STACK_WRITE_PLAINTEXT_CAP {
                        let mut stack_out: [u8; TLS_SMALL_STACK_WRITE_BUF_SIZE] =
                            [0; TLS_SMALL_STACK_WRITE_BUF_SIZE];
                        let encrypted_len: usize = wt
                            .encrypt(chunk, &mut stack_out)
                            .map_err(io::Error::other)?;
                        return Self::write_encrypted_stack_slice(
                            tcp,
                            context,
                            out_buf,
                            out_pos,
                            out_len,
                            &stack_out[..encrypted_len],
                            chunk.len(),
                        );
                    }
                    return Self::encrypt_and_write_large_or_close(
                        tcp,
                        context,
                        &mut wt,
                        chunk,
                        close_notify,
                        (out_buf, out_pos, out_len, write_closed),
                    );
                }
                ConnectionState::EncodeTlsData(enc) => {
                    encode_tls_data_into(enc, out_buf, out_len, TLS_MAX_OUTGOING_BUFFER)?;
                }
                ConnectionState::TransmitTlsData(transmit) => {
                    while *out_pos < *out_len {
                        match Pin::new(&mut *tcp).poll_write(context, &out_buf[*out_pos..*out_len])
                        {
                            Poll::Ready(Ok(0)) => {
                                transmit.done();
                                return Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    TLS_TRANSMIT_WRITE_ZERO,
                                ));
                            }
                            Poll::Ready(Ok(written)) => {
                                *out_pos += written;
                            }
                            Poll::Ready(Err(error)) => {
                                transmit.done();
                                return Err(error);
                            }
                            Poll::Pending => return Ok(Poll::Pending),
                        }
                    }
                    *out_pos = 0;
                    *out_len = 0;
                    return_tls_buffer(mem::take(out_buf));
                    transmit.done();
                }
                _ => return Err(io::Error::other(TLS_UNEXPECTED_WRITE_STATE)),
            }
        }
    }

    /// Encrypts one plaintext slice into a pooled `out_buf` and immediately writes it to `tcp`,
    /// recycling `out_buf` back to the worker pool as soon as all encrypted bytes are accepted.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The current task context.
    /// - `&[u8]` - Plaintext bytes (up to `TLS_MAX_PLAINTEXT_CHUNK`).
    /// - `bool` - Whether to emit close notification instead of application data.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - Number of plaintext bytes accepted.
    #[inline(always)]
    fn poll_encrypt_and_write(
        &mut self,
        context: &mut task::Context<'_>,
        plaintext: &[u8],
        close_notify: bool,
    ) -> Poll<io::Result<usize>> {
        match self.poll_encrypt_and_write_inner(context, plaintext, close_notify) {
            Ok(Poll::Ready(written)) => Poll::Ready(Ok(written)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    /// Coalesces multi-slice writes larger than [`TLS_STACK_WRITE_PLAINTEXT_CAP`] in an outlined
    /// cold frame so small vectored writes avoid a 16 KiB stack probe.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The current task context.
    /// - `&[IoSlice<'_>]` - Ordered plaintext slices to coalesce.
    /// - `usize` - Byte cap (`<= TLS_MAX_PLAINTEXT_CHUNK`).
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - Total plaintext bytes accepted.
    #[inline(never)]
    fn poll_write_vectored_large(
        &mut self,
        context: &mut task::Context<'_>,
        buffers: &[IoSlice<'_>],
        cap: usize,
    ) -> Poll<io::Result<usize>> {
        let mut scratch: [MaybeUninit<u8>; TLS_MAX_PLAINTEXT_CHUNK] =
            [const { MaybeUninit::uninit() }; TLS_MAX_PLAINTEXT_CHUNK];
        let mut filled: usize = 0;
        for slice_item in buffers {
            let bytes: &[u8] = slice_item.as_ref();
            if bytes.is_empty() {
                continue;
            }
            let take: usize = bytes.len().min(cap - filled);
            // SAFETY: `filled + take <= cap <= TLS_MAX_PLAINTEXT_CHUNK` and `MaybeUninit<u8>`
            // has the exact layout of `u8`.
            unsafe {
                ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    scratch.as_mut_ptr().add(filled).cast::<u8>(),
                    take,
                );
            }
            filled += take;
            if filled == cap {
                break;
            }
        }
        // SAFETY: Exactly `0..filled` bytes were initialized in `scratch` above.
        let coalesced: &[u8] = unsafe { RawCast::uninit_slice_assume_init(&scratch, filled) };
        self.poll_encrypt_and_write(context, coalesced, false)
    }

    /// Processes one slice of incoming ciphertext through rustls and advances read/control state.
    ///
    /// # Arguments
    ///
    /// - `&mut UnbufferedServerConnection` - Active rustls server connection.
    /// - `&mut [u8]` - Incoming ciphertext slice to deframe.
    /// - `&mut Vec<u8>` - Overflow plaintext buffer when caller buffer fills.
    /// - `&mut Vec<u8>` - Outgoing ciphertext buffer for protocol responses.
    /// - `&mut usize` - Current valid byte count in `out_buf`.
    /// - `&mut bool` - Flag set when peer sends `close_notify`.
    /// - `&mut ReadBuf<'_>` - Caller destination buffer.
    ///
    /// # Returns
    ///
    /// - `(usize, io::Result<u8>)` - Bytes to discard and step code (`0` idle, `1` read, `2` continue, `3` flush, `4` EOF).
    #[inline(always)]
    pub(super) fn step_incoming_tls_slice(
        conn: &mut UnbufferedServerConnection,
        incoming: &mut [u8],
        plain_buf: &mut Vec<u8>,
        out_buf: &mut Vec<u8>,
        out_len: &mut usize,
        peer_closed: &mut bool,
        buffer: &mut ReadBuf<'_>,
    ) -> (usize, io::Result<u8>) {
        let UnbufferedStatus { discard, state } = conn.process_tls_records(incoming);
        let step: io::Result<u8> = Self::handle_read_connection_state(
            state,
            plain_buf,
            out_buf,
            out_len,
            peer_closed,
            buffer,
        );
        (discard, step)
    }

    /// Applies one `ConnectionState` yielded during a TLS read step.
    ///
    /// # Arguments
    ///
    /// - `Result<ConnectionState<'_, '_, ServerConnectionData>, rustls::Error>` - State from rustls.
    /// - `&mut Vec<u8>` - Overflow plaintext buffer when caller buffer fills.
    /// - `&mut Vec<u8>` - Outgoing ciphertext buffer for protocol responses.
    /// - `&mut usize` - Current valid byte count in `out_buf`.
    /// - `&mut bool` - Flag set when peer sends `close_notify`.
    /// - `&mut ReadBuf<'_>` - Caller destination buffer.
    ///
    /// # Returns
    ///
    /// - `io::Result<u8>` - Step code (`0` idle, `1` read, `2` continue, `3` flush, `4` EOF).
    #[inline(always)]
    fn handle_read_connection_state(
        state: Result<ConnectionState<'_, '_, ServerConnectionData>, rustls::Error>,
        plain_buf: &mut Vec<u8>,
        out_buf: &mut Vec<u8>,
        out_len: &mut usize,
        peer_closed: &mut bool,
        buffer: &mut ReadBuf<'_>,
    ) -> io::Result<u8> {
        match state {
            Ok(ConnectionState::ReadTraffic(mut rt)) => {
                while let Some(rec) = rt.next_record() {
                    let app: AppDataRecord<'_> = rec.map_err(io::Error::other)?;
                    let payload: &[u8] = app.payload;
                    if plain_buf.is_empty() && buffer.remaining() > 0 {
                        let direct: usize = payload.len().min(buffer.remaining());
                        buffer.put_slice(&payload[..direct]);
                        if direct < payload.len() {
                            *plain_buf = take_tls_buffer_empty();
                            plain_buf.extend_from_slice(&payload[direct..]);
                        }
                    } else {
                        if plain_buf.capacity() == 0 {
                            *plain_buf = take_tls_buffer_empty();
                        }
                        plain_buf.extend_from_slice(payload);
                    }
                }
                Ok(1)
            }
            Ok(ConnectionState::EncodeTlsData(enc)) => {
                encode_tls_data_into(enc, out_buf, out_len, TLS_MAX_OUTGOING_BUFFER)?;
                Ok(2)
            }
            Ok(ConnectionState::TransmitTlsData(transmit)) => {
                if *out_len == 0 {
                    transmit.done();
                    Ok(2)
                } else {
                    Ok(3)
                }
            }
            Ok(ConnectionState::PeerClosed | ConnectionState::Closed) => {
                *peer_closed = true;
                Ok(4)
            }
            Ok(ConnectionState::ReadEarlyData(mut red)) => {
                while red.next_record().is_some() {}
                Ok(2)
            }
            Ok(_) => Ok(0),
            Err(error) => Err(io::Error::other(error)),
        }
    }
}

/// Implements [`fmt::Debug`] for [`TlsTransport`].
impl<T> fmt::Debug for TlsTransport<T> {
    /// Formats the unbuffered TLS transport for diagnostics.
    ///
    /// # Arguments
    ///
    /// - `&mut fmt::Formatter<'_>` - The formatter to write into.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - The formatting result.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            in_len,
            out_len,
            peer_closed,
            ..
        } = self;
        formatter
            .debug_struct("TlsTransport")
            .field("in_len", in_len)
            .field("out_len", out_len)
            .field("peer_closed", peer_closed)
            .finish()
    }
}

/// Returns pooled record buffers to the worker-local pool on drop.
impl<T> Drop for TlsTransport<T> {
    /// Recycles the incoming and outgoing TLS record buffers.
    fn drop(&mut self) {
        let Self {
            in_buf,
            plain_buf,
            out_buf,
            ..
        } = self;
        return_tls_buffer(mem::take(in_buf));
        return_tls_buffer(mem::take(plain_buf));
        return_tls_buffer(mem::take(out_buf));
    }
}

/// Implements [`Transport`] for [`TlsTransport`].
impl<T> Transport for TlsTransport<T>
where
    T: AsyncRead + AsyncWrite + Transport + Unpin + Send + Sync + 'static,
{
    /// Reports the actual peer address.
    ///
    /// # Returns
    ///
    /// - `Result<SocketAddr, io::Error>` - The peer address.
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        let Self { tcp, .. } = self;
        tcp.peer_addr()
    }

    /// Reports the actual local address.
    ///
    /// # Returns
    ///
    /// - `Result<SocketAddr, io::Error>` - The local address.
    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        let Self { tcp, .. } = self;
        tcp.local_addr()
    }
}

/// Implements [`AsyncRead`] for [`TlsTransport`].
impl<T> AsyncRead for TlsTransport<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    /// Reads decrypted TLS application data into `buffer`.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned transport.
    /// - `&mut task::Context<'_>` - The current task context.
    /// - `&mut ReadBuf<'_>` - The destination buffer.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - The read result.
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this: &mut Self = self.get_mut();
        let has_pending_out: bool = {
            let Self {
                out_pos, out_len, ..
            } = this;
            *out_pos < *out_len
        };
        if has_pending_out && let Poll::Ready(Err(error)) = this.poll_flush_out(context) {
            return Poll::Ready(Err(error));
        }
        {
            let Self {
                plain_buf,
                plain_pos,
                peer_closed,
                ..
            } = this;
            if *plain_pos < plain_buf.len() {
                let avail: usize = plain_buf.len() - *plain_pos;
                let take: usize = avail.min(buffer.remaining());
                buffer.put_slice(&plain_buf[*plain_pos..*plain_pos + take]);
                *plain_pos += take;
                if *plain_pos >= plain_buf.len() {
                    return_tls_buffer(mem::take(plain_buf));
                    *plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if *peer_closed {
                return Poll::Ready(Ok(()));
            }
        }
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let initial_filled: usize = buffer.filled().len();
        loop {
            let should_process: bool = {
                let Self {
                    in_pos,
                    in_len,
                    needs_process,
                    ..
                } = this;
                *in_pos < *in_len || *needs_process
            };
            if should_process {
                let (discard, action): (usize, io::Result<u8>) = {
                    let Self {
                        conn,
                        in_buf,
                        in_pos,
                        in_len,
                        plain_buf,
                        out_buf,
                        out_len,
                        peer_closed,
                        ..
                    } = this;
                    Self::step_incoming_tls_slice(
                        conn,
                        &mut in_buf[*in_pos..*in_len],
                        plain_buf,
                        out_buf,
                        out_len,
                        peer_closed,
                        buffer,
                    )
                };
                this.discard_incoming(discard);
                match action {
                    Ok(1) => {
                        let Self {
                            in_pos,
                            in_len,
                            needs_process,
                            ..
                        } = this;
                        if *in_pos >= *in_len {
                            *needs_process = false;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    Ok(2) => continue,
                    Ok(3) => match this.poll_flush_out(context) {
                        Poll::Ready(Ok(())) => continue,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    },
                    Ok(4) => return Poll::Ready(Ok(())),
                    Ok(_) => {
                        let Self {
                            in_pos,
                            in_len,
                            needs_process,
                            ..
                        } = this;
                        if *in_pos >= *in_len {
                            *needs_process = false;
                        }
                    }
                    Err(error) => return Poll::Ready(Err(error)),
                }
            }
            let in_buf_empty: bool = {
                let Self { in_buf, .. } = this;
                in_buf.is_empty()
            };
            if in_buf_empty {
                let mut stack_in: [MaybeUninit<u8>; TLS_STACK_READ_BUF_SIZE] =
                    [const { MaybeUninit::uninit() }; TLS_STACK_READ_BUF_SIZE];
                let mut tcp_buf: ReadBuf<'_> = ReadBuf::uninit(&mut stack_in);
                let poll_result: Poll<io::Result<()>> = {
                    let Self { tcp, .. } = this;
                    Pin::new(&mut *tcp).poll_read(context, &mut tcp_buf)
                };
                match poll_result {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {
                        let filled: &mut [u8] = tcp_buf.filled_mut();
                        let filled_len: usize = filled.len();
                        if filled_len == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                TLS_PEER_CLOSED_WITHOUT_CLOSE_NOTIFY,
                            )));
                        }
                        let mut stack_pos: usize = 0;
                        let mut flush_out_needed: bool = false;
                        while stack_pos < filled_len {
                            let Self {
                                conn,
                                plain_buf,
                                out_buf,
                                out_len,
                                peer_closed,
                                ..
                            } = this;
                            let (discard, step): (usize, io::Result<u8>) =
                                Self::step_incoming_tls_slice(
                                    conn,
                                    &mut filled[stack_pos..],
                                    plain_buf,
                                    out_buf,
                                    out_len,
                                    peer_closed,
                                    buffer,
                                );
                            stack_pos = stack_pos.saturating_add(discard).min(filled_len);
                            match step {
                                Ok(1) => {
                                    if stack_pos >= filled_len {
                                        return Poll::Ready(Ok(()));
                                    }
                                }
                                Ok(2) => continue,
                                Ok(3) => {
                                    flush_out_needed = true;
                                    break;
                                }
                                Ok(4) => return Poll::Ready(Ok(())),
                                Ok(_) => break,
                                Err(error) => return Poll::Ready(Err(error)),
                            }
                        }
                        if stack_pos < filled_len {
                            let rem: usize = filled_len - stack_pos;
                            let mut pooled: Vec<u8> =
                                take_tls_buffer(TLS_RECORD_BUFFER_SIZE.max(rem));
                            pooled[..rem].copy_from_slice(&filled[stack_pos..filled_len]);
                            let Self {
                                in_buf,
                                in_pos,
                                in_len,
                                ..
                            } = this;
                            *in_buf = pooled;
                            *in_pos = 0;
                            *in_len = rem;
                        }
                        if flush_out_needed {
                            let Self { needs_process, .. } = this;
                            *needs_process = true;
                        }
                        if buffer.filled().len() > initial_filled {
                            return Poll::Ready(Ok(()));
                        }
                        if flush_out_needed {
                            match this.poll_flush_out(context) {
                                Poll::Ready(Ok(())) => {}
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        continue;
                    }
                }
            }
            let Self {
                tcp,
                in_buf,
                in_pos,
                in_len,
                needs_process,
                ..
            } = this;
            if *in_len == in_buf.len() {
                if *in_pos > 0 {
                    in_buf.copy_within(*in_pos..*in_len, 0);
                    *in_len -= *in_pos;
                    *in_pos = 0;
                } else if let Err(error) = grow_incoming_tls_buf(in_buf) {
                    return Poll::Ready(Err(error));
                }
            }
            let mut tcp_buf: ReadBuf<'_> = ReadBuf::new(&mut in_buf[*in_len..]);
            match Pin::new(&mut *tcp).poll_read(context, &mut tcp_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let read_len: usize = tcp_buf.filled().len();
                    if read_len == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            TLS_PEER_CLOSED_WITHOUT_CLOSE_NOTIFY,
                        )));
                    }
                    *in_len += read_len;
                    *needs_process = true;
                }
            }
        }
    }
}

/// Implements [`AsyncWrite`] for [`TlsTransport`].
impl<T> AsyncWrite for TlsTransport<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    /// Encrypts `bytes` in place into the pooled record buffer and writes directly to TCP.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned transport.
    /// - `&mut task::Context<'_>` - The current task context.
    /// - `&[u8]` - The plaintext bytes to encrypt and write.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - Number of plaintext bytes accepted.
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut task::Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_encrypt_and_write(context, bytes, false)
    }

    /// Coalesces multiple `IoSlice` buffers (such as HTTP/2 HEADERS + DATA frames)
    /// into a single TLS record and single TCP write when they fit within one record.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned transport.
    /// - `&mut task::Context<'_>` - The current task context.
    /// - `&[IoSlice<'_>]` - Ordered plaintext slices to encrypt.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - Total plaintext bytes accepted.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        context: &mut task::Context<'_>,
        buffers: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this: &mut Self = self.get_mut();
        if buffers.len() == 2 {
            let first: &[u8] = buffers[0].as_ref();
            let second: &[u8] = buffers[1].as_ref();
            if first.is_empty() {
                if second.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                return this.poll_encrypt_and_write(context, second, false);
            }
            if second.is_empty() || first.len() >= TLS_MAX_PLAINTEXT_CHUNK {
                return this.poll_encrypt_and_write(context, first, false);
            }
            let total: usize = first.len().saturating_add(second.len());
            if total <= TLS_STACK_WRITE_PLAINTEXT_CAP {
                let mut small_scratch: [MaybeUninit<u8>; TLS_STACK_WRITE_PLAINTEXT_CAP] =
                    [const { MaybeUninit::uninit() }; TLS_STACK_WRITE_PLAINTEXT_CAP];
                // SAFETY: `total == first.len() + second.len() <= TLS_STACK_WRITE_PLAINTEXT_CAP`.
                unsafe {
                    let dst: *mut u8 = small_scratch.as_mut_ptr().cast::<u8>();
                    ptr::copy_nonoverlapping(first.as_ptr(), dst, first.len());
                    ptr::copy_nonoverlapping(second.as_ptr(), dst.add(first.len()), second.len());
                }
                // SAFETY: Exactly `0..total` bytes were initialized in `small_scratch` above.
                let coalesced: &[u8] =
                    unsafe { RawCast::uninit_slice_assume_init(&small_scratch, total) };
                return this.poll_encrypt_and_write(context, coalesced, false);
            }
            let cap: usize = total.min(TLS_MAX_PLAINTEXT_CHUNK);
            return this.poll_write_vectored_large(context, buffers, cap);
        }
        let mut first_non_empty: Option<&[u8]> = None;
        let mut non_empty_count: usize = 0;
        let mut total_len: usize = 0;
        for slice in buffers {
            let bytes: &[u8] = slice.as_ref();
            if !bytes.is_empty() {
                if first_non_empty.is_none() {
                    first_non_empty = Some(bytes);
                }
                non_empty_count += 1;
                total_len = total_len.saturating_add(bytes.len());
            }
        }
        let Some(first) = first_non_empty else {
            return Poll::Ready(Ok(0));
        };
        if non_empty_count == 1 || first.len() >= TLS_MAX_PLAINTEXT_CHUNK {
            return this.poll_encrypt_and_write(context, first, false);
        }
        let cap: usize = total_len.min(TLS_MAX_PLAINTEXT_CHUNK);
        if cap <= TLS_STACK_WRITE_PLAINTEXT_CAP {
            let mut small_scratch: [MaybeUninit<u8>; TLS_STACK_WRITE_PLAINTEXT_CAP] =
                [const { MaybeUninit::uninit() }; TLS_STACK_WRITE_PLAINTEXT_CAP];
            let mut filled: usize = 0;
            for slice_item in buffers {
                let bytes: &[u8] = slice_item.as_ref();
                if bytes.is_empty() {
                    continue;
                }
                let take: usize = bytes.len();
                // SAFETY: `filled + take <= cap <= TLS_STACK_WRITE_PLAINTEXT_CAP` and `MaybeUninit<u8>`
                // has the exact layout of `u8`.
                unsafe {
                    ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        small_scratch.as_mut_ptr().add(filled).cast::<u8>(),
                        take,
                    );
                }
                filled += take;
            }
            // SAFETY: Exactly `0..filled` bytes were initialized in `small_scratch` above.
            let coalesced: &[u8] =
                unsafe { RawCast::uninit_slice_assume_init(&small_scratch, filled) };
            return this.poll_encrypt_and_write(context, coalesced, false);
        }
        this.poll_write_vectored_large(context, buffers, cap)
    }

    /// Advertises vectored write coalescing support so HTTP/2 batches HEADERS + DATA.
    ///
    /// # Returns
    ///
    /// - `bool` - Always `true`.
    fn is_write_vectored(&self) -> bool {
        true
    }

    /// Flushes any pending encrypted TLS bytes and flushes the underlying TCP socket.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned transport.
    /// - `&mut task::Context<'_>` - The current task context.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - The flush result.
    fn poll_flush(self: Pin<&mut Self>, context: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        let this: &mut Self = self.get_mut();
        match this.poll_flush_out(context) {
            Poll::Ready(Ok(())) => {
                let Self { tcp, .. } = this;
                Pin::new(&mut *tcp).poll_flush(context)
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Sends the TLS `close_notify` alert and shuts down the underlying TCP socket.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - The pinned transport.
    /// - `&mut task::Context<'_>` - The current task context.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - The shutdown result.
    fn poll_shutdown(
        self: Pin<&mut Self>,
        context: &mut task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this: &mut Self = self.get_mut();
        match this.poll_flush_out(context) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        let needs_close: bool = {
            let Self { write_closed, .. } = this;
            !*write_closed
        };
        if needs_close {
            match this.poll_encrypt_and_write(context, &[], true) {
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        match this.poll_flush_out(context) {
            Poll::Ready(Ok(())) => {
                let Self { tcp, .. } = this;
                Pin::new(&mut *tcp).poll_shutdown(context)
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}
