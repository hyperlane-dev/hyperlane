use super::*;

/// Inherent implementation of [`Tls13Direct`].
impl Tls13Direct {
    /// Writes the TLS 1.3 record header, inner content type, AEAD encryption, and authentication tag
    /// after the caller has copied `plain_len` plaintext bytes into `out[TLS_RECORD_HEADER_LEN..]`.
    ///
    /// # Arguments
    ///
    /// - `u8` - Inner TLS 1.3 record content type (`ApplicationData`, `Alert`, or `Handshake`).
    /// - `usize` - Number of plaintext bytes already written at `out[TLS_RECORD_HEADER_LEN..]`.
    /// - `&'a mut [MaybeUninit<u8>]` - Destination buffer with capacity `>= plain_len + TLS13_RECORD_OVERHEAD`.
    ///
    /// # Returns
    ///
    /// - `io::Result<&'a [u8]>` - Initialized slice containing the complete encrypted TLS 1.3 record.
    ///
    /// # Safety
    ///
    /// Caller must have initialized `out[TLS_RECORD_HEADER_LEN..TLS_RECORD_HEADER_LEN + plain_len]`
    /// and ensured `out.len() >= plain_len + TLS13_RECORD_OVERHEAD`.
    #[inline(always)]
    unsafe fn seal_prepared_record_uninit<'a>(
        &mut self,
        content_type: u8,
        plain_len: usize,
        out: &'a mut [MaybeUninit<u8>],
    ) -> io::Result<&'a [u8]> {
        let Self { tx, .. } = self;
        let inner_len: usize = plain_len + 1;
        let ct_len: usize = inner_len + TLS13_TAG_LEN;
        let total_len: usize = TLS_RECORD_HEADER_LEN + ct_len;
        let header: [u8; TLS_RECORD_HEADER_LEN] = [
            TLS_CONTENT_APPLICATION_DATA,
            TLS_LEGACY_VERSION_MAJOR,
            TLS_LEGACY_VERSION_MINOR,
            (ct_len >> 8) as u8,
            (ct_len & 0xff) as u8,
        ];
        let base: *mut u8 = out.as_mut_ptr().cast::<u8>();
        // SAFETY: Caller guarantees `out[5..5+plain_len]` is initialized and `out.len() >= total_len`.
        let in_out: &mut [u8] = unsafe {
            ptr::copy_nonoverlapping(header.as_ptr(), base, TLS_RECORD_HEADER_LEN);
            base.add(TLS_RECORD_HEADER_LEN + plain_len)
                .write(content_type);
            RawCast::uninit_slice_assume_init_mut(&mut out[TLS_RECORD_HEADER_LEN..], inner_len)
        };
        let nonce: Nonce = make_tls13_nonce(&tx.iv, tx.seq);
        let tag: Tag = tx
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(header), in_out)
            .map_err(map_tls_aead_error)?;
        tx.seq += 1;
        // SAFETY: `TLS_RECORD_HEADER_LEN + inner_len + TLS13_TAG_LEN == total_len <= out.len()`,
        // and `0..total_len` is now completely initialized.
        unsafe {
            ptr::copy_nonoverlapping(
                tag.as_ref().as_ptr(),
                base.add(TLS_RECORD_HEADER_LEN + inner_len),
                TLS13_TAG_LEN,
            );
            Ok(RawCast::uninit_slice_assume_init(out, total_len))
        }
    }

    /// Encrypts one TLS 1.3 record from up to two plaintext slices directly into uninitialized memory.
    ///
    /// # Arguments
    ///
    /// - `u8` - Inner TLS 1.3 record content type (`ApplicationData`, `Alert`, or `Handshake`).
    /// - `(&[u8], &[u8])` - Primary and optional secondary plaintext slices (`len0 + len1 <= TLS_MAX_PLAINTEXT_CHUNK`).
    /// - `&'a mut [MaybeUninit<u8>]` - Destination buffer with capacity `>= len0 + len1 + TLS13_RECORD_OVERHEAD`.
    ///
    /// # Returns
    ///
    /// - `io::Result<&'a [u8]>` - Initialized slice containing the complete encrypted TLS 1.3 record.
    #[inline(always)]
    pub(super) fn encrypt_record_uninit<'a>(
        &mut self,
        content_type: u8,
        chunks: (&[u8], &[u8]),
        out: &'a mut [MaybeUninit<u8>],
    ) -> io::Result<&'a [u8]> {
        let Self { tx, .. } = &*self;
        if tx.seq == u64::MAX {
            return Err(io::Error::other(TLS_SEQ_EXHAUSTED));
        }
        let len0: usize = chunks.0.len();
        let len1: usize = chunks.1.len();
        let plain_len: usize = len0 + len1;
        let base: *mut u8 = out.as_mut_ptr().cast::<u8>();
        // SAFETY: Caller guarantees `out.len() >= plain_len + TLS13_RECORD_OVERHEAD`, `MaybeUninit<u8>`
        // matches `u8` layout, and copied slices do not overlap `out`.
        unsafe {
            if len0 > 0 {
                ptr::copy_nonoverlapping(chunks.0.as_ptr(), base.add(TLS_RECORD_HEADER_LEN), len0);
            }
            if len1 > 0 {
                ptr::copy_nonoverlapping(
                    chunks.1.as_ptr(),
                    base.add(TLS_RECORD_HEADER_LEN + len0),
                    len1,
                );
            }
            self.seal_prepared_record_uninit(content_type, plain_len, out)
        }
    }

    /// Encrypts one TLS 1.3 record directly from arbitrary [`IoSlice`] chunks into uninitialized memory,
    /// avoiding any intermediate plaintext staging copy on multi-slice vectored writes.
    ///
    /// # Arguments
    ///
    /// - `u8` - Inner TLS 1.3 record content type (`ApplicationData`, `Alert`, or `Handshake`).
    /// - `&[IoSlice<'_>]` - Ordered plaintext slices whose first `plain_len` bytes are encrypted.
    /// - `usize` - Total plaintext bytes to encrypt (`<= TLS_MAX_PLAINTEXT_CHUNK`).
    /// - `&'a mut [MaybeUninit<u8>]` - Destination buffer with capacity `>= plain_len + TLS13_RECORD_OVERHEAD`.
    ///
    /// # Returns
    ///
    /// - `io::Result<&'a [u8]>` - Initialized slice containing the complete encrypted TLS 1.3 record.
    #[inline(never)]
    pub(super) fn encrypt_slices_record_uninit<'a>(
        &mut self,
        content_type: u8,
        slices: &[IoSlice<'_>],
        plain_len: usize,
        out: &'a mut [MaybeUninit<u8>],
    ) -> io::Result<&'a [u8]> {
        let Self { tx, .. } = &*self;
        if tx.seq == u64::MAX {
            return Err(io::Error::other(TLS_SEQ_EXHAUSTED));
        }
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        let mut filled: usize = 0;
        for slice_item in slices {
            let bytes: &[u8] = slice_item.as_ref();
            if bytes.is_empty() {
                continue;
            }
            let take: usize = bytes.len().min(plain_len - filled);
            // SAFETY: `filled + take <= plain_len` and `out.len() >= plain_len + TLS13_RECORD_OVERHEAD`.
            unsafe {
                ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    dst.add(TLS_RECORD_HEADER_LEN + filled),
                    take,
                );
            }
            filled += take;
            if filled == plain_len {
                break;
            }
        }
        // SAFETY: `out[TLS_RECORD_HEADER_LEN..TLS_RECORD_HEADER_LEN + filled]` is initialized above.
        unsafe { self.seal_prepared_record_uninit(content_type, filled, out) }
    }

    /// Appends one encrypted TLS 1.3 record into `out_buf` at `*out_len`.
    ///
    /// # Arguments
    ///
    /// - `u8` - Inner TLS 1.3 record content type.
    /// - `(&[u8], &[u8])` - Primary and optional secondary plaintext slices.
    /// - `&mut Vec<u8>` - Destination ciphertext buffer.
    /// - `&mut usize` - Current valid byte count in `out_buf`, advanced on success.
    ///
    /// # Returns
    ///
    /// - `io::Result<()>` - `Ok(())` once appended, or an encryption error.
    #[inline(always)]
    pub(super) fn append_encrypted_record(
        &mut self,
        content_type: u8,
        chunks: (&[u8], &[u8]),
        out_buf: &mut Vec<u8>,
        out_len: &mut usize,
    ) -> io::Result<()> {
        let total_len: usize = chunks.0.len() + chunks.1.len() + TLS13_RECORD_OVERHEAD;
        if out_buf.is_empty() {
            *out_buf = take_tls_buffer(TLS_RECORD_BUFFER_SIZE.max(total_len));
        }
        let next_len: usize = out_len.saturating_add(total_len);
        if next_len > TLS_MAX_OUTGOING_BUFFER {
            return Err(io::Error::other(TLS_OUTGOING_BUFFER_EXCEEDED));
        }
        if out_buf.len() < next_len {
            out_buf.resize(next_len, 0);
        }
        // SAFETY: `out_buf[*out_len..next_len]` has valid initialized bytes reinterpreted as
        // `MaybeUninit<u8>` of identical layout and alignment.
        let dst: &mut [MaybeUninit<u8>] = unsafe {
            slice::from_raw_parts_mut(
                out_buf.as_mut_ptr().add(*out_len).cast::<MaybeUninit<u8>>(),
                total_len,
            )
        };
        let _: &[u8] = self.encrypt_record_uninit(content_type, chunks, dst)?;
        *out_len = next_len;
        Ok(())
    }

    /// Appends one TLS 1.3 `ApplicationData` record into `out_buf`, emitting a `KeyUpdate` first when `tx.seq` reaches `tx_limit`.
    ///
    /// # Arguments
    ///
    /// - `(&[u8], &[u8])` - Primary and optional secondary plaintext slices.
    /// - `&mut Vec<u8>` - Destination ciphertext buffer.
    /// - `&mut usize` - Current valid byte count in `out_buf`, advanced on success.
    ///
    /// # Returns
    ///
    /// - `io::Result<()>` - `Ok(())` once appended, or an encryption error.
    #[inline(always)]
    pub(super) fn append_app_data_record(
        &mut self,
        chunks: (&[u8], &[u8]),
        out_buf: &mut Vec<u8>,
        out_len: &mut usize,
    ) -> io::Result<()> {
        let needs_key_update: bool = {
            let Self { tx, tx_limit, .. } = &*self;
            tx.seq >= *tx_limit
        };
        if needs_key_update {
            self.queue_tx_key_update(out_buf, out_len)?;
        }
        self.append_encrypted_record(TLS_CONTENT_APPLICATION_DATA, chunks, out_buf, out_len)
    }

    /// Emits a TLS 1.3 `KeyUpdate(update_not_requested)` record into `out_buf` and rotates the TX cipher.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<u8>` - Destination ciphertext buffer.
    /// - `&mut usize` - Current valid byte count in `out_buf`.
    ///
    /// # Returns
    ///
    /// - `io::Result<()>` - `Ok(())` once the update record is queued and TX keys are rotated.
    #[cold]
    #[inline(never)]
    pub(super) fn queue_tx_key_update(
        &mut self,
        out_buf: &mut Vec<u8>,
        out_len: &mut usize,
    ) -> io::Result<()> {
        self.append_encrypted_record(
            TLS_CONTENT_HANDSHAKE,
            (&TLS_KEY_UPDATE_NOT_REQUESTED, &[]),
            out_buf,
            out_len,
        )?;
        let Self { kernel, tx, .. } = self;
        let (next_seq, next_secret): (u64, ConnectionTrafficSecrets) =
            kernel.update_tx_secret().map_err(io::Error::other)?;
        *tx = build_tls13_cipher(next_seq, next_secret)?;
        Ok(())
    }

    /// Processes a decrypted TLS 1.3 post-handshake `KeyUpdate` message, rotating RX (and optionally TX) keys.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Decrypted handshake message bytes.
    /// - `&mut Vec<u8>` - Outgoing ciphertext buffer for any `KeyUpdate` reply.
    /// - `&mut usize` - Current valid byte count in `out_buf`.
    ///
    /// # Returns
    ///
    /// - `io::Result<u8>` - Step code (`2` continue, or `3` flush outgoing `KeyUpdate` reply).
    #[cold]
    #[inline(never)]
    fn handle_peer_handshake(
        &mut self,
        content: &[u8],
        out_buf: &mut Vec<u8>,
        out_len: &mut usize,
    ) -> io::Result<u8> {
        if content.len() != 5
            || content[0] != TLS_HANDSHAKE_KEY_UPDATE
            || content[1] != 0
            || content[2] != 0
            || content[3] != 1
            || content[4] > 1
        {
            return Err(io::Error::other(TLS_INVALID_RECORD));
        }
        let update_requested: bool = content[4] == 1;
        {
            let Self { kernel, rx, .. } = self;
            let (next_seq, next_secret): (u64, ConnectionTrafficSecrets) =
                kernel.update_rx_secret().map_err(io::Error::other)?;
            *rx = build_tls13_cipher(next_seq, next_secret)?;
        }
        if update_requested {
            self.queue_tx_key_update(out_buf, out_len)?;
            return Ok(3);
        }
        Ok(2)
    }

    /// Outlined cold path handling non-application-data TLS 1.3 inner records (`Alert`, `Handshake`, or invalid type).
    ///
    /// # Arguments
    ///
    /// - `u8` - Decrypted inner TLS 1.3 record content type.
    /// - `&[u8]` - Decrypted inner record payload bytes.
    /// - `bool` - Whether application data has already been decrypted in this batch.
    /// - `&mut Vec<u8>` - Outgoing ciphertext buffer for `KeyUpdate` replies.
    /// - `&mut usize` - Current valid byte count in `out_buf`.
    /// - `&mut bool` - Flag set when peer sends `close_notify`.
    ///
    /// # Returns
    ///
    /// - `io::Result<u8>` - Step code (`0` continue loop, `1` read, `3` flush, `4` EOF) or protocol error.
    #[cold]
    #[inline(never)]
    fn handle_non_app_data_inner(
        &mut self,
        inner_type: u8,
        content: &[u8],
        got_app_data: bool,
        out_buf: &mut Vec<u8>,
        out_len: &mut usize,
        peer_closed: &mut bool,
    ) -> io::Result<u8> {
        match inner_type {
            TLS_CONTENT_ALERT => {
                if content.len() == 2 && content[1] == TLS_ALERT_CLOSE_NOTIFY {
                    *peer_closed = true;
                    if got_app_data {
                        return Ok(1);
                    }
                    return Ok(4);
                }
                Err(io::Error::other(TLS_PEER_ALERT))
            }
            TLS_CONTENT_HANDSHAKE => match self.handle_peer_handshake(content, out_buf, out_len) {
                Ok(3) => Ok(3),
                Ok(_) => Ok(0),
                Err(error) => Err(error),
            },
            _ => Err(io::Error::other(TLS_INVALID_RECORD)),
        }
    }

    /// Outlined cold path validating non-`ApplicationData` outer TLS 1.3 records such as legacy `ChangeCipherSpec`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Incoming ciphertext buffer.
    /// - `&mut usize` - Consumed byte cursor, advanced past valid `ChangeCipherSpec` records.
    /// - `u8` - Outer TLS record content type.
    /// - `usize` - Outer TLS record payload length.
    ///
    /// # Returns
    ///
    /// - `io::Result<bool>` - `Ok(true)` to continue loop, `Ok(false)` to wait for more bytes, or error.
    #[cold]
    #[inline(never)]
    fn handle_non_app_outer_record(
        incoming: &[u8],
        consumed: &mut usize,
        outer_type: u8,
        rec_len: usize,
    ) -> io::Result<bool> {
        if outer_type != TLS_CONTENT_CHANGE_CIPHER_SPEC {
            return Err(io::Error::other(TLS_INVALID_RECORD));
        }
        if incoming.len() - *consumed < TLS_RECORD_HEADER_LEN + rec_len {
            return Ok(false);
        }
        if rec_len != 1 || incoming[*consumed + TLS_RECORD_HEADER_LEN] != 1 {
            return Err(io::Error::other(TLS_INVALID_RECORD));
        }
        *consumed += TLS_RECORD_HEADER_LEN + 1;
        Ok(true)
    }

    /// Outlined cold path stripping trailing TLS 1.3 zero padding from a decrypted inner record.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Decrypted inner TLS 1.3 record plaintext slice.
    ///
    /// # Returns
    ///
    /// - `io::Result<(u8, &[u8])>` - Inner content type and unpadded payload slice, or framing error.
    #[cold]
    #[inline(never)]
    fn strip_tls13_padding(plain: &[u8]) -> io::Result<(u8, &[u8])> {
        let mut end_idx: usize = plain.len();
        while end_idx > 0 && plain[end_idx - 1] == 0 {
            end_idx -= 1;
        }
        if end_idx == 0 {
            return Err(io::Error::other(TLS_INVALID_RECORD));
        }
        Ok((plain[end_idx - 1], &plain[..end_idx - 1]))
    }

    /// Outlined cold path spilling overflow decrypted plaintext into a pooled buffer.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<u8>` - Overflow plaintext buffer.
    /// - `&[u8]` - Remaining decrypted application data bytes.
    #[cold]
    #[inline(never)]
    fn spill_decrypted_plaintext(plain_buf: &mut Vec<u8>, rest: &[u8]) {
        if plain_buf.capacity() == 0 {
            *plain_buf = take_tls_buffer_empty();
        }
        plain_buf.extend_from_slice(rest);
    }

    /// Decrypts one or more complete TLS 1.3 records in place directly inside `incoming`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Mutable incoming ciphertext slice decrypted directly in place.
    /// - `&mut Vec<u8>` - Overflow plaintext buffer when caller `buffer` fills.
    /// - `&mut Vec<u8>` - Outgoing ciphertext buffer for `KeyUpdate` replies.
    /// - `&mut usize` - Current valid byte count in `out_buf`.
    /// - `&mut bool` - Flag set when peer sends `close_notify`.
    /// - `&mut ReadBuf<'_>` - Caller destination buffer.
    ///
    /// # Returns
    ///
    /// - `(usize, io::Result<u8>)` - Ciphertext bytes consumed and step code (`0` idle, `1` read, `2` continue, `3` flush, `4` EOF).
    #[inline(always)]
    pub(super) fn decrypt_in_place(
        &mut self,
        incoming: &mut [u8],
        plain_buf: &mut Vec<u8>,
        out_buf: &mut Vec<u8>,
        out_len: &mut usize,
        peer_closed: &mut bool,
        buffer: &mut ReadBuf<'_>,
    ) -> (usize, io::Result<u8>) {
        let mut consumed: usize = 0;
        let mut got_app_data: bool = false;
        let total_in: usize = incoming.len();
        while total_in - consumed >= TLS_RECORD_HEADER_LEN {
            let outer_type: u8 = incoming[consumed];
            let rec_len: usize =
                u16::from_be_bytes([incoming[consumed + 3], incoming[consumed + 4]]) as usize;
            if outer_type != TLS_CONTENT_APPLICATION_DATA {
                match Self::handle_non_app_outer_record(
                    incoming,
                    &mut consumed,
                    outer_type,
                    rec_len,
                ) {
                    Ok(true) => continue,
                    Ok(false) => break,
                    Err(err) => return (consumed, Err(err)),
                }
            }
            if !(TLS13_TAG_LEN + 1..=TLS13_MAX_CIPHERTEXT_LEN).contains(&rec_len) {
                return (consumed, Err(io::Error::other(TLS_INVALID_RECORD)));
            }
            let frame_len: usize = TLS_RECORD_HEADER_LEN + rec_len;
            if total_in - consumed < frame_len {
                break;
            }
            let aad: [u8; TLS_RECORD_HEADER_LEN] = [
                incoming[consumed],
                incoming[consumed + 1],
                incoming[consumed + 2],
                incoming[consumed + 3],
                incoming[consumed + 4],
            ];
            let payload_start: usize = consumed + TLS_RECORD_HEADER_LEN;
            let payload_end: usize = consumed + frame_len;
            let plain_len: usize = {
                let Self { rx, .. } = self;
                if rx.seq == u64::MAX {
                    return (consumed, Err(io::Error::other(TLS_SEQ_EXHAUSTED)));
                }
                let nonce: Nonce = make_tls13_nonce(&rx.iv, rx.seq);
                let plain: &mut [u8] = match rx
                    .key
                    .open_in_place(
                        nonce,
                        Aad::from(aad),
                        &mut incoming[payload_start..payload_end],
                    )
                    .map_err(map_tls_aead_error)
                {
                    Ok(plain) => plain,
                    Err(err) => return (consumed, Err(err)),
                };
                rx.seq += 1;
                plain.len()
            };
            consumed = payload_end;
            let plain_end: usize = payload_start + plain_len;
            let (inner_type, content): (u8, &[u8]) =
                if incoming[plain_end - 1] == TLS_CONTENT_APPLICATION_DATA {
                    (
                        TLS_CONTENT_APPLICATION_DATA,
                        &incoming[payload_start..plain_end - 1],
                    )
                } else {
                    match Self::strip_tls13_padding(&incoming[payload_start..plain_end]) {
                        Ok(pair) => pair,
                        Err(error) => return (consumed, Err(error)),
                    }
                };
            if inner_type == TLS_CONTENT_APPLICATION_DATA {
                if !content.is_empty() {
                    got_app_data = true;
                    if plain_buf.is_empty() && content.len() <= buffer.remaining() {
                        buffer.put_slice(content);
                    } else if plain_buf.is_empty() && buffer.remaining() > 0 {
                        let direct: usize = buffer.remaining();
                        buffer.put_slice(&content[..direct]);
                        Self::spill_decrypted_plaintext(plain_buf, &content[direct..]);
                    } else {
                        Self::spill_decrypted_plaintext(plain_buf, content);
                    }
                }
            } else {
                match self.handle_non_app_data_inner(
                    inner_type,
                    content,
                    got_app_data,
                    out_buf,
                    out_len,
                    peer_closed,
                ) {
                    Ok(0) => {}
                    Ok(code) => return (consumed, Ok(code)),
                    Err(error) => return (consumed, Err(error)),
                }
            }
        }
        if got_app_data {
            (consumed, Ok(1))
        } else {
            (consumed, Ok(0))
        }
    }
}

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
        let Self { session, .. } = self;
        match session {
            TlsSession::Direct(direct) => direct.alpn.as_deref(),
            TlsSession::Unbuffered(conn) => conn.alpn_protocol(),
        }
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
            out_pos, out_len, ..
        } = self;
        if *out_pos >= *out_len {
            return Poll::Ready(Ok(()));
        }
        self.poll_flush_out_slow(context)
    }

    /// Outlined flush loop writing pending ciphertext from `out_buf` to `tcp` and recycling it.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The current task context.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - `Ready(Ok(()))` once `out_buf` is fully written.
    #[cold]
    #[inline(never)]
    fn poll_flush_out_slow(&mut self, context: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        let Self {
            tcp,
            out_buf,
            out_pos,
            out_len,
            ..
        } = self;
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

    /// Outlined cold path spilling unwritten encrypted bytes into a pooled outgoing buffer.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<u8>` - Spillover outgoing ciphertext buffer.
    /// - `&mut usize` - Read cursor in `out_buf`.
    /// - `&mut usize` - Valid length in `out_buf`.
    /// - `&[u8]` - Remaining encrypted TLS record bytes not yet accepted by the socket.
    #[cold]
    #[inline(never)]
    fn spill_encrypted_stack_slice(
        out_buf: &mut Vec<u8>,
        out_pos: &mut usize,
        out_len: &mut usize,
        remaining: &[u8],
    ) {
        let rem: usize = remaining.len();
        *out_buf = take_tls_buffer(TLS_RECORD_BUFFER_SIZE.max(rem));
        out_buf[..rem].copy_from_slice(remaining);
        *out_pos = 0;
        *out_len = rem;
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
                    Self::spill_encrypted_stack_slice(
                        out_buf,
                        out_pos,
                        out_len,
                        &encrypted[written..encrypted_len],
                    );
                }
                Ok(Poll::Ready(plaintext_len))
            }
            Poll::Pending => {
                Self::spill_encrypted_stack_slice(out_buf, out_pos, out_len, encrypted);
                Ok(Poll::Ready(plaintext_len))
            }
            Poll::Ready(Err(error)) => Err(error),
        }
    }

    /// Outlined slow path for direct TLS 1.3 writes exceeding [`TLS_SMALL_STACK_WRITE_PLAINTEXT_CAP`],
    /// `close_notify`, or automatic TX key refresh.
    ///
    /// # Arguments
    ///
    /// - `&mut T` - Underlying async stream.
    /// - `&mut task::Context<'_>` - Current task context.
    /// - `&mut Tls13Direct` - Active zero-alloc TLS 1.3 direct engine.
    /// - `(&[u8], &[u8])` - Primary and optional secondary plaintext slices.
    /// - `bool` - Whether to emit `close_notify` instead of application data.
    /// - `(&mut Vec<u8>, &mut usize, &mut usize, &mut bool)` - Outgoing buffer state and write-closed flag.
    ///
    /// # Returns
    ///
    /// - `io::Result<Poll<usize>>` - Accepted plaintext byte count, or I/O error.
    #[inline(never)]
    fn encrypt_and_write_direct_large_or_close(
        tcp: &mut T,
        context: &mut task::Context<'_>,
        direct: &mut Tls13Direct,
        chunks: (&[u8], &[u8]),
        close_notify: bool,
        out_state: (&mut Vec<u8>, &mut usize, &mut usize, &mut bool),
    ) -> io::Result<Poll<usize>> {
        let (out_buf, out_pos, out_len, write_closed): (
            &mut Vec<u8>,
            &mut usize,
            &mut usize,
            &mut bool,
        ) = out_state;
        let total_plain: usize = chunks.0.len() + chunks.1.len();
        if !close_notify
            && total_plain <= TLS_STACK_WRITE_PLAINTEXT_CAP
            && direct.tx.seq < direct.tx_limit
        {
            let mut stack_out: [MaybeUninit<u8>; TLS_STACK_WRITE_BUF_SIZE] =
                [const { MaybeUninit::uninit() }; TLS_STACK_WRITE_BUF_SIZE];
            let encrypted: &[u8] = direct.encrypt_record_uninit(
                TLS_CONTENT_APPLICATION_DATA,
                chunks,
                &mut stack_out,
            )?;
            return Self::write_encrypted_stack_slice(
                tcp,
                context,
                out_buf,
                out_pos,
                out_len,
                encrypted,
                total_plain,
            );
        }
        let mut accepted_plain: usize = 0;
        if close_notify {
            direct.append_encrypted_record(
                TLS_CONTENT_ALERT,
                (&TLS_CLOSE_NOTIFY_PAYLOAD, &[]),
                out_buf,
                out_len,
            )?;
            *write_closed = true;
        } else if !chunks.1.is_empty() {
            let cap0: usize = chunks.0.len().min(TLS_MAX_PLAINTEXT_CHUNK);
            let cap1: usize = chunks.1.len().min(TLS_MAX_PLAINTEXT_CHUNK - cap0);
            direct.append_app_data_record(
                (&chunks.0[..cap0], &chunks.1[..cap1]),
                out_buf,
                out_len,
            )?;
            accepted_plain = cap0 + cap1;
        } else {
            let batch_cap: usize = chunks.0.len().min(TLS_MULTI_RECORD_BATCH_MAX);
            while accepted_plain < batch_cap {
                let take: usize = (batch_cap - accepted_plain).min(TLS_MAX_PLAINTEXT_CHUNK);
                direct.append_app_data_record(
                    (&chunks.0[accepted_plain..accepted_plain + take], &[]),
                    out_buf,
                    out_len,
                )?;
                accepted_plain += take;
            }
        }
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
                Ok(Poll::Ready(accepted_plain))
            }
            Poll::Pending => Ok(Poll::Ready(accepted_plain)),
            Poll::Ready(Err(error)) => Err(error),
        }
    }

    /// Outlined slow path for unbuffered rustls writes exceeding [`TLS_SMALL_STACK_WRITE_PLAINTEXT_CAP`] or `close_notify`.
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

    /// Inner error-propagating implementation of [`Self::poll_encrypt_and_write_pair`].
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The current task context.
    /// - `(&[u8], &[u8])` - Primary and optional secondary plaintext slices (`len0 + len1 <= TLS_MAX_PLAINTEXT_CHUNK`).
    /// - `bool` - Whether to emit close notification instead of application data.
    ///
    /// # Returns
    ///
    /// - `io::Result<Poll<usize>>` - Number of plaintext bytes accepted or `Poll::Pending`.
    #[inline(always)]
    fn poll_encrypt_and_write_inner(
        &mut self,
        context: &mut task::Context<'_>,
        chunks: (&[u8], &[u8]),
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
        let total_plain: usize = chunks.0.len() + chunks.1.len();
        if total_plain == 0 && !close_notify {
            return Ok(Poll::Ready(0));
        }
        let Self {
            tcp,
            session,
            out_buf,
            out_pos,
            out_len,
            write_closed,
            ..
        } = self;
        match session {
            TlsSession::Direct(direct) => {
                if !close_notify
                    && total_plain <= TLS_SMALL_STACK_WRITE_PLAINTEXT_CAP
                    && direct.tx.seq < direct.tx_limit
                {
                    let mut stack_out: [MaybeUninit<u8>; TLS_SMALL_STACK_WRITE_BUF_SIZE] =
                        [const { MaybeUninit::uninit() }; TLS_SMALL_STACK_WRITE_BUF_SIZE];
                    let encrypted: &[u8] = direct.encrypt_record_uninit(
                        TLS_CONTENT_APPLICATION_DATA,
                        chunks,
                        &mut stack_out,
                    )?;
                    return Self::write_encrypted_stack_slice(
                        tcp,
                        context,
                        out_buf,
                        out_pos,
                        out_len,
                        encrypted,
                        total_plain,
                    );
                }
                Self::encrypt_and_write_direct_large_or_close(
                    tcp,
                    context,
                    direct,
                    chunks,
                    close_notify,
                    (out_buf, out_pos, out_len, write_closed),
                )
            }
            TlsSession::Unbuffered(conn) => Self::poll_encrypt_and_write_unbuffered(
                tcp,
                context,
                conn,
                chunks.0,
                close_notify,
                (out_buf, out_pos, out_len, write_closed),
            ),
        }
    }

    /// Outlined fallback write path for [`TlsSession::Unbuffered`] keeping the TLS 1.3 direct hot loop compact in L1 I-cache.
    ///
    /// # Arguments
    ///
    /// - `&mut T` - Underlying async stream.
    /// - `&mut task::Context<'_>` - Current task context.
    /// - `&mut UnbufferedServerConnection` - Fallback unbuffered rustls server connection.
    /// - `&[u8]` - Plaintext bytes to encrypt.
    /// - `bool` - Whether to emit close notification instead of application data.
    /// - `(&mut Vec<u8>, &mut usize, &mut usize, &mut bool)` - Outgoing buffer state and write-closed flag.
    ///
    /// # Returns
    ///
    /// - `io::Result<Poll<usize>>` - Accepted plaintext byte count or `Poll::Pending`.
    #[cold]
    #[inline(never)]
    fn poll_encrypt_and_write_unbuffered(
        tcp: &mut T,
        context: &mut task::Context<'_>,
        conn: &mut UnbufferedServerConnection,
        plaintext: &[u8],
        close_notify: bool,
        out_state: (&mut Vec<u8>, &mut usize, &mut usize, &mut bool),
    ) -> io::Result<Poll<usize>> {
        let (out_buf, out_pos, out_len, write_closed): (
            &mut Vec<u8>,
            &mut usize,
            &mut usize,
            &mut bool,
        ) = out_state;
        let chunk: &[u8] = &plaintext[..plaintext.len().min(TLS_MAX_PLAINTEXT_CHUNK)];
        loop {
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

    /// Encrypts one plaintext slice and immediately writes it to `tcp`, recycling `out_buf` once sent.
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
        self.poll_encrypt_and_write_pair(context, (plaintext, &[]), close_notify)
    }

    /// Encrypts up to two plaintext slices into one TLS record and immediately writes it to `tcp`.
    ///
    /// # Arguments
    ///
    /// - `&mut task::Context<'_>` - The current task context.
    /// - `(&[u8], &[u8])` - Primary and optional secondary plaintext slices.
    /// - `bool` - Whether to emit close notification instead of application data.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - Number of plaintext bytes accepted.
    #[inline(always)]
    fn poll_encrypt_and_write_pair(
        &mut self,
        context: &mut task::Context<'_>,
        chunks: (&[u8], &[u8]),
        close_notify: bool,
    ) -> Poll<io::Result<usize>> {
        match self.poll_encrypt_and_write_inner(context, chunks, close_notify) {
            Ok(Poll::Ready(written)) => Poll::Ready(Ok(written)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    /// Outlined direct TLS 1.3 multi-slice write path avoiding intermediate plaintext staging.
    ///
    /// # Arguments
    ///
    /// - `&mut T` - Underlying async stream.
    /// - `&mut task::Context<'_>` - Current task context.
    /// - `&mut Tls13Direct` - Active zero-alloc TLS 1.3 direct engine.
    /// - `&[IoSlice<'_>]` - Ordered plaintext slices (`len > 2`).
    /// - `usize` - Total plaintext byte cap (`<= TLS_STACK_WRITE_PLAINTEXT_CAP`).
    /// - `(&mut Vec<u8>, &mut usize, &mut usize)` - Outgoing buffer state.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - Accepted plaintext byte count or I/O error.
    #[inline(never)]
    fn write_direct_slices_stack(
        tcp: &mut T,
        context: &mut task::Context<'_>,
        direct: &mut Tls13Direct,
        buffers: &[IoSlice<'_>],
        cap: usize,
        out_state: (&mut Vec<u8>, &mut usize, &mut usize),
    ) -> Poll<io::Result<usize>> {
        let (out_buf, out_pos, out_len): (&mut Vec<u8>, &mut usize, &mut usize) = out_state;
        let mut stack_out: [MaybeUninit<u8>; TLS_STACK_WRITE_BUF_SIZE] =
            [const { MaybeUninit::uninit() }; TLS_STACK_WRITE_BUF_SIZE];
        let result: io::Result<Poll<usize>> = direct
            .encrypt_slices_record_uninit(
                TLS_CONTENT_APPLICATION_DATA,
                buffers,
                cap,
                &mut stack_out,
            )
            .and_then(|encrypted: &[u8]| {
                Self::write_encrypted_stack_slice(
                    tcp, context, out_buf, out_pos, out_len, encrypted, cap,
                )
            });
        match result {
            Ok(poll) => poll.map(Ok),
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

    /// Processes one slice of incoming ciphertext through the active [`TlsSession`].
    ///
    /// # Arguments
    ///
    /// - `&mut TlsSession` - Active TLS record session.
    /// - `&mut [u8]` - Incoming ciphertext slice to decrypt in place.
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
    pub(super) fn step_incoming_session(
        session: &mut TlsSession,
        incoming: &mut [u8],
        plain_buf: &mut Vec<u8>,
        out_buf: &mut Vec<u8>,
        out_len: &mut usize,
        peer_closed: &mut bool,
        buffer: &mut ReadBuf<'_>,
    ) -> (usize, io::Result<u8>) {
        match session {
            TlsSession::Direct(direct) => {
                direct.decrypt_in_place(incoming, plain_buf, out_buf, out_len, peer_closed, buffer)
            }
            TlsSession::Unbuffered(conn) => Self::step_incoming_tls_slice(
                conn,
                incoming,
                plain_buf,
                out_buf,
                out_len,
                peer_closed,
                buffer,
            ),
        }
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
    #[cold]
    #[inline(never)]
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
    /// Formats the TLS transport for diagnostics.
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
                        session,
                        in_buf,
                        in_pos,
                        in_len,
                        plain_buf,
                        out_buf,
                        out_len,
                        peer_closed,
                        ..
                    } = this;
                    Self::step_incoming_session(
                        session,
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
                                session,
                                plain_buf,
                                out_buf,
                                out_len,
                                peer_closed,
                                ..
                            } = this;
                            let (discard, step): (usize, io::Result<u8>) =
                                Self::step_incoming_session(
                                    session,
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
    /// Encrypts `bytes` in place into the stack or pooled record buffer and writes directly to TCP.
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
            let Self { session, .. } = &*this;
            let is_direct: bool = matches!(session, TlsSession::Direct(_));
            if is_direct {
                return this.poll_encrypt_and_write_pair(context, (first, second), false);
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
            let Self {
                tcp,
                session,
                out_buf,
                out_pos,
                out_len,
                write_closed,
                ..
            } = this;
            if !*write_closed
                && *out_len == 0
                && let TlsSession::Direct(direct) = session
                && direct.tx.seq < direct.tx_limit
            {
                return Self::write_direct_slices_stack(
                    tcp,
                    context,
                    direct,
                    buffers,
                    cap,
                    (out_buf, out_pos, out_len),
                );
            }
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
