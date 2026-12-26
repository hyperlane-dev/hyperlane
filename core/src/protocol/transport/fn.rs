use super::*;

/// Takes a pooled TLS record buffer sized to `size` bytes.
///
/// # Arguments
///
/// - `usize` - Minimum initialized length required.
///
/// # Returns
///
/// - `Vec<u8>` - A reusable buffer of at least `size` bytes.
#[inline(always)]
pub(crate) fn take_tls_buffer(size: usize) -> Vec<u8> {
    TLS_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| {
        let mut buf: Vec<u8> = pool.borrow_mut().pop().unwrap_or_else(|| vec![0; size]);
        if buf.len() < size {
            buf.resize(size, 0);
        }
        buf
    })
}

/// Takes an empty pooled TLS buffer preserving worker-pool capacity without zero-filling.
///
/// # Returns
///
/// - `Vec<u8>` - An empty reusable byte buffer.
#[inline(always)]
pub(crate) fn take_tls_buffer_empty() -> Vec<u8> {
    TLS_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| {
        let mut buf: Vec<u8> = pool
            .borrow_mut()
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(TLS_RECORD_BUFFER_SIZE));
        buf.clear();
        buf
    })
}

/// Returns a TLS record buffer to the worker-local pool if within size limits.
///
/// # Arguments
///
/// - `Vec<u8>` - The buffer to recycle.
#[inline(always)]
pub(crate) fn return_tls_buffer(buf: Vec<u8>) {
    if buf.capacity() == 0 || buf.capacity() > TLS_MAX_INCOMING_BUFFER {
        return;
    }
    let _: Option<()> = TLS_BUFFER_POOL
        .try_with(|pool: &RefCell<Vec<Vec<u8>>>| {
            let mut pool: RefMut<'_, Vec<Vec<u8>>> = pool.borrow_mut();
            if pool.len() < MAX_POOLED_TLS_BUFFERS {
                pool.push(buf);
            }
        })
        .ok();
}

/// Maps a `ring` AEAD [`Unspecified`] failure into an [`io::Error`].
///
/// # Arguments
///
/// - `Unspecified` - Opaque `ring` AEAD error.
///
/// # Returns
///
/// - `io::Error` - TLS 1.3 AEAD I/O error.
#[cold]
#[inline(never)]
pub(super) fn map_tls_aead_error(_: Unspecified) -> io::Error {
    io::Error::other(TLS_DECRYPT_FAILED)
}

/// Builds a one-direction [`Tls13Cipher`] from raw algorithm, key bytes, IV bytes, and sequence number.
///
/// # Arguments
///
/// - `&'static Algorithm` - The `ring` AEAD algorithm (`AES_128_GCM` or `AES_256_GCM`).
/// - `&[u8]` - Raw AEAD key bytes.
/// - `&[u8]` - Raw 12-byte static IV slice.
/// - `u64` - Initial 64-bit TLS record sequence number.
///
/// # Returns
///
/// - `io::Result<Tls13Cipher>` - Ready cipher state, or an error if key/IV sizing is invalid.
#[inline(always)]
pub(super) fn build_tls13_cipher_raw(
    alg: &'static Algorithm,
    key_bytes: &[u8],
    iv_bytes: &[u8],
    seq: u64,
) -> io::Result<Tls13Cipher> {
    let unbound: UnboundKey =
        UnboundKey::new(alg, key_bytes).map_err(|_| io::Error::other(TLS_UNSUPPORTED_SECRET))?;
    let iv: [u8; 12] = iv_bytes
        .try_into()
        .map_err(|_| io::Error::other(TLS_UNSUPPORTED_SECRET))?;
    Ok(Tls13Cipher {
        key: LessSafeKey::new(unbound),
        iv,
        seq,
    })
}

/// Converts extracted rustls TLS 1.3 AEAD traffic secrets into a zero-alloc [`Tls13Cipher`].
///
/// # Arguments
///
/// - `u64` - Initial TLS record sequence number.
/// - `ConnectionTrafficSecrets` - Extracted rustls traffic key and IV.
///
/// # Returns
///
/// - `io::Result<Tls13Cipher>` - Ready AEAD cipher state, or an unsupported-suite error.
#[inline(always)]
pub(super) fn build_tls13_cipher(
    seq: u64,
    secret: ConnectionTrafficSecrets,
) -> io::Result<Tls13Cipher> {
    macro_rules! dispatch_secret {
        ($secret:expr, $seq:expr) => {{
            let mut result: io::Result<Tls13Cipher> = Err(io::Error::other(TLS_UNSUPPORTED_SECRET));
            match $secret {
                ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                    result = build_tls13_cipher_raw(&AES_128_GCM, key.as_ref(), iv.as_ref(), $seq);
                }
                ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
                    result = build_tls13_cipher_raw(&AES_256_GCM, key.as_ref(), iv.as_ref(), $seq);
                }
                ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                    result =
                        build_tls13_cipher_raw(&CHACHA20_POLY1305, key.as_ref(), iv.as_ref(), $seq);
                }
                _ => {}
            }
            result
        }};
    }
    dispatch_secret!(&secret, seq)
}

/// Computes the 96-bit TLS 1.3 per-record AEAD nonce (`iv XOR seq_be`) per RFC 8446 §5.3.
///
/// # Arguments
///
/// - `&[u8; 12]` - Static 96-bit traffic IV.
/// - `u64` - 64-bit TLS record sequence number.
///
/// # Returns
///
/// - `Nonce` - Unique `ring` AEAD nonce for this record.
#[inline(always)]
pub(super) fn make_tls13_nonce(iv: &[u8; 12], seq: u64) -> Nonce {
    let mut bytes: [u8; 12] = *iv;
    let tail: u64 = u64::from_be_bytes([
        bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
    ]) ^ seq;
    bytes[4..12].copy_from_slice(&tail.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

/// Encodes a pending rustls handshake or control record into `out_buf`, growing up to `max_out`.
///
/// # Arguments
///
/// - `EncodeTlsData<'_, ServerConnectionData>` - Pending rustls record encoder.
/// - `&mut Vec<u8>` - Destination ciphertext buffer.
/// - `&mut usize` - Current valid byte count in `out_buf`.
/// - `usize` - Maximum permitted buffer length.
///
/// # Returns
///
/// - `io::Result<()>` - `Ok(())` once the record has been copied into `out_buf`.
#[inline(always)]
pub(super) fn encode_tls_data_into(
    mut enc: EncodeTlsData<'_, ServerConnectionData>,
    out_buf: &mut Vec<u8>,
    out_len: &mut usize,
    max_out: usize,
) -> io::Result<()> {
    if out_buf.is_empty() {
        *out_buf = take_tls_buffer(TLS_RECORD_BUFFER_SIZE);
    }
    let first: Result<usize, EncodeError> = enc.encode(&mut out_buf[*out_len..]);
    let written: usize = if let Err(EncodeError::InsufficientSize(need)) = first {
        let next_len: usize = out_len.saturating_add(need.required_size);
        if next_len > max_out {
            return Err(io::Error::other(TLS_OUTGOING_BUFFER_EXCEEDED));
        }
        out_buf.resize(next_len, 0);
        enc.encode(&mut out_buf[*out_len..])
            .map_err(io::Error::other)?
    } else {
        first.map_err(io::Error::other)?
    };
    *out_len += written;
    Ok(())
}

/// Doubles `in_buf` up to [`TLS_MAX_INCOMING_BUFFER`], returning an error when already at capacity.
///
/// # Arguments
///
/// - `&mut Vec<u8>` - Incoming ciphertext buffer to expand.
///
/// # Returns
///
/// - `io::Result<()>` - `Ok(())` when expanded, or an error when the safety cap is reached.
#[inline(always)]
pub(super) fn grow_incoming_tls_buf(in_buf: &mut Vec<u8>) -> io::Result<()> {
    if in_buf.len() >= TLS_MAX_INCOMING_BUFFER {
        return Err(io::Error::other(TLS_INCOMING_BUFFER_EXCEEDED));
    }
    let next_len: usize = (in_buf.len() * 2).min(TLS_MAX_INCOMING_BUFFER);
    in_buf.resize(next_len, 0);
    Ok(())
}

/// Drains all available application-data records from `rt` into `plain_buf`.
///
/// # Arguments
///
/// - `ReadTraffic<'_, '_, ServerConnectionData>` - Active rustls plaintext reader.
/// - `&mut Vec<u8>` - Destination plaintext buffer.
///
/// # Returns
///
/// - `io::Result<bool>` - `Ok(false)` to continue flushing any pending post-handshake tickets.
#[inline(always)]
fn drain_handshake_read_traffic(
    mut rt: ReadTraffic<'_, '_, ServerConnectionData>,
    plain_buf: &mut Vec<u8>,
) -> io::Result<bool> {
    while let Some(rec) = rt.next_record() {
        let app: AppDataRecord<'_> = rec.map_err(io::Error::other)?;
        plain_buf.extend_from_slice(app.payload);
    }
    Ok(false)
}

/// Runs the TLS server handshake over `tcp` using [`UnbufferedServerConnection`] and upgrades
/// TLS 1.3 AES-GCM sessions to the zero-allocation in-place [`Tls13Direct`] record engine.
///
/// # Arguments
///
/// - `Arc<rustls::ServerConfig>` - The validated TLS server configuration.
/// - `T` - The accepted stream transport.
///
/// # Returns
///
/// - `Result<TlsTransport<T>, io::Error>` - The negotiated zero-allocation TLS transport.
pub(crate) async fn accept_unbuffered_tls<T>(
    config: Arc<rustls::ServerConfig>,
    mut tcp: T,
) -> Result<TlsTransport<T>, io::Error>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let extract_secrets: bool = config.enable_secret_extraction;
    let mut conn: UnbufferedServerConnection =
        UnbufferedServerConnection::new(config).map_err(io::Error::other)?;
    let mut in_buf: Vec<u8> = take_tls_buffer(TLS_RECORD_BUFFER_SIZE);
    let mut in_len: usize = 0;
    let mut out_buf: Vec<u8> = take_tls_buffer(TLS_RECORD_BUFFER_SIZE);
    let mut out_len: usize = 0;
    let mut plain_buf: Vec<u8> = Vec::new();
    let mut peer_closed: bool = false;
    let result: Result<(), io::Error> = loop {
        let input_slice: &mut [u8] = if conn.is_handshaking() || !extract_secrets {
            &mut in_buf[..in_len]
        } else {
            &mut []
        };
        let UnbufferedStatus { discard, state } = conn.process_tls_records(input_slice);
        let outcome: Result<bool, io::Error> = match state {
            Ok(ConnectionState::EncodeTlsData(enc)) => {
                encode_tls_data_into(enc, &mut out_buf, &mut out_len, TLS_MAX_INCOMING_BUFFER * 2)
                    .map(|()| false)
            }
            Ok(ConnectionState::TransmitTlsData(transmit)) => {
                let write_res: Result<(), io::Error> = tcp.write_all(&out_buf[..out_len]).await;
                out_len = 0;
                transmit.done();
                write_res.map(|()| false)
            }
            Ok(ConnectionState::BlockedHandshake) => {
                if discard > 0 {
                    in_buf.copy_within(discard..in_len, 0);
                    in_len -= discard;
                }
                if in_len == in_buf.len()
                    && let Err(error) = grow_incoming_tls_buf(&mut in_buf)
                {
                    break Err(error);
                }
                match tcp.read(&mut in_buf[in_len..]).await {
                    Ok(0) => {
                        break Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            TLS_HANDSHAKE_EOF,
                        ));
                    }
                    Ok(n) => {
                        in_len += n;
                        continue;
                    }
                    Err(error) => break Err(error),
                }
            }
            Ok(ConnectionState::WriteTraffic(_)) => Ok(true),
            Ok(ConnectionState::ReadTraffic(rt)) => {
                drain_handshake_read_traffic(rt, &mut plain_buf)
            }
            Ok(ConnectionState::ReadEarlyData(mut red)) => {
                while red.next_record().is_some() {}
                Ok(false)
            }
            Ok(_) => {
                if !plain_buf.is_empty() {
                    peer_closed = true;
                    Ok(true)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        TLS_HANDSHAKE_CLOSED,
                    ))
                }
            }
            Err(error) => {
                let UnbufferedStatus {
                    state: alert_state, ..
                } = conn.process_tls_records(&mut in_buf[discard..in_len]);
                if let Ok(ConnectionState::EncodeTlsData(mut enc)) = alert_state {
                    let written: usize = enc.encode(&mut out_buf[out_len..]).unwrap_or(0);
                    out_len += written;
                    let _: Result<(), io::Error> = tcp.write_all(&out_buf[..out_len]).await;
                }
                break Err(io::Error::other(error));
            }
        };
        if discard > 0 {
            in_buf.copy_within(discard..in_len, 0);
            in_len -= discard;
        }
        match outcome {
            Ok(true) => break Ok(()),
            Ok(false) => {}
            Err(error) => break Err(error),
        }
    };
    if let Err(error) = result {
        return_tls_buffer(in_buf);
        return_tls_buffer(out_buf);
        return Err(error);
    }
    if in_len == 0 {
        return_tls_buffer(mem::take(&mut in_buf));
    }
    return_tls_buffer(mem::take(&mut out_buf));
    let alpn: Option<Vec<u8>> = conn.alpn_protocol().map(<[u8]>::to_vec);
    let negotiated_suite: Option<CipherSuite> = conn
        .negotiated_cipher_suite()
        .map(|suite: SupportedCipherSuite| suite.suite());
    let tx_limit: Option<u64> = match negotiated_suite {
        Some(CipherSuite::TLS13_AES_128_GCM_SHA256 | CipherSuite::TLS13_AES_256_GCM_SHA384) => {
            Some(TLS13_AES_GCM_TX_LIMIT)
        }
        Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256) => Some(TLS13_CHACHA20_TX_LIMIT),
        _ => None,
    };
    let session: TlsSession = if let Some(limit) = tx_limit
        && extract_secrets
    {
        let (secrets, kernel): (ExtractedSecrets, KernelConnection<ServerConnectionData>) = conn
            .dangerous_into_kernel_connection()
            .map_err(io::Error::other)?;
        let tx: Tls13Cipher = build_tls13_cipher(secrets.tx.0, secrets.tx.1)?;
        let rx: Tls13Cipher = build_tls13_cipher(secrets.rx.0, secrets.rx.1)?;
        TlsSession::Direct(Box::new(Tls13Direct {
            kernel,
            tx,
            rx,
            tx_limit: limit,
            alpn,
        }))
    } else {
        TlsSession::Unbuffered(Box::new(conn))
    };
    let needs_process: bool = match &session {
        TlsSession::Direct(_) => in_len > 0,
        TlsSession::Unbuffered(_) => true,
    };
    Ok(TlsTransport {
        tcp,
        session,
        in_buf,
        in_pos: 0,
        in_len,
        plain_buf,
        plain_pos: 0,
        out_buf,
        out_pos: 0,
        out_len,
        peer_closed,
        write_closed: false,
        needs_process,
    })
}
