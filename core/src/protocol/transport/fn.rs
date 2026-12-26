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
/// - `io::Result<bool>` - `Ok(true)` once all available records have been copied.
#[inline(always)]
fn drain_handshake_read_traffic(
    mut rt: ReadTraffic<'_, '_, ServerConnectionData>,
    plain_buf: &mut Vec<u8>,
) -> io::Result<bool> {
    while let Some(rec) = rt.next_record() {
        let app: AppDataRecord<'_> = rec.map_err(io::Error::other)?;
        plain_buf.extend_from_slice(app.payload);
    }
    Ok(true)
}

/// Runs the TLS server handshake over `tcp` using [`UnbufferedServerConnection`] and pooled buffers.
///
/// # Arguments
///
/// - `Arc<rustls::ServerConfig>` - The validated TLS server configuration.
/// - `T` - The accepted stream transport.
///
/// # Returns
///
/// - `Result<TlsTransport<T>, io::Error>` - The negotiated zero-allocation-write TLS transport.
pub(crate) async fn accept_unbuffered_tls<T>(
    config: Arc<rustls::ServerConfig>,
    mut tcp: T,
) -> Result<TlsTransport<T>, io::Error>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut conn: UnbufferedServerConnection =
        UnbufferedServerConnection::new(config).map_err(io::Error::other)?;
    let mut in_buf: Vec<u8> = take_tls_buffer(TLS_RECORD_BUFFER_SIZE);
    let mut in_len: usize = 0;
    let mut out_buf: Vec<u8> = take_tls_buffer(TLS_RECORD_BUFFER_SIZE);
    let mut out_len: usize = 0;
    let mut plain_buf: Vec<u8> = Vec::new();
    let result: Result<(), io::Error> = loop {
        let UnbufferedStatus { discard, state } = conn.process_tls_records(&mut in_buf[..in_len]);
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
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                TLS_HANDSHAKE_CLOSED,
            )),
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
    if out_len == 0 {
        return_tls_buffer(mem::take(&mut out_buf));
    }
    Ok(TlsTransport {
        tcp,
        conn,
        in_buf,
        in_pos: 0,
        in_len,
        plain_buf,
        plain_pos: 0,
        out_buf,
        out_pos: 0,
        out_len,
        peer_closed: false,
        write_closed: false,
        needs_process: true,
    })
}
