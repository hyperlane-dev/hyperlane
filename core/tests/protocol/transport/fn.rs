use super::*;

fn tls_fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/tls")
        .join(name)
}

fn build_unbuffered_test_server_tls(alpn: Vec<Vec<u8>>) -> Arc<rustls::ServerConfig> {
    let base: Arc<rustls::ServerConfig> = build_test_server_tls(alpn, 0);
    let mut cfg: rustls::ServerConfig = (*base).clone();
    cfg.enable_secret_extraction = false;
    Arc::new(cfg)
}

fn unbuffered_conn_mut(tr: &mut TlsTransport<MockIo>) -> &mut UnbufferedServerConnection {
    match &mut tr.session {
        TlsSession::Unbuffered(conn) => conn,
        TlsSession::Direct(_) => panic!("expected unbuffered session"),
    }
}

fn direct_session_mut(tr: &mut TlsTransport<MockIo>) -> &mut Tls13Direct {
    match &mut tr.session {
        TlsSession::Direct(direct) => direct,
        TlsSession::Unbuffered(_) => panic!("expected direct tls 1.3 session"),
    }
}

fn build_test_server_tls(alpn: Vec<Vec<u8>>, max_early_data: u32) -> Arc<rustls::ServerConfig> {
    if max_early_data > 0 {
        let chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(tls_fixture("leaf-chain.pem"))
                .unwrap()
                .collect::<Result<Vec<CertificateDer<'static>>, pem::Error>>()
                .unwrap();
        let key: PrivateKeyDer<'static> =
            PrivateKeyDer::from_pem_file(tls_fixture("leaf.key")).unwrap();
        let mut cfg: rustls::ServerConfig =
            rustls::ServerConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
                .with_protocol_versions(&[&TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .unwrap();
        cfg.alpn_protocols = alpn;
        cfg.max_early_data_size = max_early_data;
        cfg.session_storage = ServerSessionMemoryCache::new(16);
        return Arc::new(cfg);
    }
    let tls: TlsConfig = TlsConfig::new(
        tls_fixture("leaf-chain.pem").to_string_lossy().to_string(),
        tls_fixture("leaf.key").to_string_lossy().to_string(),
    );
    let base: Arc<rustls::ServerConfig> =
        build_server_tls_config(&tls, b"http/1.1", &[&TLS13]).unwrap();
    let mut cfg: rustls::ServerConfig = (*base).clone();
    cfg.alpn_protocols = alpn;
    cfg.session_storage = ServerSessionMemoryCache::new(16);
    Arc::new(cfg)
}

fn build_test_client_tls(alpn: Vec<Vec<u8>>, enable_early_data: bool) -> Arc<ClientConfig> {
    let mut roots: RootCertStore = RootCertStore::empty();
    let ca: CertificateDer<'static> = CertificateDer::from_pem_file(tls_fixture("ca.pem")).unwrap();
    roots.add(ca).unwrap();
    let mut cfg: ClientConfig =
        rustls::ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    cfg.enable_early_data = enable_early_data;
    Arc::new(cfg)
}

fn drive_client_records(
    client: &mut UnbufferedClientConnection,
    incoming: &mut Vec<u8>,
) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut scratch: Vec<u8> = vec![0u8; 32 * 1024];
    loop {
        let UnbufferedStatus { discard, state } = client.process_tls_records(incoming);
        let done: bool = match state {
            Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                let n: usize = enc.encode(&mut scratch).unwrap();
                out.extend_from_slice(&scratch[..n]);
                false
            }
            Ok(ConnectionState::TransmitTlsData(tx)) => {
                tx.done();
                false
            }
            Ok(ConnectionState::ReadTraffic(mut rt)) => {
                while let Some(rec) = rt.next_record() {
                    let _: usize = rec.unwrap().payload.len();
                }
                false
            }
            Ok(
                ConnectionState::BlockedHandshake
                | ConnectionState::WriteTraffic(_)
                | ConnectionState::PeerClosed
                | ConnectionState::Closed,
            ) => true,
            _ => true,
        };
        if discard > 0 {
            incoming.drain(..discard);
        }
        if done {
            break;
        }
    }
    out
}

fn client_encrypt_record(client: &mut UnbufferedClientConnection, payload: &[u8]) -> Vec<u8> {
    let UnbufferedStatus { state, .. } = client.process_tls_records(&mut []);
    let Ok(ConnectionState::WriteTraffic(mut wt)) = state else {
        panic!("expected WriteTraffic");
    };
    let mut buf: Vec<u8> = vec![0u8; payload.len() + 256];
    let n: usize = wt.encrypt(payload, &mut buf).unwrap();
    buf.truncate(n);
    buf
}

fn client_close_notify_record(client: &mut UnbufferedClientConnection) -> Vec<u8> {
    let UnbufferedStatus { state, .. } = client.process_tls_records(&mut []);
    let Ok(ConnectionState::WriteTraffic(mut wt)) = state else {
        panic!("expected WriteTraffic");
    };
    let mut buf: Vec<u8> = vec![0u8; 256];
    let n: usize = wt.queue_close_notify(&mut buf).unwrap();
    buf.truncate(n);
    buf
}

fn try_handshake_via_duplex(
    server_cfg: Arc<rustls::ServerConfig>,
    client_cfg: Arc<ClientConfig>,
    append_app_data: Option<&[u8]>,
    append_close_notify: bool,
    trailing_bytes: &[u8],
) -> io::Result<(TlsTransport<MockIo>, UnbufferedClientConnection)> {
    let name: ServerName<'static> = ServerName::try_from("localhost").unwrap();
    let mut client: UnbufferedClientConnection =
        UnbufferedClientConnection::new(client_cfg, name).unwrap();
    let ch: Vec<u8> = drive_client_records(&mut client, &mut Vec::new());
    let mock: MockIo = MockIo::new();
    let split: usize = ch.len() / 2;
    mock.push_read(ch[..split].to_vec());
    mock.push_read(ch[split..].to_vec());
    let mut accept_fut: Pin<Box<dyn Future<Output = Result<TlsTransport<MockIo>, io::Error>>>> =
        Box::pin(accept_unbuffered_tls(server_cfg, mock.clone()));
    let waker: &'static Waker = Waker::noop();
    let mut cx: task::Context<'_> = task::Context::from_waker(waker);
    let mut s_out: Vec<u8> = Vec::new();
    for _ in 0..8 {
        match accept_fut.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(transport)) => {
                let tail: Vec<u8> = mock.take_written();
                if !tail.is_empty() {
                    s_out.extend_from_slice(&tail);
                    let _: Vec<u8> = drive_client_records(&mut client, &mut s_out);
                }
                return Ok((transport, client));
            }
            Poll::Ready(Err(err)) => return Err(err),
            Poll::Pending => {
                let chunk: Vec<u8> = mock.take_written();
                assert!(!chunk.is_empty());
                s_out.extend_from_slice(&chunk);
                let mut cf: Vec<u8> = drive_client_records(&mut client, &mut s_out);
                if let Some(app) = append_app_data {
                    let app_rec: Vec<u8> = client_encrypt_record(&mut client, app);
                    cf.extend_from_slice(&app_rec);
                }
                if append_close_notify {
                    let cn_rec: Vec<u8> = client_close_notify_record(&mut client);
                    cf.extend_from_slice(&cn_rec);
                }
                cf.extend_from_slice(trailing_bytes);
                mock.push_read(cf);
            }
        }
    }
    Err(io::Error::other("handshake did not complete"))
}

fn handshake_via_duplex(
    server_cfg: Arc<rustls::ServerConfig>,
    client_cfg: Arc<ClientConfig>,
    append_app_data: Option<&[u8]>,
    trailing_bytes: &[u8],
) -> (TlsTransport<MockIo>, UnbufferedClientConnection) {
    try_handshake_via_duplex(
        server_cfg,
        client_cfg,
        append_app_data,
        false,
        trailing_bytes,
    )
    .unwrap()
}

#[test]
fn transport_pool_and_helpers_full_coverage() {
    TLS_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    return_tls_buffer(Vec::new());
    return_tls_buffer(Vec::with_capacity(TLS_MAX_INCOMING_BUFFER + 1));
    return_tls_buffer(vec![0u8; 16]);
    let resized: Vec<u8> = take_tls_buffer(TLS_RECORD_BUFFER_SIZE);
    assert_eq!(resized.len(), TLS_RECORD_BUFFER_SIZE);
    return_tls_buffer(resized);
    let reused: Vec<u8> = take_tls_buffer(TLS_RECORD_BUFFER_SIZE);
    assert_eq!(reused.len(), TLS_RECORD_BUFFER_SIZE);
    for _ in 0..MAX_POOLED_TLS_BUFFERS + 2 {
        return_tls_buffer(vec![0u8; 64]);
    }
    TLS_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    let mut small_in: Vec<u8> = vec![0u8; TLS_RECORD_BUFFER_SIZE];
    grow_incoming_tls_buf(&mut small_in).unwrap();
    assert_eq!(small_in.len(), TLS_RECORD_BUFFER_SIZE * 2);
    grow_incoming_tls_buf(&mut small_in).unwrap();
    assert_eq!(small_in.len(), TLS_MAX_INCOMING_BUFFER);
    assert!(grow_incoming_tls_buf(&mut small_in).is_err());
    let server_cfg: Arc<rustls::ServerConfig> =
        build_test_server_tls(vec![b"http/1.1".to_vec()], 0);
    let client_cfg: Arc<ClientConfig> = build_test_client_tls(vec![b"http/1.1".to_vec()], false);
    let name: ServerName<'static> = ServerName::try_from("localhost").unwrap();
    let mut client: UnbufferedClientConnection =
        UnbufferedClientConnection::new(Arc::clone(&client_cfg), name).unwrap();
    let ch: Vec<u8> = drive_client_records(&mut client, &mut Vec::new());
    let mut sc1: UnbufferedServerConnection =
        UnbufferedServerConnection::new(Arc::clone(&server_cfg)).unwrap();
    let mut ch1: Vec<u8> = ch.clone();
    let UnbufferedStatus { state: st1, .. } = sc1.process_tls_records(&mut ch1);
    let Ok(ConnectionState::EncodeTlsData(enc1)) = st1 else {
        panic!("expected EncodeTlsData");
    };
    let mut empty_out: Vec<u8> = Vec::new();
    let mut out_len1: usize = 0;
    encode_tls_data_into(enc1, &mut empty_out, &mut out_len1, TLS_MAX_OUTGOING_BUFFER).unwrap();
    assert!(out_len1 > 0);
    let mut sc2: UnbufferedServerConnection =
        UnbufferedServerConnection::new(Arc::clone(&server_cfg)).unwrap();
    let mut ch2: Vec<u8> = ch.clone();
    let UnbufferedStatus { state: st2, .. } = sc2.process_tls_records(&mut ch2);
    let Ok(ConnectionState::EncodeTlsData(enc2)) = st2 else {
        panic!("expected EncodeTlsData");
    };
    let mut tiny_out: Vec<u8> = vec![0u8; 4];
    let mut out_len2: usize = 0;
    encode_tls_data_into(enc2, &mut tiny_out, &mut out_len2, TLS_MAX_OUTGOING_BUFFER).unwrap();
    assert!(out_len2 > 4);
    let mut sc3: UnbufferedServerConnection =
        UnbufferedServerConnection::new(Arc::clone(&server_cfg)).unwrap();
    let mut ch3: Vec<u8> = ch;
    let UnbufferedStatus { state: st3, .. } = sc3.process_tls_records(&mut ch3);
    let Ok(ConnectionState::EncodeTlsData(enc3)) = st3 else {
        panic!("expected EncodeTlsData");
    };
    let mut capped_out: Vec<u8> = vec![0u8; 4];
    let mut out_len3: usize = 0;
    assert!(encode_tls_data_into(enc3, &mut capped_out, &mut out_len3, 8).is_err());
    let unbuf_server_cfg: Arc<rustls::ServerConfig> =
        build_unbuffered_test_server_tls(vec![b"http/1.1".to_vec()]);
    let (mut tr, _cl): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(unbuf_server_cfg, client_cfg, None, &[]);
    let UnbufferedStatus { state: wst, .. } =
        unbuffered_conn_mut(&mut tr).process_tls_records(&mut []);
    let Ok(ConnectionState::WriteTraffic(mut wt)) = wst else {
        panic!("expected WriteTraffic");
    };
    let mut small_enc: Vec<u8> = vec![0u8; 4];
    assert!(
        TlsTransport::<MockIo>::encrypt_tls_record_into(
            &mut wt,
            b"hello",
            false,
            &mut small_enc,
            0,
            8
        )
        .is_err()
    );
    let enc_n: usize = TlsTransport::<MockIo>::encrypt_tls_record_into(
        &mut wt,
        b"hello",
        false,
        &mut small_enc,
        0,
        TLS_MAX_OUTGOING_BUFFER,
    )
    .unwrap();
    assert!(enc_n > 5);
    let mut small_cn: Vec<u8> = vec![0u8; 4];
    let cn_n: usize = TlsTransport::<MockIo>::encrypt_tls_record_into(
        &mut wt,
        &[],
        true,
        &mut small_cn,
        0,
        TLS_MAX_OUTGOING_BUFFER,
    )
    .unwrap();
    assert!(cn_n > 4);
}

#[tokio::test]
async fn accept_unbuffered_tls_edge_cases_full_coverage() {
    let server_cfg: Arc<rustls::ServerConfig> =
        build_test_server_tls(vec![b"http/1.1".to_vec()], 0);
    let client_cfg: Arc<ClientConfig> = build_test_client_tls(vec![b"http/1.1".to_vec()], false);
    let eof_io: MockIo = MockIo::new();
    eof_io.set_eof_when_empty(true);
    eof_io.push_read_step(ReadStep::Eof);
    assert!(
        accept_unbuffered_tls(Arc::clone(&server_cfg), eof_io)
            .await
            .is_err()
    );
    let err_io: MockIo = MockIo::new();
    err_io.set_eof_when_empty(true);
    err_io.push_read_step(ReadStep::Err(ErrorKind::ConnectionReset));
    assert!(
        accept_unbuffered_tls(Arc::clone(&server_cfg), err_io)
            .await
            .is_err()
    );
    let bad_rec_io: MockIo = MockIo::new();
    bad_rec_io.set_eof_when_empty(true);
    bad_rec_io.push_read(b"GET / HTTP/1.1\r\n\r\n".to_vec());
    assert!(
        accept_unbuffered_tls(Arc::clone(&server_cfg), bad_rec_io)
            .await
            .is_err()
    );
    let fatal_alert_io: MockIo = MockIo::new();
    fatal_alert_io.set_eof_when_empty(true);
    fatal_alert_io.push_read(vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
    assert!(
        accept_unbuffered_tls(Arc::clone(&server_cfg), fatal_alert_io)
            .await
            .is_err()
    );
    let unbuf_cfg_cn: Arc<rustls::ServerConfig> =
        build_unbuffered_test_server_tls(vec![b"http/1.1".to_vec()]);
    assert!(
        try_handshake_via_duplex(unbuf_cfg_cn, Arc::clone(&client_cfg), None, true, &[]).is_err()
    );
    let name: ServerName<'static> = ServerName::try_from("localhost").unwrap();
    let mut cl_werr: UnbufferedClientConnection =
        UnbufferedClientConnection::new(Arc::clone(&client_cfg), name.clone()).unwrap();
    let ch_werr: Vec<u8> = drive_client_records(&mut cl_werr, &mut Vec::new());
    let werr_io: MockIo = MockIo::new();
    werr_io.set_eof_when_empty(true);
    werr_io.push_read(ch_werr);
    werr_io.push_write_step(WriteStep::Err(ErrorKind::BrokenPipe));
    assert!(
        accept_unbuffered_tls(Arc::clone(&server_cfg), werr_io)
            .await
            .is_err()
    );
    let mut huge_hs: Vec<u8> = Vec::with_capacity(TLS_MAX_INCOMING_BUFFER + 1024);
    let mut first_rec: Vec<u8> = vec![0x16, 0x03, 0x01, 0x40, 0x00, 0x01, 0x00, 0xfe, 0x00];
    first_rec.resize(5 + 16384, 0x00);
    huge_hs.extend_from_slice(&first_rec);
    for _ in 0..4 {
        let mut cont: Vec<u8> = vec![0x16, 0x03, 0x01, 0x40, 0x00];
        cont.resize(5 + 16384, 0x00);
        huge_hs.extend_from_slice(&cont);
    }
    let huge_io: MockIo = MockIo::new();
    huge_io.set_eof_when_empty(true);
    huge_io.push_read(huge_hs);
    assert!(
        accept_unbuffered_tls(Arc::clone(&server_cfg), huge_io)
            .await
            .is_err()
    );
    let mut cl_split: UnbufferedClientConnection =
        UnbufferedClientConnection::new(Arc::clone(&client_cfg), name.clone()).unwrap();
    let ch_split: Vec<u8> = drive_client_records(&mut cl_split, &mut Vec::new());
    let split_io: MockIo = MockIo::new();
    split_io.push_read(ch_split);
    let mut acc_split: Pin<Box<dyn Future<Output = Result<TlsTransport<MockIo>, io::Error>>>> =
        Box::pin(accept_unbuffered_tls(
            Arc::clone(&server_cfg),
            split_io.clone(),
        ));
    let waker_split: &'static Waker = Waker::noop();
    let mut cx_split: task::Context<'_> = task::Context::from_waker(waker_split);
    assert!(matches!(
        acc_split.as_mut().poll(&mut cx_split),
        Poll::Pending
    ));
    let mut s_out_split: Vec<u8> = split_io.take_written();
    let cf_split: Vec<u8> = drive_client_records(&mut cl_split, &mut s_out_split);
    let cut: usize = 10.min(cf_split.len().saturating_sub(1));
    split_io.push_read(cf_split[..cut].to_vec());
    assert!(matches!(
        acc_split.as_mut().poll(&mut cx_split),
        Poll::Pending
    ));
    split_io.push_read(cf_split[cut..].to_vec());
    assert!(matches!(
        acc_split.as_mut().poll(&mut cx_split),
        Poll::Ready(Ok(_))
    ));
    let unbuf_cfg_app: Arc<rustls::ServerConfig> =
        build_unbuffered_test_server_tls(vec![b"http/1.1".to_vec()]);
    let (mut tr_app, _cl_app): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(
            unbuf_cfg_app,
            Arc::clone(&client_cfg),
            Some(b"early-app"),
            &[0x17, 0x03, 0x03],
        );
    assert_eq!(tr_app.plain_buf, b"early-app");
    assert!(tr_app.in_len > 0);
    let mut rbuf: [u8; 4] = [0; 4];
    let n1: usize = tr_app.read(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf[..n1], b"earl");
    let mut rbuf2: [u8; 16] = [0; 16];
    let n2: usize = tr_app.read(&mut rbuf2).await.unwrap();
    assert_eq!(&rbuf2[..n2], b"y-app");
    let early_srv: Arc<rustls::ServerConfig> =
        build_test_server_tls(vec![b"http/1.1".to_vec()], 1024);
    let early_cl_cfg: Arc<ClientConfig> = build_test_client_tls(vec![b"http/1.1".to_vec()], true);
    let (tr_sess, mut cl_sess): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&early_srv), Arc::clone(&early_cl_cfg), None, &[]);
    let mut ticket_bytes: Vec<u8> = tr_sess.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl_sess, &mut ticket_bytes);
    let mut cl_0rtt: UnbufferedClientConnection =
        UnbufferedClientConnection::new(Arc::clone(&early_cl_cfg), name).unwrap();
    let mut ch_0rtt: Vec<u8> = Vec::new();
    let mut scratch: Vec<u8> = vec![0u8; 32 * 1024];
    let mut ed_sent: bool = false;
    loop {
        let UnbufferedStatus { state, .. } = cl_0rtt.process_tls_records(&mut []);
        match state {
            Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                let n: usize = enc.encode(&mut scratch).unwrap();
                ch_0rtt.extend_from_slice(&scratch[..n]);
            }
            Ok(ConnectionState::TransmitTlsData(mut tx)) => {
                if let Some(mut ed) = tx.may_encrypt_early_data() {
                    let n: usize = ed.encrypt(b"0rtt-data", &mut scratch).unwrap();
                    ch_0rtt.extend_from_slice(&scratch[..n]);
                    ed_sent = true;
                }
                tx.done();
            }
            _ => break,
        }
    }
    assert!(ed_sent);
    let io_0rtt: MockIo = MockIo::new();
    io_0rtt.push_read(ch_0rtt.clone());
    let mut accept_0rtt: Pin<Box<dyn Future<Output = Result<TlsTransport<MockIo>, io::Error>>>> =
        Box::pin(accept_unbuffered_tls(
            Arc::clone(&early_srv),
            io_0rtt.clone(),
        ));
    let waker: &'static Waker = Waker::noop();
    let mut cx_0rtt: task::Context<'_> = task::Context::from_waker(waker);
    let mut s_out_0rtt: Vec<u8> = Vec::new();
    for _ in 0..8 {
        match accept_0rtt.as_mut().poll(&mut cx_0rtt) {
            Poll::Ready(Ok(_)) => break,
            Poll::Ready(Err(err)) => panic!("0rtt handshake failed: {err}"),
            Poll::Pending => {
                let chunk: Vec<u8> = io_0rtt.take_written();
                s_out_0rtt.extend_from_slice(&chunk);
                let cf_0rtt: Vec<u8> = drive_client_records(&mut cl_0rtt, &mut s_out_0rtt);
                io_0rtt.push_read(cf_0rtt);
            }
        }
    }
    let early_srv2: Arc<rustls::ServerConfig> =
        build_test_server_tls(vec![b"http/1.1".to_vec()], 1024);
    let early_cl_cfg2: Arc<ClientConfig> = build_test_client_tls(vec![b"http/1.1".to_vec()], true);
    let (tr_sess2, mut cl_sess2): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(
            Arc::clone(&early_srv2),
            Arc::clone(&early_cl_cfg2),
            None,
            &[],
        );
    let mut ticket_bytes2: Vec<u8> = tr_sess2.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl_sess2, &mut ticket_bytes2);
    let name_post: ServerName<'static> = ServerName::try_from("localhost").unwrap();
    let mut cl_0rtt2: UnbufferedClientConnection =
        UnbufferedClientConnection::new(Arc::clone(&early_cl_cfg2), name_post).unwrap();
    let mut ch_0rtt2: Vec<u8> = Vec::new();
    let mut ed_sent2: bool = false;
    loop {
        let UnbufferedStatus { state, .. } = cl_0rtt2.process_tls_records(&mut []);
        match state {
            Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                let n: usize = enc.encode(&mut scratch).unwrap();
                ch_0rtt2.extend_from_slice(&scratch[..n]);
            }
            Ok(ConnectionState::TransmitTlsData(mut tx)) => {
                if let Some(mut ed) = tx.may_encrypt_early_data() {
                    let n: usize = ed.encrypt(b"0rtt-step", &mut scratch).unwrap();
                    ch_0rtt2.extend_from_slice(&scratch[..n]);
                    ed_sent2 = true;
                }
                tx.done();
            }
            _ => break,
        }
    }
    assert!(ed_sent2);
    let mut sc_post: UnbufferedServerConnection =
        UnbufferedServerConnection::new(Arc::clone(&early_srv2)).unwrap();
    let mut dummy_plain: Vec<u8> = Vec::new();
    let mut dummy_out: Vec<u8> = Vec::new();
    let mut dummy_out_len: usize = 0;
    let mut dummy_closed: bool = false;
    let mut dummy_buf_arr: [u8; 8] = [0; 8];
    let mut dummy_rb: ReadBuf<'_> = ReadBuf::new(&mut dummy_buf_arr);
    let mut pos: usize = 0;
    while pos < ch_0rtt2.len() {
        let (d, step): (usize, io::Result<u8>) = TlsTransport::<MockIo>::step_incoming_tls_slice(
            &mut sc_post,
            &mut ch_0rtt2[pos..],
            &mut dummy_plain,
            &mut dummy_out,
            &mut dummy_out_len,
            &mut dummy_closed,
            &mut dummy_rb,
        );
        pos += d;
        if matches!(step, Ok(3)) {
            dummy_out_len = 0;
        }
        if matches!(step, Ok(0) | Err(_)) && d == 0 {
            break;
        }
    }
    assert_eq!(pos, ch_0rtt2.len());
}

#[test]
fn tls_transport_read_write_shutdown_full_coverage() {
    let waker: &'static Waker = Waker::noop();
    let mut cx: task::Context<'_> = task::Context::from_waker(waker);
    let server_cfg: Arc<rustls::ServerConfig> =
        build_unbuffered_test_server_tls(vec![b"http/1.1".to_vec()]);
    let client_cfg: Arc<ClientConfig> = build_test_client_tls(vec![b"http/1.1".to_vec()], false);
    let (mut tr, mut cl): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    assert!(!format!("{tr:?}").is_empty());
    assert_eq!(tr.peer_addr().unwrap(), tr.tcp.peer);
    assert_eq!(tr.local_addr().unwrap(), tr.tcp.local);
    assert!(Pin::new(&mut tr).is_write_vectored());
    assert_eq!(tr.alpn_protocol(), Some(&b"http/1.1"[..]));
    let _: [usize; 3] = tr.retained_buffer_capacities();
    tr.discard_incoming(0);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &[]),
        Poll::Ready(Ok(0))
    ));
    let (mut tr_err_cases, _cl_err_cases): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    tr_err_cases.tcp.push_write_step(WriteStep::Zero);
    assert!(matches!(
        Pin::new(&mut tr_err_cases).poll_write(&mut cx, b"hi"),
        Poll::Ready(Err(_))
    ));
    tr_err_cases
        .tcp
        .push_write_step(WriteStep::Err(ErrorKind::BrokenPipe));
    assert!(matches!(
        Pin::new(&mut tr_err_cases).poll_write(&mut cx, b"hi"),
        Poll::Ready(Err(_))
    ));
    let big_plain: Vec<u8> = vec![b'a'; TLS_STACK_WRITE_PLAINTEXT_CAP + 128];
    tr_err_cases.tcp.push_write_step(WriteStep::Zero);
    assert!(matches!(
        Pin::new(&mut tr_err_cases).poll_write(&mut cx, &big_plain),
        Poll::Ready(Err(_))
    ));
    tr_err_cases.out_pos = 0;
    tr_err_cases.out_len = 0;
    tr_err_cases.out_buf.clear();
    tr_err_cases
        .tcp
        .push_write_step(WriteStep::Err(ErrorKind::BrokenPipe));
    assert!(matches!(
        Pin::new(&mut tr_err_cases).poll_write(&mut cx, &big_plain),
        Poll::Ready(Err(_))
    ));
    tr.tcp.push_write_step(WriteStep::Allow(4));
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"partial-stack"),
        Poll::Ready(Ok(13))
    ));
    tr.tcp.push_write_step(WriteStep::Pending);
    assert!(matches!(
        Pin::new(&mut tr).poll_flush(&mut cx),
        Poll::Pending
    ));
    tr.tcp.push_write_step(WriteStep::Zero);
    assert!(matches!(
        Pin::new(&mut tr).poll_flush(&mut cx),
        Poll::Ready(Err(_))
    ));
    tr.tcp
        .push_write_step(WriteStep::Err(ErrorKind::BrokenPipe));
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"x"),
        Poll::Ready(Err(_))
    ));
    tr.tcp.push_write_step(WriteStep::Pending);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"x"),
        Poll::Pending
    ));
    tr.tcp
        .push_write_step(WriteStep::Err(ErrorKind::BrokenPipe));
    assert!(matches!(
        Pin::new(&mut tr).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    tr.tcp.push_write_step(WriteStep::Pending);
    assert!(matches!(
        Pin::new(&mut tr).poll_shutdown(&mut cx),
        Poll::Pending
    ));
    tr.tcp
        .push_write_step(WriteStep::Err(ErrorKind::BrokenPipe));
    let mut zbuf: [u8; 4] = [0; 4];
    let mut zrb: ReadBuf<'_> = ReadBuf::new(&mut zbuf);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut zrb),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    tr.tcp.push_write_step(WriteStep::Pending);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"pend-stack"),
        Poll::Ready(Ok(10))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    tr.tcp.push_write_step(WriteStep::Allow(8));
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &big_plain),
        Poll::Ready(Ok(_))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    tr.tcp.push_write_step(WriteStep::Pending);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &big_plain),
        Poll::Ready(Ok(_))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    let mut srv_sent: Vec<u8> = tr.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl, &mut srv_sent);
    assert!(matches!(
        Pin::new(&mut tr).poll_write_vectored(&mut cx, &[IoSlice::new(&[])]),
        Poll::Ready(Ok(0))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write_vectored(&mut cx, &[IoSlice::new(&[]), IoSlice::new(&[])]),
        Poll::Ready(Ok(0))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write_vectored(&mut cx, &[IoSlice::new(&[]), IoSlice::new(b"one")]),
        Poll::Ready(Ok(3))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write_vectored(&mut cx, &[IoSlice::new(b"two"), IoSlice::new(&[])]),
        Poll::Ready(Ok(3))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write_vectored(&mut cx, &[IoSlice::new(b"ab"), IoSlice::new(b"cd")]),
        Poll::Ready(Ok(4))
    ));
    let med_slice: Vec<u8> = vec![b'm'; TLS_STACK_WRITE_PLAINTEXT_CAP];
    assert!(matches!(
        Pin::new(&mut tr)
            .poll_write_vectored(&mut cx, &[IoSlice::new(&med_slice), IoSlice::new(b"tail")]),
        Poll::Ready(Ok(n)) if n == TLS_STACK_WRITE_PLAINTEXT_CAP + 4
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write_vectored(
            &mut cx,
            &[IoSlice::new(&[]), IoSlice::new(b"solo"), IoSlice::new(&[])]
        ),
        Poll::Ready(Ok(4))
    ));
    let huge_slice: Vec<u8> = vec![b'z'; TLS_MAX_PLAINTEXT_CHUNK + 16];
    assert!(matches!(
        Pin::new(&mut tr)
            .poll_write_vectored(&mut cx, &[IoSlice::new(&huge_slice), IoSlice::new(b"tail")]),
        Poll::Ready(Ok(TLS_MAX_PLAINTEXT_CHUNK))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write_vectored(
            &mut cx,
            &[
                IoSlice::new(&huge_slice),
                IoSlice::new(b"a"),
                IoSlice::new(b"b"),
            ]
        ),
        Poll::Ready(Ok(TLS_MAX_PLAINTEXT_CHUNK))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write_vectored(
            &mut cx,
            &[
                IoSlice::new(&[]),
                IoSlice::new(b"ab"),
                IoSlice::new(&[]),
                IoSlice::new(b"cd")
            ]
        ),
        Poll::Ready(Ok(4))
    ));
    let half_big: Vec<u8> = vec![b'q'; TLS_MAX_PLAINTEXT_CHUNK - 10];
    assert!(matches!(
        Pin::new(&mut tr).poll_write_vectored(
            &mut cx,
            &[
                IoSlice::new(&[]),
                IoSlice::new(&half_big),
                IoSlice::new(&[b'r'; 32]),
                IoSlice::new(b"extra")
            ]
        ),
        Poll::Ready(Ok(TLS_MAX_PLAINTEXT_CHUNK))
    ));
    let mut srv_sent2: Vec<u8> = tr.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl, &mut srv_sent2);
    let mut zero_arr: [u8; 0] = [];
    let mut zero_rb: ReadBuf<'_> = ReadBuf::new(&mut zero_arr);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut zero_rb),
        Poll::Ready(Ok(()))
    ));
    let r1: Vec<u8> = client_encrypt_record(&mut cl, b"abc");
    let r2: Vec<u8> = client_encrypt_record(&mut cl, b"defgh");
    let r3: Vec<u8> = client_encrypt_record(&mut cl, b"ij");
    let mut combined: Vec<u8> = Vec::new();
    combined.extend_from_slice(&r1);
    combined.extend_from_slice(&r2);
    combined.extend_from_slice(&r3);
    tr.tcp.push_read(combined);
    let mut b3: [u8; 3] = [0; 3];
    let mut rb3: ReadBuf<'_> = ReadBuf::new(&mut b3);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb3),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb3.filled(), b"abc");
    let mut b10: [u8; 10] = [0; 10];
    let mut rb10: ReadBuf<'_> = ReadBuf::new(&mut b10);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb10),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb10.filled(), b"defghij");
    let r4: Vec<u8> = client_encrypt_record(&mut cl, b"hello!");
    let r5: Vec<u8> = client_encrypt_record(&mut cl, b"world");
    let mut comb2: Vec<u8> = Vec::new();
    comb2.extend_from_slice(&r4);
    comb2.extend_from_slice(&r5);
    tr.tcp.push_read(comb2);
    let mut b4: [u8; 4] = [0; 4];
    let mut rb4: ReadBuf<'_> = ReadBuf::new(&mut b4);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb4),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb4.filled(), b"hell");
    let mut b20: [u8; 20] = [0; 20];
    let mut rb20: ReadBuf<'_> = ReadBuf::new(&mut b20);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb20),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb20.filled(), b"o!world");
    let mut part_pair: Vec<u8> = client_encrypt_record(&mut cl, b"head");
    let split_rec: Vec<u8> = client_encrypt_record(&mut cl, b"split-payload");
    part_pair.extend_from_slice(&split_rec[..6]);
    tr.tcp.push_read(part_pair);
    let mut bp: [u8; 32] = [0; 32];
    let mut rbp: ReadBuf<'_> = ReadBuf::new(&mut bp);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rbp),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rbp.filled(), b"head");
    assert!(!tr.in_buf.is_empty());
    tr.tcp.push_read_step(ReadStep::Pending);
    let mut bp2: [u8; 32] = [0; 32];
    let mut rbp2: ReadBuf<'_> = ReadBuf::new(&mut bp2);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rbp2),
        Poll::Pending
    ));
    tr.tcp
        .push_read_step(ReadStep::Err(ErrorKind::ConnectionReset));
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rbp2),
        Poll::Ready(Err(_))
    ));
    tr.tcp.push_read_step(ReadStep::Eof);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rbp2),
        Poll::Ready(Err(_))
    ));
    tr.tcp.push_read(split_rec[6..].to_vec());
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rbp2),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rbp2.filled(), b"split-payload");
    tr.tcp
        .push_read_step(ReadStep::Err(ErrorKind::ConnectionReset));
    let mut b_err: [u8; 8] = [0; 8];
    let mut rb_err: ReadBuf<'_> = ReadBuf::new(&mut b_err);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_err),
        Poll::Ready(Err(_))
    ));
    tr.tcp.push_read_step(ReadStep::Eof);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_err),
        Poll::Ready(Err(_))
    ));
    let mut in_buf_two: Vec<u8> = client_encrypt_record(&mut cl, b"p");
    let ok2: Vec<u8> = client_encrypt_record(&mut cl, b"z");
    in_buf_two.extend_from_slice(&ok2);
    tr.in_buf = in_buf_two;
    tr.in_pos = 0;
    tr.in_len = tr.in_buf.len();
    tr.needs_process = true;
    let mut b_z: [u8; 8] = [0; 8];
    let mut rb_z: ReadBuf<'_> = ReadBuf::new(&mut b_z);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_z),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb_z.filled(), b"p");
    let mut b_z2: [u8; 8] = [0; 8];
    let mut rb_z2: ReadBuf<'_> = ReadBuf::new(&mut b_z2);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_z2),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb_z2.filled(), b"z");
    let mut b_ku: [u8; 8] = [0; 8];
    let mut rb_ku: ReadBuf<'_> = ReadBuf::new(&mut b_ku);
    if let Ok(ConnectionState::WriteTraffic(wt)) = unbuffered_conn_mut(&mut tr)
        .process_tls_records(&mut [])
        .state
    {
        wt.refresh_traffic_keys().unwrap();
    }
    tr.needs_process = false;
    let s1_rec: Vec<u8> = client_encrypt_record(&mut cl, b"s1");
    tr.tcp.push_read(s1_rec[..4].to_vec());
    tr.tcp.push_write_step(WriteStep::Pending);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_ku),
        Poll::Pending
    ));
    tr.tcp.push_read(s1_rec[4..].to_vec());
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_ku),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb_ku.filled(), b"s1");
    let mut ku_reply1: Vec<u8> = tr.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl, &mut ku_reply1);
    if let Ok(ConnectionState::WriteTraffic(wt)) = unbuffered_conn_mut(&mut tr)
        .process_tls_records(&mut [])
        .state
    {
        wt.refresh_traffic_keys().unwrap();
    }
    tr.needs_process = false;
    let s2_rec: Vec<u8> = client_encrypt_record(&mut cl, b"s2");
    tr.tcp.push_read(s2_rec[..4].to_vec());
    tr.tcp
        .push_write_step(WriteStep::Err(ErrorKind::BrokenPipe));
    let mut b_ku2: [u8; 8] = [0; 8];
    let mut rb_ku2: ReadBuf<'_> = ReadBuf::new(&mut b_ku2);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_ku2),
        Poll::Ready(Err(_))
    ));
    tr.tcp.push_read(s2_rec[4..].to_vec());
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_ku2),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb_ku2.filled(), b"s2");
    let mut ku_reply2: Vec<u8> = tr.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl, &mut ku_reply2);
    if let Ok(ConnectionState::WriteTraffic(wt)) = unbuffered_conn_mut(&mut tr)
        .process_tls_records(&mut [])
        .state
    {
        wt.refresh_traffic_keys().unwrap();
    }
    tr.needs_process = false;
    let s3_rec: Vec<u8> = client_encrypt_record(&mut cl, b"s3");
    tr.tcp.push_read(s3_rec[..4].to_vec());
    tr.tcp.push_read(s3_rec[4..].to_vec());
    let mut b_ku3: [u8; 8] = [0; 8];
    let mut rb_ku3: ReadBuf<'_> = ReadBuf::new(&mut b_ku3);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_ku3),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb_ku3.filled(), b"s3");
    let mut ku_reply3: Vec<u8> = tr.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl, &mut ku_reply3);
    if let Ok(ConnectionState::WriteTraffic(wt)) = unbuffered_conn_mut(&mut tr)
        .process_tls_records(&mut [])
        .state
    {
        wt.refresh_traffic_keys().unwrap();
    }
    tr.needs_process = true;
    tr.tcp.push_write_step(WriteStep::Pending);
    let mut b_ku4: [u8; 8] = [0; 8];
    let mut rb_ku4: ReadBuf<'_> = ReadBuf::new(&mut b_ku4);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_ku4),
        Poll::Pending
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_ku4),
        Poll::Pending
    ));
    let mut ku_reply4: Vec<u8> = tr.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl, &mut ku_reply4);
    if let Ok(ConnectionState::WriteTraffic(wt)) = unbuffered_conn_mut(&mut tr)
        .process_tls_records(&mut [])
        .state
    {
        wt.refresh_traffic_keys().unwrap();
    }
    tr.needs_process = true;
    tr.tcp
        .push_write_step(WriteStep::Err(ErrorKind::BrokenPipe));
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_ku4),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_ku4),
        Poll::Pending
    ));
    let mut ku_reply5: Vec<u8> = tr.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl, &mut ku_reply5);
    if let Ok(ConnectionState::WriteTraffic(wt)) = unbuffered_conn_mut(&mut tr)
        .process_tls_records(&mut [])
        .state
    {
        wt.refresh_traffic_keys().unwrap();
    }
    tr.needs_process = true;
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_ku4),
        Poll::Pending
    ));
    let mut ku_reply6: Vec<u8> = tr.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl, &mut ku_reply6);
    let (mut tr, mut cl): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    let big_rec: Vec<u8> = client_encrypt_record(&mut cl, b"grow-me");
    tr.in_buf = vec![0u8; 8];
    tr.in_buf[..4].copy_from_slice(&big_rec[..4]);
    tr.in_pos = 2;
    tr.in_len = 8;
    tr.in_buf[2..6].copy_from_slice(&big_rec[..4]);
    tr.in_len = 6;
    tr.in_buf.resize(6, 0);
    tr.needs_process = false;
    tr.tcp.push_read(big_rec[4..].to_vec());
    let mut b_grow: [u8; 16] = [0; 16];
    let mut rb_grow: ReadBuf<'_> = ReadBuf::new(&mut b_grow);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_grow),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb_grow.filled(), b"grow-me");
    tr.in_buf = vec![0u8; TLS_MAX_INCOMING_BUFFER];
    tr.in_pos = 0;
    tr.in_len = TLS_MAX_INCOMING_BUFFER;
    tr.needs_process = false;
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rb_grow),
        Poll::Ready(Err(_))
    ));
    tr.in_buf.clear();
    tr.in_pos = 0;
    tr.in_len = 0;
    let (mut tr_kw1, _cl_kw1): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    if let Ok(ConnectionState::WriteTraffic(wt)) = unbuffered_conn_mut(&mut tr_kw1)
        .process_tls_records(&mut [])
        .state
    {
        wt.refresh_traffic_keys().unwrap();
    }
    tr_kw1.tcp.push_write_step(WriteStep::Pending);
    assert!(matches!(
        Pin::new(&mut tr_kw1).poll_write(&mut cx, b"after-ku"),
        Poll::Pending
    ));
    let (mut tr_kw1b, _cl_kw1b): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    if let Ok(ConnectionState::WriteTraffic(wt)) = unbuffered_conn_mut(&mut tr_kw1b)
        .process_tls_records(&mut [])
        .state
    {
        wt.refresh_traffic_keys().unwrap();
    }
    tr_kw1b.tcp.push_write_step(WriteStep::Allow(2));
    tr_kw1b.tcp.push_write_step(WriteStep::Zero);
    assert!(matches!(
        Pin::new(&mut tr_kw1b).poll_write(&mut cx, b"after-ku"),
        Poll::Ready(Err(_))
    ));
    let (mut tr_kw2, _cl_kw2): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    if let Ok(ConnectionState::WriteTraffic(wt)) = unbuffered_conn_mut(&mut tr_kw2)
        .process_tls_records(&mut [])
        .state
    {
        wt.refresh_traffic_keys().unwrap();
    }
    tr_kw2
        .tcp
        .push_write_step(WriteStep::Err(ErrorKind::BrokenPipe));
    assert!(matches!(
        Pin::new(&mut tr_kw2).poll_write(&mut cx, b"after-ku2"),
        Poll::Ready(Err(_))
    ));
    let (mut tr_kw3, mut cl_kw3): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    if let Ok(ConnectionState::WriteTraffic(wt)) = unbuffered_conn_mut(&mut tr_kw3)
        .process_tls_records(&mut [])
        .state
    {
        wt.refresh_traffic_keys().unwrap();
    }
    assert!(matches!(
        Pin::new(&mut tr_kw3).poll_write(&mut cx, b"after-ku3"),
        Poll::Ready(Ok(9))
    ));
    let mut ku_reply7: Vec<u8> = tr_kw3.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl_kw3, &mut ku_reply7);
    let (mut tr_cn, mut cl_cn): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    let cn_rec: Vec<u8> = client_close_notify_record(&mut cl_cn);
    tr_cn.in_buf = cn_rec;
    tr_cn.in_pos = 0;
    tr_cn.in_len = tr_cn.in_buf.len();
    tr_cn.needs_process = true;
    let mut b_eof: [u8; 8] = [0; 8];
    let mut rb_eof: ReadBuf<'_> = ReadBuf::new(&mut b_eof);
    assert!(matches!(
        Pin::new(&mut tr_cn).poll_read(&mut cx, &mut rb_eof),
        Poll::Ready(Ok(()))
    ));
    assert!(tr_cn.peer_closed);
    assert!(matches!(
        Pin::new(&mut tr_cn).poll_read(&mut cx, &mut rb_eof),
        Poll::Ready(Ok(()))
    ));
    tr_cn
        .tcp
        .push_write_step(WriteStep::Err(ErrorKind::BrokenPipe));
    assert!(matches!(
        Pin::new(&mut tr_cn).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    let (mut tr_cn2, _cl_cn2): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    tr_cn2.tcp.push_write_step(WriteStep::Pending);
    tr_cn2.tcp.push_write_step(WriteStep::Pending);
    assert!(matches!(
        Pin::new(&mut tr_cn2).poll_shutdown(&mut cx),
        Poll::Pending
    ));
    tr_cn2
        .tcp
        .push_write_step(WriteStep::Err(ErrorKind::BrokenPipe));
    assert!(matches!(
        Pin::new(&mut tr_cn2).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut tr_cn2).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut tr_cn2).poll_write(&mut cx, b"closed"),
        Poll::Ready(Err(_))
    ));
    let mut b_fl: [u8; 8] = [0; 8];
    let mut rb_fl: ReadBuf<'_> = ReadBuf::new(&mut b_fl);
    let (mut tr_c, mut cl_c): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    let mut bad_ct: Vec<u8> = client_encrypt_record(&mut cl_c, b"corrupt");
    let last_i: usize = bad_ct.len() - 1;
    bad_ct[last_i] ^= 0xff;
    tr_c.in_buf = bad_ct;
    tr_c.in_pos = 0;
    tr_c.in_len = tr_c.in_buf.len();
    tr_c.needs_process = true;
    assert!(matches!(
        Pin::new(&mut tr_c).poll_read(&mut cx, &mut rb_fl),
        Poll::Ready(Err(_))
    ));
    let (mut tr_s, mut cl_s): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    let cn_stack: Vec<u8> = client_close_notify_record(&mut cl_s);
    tr_s.tcp.push_read(cn_stack);
    assert!(matches!(
        Pin::new(&mut tr_s).poll_read(&mut cx, &mut rb_fl),
        Poll::Ready(Ok(()))
    ));
    let (mut tr_c2, mut cl_c2): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    let mut bad_ct2: Vec<u8> = client_encrypt_record(&mut cl_c2, b"corrupt2");
    let last_i2: usize = bad_ct2.len() - 1;
    bad_ct2[last_i2] ^= 0xff;
    tr_c2.tcp.push_read(bad_ct2);
    assert!(matches!(
        Pin::new(&mut tr_c2).poll_read(&mut cx, &mut rb_fl),
        Poll::Ready(Err(_))
    ));
    let (mut tr_sh, _cl_sh): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    if let Ok(ConnectionState::WriteTraffic(wt)) = unbuffered_conn_mut(&mut tr_sh)
        .process_tls_records(&mut [])
        .state
    {
        wt.refresh_traffic_keys().unwrap();
    }
    tr_sh.tcp.push_write_step(WriteStep::Pending);
    assert!(matches!(
        Pin::new(&mut tr_sh).poll_shutdown(&mut cx),
        Poll::Pending
    ));
    let (mut tr_sh2, _cl_sh2): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    tr_sh2.tcp.push_write_step(WriteStep::Pending);
    tr_sh2
        .tcp
        .push_write_step(WriteStep::Err(ErrorKind::BrokenPipe));
    assert!(matches!(
        Pin::new(&mut tr_sh2).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    let mut unready: TlsTransport<MockIo> = TlsTransport {
        tcp: MockIo::new(),
        session: TlsSession::Unbuffered(Box::new(
            UnbufferedServerConnection::new(Arc::clone(&server_cfg)).unwrap(),
        )),
        in_buf: Vec::new(),
        in_pos: 0,
        in_len: 0,
        plain_buf: Vec::new(),
        plain_pos: 0,
        out_buf: Vec::new(),
        out_pos: 0,
        out_len: 0,
        peer_closed: false,
        write_closed: false,
        needs_process: false,
    };
    assert!(matches!(
        Pin::new(&mut unready).poll_write(&mut cx, b"not-ready"),
        Poll::Ready(Err(_))
    ));
    let name_unr: ServerName<'static> = ServerName::try_from("localhost").unwrap();
    let mut cl_unr: UnbufferedClientConnection =
        UnbufferedClientConnection::new(client_cfg, name_unr).unwrap();
    let ch_unr: Vec<u8> = drive_client_records(&mut cl_unr, &mut Vec::new());
    unready.tcp.push_read(ch_unr);
    assert!(matches!(
        Pin::new(&mut unready).poll_read(&mut cx, &mut rb_fl),
        Poll::Pending
    ));
    let mut max_hs_buf: Vec<u8> = Vec::with_capacity(TLS_MAX_INCOMING_BUFFER);
    let mut first_max_rec: Vec<u8> = vec![0x16, 0x03, 0x01, 0x40, 0x00, 0x01, 0x00, 0xfe, 0x00];
    first_max_rec.resize(5 + 16384, 0x00);
    max_hs_buf.extend_from_slice(&first_max_rec);
    while max_hs_buf.len() < TLS_MAX_INCOMING_BUFFER {
        let mut cont_max: Vec<u8> = vec![0x16, 0x03, 0x01, 0x40, 0x00];
        cont_max.resize(5 + 16384, 0x00);
        max_hs_buf.extend_from_slice(&cont_max);
    }
    max_hs_buf.truncate(TLS_MAX_INCOMING_BUFFER);
    let mut unready_max: TlsTransport<MockIo> = TlsTransport {
        tcp: MockIo::new(),
        session: TlsSession::Unbuffered(Box::new(
            UnbufferedServerConnection::new(server_cfg).unwrap(),
        )),
        in_buf: max_hs_buf,
        in_pos: 0,
        in_len: TLS_MAX_INCOMING_BUFFER,
        plain_buf: Vec::new(),
        plain_pos: 0,
        out_buf: Vec::new(),
        out_pos: 0,
        out_len: 0,
        peer_closed: false,
        write_closed: false,
        needs_process: false,
    };
    assert!(matches!(
        Pin::new(&mut unready_max).poll_read(&mut cx, &mut rb_fl),
        Poll::Ready(Err(_))
    ));
}

#[tokio::test]
async fn listener_paths_full_coverage() {
    let lh_listeners: Vec<TcpListener> = bind_tcp_listeners("localhost:0", true).await.unwrap();
    assert_eq!(lh_listeners.len(), 1);
    let ip_zero: Vec<TcpListener> = bind_tcp_listeners("127.0.0.1:0", true).await.unwrap();
    assert_eq!(ip_zero.len(), 1);
    drop(ip_zero);
    assert!(bind_tcp_listeners("localhost:99999", true).await.is_err());
    let temp: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let free_port: u16 = temp.local_addr().unwrap().port();
    let bound_addr_str: String = format!("127.0.0.1:{free_port}");
    assert!(bind_tcp_listeners(&bound_addr_str, true).await.is_err());
    drop(temp);
    let concrete: Vec<TcpListener> = bind_tcp_listeners(&bound_addr_str, true).await.unwrap();
    assert_eq!(concrete.len(), 1);
    drop(concrete);
    let mut server: Server = Server::default();
    let mut scfg: ServerConfig = ServerConfig::default();
    scfg.set_ttl(Some(64));
    server.server_config(scfg);
    let pipeline: CompiledPipeline = CompiledPipeline::from_server(&server);
    let env_h1_plain: ConnectionEnv = ConnectionEnv {
        shared: Arc::new(ConnectionShared {
            server: server.clone(),
            pipeline: pipeline.clone(),
            request_config: RequestConfig::default(),
            protocol: ServerProtocol::Http1,
            tls_config: None,
        }),
    };
    let (sh_tx, sh_rx): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    handle_tcp_accept_result(
        &env_h1_plain,
        None,
        false,
        &sh_rx,
        Err(io::Error::new(ErrorKind::ConnectionAborted, "transient")),
    )
    .await;
    handle_tcp_accept_result(
        &env_h1_plain,
        None,
        false,
        &sh_rx,
        Err(io::Error::other("non-transient")),
    )
    .await;
    let l1: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l2: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (run_tx, mut run_rx): (watch::Sender<bool>, watch::Receiver<bool>) = watch::channel(false);
    let (acc_sh_tx, acc_sh_rx): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let acc_task: JoinHandle<()> = spawn(tcp_accept_all(
        env_h1_plain.clone(),
        vec![l1, l2],
        acc_sh_rx,
        run_tx,
    ));
    sleep(Duration::from_millis(10)).await;
    let _: Result<(), watch::error::SendError<()>> = acc_sh_tx.send(());
    acc_task.await.unwrap();
    assert!(*run_rx.borrow_and_update());
    let pair_l: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr: SocketAddr = pair_l.local_addr().unwrap();
    let client_s: TcpStream = TcpStream::connect(pair_addr).await.unwrap();
    let (srv_s, remote_a): (TcpStream, SocketAddr) = pair_l.accept().await.unwrap();
    configure_socket(&srv_s, &server);
    drop(client_s);
    serve_tcp_connection(env_h1_plain.clone(), srv_s, None, remote_a, sh_rx.clone()).await;
    let pair_l2: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr2: SocketAddr = pair_l2.local_addr().unwrap();
    let client_s2: TcpStream = TcpStream::connect(pair_addr2).await.unwrap();
    let (srv_s2, remote_a2): (TcpStream, SocketAddr) = pair_l2.accept().await.unwrap();
    drop(client_s2);
    serve_plain_tcp(
        env_h1_plain.clone(),
        StreamPeers {
            local: pair_addr2,
            remote: remote_a2,
        },
        srv_s2,
        sh_rx.clone(),
    )
    .await;
    let mut timeout_rcfg: RequestConfig = RequestConfig::default();
    timeout_rcfg.set_read_timeout_ms(5);
    let env_h2_plain: ConnectionEnv = ConnectionEnv {
        shared: Arc::new(ConnectionShared {
            server: server.clone(),
            pipeline: pipeline.clone(),
            request_config: timeout_rcfg,
            protocol: ServerProtocol::Http2,
            tls_config: None,
        }),
    };
    let pair_l3: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr3: SocketAddr = pair_l3.local_addr().unwrap();
    let _silent_c3: TcpStream = TcpStream::connect(pair_addr3).await.unwrap();
    let (srv_s3, remote_a3): (TcpStream, SocketAddr) = pair_l3.accept().await.unwrap();
    serve_tcp_connection(env_h2_plain.clone(), srv_s3, None, remote_a3, sh_rx.clone()).await;
    let h2_tls_cfg: Arc<rustls::ServerConfig> = build_test_server_tls(vec![b"h2".to_vec()], 0);
    let h1_tls_cfg: Arc<rustls::ServerConfig> =
        build_test_server_tls(vec![b"http/1.1".to_vec()], 0);
    let env_h1_mismatch: ConnectionEnv = ConnectionEnv {
        shared: Arc::new(ConnectionShared {
            server: server.clone(),
            pipeline: pipeline.clone(),
            request_config: RequestConfig::default(),
            protocol: ServerProtocol::Http1,
            tls_config: Some(Arc::clone(&h2_tls_cfg)),
        }),
    };
    let pair_l4: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr4: SocketAddr = pair_l4.local_addr().unwrap();
    let client_h2_cfg: Arc<ClientConfig> = build_test_client_tls(vec![b"h2".to_vec()], false);
    let client_task4: JoinHandle<()> = spawn(async move {
        let tcp: TcpStream = TcpStream::connect(pair_addr4).await.unwrap();
        let conn: TlsConnector = TlsConnector::from(client_h2_cfg);
        let name: ServerName<'static> = ServerName::try_from("localhost").unwrap();
        let _: io::Result<TlsStream<TcpStream>> = conn.connect(name, tcp).await;
    });
    let (srv_s4, _): (TcpStream, SocketAddr) = pair_l4.accept().await.unwrap();
    serve_h1_tls_connection(env_h1_mismatch, Arc::clone(&h2_tls_cfg), srv_s4).await;
    client_task4.await.unwrap();
    let pair_l4b: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr4b: SocketAddr = pair_l4b.local_addr().unwrap();
    let client_bad4b: TcpStream = TcpStream::connect(pair_addr4b).await.unwrap();
    let (srv_s4b, _): (TcpStream, SocketAddr) = pair_l4b.accept().await.unwrap();
    drop(client_bad4b);
    let env_h1_tls: ConnectionEnv = ConnectionEnv {
        shared: Arc::new(ConnectionShared {
            server: server.clone(),
            pipeline: pipeline.clone(),
            request_config: RequestConfig::default(),
            protocol: ServerProtocol::Http1,
            tls_config: Some(Arc::clone(&h1_tls_cfg)),
        }),
    };
    serve_h1_tls_connection(env_h1_tls.clone(), Arc::clone(&h1_tls_cfg), srv_s4b).await;
    let pair_l4c: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr4c: SocketAddr = pair_l4c.local_addr().unwrap();
    let client_p4c: TcpStream = TcpStream::connect(pair_addr4c).await.unwrap();
    let (srv_p4c, rem_p4c): (TcpStream, SocketAddr) = pair_l4c.accept().await.unwrap();
    drop(client_p4c);
    handle_tcp_accept_result(
        &env_h1_plain,
        Some(pair_addr4c),
        false,
        &sh_rx,
        Ok((srv_p4c, rem_p4c)),
    )
    .await;
    let pair_l4d: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr4d: SocketAddr = pair_l4d.local_addr().unwrap();
    let client_h1_cfg4d: Arc<ClientConfig> =
        build_test_client_tls(vec![b"http/1.1".to_vec()], false);
    let client_task4d: JoinHandle<()> = spawn(async move {
        let tcp: TcpStream = TcpStream::connect(pair_addr4d).await.unwrap();
        let conn: TlsConnector = TlsConnector::from(client_h1_cfg4d);
        let name: ServerName<'static> = ServerName::try_from("localhost").unwrap();
        let mut tls_s: TlsStream<TcpStream> = conn.connect(name, tcp).await.unwrap();
        let _: io::Result<()> = tls_s
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await;
        let mut sink: Vec<u8> = Vec::new();
        let _: io::Result<usize> = tls_s.read_to_end(&mut sink).await;
    });
    let (srv_t4d, rem_t4d): (TcpStream, SocketAddr) = pair_l4d.accept().await.unwrap();
    handle_tcp_accept_result(
        &env_h1_tls,
        Some(pair_addr4d),
        false,
        &sh_rx,
        Ok((srv_t4d, rem_t4d)),
    )
    .await;
    client_task4d.await.unwrap();
    let pair_l5: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr5: SocketAddr = pair_l5.local_addr().unwrap();
    let client_h1_cfg: Arc<ClientConfig> = build_test_client_tls(vec![b"http/1.1".to_vec()], false);
    let client_task5: JoinHandle<()> = spawn(async move {
        let tcp: TcpStream = TcpStream::connect(pair_addr5).await.unwrap();
        let conn: TlsConnector = TlsConnector::from(client_h1_cfg);
        let name: ServerName<'static> = ServerName::try_from("localhost").unwrap();
        let mut tls_s: TlsStream<TcpStream> = conn.connect(name, tcp).await.unwrap();
        let _: io::Result<()> = tls_s
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await;
        let mut sink: Vec<u8> = Vec::new();
        let _: io::Result<usize> = tls_s.read_to_end(&mut sink).await;
    });
    let (srv_s5, remote_a5): (TcpStream, SocketAddr) = pair_l5.accept().await.unwrap();
    serve_tcp_connection(env_h1_tls.clone(), srv_s5, None, remote_a5, sh_rx.clone()).await;
    client_task5.await.unwrap();
    let pair_l6: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr6: SocketAddr = pair_l6.local_addr().unwrap();
    let client_h1_cfg6: Arc<ClientConfig> =
        build_test_client_tls(vec![b"http/1.1".to_vec()], false);
    let client_task6: JoinHandle<()> = spawn(async move {
        let tcp: TcpStream = TcpStream::connect(pair_addr6).await.unwrap();
        let conn: TlsConnector = TlsConnector::from(client_h1_cfg6);
        let name: ServerName<'static> = ServerName::try_from("localhost").unwrap();
        let mut tls_s: TlsStream<TcpStream> = conn.connect(name, tcp).await.unwrap();
        let _: io::Result<()> = tls_s
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await;
        let mut sink: Vec<u8> = Vec::new();
        let _: io::Result<usize> = tls_s.read_to_end(&mut sink).await;
    });
    let (srv_s6, remote_a6): (TcpStream, SocketAddr) = pair_l6.accept().await.unwrap();
    let tr6: TlsTransport<TcpStream> = accept_unbuffered_tls(Arc::clone(&h1_tls_cfg), srv_s6)
        .await
        .unwrap();
    serve_tls_stream(
        env_h1_tls,
        StreamPeers {
            local: pair_addr6,
            remote: remote_a6,
        },
        tr6,
        sh_rx.clone(),
    )
    .await;
    client_task6.await.unwrap();
    let env_h2_tls_to: ConnectionEnv = ConnectionEnv {
        shared: Arc::new(ConnectionShared {
            server: server.clone(),
            pipeline: pipeline.clone(),
            request_config: timeout_rcfg,
            protocol: ServerProtocol::Http2,
            tls_config: Some(Arc::clone(&h2_tls_cfg)),
        }),
    };
    let pair_l7: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr7: SocketAddr = pair_l7.local_addr().unwrap();
    let _silent_c7: TcpStream = TcpStream::connect(pair_addr7).await.unwrap();
    let (srv_s7, remote_a7): (TcpStream, SocketAddr) = pair_l7.accept().await.unwrap();
    serve_tcp_connection(
        env_h2_tls_to.clone(),
        srv_s7,
        None,
        remote_a7,
        sh_rx.clone(),
    )
    .await;
    let pair_l8: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr8: SocketAddr = pair_l8.local_addr().unwrap();
    let client_h2_cfg8: Arc<ClientConfig> = build_test_client_tls(vec![b"h2".to_vec()], false);
    let client_task8: JoinHandle<()> = spawn(async move {
        let tcp: TcpStream = TcpStream::connect(pair_addr8).await.unwrap();
        let conn: TlsConnector = TlsConnector::from(client_h2_cfg8);
        let name: ServerName<'static> = ServerName::try_from("localhost").unwrap();
        let _tls_s: TlsStream<TcpStream> = conn.connect(name, tcp).await.unwrap();
        sleep(Duration::from_millis(50)).await;
    });
    let (srv_s8, remote_a8): (TcpStream, SocketAddr) = pair_l8.accept().await.unwrap();
    let tr8: TlsTransport<TcpStream> = accept_unbuffered_tls(Arc::clone(&h2_tls_cfg), srv_s8)
        .await
        .unwrap();
    serve_tls_stream(
        env_h2_tls_to,
        StreamPeers {
            local: pair_addr8,
            remote: remote_a8,
        },
        tr8,
        sh_rx.clone(),
    )
    .await;
    client_task8.await.unwrap();
    let mut cfg_lc: RequestConfig = RequestConfig::default();
    cfg_lc.set_max_header_count(DEFAULT_LOW_SECURITY_MAX_HEADER_COUNT);
    assert!(compute_max_header_list_size(&cfg_lc) >= 1024);
    let mut cfg_lk: RequestConfig = RequestConfig::default();
    cfg_lk.set_max_header_key_size(DEFAULT_LOW_SECURITY_MAX_HEADER_KEY_SIZE);
    assert!(compute_max_header_list_size(&cfg_lk) >= 1024);
    let mut cfg_lv: RequestConfig = RequestConfig::default();
    cfg_lv.set_max_header_value_size(DEFAULT_LOW_SECURITY_MAX_HEADER_VALUE_SIZE);
    assert!(compute_max_header_list_size(&cfg_lv) >= 1024);
    let q_tls: Arc<rustls::ServerConfig> =
        build_test_server_tls(vec![b"h3".to_vec(), b"bad".to_vec()], 0);
    let q_cfg: Arc<QuicServerConfig> = build_quic_server_config(q_tls).unwrap();
    let mut q_set1: QuicEndpointSet = create_quic_endpoint_set(
        Arc::clone(&q_cfg),
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
    )
    .unwrap();
    let mut q_set2: QuicEndpointSet =
        create_quic_endpoint_set(q_cfg, "127.0.0.1:0".parse::<SocketAddr>().unwrap()).unwrap();
    let q_ep1: H3QuicEndpoint = q_set1.endpoints.remove(0);
    let q_ep2: H3QuicEndpoint = q_set2.endpoints.remove(0);
    let q_addr1: SocketAddr = q_ep1.udp.local_addr;
    let (disp_tx, disp_rx): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let disp_handle: thread::JoinHandle<()> = thread::spawn(move || {
        while !disp_rx.has_changed().unwrap_or(true) {
            thread::sleep(Duration::from_millis(5));
        }
    });
    let ep_set: QuicEndpointSet = QuicEndpointSet {
        endpoints: vec![q_ep1, q_ep2],
        dispatcher: Some(disp_handle),
        dispatcher_stop: Some(disp_tx),
    };
    let env_h3: ConnectionEnv = ConnectionEnv {
        shared: Arc::new(ConnectionShared {
            server,
            pipeline,
            request_config: RequestConfig::default(),
            protocol: ServerProtocol::Http3,
            tls_config: None,
        }),
    };
    let (q_run_tx, mut q_run_rx): (watch::Sender<bool>, watch::Receiver<bool>) =
        watch::channel(false);
    let (q_sh_tx, q_sh_rx): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let q_task: JoinHandle<()> = spawn(quic_accept_all(env_h3, ep_set, q_sh_rx, q_run_tx));
    let bad_q_cl_tls: Arc<ClientConfig> = build_test_client_tls(vec![b"bad".to_vec()], false);
    let bad_q_cl_cfg: quinn::ClientConfig =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(bad_q_cl_tls).unwrap()));
    let mut cl_ep: quinn::Endpoint =
        quinn::Endpoint::client("127.0.0.1:0".parse::<SocketAddr>().unwrap()).unwrap();
    cl_ep.set_default_client_config(bad_q_cl_cfg);
    if let Ok(conn) = cl_ep.connect(q_addr1, "localhost").unwrap().await {
        let _: ConnectionError = conn.closed().await;
    }
    cl_ep.wait_idle().await;
    let _: Result<(), watch::error::SendError<()>> = q_sh_tx.send(());
    q_task.await.unwrap();
    assert!(*q_run_rx.borrow_and_update());
    let non_str_panic: PanicData = panic_data_from_payload(Box::new(42u32));
    assert!(non_str_panic.try_get_message().is_none());
    TLS_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    let empty_pooled: Vec<u8> = take_tls_buffer_empty();
    assert!(empty_pooled.is_empty());
    assert!(empty_pooled.capacity() >= TLS_RECORD_BUFFER_SIZE);
    return_tls_buffer(empty_pooled);
    let reused_empty: Vec<u8> = take_tls_buffer_empty();
    assert!(reused_empty.is_empty());
    drop(sh_tx);
}

#[test]
fn tls13_direct_engine_full_coverage() {
    let waker: &'static Waker = Waker::noop();
    let mut cx: task::Context<'_> = task::Context::from_waker(waker);
    assert!(build_tls13_cipher_raw(&AES_128_GCM, &[0u8; 3], &[0u8; 12], 0).is_err());
    assert!(build_tls13_cipher_raw(&AES_128_GCM, &[0u8; 16], &[0u8; 4], 0).is_err());
    let mut provider256: CryptoProvider = ring_crypto_provider();
    provider256.cipher_suites = vec![TLS13_AES_256_GCM_SHA384];
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(tls_fixture("leaf-chain.pem"))
            .unwrap()
            .collect::<Result<Vec<CertificateDer<'static>>, pem::Error>>()
            .unwrap();
    let key: PrivateKeyDer<'static> =
        PrivateKeyDer::from_pem_file(tls_fixture("leaf.key")).unwrap();
    let mut cfg256: rustls::ServerConfig =
        rustls::ServerConfig::builder_with_provider(Arc::new(provider256))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.clone(), key.clone_key())
            .unwrap();
    cfg256.alpn_protocols = vec![b"h2".to_vec()];
    cfg256.enable_secret_extraction = true;
    let client_cfg_h2: Arc<ClientConfig> = build_test_client_tls(vec![b"h2".to_vec()], false);
    let (mut tr256, mut cl256): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::new(cfg256), Arc::clone(&client_cfg_h2), None, &[]);
    assert_eq!(tr256.alpn_protocol(), Some(b"h2".as_slice()));
    assert!(matches!(tr256.session, TlsSession::Direct(_)));
    let rec256: Vec<u8> = client_encrypt_record(&mut cl256, b"aes256-ok");
    tr256.tcp.push_read(rec256);
    let mut b256: [u8; 16] = [0; 16];
    let mut rb256: ReadBuf<'_> = ReadBuf::new(&mut b256);
    assert!(matches!(
        Pin::new(&mut tr256).poll_read(&mut cx, &mut rb256),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb256.filled(), b"aes256-ok");
    let mut provider_cc: CryptoProvider = ring_crypto_provider();
    provider_cc.cipher_suites = vec![TLS13_CHACHA20_POLY1305_SHA256];
    let mut cfg_cc: rustls::ServerConfig =
        rustls::ServerConfig::builder_with_provider(Arc::new(provider_cc))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
    cfg_cc.alpn_protocols = vec![b"h2".to_vec()];
    cfg_cc.enable_secret_extraction = true;
    let (mut tr_cc, mut cl_cc): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::new(cfg_cc), client_cfg_h2, None, &[]);
    assert!(matches!(tr_cc.session, TlsSession::Direct(_)));
    let rec_cc: Vec<u8> = client_encrypt_record(&mut cl_cc, b"chacha20-ok");
    tr_cc.tcp.push_read(rec_cc);
    let mut b_cc: [u8; 16] = [0; 16];
    let mut rb_cc: ReadBuf<'_> = ReadBuf::new(&mut b_cc);
    assert!(matches!(
        Pin::new(&mut tr_cc).poll_read(&mut cx, &mut rb_cc),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb_cc.filled(), b"chacha20-ok");
    let cc_slices: [IoSlice<'_>; 3] = [
        IoSlice::new(b"cha"),
        IoSlice::new(b"cha"),
        IoSlice::new(b"20-vec"),
    ];
    assert!(matches!(
        Pin::new(&mut tr_cc).poll_write_vectored(&mut cx, &cc_slices),
        Poll::Ready(Ok(12))
    ));
    let mut cc_written: Vec<u8> = tr_cc.tcp.take_written();
    let mut cc_plain: Vec<u8> = Vec::new();
    while !cc_written.is_empty() {
        let UnbufferedStatus { discard, state } = cl_cc.process_tls_records(&mut cc_written);
        if let Ok(ConnectionState::ReadTraffic(mut rt)) = state {
            while let Some(rec) = rt.next_record() {
                cc_plain.extend_from_slice(rec.unwrap().payload);
            }
        }
        if discard == 0 {
            break;
        }
        cc_written.drain(..discard);
    }
    assert_eq!(cc_plain, b"chacha20-vec");
    tr_cc.tcp.push_write_step(WriteStep::Zero);
    assert!(matches!(
        Pin::new(&mut tr_cc).poll_write_vectored(&mut cx, &cc_slices),
        Poll::Ready(Err(_))
    ));
    tr_cc.out_buf = vec![1, 2, 3];
    tr_cc.out_pos = 0;
    tr_cc.out_len = 3;
    assert!(matches!(
        Pin::new(&mut tr_cc).poll_write_vectored(&mut cx, &cc_slices),
        Poll::Ready(Ok(12))
    ));
    let _: Vec<u8> = tr_cc.tcp.take_written();
    let saved_cc_limit: u64 = direct_session_mut(&mut tr_cc).tx_limit;
    direct_session_mut(&mut tr_cc).tx_limit = 0;
    assert!(matches!(
        Pin::new(&mut tr_cc).poll_write_vectored(&mut cx, &cc_slices),
        Poll::Ready(Ok(12))
    ));
    direct_session_mut(&mut tr_cc).tx_limit = saved_cc_limit;
    tr_cc.write_closed = true;
    assert!(matches!(
        Pin::new(&mut tr_cc).poll_write_vectored(&mut cx, &cc_slices),
        Poll::Ready(Err(_))
    ));
    let server_cfg: Arc<rustls::ServerConfig> =
        build_test_server_tls(vec![b"http/1.1".to_vec()], 0);
    let client_cfg: Arc<ClientConfig> = build_test_client_tls(vec![b"http/1.1".to_vec()], false);
    let unbuf_acn_cfg: Arc<rustls::ServerConfig> =
        build_unbuffered_test_server_tls(vec![b"http/1.1".to_vec()]);
    let (mut tr_acn, _cl_acn): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        try_handshake_via_duplex(
            unbuf_acn_cfg,
            Arc::clone(&client_cfg),
            Some(b"early-bye"),
            true,
            &[],
        )
        .unwrap();
    let mut b_acn: [u8; 16] = [0; 16];
    let mut rb_acn: ReadBuf<'_> = ReadBuf::new(&mut b_acn);
    assert!(matches!(
        Pin::new(&mut tr_acn).poll_read(&mut cx, &mut rb_acn),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb_acn.filled(), b"early-bye");
    let (mut tr, mut cl): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    assert!(matches!(tr.session, TlsSession::Direct(_)));
    assert_eq!(tr.alpn_protocol(), Some(b"http/1.1".as_slice()));
    let io_slices: [IoSlice<'_>; 2] = [IoSlice::new(b"head-"), IoSlice::new(b"body")];
    assert!(matches!(
        Pin::new(&mut tr).poll_write_vectored(&mut cx, &io_slices),
        Poll::Ready(Ok(9))
    ));
    let mut srv_out: Vec<u8> = tr.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl, &mut srv_out);
    let med_payload: Vec<u8> = vec![b'm'; TLS_SMALL_STACK_WRITE_PLAINTEXT_CAP + 32];
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &med_payload),
        Poll::Ready(Ok(n)) if n == med_payload.len()
    ));
    let mut med_out: Vec<u8> = tr.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl, &mut med_out);
    let big_payload: Vec<u8> = vec![b'b'; TLS_STACK_WRITE_PLAINTEXT_CAP + 64];
    tr.tcp.push_write_step(WriteStep::Allow(16));
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &big_payload),
        Poll::Ready(Ok(n)) if n == big_payload.len()
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    let mut big_out: Vec<u8> = tr.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl, &mut big_out);
    tr.tcp.push_write_step(WriteStep::Pending);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &big_payload),
        Poll::Ready(Ok(n)) if n == big_payload.len()
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    let mut big_out2: Vec<u8> = tr.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl, &mut big_out2);
    let pair_a: Vec<u8> = vec![b'p'; TLS_STACK_WRITE_PLAINTEXT_CAP];
    let pair_b: Vec<u8> = vec![b'q'; 128];
    let big_pair_slices: [IoSlice<'_>; 2] = [IoSlice::new(&pair_a), IoSlice::new(&pair_b)];
    assert!(matches!(
        Pin::new(&mut tr).poll_write_vectored(&mut cx, &big_pair_slices),
        Poll::Ready(Ok(n)) if n == pair_a.len() + pair_b.len()
    ));
    let mut pair_out: Vec<u8> = tr.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl, &mut pair_out);
    assert!(pair_out.is_empty());
    let multi_rec_payload: Vec<u8> = vec![b'z'; TLS_MAX_PLAINTEXT_CHUNK * 2 + 128];
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &multi_rec_payload),
        Poll::Ready(Ok(n)) if n == multi_rec_payload.len()
    ));
    let mut multi_out: Vec<u8> = tr.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl, &mut multi_out);
    assert!(multi_out.is_empty());
    let (mut tr_werr, _cl_werr): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    tr_werr.tcp.push_write_step(WriteStep::Zero);
    assert!(matches!(
        Pin::new(&mut tr_werr).poll_write(&mut cx, &big_payload),
        Poll::Ready(Err(_))
    ));
    let (mut tr_werr2, _cl_werr2): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::clone(&server_cfg), Arc::clone(&client_cfg), None, &[]);
    tr_werr2
        .tcp
        .push_write_step(WriteStep::Err(ErrorKind::BrokenPipe));
    assert!(matches!(
        Pin::new(&mut tr_werr2).poll_write(&mut cx, &big_payload),
        Poll::Ready(Err(_))
    ));
    let mut ccs_and_data: Vec<u8> =
        vec![TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01];
    ccs_and_data.extend_from_slice(&client_encrypt_record(&mut cl, b"hello-direct-overflow"));
    tr.tcp.push_read(ccs_and_data[..5].to_vec());
    tr.tcp.push_read(ccs_and_data[5..].to_vec());
    let mut small_b: [u8; 5] = [0; 5];
    let mut small_rb: ReadBuf<'_> = ReadBuf::new(&mut small_b);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut small_rb),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(small_rb.filled(), b"hello");
    let mut rest_b: [u8; 32] = [0; 32];
    let mut rest_rb: ReadBuf<'_> = ReadBuf::new(&mut rest_b);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rest_rb),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rest_rb.filled(), b"-direct-overflow");
    let mut two_recs: Vec<u8> = client_encrypt_record(&mut cl, b"aa");
    two_recs.extend_from_slice(&client_encrypt_record(&mut cl, b"bb"));
    tr.tcp.push_read(two_recs);
    let mut tiny_b: [u8; 1] = [0; 1];
    let mut tiny_rb: ReadBuf<'_> = ReadBuf::new(&mut tiny_b);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut tiny_rb),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(tiny_rb.filled(), b"a");
    let mut drain_b: [u8; 8] = [0; 8];
    let mut drain_rb: ReadBuf<'_> = ReadBuf::new(&mut drain_b);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut drain_rb),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(drain_rb.filled(), b"abb");
    let tx_seq_now: u64 = direct_session_mut(&mut tr).tx.seq;
    direct_session_mut(&mut tr).tx_limit = tx_seq_now;
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"after-auto-ku"),
        Poll::Ready(Ok(13))
    ));
    let mut ku_out: Vec<u8> = tr.tcp.take_written();
    let _: Vec<u8> = drive_client_records(&mut cl, &mut ku_out);
    if let Ok(ConnectionState::WriteTraffic(wt)) = cl.process_tls_records(&mut []).state {
        wt.refresh_traffic_keys().unwrap();
    }
    let mut cl_ku_wire: Vec<u8> = drive_client_records(&mut cl, &mut Vec::new());
    cl_ku_wire.extend_from_slice(&client_encrypt_record(&mut cl, b"post-cl-ku"));
    tr.tcp.push_read(cl_ku_wire);
    let mut ku_b: [u8; 16] = [0; 16];
    let mut ku_rb: ReadBuf<'_> = ReadBuf::new(&mut ku_b);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut ku_rb),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(ku_rb.filled(), b"post-cl-ku");
    let mut direct_ku_test_buf: Vec<u8> = Vec::new();
    let mut direct_ku_test_len: usize = 0;
    let ku_req_rec: Vec<u8> = {
        let d: &mut Tls13Direct = direct_session_mut(&mut tr);
        let mut fake_rx: Tls13Cipher = Tls13Cipher {
            key: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &[7u8; 16]).unwrap()),
            iv: [3u8; 12],
            seq: 0,
        };
        let header: [u8; 5] = [TLS_CONTENT_APPLICATION_DATA, 0x03, 0x03, 0x00, 22];
        let mut payload_vec: Vec<u8> =
            vec![TLS_HANDSHAKE_KEY_UPDATE, 0, 0, 1, 1, TLS_CONTENT_HANDSHAKE];
        let tag: Tag = fake_rx
            .key
            .seal_in_place_separate_tag(
                make_tls13_nonce(&fake_rx.iv, 0),
                Aad::from(header),
                &mut payload_vec,
            )
            .unwrap();
        let mut wire: Vec<u8> = Vec::new();
        wire.extend_from_slice(&header);
        wire.extend_from_slice(&payload_vec);
        wire.extend_from_slice(tag.as_ref());
        fake_rx.seq = 0;
        d.rx = fake_rx;
        wire
    };
    let mut ku_req_in: Vec<u8> = ku_req_rec;
    let mut tmp_plain: Vec<u8> = Vec::new();
    let mut tmp_closed: bool = false;
    let mut tmp_b: [u8; 16] = [0; 16];
    let mut tmp_rb: ReadBuf<'_> = ReadBuf::new(&mut tmp_b);
    let (_, ku_step): (usize, io::Result<u8>) = direct_session_mut(&mut tr).decrypt_in_place(
        &mut ku_req_in,
        &mut tmp_plain,
        &mut direct_ku_test_buf,
        &mut direct_ku_test_len,
        &mut tmp_closed,
        &mut tmp_rb,
    );
    assert!(matches!(ku_step, Ok(3)));
    assert!(direct_ku_test_len > 0);
    let mut huge_out: Vec<u8> = vec![0u8; 16];
    let mut huge_len: usize = TLS_MAX_OUTGOING_BUFFER;
    assert!(
        direct_session_mut(&mut tr)
            .append_encrypted_record(
                TLS_CONTENT_APPLICATION_DATA,
                (b"x", &[]),
                &mut huge_out,
                &mut huge_len,
            )
            .is_err()
    );
    let mut grow_out: Vec<u8> = vec![0u8; 8];
    let mut grow_len: usize = 0;
    direct_session_mut(&mut tr)
        .append_encrypted_record(
            TLS_CONTENT_APPLICATION_DATA,
            (b"grow-out", &[]),
            &mut grow_out,
            &mut grow_len,
        )
        .unwrap();
    assert!(grow_len > 8);
    let saved_tx_seq: u64 = direct_session_mut(&mut tr).tx.seq;
    direct_session_mut(&mut tr).tx.seq = u64::MAX;
    let mut seq_buf: [MaybeUninit<u8>; 64] = [const { MaybeUninit::uninit() }; 64];
    let one_x: [IoSlice<'_>; 1] = [IoSlice::new(b"x")];
    assert!(
        direct_session_mut(&mut tr)
            .encrypt_record_uninit(TLS_CONTENT_APPLICATION_DATA, (b"x", &[]), &mut seq_buf)
            .is_err()
    );
    assert!(
        direct_session_mut(&mut tr)
            .encrypt_slices_record_uninit(TLS_CONTENT_APPLICATION_DATA, &one_x, 1, &mut seq_buf)
            .is_err()
    );
    direct_session_mut(&mut tr).tx.seq = saved_tx_seq;
    fn seal_fake(content: &[u8], inner_type: u8, pad: usize, seq: u64) -> Vec<u8> {
        let key: LessSafeKey = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &[9u8; 16]).unwrap());
        let iv: [u8; 12] = [5u8; 12];
        let mut inner: Vec<u8> = content.to_vec();
        if inner_type != 0 {
            inner.push(inner_type);
        }
        inner.resize(inner.len() + pad, 0);
        let ct_len: usize = inner.len() + TLS13_TAG_LEN;
        let header: [u8; 5] = [
            TLS_CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            (ct_len >> 8) as u8,
            (ct_len & 0xff) as u8,
        ];
        let tag: Tag = key
            .seal_in_place_separate_tag(make_tls13_nonce(&iv, seq), Aad::from(header), &mut inner)
            .unwrap();
        let mut wire: Vec<u8> = Vec::new();
        wire.extend_from_slice(&header);
        wire.extend_from_slice(&inner);
        wire.extend_from_slice(tag.as_ref());
        wire
    }
    fn reset_fake_rx(tr: &mut TlsTransport<MockIo>, seq: u64) {
        direct_session_mut(tr).rx = Tls13Cipher {
            key: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &[9u8; 16]).unwrap()),
            iv: [5u8; 12],
            seq,
        };
    }
    let mut bad_ccs: Vec<u8> = vec![TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x02];
    assert!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut bad_ccs,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut tmp_rb,
            )
            .1
            .is_err()
    );
    let mut bad_ccs2: Vec<u8> = vec![
        TLS_CONTENT_CHANGE_CIPHER_SPEC,
        0x03,
        0x03,
        0x00,
        0x02,
        0x01,
        0x01,
    ];
    assert!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut bad_ccs2,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut tmp_rb,
            )
            .1
            .is_err()
    );
    let mut bad_outer: Vec<u8> = vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a];
    assert!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut bad_outer,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut tmp_rb,
            )
            .1
            .is_err()
    );
    let mut short_rec: Vec<u8> = vec![TLS_CONTENT_APPLICATION_DATA, 0x03, 0x03, 0x00, 0x04];
    assert!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut short_rec,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut tmp_rb,
            )
            .1
            .is_err()
    );
    let mut huge_rec: Vec<u8> = vec![TLS_CONTENT_APPLICATION_DATA, 0x03, 0x03, 0x50, 0x00];
    assert!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut huge_rec,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut tmp_rb,
            )
            .1
            .is_err()
    );
    reset_fake_rx(&mut tr, u64::MAX);
    let mut seq_max_wire: Vec<u8> = seal_fake(b"a", TLS_CONTENT_APPLICATION_DATA, 0, 0);
    assert!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut seq_max_wire,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut tmp_rb,
            )
            .1
            .is_err()
    );
    reset_fake_rx(&mut tr, 0);
    let mut bad_tag_wire: Vec<u8> = seal_fake(b"a", TLS_CONTENT_APPLICATION_DATA, 0, 0);
    let last_idx: usize = bad_tag_wire.len() - 1;
    bad_tag_wire[last_idx] ^= 0xff;
    assert!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut bad_tag_wire,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut tmp_rb,
            )
            .1
            .is_err()
    );
    reset_fake_rx(&mut tr, 0);
    let mut all_zero_wire: Vec<u8> = seal_fake(&[], 0, 4, 0);
    assert!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut all_zero_wire,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut tmp_rb,
            )
            .1
            .is_err()
    );
    reset_fake_rx(&mut tr, 0);
    let mut empty_app_and_pad: Vec<u8> = seal_fake(&[], TLS_CONTENT_APPLICATION_DATA, 2, 0);
    assert!(matches!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut empty_app_and_pad,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut tmp_rb,
            )
            .1,
        Ok(0)
    ));
    reset_fake_rx(&mut tr, 0);
    let mut fatal_alert: Vec<u8> = seal_fake(&[2, 10], TLS_CONTENT_ALERT, 0, 0);
    assert!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut fatal_alert,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut tmp_rb,
            )
            .1
            .is_err()
    );
    reset_fake_rx(&mut tr, 0);
    let mut bad_hs: Vec<u8> = seal_fake(&[1, 0, 0, 1, 0], TLS_CONTENT_HANDSHAKE, 0, 0);
    assert!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut bad_hs,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut tmp_rb,
            )
            .1
            .is_err()
    );
    reset_fake_rx(&mut tr, 0);
    let mut bad_inner_type: Vec<u8> = seal_fake(b"x", 99, 0, 0);
    assert!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut bad_inner_type,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut tmp_rb,
            )
            .1
            .is_err()
    );
    reset_fake_rx(&mut tr, 0);
    let mut data_then_cn: Vec<u8> = seal_fake(b"fin", TLS_CONTENT_APPLICATION_DATA, 0, 0);
    data_then_cn.extend_from_slice(&seal_fake(&[1, 0], TLS_CONTENT_ALERT, 0, 1));
    tmp_closed = false;
    let mut fin_b: [u8; 8] = [0; 8];
    let mut fin_rb: ReadBuf<'_> = ReadBuf::new(&mut fin_b);
    assert!(matches!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut data_then_cn,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut fin_rb,
            )
            .1,
        Ok(1)
    ));
    assert!(tmp_closed);
    assert_eq!(fin_rb.filled(), b"fin");
    reset_fake_rx(&mut tr, 0);
    let mut only_cn: Vec<u8> = seal_fake(&[1, 0], TLS_CONTENT_ALERT, 0, 0);
    tmp_closed = false;
    assert!(matches!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut only_cn,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut fin_rb,
            )
            .1,
        Ok(4)
    ));
    assert!(tmp_closed);
    let mut second_only_out: [MaybeUninit<u8>; 64] = [const { MaybeUninit::uninit() }; 64];
    let second_only_rec: &[u8] = direct_session_mut(&mut tr)
        .encrypt_record_uninit(
            TLS_CONTENT_APPLICATION_DATA,
            (&[], b"second"),
            &mut second_only_out,
        )
        .unwrap();
    assert_eq!(second_only_rec.len(), 6 + TLS13_RECORD_OVERHEAD);
    let multi_slices: [IoSlice<'_>; 3] = [
        IoSlice::new(&[]),
        IoSlice::new(b"second"),
        IoSlice::new(b"ignored-tail"),
    ];
    let multi_rec: &[u8] = direct_session_mut(&mut tr)
        .encrypt_slices_record_uninit(
            TLS_CONTENT_APPLICATION_DATA,
            &multi_slices,
            6,
            &mut second_only_out,
        )
        .unwrap();
    assert_eq!(multi_rec.len(), 6 + TLS13_RECORD_OVERHEAD);
    for bad_ku in [
        &[TLS_HANDSHAKE_KEY_UPDATE, 0, 0][..],
        &[TLS_HANDSHAKE_KEY_UPDATE, 1, 0, 1, 0][..],
        &[TLS_HANDSHAKE_KEY_UPDATE, 0, 1, 1, 0][..],
        &[TLS_HANDSHAKE_KEY_UPDATE, 0, 0, 2, 0][..],
        &[TLS_HANDSHAKE_KEY_UPDATE, 0, 0, 1, 2][..],
    ] {
        reset_fake_rx(&mut tr, 0);
        let mut wire_bad_ku: Vec<u8> = seal_fake(bad_ku, TLS_CONTENT_HANDSHAKE, 0, 0);
        assert!(
            direct_session_mut(&mut tr)
                .decrypt_in_place(
                    &mut wire_bad_ku,
                    &mut tmp_plain,
                    &mut direct_ku_test_buf,
                    &mut direct_ku_test_len,
                    &mut tmp_closed,
                    &mut fin_rb,
                )
                .1
                .is_err()
        );
    }
    reset_fake_rx(&mut tr, 0);
    let mut ku_no_reply: Vec<u8> =
        seal_fake(&TLS_KEY_UPDATE_NOT_REQUESTED, TLS_CONTENT_HANDSHAKE, 0, 0);
    assert!(matches!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut ku_no_reply,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut fin_rb,
            )
            .1,
        Ok(0)
    ));
    reset_fake_rx(&mut tr, 0);
    let mut short_alert: Vec<u8> = seal_fake(&[2], TLS_CONTENT_ALERT, 0, 0);
    assert!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut short_alert,
                &mut tmp_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut fin_rb,
            )
            .1
            .is_err()
    );
    reset_fake_rx(&mut tr, 0);
    let mut zero_cap_wire: Vec<u8> = seal_fake(b"overflow", TLS_CONTENT_APPLICATION_DATA, 0, 0);
    let mut zero_plain: Vec<u8> = Vec::new();
    let mut empty_slice: [u8; 0] = [];
    let mut zero_rb: ReadBuf<'_> = ReadBuf::new(&mut empty_slice);
    assert!(matches!(
        direct_session_mut(&mut tr)
            .decrypt_in_place(
                &mut zero_cap_wire,
                &mut zero_plain,
                &mut direct_ku_test_buf,
                &mut direct_ku_test_len,
                &mut tmp_closed,
                &mut zero_rb,
            )
            .1,
        Ok(1)
    ));
    assert_eq!(zero_plain, b"overflow");
    assert!(matches!(
        Pin::new(&mut tr).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    let tls_cfg: TlsConfig = TlsConfig::new(
        tls_fixture("leaf-chain.pem").to_string_lossy().to_string(),
        tls_fixture("leaf.key").to_string_lossy().to_string(),
    );
    let tls12_srv: Arc<rustls::ServerConfig> =
        build_server_tls_config(&tls_cfg, b"http/1.1", &[&TLS12]).unwrap();
    let mut tls12_roots: RootCertStore = RootCertStore::empty();
    let tls12_ca: CertificateDer<'static> =
        CertificateDer::from_pem_file(tls_fixture("ca.pem")).unwrap();
    tls12_roots.add(tls12_ca).unwrap();
    let tls12_cl: Arc<ClientConfig> = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
            .with_protocol_versions(&[&TLS12])
            .unwrap()
            .with_root_certificates(tls12_roots)
            .with_no_client_auth(),
    );
    let (mut tr_tls12, _cl_tls12): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(tls12_srv, tls12_cl, None, &[]);
    assert!(matches!(tr_tls12.session, TlsSession::Unbuffered(_)));
    assert!(matches!(
        Pin::new(&mut tr_tls12).poll_write(&mut cx, &[b'm'; 256]),
        Poll::Ready(Ok(256))
    ));
    let chain_chacha: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(tls_fixture("leaf-chain.pem"))
            .unwrap()
            .collect::<Result<Vec<CertificateDer<'static>>, pem::Error>>()
            .unwrap();
    let key_chacha: PrivateKeyDer<'static> =
        PrivateKeyDer::from_pem_file(tls_fixture("leaf.key")).unwrap();
    let mut chacha_provider: CryptoProvider = ring_crypto_provider();
    chacha_provider.cipher_suites = vec![TLS13_CHACHA20_POLY1305_SHA256];
    let mut chacha_srv: rustls::ServerConfig =
        rustls::ServerConfig::builder_with_provider(Arc::new(chacha_provider.clone()))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain_chacha, key_chacha)
            .unwrap();
    chacha_srv.enable_secret_extraction = true;
    let mut chacha_roots: RootCertStore = RootCertStore::empty();
    let chacha_ca: CertificateDer<'static> =
        CertificateDer::from_pem_file(tls_fixture("ca.pem")).unwrap();
    chacha_roots.add(chacha_ca).unwrap();
    let chacha_cl: Arc<ClientConfig> = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(chacha_provider))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(chacha_roots)
            .with_no_client_auth(),
    );
    let (tr_chacha, _cl_chacha): (TlsTransport<MockIo>, UnbufferedClientConnection) =
        handshake_via_duplex(Arc::new(chacha_srv), chacha_cl, None, &[]);
    assert!(matches!(tr_chacha.session, TlsSession::Direct(_)));
}
