use super::*;

fn h3_test_peers() -> StreamPeers {
    StreamPeers {
        local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443),
        remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51000),
    }
}

fn h3_fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/tls")
        .join(name)
}

fn build_h3_test_configs(
    client_stream_window: u32,
    server_max_uni: u32,
) -> (quinn_proto::ServerConfig, quinn::ClientConfig) {
    let tls: TlsConfig = TlsConfig::new(
        h3_fixture("leaf-chain.pem").to_string_lossy().to_string(),
        h3_fixture("leaf.key").to_string_lossy().to_string(),
    );
    let srv_tls: Arc<rustls::ServerConfig> =
        build_server_tls_config(&tls, b"h3", &[&TLS13]).unwrap();
    let quic_srv: Arc<QuicServerConfig> = build_quic_server_config(srv_tls).unwrap();
    let mut srv_transport: TransportConfig = TransportConfig::default();
    srv_transport.max_concurrent_bidi_streams(VarInt::from_u32(256));
    srv_transport.max_concurrent_uni_streams(VarInt::from_u32(server_max_uni));
    let mut srv_cfg: quinn_proto::ServerConfig = quinn_proto::ServerConfig::with_crypto(quic_srv);
    srv_cfg.transport_config(Arc::new(srv_transport));
    let mut roots: RootCertStore = RootCertStore::empty();
    let ca: CertificateDer<'static> = CertificateDer::from_pem_file(h3_fixture("ca.pem")).unwrap();
    roots.add(ca).unwrap();
    let mut cl_tls: ClientConfig =
        rustls::ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    cl_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_cl: QuicClientConfig = QuicClientConfig::try_from(Arc::new(cl_tls)).unwrap();
    let mut cl_transport: TransportConfig = TransportConfig::default();
    cl_transport.stream_receive_window(VarInt::from_u32(client_stream_window));
    cl_transport.receive_window(VarInt::from_u32(client_stream_window.max(65_536)));
    cl_transport.max_concurrent_uni_streams(VarInt::from_u32(64));
    cl_transport.max_concurrent_bidi_streams(VarInt::from_u32(256));
    let mut cl_cfg: quinn::ClientConfig = quinn::ClientConfig::new(Arc::new(quic_cl));
    cl_cfg.transport_config(Arc::new(cl_transport));
    (srv_cfg, cl_cfg)
}

async fn make_quic_pair(
    client_stream_window: u32,
) -> (
    H3TestServerEndpoint,
    H3QuicConn,
    quinn::Endpoint,
    quinn::Connection,
) {
    let (srv_cfg, cl_cfg): (quinn_proto::ServerConfig, quinn::ClientConfig) =
        build_h3_test_configs(client_stream_window, 128);
    let std_udp: net::UdpSocket =
        net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    std_udp.set_nonblocking(true).unwrap();
    let addr: SocketAddr = std_udp.local_addr().unwrap();
    let udp_state: UdpSocketState = UdpSocketState::new((&std_udp).into()).unwrap();
    let socket: UdpSocket = UdpSocket::from_std(std_udp).unwrap();
    let mut ep: Endpoint = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(srv_cfg)),
        !udp_state.may_fragment(),
        None,
    );
    let (stop_tx, mut stop_rx): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let (conn_tx, mut conn_rx): (
        watch::Sender<Option<H3QuicConn>>,
        watch::Receiver<Option<H3QuicConn>>,
    ) = watch::channel(None);
    let task: JoinHandle<()> = spawn(async move {
        let mut recv_buf: Vec<u8> = vec![0u8; 65_536];
        let mut resp_buf: Vec<u8> = Vec::with_capacity(2048);
        let mut send_buf: Vec<u8> = Vec::with_capacity(65_536);
        let mut active: Option<(ConnectionHandle, Arc<H3ConnCell>)> = None;
        let mut timer: Option<Pin<Box<Sleep>>> = None;
        let mut stop_fut: Pin<&mut _> = pin!(stop_rx.changed());
        poll_fn(|cx: &mut task::Context<'_>| -> Poll<()> {
            if stop_fut.as_mut().poll(cx).is_ready() {
                if let Some((_, cell)) = active.take() {
                    let mut inner: H3ConnLockGuard<'_> = cell.lock();
                    if !inner.closed {
                        inner.closed = true;
                        inner.proto.close(
                            time::Instant::now(),
                            VarInt::from_u32(0),
                            Bytes::from_static(b"done"),
                        );
                        inner.wake_all();
                    }
                }
                return Poll::Ready(());
            }
            let now: time::Instant = time::Instant::now();
            while let Poll::Ready(Ok(())) = socket.poll_recv_ready(cx) {
                let mut metas: [RecvMeta; 1] = [RecvMeta::default()];
                let recv_res: io::Result<usize> = {
                    let mut iovs: [IoSliceMut<'_>; 1] = [IoSliceMut::new(&mut recv_buf)];
                    socket.try_io(Interest::READABLE, || {
                        udp_state.recv((&socket).into(), &mut iovs, &mut metas)
                    })
                };
                let msgs: usize = match recv_res {
                    Ok(n) => n,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => continue,
                    Err(_) => break,
                };
                if msgs == 0 {
                    break;
                }
                let meta: RecvMeta = metas[0];
                let mut data: BytesMut = BytesMut::from(&recv_buf[..meta.len]);
                let stride: usize = meta.stride.max(1);
                while !data.is_empty() {
                    let pkt: BytesMut = data.split_to(stride.min(data.len()));
                    resp_buf.clear();
                    match ep.handle(
                        now,
                        meta.addr,
                        meta.dst_ip,
                        meta.ecn.map(proto_ecn),
                        pkt,
                        &mut resp_buf,
                    ) {
                        Some(DatagramEvent::NewConnection(inc)) => {
                            resp_buf.clear();
                            if let Ok((ch, proto_conn)) = ep.accept(inc, now, &mut resp_buf, None) {
                                let cell: Arc<H3ConnCell> = Arc::new(H3ConnCell::new(proto_conn));
                                active = Some((ch, cell));
                            }
                        }
                        Some(DatagramEvent::ConnectionEvent(ch, ev)) => {
                            if let Some((active_ch, cell)) = active.as_ref()
                                && *active_ch == ch
                            {
                                cell.lock().proto.handle_event(ev);
                            }
                        }
                        Some(DatagramEvent::Response(tx)) => {
                            let _: io::Result<()> = udp_state.try_send(
                                (&socket).into(),
                                &build_udp_transmit(&tx, &resp_buf[..tx.size]),
                            );
                        }
                        None => {}
                    }
                }
            }
            if let Some((ch, cell)) = active.as_ref() {
                let mut inner: H3ConnLockGuard<'_> = cell.lock();
                store_waker(&mut inner.endpoint_waker, cx.waker());
                if let Some(t) = inner.proto.poll_timeout()
                    && now >= t
                {
                    inner.proto.handle_timeout(now);
                }
                while let Some(ev) = inner.proto.poll() {
                    match ev {
                        quinn_proto::Event::Connected => {
                            let _: Result<(), watch::error::SendError<Option<H3QuicConn>>> =
                                conn_tx.send(Some(H3QuicConn::from_cell(Arc::clone(cell))));
                        }
                        quinn_proto::Event::Stream(StreamEvent::Opened { dir: Dir::Bi }) => {
                            if let Some(w) = inner.accept_bi_waker.take() {
                                w.wake();
                            }
                        }
                        quinn_proto::Event::Stream(StreamEvent::Opened { dir: Dir::Uni }) => {
                            cell.uni_ready.store(true, sync::atomic::Ordering::Relaxed);
                            if let Some(w) = inner.accept_uni_waker.take() {
                                w.wake();
                            }
                        }
                        quinn_proto::Event::Stream(StreamEvent::Readable { id }) => {
                            if id.dir() == Dir::Uni {
                                cell.uni_ready.store(true, sync::atomic::Ordering::Relaxed);
                            }
                            if let Some(w) = inner.blocked_readers.remove(&id) {
                                w.wake();
                            }
                        }
                        quinn_proto::Event::Stream(StreamEvent::Writable { id })
                        | quinn_proto::Event::Stream(StreamEvent::Stopped { id, .. }) => {
                            if let Some(w) = inner.blocked_writers.remove(&id) {
                                w.wake();
                            }
                        }
                        quinn_proto::Event::ConnectionLost { .. } => {
                            inner.closed = true;
                            inner.wake_all();
                        }
                        _ => {}
                    }
                }
                while let Some(ep_ev) = inner.proto.poll_endpoint_events() {
                    if let Some(conn_ev) = ep.handle_event(*ch, ep_ev) {
                        inner.proto.handle_event(conn_ev);
                    }
                }
                loop {
                    send_buf.clear();
                    let Some(tx) = inner.proto.poll_transmit(now, 1, &mut send_buf) else {
                        break;
                    };
                    if udp_state
                        .try_send(
                            (&socket).into(),
                            &build_udp_transmit(&tx, &send_buf[..tx.size]),
                        )
                        .is_err()
                    {
                        break;
                    }
                }
                inner.dirty_transmit = false;
                if let Some(dl) = inner.proto.poll_timeout() {
                    let target: Instant = Instant::from_std(dl);
                    let sl: &mut Pin<Box<Sleep>> =
                        timer.get_or_insert_with(|| Box::pin(sleep_until(target)));
                    sl.as_mut().reset(target);
                    if sl.as_mut().poll(cx).is_ready() {
                        cx.waker().wake_by_ref();
                    }
                }
            }
            Poll::Pending
        })
        .await;
    });
    let mut cl_ep: quinn::Endpoint =
        quinn::Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    cl_ep.set_default_client_config(cl_cfg);
    let cl_connect: JoinHandle<quinn::Connection> = spawn({
        let ep: quinn::Endpoint = cl_ep.clone();
        async move { ep.connect(addr, "localhost").unwrap().await.unwrap() }
    });
    let cl_conn: quinn::Connection = cl_connect.await.unwrap();
    let srv_conn: H3QuicConn = loop {
        if let Some(c) = conn_rx.borrow().clone() {
            break c;
        }
        conn_rx.changed().await.unwrap();
    };
    (
        H3TestServerEndpoint { stop_tx, task },
        srv_conn,
        cl_ep,
        cl_conn,
    )
}

fn push_qpack_int(prefix_mask: u8, prefix_bits: u8, value: usize, out: &mut Vec<u8>) {
    let max_prefix: usize = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(prefix_mask | (value as u8));
        return;
    }
    out.push(prefix_mask | (max_prefix as u8));
    let mut rem: usize = value - max_prefix;
    while rem >= 128 {
        out.push(((rem & 0x7f) as u8) | 0x80);
        rem >>= 7;
    }
    out.push(rem as u8);
}

fn encode_h3_headers_frame(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut payload: Vec<u8> = vec![0x00, 0x00];
    for &(name, val) in fields {
        push_qpack_int(0x20, 3, name.len(), &mut payload);
        payload.extend_from_slice(name.as_bytes());
        push_qpack_int(0x00, 7, val.len(), &mut payload);
        payload.extend_from_slice(val.as_bytes());
    }
    let mut frame: Vec<u8> = Vec::with_capacity(payload.len() + 8);
    encode_varint(H3_FRAME_HEADERS, &mut frame);
    encode_varint(payload.len() as u64, &mut frame);
    frame.extend_from_slice(&payload);
    frame
}

fn encode_h3_frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut frame: Vec<u8> = Vec::with_capacity(payload.len() + 16);
    encode_varint(frame_type, &mut frame);
    encode_varint(payload.len() as u64, &mut frame);
    frame.extend_from_slice(payload);
    frame
}

fn build_h3_env(server: Server, request_config: RequestConfig) -> ConnectionEnv {
    let pipeline: CompiledPipeline = CompiledPipeline::from_server(&server);
    ConnectionEnv {
        shared: Arc::new(ConnectionShared {
            server,
            pipeline,
            request_config,
            protocol: ServerProtocol::Http3,
            tls_config: None,
        }),
    }
}

#[test]
fn h3_stream_pure_helpers_full_coverage() {
    H3_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    return_h3_buffer(Vec::new());
    return_h3_buffer(Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 16));
    for _ in 0..MAX_POOLED_H3_BUFFERS + 2 {
        return_h3_buffer(Vec::with_capacity(128));
    }
    let recycled: Vec<u8> = take_h3_buffer();
    assert!(recycled.is_empty());
    H3_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    assert!(!is_grease_id(0x10));
    assert!(is_grease_id(0x21));
    assert!(!is_grease_id(0x22));
    assert!(is_reserved_h2_frame(0x02));
    assert!(is_reserved_h2_frame(0x06));
    assert!(is_reserved_h2_frame(0x08));
    assert!(is_reserved_h2_frame(0x09));
    assert!(!is_reserved_h2_frame(0x00));
    assert!(!is_reserved_h2_frame(0x0a));
    assert_eq!(validate_h3_settings_payload(&[0x40]), Err(H3_FRAME_ERROR));
    assert_eq!(
        validate_h3_settings_payload(&[0x01, 0x40]),
        Err(H3_FRAME_ERROR)
    );
    assert_eq!(
        validate_h3_settings_payload(&[0x02, 0x00]),
        Err(H3_SETTINGS_ERROR)
    );
    assert_eq!(
        validate_h3_settings_payload(&[0x01, 0x00, 0x01, 0x00]),
        Err(H3_SETTINGS_ERROR)
    );
    let mut many_settings: Vec<u8> = Vec::new();
    for i in 0u64..18u64 {
        encode_varint(0x06 + i, &mut many_settings);
        encode_varint(i, &mut many_settings);
    }
    assert!(validate_h3_settings_payload(&many_settings).is_ok());
    encode_varint(0x06 + 17, &mut many_settings);
    encode_varint(0, &mut many_settings);
    assert_eq!(
        validate_h3_settings_payload(&many_settings),
        Err(H3_SETTINGS_ERROR)
    );
    let mut cbuf: Vec<u8> = vec![1u8; H3_READ_CHUNK_SIZE + 8];
    let mut cpos: usize = 0;
    compact_h3_buffer(&mut cbuf, &mut cpos);
    assert_eq!(cbuf.len(), H3_READ_CHUNK_SIZE + 8);
    cpos = 4;
    compact_h3_buffer(&mut cbuf, &mut cpos);
    assert_eq!(cpos, 4);
    cpos = H3_READ_CHUNK_SIZE;
    compact_h3_buffer(&mut cbuf, &mut cpos);
    assert_eq!(cpos, 0);
    assert_eq!(cbuf.len(), 8);
    cpos = 8;
    compact_h3_buffer(&mut cbuf, &mut cpos);
    assert!(cbuf.is_empty());
    assert_eq!(cpos, 0);
}

#[tokio::test]
async fn h3_uni_and_control_streams_full_coverage() {
    let env: ConnectionEnv = build_h3_env(Server::default(), RequestConfig::default());
    let peers: StreamPeers = h3_test_peers();
    {
        let (srv_ep, srv_conn, cl_ep, cl_conn): (
            H3TestServerEndpoint,
            H3QuicConn,
            quinn::Endpoint,
            quinn::Connection,
        ) = make_quic_pair(65_536).await;
        cl_conn.close(VarInt::from_u32(0), b"bye");
        srv_conn.closed().await;
        serve_h3_connection(env.clone(), peers, srv_conn).await;
        cl_ep.close(VarInt::from_u32(0), b"done");
        srv_ep.close(VarInt::from_u32(0), b"done");
    }
    {
        let (srv_ep, srv_conn, cl_ep, cl_conn): (
            H3TestServerEndpoint,
            H3QuicConn,
            quinn::Endpoint,
            quinn::Connection,
        ) = make_quic_pair(0).await;
        let close_task: JoinHandle<()> = spawn(async move {
            sleep(Duration::from_millis(15)).await;
            cl_conn.close(VarInt::from_u32(0), b"zero-win");
        });
        serve_h3_connection(env.clone(), peers, srv_conn).await;
        close_task.await.unwrap();
        cl_ep.close(VarInt::from_u32(0), b"done");
        srv_ep.close(VarInt::from_u32(0), b"done");
    }
    {
        let (srv_ep, srv_conn, cl_ep, cl_conn): (
            H3TestServerEndpoint,
            H3QuicConn,
            quinn::Endpoint,
            quinn::Connection,
        ) = make_quic_pair(65_536).await;
        let state: H3ControlState = H3ControlState::default();
        let mut s_empty: quinn::SendStream = cl_conn.open_uni().await.unwrap();
        s_empty.finish().unwrap();
        let mut s_trunc2: quinn::SendStream = cl_conn.open_uni().await.unwrap();
        s_trunc2.write_all(&[0x40]).await.unwrap();
        s_trunc2.finish().unwrap();
        for _ in 0..10 {
            let mut s_unk: quinn::SendStream = cl_conn.open_uni().await.unwrap();
            s_unk.write_all(&[0x40, 0x40]).await.unwrap();
            s_unk.finish().unwrap();
        }
        sleep(Duration::from_millis(15)).await;
        let drv: JoinHandle<()> = spawn({
            let c: H3QuicConn = srv_conn.clone();
            async move {
                drive_h3_uni_streams(&c, &state).await;
            }
        });
        sleep(Duration::from_millis(20)).await;
        let mut s_push: quinn::SendStream = cl_conn.open_uni().await.unwrap();
        s_push.write_all(&[0x01]).await.unwrap();
        let _: ConnectionError = cl_conn.closed().await;
        drv.await.unwrap();
        cl_ep.close(VarInt::from_u32(0), b"done");
        srv_ep.close(VarInt::from_u32(0), b"done");
    }
    let mut oversized_settings: Vec<u8> = vec![0x00, 0x04];
    encode_varint(
        (H3_MAX_SETTINGS_FRAME_LEN + 1) as u64,
        &mut oversized_settings,
    );
    let mut big_skip_ctrl: Vec<u8> = vec![0x00, 0x04, 0x00];
    encode_varint(0x21, &mut big_skip_ctrl);
    encode_varint((H3_MAX_SKIP_PAYLOAD_BYTES + 1) as u64, &mut big_skip_ctrl);
    let ctrl_cases: Vec<(Vec<u8>, bool, bool)> = vec![
        (vec![0x00], true, false),
        (vec![0x00, 0x40], true, false),
        (vec![0x00, 0x07, 0x00], false, false),
        (oversized_settings, false, false),
        (vec![0x00, 0x04, 0x04, 0x01], true, false),
        (vec![0x00, 0x04, 0x04], false, true),
        (vec![0x00, 0x04, 0x02, 0x02, 0x00], false, false),
        (vec![0x00, 0x04, 0x00, 0x04, 0x00], false, false),
        (vec![0x00, 0x04, 0x00, 0x02, 0x00], false, false),
        (
            vec![0x00, 0x04, 0x00, 0x21, 0x03, 1, 2, 3, 0x21, 0x05, 1],
            true,
            false,
        ),
        (big_skip_ctrl, false, false),
    ];
    for (bytes, do_finish, do_reset) in ctrl_cases {
        let (srv_ep, srv_conn, cl_ep, cl_conn): (
            H3TestServerEndpoint,
            H3QuicConn,
            quinn::Endpoint,
            quinn::Connection,
        ) = make_quic_pair(65_536).await;
        let state: H3ControlState = H3ControlState::default();
        let drv: JoinHandle<()> = spawn({
            let c: H3QuicConn = srv_conn.clone();
            async move {
                drive_h3_uni_streams(&c, &state).await;
            }
        });
        let mut s: quinn::SendStream = cl_conn.open_uni().await.unwrap();
        s.write_all(&bytes).await.unwrap();
        if do_finish {
            s.finish().unwrap();
        }
        if do_reset {
            sleep(Duration::from_millis(15)).await;
            let _: Result<(), ClosedStream> = s.reset(VarInt::from_u32(1));
        }
        let _: ConnectionError = cl_conn.closed().await;
        drv.await.unwrap();
        cl_ep.close(VarInt::from_u32(0), b"done");
        srv_ep.close(VarInt::from_u32(0), b"done");
    }
    {
        let (srv_ep, srv_conn, cl_ep, cl_conn): (
            H3TestServerEndpoint,
            H3QuicConn,
            quinn::Endpoint,
            quinn::Connection,
        ) = make_quic_pair(65_536).await;
        let state: H3ControlState = H3ControlState::default();
        let drv: JoinHandle<()> = spawn({
            let c: H3QuicConn = srv_conn.clone();
            async move {
                drive_h3_uni_streams(&c, &state).await;
            }
        });
        let mut s1: quinn::SendStream = cl_conn.open_uni().await.unwrap();
        s1.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
        sleep(Duration::from_millis(10)).await;
        let mut s2: quinn::SendStream = cl_conn.open_uni().await.unwrap();
        s2.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
        let _: ConnectionError = cl_conn.closed().await;
        drv.await.unwrap();
        cl_ep.close(VarInt::from_u32(0), b"done");
        srv_ep.close(VarInt::from_u32(0), b"done");
    }
    let qpack_cases: Vec<(Vec<Vec<u8>>, bool, bool)> = vec![
        (
            vec![vec![0x02, QPACK_SET_CAPACITY_ZERO], vec![0x02]],
            false,
            false,
        ),
        (vec![vec![0x02, 0x80]], false, false),
        (vec![vec![0x02]], true, false),
        (
            vec![vec![0x03, 0x41, 0x7f, 0x81, 0x00], vec![0x03]],
            false,
            false,
        ),
        (
            vec![vec![
                0x03, 0x7f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
            ]],
            false,
            false,
        ),
        (vec![vec![0x03, 0x00]], false, false),
        (vec![vec![0x03]], true, false),
    ];
    for (streams_data, do_finish, do_reset) in qpack_cases {
        let (srv_ep, srv_conn, cl_ep, cl_conn): (
            H3TestServerEndpoint,
            H3QuicConn,
            quinn::Endpoint,
            quinn::Connection,
        ) = make_quic_pair(65_536).await;
        let state: H3ControlState = H3ControlState::default();
        let drv: JoinHandle<()> = spawn({
            let c: H3QuicConn = srv_conn.clone();
            async move {
                drive_h3_uni_streams(&c, &state).await;
            }
        });
        let mut keepers: Vec<quinn::SendStream> = Vec::new();
        for data in streams_data {
            let mut s: quinn::SendStream = cl_conn.open_uni().await.unwrap();
            s.write_all(&data).await.unwrap();
            if do_finish {
                s.finish().unwrap();
            }
            if do_reset {
                let _: Result<(), ClosedStream> = s.reset(VarInt::from_u32(1));
            }
            keepers.push(s);
            sleep(Duration::from_millis(5)).await;
        }
        let _: ConnectionError = cl_conn.closed().await;
        drop(keepers);
        drv.await.unwrap();
        cl_ep.close(VarInt::from_u32(0), b"done");
        srv_ep.close(VarInt::from_u32(0), b"done");
    }
    for stream_ty in [0x02u8, 0x03u8] {
        let (srv_ep, srv_conn, cl_ep, cl_conn): (
            H3TestServerEndpoint,
            H3QuicConn,
            quinn::Endpoint,
            quinn::Connection,
        ) = make_quic_pair(65_536).await;
        let state: H3ControlState = H3ControlState::default();
        let mut s: quinn::SendStream = cl_conn.open_uni().await.unwrap();
        s.write_all(&[stream_ty]).await.unwrap();
        let srv_recv: H3QuicRecvStream = srv_conn.accept_uni().await.unwrap();
        let h: JoinHandle<()> = spawn({
            let c: H3QuicConn = srv_conn.clone();
            async move {
                handle_h3_uni_stream(&c, srv_recv, &state).await;
            }
        });
        sleep(Duration::from_millis(5)).await;
        let _: Result<(), ClosedStream> = s.reset(VarInt::from_u32(1));
        h.await.unwrap();
        cl_ep.close(VarInt::from_u32(0), b"done");
        srv_ep.close(VarInt::from_u32(0), b"done");
    }
}

#[tokio::test]
async fn h3_bi_framing_and_request_task_full_coverage() {
    let peers: StreamPeers = h3_test_peers();
    let get_hdr: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/fast"),
        (":authority", "localhost"),
    ]);
    let (srv_ep, srv_conn, cl_ep, cl_conn): (
        H3TestServerEndpoint,
        H3QuicConn,
        quinn::Endpoint,
        quinn::Connection,
    ) = make_quic_pair(65_536).await;
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x01]).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let mut pos: usize = 0;
        assert!(
            read_h3_frame_header(&mut sr, &mut buf, &mut pos)
                .await
                .is_err()
        );
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x40]).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let mut pos: usize = 0;
        assert!(
            read_h3_frame_header(&mut sr, &mut buf, &mut pos)
                .await
                .is_err()
        );
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&[1, 2, 3, 4]).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let mut pos: usize = 0;
        let mut skipped: usize = 0;
        assert!(
            skip_h3_payload(&mut sr, &mut buf, &mut pos, 4, &mut skipped)
                .await
                .is_ok()
        );
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let mut pos: usize = 0;
        let mut req: Request = Request::default();
        let mut target: String = String::new();
        assert!(
            read_h3_request_headers(
                &srv_conn,
                &mut sr,
                &mut buf,
                &mut pos,
                &RequestConfig::default(),
                &mut req,
                &mut target,
            )
            .await
            .unwrap()
            .is_none()
        );
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        let mut big_h: Vec<u8> = vec![0x01];
        encode_varint((H3_MAX_HEADERS_FRAME_LEN + 1) as u64, &mut big_h);
        cs.write_all(&big_h).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let mut pos: usize = 0;
        let mut req: Request = Request::default();
        let mut target: String = String::new();
        assert!(matches!(
            read_h3_request_headers(
                &srv_conn,
                &mut sr,
                &mut buf,
                &mut pos,
                &RequestConfig::default(),
                &mut req,
                &mut target,
            )
            .await,
            Err(RequestError::HeaderValueTooLong(_))
        ));
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x01, 0x10, 0x00]).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let mut pos: usize = 0;
        let mut req: Request = Request::default();
        let mut target: String = String::new();
        assert!(
            read_h3_request_headers(
                &srv_conn,
                &mut sr,
                &mut buf,
                &mut pos,
                &RequestConfig::default(),
                &mut req,
                &mut target,
            )
            .await
            .is_err()
        );
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut rb: Option<Vec<u8>> = None;
        let mut rp: usize = 0;
        let mut req: Request = Request::default();
        let mut target: String = String::new();
        assert!(
            read_h3_request_headers_fast(
                &srv_conn,
                &mut sr,
                &mut rb,
                &mut rp,
                &RequestConfig::default(),
                &mut req,
                &mut target,
            )
            .await
            .unwrap()
            .is_none()
        );
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x01]).await.unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let _: Result<(), ClosedStream> = cs.reset(VarInt::from_u32(1));
        sleep(Duration::from_millis(10)).await;
        let mut rb: Option<Vec<u8>> = None;
        let mut rp: usize = 0;
        let mut req: Request = Request::default();
        let mut target: String = String::new();
        assert!(
            read_h3_request_headers_fast(
                &srv_conn,
                &mut sr,
                &mut rb,
                &mut rp,
                &RequestConfig::default(),
                &mut req,
                &mut target,
            )
            .await
            .is_err()
        );
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        let mut big_h: Vec<u8> = vec![0x01];
        encode_varint((H3_MAX_HEADERS_FRAME_LEN + 1) as u64, &mut big_h);
        cs.write_all(&big_h).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut rb: Option<Vec<u8>> = None;
        let mut rp: usize = 0;
        let mut req: Request = Request::default();
        let mut target: String = String::new();
        assert!(matches!(
            read_h3_request_headers_fast(
                &srv_conn,
                &mut sr,
                &mut rb,
                &mut rp,
                &RequestConfig::default(),
                &mut req,
                &mut target,
            )
            .await,
            Err(RequestError::HeaderValueTooLong(_))
        ));
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x40]).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut rb: Option<Vec<u8>> = None;
        let mut rp: usize = 0;
        let mut req: Request = Request::default();
        let mut target: String = String::new();
        assert!(
            read_h3_request_headers_fast(
                &srv_conn,
                &mut sr,
                &mut rb,
                &mut rp,
                &RequestConfig::default(),
                &mut req,
                &mut target,
            )
            .await
            .is_err()
        );
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x01, 0x40]).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut rb: Option<Vec<u8>> = None;
        let mut rp: usize = 0;
        let mut req: Request = Request::default();
        let mut target: String = String::new();
        assert!(
            read_h3_request_headers_fast(
                &srv_conn,
                &mut sr,
                &mut rb,
                &mut rp,
                &RequestConfig::default(),
                &mut req,
                &mut target,
            )
            .await
            .is_err()
        );
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&get_hdr).await.unwrap();
        sleep(Duration::from_millis(10)).await;
        cs.write_all(&encode_h3_frame(H3_FRAME_DATA, b"hi"))
            .await
            .unwrap();
        cs.finish().unwrap();
        sleep(Duration::from_millis(10)).await;
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut rb: Option<Vec<u8>> = None;
        let mut rp: usize = 0;
        let mut req: Request = Request::default();
        let mut target: String = String::new();
        assert!(
            read_h3_request_headers_fast(
                &srv_conn,
                &mut sr,
                &mut rb,
                &mut rp,
                &RequestConfig::default(),
                &mut req,
                &mut target,
            )
            .await
            .unwrap()
            .is_some()
        );
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&get_hdr[..3]).await.unwrap();
        sleep(Duration::from_millis(10)).await;
        cs.write_all(&get_hdr[3..]).await.unwrap();
        cs.finish().unwrap();
        sleep(Duration::from_millis(10)).await;
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut rb: Option<Vec<u8>> = None;
        let mut rp: usize = 0;
        let mut req: Request = Request::default();
        let mut target: String = String::new();
        assert!(
            read_h3_request_headers_fast(
                &srv_conn,
                &mut sr,
                &mut rb,
                &mut rp,
                &RequestConfig::default(),
                &mut req,
                &mut target,
            )
            .await
            .unwrap()
            .is_some()
        );
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        let mut frames: Vec<u8> = encode_h3_frame(H3_FRAME_DATA, b"abcd");
        frames.extend_from_slice(&encode_h3_frame(0x21, b"g"));
        frames.extend_from_slice(&encode_h3_frame(0x0f, b"u"));
        frames.extend_from_slice(&encode_h3_frame(H3_FRAME_HEADERS, b"t"));
        cs.write_all(&frames).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let mut pos: usize = 0;
        let mut body: Vec<u8> = Vec::new();
        collect_h3_data_frames(
            &srv_conn,
            &mut sr,
            &mut buf,
            &mut pos,
            DEFAULT_LOW_SECURITY_MAX_BODY_SIZE,
            Some(4),
            &mut body,
        )
        .await
        .unwrap();
        assert_eq!(body, b"abcd");
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&encode_h3_frame(H3_FRAME_DATA, b"abcd"))
            .await
            .unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let mut pos: usize = 0;
        let mut body: Vec<u8> = Vec::new();
        assert!(
            collect_h3_data_frames(
                &srv_conn,
                &mut sr,
                &mut buf,
                &mut pos,
                1024,
                Some(2),
                &mut body
            )
            .await
            .is_err()
        );
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x00, 0x05, b'a']).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let mut pos: usize = 0;
        let mut body: Vec<u8> = Vec::new();
        assert!(
            collect_h3_data_frames(
                &srv_conn, &mut sr, &mut buf, &mut pos, 1024, None, &mut body
            )
            .await
            .is_err()
        );
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x00, 0x05]).await.unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let h: JoinHandle<Result<(), RequestError>> = spawn({
            let c: H3QuicConn = srv_conn.clone();
            async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut pos: usize = 0;
                let mut body: Vec<u8> = Vec::new();
                collect_h3_data_frames(&c, &mut sr, &mut buf, &mut pos, 1024, None, &mut body).await
            }
        });
        sleep(Duration::from_millis(10)).await;
        let _: Result<(), ClosedStream> = cs.reset(VarInt::from_u32(1));
        assert!(h.await.unwrap().is_err());
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x00, 0x04]).await.unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let h: JoinHandle<Result<(), RequestError>> = spawn({
            let c: H3QuicConn = srv_conn.clone();
            async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut pos: usize = 0;
                let mut body: Vec<u8> = Vec::new();
                collect_h3_data_frames(&c, &mut sr, &mut buf, &mut pos, 1024, None, &mut body).await
            }
        });
        sleep(Duration::from_millis(10)).await;
        cs.write_all(b"wxyz").await.unwrap();
        cs.finish().unwrap();
        assert!(h.await.unwrap().is_ok());
    }
    let mut srv: Server = Server::default();
    srv.route::<FastH3Route>("/fast");
    let mut low_to_cfg: RequestConfig = RequestConfig::default();
    low_to_cfg.set_read_timeout_ms(DEFAULT_LOW_SECURITY_READ_TIMEOUT_MS);
    let env_low: ConnectionEnv = build_h3_env(srv.clone(), low_to_cfg);
    let mut short_to_cfg: RequestConfig = RequestConfig::default();
    short_to_cfg.set_read_timeout_ms(15);
    let env_short: ConnectionEnv = build_h3_env(srv.clone(), short_to_cfg);
    {
        let (mut cs, mut cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        let hdr_cl0: Vec<u8> = encode_h3_headers_frame(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/fast"),
            (":authority", "localhost"),
            ("content-length", "0"),
        ]);
        cs.write_all(&hdr_cl0).await.unwrap();
        cs.finish().unwrap();
        let (ss, sr): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
        h3_request_task(&env_low.shared, peers, &srv_conn, ss, sr).await;
        let _: Vec<u8> = cr.read_to_end(65_536).await.unwrap();
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.finish().unwrap();
        let (ss, sr): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
        h3_request_task(&env_low.shared, peers, &srv_conn, ss, sr).await;
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.finish().unwrap();
        let (mut ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let sid: StreamId = ss.id;
        ss.finished = true;
        sr.finished = true;
        let mut oversized_slot: Box<H3ReusableSlot> = Box::new(H3ReusableSlot {
            ctx: Context::default(),
            target: String::new(),
            stream: None,
            huffman_name: Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 1),
            huffman_val: Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 1),
            recycled_headers: Vec::new(),
            read_timer: None,
            last_valid_authority: String::new(),
            last_authority_raw: StackBuf::new(),
            huffman_cache: new_h3_huffman_cache(),
            wire_slab: BytesMut::new(),
        });
        oversized_slot =
            h3_request_task_with_slot(&env_low.shared, peers, &srv_conn, sid, oversized_slot).await;
        assert_eq!(oversized_slot.huffman_name.capacity(), 0);
        assert_eq!(oversized_slot.huffman_val.capacity(), 0);
        recycle_h3_slot(oversized_slot);
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&encode_h3_frame(0x21, b"g")).await.unwrap();
        cs.finish().unwrap();
        let (ss, sr): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
        h3_request_task(&env_low.shared, peers, &srv_conn, ss, sr).await;
    }
    {
        let (mut cs, mut cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&get_hdr).await.unwrap();
        let (ss, sr): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
        let t: JoinHandle<()> = spawn({
            let env_c: ConnectionEnv = env_low.clone();
            let c: H3QuicConn = srv_conn.clone();
            async move {
                h3_request_task(&env_c.shared, peers, &c, ss, sr).await;
            }
        });
        sleep(Duration::from_millis(10)).await;
        cs.write_all(&encode_h3_frame(H3_FRAME_DATA, b"late"))
            .await
            .unwrap();
        cs.finish().unwrap();
        t.await.unwrap();
        let _: Vec<u8> = cr.read_to_end(65_536).await.unwrap();
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&get_hdr).await.unwrap();
        let (ss, sr): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
        let t: JoinHandle<()> = spawn({
            let env_c: ConnectionEnv = env_low.clone();
            let c: H3QuicConn = srv_conn.clone();
            async move {
                h3_request_task(&env_c.shared, peers, &c, ss, sr).await;
            }
        });
        sleep(Duration::from_millis(10)).await;
        let _: Result<(), ClosedStream> = cs.reset(VarInt::from_u32(1));
        t.await.unwrap();
    }
    {
        let (mut cs, mut cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        let hdr_short: Vec<u8> = encode_h3_headers_frame(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/fast"),
            (":authority", "localhost"),
            ("content-length", "10"),
        ]);
        cs.write_all(&hdr_short).await.unwrap();
        cs.write_all(&encode_h3_frame(H3_FRAME_DATA, b"ab"))
            .await
            .unwrap();
        cs.finish().unwrap();
        let (ss, sr): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
        h3_request_task(&env_low.shared, peers, &srv_conn, ss, sr).await;
        let _: Vec<u8> = cr.read_to_end(65_536).await.unwrap();
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x40]).await.unwrap();
        let (ss, sr): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
        h3_request_task(&env_short.shared, peers, &srv_conn, ss, sr).await;
        drop(cs);
    }
    {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        let hdr_body_to: Vec<u8> = encode_h3_headers_frame(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/fast"),
            (":authority", "localhost"),
            ("content-length", "10"),
        ]);
        cs.write_all(&hdr_body_to).await.unwrap();
        let (ss, sr): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
        h3_request_task(&env_short.shared, peers, &srv_conn, ss, sr).await;
        drop(cs);
    }
    cl_ep.close(VarInt::from_u32(0), b"done");
    srv_ep.close(VarInt::from_u32(0), b"done");
    for bad_pre_hdr in [
        encode_h3_frame(0x02, b""),
        encode_h3_frame(H3_FRAME_SETTINGS, b""),
    ] {
        let (s_ep, s_conn, c_ep, c_conn): (
            H3TestServerEndpoint,
            H3QuicConn,
            quinn::Endpoint,
            quinn::Connection,
        ) = make_quic_pair(65_536).await;
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) = c_conn.open_bi().await.unwrap();
        cs.write_all(&bad_pre_hdr).await.unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) = s_conn.accept_bi().await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let mut pos: usize = 0;
        let mut req: Request = Request::default();
        let mut target: String = String::new();
        assert!(
            read_h3_request_headers(
                &s_conn,
                &mut sr,
                &mut buf,
                &mut pos,
                &RequestConfig::default(),
                &mut req,
                &mut target,
            )
            .await
            .is_err()
        );
        c_ep.close(VarInt::from_u32(0), b"done");
        s_ep.close(VarInt::from_u32(0), b"done");
    }
    let bad_data_frames: Vec<Vec<u8>> = vec![
        [
            encode_h3_frame(H3_FRAME_HEADERS, b""),
            encode_h3_frame(H3_FRAME_HEADERS, b""),
        ]
        .concat(),
        [
            encode_h3_frame(H3_FRAME_HEADERS, b""),
            encode_h3_frame(H3_FRAME_DATA, b"x"),
        ]
        .concat(),
        encode_h3_frame(H3_FRAME_SETTINGS, b""),
        encode_h3_frame(0x08, b""),
    ];
    for frame_bytes in bad_data_frames {
        let (s_ep, s_conn, c_ep, c_conn): (
            H3TestServerEndpoint,
            H3QuicConn,
            quinn::Endpoint,
            quinn::Connection,
        ) = make_quic_pair(65_536).await;
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) = c_conn.open_bi().await.unwrap();
        cs.write_all(&frame_bytes).await.unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) = s_conn.accept_bi().await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let mut pos: usize = 0;
        let mut body: Vec<u8> = Vec::new();
        assert!(
            collect_h3_data_frames(&s_conn, &mut sr, &mut buf, &mut pos, 1024, None, &mut body)
                .await
                .is_err()
        );
        c_ep.close(VarInt::from_u32(0), b"done");
        s_ep.close(VarInt::from_u32(0), b"done");
    }
    {
        let (s_ep, s_conn, c_ep, c_conn): (
            H3TestServerEndpoint,
            H3QuicConn,
            quinn::Endpoint,
            quinn::Connection,
        ) = make_quic_pair(0).await;
        let (mut cs, mut cr): (quinn::SendStream, quinn::RecvStream) =
            c_conn.open_bi().await.unwrap();
        let hdr_exp: Vec<u8> = encode_h3_headers_frame(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/fast"),
            (":authority", "localhost"),
            ("expect", "100-continue"),
            ("content-length", "4"),
        ]);
        cs.write_all(&hdr_exp).await.unwrap();
        let (ss, sr): (H3QuicSendStream, H3QuicRecvStream) = s_conn.accept_bi().await.unwrap();
        let stop_task: JoinHandle<()> = spawn(async move {
            sleep(Duration::from_millis(10)).await;
            let _: Result<(), ClosedStream> = cr.stop(VarInt::from_u32(1));
        });
        h3_request_task(&env_low.shared, peers, &s_conn, ss, sr).await;
        stop_task.await.unwrap();
        c_ep.close(VarInt::from_u32(0), b"done");
        s_ep.close(VarInt::from_u32(0), b"done");
    }
    {
        H3_GATE_ARRIVED.store(0, sync::atomic::Ordering::SeqCst);
        let mut srv_gate: Server = Server::default();
        srv_gate.route::<GatedH3Route>("/gated");
        let env_gate: ConnectionEnv = build_h3_env(srv_gate, RequestConfig::default());
        let (s_ep, s_conn, c_ep, c_conn): (
            H3TestServerEndpoint,
            H3QuicConn,
            quinn::Endpoint,
            quinn::Connection,
        ) = make_quic_pair(65_536).await;
        let gated_hdr: Vec<u8> = encode_h3_headers_frame(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/gated"),
            (":authority", "localhost"),
        ]);
        let mut cl_recvs: Vec<quinn::RecvStream> = Vec::with_capacity(85);
        for _ in 0..85 {
            let (mut cs, cr): (quinn::SendStream, quinn::RecvStream) =
                c_conn.open_bi().await.unwrap();
            cs.write_all(&gated_hdr).await.unwrap();
            cs.finish().unwrap();
            cl_recvs.push(cr);
        }
        sleep(Duration::from_millis(20)).await;
        let srv_task: JoinHandle<()> = spawn(serve_h3_connection(env_gate, peers, s_conn));
        for _ in 0..200 {
            if H3_GATE_ARRIVED.load(sync::atomic::Ordering::SeqCst) >= 85 {
                break;
            }
            sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(H3_GATE_ARRIVED.load(sync::atomic::Ordering::SeqCst), 85);
        H3_GATE_NOTIFY.notify_waiters();
        for mut cr in cl_recvs {
            let body: Vec<u8> = cr.read_to_end(65_536).await.unwrap();
            assert!(!body.is_empty());
        }
        c_conn.close(VarInt::from_u32(0), b"done");
        srv_task.await.unwrap();
        c_ep.close(VarInt::from_u32(0), b"done");
        s_ep.close(VarInt::from_u32(0), b"done");
    }
}

#[tokio::test]
async fn h3_direct_transport_and_guard_full_coverage() {
    let waker: &'static Waker = Waker::noop();
    let mut cx: task::Context<'_> = task::Context::from_waker(waker);
    let peers: StreamPeers = h3_test_peers();
    let (srv_ep, srv_conn, cl_ep, cl_conn): (
        H3TestServerEndpoint,
        H3QuicConn,
        quinn::Endpoint,
        quinn::Connection,
    ) = make_quic_pair(65_536).await;
    async fn open_pair(
        cl: &quinn::Connection,
        srv: &H3QuicConn,
    ) -> (H3QuicSendStream, quinn::RecvStream) {
        let (mut cs, cr): (quinn::SendStream, quinn::RecvStream) = cl.open_bi().await.unwrap();
        cs.write_all(&[0u8]).await.unwrap();
        let (ss, _sr): (H3QuicSendStream, H3QuicRecvStream) = srv.accept_bi().await.unwrap();
        (ss, cr)
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let mut st: H3DirectState = H3DirectState {
            send_stream: Some(ss),
            pending_wire: Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 16),
            pending_wire_offset: 0,
            pending_head: Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 16),
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            direct_complete: false,
            pending_chunks: [Bytes::from_static(b"a"), Bytes::new()],
            pending_chunks_start: 0,
            wire_slab: BytesMut::new(),
        };
        st.release();
        assert_eq!(st.pending_wire.capacity(), 0);
        assert_eq!(st.pending_head.capacity(), 0);
        assert_eq!(st.pending_chunks_start, H3_PENDING_CHUNKS_EMPTY);
        st.pending_wire = Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 16);
        st.release();
        assert_eq!(st.pending_wire.capacity(), 0);
        st.pending_head = Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 16);
        st.release();
        assert_eq!(st.pending_head.capacity(), 0);
        let (ss2, _cr2): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&cl_conn, &srv_conn).await;
        st.pending_chunks = [Bytes::from_static(b"b"), Bytes::new()];
        st.pending_chunks_start = 0;
        st.reinit(ss2, false);
        assert_eq!(st.pending_chunks_start, H3_PENDING_CHUNKS_EMPTY);
        let mut tr: H3DirectTransport = H3DirectTransport::new(peers, st);
        assert!(!format!("{tr:?}").is_empty());
        assert_eq!(tr.peer_addr().unwrap(), peers.remote);
        assert_eq!(tr.local_addr().unwrap(), peers.local);
        assert!(tr.as_any_mut().is_some());
        assert!(tr.supports_direct_response());
        let mut rb_arr: [u8; 8] = [0; 8];
        let mut rb: ReadBuf<'_> = ReadBuf::new(&mut rb_arr);
        assert!(matches!(
            Pin::new(&mut tr).poll_read(&mut cx, &mut rb),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, &[]),
            Poll::Ready(Ok(0))
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_shutdown(&mut cx),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, b"x"),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_flush(&mut cx),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_shutdown(&mut cx),
            Poll::Ready(Err(_))
        ));
        let mut resp: Response = Response::default();
        assert!(matches!(
            Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp, false),
            Some(Poll::Ready(Err(_)))
        ));
        drop(tr);
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let tr_unfin: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        drop(tr_unfin);
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let mut resp_te: Response = Response::default();
        resp_te.set_header(TRANSFER_ENCODING, "chunked");
        assert!(
            Pin::new(&mut tr)
                .poll_write_response(&mut cx, &mut resp_te, false)
                .is_none()
        );
        let mut resp_huge: Response = Response::default();
        resp_huge.set_body(vec![b'a'; MAX_POOLED_BUFFER_CAPACITY + 1]);
        assert!(
            Pin::new(&mut tr)
                .poll_write_response(&mut cx, &mut resp_huge, false)
                .is_none()
        );
        let mut resp_ok: Response = Response::default();
        resp_ok.set_body(b"hello");
        assert!(matches!(
            Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp_ok, false),
            Some(Poll::Ready(Ok(())))
        ));
        assert!(
            Pin::new(&mut tr)
                .poll_write_response(&mut cx, &mut resp_ok, false)
                .is_none()
        );
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let mut resp_bad: Response = Response::default();
        resp_bad.set_status_code(99);
        assert!(matches!(
            Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp_bad, false),
            Some(Poll::Ready(Err(_)))
        ));
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: true,
                is_head: true,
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
        );
        let mut resp_head: Response = Response::default();
        resp_head.set_body(b"suppressed");
        assert!(matches!(
            Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp_head, false),
            Some(Poll::Ready(Ok(())))
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, b"ignored"),
            Poll::Ready(Ok(7))
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let mut resp_sse: Response = Response::default();
        resp_sse.set_header(CONTENT_TYPE, "text/event-stream");
        assert!(matches!(
            Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp_sse, false),
            Some(Poll::Ready(Ok(())))
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let fast_wire: Vec<u8> = [
            FAST_PROTOCOL_H3_200_PREFIX,
            b"5",
            FAST_PROTOCOL_DEFAULT_SUFFIX,
            b"hello",
        ]
        .concat();
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, &fast_wire),
            Poll::Ready(Ok(n)) if n == fast_wire.len()
        ));
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let over_end: Vec<u8> = [vec![b'a'; RESPONSE_HEAD_MAX + 8], b"\r\n\r\n".to_vec()].concat();
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, &over_end),
            Poll::Ready(Err(_))
        ));
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, &vec![b'a'; RESPONSE_HEAD_MAX + 8]),
            Poll::Ready(Err(_))
        ));
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, &vec![b'a'; RESPONSE_HEAD_MAX]),
            Poll::Ready(Ok(RESPONSE_HEAD_MAX))
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, b"overflow"),
            Poll::Ready(Err(_))
        ));
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\n"),
            Poll::Ready(Ok(17))
        ));
        let mut dummy: Response = Response::default();
        assert!(
            Pin::new(&mut tr)
                .poll_write_response(&mut cx, &mut dummy, false)
                .is_none()
        );
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, b"X-A: 1\r\n"),
            Poll::Ready(Ok(8))
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, b"Content-Length: 10\r\n\r\nab"),
            Poll::Ready(Ok(24))
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, b"1234567890"),
            Poll::Ready(Err(_))
        ));
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        assert!(matches!(
            Pin::new(&mut tr).poll_write(
                &mut cx,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabcde"
            ),
            Poll::Ready(Err(_))
        ));
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        assert!(matches!(
            Pin::new(&mut tr)
                .poll_write(&mut cx, b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab"),
            Poll::Ready(Ok(41))
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_shutdown(&mut cx),
            Poll::Ready(Err(_))
        ));
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: b"raw".to_vec(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: true,
                suppress_body: false,
                is_head: false,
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
        );
        tr.state.send_stream = None;
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, b"x"),
            Poll::Ready(Err(_))
        ));
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: b"raw".to_vec(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: true,
                suppress_body: false,
                is_head: false,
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
        );
        tr.state.send_stream = None;
        assert!(matches!(
            Pin::new(&mut tr).poll_shutdown(&mut cx),
            Poll::Ready(Err(_))
        ));
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: true,
                suppress_body: false,
                is_head: false,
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
        );
        tr.state.send_stream = None;
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, b"body"),
            Poll::Ready(Err(_))
        ));
    }
    H3_STREAM_POOL.with(|pool: &RefCell<Vec<PooledH3Stream>>| pool.borrow_mut().clear());
    let mut guards: Vec<H3StreamGuard> = Vec::new();
    for _ in 0..MAX_POOLED_CONTEXTS + 2 {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        guards.push(H3StreamGuard::take(
            ss,
            peers,
            RequestConfig::default(),
            false,
        ));
    }
    drop(guards);
    let mut cfg_alt: RequestConfig = RequestConfig::default();
    cfg_alt.set_max_body_size(9876);
    let (ss_m, _cr_m): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
    let g_mismatch: H3StreamGuard = H3StreamGuard::take(ss_m, peers, cfg_alt, false);
    g_mismatch.finish().await;
    let (ss_r, _cr_r): (H3QuicSendStream, quinn::RecvStream) = open_pair(&cl_conn, &srv_conn).await;
    let peers_alt: StreamPeers = StreamPeers {
        local: peers.local,
        remote: SocketAddr::new(peers.remote.ip(), peers.remote.port().wrapping_add(1)),
    };
    let mut g_reuse: H3StreamGuard = H3StreamGuard::take(ss_r, peers_alt, cfg_alt, false);
    let _: &mut Stream = g_reuse.stream_mut();
    g_reuse.finish().await;
    let (ss_r2, _cr_r2): (H3QuicSendStream, quinn::RecvStream) =
        open_pair(&cl_conn, &srv_conn).await;
    let g_reuse_same: H3StreamGuard = H3StreamGuard::take(ss_r2, peers_alt, cfg_alt, false);
    g_reuse_same.finish().await;
    cl_ep.close(VarInt::from_u32(0), b"done");
    srv_ep.close(VarInt::from_u32(0), b"done");
    let (z_srv_ep, z_srv_conn, z_cl_ep, z_cl_conn): (
        H3TestServerEndpoint,
        H3QuicConn,
        quinn::Endpoint,
        quinn::Connection,
    ) = make_quic_pair(0).await;
    {
        let (ss, mut cr): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&z_cl_conn, &z_srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let mut resp: Response = Response::default();
        resp.set_body(b"backpressure");
        assert!(matches!(
            Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp, false),
            Some(Poll::Pending)
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp, false),
            Some(Poll::Pending)
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_shutdown(&mut cx),
            Poll::Pending
        ));
        let _: Result<(), ClosedStream> = cr.stop(VarInt::from_u32(1));
        sleep(Duration::from_millis(15)).await;
        assert!(matches!(
            Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp, false),
            Some(Poll::Ready(Err(_)))
        ));
    }
    {
        let (ss, _cr): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&z_cl_conn, &z_srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        assert!(matches!(
            Pin::new(&mut tr)
                .poll_write(&mut cx, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody"),
            Poll::Ready(Ok(42))
        ));
    }
    z_cl_ep.close(VarInt::from_u32(0), b"done");
    z_srv_ep.close(VarInt::from_u32(0), b"done");
    let (s_srv_ep, s_srv_conn, s_cl_ep, s_cl_conn): (
        H3TestServerEndpoint,
        H3QuicConn,
        quinn::Endpoint,
        quinn::Connection,
    ) = make_quic_pair(16).await;
    {
        let (ss, mut cr): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let mut resp: Response = Response::default();
        resp.set_body(vec![b'p'; 64]);
        assert!(matches!(
            Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp, false),
            Some(Poll::Pending)
        ));
        let reader: JoinHandle<Vec<u8>> =
            spawn(async move { cr.read_to_end(65_536).await.unwrap() });
        poll_fn(|pcx: &mut task::Context<'_>| -> Poll<io::Result<()>> {
            Pin::new(&mut tr)
                .poll_write_response(pcx, &mut resp, false)
                .unwrap()
        })
        .await
        .unwrap();
        let got: Vec<u8> = reader.await.unwrap();
        assert!(got.len() > 64);
        tr.state.mark_finished();
    }
    {
        let (ss, mut cr): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\n\r\n"),
            Poll::Ready(Ok(19))
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, &[b'q'; 64]),
            Poll::Ready(Ok(64))
        ));
        let reader: JoinHandle<Vec<u8>> =
            spawn(async move { cr.read_to_end(65_536).await.unwrap() });
        poll_fn(|pcx: &mut task::Context<'_>| -> Poll<io::Result<()>> {
            Pin::new(&mut tr).poll_shutdown(pcx)
        })
        .await
        .unwrap();
        let got: Vec<u8> = reader.await.unwrap();
        assert!(got.len() > 64);
        tr.state.mark_finished();
    }
    s_cl_ep.close(VarInt::from_u32(0), b"done");
    s_srv_ep.close(VarInt::from_u32(0), b"done");
}

#[tokio::test]
async fn h3_fast_inline_data_and_error_branches() {
    let (srv_ep, srv_conn, cl_ep, cl_conn): (
        H3TestServerEndpoint,
        H3QuicConn,
        quinn::Endpoint,
        quinn::Connection,
    ) = make_quic_pair(65_536).await;
    let hdr_cl2: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":path", "/echo"),
        (":authority", "localhost"),
        ("content-length", "2"),
    ]);
    let mut cl_mismatch: Vec<u8> = hdr_cl2.clone();
    cl_mismatch.push(H3_FRAME_DATA as u8);
    cl_mismatch.push(5);
    cl_mismatch.extend_from_slice(b"hello");
    let (mut cs1, _cr1): (quinn::SendStream, quinn::RecvStream) = cl_conn.open_bi().await.unwrap();
    cs1.write_all(&cl_mismatch).await.unwrap();
    cs1.finish().unwrap();
    let (_ss1, mut sr1): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
    let mut rb1: Option<Vec<u8>> = None;
    let mut rp1: usize = 0;
    let mut req1: Request = Request::default();
    let mut tgt1: String = String::new();
    let cfg_default: RequestConfig = RequestConfig::default();
    assert!(
        read_h3_request_headers_fast(
            &srv_conn,
            &mut sr1,
            &mut rb1,
            &mut rp1,
            &cfg_default,
            &mut req1,
            &mut tgt1,
        )
        .await
        .is_err()
    );
    let hdr_no_cl: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":path", "/echo"),
        (":authority", "localhost"),
    ]);
    let mut too_big: Vec<u8> = hdr_no_cl.clone();
    too_big.push(H3_FRAME_DATA as u8);
    too_big.push(5);
    too_big.extend_from_slice(b"hello");
    let (mut cs2, _cr2): (quinn::SendStream, quinn::RecvStream) = cl_conn.open_bi().await.unwrap();
    cs2.write_all(&too_big).await.unwrap();
    cs2.finish().unwrap();
    let (_ss2, mut sr2): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
    let mut rb2: Option<Vec<u8>> = None;
    let mut rp2: usize = 0;
    let mut req2: Request = Request::default();
    let mut tgt2: String = String::new();
    let mut cfg_small: RequestConfig = RequestConfig::default();
    cfg_small.set_max_body_size(3);
    assert!(matches!(
        read_h3_request_headers_fast(
            &srv_conn, &mut sr2, &mut rb2, &mut rp2, &cfg_small, &mut req2, &mut tgt2,
        )
        .await,
        Err(RequestError::ContentLengthTooLarge(_))
    ));
    let mut ok_inline: Vec<u8> = hdr_no_cl;
    ok_inline.push(H3_FRAME_DATA as u8);
    ok_inline.push(5);
    ok_inline.extend_from_slice(b"hello");
    let (mut cs3, _cr3): (quinn::SendStream, quinn::RecvStream) = cl_conn.open_bi().await.unwrap();
    cs3.write_all(&ok_inline).await.unwrap();
    cs3.finish().unwrap();
    let (_ss3, mut sr3): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
    let mut rb3: Option<Vec<u8>> = None;
    let mut rp3: usize = 0;
    let mut req3: Request = Request::default();
    let mut tgt3: String = String::new();
    let ok_meta: Option<H3DecodedRequestMeta> = read_h3_request_headers_fast(
        &srv_conn,
        &mut sr3,
        &mut rb3,
        &mut rp3,
        &cfg_default,
        &mut req3,
        &mut tgt3,
    )
    .await
    .unwrap();
    assert!(ok_meta.is_some());
    assert_eq!(req3.get_body().as_slice(), b"hello");
    assert!(rb3.is_none());
    let mut cfg_low_sec: RequestConfig = RequestConfig::default();
    cfg_low_sec.set_max_body_size(DEFAULT_LOW_SECURITY_MAX_BODY_SIZE);
    let mut ok_cl_exact: Vec<u8> = hdr_cl2;
    ok_cl_exact.push(H3_FRAME_DATA as u8);
    ok_cl_exact.push(2);
    ok_cl_exact.extend_from_slice(b"hi");
    let (mut cs4, _cr4): (quinn::SendStream, quinn::RecvStream) = cl_conn.open_bi().await.unwrap();
    cs4.write_all(&ok_cl_exact).await.unwrap();
    cs4.finish().unwrap();
    let (_ss4, mut sr4): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
    let mut rb4: Option<Vec<u8>> = None;
    let mut rp4: usize = 0;
    let mut req4: Request = Request::default();
    let mut tgt4: String = String::new();
    let ok_meta4: Option<H3DecodedRequestMeta> = read_h3_request_headers_fast(
        &srv_conn,
        &mut sr4,
        &mut rb4,
        &mut rp4,
        &cfg_low_sec,
        &mut req4,
        &mut tgt4,
    )
    .await
    .unwrap();
    assert!(ok_meta4.is_some());
    assert_eq!(req4.get_body().as_slice(), b"hi");
    let mut big_payload: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":path", "/big"),
        (":authority", "localhost"),
    ]);
    big_payload.extend_from_slice(&encode_h3_frame(H3_FRAME_DATA, &vec![b'x'; 4200]));
    let (mut cs5, _cr5): (quinn::SendStream, quinn::RecvStream) = cl_conn.open_bi().await.unwrap();
    cs5.write_all(&big_payload).await.unwrap();
    cs5.finish().unwrap();
    let (_ss5, mut sr5): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
    sleep(Duration::from_millis(20)).await;
    let mut rb5: Option<Vec<u8>> = None;
    let mut rp5: usize = 0;
    let mut req5: Request = Request::default();
    let mut tgt5: String = String::new();
    assert!(
        read_h3_request_headers_fast(
            &srv_conn,
            &mut sr5,
            &mut rb5,
            &mut rp5,
            &cfg_default,
            &mut req5,
            &mut tgt5,
        )
        .await
        .unwrap()
        .is_some()
    );
    assert!(rb5.is_some());
    let (mut cs6, _cr6): (quinn::SendStream, quinn::RecvStream) = cl_conn.open_bi().await.unwrap();
    cs6.write_all(&[H3_FRAME_HEADERS as u8, 2, 0x01, 0x00])
        .await
        .unwrap();
    cs6.finish().unwrap();
    let (_ss6, mut sr6): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
    let mut rb6: Option<Vec<u8>> = None;
    let mut rp6: usize = 0;
    let mut req6: Request = Request::default();
    let mut tgt6: String = String::new();
    assert!(
        read_h3_request_headers_fast(
            &srv_conn,
            &mut sr6,
            &mut rb6,
            &mut rp6,
            &cfg_default,
            &mut req6,
            &mut tgt6,
        )
        .await
        .is_err()
    );
    let hdr_expect: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":path", "/exp"),
        (":authority", "localhost"),
        ("expect", "100-continue"),
    ]);
    let mut expect_tail: Vec<u8> = hdr_expect;
    expect_tail.push(H3_FRAME_DATA as u8);
    expect_tail.push(2);
    expect_tail.extend_from_slice(b"ok");
    let hdr_get: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/t"),
        (":authority", "localhost"),
    ]);
    let mut tail_bad_varint: Vec<u8> = hdr_get.clone();
    tail_bad_varint.push(0xC0);
    let mut tail_grease: Vec<u8> = hdr_get.clone();
    tail_grease.extend_from_slice(&[0x21, 0x00]);
    let mut tail_bad_data_len: Vec<u8> = hdr_get.clone();
    tail_bad_data_len.extend_from_slice(&[H3_FRAME_DATA as u8, 0xC0]);
    let mut tail_two_data: Vec<u8> = hdr_get.clone();
    tail_two_data.extend_from_slice(&[H3_FRAME_DATA as u8, 1, b'a', H3_FRAME_DATA as u8, 1, b'b']);
    let mut grease_then_hdr: Vec<u8> = vec![0x21, 0x00];
    grease_then_hdr.extend_from_slice(&hdr_get);
    let tail_cases: [Vec<u8>; 6] = [
        expect_tail,
        tail_bad_varint,
        tail_grease,
        tail_bad_data_len,
        tail_two_data,
        grease_then_hdr,
    ];
    for case_bytes in tail_cases {
        let (mut cs, _cr): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        cs.write_all(&case_bytes).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (H3QuicSendStream, H3QuicRecvStream) =
            srv_conn.accept_bi().await.unwrap();
        let mut rb: Option<Vec<u8>> = None;
        let mut rp: usize = 0;
        let mut req: Request = Request::default();
        let mut tgt: String = String::new();
        assert!(
            read_h3_request_headers_fast(
                &srv_conn,
                &mut sr,
                &mut rb,
                &mut rp,
                &cfg_default,
                &mut req,
                &mut tgt,
            )
            .await
            .unwrap()
            .is_some()
        );
    }
    let mut no_fin_tail: Vec<u8> = hdr_get.clone();
    no_fin_tail.extend_from_slice(&[H3_FRAME_DATA as u8, 2, b'h', b'i']);
    let (mut cs_nf, _cr_nf): (quinn::SendStream, quinn::RecvStream) =
        cl_conn.open_bi().await.unwrap();
    cs_nf.write_all(&no_fin_tail).await.unwrap();
    let (_ss_nf, mut sr_nf): (H3QuicSendStream, H3QuicRecvStream) =
        srv_conn.accept_bi().await.unwrap();
    sleep(Duration::from_millis(20)).await;
    let mut rb_nf: Option<Vec<u8>> = None;
    let mut rp_nf: usize = 0;
    let mut req_nf: Request = Request::default();
    let mut tgt_nf: String = String::new();
    assert!(
        read_h3_request_headers_fast(
            &srv_conn,
            &mut sr_nf,
            &mut rb_nf,
            &mut rp_nf,
            &cfg_default,
            &mut req_nf,
            &mut tgt_nf,
        )
        .await
        .unwrap()
        .is_some()
    );
    assert!(rb_nf.is_some());
    cs_nf.finish().unwrap();
    let mut server: Server = Server::default();
    server.route::<FastH3Route>("/t");
    server.route::<FastH3Route>("/cl5");
    let env: ConnectionEnv = build_h3_env(server, cfg_default);
    let peers: StreamPeers = h3_test_peers();
    let (mut cs_t1, mut cr_t1): (quinn::SendStream, quinn::RecvStream) =
        cl_conn.open_bi().await.unwrap();
    cs_t1.write_all(&hdr_get).await.unwrap();
    let (ss_t1, sr_t1): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
    let env1: Arc<ConnectionShared> = env.shared.clone();
    let srv_conn1: H3QuicConn = srv_conn.clone();
    let h1: JoinHandle<()> = spawn(async move {
        h3_request_task(&env1, peers, &srv_conn1, ss_t1, sr_t1).await;
    });
    sleep(Duration::from_millis(25)).await;
    cs_t1.finish().unwrap();
    h1.await.unwrap();
    let resp1: Vec<u8> = cr_t1.read_to_end(65_536).await.unwrap();
    assert!(!resp1.is_empty());
    let hdr_cl5: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":path", "/cl5"),
        (":authority", "localhost"),
        ("content-length", "5"),
    ]);
    let (mut cs_t2, mut cr_t2): (quinn::SendStream, quinn::RecvStream) =
        cl_conn.open_bi().await.unwrap();
    cs_t2.write_all(&hdr_cl5).await.unwrap();
    let (ss_t2, sr_t2): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
    let env2: Arc<ConnectionShared> = env.shared.clone();
    let srv_conn2: H3QuicConn = srv_conn.clone();
    let h2: JoinHandle<()> = spawn(async move {
        h3_request_task(&env2, peers, &srv_conn2, ss_t2, sr_t2).await;
    });
    sleep(Duration::from_millis(25)).await;
    cs_t2
        .write_all(&[H3_FRAME_DATA as u8, 5, b'h', b'e', b'l', b'l', b'o'])
        .await
        .unwrap();
    cs_t2.finish().unwrap();
    h2.await.unwrap();
    let resp2: Vec<u8> = cr_t2.read_to_end(65_536).await.unwrap();
    assert!(!resp2.is_empty());
    let (mut cs_t3, _cr_t3): (quinn::SendStream, quinn::RecvStream) =
        cl_conn.open_bi().await.unwrap();
    cs_t3.write_all(&hdr_get).await.unwrap();
    let (ss_t3, sr_t3): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
    let env3: Arc<ConnectionShared> = env.shared.clone();
    let srv_conn3: H3QuicConn = srv_conn.clone();
    let h3: JoinHandle<()> = spawn(async move {
        h3_request_task(&env3, peers, &srv_conn3, ss_t3, sr_t3).await;
    });
    sleep(Duration::from_millis(25)).await;
    let _: Result<(), ClosedStream> = cs_t3.reset(VarInt::from_u32(1));
    h3.await.unwrap();
    let hdr_cl0: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":path", "/cl5"),
        (":authority", "localhost"),
        ("content-length", "0"),
    ]);
    let (mut cs_t4, mut cr_t4): (quinn::SendStream, quinn::RecvStream) =
        cl_conn.open_bi().await.unwrap();
    cs_t4.write_all(&hdr_cl0).await.unwrap();
    let (ss_t4, sr_t4): (H3QuicSendStream, H3QuicRecvStream) = srv_conn.accept_bi().await.unwrap();
    let env4: Arc<ConnectionShared> = env.shared.clone();
    let srv_conn4: H3QuicConn = srv_conn.clone();
    let h4: JoinHandle<()> = spawn(async move {
        h3_request_task(&env4, peers, &srv_conn4, ss_t4, sr_t4).await;
    });
    sleep(Duration::from_millis(25)).await;
    cs_t4.finish().unwrap();
    h4.await.unwrap();
    let resp4: Vec<u8> = cr_t4.read_to_end(65_536).await.unwrap();
    assert!(!resp4.is_empty());
    let (mut cs_pend, _cr_pend): (quinn::SendStream, quinn::RecvStream) =
        cl_conn.open_bi().await.unwrap();
    cs_pend.write_all(&[0u8]).await.unwrap();
    let (_ss_pend, mut sr_pend): (H3QuicSendStream, H3QuicRecvStream) =
        srv_conn.accept_bi().await.unwrap();
    let mut dummy_byte: [u8; 1] = [0u8; 1];
    sr_pend.read_exact(&mut dummy_byte).await.unwrap();
    let srv_conn_pend: H3QuicConn = srv_conn.clone();
    let cfg_pend: RequestConfig = cfg_default;
    let h_pend: JoinHandle<Option<H3DecodedRequestMeta>> = spawn(async move {
        let mut rb: Option<Vec<u8>> = None;
        let mut rp: usize = 0;
        let mut req: Request = Request::default();
        let mut tgt: String = String::new();
        read_h3_request_headers_fast(
            &srv_conn_pend,
            &mut sr_pend,
            &mut rb,
            &mut rp,
            &cfg_pend,
            &mut req,
            &mut tgt,
        )
        .await
        .unwrap()
    });
    sleep(Duration::from_millis(25)).await;
    cs_pend.write_all(&hdr_get).await.unwrap();
    cs_pend.finish().unwrap();
    assert!(h_pend.await.unwrap().is_some());
    let (mut cs_split, _cr_split): (quinn::SendStream, quinn::RecvStream) =
        cl_conn.open_bi().await.unwrap();
    cs_split.write_all(&hdr_get[..4]).await.unwrap();
    let (_ss_split, mut sr_split): (H3QuicSendStream, H3QuicRecvStream) =
        srv_conn.accept_bi().await.unwrap();
    let srv_conn_split: H3QuicConn = srv_conn.clone();
    let cfg_split: RequestConfig = cfg_default;
    let h_split: JoinHandle<Option<H3DecodedRequestMeta>> = spawn(async move {
        let mut rb: Option<Vec<u8>> = None;
        let mut rp: usize = 0;
        let mut req: Request = Request::default();
        let mut tgt: String = String::new();
        read_h3_request_headers_fast(
            &srv_conn_split,
            &mut sr_split,
            &mut rb,
            &mut rp,
            &cfg_split,
            &mut req,
            &mut tgt,
        )
        .await
        .unwrap()
    });
    sleep(Duration::from_millis(25)).await;
    cs_split.write_all(&hdr_get[4..]).await.unwrap();
    cs_split.finish().unwrap();
    assert!(h_split.await.unwrap().is_some());
    let mut digits_buf: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
    assert_eq!(format_usize_digits(0, &mut digits_buf), b"0");
    assert_eq!(format_usize_digits(9, &mut digits_buf), b"9");
    assert_eq!(format_usize_digits(42, &mut digits_buf), b"42");
    assert_eq!(format_usize_digits(12_345, &mut digits_buf), b"12345");
    assert_eq!(find_head_end(b"0123456789abcdef0123456789abcdef"), None);
    cl_ep.close(VarInt::from_u32(0), b"done");
    srv_ep.close(VarInt::from_u32(0), b"done");
}

#[tokio::test]
async fn h3_serve_connection_over_16_concurrent_streams() {
    let (srv_ep, srv_conn, cl_ep, cl_conn): (
        H3TestServerEndpoint,
        H3QuicConn,
        quinn::Endpoint,
        quinn::Connection,
    ) = make_quic_pair(65_536).await;
    let mut server: Server = Server::default();
    server.route::<FastH3Route>("/multi");
    let env: ConnectionEnv = build_h3_env(server, RequestConfig::default());
    let peers: StreamPeers = h3_test_peers();
    let srv_conn_task: H3QuicConn = srv_conn.clone();
    let driver: JoinHandle<()> = spawn(async move {
        serve_h3_connection(env, peers, srv_conn_task).await;
    });
    let hdr_multi: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/multi"),
        (":authority", "localhost"),
    ]);
    let mut senders: Vec<quinn::SendStream> = Vec::with_capacity(20);
    let mut receivers: Vec<quinn::RecvStream> = Vec::with_capacity(20);
    for _ in 0..20usize {
        let (mut send, recv): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        send.write_all(&hdr_multi).await.unwrap();
        senders.push(send);
        receivers.push(recv);
    }
    sleep(Duration::from_millis(40)).await;
    for mut send in senders {
        send.finish().unwrap();
    }
    for mut recv in receivers {
        let wire: Vec<u8> = recv.read_to_end(65_536).await.unwrap();
        assert!(!wire.is_empty());
    }
    cl_conn.close(VarInt::from_u32(0), b"done");
    driver.await.unwrap();
    cl_ep.close(VarInt::from_u32(0), b"done");
    srv_ep.close(VarInt::from_u32(0), b"done");
}

#[tokio::test]
async fn h3_delayed_single_packet_get_exercises_slow_fast_header_path() {
    let (srv_ep, srv_conn, cl_ep, cl_conn): (
        H3TestServerEndpoint,
        H3QuicConn,
        quinn::Endpoint,
        quinn::Connection,
    ) = make_quic_pair(65_536).await;
    let mut server: Server = Server::default();
    server.route::<FastH3Route>("/delayed");
    let env: ConnectionEnv = build_h3_env(server, RequestConfig::default());
    let peers: StreamPeers = h3_test_peers();
    let srv_conn_task: H3QuicConn = srv_conn.clone();
    let driver: JoinHandle<()> = spawn(async move {
        serve_h3_connection(env, peers, srv_conn_task).await;
    });
    let hdr_delayed: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/delayed"),
        (":authority", "localhost"),
    ]);
    let (mut send, mut recv): (quinn::SendStream, quinn::RecvStream) =
        cl_conn.open_bi().await.unwrap();
    let (ss_delayed, sr_delayed): (quinn::SendStream, quinn::RecvStream) = {
        let mut s_probe: quinn::SendStream = send;
        s_probe.write_all(&[]).await.unwrap();
        send = s_probe;
        sleep(Duration::from_millis(25)).await;
        send.write_all(&hdr_delayed).await.unwrap();
        send.finish().unwrap();
        let wire: Vec<u8> = recv.read_to_end(65_536).await.unwrap();
        assert!(!wire.is_empty());
        let (mut send2, mut recv2): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        let _: () = sleep(Duration::from_millis(25)).await;
        send2.write_all(&hdr_delayed).await.unwrap();
        send2.finish().unwrap();
        let wire2: Vec<u8> = recv2.read_to_end(65_536).await.unwrap();
        assert!(!wire2.is_empty());
        let (s_raw, r_raw): (quinn::SendStream, quinn::RecvStream) =
            cl_conn.open_bi().await.unwrap();
        (s_raw, r_raw)
    };
    drop(ss_delayed);
    drop(sr_delayed);
    cl_conn.close(VarInt::from_u32(0), b"done");
    driver.await.unwrap();
    cl_ep.close(VarInt::from_u32(0), b"done");
    srv_ep.close(VarInt::from_u32(0), b"done");
}

#[tokio::test]
async fn h3_vectored_write_chunks_avoids_copying_medium_body_into_pending_wire() {
    let waker: &'static Waker = Waker::noop();
    let mut cx: task::Context<'_> = task::Context::from_waker(waker);
    let peers: StreamPeers = h3_test_peers();
    async fn open_pair(
        cl: &quinn::Connection,
        srv: &H3QuicConn,
    ) -> (H3QuicSendStream, quinn::RecvStream) {
        let (mut cs, cr): (quinn::SendStream, quinn::RecvStream) = cl.open_bi().await.unwrap();
        cs.write_all(&[0u8]).await.unwrap();
        let (ss, _sr): (H3QuicSendStream, H3QuicRecvStream) = srv.accept_bi().await.unwrap();
        (ss, cr)
    }
    let (srv_ep, srv_conn, cl_ep, cl_conn): (
        H3TestServerEndpoint,
        H3QuicConn,
        quinn::Endpoint,
        quinn::Connection,
    ) = make_quic_pair(65_536).await;
    {
        let (ss, mut cr): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::with_capacity(H3_READ_CHUNK_SIZE),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let payload: Vec<u8> = vec![b'V'; H3_VECTORED_BODY_THRESHOLD + 2048];
        let mut resp: Response = Response::default();
        resp.set_body(payload.clone());
        assert!(matches!(
            Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp, false),
            Some(Poll::Ready(Ok(())))
        ));
        assert!(tr.state.pending_wire.capacity() <= H3_READ_CHUNK_SIZE);
        let wire: Vec<u8> = cr.read_to_end(65_536).await.unwrap();
        assert!(wire.ends_with(&payload));
    }
    {
        let (ss, mut cr): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::with_capacity(H3_READ_CHUNK_SIZE),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let body: Vec<u8> = vec![b'W'; H3_VECTORED_BODY_THRESHOLD + 128];
        let mut raw: Vec<u8> =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        raw.extend_from_slice(&body);
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, &raw),
            Poll::Ready(Ok(n)) if n == raw.len()
        ));
        assert!(tr.state.pending_wire.capacity() <= H3_READ_CHUNK_SIZE);
        let wire: Vec<u8> = cr.read_to_end(65_536).await.unwrap();
        assert!(wire.ends_with(&body));
    }
    {
        let (ss, mut cr): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&cl_conn, &srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::with_capacity(H3_READ_CHUNK_SIZE),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let body: Vec<u8> = vec![b'B'; H3_VECTORED_BODY_THRESHOLD + 64];
        let head: String = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, head.as_bytes()),
            Poll::Ready(Ok(n)) if n == head.len()
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, &body),
            Poll::Ready(Ok(n)) if n == body.len()
        ));
        assert!(tr.state.pending_wire.capacity() <= H3_READ_CHUNK_SIZE);
        let wire: Vec<u8> = cr.read_to_end(65_536).await.unwrap();
        assert!(wire.ends_with(&body));
    }
    cl_ep.close(VarInt::from_u32(0), b"done");
    srv_ep.close(VarInt::from_u32(0), b"done");
    let (z_srv_ep, z_srv_conn, z_cl_ep, z_cl_conn): (
        H3TestServerEndpoint,
        H3QuicConn,
        quinn::Endpoint,
        quinn::Connection,
    ) = make_quic_pair(0).await;
    {
        let (ss, mut cr): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&z_cl_conn, &z_srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::with_capacity(H3_READ_CHUNK_SIZE),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let mut resp: Response = Response::default();
        resp.set_body(vec![b'P'; H3_SINGLE_CHUNK_COALESCE_MAX + 64]);
        assert!(matches!(
            Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp, false),
            Some(Poll::Pending)
        ));
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, b"more"),
            Poll::Pending
        ));
        let _: Result<(), ClosedStream> = cr.stop(VarInt::from_u32(1));
        sleep(Duration::from_millis(15)).await;
        assert!(matches!(
            Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp, false),
            Some(Poll::Ready(Err(_)))
        ));
    }
    {
        let mut st: H3DirectState = H3DirectState {
            send_stream: None,
            pending_wire: Vec::new(),
            pending_wire_offset: 0,
            pending_head: Vec::new(),
            head_sent: true,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            direct_complete: false,
            pending_chunks: [Bytes::from_static(b"a"), Bytes::from_static(b"b")],
            pending_chunks_start: 0,
            wire_slab: BytesMut::new(),
        };
        assert!(matches!(
            st.poll_drain_pending_chunks(&mut cx),
            Poll::Ready(Err(_))
        ));
    }
    z_cl_ep.close(VarInt::from_u32(0), b"done");
    z_srv_ep.close(VarInt::from_u32(0), b"done");
    let (s_srv_ep, s_srv_conn, s_cl_ep, s_cl_conn): (
        H3TestServerEndpoint,
        H3QuicConn,
        quinn::Endpoint,
        quinn::Connection,
    ) = make_quic_pair(32).await;
    {
        let (ss, mut cr): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let mut tr: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss),
                pending_wire: Vec::with_capacity(H3_READ_CHUNK_SIZE),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let payload: Vec<u8> = vec![b'Q'; H3_VECTORED_BODY_THRESHOLD + 512];
        let mut resp: Response = Response::default();
        resp.set_body(payload.clone());
        assert!(matches!(
            Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp, false),
            Some(Poll::Pending)
        ));
        let reader: JoinHandle<Vec<u8>> =
            spawn(async move { cr.read_to_end(65_536).await.unwrap() });
        poll_fn(|pcx: &mut task::Context<'_>| -> Poll<io::Result<()>> {
            Pin::new(&mut tr)
                .poll_write_response(pcx, &mut resp, false)
                .unwrap()
        })
        .await
        .unwrap();
        let got: Vec<u8> = reader.await.unwrap();
        assert!(got.ends_with(&payload));
    }
    {
        let (ss_empty, mut cr_empty): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let mut tr_empty: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_empty),
                pending_wire: Vec::with_capacity(H3_READ_CHUNK_SIZE),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let mut resp_empty: Response = Response::default();
        assert!(matches!(
            Pin::new(&mut tr_empty).poll_write_response(&mut cx, &mut resp_empty, false),
            Some(Poll::Ready(Ok(())))
        ));
        let got_empty: Vec<u8> = cr_empty.read_to_end(1024).await.unwrap();
        assert!(!got_empty.is_empty());
    }
    {
        let (ss_head, mut cr_head): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let mut tr_head: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_head),
                pending_wire: Vec::with_capacity(H3_READ_CHUNK_SIZE),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: true,
                is_head: true,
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
        );
        let mut resp_head: Response = Response::default();
        resp_head.set_body(b"abc");
        assert!(matches!(
            Pin::new(&mut tr_head).poll_write_response(&mut cx, &mut resp_head, false),
            Some(Poll::Ready(Ok(())))
        ));
        let got_head: Vec<u8> = cr_head.read_to_end(1024).await.unwrap();
        assert!(!got_head.ends_with(b"abc"));
    }
    {
        let (ss_bp, mut cr_bp): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let mut tr_bp: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_bp),
                pending_wire: Vec::with_capacity(H3_READ_CHUNK_SIZE),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let bp_payload: Vec<u8> = vec![b'B'; 128];
        let mut resp_bp: Response = Response::default();
        resp_bp.set_body(bp_payload.clone());
        assert!(matches!(
            Pin::new(&mut tr_bp).poll_write_response(&mut cx, &mut resp_bp, false),
            Some(Poll::Pending)
        ));
        let reader_bp: JoinHandle<Vec<u8>> =
            spawn(async move { cr_bp.read_to_end(1024).await.unwrap() });
        poll_fn(|pcx: &mut task::Context<'_>| -> Poll<io::Result<()>> {
            Pin::new(&mut tr_bp)
                .poll_write_response(pcx, &mut resp_bp, false)
                .unwrap()
        })
        .await
        .unwrap();
        assert!(reader_bp.await.unwrap().ends_with(&bp_payload));
    }
    {
        let mut tr_err: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: None,
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let mut resp_err: Response = Response::default();
        resp_err.set_body(b"err");
        assert!(matches!(
            Pin::new(&mut tr_err).poll_write_response(&mut cx, &mut resp_err, false),
            Some(Poll::Ready(Err(_)))
        ));
    }
    {
        let (ss_multi, mut cr_multi): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let big_wire: Vec<u8> = vec![b'M'; H3_SLAB_MAX_WRITE + 64];
        let mut st_multi: H3DirectState = H3DirectState {
            send_stream: Some(ss_multi),
            pending_wire: big_wire.clone(),
            pending_wire_offset: 0,
            pending_head: Vec::new(),
            head_sent: true,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            direct_complete: false,
            pending_chunks: [Bytes::new(), Bytes::new()],
            pending_chunks_start: H3_PENDING_CHUNKS_EMPTY,
            wire_slab: BytesMut::new(),
        };
        let reader_multi: JoinHandle<Vec<u8>> =
            spawn(async move { cr_multi.read_to_end(16_384).await.unwrap() });
        poll_fn(|pcx: &mut task::Context<'_>| -> Poll<io::Result<()>> {
            st_multi.poll_drain_pending_wire(pcx)
        })
        .await
        .unwrap();
        st_multi.mark_finished();
        assert_eq!(reader_multi.await.unwrap(), big_wire);
    }
    {
        let (ss_large, mut cr_large): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let mut tr_large: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_large),
                pending_wire: Vec::with_capacity(H3_READ_CHUNK_SIZE),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let large_body: Vec<u8> = vec![b'L'; H3_VECTORED_BODY_THRESHOLD];
        let mut resp_large: Response = Response::default();
        resp_large.set_body(large_body.clone());
        let reader_large: JoinHandle<Vec<u8>> =
            spawn(async move { cr_large.read_to_end(8_192).await.unwrap() });
        poll_fn(|pcx: &mut task::Context<'_>| -> Poll<io::Result<()>> {
            Pin::new(&mut tr_large)
                .poll_write_response(pcx, &mut resp_large, false)
                .unwrap()
        })
        .await
        .unwrap();
        assert!(reader_large.await.unwrap().ends_with(&large_body));
    }
    {
        let (ss_204, mut cr_204): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let mut tr_204: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_204),
                pending_wire: Vec::with_capacity(H3_READ_CHUNK_SIZE),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let mut resp_204: Response = Response::default();
        resp_204.set_status_code(204);
        resp_204.set_body(b"ignored");
        let reader_204: JoinHandle<Vec<u8>> =
            spawn(async move { cr_204.read_to_end(1024).await.unwrap() });
        poll_fn(|pcx: &mut task::Context<'_>| -> Poll<io::Result<()>> {
            Pin::new(&mut tr_204)
                .poll_write_response(pcx, &mut resp_204, false)
                .unwrap()
        })
        .await
        .unwrap();
        assert!(!reader_204.await.unwrap().ends_with(b"ignored"));
    }
    {
        let (ss_hdr_only, mut cr_hdr_only): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let mut tr_hdr_only: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_hdr_only),
                pending_wire: Vec::with_capacity(H3_READ_CHUNK_SIZE),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let mut resp_hdr_only: Response = Response::default();
        let reader_hdr_only: JoinHandle<Vec<u8>> =
            spawn(async move { cr_hdr_only.read_to_end(1024).await.unwrap() });
        poll_fn(|pcx: &mut task::Context<'_>| -> Poll<io::Result<()>> {
            Pin::new(&mut tr_hdr_only)
                .poll_write_response(pcx, &mut resp_hdr_only, true)
                .unwrap()
        })
        .await
        .unwrap();
        assert!(tr_hdr_only.state.get_head_sent());
        tr_hdr_only.state.mark_finished();
        assert!(!reader_hdr_only.await.unwrap().is_empty());
    }
    {
        let waker: &'static Waker = Waker::noop();
        let mut cx: task::Context<'_> = task::Context::from_waker(waker);
        let (ss_zero, mut cr_zero): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let mut tr_zero: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_zero),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
                announced_len: None,
                body_len: 0,
                finished: false,
                failed: false,
                direct_inflight: false,
                direct_complete: false,
                pending_chunks: [Bytes::new(), Bytes::new()],
                pending_chunks_start: H3_PENDING_CHUNKS_EMPTY,
                wire_slab: BytesMut::with_capacity(H3_WIRE_SLAB_CAPACITY),
            },
        );
        let wire_zero: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length:0\r\nconnection:keep-alive\r\ncontent-type:text/html; charset=utf-8\r\n\r\n";
        let reader_zero: JoinHandle<Vec<u8>> =
            spawn(async move { cr_zero.read_to_end(1024).await.unwrap() });
        assert!(matches!(
            Pin::new(&mut tr_zero).poll_write(&mut cx, wire_zero),
            Poll::Ready(Ok(n)) if n == wire_zero.len()
        ));
        assert!(!reader_zero.await.unwrap().is_empty());
    }
    {
        let waker: &'static Waker = Waker::noop();
        let mut cx: task::Context<'_> = task::Context::from_waker(waker);
        let (ss_head, mut cr_head): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let mut tr_head: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_head),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: true,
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
        );
        let wire_head: &[u8] = b"HTTP/3 200 OK\r\ncontent-length:5\r\nconnection:keep-alive\r\ncontent-type:text/html; charset=utf-8\r\n\r\nhello";
        let reader_head: JoinHandle<Vec<u8>> =
            spawn(async move { cr_head.read_to_end(1024).await.unwrap() });
        assert!(matches!(
            Pin::new(&mut tr_head).poll_write(&mut cx, wire_head),
            Poll::Ready(Ok(n)) if n == wire_head.len()
        ));
        assert!(!reader_head.await.unwrap().is_empty());
    }
    {
        let waker: &'static Waker = Waker::noop();
        let mut cx: task::Context<'_> = task::Context::from_waker(waker);
        let (ss_part, mut cr_part): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let mut tr_part: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_part),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        assert!(
            tr_part
                .state
                .try_poll_emit_fast_200_wire_slab(
                    &mut cx,
                    b"HTTP/3 200 OK\r\ncontent-length:99999999999999999999\r\nconnection:keep-alive\r\ncontent-type:text/html; charset=utf-8\r\n\r\n"
                )
                .is_none()
        );
        assert!(
            tr_part
                .state
                .try_poll_emit_fast_200_wire_slab(
                    &mut cx,
                    b"HTTP/3 200 OK\r\ncontent-length:\r\nconnection:keep-alive\r\ncontent-type:text/html; charset=utf-8\r\n\r\n"
                )
                .is_none()
        );
        assert!(
            tr_part
                .state
                .try_poll_emit_fast_200_wire_slab(
                    &mut cx,
                    b"HTTP/3 200 OK\r\ncontent-length:1\r\nx-other:1\r\n\r\na"
                )
                .is_none()
        );
        assert!(
            tr_part
                .state
                .try_poll_emit_fast_200_wire_slab(
                    &mut cx,
                    b"HTTP/3 200 OK\r\ncontent-length:1\r\nconnection:keep-alive\r\ncontent-type:text/html; charset=utf-8\r\n\r\nab"
                )
                .is_none()
        );
        let wire_part: &[u8] = b"HTTP/3 200 OK\r\ncontent-length:5\r\nconnection:keep-alive\r\ncontent-type:text/html; charset=utf-8\r\n\r\nhi";
        let reader_part: JoinHandle<Vec<u8>> =
            spawn(async move { cr_part.read_to_end(1024).await.unwrap() });
        assert!(matches!(
            Pin::new(&mut tr_part).poll_write(&mut cx, wire_part),
            Poll::Ready(Ok(n)) if n == wire_part.len()
        ));
        assert!(!tr_part.state.get_finished());
        assert!(matches!(
            Pin::new(&mut tr_part).poll_write(&mut cx, b"123"),
            Poll::Ready(Ok(3))
        ));
        assert!(reader_part.await.unwrap().ends_with(b"123"));
        let (ss_head_only, mut cr_head_only): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let mut tr_head_only: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_head_only),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: true,
                announced_len: None,
                body_len: 0,
                finished: false,
                failed: false,
                direct_inflight: false,
                direct_complete: false,
                pending_chunks: [Bytes::new(), Bytes::new()],
                pending_chunks_start: H3_PENDING_CHUNKS_EMPTY,
                wire_slab: BytesMut::with_capacity(H3_WIRE_SLAB_CAPACITY),
            },
        );
        let wire_head_only: &[u8] = b"HTTP/3 200 OK\r\ncontent-length:5\r\nconnection:keep-alive\r\ncontent-type:text/html; charset=utf-8\r\n\r\n";
        let reader_head_only: JoinHandle<Vec<u8>> =
            spawn(async move { cr_head_only.read_to_end(1024).await.unwrap() });
        assert!(matches!(
            Pin::new(&mut tr_head_only).poll_write(&mut cx, wire_head_only),
            Poll::Ready(Ok(n)) if n == wire_head_only.len()
        ));
        assert!(tr_head_only.state.get_finished());
        assert!(!reader_head_only.await.unwrap().is_empty());
    }
    {
        let waker: &'static Waker = Waker::noop();
        let mut cx: task::Context<'_> = task::Context::from_waker(waker);
        let (ss_20d, mut cr_20d): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let mut tr_20d: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_20d),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let wire_20d: &[u8] = b"HTTP/3 200 OK\r\ncontent-length:00000000000000000000\r\nconnection:keep-alive\r\ncontent-type:text/html; charset=utf-8\r\n\r\n";
        let reader_20d: JoinHandle<Vec<u8>> =
            spawn(async move { cr_20d.read_to_end(1024).await.unwrap() });
        assert!(matches!(
            Pin::new(&mut tr_20d).poll_write(&mut cx, wire_20d),
            Poll::Ready(Ok(n)) if n == wire_20d.len()
        ));
        assert!(!reader_20d.await.unwrap().is_empty());
    }
    {
        let (ss_bigw, mut cr_bigw): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&s_cl_conn, &s_srv_conn).await;
        let mut tr_bigw: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_bigw),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let mut big_fast_wire: Vec<u8> = format!(
            "HTTP/3 200 OK\r\ncontent-length:{}\r\nconnection:keep-alive\r\ncontent-type:text/html; charset=utf-8\r\n\r\n",
            H3_SINGLE_CHUNK_COALESCE_MAX + 64
        )
        .into_bytes();
        big_fast_wire.extend_from_slice(&vec![b'B'; H3_SINGLE_CHUNK_COALESCE_MAX + 64]);
        let reader_bigw: JoinHandle<Vec<u8>> =
            spawn(async move { cr_bigw.read_to_end(32_768).await.unwrap() });
        poll_fn(|pcx: &mut task::Context<'_>| -> Poll<io::Result<usize>> {
            Pin::new(&mut tr_bigw).poll_write(pcx, &big_fast_wire)
        })
        .await
        .unwrap();
        poll_fn(|pcx: &mut task::Context<'_>| -> Poll<io::Result<()>> {
            Pin::new(&mut tr_bigw).poll_shutdown(pcx)
        })
        .await
        .unwrap();
        assert!(reader_bigw.await.unwrap().len() >= H3_SINGLE_CHUNK_COALESCE_MAX + 64);
    }
    {
        let waker: &'static Waker = Waker::noop();
        let mut cx: task::Context<'_> = task::Context::from_waker(waker);
        let mut tr_err: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: None,
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let wire_ok: &[u8] = b"HTTP/3 200 OK\r\ncontent-length:2\r\nconnection:keep-alive\r\ncontent-type:text/html; charset=utf-8\r\n\r\nhi";
        assert!(matches!(
            Pin::new(&mut tr_err).poll_write(&mut cx, wire_ok),
            Poll::Ready(Err(_))
        ));
    }
    {
        let waker: &'static Waker = Waker::noop();
        let mut cx: task::Context<'_> = task::Context::from_waker(waker);
        let (p_srv_ep, p_srv_conn, p_cl_ep, p_cl_conn): (
            H3TestServerEndpoint,
            H3QuicConn,
            quinn::Endpoint,
            quinn::Connection,
        ) = make_quic_pair(16).await;
        let (ss_pend, _cr_pend): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&p_cl_conn, &p_srv_conn).await;
        let mut tr_pend: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_pend),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let mut wire_pend: Vec<u8> = b"HTTP/3 200 OK\r\ncontent-length:64\r\nconnection:keep-alive\r\ncontent-type:text/html; charset=utf-8\r\n\r\n".to_vec();
        wire_pend.extend_from_slice(&[b'p'; 64]);
        assert!(matches!(
            Pin::new(&mut tr_pend).poll_write(&mut cx, &wire_pend),
            Poll::Ready(Ok(n)) if n == wire_pend.len()
        ));
        p_cl_ep.close(VarInt::from_u32(0), b"done");
        p_srv_ep.close(VarInt::from_u32(0), b"done");
    }
    {
        let waker: &'static Waker = Waker::noop();
        let mut cx: task::Context<'_> = task::Context::from_waker(waker);
        let (f_srv_ep, f_srv_conn, f_cl_ep, f_cl_conn): (
            H3TestServerEndpoint,
            H3QuicConn,
            quinn::Endpoint,
            quinn::Connection,
        ) = make_quic_pair(65_536).await;
        for (ct_opt, body_bytes) in [
            (None, &b""[..]),
            (Some("text/html; charset=utf-8"), &b""[..]),
            (Some("text/plain"), &b""[..]),
            (Some("text/plain;charset=utf-8"), &b""[..]),
            (Some("application/json"), &b""[..]),
            (Some("text/plain"), &b"ok"[..]),
            (Some("text/plain;charset=utf-8"), &b"ok"[..]),
            (Some("application/json"), &b"{}"[..]),
            (Some("application/octet-stream"), &b"x"[..]),
        ] {
            let (ss_f, _cr_f): (H3QuicSendStream, quinn::RecvStream) =
                open_pair(&f_cl_conn, &f_srv_conn).await;
            let mut tr_f: H3DirectTransport = H3DirectTransport::new(
                peers,
                H3DirectState {
                    send_stream: Some(ss_f),
                    pending_wire: Vec::new(),
                    pending_wire_offset: 0,
                    pending_head: Vec::new(),
                    head_sent: false,
                    suppress_body: false,
                    is_head: false,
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
            );
            let mut resp_f: Response = Response::default();
            resp_f.set_status_code(HttpStatus::Ok.code());
            if let Some(ct) = ct_opt {
                resp_f.set_header(CONTENT_TYPE, ct);
            }
            resp_f.set_body(body_bytes);
            assert!(matches!(
                Pin::new(&mut tr_f).poll_write_response(&mut cx, &mut resp_f, false),
                Some(Poll::Ready(Ok(())))
            ));
        }
        let (ss_multi, _cr_multi): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&f_cl_conn, &f_srv_conn).await;
        let mut tr_multi: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_multi),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let mut resp_multi_ct: Response = Response::default();
        resp_multi_ct.set_status_code(HttpStatus::Ok.code());
        resp_multi_ct.get_mut_headers().insert(
            CONTENT_TYPE.to_owned(),
            VecDeque::from(vec!["text/plain".to_owned(), "application/json".to_owned()]),
        );
        assert!(matches!(
            Pin::new(&mut tr_multi).poll_write_response(&mut cx, &mut resp_multi_ct, false),
            Some(Poll::Ready(Ok(())))
        ));
        let (ss_other, _cr_other): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&f_cl_conn, &f_srv_conn).await;
        let mut tr_other: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_other),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let mut resp_other: Response = Response::default();
        resp_other.set_status_code(HttpStatus::Ok.code());
        resp_other.set_header("x-len-twelve", "v");
        assert!(matches!(
            Pin::new(&mut tr_other).poll_write_response(&mut cx, &mut resp_other, false),
            Some(Poll::Ready(Ok(())))
        ));
        let (ss_two, _cr_two): (H3QuicSendStream, quinn::RecvStream) =
            open_pair(&f_cl_conn, &f_srv_conn).await;
        let mut tr_two: H3DirectTransport = H3DirectTransport::new(
            peers,
            H3DirectState {
                send_stream: Some(ss_two),
                pending_wire: Vec::new(),
                pending_wire_offset: 0,
                pending_head: Vec::new(),
                head_sent: false,
                suppress_body: false,
                is_head: false,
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
        );
        let mut resp_two: Response = Response::default();
        resp_two.set_status_code(HttpStatus::Ok.code());
        resp_two.set_header("x-a", "1");
        resp_two.set_header("x-b", "2");
        assert!(matches!(
            Pin::new(&mut tr_two).poll_write_response(&mut cx, &mut resp_two, false),
            Some(Poll::Ready(Ok(())))
        ));
        f_cl_ep.close(VarInt::from_u32(0), b"done");
        f_srv_ep.close(VarInt::from_u32(0), b"done");
    }
    s_cl_ep.close(VarInt::from_u32(0), b"done");
    s_srv_ep.close(VarInt::from_u32(0), b"done");
}

#[tokio::test]
async fn h3_stream_reinit_standby_slab_and_uni_done_coverage() {
    let peers: StreamPeers = h3_test_peers();
    let (s_ep_a, s_conn_a, c_ep_a, c_conn_a): (
        H3TestServerEndpoint,
        H3QuicConn,
        quinn::Endpoint,
        quinn::Connection,
    ) = make_quic_pair(65_536).await;
    let (s_ep_b, s_conn_b, c_ep_b, c_conn_b): (
        H3TestServerEndpoint,
        H3QuicConn,
        quinn::Endpoint,
        quinn::Connection,
    ) = make_quic_pair(65_536).await;
    let (mut cs_a, _cr_a): (quinn::SendStream, quinn::RecvStream) =
        c_conn_a.open_bi().await.unwrap();
    cs_a.write_all(&[0u8]).await.unwrap();
    let (ss_a, _sr_a): (H3QuicSendStream, H3QuicRecvStream) = s_conn_a.accept_bi().await.unwrap();
    let (mut cs_b, _cr_b): (quinn::SendStream, quinn::RecvStream) =
        c_conn_b.open_bi().await.unwrap();
    cs_b.write_all(&[0u8]).await.unwrap();
    let (ss_b, _sr_b): (H3QuicSendStream, H3QuicRecvStream) = s_conn_b.accept_bi().await.unwrap();
    let id_b: StreamId = ss_b.id;
    drop(ss_b);
    let mut state: H3DirectState = H3DirectState {
        send_stream: Some(ss_a),
        pending_wire: Vec::new(),
        pending_wire_offset: 0,
        pending_head: Vec::new(),
        head_sent: false,
        suppress_body: false,
        is_head: false,
        announced_len: None,
        body_len: 0,
        finished: false,
        failed: false,
        direct_inflight: false,
        direct_complete: false,
        pending_chunks: [Bytes::new(), Bytes::new()],
        pending_chunks_start: H3_PENDING_CHUNKS_EMPTY,
        wire_slab: BytesMut::new(),
    };
    state.reinit_id(&s_conn_b, id_b, false);
    state.release();
    state.mark_finished();
    c_conn_a.close(VarInt::from_u32(0), b"done");
    c_conn_b.close(VarInt::from_u32(0), b"done");
    c_ep_a.close(VarInt::from_u32(0), b"done");
    s_ep_a.close(VarInt::from_u32(0), b"done");
    c_ep_b.close(VarInt::from_u32(0), b"done");
    s_ep_b.close(VarInt::from_u32(0), b"done");
    let mut cached_slots: [Option<Box<H3ReusableSlot>>; H3_CONN_CACHED_SLOTS] =
        [const { None }; H3_CONN_CACHED_SLOTS];
    let mut cached_len: usize = 0;
    let mut shared_slab: BytesMut = BytesMut::with_capacity(64);
    let mut standby_slab: BytesMut = BytesMut::with_capacity(H3_WIRE_SLAB_CAPACITY);
    let slot_small: Box<H3ReusableSlot> =
        take_h3_slot(&mut cached_slots, &mut cached_len, &mut shared_slab);
    store_or_recycle_h3_slot(
        &mut cached_slots,
        &mut cached_len,
        &mut shared_slab,
        &mut standby_slab,
        slot_small,
    );
    assert!(shared_slab.capacity() >= H3_SLAB_MAX_WRITE);
    for slot in cached_slots.iter_mut().take(cached_len) {
        if let Some(s) = slot.take() {
            recycle_h3_slot(s);
        }
    }
    let mut srv: Server = Server::default();
    srv.route::<BigSlabH3Route>("/slab");
    srv.route::<UniDrainH3Route>("/uni-drain");
    let env: ConnectionEnv = build_h3_env(srv, RequestConfig::default());
    let (s_ep, s_conn, c_ep, c_conn): (
        H3TestServerEndpoint,
        H3QuicConn,
        quinn::Endpoint,
        quinn::Connection,
    ) = make_quic_pair(65_536).await;
    let s_conn_flag: H3QuicConn = s_conn.clone();
    let srv_task: JoinHandle<()> = spawn(serve_h3_connection(env, peers, s_conn));
    let slab_hdr: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/slab"),
        (":authority", "localhost"),
    ]);
    for _ in 0..4 {
        let (mut cs, mut cr): (quinn::SendStream, quinn::RecvStream) =
            c_conn.open_bi().await.unwrap();
        cs.write_all(&slab_hdr).await.unwrap();
        cs.finish().unwrap();
        let resp: Vec<u8> = cr.read_to_end(65_536).await.unwrap();
        assert!(resp.len() >= 8192);
    }
    H3_UNI_DRAIN_ARRIVED.store(0, sync::atomic::Ordering::SeqCst);
    let gated_hdr: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/uni-drain"),
        (":authority", "localhost"),
    ]);
    let (mut gcs, _gcr): (quinn::SendStream, quinn::RecvStream) = c_conn.open_bi().await.unwrap();
    gcs.write_all(&gated_hdr).await.unwrap();
    gcs.finish().unwrap();
    for _ in 0..200 {
        if H3_UNI_DRAIN_ARRIVED.load(sync::atomic::Ordering::SeqCst) >= 1 {
            break;
        }
        sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(H3_UNI_DRAIN_ARRIVED.load(sync::atomic::Ordering::SeqCst), 1);
    s_conn_flag
        .cell
        .uni_ready
        .store(true, sync::atomic::Ordering::Relaxed);
    s_conn_flag.close(VarInt::from_u32(0), b"close-while-gated");
    sleep(Duration::from_millis(30)).await;
    H3_UNI_DRAIN_NOTIFY.notify_waiters();
    srv_task.await.unwrap();
    c_conn.close(VarInt::from_u32(0), b"done");
    c_ep.close(VarInt::from_u32(0), b"done");
    s_ep.close(VarInt::from_u32(0), b"done");
}

#[tokio::test]
async fn h3_direct_slot_panic_slow_finish_closed_and_edge_cases() {
    let waker: &'static Waker = Waker::noop();
    let mut cx: task::Context<'_> = task::Context::from_waker(waker);
    let peers: StreamPeers = h3_test_peers();
    let (s_ep_closed, s_conn_closed, c_ep_closed, c_conn_closed): (
        H3TestServerEndpoint,
        H3QuicConn,
        quinn::Endpoint,
        quinn::Connection,
    ) = make_quic_pair(65_536).await;
    let (mut cs_c1, _cr_c1): (quinn::SendStream, quinn::RecvStream) =
        c_conn_closed.open_bi().await.unwrap();
    cs_c1.write_all(&[0u8]).await.unwrap();
    let (ss_c1, _sr_c1): (H3QuicSendStream, H3QuicRecvStream) =
        s_conn_closed.accept_bi().await.unwrap();
    let (mut cs_c2, _cr_c2): (quinn::SendStream, quinn::RecvStream) =
        c_conn_closed.open_bi().await.unwrap();
    cs_c2.write_all(&[0u8]).await.unwrap();
    let (ss_c2, _sr_c2): (H3QuicSendStream, H3QuicRecvStream) =
        s_conn_closed.accept_bi().await.unwrap();
    let (mut cs_c3, _cr_c3): (quinn::SendStream, quinn::RecvStream) =
        c_conn_closed.open_bi().await.unwrap();
    cs_c3.write_all(&[0u8]).await.unwrap();
    let (ss_c3, _sr_c3): (H3QuicSendStream, H3QuicRecvStream) =
        s_conn_closed.accept_bi().await.unwrap();
    s_conn_closed.close(VarInt::from_u32(0), b"closed-direct");
    let mut tr_closed_resp: H3DirectTransport = H3DirectTransport::new(
        peers,
        H3DirectState {
            send_stream: Some(ss_c1),
            pending_wire: Vec::new(),
            pending_wire_offset: 0,
            pending_head: Vec::new(),
            head_sent: false,
            suppress_body: false,
            is_head: false,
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
    );
    let mut ok_resp: Response = Response::default();
    ok_resp.set_status_code(HttpStatus::Ok.code());
    ok_resp.set_body(b"ok");
    assert!(matches!(
        Pin::new(&mut tr_closed_resp).poll_write_response(&mut cx, &mut ok_resp, false),
        Some(Poll::Ready(Err(_)))
    ));
    let mut tr_closed_slab: H3DirectTransport = H3DirectTransport::new(
        peers,
        H3DirectState {
            send_stream: Some(ss_c2),
            pending_wire: Vec::new(),
            pending_wire_offset: 0,
            pending_head: Vec::new(),
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            direct_complete: false,
            pending_chunks: [Bytes::new(), Bytes::new()],
            pending_chunks_start: H3_PENDING_CHUNKS_EMPTY,
            wire_slab: BytesMut::with_capacity(H3_WIRE_SLAB_CAPACITY),
        },
    );
    let mut fast_h1_wire: Vec<u8> = Vec::new();
    fast_h1_wire.extend_from_slice(FAST_PROTOCOL_H11_200_PREFIX);
    fast_h1_wire.extend_from_slice(b"2");
    fast_h1_wire.extend_from_slice(FAST_PROTOCOL_DEFAULT_SUFFIX);
    fast_h1_wire.extend_from_slice(b"ok");
    assert!(matches!(
        Pin::new(&mut tr_closed_slab).poll_write(&mut cx, &fast_h1_wire),
        Poll::Ready(Err(_))
    ));
    let mut tr_closed_partial: H3DirectTransport = H3DirectTransport::new(
        peers,
        H3DirectState {
            send_stream: Some(ss_c3),
            pending_wire: Vec::new(),
            pending_wire_offset: 0,
            pending_head: Vec::new(),
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            direct_complete: false,
            pending_chunks: [Bytes::new(), Bytes::new()],
            pending_chunks_start: H3_PENDING_CHUNKS_EMPTY,
            wire_slab: BytesMut::with_capacity(H3_WIRE_SLAB_CAPACITY),
        },
    );
    let mut fast_h1_partial: Vec<u8> = Vec::new();
    fast_h1_partial.extend_from_slice(FAST_PROTOCOL_H11_200_PREFIX);
    fast_h1_partial.extend_from_slice(b"4");
    fast_h1_partial.extend_from_slice(FAST_PROTOCOL_DEFAULT_SUFFIX);
    fast_h1_partial.extend_from_slice(b"ok");
    assert!(matches!(
        Pin::new(&mut tr_closed_partial).poll_write(&mut cx, &fast_h1_partial),
        Poll::Ready(Err(_))
    ));
    let mut srv: Server = Server::default();
    srv.route::<SyncPanicH3Route>("/sync-panic");
    srv.route::<AsyncPanicH3Route>("/async-panic");
    srv.route::<AsyncBackpressureH3Route>("/slow-bp");
    srv.route::<FastH3Route>("/fast");
    let env: ConnectionEnv = build_h3_env(srv, RequestConfig::default());
    let empty_slot: Box<H3ReusableSlot> = Box::new(H3ReusableSlot {
        ctx: Context::default(),
        target: String::new(),
        stream: None,
        huffman_name: Vec::new(),
        huffman_val: Vec::new(),
        recycled_headers: Vec::new(),
        read_timer: None,
        last_valid_authority: String::new(),
        last_authority_raw: StackBuf::new(),
        huffman_cache: new_h3_huffman_cache(),
        wire_slab: BytesMut::new(),
    });
    let cleaned_empty: Box<H3ReusableSlot> =
        h3_finish_slow_or_panic(&env.shared, empty_slot, None).await;
    recycle_h3_slot(cleaned_empty);
    {
        let finished_stream: Stream = Stream::from_transport(
            H3DirectTransport::new(
                peers,
                H3DirectState {
                    send_stream: None,
                    pending_wire: Vec::new(),
                    pending_wire_offset: 0,
                    pending_head: Vec::new(),
                    head_sent: true,
                    suppress_body: false,
                    is_head: false,
                    announced_len: None,
                    body_len: 0,
                    finished: true,
                    failed: false,
                    direct_inflight: false,
                    direct_complete: true,
                    pending_chunks: [Bytes::new(), Bytes::new()],
                    pending_chunks_start: H3_PENDING_CHUNKS_EMPTY,
                    wire_slab: BytesMut::new(),
                },
            ),
            RequestConfig::default(),
            false,
        );
        let done_sync_slot: Box<H3ReusableSlot> = Box::new(H3ReusableSlot {
            ctx: Context::default(),
            target: String::new(),
            stream: Some(finished_stream),
            huffman_name: Vec::new(),
            huffman_val: Vec::new(),
            recycled_headers: Vec::new(),
            read_timer: None,
            last_valid_authority: String::new(),
            last_authority_raw: StackBuf::new(),
            huffman_cache: new_h3_huffman_cache(),
            wire_slab: BytesMut::new(),
        });
        let cleaned_sync: Box<H3ReusableSlot> =
            h3_finish_slow_or_panic(&env.shared, done_sync_slot, None).await;
        recycle_h3_slot(cleaned_sync);
    }
    {
        let mut oversized: Box<H3ReusableSlot> = Box::new(H3ReusableSlot {
            ctx: Context::default(),
            target: "/sync-panic".to_owned(),
            stream: None,
            huffman_name: Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 1),
            huffman_val: Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 1),
            recycled_headers: Vec::new(),
            read_timer: None,
            last_valid_authority: String::new(),
            last_authority_raw: StackBuf::new(),
            huffman_cache: new_h3_huffman_cache(),
            wire_slab: BytesMut::with_capacity(H3_WIRE_SLAB_CAPACITY),
        });
        oversized
            .ctx
            .get_mut_request()
            .set_method(Method::Get)
            .set_path("/sync-panic".to_owned());
        let mut slot_box: Option<Box<H3ReusableSlot>> = None;
        let mut fast_slot: Pin<&mut InlineRequestFuture<'_>> =
            pin!(InlineRequestFuture::idle(&env.shared.pipeline));
        let outcome: H3DirectPollOutcome = start_h3_direct_slot(
            (&env.shared, peers, &s_conn_closed),
            (StreamId::from(VarInt::from_u32(0)), false),
            oversized,
            &mut slot_box,
            &mut fast_slot,
            &mut cx,
        );
        match outcome {
            Some(Err((done_slot, Some(panic_data)))) => {
                assert_eq!(done_slot.huffman_name.capacity(), 0);
                assert_eq!(done_slot.huffman_val.capacity(), 0);
                let finished: Box<H3ReusableSlot> =
                    h3_finish_slow_or_panic(&env.shared, done_slot, Some(panic_data)).await;
                recycle_h3_slot(finished);
            }
            _ => panic!("expected sync panic Err outcome"),
        }
    }
    c_conn_closed.close(VarInt::from_u32(0), b"done");
    c_ep_closed.close(VarInt::from_u32(0), b"done");
    s_ep_closed.close(VarInt::from_u32(0), b"done");
    let (s_ep, s_conn, c_ep, c_conn): (
        H3TestServerEndpoint,
        H3QuicConn,
        quinn::Endpoint,
        quinn::Connection,
    ) = make_quic_pair(512).await;
    let driver: JoinHandle<()> = spawn(serve_h3_connection(env, peers, s_conn));
    let (mut empty_s, _empty_r): (quinn::SendStream, quinn::RecvStream) =
        c_conn.open_bi().await.unwrap();
    empty_s.finish().unwrap();
    let hdr_cl_mismatch: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":path", "/fast"),
        (":authority", "localhost"),
        ("content-length", "10"),
    ]);
    let (mut cl_s, mut cl_r): (quinn::SendStream, quinn::RecvStream) =
        c_conn.open_bi().await.unwrap();
    cl_s.write_all(&hdr_cl_mismatch).await.unwrap();
    cl_s.finish().unwrap();
    let _cl_wire: Vec<u8> = cl_r.read_to_end(65_536).await.unwrap();
    let hdr_async_panic: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/async-panic"),
        (":authority", "localhost"),
    ]);
    let (mut ap_s, mut ap_r): (quinn::SendStream, quinn::RecvStream) =
        c_conn.open_bi().await.unwrap();
    ap_s.write_all(&hdr_async_panic).await.unwrap();
    ap_s.finish().unwrap();
    assert!(ap_r.read_to_end(65_536).await.is_err());
    let hdr_bp: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/slow-bp"),
        (":authority", "localhost"),
    ]);
    let (mut bp_s, mut bp_r): (quinn::SendStream, quinn::RecvStream) =
        c_conn.open_bi().await.unwrap();
    bp_s.write_all(&hdr_bp).await.unwrap();
    bp_s.finish().unwrap();
    sleep(Duration::from_millis(30)).await;
    let bp_wire: Vec<u8> = bp_r.read_to_end(65_536).await.unwrap();
    assert!(bp_wire.len() >= 4096);
    c_conn.close(VarInt::from_u32(0), b"done");
    driver.await.unwrap();
    c_ep.close(VarInt::from_u32(0), b"done");
    s_ep.close(VarInt::from_u32(0), b"done");
    {
        let (s_ep_err, s_conn_err, c_ep_err, c_conn_err): (
            H3TestServerEndpoint,
            H3QuicConn,
            quinn::Endpoint,
            quinn::Connection,
        ) = make_quic_pair(65_536).await;
        let (mut bad_cs, _bad_cr): (quinn::SendStream, quinn::RecvStream) =
            c_conn_err.open_bi().await.unwrap();
        bad_cs
            .write_all(&encode_h3_frame(H3_FRAME_HEADERS, &[0x00, 0x00, 0xFF]))
            .await
            .unwrap();
        bad_cs.finish().unwrap();
        let (mut bad_ss, mut bad_sr): (H3QuicSendStream, H3QuicRecvStream) =
            s_conn_err.accept_bi().await.unwrap();
        let bad_sid: StreamId = bad_ss.id;
        bad_ss.finished = true;
        bad_sr.finished = true;
        let env_err: ConnectionEnv = build_h3_env(Server::default(), RequestConfig::default());
        let err_slot: Box<H3ReusableSlot> = Box::new(H3ReusableSlot {
            ctx: Context::default(),
            target: String::new(),
            stream: None,
            huffman_name: Vec::new(),
            huffman_val: Vec::new(),
            recycled_headers: Vec::new(),
            read_timer: None,
            last_valid_authority: String::new(),
            last_authority_raw: StackBuf::new(),
            huffman_cache: new_h3_huffman_cache(),
            wire_slab: BytesMut::new(),
        });
        let returned_err: Box<H3ReusableSlot> =
            h3_request_task_with_slot(&env_err.shared, peers, &s_conn_err, bad_sid, err_slot).await;
        recycle_h3_slot(returned_err);
        c_conn_err.close(VarInt::from_u32(0), b"done");
        c_ep_err.close(VarInt::from_u32(0), b"done");
        s_ep_err.close(VarInt::from_u32(0), b"done");
    }
}

#[test]
fn h3_decode_head_from_split_two_and_three_chunks() {
    let hdr_post: Vec<u8> = encode_h3_headers_frame(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":path", "/echo"),
        (":authority", "localhost"),
        ("content-length", "11"),
    ]);
    let data_hdr: [u8; 2] = [H3_FRAME_DATA as u8, 11];
    let body_bytes: &[u8] = b"hello world";
    let cfg: RequestConfig = RequestConfig::default();
    let mut read_buf: Option<Vec<u8>> = None;
    let mut read_pos: usize = 0;
    let mut req: Request = Request::default();
    let mut target: String = String::new();
    let mut local_pool: Vec<(String, VecDeque<String>)> = Vec::new();
    let mut h_name: Vec<u8> = Vec::new();
    let mut h_val: Vec<u8> = Vec::new();
    let mut last_auth: String = String::new();
    let mut last_auth_raw: StackBuf<u8, 64> = StackBuf::new();
    let mut huff_cache: H3HuffmanCache = new_h3_huffman_cache();
    let chunks_three: [Bytes; 3] = [
        Bytes::from(hdr_post.clone()),
        Bytes::copy_from_slice(&data_hdr),
        Bytes::copy_from_slice(body_bytes),
    ];
    let poll_three: Poll<H3FastReadResult> = decode_h3_head_from_chunks(
        &chunks_three,
        true,
        (&mut read_buf, &mut read_pos),
        &cfg,
        (&mut req, &mut target, &mut local_pool),
        (&mut h_name, &mut h_val),
        (&mut last_auth, &mut last_auth_raw, &mut huff_cache),
    );
    assert!(matches!(poll_three, Poll::Ready(Ok(Some(Some((_, true)))))));
    assert_eq!(req.get_body().as_slice(), body_bytes);
    let mut first_with_data_hdr: Vec<u8> = hdr_post.clone();
    first_with_data_hdr.extend_from_slice(&data_hdr);
    first_with_data_hdr.extend_from_slice(&body_bytes[..5]);
    let chunks_two_tail: [Bytes; 2] = [
        Bytes::from(first_with_data_hdr),
        Bytes::copy_from_slice(&body_bytes[5..]),
    ];
    let poll_two: Poll<H3FastReadResult> = decode_h3_head_from_chunks(
        &chunks_two_tail,
        true,
        (&mut read_buf, &mut read_pos),
        &cfg,
        (&mut req, &mut target, &mut local_pool),
        (&mut h_name, &mut h_val),
        (&mut last_auth, &mut last_auth_raw, &mut huff_cache),
    );
    assert!(matches!(poll_two, Poll::Ready(Ok(Some(Some((_, true)))))));
    assert_eq!(req.get_body().as_slice(), body_bytes);
    let mut spill_buf: Option<Vec<u8>> = None;
    let mut spill_pos: usize = 0;
    let poll_spill: Poll<H3FastReadResult> = decode_h3_head_from_chunks(
        &chunks_three,
        false,
        (&mut spill_buf, &mut spill_pos),
        &cfg,
        (&mut req, &mut target, &mut local_pool),
        (&mut h_name, &mut h_val),
        (&mut last_auth, &mut last_auth_raw, &mut huff_cache),
    );
    assert!(matches!(
        poll_spill,
        Poll::Ready(Ok(Some(Some((_, false)))))
    ));
    assert!(spill_buf.is_some());
    let chunks_empty_tails: [Bytes; 2] = [Bytes::from(hdr_post.clone()), Bytes::new()];
    let poll_empty_tail: Poll<H3FastReadResult> = decode_h3_head_from_chunks(
        &chunks_empty_tails,
        true,
        (&mut read_buf, &mut read_pos),
        &cfg,
        (&mut req, &mut target, &mut local_pool),
        (&mut h_name, &mut h_val),
        (&mut last_auth, &mut last_auth_raw, &mut huff_cache),
    );
    assert!(matches!(
        poll_empty_tail,
        Poll::Ready(Ok(Some(Some((_, true)))))
    ));
    let mut non_exact_first: Vec<u8> = hdr_post.clone();
    non_exact_first.push(H3_FRAME_DATA as u8);
    let chunks_three_non_exact: [Bytes; 3] = [
        Bytes::from(non_exact_first),
        Bytes::from_static(&[11]),
        Bytes::copy_from_slice(body_bytes),
    ];
    let mut ne_buf: Option<Vec<u8>> = None;
    let mut ne_pos: usize = 0;
    let poll_ne: Poll<H3FastReadResult> = decode_h3_head_from_chunks(
        &chunks_three_non_exact,
        true,
        (&mut ne_buf, &mut ne_pos),
        &cfg,
        (&mut req, &mut target, &mut local_pool),
        (&mut h_name, &mut h_val),
        (&mut last_auth, &mut last_auth_raw, &mut huff_cache),
    );
    assert!(matches!(poll_ne, Poll::Ready(Ok(None))));
    assert!(ne_buf.is_some());
    let chunks_four: [Bytes; 4] = [
        Bytes::from(hdr_post),
        Bytes::copy_from_slice(&data_hdr),
        Bytes::copy_from_slice(&body_bytes[..5]),
        Bytes::copy_from_slice(&body_bytes[5..]),
    ];
    let mut four_buf: Option<Vec<u8>> = None;
    let mut four_pos: usize = 0;
    let poll_four: Poll<H3FastReadResult> = decode_h3_head_from_chunks(
        &chunks_four,
        true,
        (&mut four_buf, &mut four_pos),
        &cfg,
        (&mut req, &mut target, &mut local_pool),
        (&mut h_name, &mut h_val),
        (&mut last_auth, &mut last_auth_raw, &mut huff_cache),
    );
    assert!(matches!(poll_four, Poll::Ready(Ok(None))));
    assert!(four_buf.is_some());
}
