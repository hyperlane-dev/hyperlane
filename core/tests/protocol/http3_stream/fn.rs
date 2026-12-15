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
) -> (quinn::ServerConfig, quinn::ClientConfig) {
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
    let mut srv_cfg: quinn::ServerConfig = quinn::ServerConfig::with_crypto(quic_srv);
    srv_cfg.transport_config(Arc::new(srv_transport));
    let mut roots: RootCertStore = RootCertStore::empty();
    let ca: CertificateDer<'static> = CertificateDer::from_pem_file(h3_fixture("ca.pem")).unwrap();
    roots.add(ca).unwrap();
    let mut cl_tls: ClientConfig = rustls::ClientConfig::builder()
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

async fn make_quic_pair(client_stream_window: u32) -> (Endpoint, Connection, Endpoint, Connection) {
    let (srv_cfg, cl_cfg): (quinn::ServerConfig, quinn::ClientConfig) =
        build_h3_test_configs(client_stream_window, 128);
    let srv_ep: Endpoint =
        Endpoint::server(srv_cfg, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let addr: SocketAddr = srv_ep.local_addr().unwrap();
    let mut cl_ep: Endpoint =
        Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    cl_ep.set_default_client_config(cl_cfg);
    let cl_connect: JoinHandle<Connection> = spawn({
        let ep: Endpoint = cl_ep.clone();
        async move { ep.connect(addr, "localhost").unwrap().await.unwrap() }
    });
    let incoming: quinn::Incoming = srv_ep.accept().await.unwrap();
    let srv_conn: Connection = incoming.await.unwrap();
    let cl_conn: Connection = cl_connect.await.unwrap();
    (srv_ep, srv_conn, cl_ep, cl_conn)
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
        let (srv_ep, srv_conn, cl_ep, cl_conn): (Endpoint, Connection, Endpoint, Connection) =
            make_quic_pair(65_536).await;
        cl_conn.close(VarInt::from_u32(0), b"bye");
        let _: ConnectionError = srv_conn.closed().await;
        serve_h3_connection(env.clone(), peers, srv_conn).await;
        cl_ep.close(VarInt::from_u32(0), b"done");
        srv_ep.close(VarInt::from_u32(0), b"done");
    }
    {
        let (srv_ep, srv_conn, cl_ep, cl_conn): (Endpoint, Connection, Endpoint, Connection) =
            make_quic_pair(0).await;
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
        let (srv_ep, srv_conn, cl_ep, cl_conn): (Endpoint, Connection, Endpoint, Connection) =
            make_quic_pair(65_536).await;
        let state: H3ControlState = H3ControlState::default();
        let mut s_empty: SendStream = cl_conn.open_uni().await.unwrap();
        s_empty.finish().unwrap();
        let mut s_trunc2: SendStream = cl_conn.open_uni().await.unwrap();
        s_trunc2.write_all(&[0x40]).await.unwrap();
        s_trunc2.finish().unwrap();
        for _ in 0..10 {
            let mut s_unk: SendStream = cl_conn.open_uni().await.unwrap();
            s_unk.write_all(&[0x40, 0x40]).await.unwrap();
            s_unk.finish().unwrap();
        }
        sleep(Duration::from_millis(15)).await;
        let drv: JoinHandle<()> = spawn({
            let c: Connection = srv_conn.clone();
            async move {
                drive_h3_uni_streams(&c, &state).await;
            }
        });
        sleep(Duration::from_millis(20)).await;
        let mut s_push: SendStream = cl_conn.open_uni().await.unwrap();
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
        let (srv_ep, srv_conn, cl_ep, cl_conn): (Endpoint, Connection, Endpoint, Connection) =
            make_quic_pair(65_536).await;
        let state: H3ControlState = H3ControlState::default();
        let drv: JoinHandle<()> = spawn({
            let c: Connection = srv_conn.clone();
            async move {
                drive_h3_uni_streams(&c, &state).await;
            }
        });
        let mut s: SendStream = cl_conn.open_uni().await.unwrap();
        s.write_all(&bytes).await.unwrap();
        if do_finish {
            s.finish().unwrap();
        }
        if do_reset {
            sleep(Duration::from_millis(15)).await;
            let _: Result<(), quinn::ClosedStream> = s.reset(VarInt::from_u32(1));
        }
        let _: ConnectionError = cl_conn.closed().await;
        drv.await.unwrap();
        cl_ep.close(VarInt::from_u32(0), b"done");
        srv_ep.close(VarInt::from_u32(0), b"done");
    }
    {
        let (srv_ep, srv_conn, cl_ep, cl_conn): (Endpoint, Connection, Endpoint, Connection) =
            make_quic_pair(65_536).await;
        let state: H3ControlState = H3ControlState::default();
        let drv: JoinHandle<()> = spawn({
            let c: Connection = srv_conn.clone();
            async move {
                drive_h3_uni_streams(&c, &state).await;
            }
        });
        let mut s1: SendStream = cl_conn.open_uni().await.unwrap();
        s1.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
        sleep(Duration::from_millis(10)).await;
        let mut s2: SendStream = cl_conn.open_uni().await.unwrap();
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
        let (srv_ep, srv_conn, cl_ep, cl_conn): (Endpoint, Connection, Endpoint, Connection) =
            make_quic_pair(65_536).await;
        let state: H3ControlState = H3ControlState::default();
        let drv: JoinHandle<()> = spawn({
            let c: Connection = srv_conn.clone();
            async move {
                drive_h3_uni_streams(&c, &state).await;
            }
        });
        let mut keepers: Vec<SendStream> = Vec::new();
        for data in streams_data {
            let mut s: SendStream = cl_conn.open_uni().await.unwrap();
            s.write_all(&data).await.unwrap();
            if do_finish {
                s.finish().unwrap();
            }
            if do_reset {
                let _: Result<(), quinn::ClosedStream> = s.reset(VarInt::from_u32(1));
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
        let (srv_ep, srv_conn, cl_ep, cl_conn): (Endpoint, Connection, Endpoint, Connection) =
            make_quic_pair(65_536).await;
        let state: H3ControlState = H3ControlState::default();
        let mut s: SendStream = cl_conn.open_uni().await.unwrap();
        s.write_all(&[stream_ty]).await.unwrap();
        let srv_recv: RecvStream = srv_conn.accept_uni().await.unwrap();
        let h: JoinHandle<()> = spawn({
            let c: Connection = srv_conn.clone();
            async move {
                handle_h3_uni_stream(&c, srv_recv, &state).await;
            }
        });
        sleep(Duration::from_millis(5)).await;
        let _: Result<(), quinn::ClosedStream> = s.reset(VarInt::from_u32(1));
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
    let (srv_ep, srv_conn, cl_ep, cl_conn): (Endpoint, Connection, Endpoint, Connection) =
        make_quic_pair(65_536).await;
    {
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x01]).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let mut pos: usize = 0;
        assert!(
            read_h3_frame_header(&mut sr, &mut buf, &mut pos)
                .await
                .is_err()
        );
    }
    {
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x40]).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let mut pos: usize = 0;
        assert!(
            read_h3_frame_header(&mut sr, &mut buf, &mut pos)
                .await
                .is_err()
        );
    }
    {
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&[1, 2, 3, 4]).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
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
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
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
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        let mut big_h: Vec<u8> = vec![0x01];
        encode_varint((H3_MAX_HEADERS_FRAME_LEN + 1) as u64, &mut big_h);
        cs.write_all(&big_h).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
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
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x01, 0x10, 0x00]).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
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
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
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
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x01]).await.unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
        let _: Result<(), quinn::ClosedStream> = cs.reset(VarInt::from_u32(1));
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
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        let mut big_h: Vec<u8> = vec![0x01];
        encode_varint((H3_MAX_HEADERS_FRAME_LEN + 1) as u64, &mut big_h);
        cs.write_all(&big_h).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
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
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x40]).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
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
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x01, 0x40]).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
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
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&get_hdr).await.unwrap();
        sleep(Duration::from_millis(10)).await;
        cs.write_all(&encode_h3_frame(H3_FRAME_DATA, b"hi"))
            .await
            .unwrap();
        cs.finish().unwrap();
        sleep(Duration::from_millis(10)).await;
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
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
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&get_hdr[..3]).await.unwrap();
        sleep(Duration::from_millis(10)).await;
        cs.write_all(&get_hdr[3..]).await.unwrap();
        cs.finish().unwrap();
        sleep(Duration::from_millis(10)).await;
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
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
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        let mut frames: Vec<u8> = encode_h3_frame(H3_FRAME_DATA, b"abcd");
        frames.extend_from_slice(&encode_h3_frame(0x21, b"g"));
        frames.extend_from_slice(&encode_h3_frame(0x0f, b"u"));
        frames.extend_from_slice(&encode_h3_frame(H3_FRAME_HEADERS, b"t"));
        cs.write_all(&frames).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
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
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&encode_h3_frame(H3_FRAME_DATA, b"abcd"))
            .await
            .unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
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
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x00, 0x05, b'a']).await.unwrap();
        cs.finish().unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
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
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x00, 0x05]).await.unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
        let h: JoinHandle<Result<(), RequestError>> = spawn({
            let c: Connection = srv_conn.clone();
            async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut pos: usize = 0;
                let mut body: Vec<u8> = Vec::new();
                collect_h3_data_frames(&c, &mut sr, &mut buf, &mut pos, 1024, None, &mut body).await
            }
        });
        sleep(Duration::from_millis(10)).await;
        let _: Result<(), quinn::ClosedStream> = cs.reset(VarInt::from_u32(1));
        assert!(h.await.unwrap().is_err());
    }
    {
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x00, 0x04]).await.unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
        let h: JoinHandle<Result<(), RequestError>> = spawn({
            let c: Connection = srv_conn.clone();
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
        let (mut cs, mut cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        let hdr_cl0: Vec<u8> = encode_h3_headers_frame(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/fast"),
            (":authority", "localhost"),
            ("content-length", "0"),
        ]);
        cs.write_all(&hdr_cl0).await.unwrap();
        cs.finish().unwrap();
        let (ss, sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
        h3_request_task(&env_low.shared, peers, &srv_conn, ss, sr).await;
        let _: Vec<u8> = cr.read_to_end(65_536).await.unwrap();
    }
    {
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.finish().unwrap();
        let (ss, sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
        h3_request_task(&env_low.shared, peers, &srv_conn, ss, sr).await;
    }
    {
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.finish().unwrap();
        let (ss, sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
        let mut oversized_slot: Box<H3ReusableSlot> = Box::new(H3ReusableSlot {
            ctx: Context::default(),
            target: String::new(),
            stream: None,
            huffman_name: Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 1),
            huffman_val: Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 1),
            recycled_headers: Vec::new(),
            read_timer: None,
        });
        oversized_slot =
            h3_request_task_with_slot(&env_low.shared, peers, &srv_conn, ss, sr, oversized_slot)
                .await;
        assert_eq!(oversized_slot.huffman_name.capacity(), 0);
        assert_eq!(oversized_slot.huffman_val.capacity(), 0);
        recycle_h3_slot(oversized_slot);
    }
    {
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&encode_h3_frame(0x21, b"g")).await.unwrap();
        cs.finish().unwrap();
        let (ss, sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
        h3_request_task(&env_low.shared, peers, &srv_conn, ss, sr).await;
    }
    {
        let (mut cs, mut cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&get_hdr).await.unwrap();
        let (ss, sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
        let t: JoinHandle<()> = spawn({
            let env_c: ConnectionEnv = env_low.clone();
            let c: Connection = srv_conn.clone();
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
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&get_hdr).await.unwrap();
        let (ss, sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
        let t: JoinHandle<()> = spawn({
            let env_c: ConnectionEnv = env_low.clone();
            let c: Connection = srv_conn.clone();
            async move {
                h3_request_task(&env_c.shared, peers, &c, ss, sr).await;
            }
        });
        sleep(Duration::from_millis(10)).await;
        let _: Result<(), quinn::ClosedStream> = cs.reset(VarInt::from_u32(1));
        t.await.unwrap();
    }
    {
        let (mut cs, mut cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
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
        let (ss, sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
        h3_request_task(&env_low.shared, peers, &srv_conn, ss, sr).await;
        let _: Vec<u8> = cr.read_to_end(65_536).await.unwrap();
    }
    {
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        cs.write_all(&[0x40]).await.unwrap();
        let (ss, sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
        h3_request_task(&env_short.shared, peers, &srv_conn, ss, sr).await;
        drop(cs);
    }
    {
        let (mut cs, _cr): (SendStream, RecvStream) = cl_conn.open_bi().await.unwrap();
        let hdr_body_to: Vec<u8> = encode_h3_headers_frame(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/fast"),
            (":authority", "localhost"),
            ("content-length", "10"),
        ]);
        cs.write_all(&hdr_body_to).await.unwrap();
        let (ss, sr): (SendStream, RecvStream) = srv_conn.accept_bi().await.unwrap();
        h3_request_task(&env_short.shared, peers, &srv_conn, ss, sr).await;
        drop(cs);
    }
    cl_ep.close(VarInt::from_u32(0), b"done");
    srv_ep.close(VarInt::from_u32(0), b"done");
    for bad_pre_hdr in [
        encode_h3_frame(0x02, b""),
        encode_h3_frame(H3_FRAME_SETTINGS, b""),
    ] {
        let (s_ep, s_conn, c_ep, c_conn): (Endpoint, Connection, Endpoint, Connection) =
            make_quic_pair(65_536).await;
        let (mut cs, _cr): (SendStream, RecvStream) = c_conn.open_bi().await.unwrap();
        cs.write_all(&bad_pre_hdr).await.unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = s_conn.accept_bi().await.unwrap();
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
        let (s_ep, s_conn, c_ep, c_conn): (Endpoint, Connection, Endpoint, Connection) =
            make_quic_pair(65_536).await;
        let (mut cs, _cr): (SendStream, RecvStream) = c_conn.open_bi().await.unwrap();
        cs.write_all(&frame_bytes).await.unwrap();
        let (_ss, mut sr): (SendStream, RecvStream) = s_conn.accept_bi().await.unwrap();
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
        let (s_ep, s_conn, c_ep, c_conn): (Endpoint, Connection, Endpoint, Connection) =
            make_quic_pair(0).await;
        let (mut cs, mut cr): (SendStream, RecvStream) = c_conn.open_bi().await.unwrap();
        let hdr_exp: Vec<u8> = encode_h3_headers_frame(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/fast"),
            (":authority", "localhost"),
            ("expect", "100-continue"),
            ("content-length", "4"),
        ]);
        cs.write_all(&hdr_exp).await.unwrap();
        let (ss, sr): (SendStream, RecvStream) = s_conn.accept_bi().await.unwrap();
        let stop_task: JoinHandle<()> = spawn(async move {
            sleep(Duration::from_millis(10)).await;
            let _: Result<(), quinn::ClosedStream> = cr.stop(VarInt::from_u32(1));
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
        let (s_ep, s_conn, c_ep, c_conn): (Endpoint, Connection, Endpoint, Connection) =
            make_quic_pair(65_536).await;
        let gated_hdr: Vec<u8> = encode_h3_headers_frame(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/gated"),
            (":authority", "localhost"),
        ]);
        let mut cl_recvs: Vec<RecvStream> = Vec::with_capacity(75);
        for _ in 0..75 {
            let (mut cs, cr): (SendStream, RecvStream) = c_conn.open_bi().await.unwrap();
            cs.write_all(&gated_hdr).await.unwrap();
            cs.finish().unwrap();
            cl_recvs.push(cr);
        }
        sleep(Duration::from_millis(20)).await;
        let srv_task: JoinHandle<()> = spawn(serve_h3_connection(env_gate, peers, s_conn));
        for _ in 0..200 {
            if H3_GATE_ARRIVED.load(sync::atomic::Ordering::SeqCst) >= 75 {
                break;
            }
            sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(H3_GATE_ARRIVED.load(sync::atomic::Ordering::SeqCst), 75);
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
    let (srv_ep, srv_conn, cl_ep, cl_conn): (Endpoint, Connection, Endpoint, Connection) =
        make_quic_pair(65_536).await;
    async fn open_pair(cl: &Connection, srv: &Connection) -> (SendStream, RecvStream) {
        let (mut cs, cr): (SendStream, RecvStream) = cl.open_bi().await.unwrap();
        cs.write_all(&[0u8]).await.unwrap();
        let (ss, _sr): (SendStream, RecvStream) = srv.accept_bi().await.unwrap();
        (ss, cr)
    }
    {
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
        };
        st.release();
        assert_eq!(st.pending_head.capacity(), 0);
        let (ss2, _cr2): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
        st.reinit(ss2, false);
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
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
            },
        );
        drop(tr_unfin);
    }
    {
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
            },
        );
        let over_end: Vec<u8> = [vec![b'a'; RESPONSE_HEAD_MAX + 8], b"\r\n\r\n".to_vec()].concat();
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, &over_end),
            Poll::Ready(Err(_))
        ));
    }
    {
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
            },
        );
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, &vec![b'a'; RESPONSE_HEAD_MAX + 8]),
            Poll::Ready(Err(_))
        ));
    }
    {
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
            },
        );
        tr.state.send_stream = None;
        assert!(matches!(
            Pin::new(&mut tr).poll_write(&mut cx, b"x"),
            Poll::Ready(Err(_))
        ));
    }
    {
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
            },
        );
        tr.state.send_stream = None;
        assert!(matches!(
            Pin::new(&mut tr).poll_shutdown(&mut cx),
            Poll::Ready(Err(_))
        ));
    }
    {
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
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
    let (ss_m, _cr_m): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
    let g_mismatch: H3StreamGuard = H3StreamGuard::take(ss_m, peers, cfg_alt, false);
    g_mismatch.finish().await;
    let (ss_r, _cr_r): (SendStream, RecvStream) = open_pair(&cl_conn, &srv_conn).await;
    let mut g_reuse: H3StreamGuard = H3StreamGuard::take(ss_r, peers, cfg_alt, false);
    let _: &mut Stream = g_reuse.stream_mut();
    g_reuse.finish().await;
    cl_ep.close(VarInt::from_u32(0), b"done");
    srv_ep.close(VarInt::from_u32(0), b"done");
    let (z_srv_ep, z_srv_conn, z_cl_ep, z_cl_conn): (Endpoint, Connection, Endpoint, Connection) =
        make_quic_pair(0).await;
    {
        let (ss, mut cr): (SendStream, RecvStream) = open_pair(&z_cl_conn, &z_srv_conn).await;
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
        let _: Result<(), quinn::ClosedStream> = cr.stop(VarInt::from_u32(1));
        sleep(Duration::from_millis(15)).await;
        assert!(matches!(
            Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp, false),
            Some(Poll::Ready(Err(_)))
        ));
    }
    {
        let (ss, _cr): (SendStream, RecvStream) = open_pair(&z_cl_conn, &z_srv_conn).await;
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
    let (s_srv_ep, s_srv_conn, s_cl_ep, s_cl_conn): (Endpoint, Connection, Endpoint, Connection) =
        make_quic_pair(16).await;
    {
        let (ss, mut cr): (SendStream, RecvStream) = open_pair(&s_cl_conn, &s_srv_conn).await;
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
        let (ss, mut cr): (SendStream, RecvStream) = open_pair(&s_cl_conn, &s_srv_conn).await;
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
