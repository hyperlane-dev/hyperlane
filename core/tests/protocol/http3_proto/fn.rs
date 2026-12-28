use super::*;

fn proto_test_fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/tls")
        .join(name)
}

fn build_in_memory_proto_pair(
    client_max_uni: u32,
    server_recv_window: u32,
) -> (
    Endpoint,
    Endpoint,
    ConnectionHandle,
    Connection,
    ConnectionHandle,
    Connection,
) {
    let tls: TlsConfig = TlsConfig::new(
        proto_test_fixture("leaf-chain.pem")
            .to_string_lossy()
            .to_string(),
        proto_test_fixture("leaf.key").to_string_lossy().to_string(),
    );
    let srv_tls: Arc<rustls::ServerConfig> =
        build_server_tls_config(&tls, b"h3", &[&TLS13]).unwrap();
    let quic_srv: Arc<QuicServerConfig> = build_quic_server_config(srv_tls).unwrap();
    let mut srv_transport: TransportConfig = TransportConfig::default();
    srv_transport.stream_receive_window(VarInt::from_u32(server_recv_window));
    srv_transport.receive_window(VarInt::from_u32(server_recv_window.max(8192)));
    srv_transport.max_concurrent_bidi_streams(VarInt::from_u32(64));
    srv_transport.max_concurrent_uni_streams(VarInt::from_u32(64));
    let mut srv_cfg: quinn_proto::ServerConfig = quinn_proto::ServerConfig::with_crypto(quic_srv);
    srv_cfg.transport_config(Arc::new(srv_transport));
    let mut roots: RootCertStore = RootCertStore::empty();
    let ca: CertificateDer<'static> =
        CertificateDer::from_pem_file(proto_test_fixture("ca.pem")).unwrap();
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
    cl_transport.max_concurrent_uni_streams(VarInt::from_u32(client_max_uni));
    cl_transport.max_concurrent_bidi_streams(VarInt::from_u32(64));
    let mut cl_cfg: quinn_proto::ClientConfig = quinn_proto::ClientConfig::new(Arc::new(quic_cl));
    cl_cfg.transport_config(Arc::new(cl_transport));
    let mut srv_ep: Endpoint = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(srv_cfg)),
        true,
        None,
    );
    let mut cl_ep: Endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
    let srv_addr: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);
    let cl_addr: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5433);
    let now: time::Instant = time::Instant::now();
    let (cl_ch, mut cl_conn): (ConnectionHandle, Connection) =
        cl_ep.connect(now, cl_cfg, srv_addr, "localhost").unwrap();
    let mut srv_pair: Option<(ConnectionHandle, Connection)> = None;
    let mut tx_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut resp_buf: Vec<u8> = Vec::with_capacity(2048);
    for _ in 0..32 {
        loop {
            tx_buf.clear();
            let Some(tx) = cl_conn.poll_transmit(now, 1, &mut tx_buf) else {
                break;
            };
            resp_buf.clear();
            let pkt: BytesMut = BytesMut::from(&tx_buf[..tx.size]);
            if let Some(ev) = srv_ep.handle(now, cl_addr, None, None, pkt, &mut resp_buf) {
                match ev {
                    DatagramEvent::NewConnection(inc) => {
                        resp_buf.clear();
                        let pair: (ConnectionHandle, Connection) =
                            srv_ep.accept(inc, now, &mut resp_buf, None).unwrap();
                        srv_pair = Some(pair);
                    }
                    DatagramEvent::ConnectionEvent(_, cev) => {
                        if let Some((_, sc)) = srv_pair.as_mut() {
                            sc.handle_event(cev);
                        }
                    }
                    DatagramEvent::Response(_) => {}
                }
            }
        }
        if let Some((sch, sc)) = srv_pair.as_mut() {
            while let Some(ev) = sc.poll_endpoint_events() {
                if let Some(cev) = srv_ep.handle_event(*sch, ev) {
                    sc.handle_event(cev);
                }
            }
            loop {
                tx_buf.clear();
                let Some(tx) = sc.poll_transmit(now, 1, &mut tx_buf) else {
                    break;
                };
                resp_buf.clear();
                let pkt: BytesMut = BytesMut::from(&tx_buf[..tx.size]);
                if let Some(DatagramEvent::ConnectionEvent(_, cev)) =
                    cl_ep.handle(now, srv_addr, None, None, pkt, &mut resp_buf)
                {
                    cl_conn.handle_event(cev);
                }
            }
        }
        while let Some(ev) = cl_conn.poll_endpoint_events() {
            if let Some(cev) = cl_ep.handle_event(cl_ch, ev) {
                cl_conn.handle_event(cev);
            }
        }
    }
    let (srv_ch, mut srv_conn): (ConnectionHandle, Connection) = srv_pair.unwrap();
    while srv_conn.poll().is_some() {}
    while cl_conn.poll().is_some() {}
    (srv_ep, cl_ep, srv_ch, srv_conn, cl_ch, cl_conn)
}

fn exchange_in_memory_packets(
    srv_ep: &mut Endpoint,
    cl_ep: &mut Endpoint,
    srv_ch: ConnectionHandle,
    srv_conn: &mut Connection,
    cl_ch: ConnectionHandle,
    cl_conn: &mut Connection,
) {
    let srv_addr: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);
    let cl_addr: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5433);
    let now: time::Instant = time::Instant::now();
    let mut tx_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut resp_buf: Vec<u8> = Vec::with_capacity(2048);
    for _ in 0..8 {
        loop {
            tx_buf.clear();
            let Some(tx) = cl_conn.poll_transmit(now, 1, &mut tx_buf) else {
                break;
            };
            resp_buf.clear();
            let pkt: BytesMut = BytesMut::from(&tx_buf[..tx.size]);
            if let Some(DatagramEvent::ConnectionEvent(_, cev)) =
                srv_ep.handle(now, cl_addr, None, None, pkt, &mut resp_buf)
            {
                srv_conn.handle_event(cev);
            }
        }
        while let Some(ev) = srv_conn.poll_endpoint_events() {
            if let Some(cev) = srv_ep.handle_event(srv_ch, ev) {
                srv_conn.handle_event(cev);
            }
        }
        loop {
            tx_buf.clear();
            let Some(tx) = srv_conn.poll_transmit(now, 1, &mut tx_buf) else {
                break;
            };
            resp_buf.clear();
            let pkt: BytesMut = BytesMut::from(&tx_buf[..tx.size]);
            if let Some(DatagramEvent::ConnectionEvent(_, cev)) =
                cl_ep.handle(now, srv_addr, None, None, pkt, &mut resp_buf)
            {
                cl_conn.handle_event(cev);
            }
        }
        while let Some(ev) = cl_conn.poll_endpoint_events() {
            if let Some(cev) = cl_ep.handle_event(cl_ch, ev) {
                cl_conn.handle_event(cev);
            }
        }
    }
}

#[tokio::test]
async fn test_h3_proto_ecn_waker_deadline_and_timer_helpers() {
    assert_eq!(proto_ecn(quinn_udp::EcnCodepoint::Ect0), EcnCodepoint::Ect0);
    assert_eq!(proto_ecn(quinn_udp::EcnCodepoint::Ect1), EcnCodepoint::Ect1);
    assert_eq!(proto_ecn(quinn_udp::EcnCodepoint::Ce), EcnCodepoint::Ce);
    assert_eq!(udp_ecn(EcnCodepoint::Ect0), quinn_udp::EcnCodepoint::Ect0);
    assert_eq!(udp_ecn(EcnCodepoint::Ect1), quinn_udp::EcnCodepoint::Ect1);
    assert_eq!(udp_ecn(EcnCodepoint::Ce), quinn_udp::EcnCodepoint::Ce);
    let w1_state: Arc<ProtoTestWaker> = Arc::new(ProtoTestWaker(AtomicUsize::new(0)));
    let w2_state: Arc<ProtoTestWaker> = Arc::new(ProtoTestWaker(AtomicUsize::new(0)));
    let w1: Waker = Waker::from(Arc::clone(&w1_state));
    let w2: Waker = Waker::from(Arc::clone(&w2_state));
    let mut slot: Option<Waker> = None;
    store_waker(&mut slot, &w1);
    store_waker(&mut slot, &w1);
    store_waker(&mut slot, &w2);
    assert!(slot.as_ref().unwrap().will_wake(&w2));
    wake_if_external(w1.clone(), &w1);
    assert_eq!(w1_state.0.load(sync::atomic::Ordering::SeqCst), 0);
    wake_if_external(w1.clone(), &w2);
    assert_eq!(w1_state.0.load(sync::atomic::Ordering::SeqCst), 1);
    let dest: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
    let tx_single: Transmit = Transmit {
        destination: dest,
        ecn: None,
        size: 1200,
        segment_size: None,
        src_ip: None,
    };
    assert_eq!(transmit_datagram_count(&tx_single), 1);
    let tx_gso: Transmit = Transmit {
        destination: dest,
        ecn: None,
        size: 3000,
        segment_size: Some(1200),
        src_ip: None,
    };
    assert_eq!(transmit_datagram_count(&tx_gso), 3);
    let now: time::Instant = time::Instant::now();
    let later: time::Instant = now + Duration::from_secs(10);
    let much_later: time::Instant = now + Duration::from_secs(20);
    assert_eq!(
        select_next_deadline(Some(later), Some(much_later)),
        Some(later)
    );
    assert_eq!(select_next_deadline(Some(later), None), Some(later));
    assert_eq!(
        select_next_deadline(None, Some(much_later)),
        Some(much_later)
    );
    assert_eq!(select_next_deadline(None, None), None);
    let mut timer: Option<Pin<Box<Sleep>>> = None;
    let mut armed: Option<time::Instant> = None;
    let mut cx: task::Context<'_> = task::Context::from_waker(&w2);
    arm_conn_timer(&mut timer, &mut armed, None, now, &mut cx);
    assert!(armed.is_none());
    arm_conn_timer(&mut timer, &mut armed, Some(later), now, &mut cx);
    assert_eq!(armed, Some(later));
    arm_conn_timer(&mut timer, &mut armed, Some(much_later), now, &mut cx);
    assert_eq!(armed, Some(later));
    let sooner: time::Instant = now + Duration::from_secs(5);
    arm_conn_timer(&mut timer, &mut armed, Some(sooner), now, &mut cx);
    assert_eq!(armed, Some(sooner));
    let expired: time::Instant = now - Duration::from_millis(50);
    arm_conn_timer(&mut timer, &mut armed, Some(expired), now, &mut cx);
    assert!(armed.is_none());
    assert!(w2_state.0.load(sync::atomic::Ordering::SeqCst) >= 1);
    arm_conn_timer(&mut timer, &mut armed, Some(later), now, &mut cx);
    let after_later: time::Instant = later + Duration::from_secs(1);
    arm_conn_timer(
        &mut timer,
        &mut armed,
        Some(much_later),
        after_later,
        &mut cx,
    );
    assert_eq!(armed, Some(much_later));
    let short_dl: time::Instant = time::Instant::now() + Duration::from_millis(2);
    arm_conn_timer(
        &mut timer,
        &mut armed,
        Some(short_dl),
        time::Instant::now(),
        &mut cx,
    );
    sleep(Duration::from_millis(10)).await;
    arm_conn_timer(&mut timer, &mut armed, Some(much_later), now, &mut cx);
    assert_eq!(armed, Some(much_later));
}

#[tokio::test]
async fn test_h3_proto_recv_slab_ring_udp_and_inbox_helpers() {
    let mut big_slabs: [BytesMut; H3_RECV_SLAB_COUNT] =
        array::from_fn(|_: usize| BytesMut::with_capacity(H3_RECV_SLAB_CAPACITY));
    let mut big_idx: usize = 0;
    let big_pkt: Vec<u8> = vec![0x5Au8; H3_RECV_SLAB_CAPACITY - 16];
    let first_chunk: BytesMut = copy_into_recv_slab_ring(&mut big_slabs, &mut big_idx, &big_pkt);
    assert_eq!(big_idx, 0);
    let second_chunk: BytesMut = copy_into_recv_slab_ring(&mut big_slabs, &mut big_idx, &big_pkt);
    assert_eq!(big_idx, 1);
    drop(first_chunk);
    let mut keep_big: Vec<BytesMut> = vec![second_chunk];
    for _ in 2..H3_RECV_SLAB_COUNT {
        keep_big.push(copy_into_recv_slab_ring(
            &mut big_slabs,
            &mut big_idx,
            &big_pkt,
        ));
    }
    let reclaimed_chunk: BytesMut =
        copy_into_recv_slab_ring(&mut big_slabs, &mut big_idx, &big_pkt);
    assert_eq!(reclaimed_chunk.len(), big_pkt.len());
    drop(keep_big);
    drop(reclaimed_chunk);
    let mut slabs: [BytesMut; H3_RECV_SLAB_COUNT] =
        array::from_fn(|_: usize| BytesMut::with_capacity(64));
    let mut active_idx: usize = 0;
    let chunk0: BytesMut = copy_into_recv_slab_ring(&mut slabs, &mut active_idx, &[1u8; 40]);
    assert_eq!(chunk0.len(), 40);
    assert_eq!(active_idx, 0);
    let chunk1: BytesMut = copy_into_recv_slab_ring(&mut slabs, &mut active_idx, &[2u8; 40]);
    assert_eq!(chunk1.len(), 40);
    assert_eq!(active_idx, 1);
    drop(chunk0);
    let mut held: Vec<BytesMut> = vec![chunk1];
    for slab in &mut slabs {
        *slab = BytesMut::with_capacity(64);
    }
    active_idx = 0;
    held.push(copy_into_recv_slab_ring(
        &mut slabs,
        &mut active_idx,
        &[3u8; 40],
    ));
    let s1_keep: BytesMut = copy_into_recv_slab_ring(&mut slabs, &mut active_idx, &[4u8; 40]);
    assert_eq!(active_idx, 1);
    active_idx = 0;
    let from_s2: BytesMut = copy_into_recv_slab_ring(&mut slabs, &mut active_idx, &[5u8; 40]);
    assert_eq!(active_idx, 2);
    held.push(s1_keep);
    held.push(from_s2);
    for _ in 0..(H3_RECV_SLAB_COUNT * 2) {
        held.push(copy_into_recv_slab_ring(
            &mut slabs,
            &mut active_idx,
            &[6u8; 40],
        ));
    }
    assert!(!held.is_empty());
    let std_rx: net::UdpSocket =
        net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let rx_addr: SocketAddr = std_rx.local_addr().unwrap();
    let std_tx: net::UdpSocket =
        net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    std_tx.set_nonblocking(true).unwrap();
    let tx_local: SocketAddr = std_tx.local_addr().unwrap();
    let udp_state: UdpSocketState = UdpSocketState::new((&std_tx).into()).unwrap();
    let udp: H3SharedUdp = H3SharedUdp {
        socket: UdpSocket::from_std(std_tx).unwrap(),
        udp_state,
        local_addr: tx_local,
        max_gso: 1,
        default_ecn: None,
        tx_queue: new_h3_tx_queue(),
    };
    let payload: [u8; 8] = [0xAA; 8];
    let tx_fast: Transmit = Transmit {
        destination: rx_addr,
        ecn: None,
        size: payload.len(),
        segment_size: None,
        src_ip: None,
    };
    assert!(try_send_udp(&udp, &tx_fast, &payload).is_ok());
    let tx_seg: Transmit = Transmit {
        destination: rx_addr,
        ecn: None,
        size: payload.len(),
        segment_size: Some(8),
        src_ip: None,
    };
    let _: io::Result<()> = try_send_udp(&udp, &tx_seg, &payload);
    let tx_src: Transmit = Transmit {
        destination: rx_addr,
        ecn: None,
        size: payload.len(),
        segment_size: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    };
    assert!(try_send_udp(&udp, &tx_src, &payload).is_ok());
    let tx_src_mismatch: Transmit = Transmit {
        destination: rx_addr,
        ecn: None,
        size: payload.len(),
        segment_size: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
    };
    let _: io::Result<()> = try_send_udp(&udp, &tx_src_mismatch, &payload);
    let std_unspec: net::UdpSocket =
        net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).unwrap();
    std_unspec.set_nonblocking(true).unwrap();
    let unspec_local: SocketAddr = std_unspec.local_addr().unwrap();
    let unspec_state: UdpSocketState = UdpSocketState::new((&std_unspec).into()).unwrap();
    let unspec_udp: H3SharedUdp = H3SharedUdp {
        socket: UdpSocket::from_std(std_unspec).unwrap(),
        udp_state: unspec_state,
        local_addr: unspec_local,
        max_gso: 1,
        default_ecn: Some(EcnCodepoint::Ect0),
        tx_queue: new_h3_tx_queue(),
    };
    let tx_unspec_src: Transmit = Transmit {
        destination: rx_addr,
        ecn: Some(EcnCodepoint::Ect0),
        size: payload.len(),
        segment_size: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    };
    let _: io::Result<()> = try_send_udp(&unspec_udp, &tx_unspec_src, &payload);
    let tx_ecn: Transmit = Transmit {
        destination: rx_addr,
        ecn: Some(EcnCodepoint::Ect0),
        size: payload.len(),
        segment_size: None,
        src_ip: None,
    };
    let _: io::Result<()> = try_send_udp(&udp, &tx_ecn, &payload);
    let std_v6_send: net::UdpSocket =
        net::UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).unwrap();
    std_v6_send.set_nonblocking(true).unwrap();
    let v6_send_addr: SocketAddr = std_v6_send.local_addr().unwrap();
    let v6_send_state: UdpSocketState = UdpSocketState::new((&std_v6_send).into()).unwrap();
    let v6_udp: H3SharedUdp = H3SharedUdp {
        socket: UdpSocket::from_std(std_v6_send).unwrap(),
        udp_state: v6_send_state,
        local_addr: v6_send_addr,
        max_gso: 1,
        default_ecn: None,
        tx_queue: new_h3_tx_queue(),
    };
    let tx_v6: Transmit = Transmit {
        destination: v6_send_addr,
        size: payload.len(),
        ecn: None,
        segment_size: None,
        src_ip: None,
    };
    assert!(try_send_udp(&v6_udp, &tx_v6, &payload).is_ok());
    let tx_v6_second: Transmit = Transmit {
        destination: v6_send_addr,
        size: payload.len(),
        ecn: None,
        segment_size: None,
        src_ip: None,
    };
    let v6_batch: [H3TxQueued; 2] = [
        H3TxQueued {
            transmit: tx_v6,
            offset: 0,
        },
        H3TxQueued {
            transmit: tx_v6_second,
            offset: 0,
        },
    ];
    assert!(try_send_udp_batch(&v6_udp, &v6_batch, &payload).is_ok());
    send_optional_udp(&udp, None, &payload);
    send_optional_udp(&udp, Some(&tx_fast), &payload);
    let inbox: H3ConnInbox = H3ConnInbox {
        state: Mutex::new(H3ConnInboxState {
            events: Vec::new(),
            force_close: false,
            notified: false,
            waker: None,
            last_recv_time: None,
        }),
    };
    signal_conn_close(&inbox);
    let w_state: Arc<ProtoTestWaker> = Arc::new(ProtoTestWaker(AtomicUsize::new(0)));
    let waker: Waker = Waker::from(Arc::clone(&w_state));
    inbox.state.lock().unwrap().waker = Some(waker.clone());
    signal_conn_close(&inbox);
    assert_eq!(w_state.0.load(sync::atomic::Ordering::SeqCst), 1);
    let (mut srv_ep_ev, _, _, _, _, mut cl_conn_ev): (
        Endpoint,
        Endpoint,
        ConnectionHandle,
        Connection,
        ConnectionHandle,
        Connection,
    ) = build_in_memory_proto_pair(4, 16_384);
    let s_ev: StreamId = cl_conn_ev.streams().open(Dir::Bi).unwrap();
    let _: usize = cl_conn_ev.send_stream(s_ev).write(b"ev").unwrap();
    let mut tx_ev_buf: Vec<u8> = Vec::with_capacity(2048);
    let tx_ev: Transmit = cl_conn_ev
        .poll_transmit(time::Instant::now(), 1, &mut tx_ev_buf)
        .unwrap();
    let mut resp_ev_buf: Vec<u8> = Vec::with_capacity(2048);
    let conn_ev: ConnectionEvent = match srv_ep_ev.handle(
        time::Instant::now(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5433),
        None,
        None,
        BytesMut::from(&tx_ev_buf[..tx_ev.size]),
        &mut resp_ev_buf,
    ) {
        Some(DatagramEvent::ConnectionEvent(_, ev)) => ev,
        _ => panic!("expected connection event"),
    };
    push_conn_event(&inbox, conn_ev);
    let (_, _, _, mut srv_conn2, _, _): (
        Endpoint,
        Endpoint,
        ConnectionHandle,
        Connection,
        ConnectionHandle,
        Connection,
    ) = build_in_memory_proto_pair(4, 16_384);
    srv_conn2.close(
        time::Instant::now(),
        VarInt::from_u32(0),
        Bytes::from_static(b"bye"),
    );
    let std_v6_udp: net::UdpSocket =
        net::UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).unwrap();
    std_v6_udp.set_nonblocking(true).unwrap();
    let v6_local: SocketAddr = std_v6_udp.local_addr().unwrap();
    let v6_state: UdpSocketState = UdpSocketState::new((&std_v6_udp).into()).unwrap();
    let bad_udp: H3SharedUdp = H3SharedUdp {
        socket: UdpSocket::from_std(std_v6_udp).unwrap(),
        udp_state: v6_state,
        local_addr: v6_local,
        max_gso: 1,
        default_ecn: None,
        tx_queue: new_h3_tx_queue(),
    };
    let mut tx_scratch: H3ConnTxScratch = H3ConnTxScratch {
        send_buf: Vec::new(),
        second_buf: Vec::new(),
        metas: Vec::new(),
        payloads: Vec::new(),
    };
    flush_conn_transmits(
        &mut srv_conn2,
        time::Instant::now(),
        &bad_udp,
        &mut tx_scratch,
    );
    let mut w_slot: Option<Waker> = None;
    wake_slot_if_external(&mut w_slot, &waker);
    w_slot = Some(waker.clone());
    wake_slot_if_external(&mut w_slot, &waker);
    assert!(w_slot.is_some());
    let w_other_state: Arc<ProtoTestWaker> = Arc::new(ProtoTestWaker(AtomicUsize::new(0)));
    let w_other: Waker = Waker::from(Arc::clone(&w_other_state));
    wake_slot_if_external(&mut w_slot, &w_other);
    assert!(w_slot.is_none());
    let mut conns: Vec<Option<H3EndpointConn>> = Vec::new();
    let inbox_arc: Arc<H3ConnInbox> = Arc::new(H3ConnInbox {
        state: Mutex::new(H3ConnInboxState {
            events: Vec::new(),
            force_close: false,
            notified: false,
            waker: Some(w_other.clone()),
            last_recv_time: None,
        }),
    });
    insert_endpoint_conn(&mut conns, ConnectionHandle(1), Arc::clone(&inbox_arc));
    insert_endpoint_conn(&mut conns, ConnectionHandle(0), Arc::clone(&inbox_arc));
    let mut dirty: Vec<usize> = Vec::new();
    let make_conn_ev: fn() -> ConnectionEvent = || -> ConnectionEvent {
        let (mut ep_tmp, _, _, _, _, mut cl_tmp): (
            Endpoint,
            Endpoint,
            ConnectionHandle,
            Connection,
            ConnectionHandle,
            Connection,
        ) = build_in_memory_proto_pair(4, 16_384);
        let sid: StreamId = cl_tmp.streams().open(Dir::Bi).unwrap();
        let _: usize = cl_tmp.send_stream(sid).write(b"x").unwrap();
        let mut tb: Vec<u8> = Vec::with_capacity(2048);
        let tx_tmp: Transmit = cl_tmp
            .poll_transmit(time::Instant::now(), 1, &mut tb)
            .unwrap();
        let mut rb: Vec<u8> = Vec::with_capacity(2048);
        match ep_tmp.handle(
            time::Instant::now(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5433),
            None,
            None,
            BytesMut::from(&tb[..tx_tmp.size]),
            &mut rb,
        ) {
            Some(DatagramEvent::ConnectionEvent(_, ev)) => ev,
            _ => panic!("expected event"),
        }
    };
    stage_conn_event(&mut conns, &mut dirty, ConnectionHandle(99), make_conn_ev());
    stage_conn_event(&mut conns, &mut dirty, ConnectionHandle(1), make_conn_ev());
    stage_conn_event(&mut conns, &mut dirty, ConnectionHandle(1), make_conn_ev());
    flush_staged_conn_events(&mut conns, &mut dirty, time::Instant::now());
    assert_eq!(inbox_arc.state.lock().unwrap().events.len(), 2);
    assert_eq!(w_other_state.0.load(sync::atomic::Ordering::SeqCst), 1);
    stage_conn_event(&mut conns, &mut dirty, ConnectionHandle(1), make_conn_ev());
    dirty.push(99);
    flush_staged_conn_events(&mut conns, &mut dirty, time::Instant::now());
    assert_eq!(inbox_arc.state.lock().unwrap().events.len(), 3);
    assert_eq!(w_other_state.0.load(sync::atomic::Ordering::SeqCst), 1);
    inbox_arc.state.lock().unwrap().notified = false;
    push_conn_event_by_handle(&conns, ConnectionHandle(99), make_conn_ev());
    push_conn_event_by_handle(&conns, ConnectionHandle(0), make_conn_ev());
    assert_eq!(w_other_state.0.load(sync::atomic::Ordering::SeqCst), 2);
    push_conn_event_by_handle(&conns, ConnectionHandle(0), make_conn_ev());
    assert_eq!(w_other_state.0.load(sync::atomic::Ordering::SeqCst), 2);
    inbox_arc.state.lock().unwrap().waker = None;
    inbox_arc.state.lock().unwrap().notified = false;
    push_conn_event_by_handle(&conns, ConnectionHandle(0), make_conn_ev());
    stage_conn_event(&mut conns, &mut dirty, ConnectionHandle(1), make_conn_ev());
    inbox_arc.state.lock().unwrap().notified = false;
    flush_staged_conn_events(&mut conns, &mut dirty, time::Instant::now());
    remove_endpoint_conn(&mut conns, ConnectionHandle(99));
    remove_endpoint_conn(&mut conns, ConnectionHandle(1));
    assert!(conns[1].is_none());
    drain_tx_queue(&udp);
    {
        let mut q: MutexGuard<'_, H3TxQueueState> = udp.tx_queue.lock().unwrap();
        q.flushing = true;
        q.payloads.extend_from_slice(&payload);
        q.metas.push(H3TxQueued {
            transmit: Transmit {
                destination: rx_addr,
                ecn: None,
                size: payload.len(),
                segment_size: None,
                src_ip: None,
            },
            offset: 0,
        });
    }
    drain_tx_queue(&udp);
    assert!(!udp.tx_queue.lock().unwrap().flushing);
    {
        let mut q: MutexGuard<'_, H3TxQueueState> = bad_udp.tx_queue.lock().unwrap();
        q.flushing = true;
        q.payloads.extend_from_slice(&payload);
        q.metas.push(H3TxQueued {
            transmit: Transmit {
                destination: rx_addr,
                ecn: None,
                size: payload.len(),
                segment_size: None,
                src_ip: None,
            },
            offset: 0,
        });
    }
    drain_tx_queue(&bad_udp);
    assert!(!bad_udp.tx_queue.lock().unwrap().flushing);
    let (_, _, _, mut srv_conn3, _, _): (
        Endpoint,
        Endpoint,
        ConnectionHandle,
        Connection,
        ConnectionHandle,
        Connection,
    ) = build_in_memory_proto_pair(4, 16_384);
    srv_conn3.close(
        time::Instant::now(),
        VarInt::from_u32(0),
        Bytes::from_static(b"bye2"),
    );
    udp.tx_queue.lock().unwrap().flushing = true;
    flush_conn_transmits(&mut srv_conn3, time::Instant::now(), &udp, &mut tx_scratch);
    assert_eq!(udp.tx_queue.lock().unwrap().metas.len(), 1);
    {
        let mut q: MutexGuard<'_, H3TxQueueState> = udp.tx_queue.lock().unwrap();
        while q.metas.len() < H3_TX_QUEUE_MAX_PACKETS {
            q.metas.push(H3TxQueued {
                transmit: Transmit {
                    destination: rx_addr,
                    ecn: None,
                    size: 0,
                    segment_size: None,
                    src_ip: None,
                },
                offset: 0,
            });
        }
    }
    let (_, _, _, mut srv_conn4, _, _): (
        Endpoint,
        Endpoint,
        ConnectionHandle,
        Connection,
        ConnectionHandle,
        Connection,
    ) = build_in_memory_proto_pair(4, 16_384);
    srv_conn4.close(
        time::Instant::now(),
        VarInt::from_u32(0),
        Bytes::from_static(b"bye3"),
    );
    flush_conn_transmits(&mut srv_conn4, time::Instant::now(), &udp, &mut tx_scratch);
    drain_tx_queue(&udp);
    {
        let (_, _, _, mut srv_multi_room, _, _): (
            Endpoint,
            Endpoint,
            ConnectionHandle,
            Connection,
            ConnectionHandle,
            Connection,
        ) = build_in_memory_proto_pair(4, 16_384);
        let multi_id: StreamId = srv_multi_room.streams().open(Dir::Uni).unwrap();
        let big_payload: Vec<u8> = vec![b'M'; 4096];
        let _: usize = srv_multi_room
            .send_stream(multi_id)
            .write(&big_payload)
            .unwrap();
        udp.tx_queue.lock().unwrap().flushing = true;
        flush_conn_transmits(
            &mut srv_multi_room,
            time::Instant::now(),
            &udp,
            &mut tx_scratch,
        );
        assert!(udp.tx_queue.lock().unwrap().metas.len() >= 2);
        {
            let mut q: MutexGuard<'_, H3TxQueueState> = udp.tx_queue.lock().unwrap();
            while q.metas.len() < H3_TX_QUEUE_MAX_PACKETS {
                q.metas.push(H3TxQueued {
                    transmit: Transmit {
                        destination: rx_addr,
                        ecn: None,
                        size: 0,
                        segment_size: None,
                        src_ip: None,
                    },
                    offset: 0,
                });
            }
        }
        let (_, _, _, mut srv_multi_full, _, _): (
            Endpoint,
            Endpoint,
            ConnectionHandle,
            Connection,
            ConnectionHandle,
            Connection,
        ) = build_in_memory_proto_pair(4, 16_384);
        let full_id: StreamId = srv_multi_full.streams().open(Dir::Uni).unwrap();
        let _: usize = srv_multi_full
            .send_stream(full_id)
            .write(&big_payload)
            .unwrap();
        flush_conn_transmits(
            &mut srv_multi_full,
            time::Instant::now(),
            &udp,
            &mut tx_scratch,
        );
        drain_tx_queue(&udp);
    }
    #[cfg(target_os = "macos")]
    {
        let mut storage_v4: sockaddr_storage = unsafe { mem::zeroed() };
        let sin4: &mut sockaddr_in =
            unsafe { &mut *ptr::from_mut(&mut storage_v4).cast::<sockaddr_in>() };
        sin4.sin_family = AF_INET as u8;
        sin4.sin_port = 4433u16.to_be();
        sin4.sin_addr.s_addr = u32::from(Ipv4Addr::LOCALHOST).to_be();
        assert_eq!(
            decode_macos_sockaddr(&storage_v4),
            Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4433)))
        );
        let mut storage_v6: sockaddr_storage = unsafe { mem::zeroed() };
        let sin6: &mut sockaddr_in6 =
            unsafe { &mut *ptr::from_mut(&mut storage_v6).cast::<sockaddr_in6>() };
        sin6.sin6_family = AF_INET6 as u8;
        sin6.sin6_port = 8443u16.to_be();
        sin6.sin6_addr.s6_addr = Ipv6Addr::LOCALHOST.octets();
        assert_eq!(
            decode_macos_sockaddr(&storage_v6),
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::LOCALHOST,
                8443,
                0,
                0
            )))
        );
        let storage_unknown: sockaddr_storage = unsafe { mem::zeroed() };
        assert_eq!(decode_macos_sockaddr(&storage_unknown), None);
    }
    let batch_items: Vec<H3TxQueued> = vec![
        H3TxQueued {
            transmit: Transmit {
                destination: rx_addr,
                ecn: None,
                size: payload.len(),
                segment_size: None,
                src_ip: None,
            },
            offset: 0,
        },
        H3TxQueued {
            transmit: Transmit {
                destination: rx_addr,
                ecn: Some(EcnCodepoint::Ect1),
                size: payload.len(),
                segment_size: None,
                src_ip: None,
            },
            offset: 0,
        },
        H3TxQueued {
            transmit: Transmit {
                destination: rx_addr,
                ecn: None,
                size: payload.len(),
                segment_size: None,
                src_ip: None,
            },
            offset: 0,
        },
    ];
    assert!(try_send_udp_batch(&udp, &batch_items, &payload).is_ok());
    let fallback_first: Vec<H3TxQueued> = vec![
        H3TxQueued {
            transmit: Transmit {
                destination: rx_addr,
                ecn: Some(EcnCodepoint::Ect1),
                size: payload.len(),
                segment_size: None,
                src_ip: None,
            },
            offset: 0,
        },
        H3TxQueued {
            transmit: Transmit {
                destination: rx_addr,
                ecn: None,
                size: payload.len(),
                segment_size: None,
                src_ip: None,
            },
            offset: 0,
        },
    ];
    assert!(try_send_udp_batch(&udp, &fallback_first, &payload).is_ok());
    let bad_batch: Vec<H3TxQueued> = vec![
        H3TxQueued {
            transmit: Transmit {
                destination: rx_addr,
                ecn: None,
                size: payload.len(),
                segment_size: None,
                src_ip: None,
            },
            offset: 0,
        },
        H3TxQueued {
            transmit: Transmit {
                destination: rx_addr,
                ecn: None,
                size: payload.len(),
                segment_size: None,
                src_ip: None,
            },
            offset: 0,
        },
    ];
    assert!(try_send_udp_batch(&bad_udp, &bad_batch, &payload).is_err());
}

#[tokio::test]
async fn test_h3_proto_cell_contention_and_stream_edge_cases() {
    let (mut srv_ep, mut cl_ep, srv_ch, srv_conn, cl_ch, mut cl_conn): (
        Endpoint,
        Endpoint,
        ConnectionHandle,
        Connection,
        ConnectionHandle,
        Connection,
    ) = build_in_memory_proto_pair(0, 4096);
    let cell: Arc<H3ConnCell> = Arc::new(H3ConnCell::new(srv_conn));
    let conn: H3QuicConn = H3QuicConn::from_cell(Arc::clone(&cell));
    {
        let owner: H3ConnOwnerGuard<'_> = cell.acquire_owner();
        let cell_bg: Arc<H3ConnCell> = Arc::clone(&cell);
        let bg: thread::JoinHandle<()> = thread::spawn(move || {
            let _bg_owner: H3ConnOwnerGuard<'_> = cell_bg.acquire_owner();
        });
        thread::sleep(Duration::from_millis(5));
        drop(owner);
        bg.join().unwrap();
    }
    assert!(conn.open_uni().is_err());
    let w_state: Arc<ProtoTestWaker> = Arc::new(ProtoTestWaker(AtomicUsize::new(0)));
    let waker: Waker = Waker::from(Arc::clone(&w_state));
    let mut cx: task::Context<'_> = task::Context::from_waker(&waker);
    let s1: StreamId = cl_conn.streams().open(Dir::Bi).unwrap();
    let big_payload: Vec<u8> = vec![0x42u8; 4096];
    let _: usize = cl_conn.send_stream(s1).write(&big_payload).unwrap();
    let _: Result<(), _> = cl_conn.send_stream(s1).finish();
    {
        let mut inner: H3ConnLockGuard<'_> = cell.lock();
        exchange_in_memory_packets(
            &mut srv_ep,
            &mut cl_ep,
            srv_ch,
            &mut inner.proto,
            cl_ch,
            &mut cl_conn,
        );
    }
    let srv_s1: StreamId = match conn.poll_accept_bi_id(&mut cx) {
        Poll::Ready(Ok(id)) => id,
        _ => panic!("expected s1"),
    };
    let mut recv1: H3QuicRecvStream = conn.recv_stream(srv_s1);
    let chunk1: Option<Chunk> = recv1.read_chunk(4096).await.unwrap();
    assert!(chunk1.is_some());
    recv1.stop(VarInt::from_u32(0));
    recv1.stop(VarInt::from_u32(0));
    let s2: StreamId = cl_conn.streams().open(Dir::Bi).unwrap();
    let _: usize = cl_conn.send_stream(s2).write(&big_payload).unwrap();
    let _: Result<(), _> = cl_conn.send_stream(s2).finish();
    {
        let mut inner: H3ConnLockGuard<'_> = cell.lock();
        exchange_in_memory_packets(
            &mut srv_ep,
            &mut cl_ep,
            srv_ch,
            &mut inner.proto,
            cl_ch,
            &mut cl_conn,
        );
    }
    let srv_s2: StreamId = match conn.poll_accept_bi_id(&mut cx) {
        Poll::Ready(Ok(id)) => id,
        _ => panic!("expected s2"),
    };
    let mut recv2: H3QuicRecvStream = conn.recv_stream(srv_s2);
    let mut bufs: [Bytes; 4] = [Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new()];
    let mut total_s2: usize = 0;
    loop {
        match recv2.poll_read_chunks_with_fin(&mut cx, &mut bufs) {
            Poll::Ready(Ok((n, fin))) => {
                for item in bufs.iter().take(n) {
                    total_s2 += item.len();
                }
                if fin {
                    break;
                }
            }
            _ => panic!("expected ready chunks on s2"),
        }
    }
    assert_eq!(total_s2, 4096);
    assert!(matches!(
        recv2.poll_read_chunks_with_fin(&mut cx, &mut bufs),
        Poll::Ready(Ok((0, true)))
    ));
    assert!(matches!(
        poll_read_chunks_with_fin_cell(&cell, srv_s2, &mut cx, &mut bufs),
        Poll::Ready(Ok((0, true)))
    ));
    let mut send2a: H3QuicSendStream = conn.send_stream(srv_s2);
    send2a.finish();
    let mut send2b: H3QuicSendStream = conn.send_stream(srv_s2);
    let mut one_chunk: [Bytes; 1] = [Bytes::from_static(b"x")];
    assert!(matches!(
        send2b.poll_write_chunks(&mut cx, &mut one_chunk),
        Poll::Ready(Err(_))
    ));
    let mut closed_single: [Bytes; 1] = [Bytes::from_static(b"x")];
    assert!(matches!(
        send2b.poll_write_single_chunk_and_finish(&mut cx, &mut closed_single),
        Poll::Ready(Err(_))
    ));
    assert!(send2b.write_all(b"x").await.is_err());
    let s3: StreamId = cl_conn.streams().open(Dir::Bi).unwrap();
    let _: usize = cl_conn.send_stream(s3).write(b"hi").unwrap();
    let _: Result<(), _> = cl_conn.recv_stream(s3).stop(VarInt::from_u32(7));
    {
        let mut inner: H3ConnLockGuard<'_> = cell.lock();
        exchange_in_memory_packets(
            &mut srv_ep,
            &mut cl_ep,
            srv_ch,
            &mut inner.proto,
            cl_ch,
            &mut cl_conn,
        );
    }
    let srv_s3: StreamId = match conn.poll_accept_bi_id(&mut cx) {
        Poll::Ready(Ok(id)) => id,
        _ => panic!("expected s3"),
    };
    let mut send3: H3QuicSendStream = conn.send_stream(srv_s3);
    let mut stopped_single: [Bytes; 1] = [Bytes::from_static(b"y")];
    assert!(matches!(
        send3.poll_write_single_chunk_and_finish(&mut cx, &mut stopped_single),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        poll_read_chunks_with_fin_cell(&cell, srv_s3, &mut cx, &mut bufs),
        Poll::Ready(Ok((1, false)))
    ));
    conn.close(VarInt::from_u32(0), b"closed");
    assert!(matches!(
        conn.poll_accept_bi_id(&mut cx),
        Poll::Ready(Err(_))
    ));
    let mut closed_conn_single: [Bytes; 1] = [Bytes::from_static(b"z")];
    assert!(matches!(
        send3.poll_write_single_chunk_and_finish(&mut cx, &mut closed_conn_single),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        poll_read_chunks_with_fin_cell(&cell, srv_s3, &mut cx, &mut bufs),
        Poll::Ready(Err(_))
    ));
}

#[tokio::test]
async fn test_h3_proto_endpoint_live_edge_cases() {
    let server: Server = Server::default();
    let mut rcfg: RequestConfig = RequestConfig::default();
    rcfg.set_read_timeout_ms(50);
    let pipeline: CompiledPipeline = CompiledPipeline::from_server(&server);
    let env: ConnectionEnv = ConnectionEnv {
        shared: Arc::new(ConnectionShared {
            server,
            pipeline,
            request_config: rcfg,
            protocol: ServerProtocol::Http3,
            tls_config: None,
        }),
    };
    let tls: TlsConfig = TlsConfig::new(
        proto_test_fixture("leaf-chain.pem")
            .to_string_lossy()
            .to_string(),
        proto_test_fixture("leaf.key").to_string_lossy().to_string(),
    );
    let srv_tls: Arc<rustls::ServerConfig> =
        build_server_tls_config(&tls, b"h3", &[&TLS13]).unwrap();
    let quic_srv: Arc<QuicServerConfig> = build_quic_server_config(srv_tls).unwrap();
    let mut ep_set: QuicEndpointSet = create_quic_endpoint_set(
        quic_srv,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .unwrap();
    let h3_ep: H3QuicEndpoint = ep_set.endpoints.remove(0);
    let server_addr: SocketAddr = h3_ep.udp.local_addr;
    let burst_udp: net::UdpSocket =
        net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let garbage: [u8; 4] = [0x01, 0x02, 0x03, 0x04];
    for _ in 0..320 {
        let _: usize = burst_udp.send_to(&garbage, server_addr).unwrap();
    }
    let (shutdown_tx, shutdown_rx): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let ep_task: JoinHandle<()> = spawn(drive_h3_proto_endpoint(env, h3_ep, shutdown_rx));
    let raw_udp: UdpSocket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let mut vn_probe: Vec<u8> = vec![0u8; 1200];
    vn_probe[0] = 0xC0;
    vn_probe[1] = 0x1A;
    vn_probe[2] = 0x2A;
    vn_probe[3] = 0x3A;
    vn_probe[4] = 0x4A;
    vn_probe[5] = 8;
    vn_probe[14] = 8;
    let _: usize = raw_udp.send_to(&vn_probe, server_addr).await.unwrap();
    let mut vn_resp: [u8; 256] = [0u8; 256];
    let (vn_len, _): (usize, SocketAddr) =
        timeout(Duration::from_secs(2), raw_udp.recv_from(&mut vn_resp))
            .await
            .unwrap()
            .unwrap();
    assert!(vn_len >= 7);
    let mut roots: RootCertStore = RootCertStore::empty();
    let ca: CertificateDer<'static> =
        CertificateDer::from_pem_file(proto_test_fixture("ca.pem")).unwrap();
    roots.add(ca).unwrap();
    let mut cl_tls: ClientConfig =
        rustls::ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    cl_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_cl_proto: QuicClientConfig =
        QuicClientConfig::try_from(Arc::new(cl_tls.clone())).unwrap();
    let cl_proto_cfg: quinn_proto::ClientConfig =
        quinn_proto::ClientConfig::new(Arc::new(quic_cl_proto));
    let mut stall_ep: Endpoint =
        Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
    let (_, mut stall_conn): (ConnectionHandle, Connection) = stall_ep
        .connect(time::Instant::now(), cl_proto_cfg, server_addr, "localhost")
        .unwrap();
    let mut stall_buf: Vec<u8> = Vec::with_capacity(2048);
    if let Some(tx) = stall_conn.poll_transmit(time::Instant::now(), 1, &mut stall_buf) {
        let _: usize = raw_udp
            .send_to(&stall_buf[..tx.size], server_addr)
            .await
            .unwrap();
    }
    sleep(Duration::from_millis(120)).await;
    let quic_cl: QuicClientConfig = QuicClientConfig::try_from(Arc::new(cl_tls)).unwrap();
    let mut cl_ep: quinn::Endpoint =
        quinn::Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    cl_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_cl)));
    let live_conn: quinn::Connection = cl_ep
        .connect(server_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv): (quinn::SendStream, quinn::RecvStream) =
        live_conn.open_bi().await.unwrap();
    let mut req_frame: Vec<u8> = Vec::new();
    let hdr: Vec<u8> = vec![
        0x00, 0x00, 0xD1, 0xD7, 0xC1, 0x50, 0x09, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's',
        b't',
    ];
    req_frame.push(0x01);
    req_frame.push(hdr.len() as u8);
    req_frame.extend_from_slice(&hdr);
    send.write_all(&req_frame).await.unwrap();
    send.finish().unwrap();
    let _: Result<(), _> = recv.stop(VarInt::from_u32(0));
    sleep(Duration::from_millis(50)).await;
    let _: Result<(), _> = shutdown_tx.send(());
    ep_task.await.unwrap();
    cl_ep.close(VarInt::from_u32(0), b"done");
    let srv_tls_unspec: Arc<rustls::ServerConfig> =
        build_server_tls_config(&tls, b"h3", &[&TLS13]).unwrap();
    let quic_srv_unspec: Arc<QuicServerConfig> = build_quic_server_config(srv_tls_unspec).unwrap();
    let mut unspec_set: QuicEndpointSet = create_quic_endpoint_set(
        quic_srv_unspec,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    )
    .unwrap();
    let unspec_ep: H3QuicEndpoint = unspec_set.endpoints.remove(0);
    let unspec_port: u16 = unspec_ep.udp.local_addr.port();
    let server_unspec: Server = Server::default();
    let pipeline_unspec: CompiledPipeline = CompiledPipeline::from_server(&server_unspec);
    let env_unspec: ConnectionEnv = ConnectionEnv {
        shared: Arc::new(ConnectionShared {
            server: server_unspec,
            pipeline: pipeline_unspec,
            request_config: RequestConfig::default(),
            protocol: ServerProtocol::Http3,
            tls_config: None,
        }),
    };
    let (unspec_tx, unspec_rx): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let unspec_task: JoinHandle<()> =
        spawn(drive_h3_proto_endpoint(env_unspec, unspec_ep, unspec_rx));
    let _: usize = raw_udp
        .send_to(
            &[0x01, 0x02, 0x03, 0x04],
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), unspec_port),
        )
        .await
        .unwrap();
    sleep(Duration::from_millis(30)).await;
    let _: Result<(), _> = unspec_tx.send(());
    unspec_task.await.unwrap();
    let mut single_buf: BytesMut = BytesMut::from(&b"hello"[..]);
    let whole: BytesMut = take_udp_datagram_chunk(&mut single_buf, 16);
    assert_eq!(whole.as_ref(), b"hello");
    assert!(single_buf.is_empty());
    let mut multi_buf: BytesMut = BytesMut::from(&b"abcdef"[..]);
    let first_half: BytesMut = take_udp_datagram_chunk(&mut multi_buf, 3);
    assert_eq!(first_half.as_ref(), b"abc");
    assert_eq!(multi_buf.as_ref(), b"def");

    let w_state: Arc<ProtoTestWaker> = Arc::new(ProtoTestWaker(AtomicUsize::new(0)));
    let cur_waker: Waker = Waker::from(Arc::clone(&w_state));
    let other_state: Arc<ProtoTestWaker> = Arc::new(ProtoTestWaker(AtomicUsize::new(0)));
    let other_waker: Waker = Waker::from(Arc::clone(&other_state));
    let mut blocked: HashMap<StreamId, Waker> = HashMap::new();
    let sid_a: StreamId = StreamId::from(VarInt::from_u32(0));
    let sid_b: StreamId = StreamId::from(VarInt::from_u32(4));
    wake_blocked_stream(&mut blocked, sid_a, &cur_waker);
    let _: Option<Waker> = blocked.insert(sid_a, other_waker);
    wake_blocked_stream(&mut blocked, sid_b, &cur_waker);
    assert_eq!(other_state.0.load(sync::atomic::Ordering::SeqCst), 0);
    wake_blocked_stream(&mut blocked, sid_a, &cur_waker);
    assert_eq!(other_state.0.load(sync::atomic::Ordering::SeqCst), 1);
}
