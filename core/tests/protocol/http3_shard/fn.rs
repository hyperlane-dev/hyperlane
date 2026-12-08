use super::*;

fn panic_entropy() -> ! {
    panic!("entropy failed")
}

fn shard_test_quic_config() -> Arc<QuicServerConfig> {
    let dir: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls");
    let tls: TlsConfig = TlsConfig::new(
        dir.join("leaf-chain.pem").to_string_lossy().to_string(),
        dir.join("leaf.key").to_string_lossy().to_string(),
    );
    let tls_cfg: Arc<rustls::ServerConfig> =
        build_server_tls_config(&tls, b"h3", &[&TLS13]).unwrap();
    build_quic_server_config(tls_cfg).unwrap()
}

fn make_queue_state() -> Arc<Mutex<ShardQueueState>> {
    Arc::new(Mutex::new(ShardQueueState {
        queue: VecDeque::new(),
        pool: Vec::new(),
        waker: None,
        closed: false,
    }))
}

#[test]
fn shard_cid_route_and_socket_full_coverage() {
    let mut cid_gen: ShardCidGenerator = ShardCidGenerator {
        shard_id: 1,
        shard_count: 4,
    };
    let cid: ConnectionId = cid_gen.generate_cid();
    assert_eq!(cid.len(), QUIC_SHARD_CID_LEN);
    assert_eq!(cid[0] % 4, 1);
    assert_eq!(cid_gen.cid_len(), QUIC_SHARD_CID_LEN);
    assert!(cid_gen.cid_lifetime().is_none());
    assert!(
        catch_unwind(|| {
            let _: ConnectionId = fill_shard_cid_bytes(&FailingSecureRandom, 0, 2, panic_entropy);
        })
        .is_err()
    );
    assert_eq!(route_quic_datagram(&[0x40, 3], 1), 0);
    assert_eq!(route_quic_datagram(&[], 4), 0);
    assert_eq!(route_quic_datagram(&[0x80, 0, 0, 0, 1, 0], 4), 0);
    assert_eq!(route_quic_datagram(&[0x80, 0, 0, 0, 1, 8, 5, 0], 4), 1);
    assert_eq!(route_quic_datagram(&[0x40, 7], 4), 3);
    let mock: Arc<MockAsyncUdpSocket> = Arc::new(MockAsyncUdpSocket::new(Vec::new()));
    let queue: Arc<Mutex<ShardQueueState>> = make_queue_state();
    let shard: Arc<ShardUdpSocket> = Arc::new(ShardUdpSocket {
        real_socket: Arc::clone(&mock) as Arc<dyn AsyncUdpSocket>,
        queue: Arc::clone(&queue),
    });
    assert!(!format!("{shard:?}").is_empty());
    let _: Pin<Box<dyn UdpPoller>> = Arc::clone(&shard).create_io_poller();
    assert!(shard.local_addr().is_ok());
    assert_eq!(shard.max_transmit_segments(), 4);
    assert_eq!(shard.max_receive_segments(), 1);
    assert!(!shard.may_fragment());
    let transmit: Transmit<'_> = Transmit {
        destination: mock.local,
        ecn: None,
        contents: b"hi",
        segment_size: None,
        src_ip: None,
    };
    assert!(shard.try_send(&transmit).is_ok());
    let waker1: Waker = Waker::from(Arc::new(DummyWake {
        wakes: AtomicUsize::new(0),
    }));
    let waker2: Waker = Waker::from(Arc::new(DummyWake {
        wakes: AtomicUsize::new(0),
    }));
    let mut cx1: task::Context<'_> = task::Context::from_waker(&waker1);
    let mut cx2: task::Context<'_> = task::Context::from_waker(&waker2);
    let mut empty_meta: [RecvMeta; 0] = [];
    assert!(matches!(
        shard.poll_recv(&mut cx1, &mut [], &mut empty_meta),
        Poll::Ready(Ok(0))
    ));
    let mut buf0: [u8; 64] = [0; 64];
    let mut buf1: [u8; 64] = [0; 64];
    let mut metas: [RecvMeta; 2] = [RecvMeta::default(), RecvMeta::default()];
    {
        let mut slices: [IoSliceMut<'_>; 2] =
            [IoSliceMut::new(&mut buf0), IoSliceMut::new(&mut buf1)];
        assert!(matches!(
            shard.poll_recv(&mut cx1, &mut slices, &mut metas),
            Poll::Pending
        ));
        assert!(matches!(
            shard.poll_recv(&mut cx1, &mut slices, &mut metas),
            Poll::Pending
        ));
        assert!(matches!(
            shard.poll_recv(&mut cx2, &mut slices, &mut metas),
            Poll::Pending
        ));
    }
    {
        let mut st: MutexGuard<'_, ShardQueueState> = queue.lock().unwrap();
        st.queue.push_back(ShardDatagram {
            data: vec![1u8; 16],
            meta: RecvMeta::default(),
        });
        st.queue.push_back(ShardDatagram {
            data: Vec::with_capacity(QUIC_DATAGRAM_INIT_CAP * 5),
            meta: RecvMeta::default(),
        });
    }
    {
        let mut received: usize = 0;
        while received < 2 {
            let mut slices: [IoSliceMut<'_>; 2] =
                [IoSliceMut::new(&mut buf0), IoSliceMut::new(&mut buf1)];
            match shard.poll_recv(&mut cx1, &mut slices, &mut metas) {
                Poll::Ready(Ok(n)) => {
                    assert!(n > 0);
                    received += n;
                }
                _ => panic!("expected queued datagram"),
            }
        }
    }
    {
        let mut st: MutexGuard<'_, ShardQueueState> = queue.lock().unwrap();
        st.pool = (0..QUIC_SHARD_POOL_CAP)
            .map(|_: usize| Vec::new())
            .collect();
        st.queue.push_back(ShardDatagram {
            data: vec![2u8; 8],
            meta: RecvMeta::default(),
        });
    }
    {
        let mut slices: [IoSliceMut<'_>; 2] =
            [IoSliceMut::new(&mut buf0), IoSliceMut::new(&mut buf1)];
        assert!(matches!(
            shard.poll_recv(&mut cx1, &mut slices, &mut metas),
            Poll::Ready(Ok(1))
        ));
    }
    {
        let mut st: MutexGuard<'_, ShardQueueState> = queue.lock().unwrap();
        st.closed = true;
    }
    {
        let mut slices: [IoSliceMut<'_>; 2] =
            [IoSliceMut::new(&mut buf0), IoSliceMut::new(&mut buf1)];
        assert!(matches!(
            shard.poll_recv(&mut cx1, &mut slices, &mut metas),
            Poll::Ready(Err(_))
        ));
    }
}

#[tokio::test]
async fn run_quic_shard_dispatcher_full_coverage() {
    let q0: Arc<Mutex<ShardQueueState>> = make_queue_state();
    let q1: Arc<Mutex<ShardQueueState>> = make_queue_state();
    {
        let mut st0: MutexGuard<'_, ShardQueueState> = q0.lock().unwrap();
        st0.waker = Some(Waker::noop().clone());
        st0.pool.push(Vec::with_capacity(QUIC_DATAGRAM_INIT_CAP));
    }
    let mock: Arc<MockAsyncUdpSocket> = Arc::new(MockAsyncUdpSocket::new(vec![
        MockUdpStep::Err(ErrorKind::Interrupted),
        MockUdpStep::Packets(vec![(Vec::new(), 0)]),
        MockUdpStep::Packets(vec![(vec![0x40, 0, 1, 2], 4)]),
        MockUdpStep::Packets(vec![(vec![0x40, 0, 1, 2, 0x40, 1, 3, 4], 4)]),
    ]));
    let (stop_tx, stop_rx): (Sender<()>, Receiver<()>) = channel(());
    let disp: JoinHandle<()> = spawn(run_quic_shard_dispatcher(
        Arc::clone(&mock) as Arc<dyn AsyncUdpSocket>,
        vec![Arc::clone(&q0), Arc::clone(&q1)],
        stop_rx,
    ));
    sleep(Duration::from_millis(15)).await;
    {
        let mut st0: MutexGuard<'_, ShardQueueState> = q0.lock().unwrap();
        st0.queue.clear();
        for _ in 0..QUIC_SHARD_QUEUE_CAP {
            st0.queue.push_back(ShardDatagram {
                data: Vec::new(),
                meta: RecvMeta::default(),
            });
        }
        st0.pool.push(Vec::with_capacity(QUIC_DATAGRAM_INIT_CAP));
    }
    let big_pkt: Vec<u8> = vec![0x40; QUIC_DATAGRAM_INIT_CAP * 5];
    mock.push_step(MockUdpStep::Packets(vec![(Vec::new(), 0)]));
    sleep(Duration::from_millis(15)).await;
    mock.push_step(MockUdpStep::Packets(vec![(vec![0x40, 0, 9, 9], 4)]));
    sleep(Duration::from_millis(15)).await;
    mock.push_step(MockUdpStep::Packets(vec![(big_pkt.clone(), big_pkt.len())]));
    sleep(Duration::from_millis(15)).await;
    {
        let mut st0: MutexGuard<'_, ShardQueueState> = q0.lock().unwrap();
        let _: Option<ShardDatagram> = st0.queue.pop_front();
        st0.waker = Some(Waker::noop().clone());
        st0.pool.push(Vec::with_capacity(QUIC_DATAGRAM_INIT_CAP));
    }
    {
        let mut st1: MutexGuard<'_, ShardQueueState> = q1.lock().unwrap();
        st1.queue.clear();
        for _ in 0..QUIC_SHARD_QUEUE_CAP {
            st1.queue.push_back(ShardDatagram {
                data: Vec::new(),
                meta: RecvMeta::default(),
            });
        }
        st1.pool.clear();
        st1.waker = Some(Waker::noop().clone());
    }
    mock.push_step(MockUdpStep::Packets(Vec::new()));
    mock.push_step(MockUdpStep::Packets(vec![(
        vec![0x40, 0, 1, 2, 0x40, 0, 3, 4],
        4,
    )]));
    let mut big_gso: Vec<u8> = vec![0x40; QUIC_DATAGRAM_INIT_CAP * 10];
    big_gso[1] = 1;
    big_gso[QUIC_DATAGRAM_INIT_CAP * 5 + 1] = 1;
    mock.push_step(MockUdpStep::Packets(vec![(
        big_gso,
        QUIC_DATAGRAM_INIT_CAP * 5,
    )]));
    sleep(Duration::from_millis(20)).await;
    {
        let mut st0: MutexGuard<'_, ShardQueueState> = q0.lock().unwrap();
        st0.pool = (0..(QUIC_SHARD_POOL_CAP * 2 + 4))
            .map(|_: usize| Vec::with_capacity(QUIC_DATAGRAM_INIT_CAP))
            .collect();
        st0.waker = Some(Waker::noop().clone());
    }
    {
        let mut st1: MutexGuard<'_, ShardQueueState> = q1.lock().unwrap();
        st1.pool.push(Vec::with_capacity(QUIC_DATAGRAM_INIT_CAP));
        st1.waker = Some(Waker::noop().clone());
    }
    mock.push_step(MockUdpStep::Packets(vec![(
        vec![0x40, 0, 5, 6, 0x40, 1, 7, 8],
        4,
    )]));
    sleep(Duration::from_millis(20)).await;
    mock.push_step(MockUdpStep::Packets(vec![(vec![0x40, 0, 7, 8], 4)]));
    sleep(Duration::from_millis(15)).await;
    mock.push_steps(vec![
        MockUdpStep::Packets(vec![(vec![0x40, 0, 1, 2], 4)]),
        MockUdpStep::Err(ErrorKind::Interrupted),
    ]);
    sleep(Duration::from_millis(15)).await;
    let full_batch: Vec<(Vec<u8>, usize)> = (0..QUIC_RECV_BATCH_CAP)
        .map(|_: usize| (vec![0x40, 0, 3, 4], 4))
        .collect();
    mock.push_step(MockUdpStep::Packets(full_batch));
    sleep(Duration::from_millis(15)).await;
    {
        let mut st0: MutexGuard<'_, ShardQueueState> = q0.lock().unwrap();
        st0.waker = Some(Waker::noop().clone());
    }
    {
        let mut st1: MutexGuard<'_, ShardQueueState> = q1.lock().unwrap();
        st1.waker = None;
    }
    let _: Result<(), watch::error::SendError<()>> = stop_tx.send(());
    disp.await.unwrap();
    assert!(q0.lock().unwrap().closed);
    assert!(q1.lock().unwrap().closed);
}

#[test]
fn create_quic_endpoint_set_single_and_multi_worker_full_coverage() {
    let quic_cfg: Arc<QuicServerConfig> = shard_test_quic_config();
    let rt_single: runtime::Runtime = runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt_single.block_on(async {
        let ep_v4: QuicEndpointSet = create_quic_endpoint_set(
            Arc::clone(&quic_cfg),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .unwrap();
        assert_eq!(ep_v4.endpoints.len(), 1);
        drop(ep_v4);
        let ep_v6: QuicEndpointSet = create_quic_endpoint_set(
            Arc::clone(&quic_cfg),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        )
        .unwrap();
        assert_eq!(ep_v6.endpoints.len(), 1);
        drop(ep_v6);
        let occupied: UdpSocket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let occupied_addr: SocketAddr = occupied.local_addr().unwrap();
        assert!(create_quic_endpoint_set(Arc::clone(&quic_cfg), occupied_addr).is_err());
        drop(occupied);
    });
    let rt_multi: runtime::Runtime = runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt_multi.block_on(async {
        let mut ep_multi: QuicEndpointSet = create_quic_endpoint_set(
            Arc::clone(&quic_cfg),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .unwrap();
        assert_eq!(ep_multi.endpoints.len(), 2);
        sleep(Duration::from_millis(15)).await;
        if let Some(stop_tx) = ep_multi.dispatcher_stop.take() {
            let _: Result<(), watch::error::SendError<()>> = stop_tx.send(());
        }
        if let Some(disp) = ep_multi.dispatcher.take() {
            let _: thread::Result<()> = disp.join();
        }
        drop(ep_multi);
    });
}
