use super::*;

fn with_uring_slot(check: impl FnOnce(&mut UringTcpTransport)) -> bool {
    let Ok(ring) = IoUring::new(16) else {
        assert!(!uring_is_available());
        eprintln!("io_uring unavailable; the missing-reactor regression remains active");
        return false;
    };
    let listener: net::TcpListener = net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client: net::TcpStream = net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, remote): (net::TcpStream, SocketAddr) = listener.accept().unwrap();
    server.set_nonblocking(true).unwrap();
    let peers: StreamPeers = StreamPeers {
        local: server.local_addr().unwrap(),
        remote,
    };
    let wake_state: Arc<UringWakeState> = Arc::new(UringWakeState {
        eventfd: -1,
        ready: Mutex::new(Vec::new()),
        signaled: AtomicBool::new(false),
        shutdown: AtomicBool::new(false),
    });
    let slot: UringConnSlot = UringConnSlot {
        fd: server.as_raw_fd(),
        connection_id: 1,
        read_buf: Some(vec![0; URING_IO_BUF_SIZE].into_boxed_slice()),
        read_pos: 0,
        read_len: 0,
        write_buf: Some(vec![0; URING_IO_BUF_SIZE].into_boxed_slice()),
        write_pos: 0,
        write_len: 0,
        pending_write: Vec::new(),
        pending_write_pos: 0,
        send_staged: false,
        recv_inflight: false,
        send_inflight: false,
        close_inflight: false,
        flush_pending: false,
        cancel_inflight: false,
        eof: false,
        write_shutdown: false,
        shutdown_inflight: false,
        shutdown_done: false,
        closing: false,
        read_err: None,
        write_err: None,
        waker: Waker::noop().clone(),
        task: None,
        in_local_ready: false,
    };
    let reactor: UringReactor = UringReactor {
        ring,
        pending_submissions: VecDeque::new(),
        slots: vec![Some(slot)],
        free_slots: Vec::new(),
        buf_pool: Vec::new(),
        waker_cache: vec![None],
        local_ready: Vec::new(),
        wake_state,
        active_slots: 1,
        next_connection_id: 2,
        owner_thread: thread::current().id(),
    };
    URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
        assert!(cell.borrow().is_none());
        *cell.borrow_mut() = Some(reactor);
    });
    let mut transport: UringTcpTransport = UringTcpTransport {
        slot_id: 0,
        connection_id: 1,
        owner_thread: thread::current().id(),
        peers,
    };
    let outcome: Result<(), Box<dyn Any + Send>> =
        catch_unwind(AssertUnwindSafe(|| check(&mut transport)));
    let reactor: Option<UringReactor> =
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| cell.borrow_mut().take());
    drop(reactor);
    drop(server);
    drop(client);
    drop(listener);
    if let Err(panic) = outcome {
        resume_unwind(panic);
    }
    true
}

#[test]
fn uring_flush_without_a_reactor_reports_broken_pipe() {
    let address: SocketAddr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let mut transport: UringTcpTransport = UringTcpTransport {
        slot_id: 0,
        connection_id: 1,
        owner_thread: thread::current().id(),
        peers: StreamPeers {
            local: address,
            remote: address,
        },
    };
    let mut context: task::Context<'_> = task::Context::from_waker(Waker::noop());
    let outcome: Poll<io::Result<()>> = Pin::new(&mut transport).poll_flush(&mut context);
    assert!(
        matches!(outcome, Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe)
    );
}

#[test]
fn uring_flush_waits_for_an_inflight_send() {
    let exercised: bool = with_uring_slot(|transport: &mut UringTcpTransport| {
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.write_len = 4;
            slot.send_inflight = true;
        });
        let mut context: task::Context<'_> = task::Context::from_waker(Waker::noop());
        assert!(Pin::new(transport).poll_flush(&mut context).is_pending());
    });
    if !exercised {
        assert!(!uring_is_available());
    }
}

#[test]
fn uring_flush_propagates_a_completed_send_error() {
    let exercised: bool = with_uring_slot(|transport: &mut UringTcpTransport| {
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.write_err = Some(EPIPE);
        });
        let mut context: task::Context<'_> = task::Context::from_waker(Waker::noop());
        let outcome: Poll<io::Result<()>> = Pin::new(transport).poll_flush(&mut context);
        assert!(matches!(outcome, Poll::Ready(Err(error)) if error.raw_os_error() == Some(EPIPE)));
    });
    if !exercised {
        assert!(!uring_is_available());
    }
}

#[test]
fn uring_linked_close_retains_the_fd_until_completion() {
    let exercised: bool = with_uring_slot(|_: &mut UringTcpTransport| {
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let reactor: &mut UringReactor = guard.as_mut().unwrap();
            let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
            let fd: RawFd = slot.fd;
            slot.write_buf.as_mut().unwrap()[..4].copy_from_slice(b"test");
            slot.write_len = 4;
            slot.send_staged = true;
            slot.closing = true;
            reactor.flush_staged_send(0, true);
            assert_eq!(reactor.slots[0].as_ref().unwrap().fd, fd);
            assert!(reactor.slots[0].as_ref().unwrap().close_inflight);
        });
    });
    if !exercised {
        assert!(!uring_is_available());
    }
}

#[test]
fn uring_partial_linked_send_survives_a_cancelled_close() {
    let exercised: bool = with_uring_slot(|_: &mut UringTcpTransport| {
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let reactor: &mut UringReactor = guard.as_mut().unwrap();
            let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
            let fd: RawFd = slot.fd;
            slot.write_buf.as_mut().unwrap()[..8].copy_from_slice(b"abcdefgh");
            slot.write_len = 8;
            slot.send_inflight = true;
            slot.close_inflight = true;
            slot.closing = true;
            reactor.complete_send(0, 3);
            assert_eq!(reactor.slots[0].as_ref().unwrap().write_pos, 3);
            assert_eq!(reactor.slots[0].as_ref().unwrap().write_len, 8);
            assert!(reactor.free_slots.is_empty());
            reactor.complete_close(0, -ECANCELED);
            let slot: &UringConnSlot = reactor.slots[0].as_ref().unwrap();
            assert_eq!(slot.fd, fd);
            assert_eq!(slot.write_pos, 3);
            assert!(slot.send_inflight && slot.close_inflight);
            assert_eq!(reactor.active_slots, 1);
            assert!(reactor.free_slots.is_empty());
        });
    });
    if !exercised {
        assert!(!uring_is_available());
    }
}

#[test]
fn uring_failed_linked_send_retries_only_the_cancelled_close() {
    let exercised: bool = with_uring_slot(|_: &mut UringTcpTransport| {
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let reactor: &mut UringReactor = guard.as_mut().unwrap();
            let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
            let fd: RawFd = slot.fd;
            slot.write_len = 4;
            slot.send_inflight = true;
            slot.close_inflight = true;
            slot.closing = true;
            reactor.complete_send(0, -EPIPE);
            reactor.complete_close(0, -ECANCELED);
            let slot: &UringConnSlot = reactor.slots[0].as_ref().unwrap();
            assert_eq!(slot.fd, fd);
            assert_eq!(slot.write_err, Some(EPIPE));
            assert!(!slot.send_inflight);
            assert!(slot.close_inflight);
            assert_eq!(reactor.active_slots, 1);
        });
    });
    if !exercised {
        assert!(!uring_is_available());
    }
}

#[test]
fn uring_full_sq_retains_a_complete_linked_group() {
    let exercised: bool = with_uring_slot(|_: &mut UringTcpTransport| {
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let reactor: &mut UringReactor = guard.as_mut().unwrap();
            let capacity: usize = reactor.ring.submission().capacity();
            for _ in 0..capacity - 1 {
                reactor.push_sqe(opcode::Nop::new().build());
            }
            let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
            slot.write_len = 4;
            slot.send_staged = true;
            slot.closing = true;
            reactor.flush_staged_send(0, true);
            assert_eq!(reactor.ring.submission().len(), capacity - 1);
            assert_eq!(reactor.pending_submissions.len(), 1);
            assert!(matches!(
                reactor.pending_submissions.front(),
                Some(UringSubmission::Linked(_))
            ));
        });
    });
    if !exercised {
        assert!(!uring_is_available());
    }
}

#[test]
fn uring_full_sq_does_not_lose_a_standalone_operation() {
    let exercised: bool = with_uring_slot(|_: &mut UringTcpTransport| {
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let reactor: &mut UringReactor = guard.as_mut().unwrap();
            let capacity: usize = reactor.ring.submission().capacity();
            for _ in 0..capacity + 1 {
                reactor.push_sqe(opcode::Nop::new().build());
            }
            assert_eq!(reactor.pending_submissions.len(), 1);
            let mut completed: usize = 0;
            while completed < capacity + 1 {
                reactor.submit_io().unwrap();
                completed += reactor.ring.completion().count();
            }
            assert!(reactor.pending_submissions.is_empty());
            assert_eq!(completed, capacity + 1);
        });
    });
    if !exercised {
        assert!(!uring_is_available());
    }
}

#[test]
fn uring_shutdown_propagates_a_completed_send_error() {
    let exercised: bool = with_uring_slot(|transport: &mut UringTcpTransport| {
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.write_err = Some(EPIPE);
        });
        let mut context: task::Context<'_> = task::Context::from_waker(Waker::noop());
        let outcome: Poll<io::Result<()>> = Pin::new(transport).poll_shutdown(&mut context);
        assert!(matches!(outcome, Poll::Ready(Err(error)) if error.raw_os_error() == Some(EPIPE)));
    });
    if !exercised {
        assert!(!uring_is_available());
    }
}

#[test]
fn uring_flush_prefetches_receive_without_reporting_early_success() {
    let exercised: bool = with_uring_slot(|transport: &mut UringTcpTransport| {
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.write_buf.as_mut().unwrap()[..4].copy_from_slice(b"test");
            slot.write_len = 4;
            slot.send_staged = true;
        });
        let mut context: task::Context<'_> = task::Context::from_waker(Waker::noop());
        assert!(Pin::new(transport).poll_flush(&mut context).is_pending());
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let reactor: &mut UringReactor = guard.as_mut().unwrap();
            let slot: &UringConnSlot = reactor.slots[0].as_ref().unwrap();
            assert!(slot.send_inflight && slot.recv_inflight);
            assert!(slot.flush_pending);
            assert_eq!(reactor.ring.submission().len(), 2);
        });
    });
    if !exercised {
        assert!(!uring_is_available());
    }
}

#[test]
fn uring_shutdown_does_not_start_receive_prefetch() {
    let exercised: bool = with_uring_slot(|transport: &mut UringTcpTransport| {
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.write_len = 4;
            slot.send_staged = true;
        });
        let mut context: task::Context<'_> = task::Context::from_waker(Waker::noop());
        assert!(Pin::new(transport).poll_shutdown(&mut context).is_pending());
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &UringConnSlot = guard.as_ref().unwrap().slots[0].as_ref().unwrap();
            assert!(slot.send_inflight);
            assert!(slot.shutdown_inflight);
            assert!(!slot.recv_inflight);
        });
    });
    if !exercised {
        assert!(!uring_is_available());
    }
}

#[test]
fn uring_close_before_cancel_cqe_cannot_reuse_a_slot() {
    let exercised: bool = with_uring_slot(|_: &mut UringTcpTransport| {
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let reactor: &mut UringReactor = guard.as_mut().unwrap();
            let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
            slot.closing = true;
            slot.close_inflight = true;
            slot.cancel_inflight = true;
            reactor.complete_close(0, 0);
            assert_eq!(reactor.active_slots, 1);
            assert!(reactor.free_slots.is_empty());
            reactor.complete_cancel(0);
            assert_eq!(reactor.active_slots, 0);
            assert_eq!(reactor.free_slots, vec![0]);
        });
    });
    if !exercised {
        assert!(!uring_is_available());
    }
}

#[test]
fn uring_cancel_before_close_cqe_cannot_reuse_a_slot() {
    let exercised: bool = with_uring_slot(|_: &mut UringTcpTransport| {
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let reactor: &mut UringReactor = guard.as_mut().unwrap();
            let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
            slot.closing = true;
            slot.close_inflight = true;
            slot.cancel_inflight = true;
            reactor.complete_cancel(0);
            assert_eq!(reactor.active_slots, 1);
            assert!(reactor.free_slots.is_empty());
            reactor.complete_close(0, 0);
            assert_eq!(reactor.active_slots, 0);
            assert_eq!(reactor.free_slots, vec![0]);
        });
    });
    if !exercised {
        assert!(!uring_is_available());
    }
}

#[test]
fn uring_reused_slot_rejects_a_retained_connection_identity() {
    let exercised: bool = with_uring_slot(|transport: &mut UringTcpTransport| {
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.read_buf.as_mut().unwrap()[..4].copy_from_slice(b"hide");
            slot.read_len = 4;
        });
        let mut stale: UringTcpTransport = UringTcpTransport {
            slot_id: transport.slot_id,
            connection_id: 99,
            owner_thread: transport.owner_thread,
            peers: transport.peers,
        };
        let mut context: task::Context<'_> = task::Context::from_waker(Waker::noop());
        let mut bytes: [u8; 4] = [0; 4];
        let mut buffer: ReadBuf<'_> = ReadBuf::new(&mut bytes);
        assert!(matches!(
            Pin::new(&mut stale).poll_read(&mut context, &mut buffer),
            Poll::Ready(Err(_))
        ));
        assert!(buffer.filled().is_empty());
        assert!(matches!(
            Pin::new(&mut stale).poll_write(&mut context, b"write"),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            Pin::new(&mut stale).poll_write_vectored(&mut context, &[IoSlice::new(b"write")]),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            Pin::new(&mut stale).poll_flush(&mut context),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            Pin::new(&mut stale).poll_shutdown(&mut context),
            Poll::Ready(Err(_))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &UringConnSlot = guard.as_ref().unwrap().slots[0].as_ref().unwrap();
            assert_eq!(slot.read_pos, 0);
            assert_eq!(slot.write_len, 0);
            assert!(!slot.write_shutdown);
            assert!(!slot.send_inflight && !slot.recv_inflight);
        });
    });
    if !exercised {
        assert!(!uring_is_available());
    }
}

#[test]
fn uring_handle_cannot_access_another_workers_matching_slab_index() {
    let exercised: bool = with_uring_slot(|transport: &mut UringTcpTransport| {
        let mut moved: UringTcpTransport = UringTcpTransport {
            slot_id: transport.slot_id,
            connection_id: transport.connection_id,
            owner_thread: transport.owner_thread,
            peers: transport.peers,
        };
        let worker: thread::JoinHandle<bool> = thread::spawn(move || {
            with_uring_slot(|_: &mut UringTcpTransport| {
                let mut context: task::Context<'_> = task::Context::from_waker(Waker::noop());
                let outcome: Poll<io::Result<()>> = Pin::new(&mut moved).poll_flush(&mut context);
                assert!(
                    matches!(outcome, Poll::Ready(Err(error)) if error.raw_os_error() == Some(EPIPE))
                );
            })
        });
        assert!(worker.join().unwrap());
    });
    if !exercised {
        assert!(!uring_is_available());
    }
}

fn make_uring_test_env(
    protocol: ServerProtocol,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    ttl: Option<u32>,
) -> ConnectionEnv {
    let mut server: Server = Server::default();
    let mut scfg: ServerConfig = ServerConfig::default();
    scfg.set_ttl(ttl);
    server.server_config(scfg);
    let pipeline: CompiledPipeline = CompiledPipeline::from_server(&server);
    ConnectionEnv {
        shared: Arc::new(ConnectionShared {
            server,
            pipeline,
            request_config: RequestConfig::default(),
            protocol,
            tls_config,
        }),
    }
}

fn make_connected_raw_fd() -> (net::TcpListener, net::TcpStream, RawFd) {
    let listener: net::TcpListener = net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client: net::TcpStream = net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _): (net::TcpStream, SocketAddr) = listener.accept().unwrap();
    server.set_nonblocking(true).unwrap();
    let fd: RawFd = server.into_raw_fd();
    (listener, client, fd)
}

fn build_uring_tls_pair(
    server_alpn: Vec<Vec<u8>>,
    client_alpn: Vec<Vec<u8>>,
) -> (Arc<rustls::ServerConfig>, Arc<ClientConfig>) {
    let base_dir: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls");
    let tls: TlsConfig = TlsConfig::new(
        base_dir
            .join("leaf-chain.pem")
            .to_string_lossy()
            .to_string(),
        base_dir.join("leaf.key").to_string_lossy().to_string(),
    );
    let base: Arc<rustls::ServerConfig> =
        build_server_tls_config(&tls, b"http/1.1", &[&TLS13]).unwrap();
    let mut scfg: rustls::ServerConfig = (*base).clone();
    scfg.alpn_protocols = server_alpn;
    let mut roots: RootCertStore = RootCertStore::empty();
    let ca: CertificateDer<'static> =
        CertificateDer::from_pem_file(base_dir.join("ca.pem")).unwrap();
    roots.add(ca).unwrap();
    let mut ccfg: ClientConfig =
        ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    ccfg.alpn_protocols = client_alpn;
    (Arc::new(scfg), Arc::new(ccfg))
}

#[test]
fn uring_wake_and_buffer_pool_edges() {
    let efd: RawFd = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
    assert!(efd >= 0);
    let wake_state: Arc<UringWakeState> = Arc::new(UringWakeState {
        eventfd: efd,
        ready: Mutex::new(Vec::new()),
        signaled: AtomicBool::new(false),
        shutdown: AtomicBool::new(false),
    });
    wake_state.notify_eventfd();
    wake_state.notify_eventfd();
    wake_state.wake_slot(3);
    let slot_waker: Arc<UringSlotWaker> = Arc::new(UringSlotWaker {
        slot_id: 4,
        wake_state: Arc::clone(&wake_state),
    });
    let waker: Waker = Waker::from(slot_waker);
    waker.wake_by_ref();
    waker.wake();
    let poisoned_wake: Arc<UringWakeState> = Arc::new(UringWakeState {
        eventfd: -1,
        ready: Mutex::new(Vec::new()),
        signaled: AtomicBool::new(true),
        shutdown: AtomicBool::new(false),
    });
    let poison_clone: Arc<UringWakeState> = Arc::clone(&poisoned_wake);
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _guard: sync::MutexGuard<'_, Vec<usize>> = poison_clone.ready.lock().unwrap();
        panic!("poison wake mutex");
    })
    .join();
    poisoned_wake.wake_slot(1);
    drop(poisoned_wake);
    drop(wake_state);
    let mut pool: Vec<Box<[u8]>> = Vec::new();
    UringReactor::return_buf_to(&mut pool, vec![0u8; 8].into_boxed_slice());
    assert!(pool.is_empty());
    for _ in 0..URING_MAX_POOLED_BUFS {
        UringReactor::return_buf_to(&mut pool, vec![0u8; URING_IO_BUF_SIZE].into_boxed_slice());
    }
    assert_eq!(pool.len(), URING_MAX_POOLED_BUFS);
    UringReactor::return_buf_to(&mut pool, vec![0u8; URING_IO_BUF_SIZE].into_boxed_slice());
    assert_eq!(pool.len(), URING_MAX_POOLED_BUFS);
    let exercised: bool = with_uring_slot(|_: &mut UringTcpTransport| {
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let reactor: &mut UringReactor = guard.as_mut().unwrap();
            let cap: usize = reactor.ring.submission().capacity();
            for _ in 0..cap {
                reactor.push_sqe(opcode::Nop::new().build());
            }
            reactor.push_sqe(opcode::Nop::new().build());
            reactor.push_sqe(opcode::Nop::new().build());
            reactor.push_linked_pair([opcode::Nop::new().build(), opcode::Nop::new().build()]);
            assert_eq!(reactor.pending_submissions.len(), 3);
            let mut completed: usize = 0;
            while completed < cap + 4 {
                reactor.submit_io().unwrap();
                completed += reactor.ring.completion().count();
            }
            assert!(reactor.pending_submissions.is_empty());
            reactor.schedule_local(99);
            reactor.slots.push(None);
            reactor.schedule_local(1);
            reactor.schedule_local(0);
            reactor.schedule_local(0);
            reactor.slots[0].as_mut().unwrap().closing = true;
            reactor.slots[0].as_mut().unwrap().in_local_ready = false;
            reactor.schedule_local(0);
            reactor.slots[0].as_mut().unwrap().closing = false;
            reactor.slots.pop();
        });
    });
    assert!(exercised);
}

#[test]
fn uring_reactor_state_machine_edges() {
    let exercised: bool = with_uring_slot(|_: &mut UringTcpTransport| {
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let reactor: &mut UringReactor = guard.as_mut().unwrap();
            let live_fd: RawFd = reactor.slots[0].as_ref().unwrap().fd;
            reactor.flush_staged_send(99, false);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_staged = false;
            }
            reactor.flush_staged_send(0, false);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_staged = true;
                slot.send_inflight = true;
            }
            reactor.flush_staged_send(0, false);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_inflight = false;
                slot.close_inflight = true;
            }
            reactor.flush_staged_send(0, false);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.close_inflight = false;
                slot.fd = -1;
            }
            reactor.flush_staged_send(0, false);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.fd = live_fd;
                slot.write_pos = 4;
                slot.write_len = 4;
            }
            reactor.flush_staged_send(0, false);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_staged = true;
                slot.write_pos = 0;
                slot.write_len = 4;
                slot.write_buf = None;
            }
            reactor.flush_staged_send(0, false);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.write_buf = Some(vec![0u8; URING_IO_BUF_SIZE].into_boxed_slice());
                slot.send_staged = true;
                slot.recv_inflight = true;
            }
            reactor.flush_staged_send(0, true);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_inflight = false;
                slot.recv_inflight = false;
                slot.send_staged = true;
                slot.pending_write.push(1);
            }
            reactor.flush_staged_send(0, true);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_inflight = false;
                slot.pending_write.clear();
                slot.write_len = URING_LINKED_SEND_LIMIT + 1;
                slot.send_staged = true;
            }
            reactor.flush_staged_send(0, true);
            reactor.complete_send(99, 1);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.write_buf = None;
                slot.send_inflight = true;
                slot.close_inflight = false;
                slot.shutdown_inflight = false;
                slot.closing = false;
            }
            reactor.complete_send(0, 0);
            assert_eq!(reactor.slots[0].as_ref().unwrap().write_err, Some(EPIPE));
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.write_err = None;
                slot.write_buf = Some(vec![0u8; URING_IO_BUF_SIZE].into_boxed_slice());
                slot.write_pos = 0;
                slot.write_len = 8;
                slot.pending_write.extend_from_slice(b"more");
                slot.shutdown_inflight = true;
            }
            reactor.complete_send(0, 8);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.pending_write.clear();
                slot.write_buf = None;
                slot.write_pos = 0;
                slot.write_len = 4;
                slot.shutdown_inflight = true;
            }
            reactor.complete_send(0, 4);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.shutdown_inflight = false;
                slot.write_err = None;
                slot.fd = -1;
                slot.write_pos = 0;
                slot.write_len = 4;
            }
            reactor.complete_send(0, 2);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.fd = live_fd;
                slot.write_err = None;
                slot.write_buf = Some(vec![0u8; URING_IO_BUF_SIZE].into_boxed_slice());
                slot.write_pos = 0;
                slot.write_len = 8;
                slot.closing = false;
            }
            reactor.complete_send(0, 3);
            assert!(reactor.slots[0].as_ref().unwrap().send_inflight);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_inflight = false;
                slot.write_pos = 0;
                slot.write_len = 4;
                slot.write_buf = None;
                slot.pending_write.extend_from_slice(b"queued");
            }
            reactor.complete_send(0, 4);
            assert!(reactor.slots[0].as_ref().unwrap().pending_write.is_empty());
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_inflight = false;
                slot.write_pos = 0;
                slot.write_len = 4;
                slot.write_buf = None;
                slot.pending_write.resize(URING_IO_BUF_SIZE + 4, b'x');
            }
            reactor.complete_send(0, 4);
            assert_eq!(
                reactor.slots[0].as_ref().unwrap().pending_write_pos,
                URING_IO_BUF_SIZE
            );
            assert!(!reactor.slots[0].as_ref().unwrap().pending_write.is_empty());
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_inflight = false;
                slot.write_pos = 0;
                slot.write_len = 4;
            }
            reactor.complete_send(0, 4);
            assert!(reactor.slots[0].as_ref().unwrap().pending_write.is_empty());
            assert_eq!(reactor.slots[0].as_ref().unwrap().pending_write_pos, 0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_inflight = false;
                slot.write_buf = None;
                slot.write_pos = 0;
                slot.write_len = 4;
                slot.closing = true;
                slot.close_inflight = true;
            }
            reactor.complete_send(0, 4);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.close_inflight = false;
                slot.write_pos = 0;
                slot.write_len = 4;
                slot.write_buf = None;
                slot.closing = true;
            }
            reactor.complete_send(0, 4);
            assert!(reactor.slots[0].as_ref().unwrap().close_inflight);
            reactor.complete_close(99, 0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.fd = live_fd;
                slot.close_inflight = true;
                slot.send_inflight = true;
            }
            reactor.complete_close(0, 0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.fd = live_fd;
                slot.send_inflight = false;
                slot.recv_inflight = true;
                slot.close_inflight = true;
            }
            reactor.complete_close(0, 0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.fd = live_fd;
                slot.recv_inflight = false;
                slot.shutdown_inflight = true;
                slot.close_inflight = true;
            }
            reactor.complete_close(0, 0);
            reactor.complete_cancel(99);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.fd = live_fd;
                slot.shutdown_inflight = false;
                slot.cancel_inflight = false;
                slot.closing = false;
            }
            reactor.complete_cancel(0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.cancel_inflight = true;
                slot.closing = false;
            }
            reactor.complete_cancel(0);
            reactor.complete_shutdown(99, 0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.closing = false;
                slot.write_err = None;
                slot.shutdown_inflight = true;
                slot.write_pos = 0;
                slot.write_len = 4;
                slot.write_buf = Some(vec![0u8; URING_IO_BUF_SIZE].into_boxed_slice());
                slot.send_inflight = false;
            }
            reactor.complete_shutdown(0, -ECANCELED);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.shutdown_inflight = true;
                slot.send_inflight = true;
                slot.write_pos = 0;
                slot.write_len = 4;
            }
            reactor.complete_shutdown(0, -ECANCELED);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.shutdown_inflight = true;
                slot.send_inflight = false;
                slot.write_err = None;
            }
            reactor.complete_shutdown(0, -EPIPE);
            assert_eq!(reactor.slots[0].as_ref().unwrap().write_err, Some(EPIPE));
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.shutdown_inflight = true;
                slot.closing = true;
                slot.close_inflight = true;
            }
            reactor.complete_shutdown(0, -EPIPE);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.closing = false;
                slot.close_inflight = false;
                slot.write_err = None;
                slot.fd = -1;
                slot.shutdown_inflight = true;
            }
            reactor.complete_shutdown(0, 0);
            reactor.flush_staged_send_for_shutdown(99);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.fd = live_fd;
                slot.send_staged = false;
            }
            reactor.flush_staged_send_for_shutdown(0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_staged = true;
                slot.send_inflight = true;
            }
            reactor.flush_staged_send_for_shutdown(0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_inflight = false;
                slot.close_inflight = true;
            }
            reactor.flush_staged_send_for_shutdown(0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.close_inflight = false;
                slot.shutdown_inflight = true;
            }
            reactor.flush_staged_send_for_shutdown(0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.shutdown_inflight = false;
                slot.fd = -1;
            }
            reactor.flush_staged_send_for_shutdown(0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.fd = live_fd;
                slot.write_pos = 4;
                slot.write_len = 4;
            }
            reactor.flush_staged_send_for_shutdown(0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_staged = true;
                slot.write_pos = 0;
                slot.write_len = 4;
                slot.write_buf = None;
            }
            reactor.flush_staged_send_for_shutdown(0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.write_buf = Some(vec![0u8; URING_IO_BUF_SIZE].into_boxed_slice());
                slot.send_staged = true;
                slot.shutdown_done = true;
            }
            reactor.flush_staged_send_for_shutdown(0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_inflight = false;
                slot.shutdown_done = false;
                slot.pending_write.push(9);
                slot.send_staged = true;
            }
            reactor.flush_staged_send_for_shutdown(0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_inflight = false;
                slot.pending_write.clear();
                slot.write_len = URING_LINKED_SEND_LIMIT + 1;
                slot.send_staged = true;
            }
            reactor.flush_staged_send_for_shutdown(0);
            reactor.advance_close(99);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_inflight = false;
                slot.shutdown_inflight = true;
            }
            reactor.advance_close(0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.shutdown_inflight = false;
                slot.send_inflight = true;
            }
            reactor.advance_close(0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_inflight = false;
                slot.write_err = None;
                slot.write_pos = 0;
                slot.write_len = 0;
                slot.write_buf = None;
                slot.pending_write.extend_from_slice(b"tail");
            }
            reactor.advance_close(0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.send_inflight = false;
                slot.close_inflight = false;
                slot.write_len = 0;
                slot.recv_inflight = true;
                slot.cancel_inflight = true;
            }
            reactor.advance_close(0);
            {
                let slot: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
                slot.recv_inflight = false;
                slot.cancel_inflight = false;
                slot.fd = -1;
                slot.read_buf = Some(vec![0u8; URING_IO_BUF_SIZE].into_boxed_slice());
                slot.write_buf = Some(vec![0u8; URING_IO_BUF_SIZE].into_boxed_slice());
            }
            reactor.advance_close(0);
            assert!(reactor.slots[0].is_none());
            reactor.recycle_slot(0);
            reactor.recycle_slot(99);
        });
    });
    assert!(exercised);
}

#[test]
fn uring_transport_io_full_coverage() {
    let addr: SocketAddr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let mut orphan: UringTcpTransport = UringTcpTransport {
        slot_id: 0,
        connection_id: 1,
        owner_thread: thread::current().id(),
        peers: StreamPeers {
            local: addr,
            remote: addr,
        },
    };
    assert_eq!(orphan.local_addr().unwrap(), addr);
    assert_eq!(orphan.peer_addr().unwrap(), addr);
    assert!(orphan.is_write_vectored());
    let mut cx: task::Context<'_> = task::Context::from_waker(Waker::noop());
    let mut small: [u8; 4] = [0; 4];
    let mut rb_empty: ReadBuf<'_> = ReadBuf::new(&mut []);
    assert!(matches!(
        Pin::new(&mut orphan).poll_read(&mut cx, &mut rb_empty),
        Poll::Ready(Ok(()))
    ));
    let mut rb: ReadBuf<'_> = ReadBuf::new(&mut small);
    assert!(matches!(
        Pin::new(&mut orphan).poll_read(&mut cx, &mut rb),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut orphan).poll_write(&mut cx, &[]),
        Poll::Ready(Ok(0))
    ));
    assert!(matches!(
        Pin::new(&mut orphan).poll_write(&mut cx, b"a"),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut orphan).poll_write_vectored(&mut cx, &[IoSlice::new(&[])]),
        Poll::Ready(Ok(0))
    ));
    assert!(matches!(
        Pin::new(&mut orphan).poll_write_vectored(&mut cx, &[IoSlice::new(b"a")]),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut orphan).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    let exercised: bool = with_uring_slot(|transport: &mut UringTcpTransport| {
        let mut moved: UringTcpTransport = UringTcpTransport {
            slot_id: transport.slot_id,
            connection_id: transport.connection_id,
            owner_thread: transport.owner_thread,
            peers: transport.peers,
        };
        let wrong_thread: bool = thread::spawn(move || {
            with_uring_slot(|_: &mut UringTcpTransport| {
                let mut wcx: task::Context<'_> = task::Context::from_waker(Waker::noop());
                let mut wbuf: [u8; 4] = [0; 4];
                let mut wrb: ReadBuf<'_> = ReadBuf::new(&mut wbuf);
                assert!(matches!(
                    Pin::new(&mut moved).poll_read(&mut wcx, &mut wrb),
                    Poll::Ready(Err(_))
                ));
                assert!(matches!(
                    Pin::new(&mut moved).poll_write(&mut wcx, b"x"),
                    Poll::Ready(Err(_))
                ));
                assert!(matches!(
                    Pin::new(&mut moved).poll_write_vectored(&mut wcx, &[IoSlice::new(b"x")]),
                    Poll::Ready(Err(_))
                ));
                assert!(matches!(
                    Pin::new(&mut moved).poll_shutdown(&mut wcx),
                    Poll::Ready(Err(_))
                ));
            })
        })
        .join()
        .unwrap();
        assert!(wrong_thread);
        let mut missing: UringTcpTransport = UringTcpTransport {
            slot_id: 5,
            connection_id: 1,
            owner_thread: transport.owner_thread,
            peers: transport.peers,
        };
        let mut mrb_buf: [u8; 4] = [0; 4];
        let mut mrb: ReadBuf<'_> = ReadBuf::new(&mut mrb_buf);
        assert!(matches!(
            Pin::new(&mut missing).poll_read(&mut cx, &mut mrb),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut missing).poll_write(&mut cx, b"x"),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            Pin::new(&mut missing).poll_write_vectored(&mut cx, &[IoSlice::new(b"x")]),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            Pin::new(&mut missing).poll_flush(&mut cx),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            Pin::new(&mut missing).poll_shutdown(&mut cx),
            Poll::Ready(Err(_))
        ));
        let live_fd: RawFd = URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            cell.borrow().as_ref().unwrap().slots[0]
                .as_ref()
                .unwrap()
                .fd
        });
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.read_buf = None;
            slot.read_pos = 0;
            slot.read_len = 4;
        });
        let mut r2: [u8; 2] = [0; 2];
        let mut rb2: ReadBuf<'_> = ReadBuf::new(&mut r2);
        assert!(matches!(
            Pin::new(&mut *transport).poll_read(&mut cx, &mut rb2),
            Poll::Ready(Ok(()))
        ));
        let mut rb2_rest: ReadBuf<'_> = ReadBuf::new(&mut r2);
        assert!(matches!(
            Pin::new(&mut *transport).poll_read(&mut cx, &mut rb2_rest),
            Poll::Ready(Ok(()))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.read_buf = Some(vec![b'z'; URING_IO_BUF_SIZE].into_boxed_slice());
            slot.read_pos = 0;
            slot.read_len = 2;
            slot.recv_inflight = true;
        });
        let mut rb2b: ReadBuf<'_> = ReadBuf::new(&mut r2);
        assert!(matches!(
            Pin::new(&mut *transport).poll_read(&mut cx, &mut rb2b),
            Poll::Ready(Ok(()))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.read_err = Some(EPIPE);
        });
        let mut rb2c: ReadBuf<'_> = ReadBuf::new(&mut r2);
        assert!(matches!(
            Pin::new(&mut *transport).poll_read(&mut cx, &mut rb2c),
            Poll::Ready(Err(_))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.closing = true;
        });
        let mut rb2d: ReadBuf<'_> = ReadBuf::new(&mut r2);
        assert!(matches!(
            Pin::new(&mut *transport).poll_read(&mut cx, &mut rb2d),
            Poll::Ready(Ok(()))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.closing = false;
            slot.recv_inflight = true;
        });
        let mut rb2e: ReadBuf<'_> = ReadBuf::new(&mut r2);
        assert!(
            Pin::new(&mut *transport)
                .poll_read(&mut cx, &mut rb2e)
                .is_pending()
        );
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.recv_inflight = false;
            slot.write_err = Some(EPIPE);
        });
        assert!(matches!(
            Pin::new(&mut *transport).poll_write(&mut cx, b"x"),
            Poll::Ready(Err(_))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.fd = -1;
        });
        assert!(matches!(
            Pin::new(&mut *transport).poll_write(&mut cx, b"x"),
            Poll::Ready(Err(_))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.fd = live_fd;
            slot.closing = true;
        });
        assert!(matches!(
            Pin::new(&mut *transport).poll_write(&mut cx, b"x"),
            Poll::Ready(Err(_))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.closing = false;
            slot.write_shutdown = true;
        });
        assert!(matches!(
            Pin::new(&mut *transport).poll_write(&mut cx, b"x"),
            Poll::Ready(Err(_))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.write_shutdown = false;
            slot.write_len = URING_IO_BUF_SIZE;
            slot.send_inflight = false;
        });
        assert!(matches!(
            Pin::new(&mut *transport).poll_write(&mut cx, b"spill"),
            Poll::Ready(Ok(5))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.pending_write.resize(URING_PENDING_WRITE_LIMIT, 0);
        });
        assert!(
            Pin::new(&mut *transport)
                .poll_write(&mut cx, b"full")
                .is_pending()
        );
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.pending_write.clear();
            slot.write_len = 0;
            slot.send_inflight = false;
            slot.write_err = Some(EPIPE);
        });
        assert!(matches!(
            Pin::new(&mut *transport).poll_write_vectored(&mut cx, &[IoSlice::new(b"x")]),
            Poll::Ready(Err(_))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.fd = -1;
        });
        assert!(matches!(
            Pin::new(&mut *transport).poll_write_vectored(&mut cx, &[IoSlice::new(b"x")]),
            Poll::Ready(Err(_))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.fd = live_fd;
            slot.closing = true;
        });
        assert!(matches!(
            Pin::new(&mut *transport).poll_write_vectored(&mut cx, &[IoSlice::new(b"x")]),
            Poll::Ready(Err(_))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.closing = false;
            slot.write_shutdown = true;
        });
        assert!(matches!(
            Pin::new(&mut *transport).poll_write_vectored(&mut cx, &[IoSlice::new(b"x")]),
            Poll::Ready(Err(_))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.write_shutdown = false;
            slot.write_buf = None;
            slot.write_len = 0;
        });
        assert!(matches!(
            Pin::new(&mut *transport)
                .poll_write_vectored(&mut cx, &[IoSlice::new(&[]), IoSlice::new(b"ab")]),
            Poll::Ready(Ok(2))
        ));
        let fill_rest: Vec<u8> = vec![b'f'; URING_IO_BUF_SIZE];
        assert!(matches!(
            Pin::new(&mut *transport).poll_write_vectored(
                &mut cx,
                &[IoSlice::new(&fill_rest), IoSlice::new(b"extra")]
            ),
            Poll::Ready(Ok(n)) if n == URING_IO_BUF_SIZE - 2
        ));
        assert!(matches!(
            Pin::new(&mut *transport)
                .poll_write_vectored(&mut cx, &[IoSlice::new(&[]), IoSlice::new(b"pend")]),
            Poll::Ready(Ok(4))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.pending_write.resize(URING_PENDING_WRITE_LIMIT - 2, 0);
        });
        assert!(matches!(
            Pin::new(&mut *transport)
                .poll_write_vectored(&mut cx, &[IoSlice::new(b"1234"), IoSlice::new(b"56")]),
            Poll::Ready(Ok(2))
        ));
        assert!(
            Pin::new(&mut *transport)
                .poll_write_vectored(&mut cx, &[IoSlice::new(b"none")])
                .is_pending()
        );
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.fd = -1;
        });
        assert!(matches!(
            Pin::new(&mut *transport).poll_flush(&mut cx),
            Poll::Ready(Err(_))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.fd = live_fd;
            slot.close_inflight = true;
        });
        assert!(matches!(
            Pin::new(&mut *transport).poll_flush(&mut cx),
            Poll::Ready(Err(_))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.close_inflight = false;
            slot.send_inflight = true;
            slot.recv_inflight = false;
            slot.eof = true;
        });
        assert!(Pin::new(&mut *transport).poll_flush(&mut cx).is_pending());
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.eof = false;
            slot.closing = true;
        });
        assert!(Pin::new(&mut *transport).poll_flush(&mut cx).is_pending());
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.closing = false;
            slot.write_shutdown = true;
        });
        assert!(Pin::new(&mut *transport).poll_flush(&mut cx).is_pending());
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.write_shutdown = false;
            slot.read_err = Some(EPIPE);
        });
        assert!(Pin::new(&mut *transport).poll_flush(&mut cx).is_pending());
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.read_err = None;
            slot.read_pos = 0;
            slot.read_len = 2;
        });
        assert!(Pin::new(&mut *transport).poll_flush(&mut cx).is_pending());
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.fd = -1;
        });
        assert!(matches!(
            Pin::new(&mut *transport).poll_shutdown(&mut cx),
            Poll::Ready(Err(_))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.fd = live_fd;
            slot.close_inflight = true;
        });
        assert!(matches!(
            Pin::new(&mut *transport).poll_shutdown(&mut cx),
            Poll::Ready(Err(_))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.close_inflight = false;
            slot.shutdown_inflight = true;
        });
        assert!(
            Pin::new(&mut *transport)
                .poll_shutdown(&mut cx)
                .is_pending()
        );
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.shutdown_inflight = false;
            slot.send_staged = true;
            slot.send_inflight = true;
        });
        assert!(
            Pin::new(&mut *transport)
                .poll_shutdown(&mut cx)
                .is_pending()
        );
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.send_staged = false;
            slot.send_inflight = false;
            slot.pending_write.push(1);
        });
        assert!(
            Pin::new(&mut *transport)
                .poll_shutdown(&mut cx)
                .is_pending()
        );
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.pending_write.clear();
            slot.write_pos = 0;
            slot.write_len = 2;
        });
        assert!(
            Pin::new(&mut *transport)
                .poll_shutdown(&mut cx)
                .is_pending()
        );
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.write_len = 0;
            slot.shutdown_done = false;
        });
        assert!(matches!(
            Pin::new(&mut *transport).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut *transport).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        let not_a_sock: RawFd = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
        assert!(not_a_sock >= 0);
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.fd = not_a_sock;
            slot.shutdown_done = false;
        });
        assert!(matches!(
            Pin::new(&mut *transport).poll_shutdown(&mut cx),
            Poll::Ready(Err(_))
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let slot: &mut UringConnSlot = guard.as_mut().unwrap().slots[0].as_mut().unwrap();
            slot.fd = live_fd;
        });
        let _: c_int = unsafe { close(not_a_sock) };
    });
    assert!(exercised);
}

#[tokio::test]
async fn uring_fn_helpers_and_worker_edges() {
    assert!(build_uring_full(16).is_ok());
    assert!(build_uring_coop(16).is_ok());
    assert!(build_uring_basic(16).is_ok());
    assert!(
        try_create_uring_with(
            |_: u32| Err(io::Error::other("f")),
            build_uring_coop,
            build_uring_basic,
        )
        .is_some()
    );
    assert!(
        try_create_uring_with(
            |_: u32| Err(io::Error::other("f")),
            |_: u32| Err(io::Error::other("c")),
            build_uring_basic,
        )
        .is_some()
    );
    assert!(
        try_create_uring_with(
            |_: u32| Err(io::Error::other("f")),
            |_: u32| Err(io::Error::other("c")),
            |_: u32| Err(io::Error::other("b")),
        )
        .is_none()
    );
    let fallback: SocketAddr = SocketAddr::from((Ipv4Addr::LOCALHOST, 1234));
    let mut storage_v6: sockaddr_storage = unsafe { mem::zeroed() };
    let mut addr_v6: sockaddr_in6 = unsafe { mem::zeroed() };
    addr_v6.sin6_family = AF_INET6 as u16;
    addr_v6.sin6_port = 8080u16.to_be();
    addr_v6.sin6_addr.s6_addr = Ipv6Addr::LOCALHOST.octets();
    unsafe {
        ptr::write(
            (&mut storage_v6 as *mut sockaddr_storage).cast::<sockaddr_in6>(),
            addr_v6,
        );
    }
    assert_eq!(
        decode_sockaddr(&storage_v6, fallback),
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8080, 0, 0))
    );
    let storage_none: sockaddr_storage = unsafe { mem::zeroed() };
    assert_eq!(decode_sockaddr(&storage_none, fallback), fallback);
    let ttl_sock: net::TcpListener = net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    apply_socket_ttl(ttl_sock.as_raw_fd(), 64, false);
    apply_socket_ttl(ttl_sock.as_raw_fd(), 64, true);
    drop(ttl_sock);
    let env_plain: ConnectionEnv = make_uring_test_env(ServerProtocol::Http1, None, Some(64));
    let dummy_addr: SocketAddr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    run_uring_h1_tls(
        env_plain.clone(),
        UringTcpTransport {
            slot_id: 0,
            connection_id: 1,
            owner_thread: thread::current().id(),
            peers: StreamPeers {
                local: dummy_addr,
                remote: dummy_addr,
            },
        },
    )
    .await;
    let (h2_scfg, h2_ccfg): (Arc<rustls::ServerConfig>, Arc<ClientConfig>) =
        build_uring_tls_pair(vec![b"h2".to_vec()], vec![b"h2".to_vec()]);
    let env_tls_mismatch: ConnectionEnv =
        make_uring_test_env(ServerProtocol::Http1, Some(Arc::clone(&h2_scfg)), None);
    let tl_l: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tl_addr: SocketAddr = tl_l.local_addr().unwrap();
    let (sh_tx, sh_rx): (Sender<()>, Receiver<()>) = channel(());
    let (run_tx, _run_rx): (Sender<bool>, Receiver<bool>) = channel(false);
    let serve_task: JoinHandle<Result<(), Vec<TcpListener>>> = spawn(try_serve_uring_tcp(
        env_tls_mismatch.clone(),
        vec![tl_l],
        sh_rx,
        run_tx,
    ));
    sleep(Duration::from_millis(20)).await;
    let client_tcp: TcpStream = TcpStream::connect(tl_addr).await.unwrap();
    let conn: TlsConnector = TlsConnector::from(h2_ccfg);
    let name: ServerName<'static> = ServerName::try_from("localhost").unwrap();
    if let Ok(mut tls_client) = conn.connect(name, client_tcp).await {
        let mut sink: [u8; 16] = [0; 16];
        let _: Result<io::Result<usize>, Elapsed> =
            timeout(Duration::from_secs(2), tls_client.read(&mut sink)).await;
    }
    let _: Result<(), SendError<()>> = sh_tx.send(());
    assert!(serve_task.await.unwrap().is_ok());
    let (ready_tx, ready_rx) = sync_channel::<bool>(1);
    run_uring_worker_with_ring(
        None,
        UringWorkerStart {
            env: env_plain.clone(),
            listener_fd: -1,
            local_addr: dummy_addr,
            wake_state: Arc::new(UringWakeState {
                eventfd: -1,
                ready: Mutex::new(Vec::new()),
                signaled: AtomicBool::new(false),
                shutdown: AtomicBool::new(false),
            }),
            tokio_handle: Handle::current(),
            accept_slot_count: 1,
            ready_tx,
        },
    );
    assert!(!ready_rx.recv().unwrap());
    let exercised: bool = with_uring_slot(|_: &mut UringTcpTransport| {
        let mut cqe_batch: Vec<(u64, i32)> = Vec::new();
        assert!(step_uring_reactor_submit(
            None,
            false,
            &[],
            &mut cqe_batch,
            UringReactor::submit_io,
        ));
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let reactor: &mut UringReactor = guard.as_mut().unwrap();
            assert!(!step_uring_reactor_submit(
                Some(reactor),
                false,
                &[],
                &mut cqe_batch,
                |_: &mut UringReactor| Err(io::Error::from_raw_os_error(EINTR)),
            ));
            assert!(!step_uring_reactor_submit(
                Some(reactor),
                false,
                &[],
                &mut cqe_batch,
                |_: &mut UringReactor| Err(io::Error::from_raw_os_error(EAGAIN)),
            ));
            assert!(!step_uring_reactor_submit(
                Some(reactor),
                false,
                &[],
                &mut cqe_batch,
                |_: &mut UringReactor| Err(io::Error::from_raw_os_error(EBUSY)),
            ));
            assert!(step_uring_reactor_submit(
                Some(reactor),
                false,
                &[],
                &mut cqe_batch,
                |_: &mut UringReactor| Err(io::Error::other("fatal")),
            ));
            reactor.active_slots = 0;
            assert!(step_uring_reactor_submit(
                Some(reactor),
                true,
                &[],
                &mut cqe_batch,
                UringReactor::submit_io,
            ));
            reactor.active_slots = 1;
            reactor.local_ready.push(99);
            reactor.slots[0].as_mut().unwrap().closing = true;
            reactor.local_ready.push(0);
            reactor.slots.push(Some(UringConnSlot {
                fd: -1,
                connection_id: 2,
                read_buf: None,
                read_pos: 0,
                read_len: 0,
                write_buf: None,
                write_pos: 0,
                write_len: 0,
                pending_write: Vec::new(),
                pending_write_pos: 0,
                send_staged: false,
                recv_inflight: false,
                send_inflight: false,
                close_inflight: false,
                flush_pending: false,
                cancel_inflight: false,
                eof: false,
                write_shutdown: false,
                shutdown_inflight: false,
                shutdown_done: false,
                closing: false,
                read_err: None,
                write_err: None,
                waker: Waker::noop().clone(),
                task: None,
                in_local_ready: true,
            }));
            reactor.local_ready.push(1);
            reactor.slots.push(Some(UringConnSlot {
                fd: -1,
                connection_id: 3,
                read_buf: None,
                read_pos: 0,
                read_len: 0,
                write_buf: None,
                write_pos: 0,
                write_len: 0,
                pending_write: Vec::new(),
                pending_write_pos: 0,
                send_staged: false,
                recv_inflight: false,
                send_inflight: false,
                close_inflight: false,
                flush_pending: false,
                cancel_inflight: false,
                eof: false,
                write_shutdown: false,
                shutdown_inflight: false,
                shutdown_done: false,
                closing: false,
                read_err: None,
                write_err: None,
                waker: Waker::noop().clone(),
                task: Some(Box::pin(poll_fn(|_: &mut task::Context<'_>| {
                    URING_REACTOR.with(|inner: &RefCell<Option<UringReactor>>| {
                        let mut g: RefMut<'_, Option<UringReactor>> = inner.borrow_mut();
                        g.as_mut().unwrap().slots[2].as_mut().unwrap().closing = true;
                    });
                    Poll::Pending
                }))),
                in_local_ready: true,
            }));
            reactor.local_ready.push(2);
            reactor.slots.push(Some(UringConnSlot {
                fd: -1,
                connection_id: 4,
                read_buf: None,
                read_pos: 0,
                read_len: 0,
                write_buf: None,
                write_pos: 0,
                write_len: 0,
                pending_write: Vec::new(),
                pending_write_pos: 0,
                send_staged: false,
                recv_inflight: false,
                send_inflight: false,
                close_inflight: false,
                flush_pending: false,
                cancel_inflight: false,
                eof: false,
                write_shutdown: false,
                shutdown_inflight: false,
                shutdown_done: false,
                closing: false,
                read_err: None,
                write_err: None,
                waker: Waker::noop().clone(),
                task: Some(Box::pin(poll_fn(|_: &mut task::Context<'_>| {
                    URING_REACTOR.with(|inner: &RefCell<Option<UringReactor>>| {
                        let mut g: RefMut<'_, Option<UringReactor>> = inner.borrow_mut();
                        g.as_mut().unwrap().slots[3] = None;
                    });
                    Poll::Ready(())
                }))),
                in_local_ready: true,
            }));
            reactor.local_ready.push(3);
        });
        poll_local_ready_slots();
        let saved: Option<UringReactor> =
            URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
                let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
                let reactor: &mut UringReactor = guard.as_mut().unwrap();
                reactor.slots.push(Some(UringConnSlot {
                    fd: -1,
                    connection_id: 5,
                    read_buf: None,
                    read_pos: 0,
                    read_len: 0,
                    write_buf: None,
                    write_pos: 0,
                    write_len: 0,
                    pending_write: Vec::new(),
                    pending_write_pos: 0,
                    send_staged: false,
                    recv_inflight: false,
                    send_inflight: false,
                    close_inflight: false,
                    flush_pending: false,
                    cancel_inflight: false,
                    eof: false,
                    write_shutdown: false,
                    shutdown_inflight: false,
                    shutdown_done: false,
                    closing: false,
                    read_err: None,
                    write_err: None,
                    waker: Waker::noop().clone(),
                    task: Some(Box::pin(poll_fn(|_: &mut task::Context<'_>| {
                        URING_REACTOR.with(|inner: &RefCell<Option<UringReactor>>| {
                            let _: Option<UringReactor> = inner.borrow_mut().take();
                        });
                        Poll::Pending
                    }))),
                    in_local_ready: true,
                }));
                reactor.local_ready.push(4);
                None
            });
        drop(saved);
        poll_local_ready_slots();
    });
    assert!(exercised);
    let exercised_dispatch: bool = with_uring_slot(|_: &mut UringTcpTransport| {
        let cfg_ttl: UringWorkerConfig = UringWorkerConfig {
            env: env_plain.clone(),
            listener_fd: -1,
            local_addr: dummy_addr,
            configured_ttl: Some(64),
            is_v6: false,
            is_tls: false,
            owner_thread: thread::current().id(),
        };
        let mut accept_slots: Vec<UringAcceptSlot> = vec![
            UringAcceptSlot {
                addr: Box::new(unsafe { mem::zeroed() }),
                addr_len: Box::new(mem::size_of::<sockaddr_storage>() as socklen_t),
                inflight: true,
            },
            UringAcceptSlot {
                addr: Box::new(unsafe { mem::zeroed() }),
                addr_len: Box::new(mem::size_of::<sockaddr_storage>() as socklen_t),
                inflight: false,
            },
        ];
        let mut shutdown_initiated: bool = false;
        let mut retired_tasks: Vec<UringTaskFuture> = Vec::new();
        dispatch_uring_cqe_batch(
            None,
            &cfg_ttl,
            &[],
            &mut accept_slots,
            &mut shutdown_initiated,
            &mut retired_tasks,
        );
        let (_l1, _c1, fd1): (net::TcpListener, net::TcpStream, RawFd) = make_connected_raw_fd();
        let (_l2, _c2, fd2): (net::TcpListener, net::TcpStream, RawFd) = make_connected_raw_fd();
        let (_l3, _c3, fd3): (net::TcpListener, net::TcpStream, RawFd) = make_connected_raw_fd();
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let reactor: &mut UringReactor = guard.as_mut().unwrap();
            reactor.next_connection_id = 0;
            dispatch_uring_cqe_batch(
                Some(reactor),
                &cfg_ttl,
                &[
                    (encode_uring_user_data(URING_TAG_ACCEPT, 99), fd1),
                    (encode_uring_user_data(URING_TAG_ACCEPT, 0), fd1),
                ],
                &mut accept_slots,
                &mut shutdown_initiated,
                &mut retired_tasks,
            );
            reactor.next_connection_id = 10;
            dispatch_uring_cqe_batch(
                Some(reactor),
                &cfg_ttl,
                &[(encode_uring_user_data(URING_TAG_ACCEPT, 0), fd2)],
                &mut accept_slots,
                &mut shutdown_initiated,
                &mut retired_tasks,
            );
            if let Some(Some(accepted_slot)) = reactor.slots.get_mut(1) {
                let accepted_fd: RawFd = accepted_slot.fd;
                accepted_slot.fd = -1;
                if accepted_fd >= 0 {
                    let _: c_int = unsafe { close(accepted_fd) };
                }
            }
            let slot0: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
            slot0.read_pos = 0;
            slot0.read_len = 4;
            slot0.closing = false;
            dispatch_uring_cqe_batch(
                Some(reactor),
                &cfg_ttl,
                &[
                    (encode_uring_user_data(URING_TAG_RECV, 99), -EPIPE),
                    (encode_uring_user_data(URING_TAG_RECV, 0), -EPIPE),
                ],
                &mut accept_slots,
                &mut shutdown_initiated,
                &mut retired_tasks,
            );
            let slot0_b: &mut UringConnSlot = reactor.slots[0].as_mut().unwrap();
            slot0_b.read_pos = 0;
            slot0_b.read_len = 0;
            slot0_b.closing = true;
            dispatch_uring_cqe_batch(
                Some(reactor),
                &cfg_ttl,
                &[(encode_uring_user_data(URING_TAG_RECV, 0), -ECANCELED)],
                &mut accept_slots,
                &mut shutdown_initiated,
                &mut retired_tasks,
            );
            let poison_wake: Arc<UringWakeState> = Arc::clone(&reactor.wake_state);
            let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
                let _g: sync::MutexGuard<'_, Vec<usize>> = poison_wake.ready.lock().unwrap();
                panic!("poison dispatch wake");
            })
            .join();
            dispatch_uring_cqe_batch(
                Some(reactor),
                &cfg_ttl,
                &[(encode_uring_user_data(URING_TAG_EVENTFD, 0), 0)],
                &mut accept_slots,
                &mut shutdown_initiated,
                &mut retired_tasks,
            );
            reactor.slots.push(None);
            reactor
                .wake_state
                .shutdown
                .store(true, sync::atomic::Ordering::SeqCst);
            accept_slots[0].inflight = true;
            accept_slots[1].inflight = false;
            dispatch_uring_cqe_batch(
                Some(reactor),
                &cfg_ttl,
                &[],
                &mut accept_slots,
                &mut shutdown_initiated,
                &mut retired_tasks,
            );
            assert!(shutdown_initiated);
            dispatch_uring_cqe_batch(
                Some(reactor),
                &cfg_ttl,
                &[(encode_uring_user_data(URING_TAG_ACCEPT, 0), fd3)],
                &mut accept_slots,
                &mut shutdown_initiated,
                &mut retired_tasks,
            );
        });
        drop(retired_tasks);
    });
    assert!(exercised_dispatch);
    let l_unavail: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_s1, r1): (Sender<()>, Receiver<()>) = channel(());
    let (rt1, _rr1): (Sender<bool>, Receiver<bool>) = channel(false);
    assert!(
        try_serve_uring_tcp_with(
            env_plain.clone(),
            vec![l_unavail],
            r1,
            rt1,
            UringServeHooks {
                uring_available: false,
                local_addr: TcpListener::local_addr,
                into_std: TcpListener::into_std,
                create_eventfd: || -1,
                spawn_worker: |_: usize, _: UringWorkerStart| Err(io::Error::other("no")),
                recover_listener: TcpListener::from_std,
            },
        )
        .await
        .is_err()
    );
    let l_addr_err: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_s2, r2): (Sender<()>, Receiver<()>) = channel(());
    let (rt2, _rr2): (Sender<bool>, Receiver<bool>) = channel(false);
    assert!(
        try_serve_uring_tcp_with(
            env_plain.clone(),
            vec![l_addr_err],
            r2,
            rt2,
            UringServeHooks {
                uring_available: true,
                local_addr: |_: &TcpListener| Err(io::Error::other("addr")),
                into_std: TcpListener::into_std,
                create_eventfd: || -1,
                spawn_worker: |_: usize, _: UringWorkerStart| Err(io::Error::other("no")),
                recover_listener: TcpListener::from_std,
            },
        )
        .await
        .is_err()
    );
    let l_std_err: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_s3, r3): (Sender<()>, Receiver<()>) = channel(());
    let (rt3, _rr3): (Sender<bool>, Receiver<bool>) = channel(false);
    assert!(
        try_serve_uring_tcp_with(
            env_plain.clone(),
            vec![l_std_err],
            r3,
            rt3,
            UringServeHooks {
                uring_available: true,
                local_addr: TcpListener::local_addr,
                into_std: |_: TcpListener| Err(io::Error::other("std")),
                create_eventfd: || -1,
                spawn_worker: |_: usize, _: UringWorkerStart| Err(io::Error::other("no")),
                recover_listener: TcpListener::from_std,
            },
        )
        .await
        .is_ok()
    );
    let l_efd_err: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_s4, r4): (Sender<()>, Receiver<()>) = channel(());
    let (rt4, _rr4): (Sender<bool>, Receiver<bool>) = channel(false);
    assert!(
        try_serve_uring_tcp_with(
            env_plain.clone(),
            vec![l_efd_err],
            r4,
            rt4,
            UringServeHooks {
                uring_available: true,
                local_addr: TcpListener::local_addr,
                into_std: TcpListener::into_std,
                create_eventfd: || -1,
                spawn_worker: |_: usize, _: UringWorkerStart| Err(io::Error::other("no")),
                recover_listener: TcpListener::from_std,
            },
        )
        .await
        .is_err()
    );
    let l_spawn_err: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_s5, r5): (Sender<()>, Receiver<()>) = channel(());
    let (rt5, _rr5): (Sender<bool>, Receiver<bool>) = channel(false);
    assert!(
        try_serve_uring_tcp_with(
            env_plain.clone(),
            vec![l_spawn_err],
            r5,
            rt5,
            UringServeHooks {
                uring_available: true,
                local_addr: TcpListener::local_addr,
                into_std: TcpListener::into_std,
                create_eventfd: || unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) },
                spawn_worker: |_: usize, _: UringWorkerStart| Err(io::Error::other("spawn")),
                recover_listener: |_: net::TcpListener| Err(io::Error::other("rec")),
            },
        )
        .await
        .is_ok()
    );
    let l_init_false: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_s6, r6): (Sender<()>, Receiver<()>) = channel(());
    let (rt6, _rr6): (Sender<bool>, Receiver<bool>) = channel(false);
    assert!(
        try_serve_uring_tcp_with(
            env_plain.clone(),
            vec![l_init_false],
            r6,
            rt6,
            UringServeHooks {
                uring_available: true,
                local_addr: TcpListener::local_addr,
                into_std: TcpListener::into_std,
                create_eventfd: || unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) },
                spawn_worker: |_: usize, start: UringWorkerStart| {
                    let _: Result<(), _> = start.ready_tx.send(false);
                    Ok(thread::spawn(|| {}))
                },
                recover_listener: TcpListener::from_std,
            },
        )
        .await
        .is_err()
    );
    let std_l7: net::TcpListener = net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    std_l7.set_nonblocking(true).unwrap();
    let wake7: Arc<UringWakeState> = Arc::new(UringWakeState {
        eventfd: -1,
        ready: Mutex::new(Vec::new()),
        signaled: AtomicBool::new(false),
        shutdown: AtomicBool::new(false),
    });
    let join7: thread::JoinHandle<()> = thread::spawn(|| {});
    assert!(
        teardown_uring_workers(vec![wake7], vec![join7], std_l7, |_: net::TcpListener| {
            Err(io::Error::other("rec"))
        })
        .await
        .is_ok()
    );
}

#[test]
fn uring_multi_worker_accept_slots_edge() {
    let env_plain: ConnectionEnv = make_uring_test_env(ServerProtocol::Http1, None, None);
    let rt_multi: runtime::Runtime = runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt_multi.block_on(async {
        let l_multi: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (ms_tx, ms_rx): (Sender<()>, Receiver<()>) = channel(());
        let (mr_tx, _mr_rx): (Sender<bool>, Receiver<bool>) = channel(false);
        let task_m: JoinHandle<Result<(), Vec<TcpListener>>> =
            spawn(try_serve_uring_tcp(env_plain, vec![l_multi], ms_rx, mr_tx));
        sleep(Duration::from_millis(20)).await;
        let _: Result<(), SendError<()>> = ms_tx.send(());
        assert!(task_m.await.unwrap().is_ok());
    });
}
