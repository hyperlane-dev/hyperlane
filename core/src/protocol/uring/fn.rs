use super::*;

/// Encodes an 8-bit operation tag and 56-bit slot index into an `io_uring` `user_data` value.
///
/// # Arguments
///
/// - `u64` - Operation tag (`URING_TAG_*`).
/// - `usize` - Slot or accept index.
///
/// # Returns
///
/// - `u64` - Packed `user_data` identifier.
#[inline(always)]
pub(crate) fn encode_uring_user_data(tag: u64, index: usize) -> u64 {
    (tag << URING_TAG_SHIFT) | ((index as u64) & URING_INDEX_MASK)
}

/// Decodes a packed `io_uring` `user_data` identifier into `(tag, index)`.
///
/// # Arguments
///
/// - `u64` - Packed `user_data` identifier.
///
/// # Returns
///
/// - `(u64, usize)` - Operation tag and slot index.
#[inline(always)]
pub(crate) fn decode_uring_user_data(user_data: u64) -> (u64, usize) {
    (
        user_data >> URING_TAG_SHIFT,
        (user_data & URING_INDEX_MASK) as usize,
    )
}

/// Builds an `io_uring` instance with single-issuer, deferred-taskrun, and cooperative-taskrun flags.
///
/// # Arguments
///
/// - `u32` - Requested submission queue depth.
///
/// # Returns
///
/// - `io::Result<IoUring>` - Initialized ring or kernel error.
pub(crate) fn build_uring_full(entries: u32) -> io::Result<IoUring> {
    IoUring::builder()
        .setup_single_issuer()
        .setup_defer_taskrun()
        .setup_coop_taskrun()
        .build(entries)
}

/// Builds an `io_uring` instance with cooperative-taskrun flag only.
///
/// # Arguments
///
/// - `u32` - Requested submission queue depth.
///
/// # Returns
///
/// - `io::Result<IoUring>` - Initialized ring or kernel error.
pub(crate) fn build_uring_coop(entries: u32) -> io::Result<IoUring> {
    IoUring::builder().setup_coop_taskrun().build(entries)
}

/// Builds a baseline `io_uring` instance with default kernel flags.
///
/// # Arguments
///
/// - `u32` - Requested submission queue depth.
///
/// # Returns
///
/// - `io::Result<IoUring>` - Initialized ring or kernel error.
pub(crate) fn build_uring_basic(entries: u32) -> io::Result<IoUring> {
    IoUring::new(entries)
}

/// Attempts to create one Linux `io_uring` ring across descending depths and builder tiers.
///
/// # Arguments
///
/// - `F1` - Full-flag builder tier.
/// - `F2` - Cooperative-taskrun fallback builder tier.
/// - `F3` - Basic fallback builder tier.
///
/// # Returns
///
/// - `Option<IoUring>` - A ready ring, or `None` when every candidate fails.
#[inline(always)]
pub(crate) fn try_create_uring_with<F1, F2, F3>(full: F1, coop: F2, basic: F3) -> Option<IoUring>
where
    F1: Fn(u32) -> io::Result<IoUring>,
    F2: Fn(u32) -> io::Result<IoUring>,
    F3: Fn(u32) -> io::Result<IoUring>,
{
    for entries in URING_RING_ENTRY_CANDIDATES {
        if let Ok(ring) = full(entries) {
            return Some(ring);
        }
        if let Ok(ring) = coop(entries) {
            return Some(ring);
        }
        if let Ok(ring) = basic(entries) {
            return Some(ring);
        }
    }
    None
}

/// Attempts to create one Linux `io_uring` ring with the lowest-overhead kernel flags supported.
///
/// # Returns
///
/// - `Option<IoUring>` - A ready ring, or `None` when blocked by seccomp/kernel (`EPERM`/`ENOSYS`).
pub(crate) fn try_create_uring() -> Option<IoUring> {
    try_create_uring_with(build_uring_full, build_uring_coop, build_uring_basic)
}

/// Probes whether Linux `io_uring` is permitted in the current container/kernel environment.
///
/// # Returns
///
/// - `bool` - `true` when `io_uring_setup` succeeds.
pub(crate) fn uring_is_available() -> bool {
    IoUring::new(8).is_ok()
}

/// Converts a kernel-filled `sockaddr_storage` from `opcode::Accept` into a Rust [`SocketAddr`].
///
/// # Arguments
///
/// - `&sockaddr_storage` - Kernel-written peer address buffer.
/// - `SocketAddr` - Fallback address when family is unexpected.
///
/// # Returns
///
/// - `SocketAddr` - Decoded IPv4 or IPv6 remote peer address.
#[inline(always)]
pub(crate) fn decode_sockaddr(storage: &sockaddr_storage, fallback: SocketAddr) -> SocketAddr {
    let family: c_int = c_int::from(storage.ss_family);
    if family == AF_INET {
        // SAFETY: `ss_family == AF_INET` guarantees `storage` contains a valid `sockaddr_in`.
        let addr_in: sockaddr_in =
            unsafe { RawCast::read_cast::<sockaddr_storage, sockaddr_in>(storage) };
        let ip: Ipv4Addr = Ipv4Addr::from(u32::from_be(addr_in.sin_addr.s_addr));
        let port: u16 = u16::from_be(addr_in.sin_port);
        return SocketAddr::V4(SocketAddrV4::new(ip, port));
    }
    if family == AF_INET6 {
        // SAFETY: `ss_family == AF_INET6` guarantees `storage` contains a valid `sockaddr_in6`.
        let addr_in6: sockaddr_in6 =
            unsafe { RawCast::read_cast::<sockaddr_storage, sockaddr_in6>(storage) };
        let ip: Ipv6Addr = Ipv6Addr::from(addr_in6.sin6_addr.s6_addr);
        let port: u16 = u16::from_be(addr_in6.sin6_port);
        return SocketAddr::V6(SocketAddrV6::new(
            ip,
            port,
            addr_in6.sin6_flowinfo,
            addr_in6.sin6_scope_id,
        ));
    }
    fallback
}

/// Applies optional IP TTL configured on `ServerConfig` to an accepted socket.
///
/// # Arguments
///
/// - `RawFd` - Accepted TCP socket descriptor.
/// - `u32` - Configured IP time-to-live value.
/// - `bool` - Whether the listener socket is IPv6.
#[inline(always)]
pub(crate) fn apply_socket_ttl(fd: RawFd, ttl: u32, is_v6: bool) {
    let val: c_int = ttl as c_int;
    let (level, opt): (c_int, c_int) = if is_v6 {
        (IPPROTO_IPV6, IPV6_UNICAST_HOPS)
    } else {
        (IPPROTO_IP, IP_TTL)
    };
    // SAFETY: `fd` is a valid TCP socket and `val` is a valid `c_int`.
    let _: c_int = unsafe {
        setsockopt(
            fd,
            level,
            opt,
            RawCast::as_c_void_ptr(&val),
            mem::size_of::<c_int>() as socklen_t,
        )
    };
}

/// Arms one `opcode::Accept` SQE on `listener_fd` using `slot`'s stable heap sockaddr storage.
///
/// # Arguments
///
/// - `&mut UringReactor` - The worker's `io_uring` reactor.
/// - `RawFd` - Exclusively bound listening TCP socket descriptor.
/// - `&mut UringAcceptSlot` - Fixed-address accept state slot.
/// - `usize` - Accept slot index.
#[inline(always)]
fn arm_accept_slot(
    reactor: &mut UringReactor,
    listener_fd: RawFd,
    slot: &mut UringAcceptSlot,
    idx: usize,
) {
    *slot.addr_len = mem::size_of::<sockaddr_storage>() as socklen_t;
    slot.inflight = true;
    let entry: squeue::Entry = opcode::Accept::new(
        types::Fd(listener_fd),
        RawCast::cast_mut_ptr::<sockaddr_storage, sockaddr>(&mut *slot.addr),
        &mut *slot.addr_len as *mut socklen_t,
    )
    .flags(SOCK_NONBLOCK | SOCK_CLOEXEC)
    .build()
    .user_data(encode_uring_user_data(URING_TAG_ACCEPT, idx));
    reactor.push_sqe(entry);
}

/// Arms `opcode::PollAdd(POLLIN)` on the worker's `eventfd` wakeup descriptor.
///
/// # Arguments
///
/// - `&mut UringReactor` - The worker's `io_uring` reactor.
#[inline(always)]
fn arm_eventfd_poll(reactor: &mut UringReactor) {
    let entry: squeue::Entry =
        opcode::PollAdd::new(types::Fd(reactor.wake_state.eventfd), POLLIN as u32)
            .build()
            .user_data(encode_uring_user_data(URING_TAG_EVENTFD, 0));
    reactor.push_sqe(entry);
}

/// Runs one plaintext HTTP/1.1 connection over [`UringTcpTransport`].
///
/// # Arguments
///
/// - `ConnectionEnv` - Shared server, compiled pipeline, and request configuration.
/// - `UringTcpTransport` - Zero-syscall `io_uring` transport handle.
async fn run_uring_h1(env: ConnectionEnv, transport: UringTcpTransport) {
    let mut stream: Stream = Stream::from_transport(transport, env.shared.request_config, false);
    env.shared
        .server
        .serve_h1_connection_stream(&env.shared.pipeline, &mut stream)
        .await;
}

/// Runs one HTTP/1.1 TLS connection over `TlsTransport<UringTcpTransport>`.
///
/// # Arguments
///
/// - `ConnectionEnv` - Shared server, compiled pipeline, TLS config, and request configuration.
/// - `UringTcpTransport` - Zero-syscall `io_uring` transport handle.
pub(crate) async fn run_uring_h1_tls(env: ConnectionEnv, transport: UringTcpTransport) {
    let Some(tls_config) = env.shared.tls_config.as_ref() else {
        return;
    };
    let Ok(Ok(tls_stream)) = bounded_handshake(
        env.shared.request_config,
        accept_unbuffered_tls(Arc::clone(tls_config), transport),
    )
    .await
    else {
        return;
    };
    if !negotiated_protocol_matches(&tls_stream, &env.shared.protocol) {
        return;
    }
    let mut stream: Stream = Stream::from_transport(tls_stream, env.shared.request_config, false);
    env.shared
        .server
        .serve_h1_connection_stream(&env.shared.pipeline, &mut stream)
        .await;
    let _: Result<Result<(), io::Error>, Elapsed> = bounded_handshake(
        env.shared.request_config,
        stream.get_mut_stream().shutdown(),
    )
    .await;
}

/// Polls every connection slot currently queued in `reactor.local_ready`.
///
/// Takes each slot's future out of thread-local storage before calling `poll` so that
/// [`UringTcpTransport::poll_read`] and [`UringTcpTransport::poll_write`] can mutably borrow
/// `URING_REACTOR` without re-entrancy conflicts.
pub(crate) fn poll_local_ready_slots() {
    loop {
        let next: Option<(usize, UringTaskFuture, Waker)> =
            URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
                let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
                let reactor: &mut UringReactor = guard.as_mut()?;
                while let Some(slot_id) = reactor.local_ready.pop() {
                    if let Some(Some(slot)) = reactor.slots.get_mut(slot_id) {
                        slot.in_local_ready = false;
                        if !slot.closing
                            && let Some(task) = slot.task.take()
                        {
                            let waker: Waker = mem::replace(&mut slot.waker, Waker::noop().clone());
                            return Some((slot_id, task, waker));
                        }
                    }
                }
                None
            });
        let Some((slot_id, mut task, waker)) = next else {
            break;
        };
        let mut cx: task::Context<'_> = task::Context::from_waker(&waker);
        let poll_res: Poll<()> = task.as_mut().poll(&mut cx);
        let mut pending_task: Option<UringTaskFuture> = match poll_res {
            Poll::Pending => Some(task),
            Poll::Ready(()) => {
                drop(task);
                None
            }
        };
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            let Some(reactor) = guard.as_mut() else {
                return;
            };
            match poll_res {
                Poll::Pending => {
                    let is_closing: bool = reactor
                        .slots
                        .get_mut(slot_id)
                        .and_then(|opt: &mut Option<UringConnSlot>| opt.as_mut())
                        .is_some_and(|slot: &mut UringConnSlot| {
                            if slot.closing {
                                true
                            } else {
                                slot.task = pending_task.take();
                                slot.waker = waker;
                                false
                            }
                        });
                    reactor.flush_staged_send(slot_id, is_closing);
                    if is_closing {
                        reactor.advance_close(slot_id);
                    }
                }
                Poll::Ready(()) => {
                    if let Some(Some(slot)) = reactor.slots.get_mut(slot_id) {
                        slot.closing = true;
                    }
                    reactor.flush_staged_send(slot_id, true);
                    reactor.advance_close(slot_id);
                }
            }
        });
        drop(pending_task);
    }
}

/// Submits queued `io_uring` operations and drains ready CQEs for one reactor tick.
///
/// # Arguments
///
/// - `Option<&mut UringReactor>` - Active thread-local reactor reference.
/// - `bool` - Whether graceful shutdown has already been initiated.
/// - `&[UringAcceptSlot]` - Accept slots checked for remaining in-flight accepts.
/// - `&mut Vec<(u64, i32)>` - Reusable buffer receiving drained `(user_data, result)` pairs.
/// - `F` - Kernel submit function (`UringReactor::submit_io` in production).
///
/// # Returns
///
/// - `bool` - `true` when the worker event loop should terminate.
#[inline(always)]
pub(crate) fn step_uring_reactor_submit<F>(
    reactor: Option<&mut UringReactor>,
    shutdown_initiated: bool,
    accept_slots: &[UringAcceptSlot],
    cqe_batch: &mut Vec<(u64, i32)>,
    submit_fn: F,
) -> bool
where
    F: FnOnce(&mut UringReactor) -> io::Result<usize>,
{
    let Some(reactor) = reactor else {
        return true;
    };
    if shutdown_initiated
        && reactor.active_slots == 0
        && accept_slots.iter().all(|s: &UringAcceptSlot| !s.inflight)
    {
        return true;
    }
    if let Err(err) = submit_fn(reactor) {
        let raw: Option<i32> = err.raw_os_error();
        let retryable_io: bool = raw == Some(EINTR) || raw == Some(EAGAIN);
        if !retryable_io && raw != Some(EBUSY) {
            return true;
        }
    }
    cqe_batch.clear();
    for cqe in reactor.ring.completion() {
        cqe_batch.push((cqe.user_data(), cqe.result()));
    }
    false
}

/// Processes one drained CQE batch and initiates worker shutdown once requested.
///
/// # Arguments
///
/// - `Option<&mut UringReactor>` - Active thread-local reactor reference.
/// - `&UringWorkerConfig` - Immutable worker configuration.
/// - `&[(u64, i32)]` - Drained completion entries.
/// - `&mut [UringAcceptSlot]` - Fixed-address accept state slots.
/// - `&mut bool` - Tracks whether graceful shutdown has started.
/// - `&mut Vec<UringTaskFuture>` - Receives retired futures to drop outside TLS borrows.
#[inline(always)]
pub(crate) fn dispatch_uring_cqe_batch(
    reactor: Option<&mut UringReactor>,
    config: &UringWorkerConfig,
    cqe_batch: &[(u64, i32)],
    accept_slots: &mut [UringAcceptSlot],
    shutdown_initiated: &mut bool,
    retired_tasks: &mut Vec<UringTaskFuture>,
) {
    let Some(reactor) = reactor else {
        return;
    };
    let mut shutdown_now: bool = false;
    for &(user_data, res) in cqe_batch {
        let (tag, idx): (u64, usize) = decode_uring_user_data(user_data);
        match tag {
            URING_TAG_ACCEPT => {
                if let Some(acc) = accept_slots.get_mut(idx) {
                    acc.inflight = false;
                    if res >= 0 && !*shutdown_initiated {
                        let fd: RawFd = res;
                        if reactor.next_connection_id == 0 {
                            // SAFETY: The accepted descriptor is live and has no submitted I/O.
                            let _: c_int = unsafe { close(fd) };
                            arm_accept_slot(reactor, config.listener_fd, acc, idx);
                            continue;
                        }
                        let connection_id: u64 = reactor.next_connection_id;
                        reactor.next_connection_id = connection_id.checked_add(1).unwrap_or(0);
                        if let Some(ttl) = config.configured_ttl {
                            apply_socket_ttl(fd, ttl, config.is_v6);
                        }
                        let remote: SocketAddr = decode_sockaddr(&acc.addr, config.local_addr);
                        let peers: StreamPeers = StreamPeers {
                            local: config.local_addr,
                            remote,
                        };
                        let slot_id: usize = match reactor.free_slots.pop() {
                            Some(id) => id,
                            None => {
                                let id: usize = reactor.slots.len();
                                reactor.slots.push(None);
                                reactor.waker_cache.push(None);
                                id
                            }
                        };
                        let waker: Waker = reactor.waker_cache[slot_id]
                            .get_or_insert_with(|| {
                                Waker::from(Arc::new(UringSlotWaker {
                                    slot_id,
                                    wake_state: Arc::clone(&reactor.wake_state),
                                }))
                            })
                            .clone();
                        let transport: UringTcpTransport = UringTcpTransport {
                            slot_id,
                            connection_id,
                            owner_thread: config.owner_thread,
                            peers,
                        };
                        let task: UringTaskFuture = if config.is_tls {
                            Box::pin(run_uring_h1_tls(config.env.clone(), transport))
                        } else {
                            Box::pin(run_uring_h1(config.env.clone(), transport))
                        };
                        reactor.slots[slot_id] = Some(UringConnSlot {
                            fd,
                            connection_id,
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
                            waker,
                            task: Some(task),
                            in_local_ready: false,
                        });
                        reactor.active_slots += 1;
                        reactor.schedule_local(slot_id);
                    } else if res >= 0 {
                        // SAFETY: Shutdown already started; close the late accepted fd immediately.
                        let _: c_int = unsafe { close(res) };
                    }
                    if !*shutdown_initiated {
                        arm_accept_slot(reactor, config.listener_fd, acc, idx);
                    }
                }
            }
            URING_TAG_RECV => {
                let mut should_close: bool = false;
                let mut recycled_read: Option<Box<[u8]>> = None;
                if let Some(Some(slot)) = reactor.slots.get_mut(idx) {
                    slot.recv_inflight = false;
                    if res > 0 {
                        slot.read_pos = 0;
                        slot.read_len = res as usize;
                    } else {
                        if res == 0 {
                            slot.eof = true;
                        } else if res != -ECANCELED {
                            slot.read_err = Some(-res);
                        }
                        if slot.read_pos >= slot.read_len {
                            recycled_read = slot.read_buf.take();
                        }
                    }
                    should_close = slot.closing;
                }
                if let Some(buf) = recycled_read {
                    reactor.return_buf(buf);
                }
                if should_close {
                    reactor.advance_close(idx);
                } else {
                    reactor.schedule_local(idx);
                }
            }
            URING_TAG_SEND => reactor.complete_send(idx, res),
            URING_TAG_CLOSE => reactor.complete_close(idx, res),
            URING_TAG_CANCEL => reactor.complete_cancel(idx),
            URING_TAG_SHUTDOWN => reactor.complete_shutdown(idx, res),
            URING_TAG_EVENTFD => {
                let mut counter: u64 = 0;
                // SAFETY: Reading 8 bytes from a valid nonblocking eventfd drains the counter.
                let _: isize = unsafe {
                    read(
                        reactor.wake_state.eventfd,
                        RawCast::as_c_void_mut_ptr(&mut counter),
                        mem::size_of::<u64>(),
                    )
                };
                reactor
                    .wake_state
                    .signaled
                    .store(false, sync::atomic::Ordering::SeqCst);
                let mut external: Vec<usize> = Vec::new();
                if let Ok(mut ready_list) = reactor.wake_state.ready.lock() {
                    mem::swap(&mut *ready_list, &mut external);
                }
                for slot_id in external {
                    reactor.schedule_local(slot_id);
                }
                if reactor
                    .wake_state
                    .shutdown
                    .load(sync::atomic::Ordering::SeqCst)
                {
                    shutdown_now = true;
                } else {
                    arm_eventfd_poll(reactor);
                }
            }
            _ => {}
        }
    }
    if !*shutdown_initiated
        && (shutdown_now
            || reactor
                .wake_state
                .shutdown
                .load(sync::atomic::Ordering::SeqCst))
    {
        *shutdown_initiated = true;
        for (acc_idx, acc) in accept_slots.iter().enumerate() {
            if acc.inflight {
                let cancel: squeue::Entry =
                    opcode::AsyncCancel::new(encode_uring_user_data(URING_TAG_ACCEPT, acc_idx))
                        .build()
                        .user_data(encode_uring_user_data(URING_TAG_ACCEPT_CANCEL, acc_idx));
                reactor.push_sqe(cancel);
            }
        }
        let total_slots: usize = reactor.slots.len();
        for slot_id in 0..total_slots {
            let needs_close: bool = if let Some(Some(slot)) = reactor.slots.get_mut(slot_id) {
                if let Some(task) = slot.task.take() {
                    retired_tasks.push(task);
                }
                slot.closing = true;
                true
            } else {
                false
            };
            if needs_close {
                reactor.advance_close(slot_id);
            }
        }
    }
}

/// Runs one dedicated Linux `io_uring` worker event loop using an already-probed ring option.
///
/// # Arguments
///
/// - `Option<IoUring>` - Initialized ring, or `None` if ring creation failed.
/// - `UringWorkerStart` - Worker startup configuration and readiness channel.
pub(crate) fn run_uring_worker_with_ring(ring: Option<IoUring>, start: UringWorkerStart) {
    let UringWorkerStart {
        env,
        listener_fd,
        local_addr,
        wake_state,
        tokio_handle,
        accept_slot_count,
        ready_tx,
    } = start;
    let _tokio_guard: EnterGuard<'_> = tokio_handle.enter();
    let Some(ring) = ring else {
        let _: Result<(), _> = ready_tx.send(false);
        return;
    };
    let _: Result<(), _> = ready_tx.send(true);
    let configured_ttl: Option<u32> = env.shared.server.get_server_config().get_ttl();
    let is_v6: bool = local_addr.is_ipv6();
    let is_tls: bool = env.shared.tls_config.is_some();
    let owner_thread: thread::ThreadId = thread::current().id();
    let config: UringWorkerConfig = UringWorkerConfig {
        env,
        listener_fd,
        local_addr,
        configured_ttl,
        is_v6,
        is_tls,
        owner_thread,
    };
    let mut accept_slots: Vec<UringAcceptSlot> = (0..accept_slot_count)
        .map(|_: usize| UringAcceptSlot {
            // SAFETY: `sockaddr_storage` is a plain C POD struct valid when zero-initialized.
            addr: Box::new(unsafe { mem::zeroed() }),
            addr_len: Box::new(mem::size_of::<sockaddr_storage>() as socklen_t),
            inflight: false,
        })
        .collect();
    URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
        let mut reactor: UringReactor = UringReactor {
            ring,
            pending_submissions: VecDeque::new(),
            slots: Vec::with_capacity(256),
            free_slots: Vec::with_capacity(256),
            buf_pool: Vec::with_capacity(URING_MAX_POOLED_BUFS),
            waker_cache: Vec::with_capacity(256),
            local_ready: Vec::with_capacity(256),
            wake_state: Arc::clone(&wake_state),
            active_slots: 0,
            next_connection_id: 1,
            owner_thread,
        };
        arm_eventfd_poll(&mut reactor);
        for (idx, slot) in accept_slots.iter_mut().enumerate() {
            arm_accept_slot(&mut reactor, config.listener_fd, slot, idx);
        }
        *cell.borrow_mut() = Some(reactor);
    });
    let mut cqe_batch: Vec<(u64, i32)> = Vec::with_capacity(512);
    let mut shutdown_initiated: bool = false;
    loop {
        let should_exit: bool = URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            step_uring_reactor_submit(
                guard.as_mut(),
                shutdown_initiated,
                &accept_slots,
                &mut cqe_batch,
                UringReactor::submit_io,
            )
        });
        if should_exit {
            break;
        }
        let mut retired_tasks: Vec<UringTaskFuture> = Vec::new();
        URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
            let mut guard: RefMut<'_, Option<UringReactor>> = cell.borrow_mut();
            dispatch_uring_cqe_batch(
                guard.as_mut(),
                &config,
                &cqe_batch,
                &mut accept_slots,
                &mut shutdown_initiated,
                &mut retired_tasks,
            );
        });
        drop(retired_tasks);
        if !shutdown_initiated {
            poll_local_ready_slots();
        }
    }
    URING_REACTOR.with(|cell: &RefCell<Option<UringReactor>>| {
        *cell.borrow_mut() = None;
    });
}

/// Runs one dedicated Linux `io_uring` worker thread serving HTTP/1.1 or HTTP/1.1-TLS connections.
///
/// # Arguments
///
/// - `UringWorkerStart` - Worker startup configuration and readiness channel.
fn run_uring_worker_thread(start: UringWorkerStart) {
    run_uring_worker_with_ring(try_create_uring(), start);
}

/// Creates a fresh nonblocking close-on-exec Linux `eventfd`.
///
/// # Returns
///
/// - `RawFd` - Non-negative descriptor on success, or `-1` on OS error.
fn create_uring_eventfd() -> RawFd {
    // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` creates a fresh owned eventfd.
    unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) }
}

/// Spawns one named Linux `io_uring` worker thread.
///
/// # Arguments
///
/// - `usize` - Zero-based worker index used for thread naming.
/// - `UringWorkerStart` - Worker startup parameters.
///
/// # Returns
///
/// - `io::Result<thread::JoinHandle<()>>` - Spawned OS thread handle or error.
fn spawn_uring_worker_thread(
    worker_idx: usize,
    start: UringWorkerStart,
) -> io::Result<thread::JoinHandle<()>> {
    let thread_name: String = format!("{URING_THREAD_NAME_PREFIX}{worker_idx}");
    thread::Builder::new()
        .name(thread_name)
        .spawn(move || run_uring_worker_thread(start))
}

/// Stops all started `io_uring` workers and recovers the Tokio listener for Tokio fallback.
///
/// # Arguments
///
/// - `Vec<Arc<UringWakeState>>` - Wake states for already-started workers.
/// - `Vec<thread::JoinHandle<()>>` - Join handles for already-started workers.
/// - `net::TcpListener` - Standard TCP listener to hand back to Tokio.
/// - `F` - Listener recovery function (`TcpListener::from_std` in production).
///
/// # Returns
///
/// - `Result<(), Vec<TcpListener>>` - `Err(vec![listener])` on recovery, or `Ok(())` if recovery fails.
pub(crate) async fn teardown_uring_workers<F>(
    wake_states: Vec<Arc<UringWakeState>>,
    handles: Vec<thread::JoinHandle<()>>,
    std_listener: net::TcpListener,
    recover_listener: F,
) -> Result<(), Vec<TcpListener>>
where
    F: FnOnce(net::TcpListener) -> io::Result<TcpListener>,
{
    for wake in &wake_states {
        wake.trigger_shutdown();
    }
    for handle in handles {
        let _: Result<Result<(), Box<dyn Any + Send>>, JoinError> =
            spawn_blocking(move || handle.join()).await;
    }
    if let Ok(tokio_l) = recover_listener(std_listener) {
        return Err(vec![tokio_l]);
    }
    Ok(())
}

/// Serves `Http1` TCP listeners on per-worker Linux `io_uring` threads using injected OS hooks.
///
/// # Arguments
///
/// - `ConnectionEnv` - Shared server state, compiled pipeline, and TLS configuration.
/// - `Vec<TcpListener>` - Exclusively bound listener(s) handed over from `Server::run`.
/// - `Receiver<()>` - Graceful shutdown signal.
/// - `Sender<bool>` - Running-state publisher updated only after every worker exits and the socket closes.
/// - `UringServeHooks<FAddr, FStd, FEfd, FSpawn, FRecover>` - OS availability, listener, eventfd, thread-spawn, and recovery hooks.
///
/// # Returns
///
/// - `Result<(), Vec<TcpListener>>` - `Ok(())` after serving to shutdown, or `Err(listeners)` to fall back to Tokio.
pub(crate) async fn try_serve_uring_tcp_with<FAddr, FStd, FEfd, FSpawn, FRecover>(
    env: ConnectionEnv,
    mut listeners: Vec<TcpListener>,
    mut shutdown_receiver: Receiver<()>,
    running_sender: Sender<bool>,
    mut hooks: UringServeHooks<FAddr, FStd, FEfd, FSpawn, FRecover>,
) -> Result<(), Vec<TcpListener>>
where
    FAddr: FnOnce(&TcpListener) -> io::Result<SocketAddr>,
    FStd: FnOnce(TcpListener) -> io::Result<net::TcpListener>,
    FEfd: FnMut() -> RawFd,
    FSpawn: FnMut(usize, UringWorkerStart) -> io::Result<thread::JoinHandle<()>>,
    FRecover: FnOnce(net::TcpListener) -> io::Result<TcpListener>,
{
    if env.shared.protocol != ServerProtocol::Http1
        || listeners.len() != 1
        || !hooks.uring_available
    {
        return Err(listeners);
    }
    let listener: TcpListener = listeners.remove(0);
    let Ok(local_addr) = (hooks.local_addr)(&listener) else {
        return Err(vec![listener]);
    };
    let std_listener: net::TcpListener = match (hooks.into_std)(listener) {
        Ok(std_l) => std_l,
        Err(_) => return Ok(()),
    };
    let listener_fd: RawFd = std_listener.as_raw_fd();
    let tokio_handle: Handle = Handle::current();
    let worker_count: usize =
        effective_worker_count(tokio_handle.metrics().num_workers()).clamp(1, 64);
    let accept_slot_count: usize = if worker_count > 1 {
        URING_MULTI_WORKER_ACCEPT_SLOTS
    } else {
        URING_SINGLE_WORKER_ACCEPT_SLOTS
    };
    let mut wake_states: Vec<Arc<UringWakeState>> = Vec::with_capacity(worker_count);
    let mut handles: Vec<thread::JoinHandle<()>> = Vec::with_capacity(worker_count);
    for worker_idx in 0..worker_count {
        let efd: RawFd = (hooks.create_eventfd)();
        if efd < 0 {
            return teardown_uring_workers(
                wake_states,
                handles,
                std_listener,
                hooks.recover_listener,
            )
            .await;
        }
        let wake_state: Arc<UringWakeState> = Arc::new(UringWakeState {
            eventfd: efd,
            ready: Mutex::new(Vec::with_capacity(64)),
            signaled: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
        });
        let (ready_tx, ready_rx) = sync_channel::<bool>(1);
        let start: UringWorkerStart = UringWorkerStart {
            env: env.clone(),
            listener_fd,
            local_addr,
            wake_state: Arc::clone(&wake_state),
            tokio_handle: tokio_handle.clone(),
            accept_slot_count,
            ready_tx,
        };
        match (hooks.spawn_worker)(worker_idx, start) {
            Ok(handle) => {
                let initialized: bool =
                    matches!(spawn_blocking(move || ready_rx.recv()).await, Ok(Ok(true)));
                if initialized {
                    wake_states.push(wake_state);
                    handles.push(handle);
                } else {
                    wake_states.push(wake_state);
                    handles.push(handle);
                    return teardown_uring_workers(
                        wake_states,
                        handles,
                        std_listener,
                        hooks.recover_listener,
                    )
                    .await;
                }
            }
            Err(_) => {
                return teardown_uring_workers(
                    wake_states,
                    handles,
                    std_listener,
                    hooks.recover_listener,
                )
                .await;
            }
        }
    }
    let _: Result<(), _> = shutdown_receiver.changed().await;
    for wake in &wake_states {
        wake.trigger_shutdown();
    }
    for handle in handles {
        let _: Result<Result<(), Box<dyn Any + Send>>, JoinError> =
            spawn_blocking(move || handle.join()).await;
    }
    drop(std_listener);
    let _: Result<(), SendError<bool>> = running_sender.send(SERVER_STOPPED);
    Ok(())
}

/// Serves `Http1` or `Http1Tls` TCP listeners on per-worker Linux `io_uring` threads when available.
///
/// Falls back transparently by returning `Err(listeners)` when `io_uring` is not available
/// (for example under a restrictive container seccomp policy or older kernel) or when the
/// protocol is not HTTP/1.1.
///
/// # Arguments
///
/// - `ConnectionEnv` - Shared server state, compiled pipeline, and TLS configuration.
/// - `Vec<TcpListener>` - Exclusively bound listener(s) handed over from `Server::run`.
/// - `Receiver<()>` - Graceful shutdown signal.
/// - `Sender<bool>` - Running-state publisher updated only after every worker exits and the socket closes.
///
/// # Returns
///
/// - `Result<(), Vec<TcpListener>>` - `Ok(())` after serving to shutdown, or `Err(listeners)` to fall back to Tokio.
pub(crate) async fn try_serve_uring_tcp(
    env: ConnectionEnv,
    listeners: Vec<TcpListener>,
    shutdown_receiver: Receiver<()>,
    running_sender: Sender<bool>,
) -> Result<(), Vec<TcpListener>> {
    try_serve_uring_tcp_with(
        env,
        listeners,
        shutdown_receiver,
        running_sender,
        UringServeHooks {
            uring_available: uring_is_available(),
            local_addr: TcpListener::local_addr,
            into_std: TcpListener::into_std,
            create_eventfd: create_uring_eventfd,
            spawn_worker: spawn_uring_worker_thread,
            recover_listener: TcpListener::from_std,
        },
    )
    .await
}
