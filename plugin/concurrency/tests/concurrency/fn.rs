use super::*;

#[derive(Clone, Copy, Default)]
struct SlowRoute;

impl ServerHook for SlowRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        sleep(Duration::from_millis(80)).await;
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Ok.code())
            .set_body(b"ok");
        let wire: Vec<u8> = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Continue
    }
}

#[derive(Clone, Copy, Default)]
struct EarlyRejectRoute;

impl ServerHook for EarlyRejectRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        ctx.get_mut_response()
            .set_status_code(HttpStatus::BadRequest.code())
            .set_body(b"early-reject");
        let wire: Vec<u8> = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Reject
    }
}

async fn start_server(server: &mut Server) -> Result<(ServerControlHook, u16), String> {
    let listener: TcpListener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e: io::Error| format!("bind failed: {e}"))?;
    let port: u16 = listener
        .local_addr()
        .map_err(|e: io::Error| format!("local_addr failed: {e}"))?
        .port();
    let mut cfg: ServerConfig = ServerConfig::default();
    cfg.set_address(format!("127.0.0.1:{port}"))
        .set_protocol(ServerProtocol::Http1);
    server.server_config(cfg);
    drop(listener);
    let control: ServerControlHook = server
        .run()
        .await
        .map_err(|e: Box<ServerError>| format!("run failed: {e}"))?;
    Ok((control, port))
}

async fn send_raw(port: u16, req: &str) -> Result<String, String> {
    let res: Result<io::Result<Vec<u8>>, Elapsed> = timeout(Duration::from_secs(5), async {
        let mut conn: TcpStream = TcpStream::connect(("127.0.0.1", port)).await?;
        conn.write_all(req.as_bytes()).await?;
        let mut out: Vec<u8> = Vec::new();
        conn.read_to_end(&mut out).await?;
        Ok(out)
    })
    .await;
    let bytes: Vec<u8> = res
        .map_err(|_: Elapsed| "timeout".to_owned())?
        .map_err(|e: io::Error| format!("io error: {e}"))?;
    from_utf8(&bytes)
        .map(|s: &str| s.to_owned())
        .map_err(|e: Utf8Error| format!("utf8 error: {e}"))
}

#[test]
fn test_concurrency_global_prefix_raii_drop_and_adaptive_shedding() {
    let cfg: ConcurrencyConfig = ConcurrencyConfig::new(4)
        .with_prefix_limit(PrefixConcurrencyLimit::new("/api/heavy", 1))
        .with_adaptive(
            AdaptiveShedConfig::new(50, 2)
                .with_additive_increase(1)
                .with_decrease_percent(50),
        )
        .with_exempt_paths(["/healthz"]);
    let limiter: ConcurrencyLimiter = ConcurrencyLimiter::new(cfg);
    assert!(limiter.is_path_exempt("/healthz"));
    let p1: ConcurrencyPermit = limiter.try_acquire("/api/heavy/job").unwrap();
    assert_eq!(limiter.snapshot().get_in_flight(), 1usize);
    assert_eq!(limiter.prefix_in_flight("/api/heavy"), Some(1usize));
    assert_eq!(
        limiter.try_acquire("/api/heavy/other").err(),
        Some(ShedReason::PrefixLimitExceeded)
    );
    let p2: ConcurrencyPermit = limiter.try_acquire("/api/light").unwrap();
    let p3: ConcurrencyPermit = limiter.try_acquire("/api/light").unwrap();
    let p4: ConcurrencyPermit = limiter.try_acquire("/api/light").unwrap();
    assert_eq!(
        limiter.try_acquire("/api/light").err(),
        Some(ShedReason::GlobalLimitExceeded)
    );
    let mut ctx: Context = Context::default();
    ctx.set_attribute(ATTR_CONCURRENCY_PERMIT, p1.clone());
    drop(p1);
    assert_eq!(limiter.snapshot().get_in_flight(), 4usize);
    ctx.clear_attribute();
    assert_eq!(limiter.snapshot().get_in_flight(), 3usize);
    assert_eq!(limiter.prefix_in_flight("/api/heavy"), Some(0usize));
    p2.release();
    p2.release();
    assert_eq!(limiter.snapshot().get_in_flight(), 2usize);
    drop(p3);
    drop(p4);
    assert_eq!(limiter.snapshot().get_in_flight(), 0usize);
    limiter.record_latency_us(200_000);
    assert_eq!(limiter.snapshot().get_effective_limit(), 2usize);
    limiter.record_latency_us(5_000);
    assert_eq!(limiter.snapshot().get_effective_limit(), 3usize);
}

#[tokio::test]
async fn test_concurrency_bounded_wait_queue_and_timeout() {
    let cfg: ConcurrencyConfig = ConcurrencyConfig::new(1).with_wait_timeout_ms(120);
    let limiter: ConcurrencyLimiter = ConcurrencyLimiter::new(cfg);
    let held: ConcurrencyPermit = limiter.acquire("/work").await.unwrap();
    let ready: Arc<Notify> = Arc::new(Notify::new());
    let ready_clone: Arc<Notify> = Arc::clone(&ready);
    let limiter_wait: ConcurrencyLimiter = limiter.clone();
    let waiter: JoinHandle<Result<ConcurrencyPermit, ShedReason>> = spawn(async move {
        ready_clone.notify_one();
        limiter_wait.acquire("/work").await
    });
    ready.notified().await;
    sleep(Duration::from_millis(25)).await;
    held.release();
    let acquired: ConcurrencyPermit = waiter.await.unwrap().unwrap();
    let timed_out: Result<ConcurrencyPermit, ShedReason> = limiter.acquire("/work").await;
    assert_eq!(timed_out.err(), Some(ShedReason::WaitTimedOut));
    drop(acquired);
    assert_eq!(limiter.snapshot().get_in_flight(), 0usize);
}

#[tokio::test]
async fn test_concurrency_end_to_end_hyperlane_server() -> Result<(), String> {
    let mut unconfigured: Server = Server::default();
    unconfigured
        .request_middleware::<ConcurrencyRequestHook>()
        .response_middleware::<ConcurrencyResponseHook>()
        .route::<EarlyRejectRoute>("/early");
    let direct_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_addr: SocketAddr = direct_listener.local_addr().unwrap();
    let direct_client: TcpStream = TcpStream::connect(direct_addr).await.unwrap();
    let (direct_server, _): (TcpStream, SocketAddr) = direct_listener.accept().await.unwrap();
    let mut direct_stream: Stream = Stream::new(direct_server, RequestConfig::default(), false);
    let mut direct_ctx: Context = Context::default();
    direct_ctx.get_mut_request().set_path("/work".to_owned());
    let req_uninit: ConcurrencyRequestHook =
        ConcurrencyRequestHook::new(&mut direct_stream, &mut direct_ctx).await;
    assert_eq!(
        req_uninit.handle(&mut direct_stream, &mut direct_ctx).await,
        Status::Continue
    );
    let resp_uninit: ConcurrencyResponseHook =
        ConcurrencyResponseHook::new(&mut direct_stream, &mut direct_ctx).await;
    assert_eq!(
        resp_uninit
            .handle(&mut direct_stream, &mut direct_ctx)
            .await,
        Status::Continue
    );
    assert_eq!(
        ConcurrencyResponseHook::try_handle_sync(&mut direct_stream, &mut direct_ctx),
        Some(Status::Continue)
    );
    let (ctrl0, port0): (ServerControlHook, u16) = start_server(&mut unconfigured).await?;
    let resp0: String = send_raw(
        port0,
        "GET /early HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    ctrl0.shutdown().await;
    ctrl0.wait().await;
    assert!(
        resp0.starts_with("HTTP/1.1 400 Bad Request"),
        "got: {resp0}"
    );
    let cfg: ConcurrencyConfig = ConcurrencyConfig::new(1)
        .with_exempt_paths(["/healthz"])
        .with_retry_after_secs(2)
        .with_reject_body("text/plain; charset=utf-8", b"overloaded".to_vec());
    let plugin: &ConcurrencyPlugin = ConcurrencyPlugin::init(cfg);
    let mut server: Server = Server::default();
    server
        .request_middleware::<ConcurrencyRequestHook>()
        .response_middleware::<ConcurrencyResponseHook>()
        .route::<SlowRoute>("/slow")
        .route::<EarlyRejectRoute>("/early");
    let (ctrl, port): (ServerControlHook, u16) = start_server(&mut server).await?;
    let req_slow: &str = "GET /slow HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    let h1: JoinHandle<Result<String, String>> =
        spawn(async move { send_raw(port, req_slow).await });
    sleep(Duration::from_millis(20)).await;
    let r2: String = send_raw(port, req_slow).await?;
    let r1: String = h1.await.map_err(|e: JoinError| e.to_string())??;
    assert!(r1.starts_with("HTTP/1.1 200 OK"), "got r1: {r1}");
    assert!(
        r2.starts_with("HTTP/1.1 503 Service Unavailable"),
        "got r2: {r2}"
    );
    assert!(
        r2.contains("retry-after:2") || r2.contains("retry-after: 2"),
        "got r2: {r2}"
    );
    assert!(r2.ends_with("overloaded"), "got r2: {r2}");
    let r_early: String = send_raw(
        port,
        "GET /early HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert!(
        r_early.starts_with("HTTP/1.1 400 Bad Request"),
        "got: {r_early}"
    );
    let r_after: String = send_raw(port, req_slow).await?;
    assert!(r_after.starts_with("HTTP/1.1 200 OK"), "got: {r_after}");
    assert_eq!(plugin.get_limiter().snapshot().get_in_flight(), 0usize);
    assert_eq!(plugin.get_limiter().snapshot().get_total_shed(), 1u64);
    let mut exempt_ctx: Context = Context::default();
    exempt_ctx.get_mut_request().set_path("/healthz".to_owned());
    assert_eq!(
        ConcurrencyRequestHook::try_handle_sync(&mut direct_stream, &mut exempt_ctx),
        Some(Status::Continue)
    );
    let req_exempt: ConcurrencyRequestHook =
        ConcurrencyRequestHook::new(&mut direct_stream, &mut exempt_ctx).await;
    assert_eq!(
        req_exempt.handle(&mut direct_stream, &mut exempt_ctx).await,
        Status::Continue
    );
    let mut direct_ok_ctx: Context = Context::default();
    direct_ok_ctx.get_mut_request().set_path("/ok".to_owned());
    let req_ok: ConcurrencyRequestHook =
        ConcurrencyRequestHook::new(&mut direct_stream, &mut direct_ok_ctx).await;
    assert_eq!(
        req_ok.handle(&mut direct_stream, &mut direct_ok_ctx).await,
        Status::Continue
    );
    let mut direct_shed_ctx: Context = Context::default();
    direct_shed_ctx.get_mut_request().set_path("/ok".to_owned());
    direct_shed_ctx.set_attribute("unrelated", "1".to_owned());
    let req_shed: ConcurrencyRequestHook =
        ConcurrencyRequestHook::new(&mut direct_stream, &mut direct_shed_ctx).await;
    assert_eq!(
        req_shed
            .handle(&mut direct_stream, &mut direct_shed_ctx)
            .await,
        Status::Reject
    );
    let resp_release: ConcurrencyResponseHook =
        ConcurrencyResponseHook::new(&mut direct_stream, &mut direct_ok_ctx).await;
    assert_eq!(
        resp_release
            .handle(&mut direct_stream, &mut direct_ok_ctx)
            .await,
        Status::Continue
    );
    let wait_limiter: ConcurrencyLimiter =
        ConcurrencyLimiter::new(ConcurrencyConfig::new(1).with_wait_timeout_ms(20));
    let mut wait_ctx: Context = Context::default();
    wait_ctx.get_mut_request().set_path("/w".to_owned());
    assert_eq!(
        ConcurrencyRequestHook::handle_with_limiter(
            &wait_limiter,
            &mut direct_stream,
            &mut wait_ctx
        )
        .await,
        Status::Continue
    );
    let mut wait_second_ctx: Context = Context::default();
    wait_second_ctx.get_mut_request().set_path("/w".to_owned());
    assert_eq!(
        ConcurrencyRequestHook::try_handle_sync_with(
            &wait_limiter,
            LimiterRef::Shared(Arc::clone(&wait_limiter.inner)),
            &mut wait_second_ctx,
        ),
        None
    );
    release_and_recycle_hook_permit(&mut wait_ctx);
    drop(direct_stream);
    drop(direct_client);
    drop(direct_listener);
    ctrl.shutdown().await;
    ctrl.wait().await;
    Ok(())
}

#[tokio::test]
async fn test_concurrency_helpers_pools_wait_queues_and_adaptive_edges() {
    assert_eq!(normalize_prefix("/"), "/");
    assert_eq!(normalize_prefix("///"), "/");
    assert_eq!(normalize_prefix("/api/"), "/api");
    assert!(path_matches_prefix_bytes(b"/any", b"/"));
    assert!(path_matches_prefix_bytes(b"a", b"a"));
    assert!(!path_matches_prefix_bytes(b"b", b"a"));
    assert!(!path_matches_prefix_bytes(b"/ap", b"/api"));
    assert!(!path_matches_prefix_bytes(b"/api2", b"/api"));
    assert!(!path_matches_prefix_bytes(b"/apx", b"/api"));
    assert!(!path_matches_prefix_bytes(b"/xxi", b"/api"));
    assert!(path_matches_prefix_bytes(b"/api/x", b"/api"));
    let ctr: AtomicUsize = AtomicUsize::new(1);
    assert!(try_increment_bounded_from(&ctr, 4, 0));
    assert_eq!(ctr.load(Ordering::Relaxed), 2);
    let ewma: AtomicU64 = AtomicU64::new(1);
    update_ewma_from(&ewma, 1, 1);
    assert_eq!(ewma.load(Ordering::Relaxed), 1);
    ewma.store(100, Ordering::Relaxed);
    update_ewma_from(&ewma, 500, 10);
    assert!(ewma.load(Ordering::Relaxed) > 100);
    let eff: AtomicUsize = AtomicUsize::new(4);
    let adaptive_cfg: AdaptiveShedConfig = AdaptiveShedConfig::new(50, 2);
    update_effective_limit_from(&eff, 8, adaptive_cfg, 100_000, 6);
    assert_eq!(eff.load(Ordering::Relaxed), 3);
    let empty_permit: ConcurrencyPermit = ConcurrencyPermit { inner: None };
    assert!(empty_permit.is_released());
    empty_permit.release();
    drop(empty_permit);
    let empty_inner: ConcurrencyPermitInner = ConcurrencyPermitInner {
        limiter: LimiterRef::Empty,
        sem_permits: None,
        acquired_at_us_plus_one: 0,
        prefix_slot: NO_PREFIX_SLOT,
        released: AtomicBool::new(false),
    };
    empty_inner.release_once();
    let lim_basic: ConcurrencyLimiter = ConcurrencyLimiter::new(
        ConcurrencyConfig::new(4).with_exempt_paths(["/a", "/b", "/c", "/d", "/e"]),
    );
    assert_eq!(lim_basic.get_config().get_max_in_flight(), 4);
    assert!(lim_basic.is_path_exempt("/a"));
    assert!(!lim_basic.is_path_exempt("/z"));
    assert!(!lim_basic.has_wait_queue());
    lim_basic.record_latency_us(10_000);
    let lim_small_exempt: ConcurrencyLimiter =
        ConcurrencyLimiter::new(ConcurrencyConfig::new(4).with_exempt_paths(["/ok"]));
    assert!(!lim_small_exempt.is_path_exempt("/no"));
    assert!(!lim_small_exempt.is_path_exempt("/longer"));
    let p_no_wait: ConcurrencyPermit = lim_basic.acquire("/x").await.unwrap();
    assert!(!p_no_wait.is_released());
    let mut ctx_attr: Context = Context::default();
    ctx_attr.set_attribute(ATTR_CONCURRENCY_PERMIT, p_no_wait.clone());
    assert!(ConcurrencyPermit::from_context(&ctx_attr).is_some());
    ctx_attr.clear_attribute();
    p_no_wait.release();
    assert!(p_no_wait.is_released());
    let shared_unreleased: Arc<ConcurrencyPermitInner> = Arc::new(ConcurrencyPermitInner {
        limiter: LimiterRef::Shared(Arc::clone(&lim_basic.inner)),
        sem_permits: Some(Box::new(Mutex::new(None))),
        acquired_at_us_plus_one: 0,
        prefix_slot: 99,
        released: AtomicBool::new(false),
    });
    lim_basic
        .inner
        .global_in_flight
        .value
        .fetch_add(1, Ordering::Relaxed);
    let shared_clone: Arc<ConcurrencyPermitInner> = Arc::clone(&shared_unreleased);
    let wrapper: ConcurrencyPermit = ConcurrencyPermit {
        inner: Some(shared_unreleased),
    };
    drop(wrapper);
    drop(shared_clone);
    let poisoned_mutex: Box<Mutex<Option<HeldSemaphorePermits>>> = Box::new(Mutex::new(None));
    let _: Result<(), Box<dyn Any + Send>> = catch_unwind(AssertUnwindSafe(|| {
        let _g: MutexGuard<'_, Option<HeldSemaphorePermits>> = poisoned_mutex.lock().unwrap();
        panic!("poison sem");
    }));
    lim_basic
        .inner
        .global_in_flight
        .value
        .fetch_add(1, Ordering::Relaxed);
    let poisoned_inner: ConcurrencyPermitInner = ConcurrencyPermitInner {
        limiter: LimiterRef::Shared(Arc::clone(&lim_basic.inner)),
        sem_permits: Some(poisoned_mutex),
        acquired_at_us_plus_one: 0,
        prefix_slot: NO_PREFIX_SLOT,
        released: AtomicBool::new(false),
    };
    poisoned_inner.release_once();
    let mut many_permits: Vec<ConcurrencyPermit> = Vec::with_capacity(PERMIT_POOL_CAP + 4);
    let big_lim: ConcurrencyLimiter =
        ConcurrencyLimiter::new(ConcurrencyConfig::new(PERMIT_POOL_CAP + 8));
    for _ in 0..(PERMIT_POOL_CAP + 2) {
        many_permits.push(big_lim.try_acquire("/p").unwrap());
    }
    drop(many_permits);
    let borrow_arc: Arc<ConcurrencyPermitInner> = Arc::new(ConcurrencyPermitInner {
        limiter: LimiterRef::Empty,
        sem_permits: None,
        acquired_at_us_plus_one: 0,
        prefix_slot: NO_PREFIX_SLOT,
        released: AtomicBool::new(true),
    });
    let _: Result<(), AccessError> =
        PERMIT_INNER_POOL.try_with(|cell: &RefCell<Vec<Arc<ConcurrencyPermitInner>>>| {
            let _borrowed: RefMut<'_, Vec<Arc<ConcurrencyPermitInner>>> = cell.borrow_mut();
            recycle_permit_inner(Arc::clone(&borrow_arc));
        });
    let shared_for_pool: Arc<ConcurrencyPermitInner> = Arc::clone(&borrow_arc);
    let _: Result<(), AccessError> =
        PERMIT_INNER_POOL.try_with(|cell: &RefCell<Vec<Arc<ConcurrencyPermitInner>>>| {
            cell.borrow_mut().push(Arc::clone(&shared_for_pool));
        });
    let fresh_after_shared: ConcurrencyPermit =
        acquire_pooled_permit(LimiterRef::Empty, None, 0, NO_PREFIX_SLOT);
    drop(fresh_after_shared);
    drop(shared_for_pool);
    drop(borrow_arc);
    let mut empty_release_ctx: Context = Context::default();
    release_and_recycle_hook_permit(&mut empty_release_ctx);
    empty_release_ctx.set_attribute("other", "1".to_owned());
    release_and_recycle_hook_permit(&mut empty_release_ctx);
    let _: Option<ArcAnySendSync> = empty_release_ctx.get_mut_attributes().insert(
        ATTR_CONCURRENCY_PERMIT_MAP_KEY.to_owned(),
        Arc::new("wrong-type".to_owned()),
    );
    release_and_recycle_hook_permit(&mut empty_release_ctx);
    let shared_permit_arc: Arc<ConcurrencyPermit> = Arc::new(ConcurrencyPermit { inner: None });
    let _: Option<ArcAnySendSync> = empty_release_ctx.get_mut_attributes().insert(
        ATTR_CONCURRENCY_PERMIT_MAP_KEY.to_owned(),
        Arc::clone(&shared_permit_arc) as ArcAnySendSync,
    );
    release_and_recycle_hook_permit(&mut empty_release_ctx);
    let _: Option<ArcAnySendSync> = empty_release_ctx.get_mut_attributes().insert(
        ATTR_CONCURRENCY_PERMIT_MAP_KEY.to_owned(),
        Arc::new(ConcurrencyPermit { inner: None }) as ArcAnySendSync,
    );
    release_and_recycle_hook_permit(&mut empty_release_ctx);
    let shared_inner2: Arc<ConcurrencyPermitInner> = Arc::new(ConcurrencyPermitInner {
        limiter: LimiterRef::Empty,
        sem_permits: None,
        acquired_at_us_plus_one: 0,
        prefix_slot: NO_PREFIX_SLOT,
        released: AtomicBool::new(true),
    });
    let _: Option<ArcAnySendSync> = empty_release_ctx.get_mut_attributes().insert(
        ATTR_CONCURRENCY_PERMIT_MAP_KEY.to_owned(),
        Arc::new(ConcurrencyPermit {
            inner: Some(Arc::clone(&shared_inner2)),
        }) as ArcAnySendSync,
    );
    release_and_recycle_hook_permit(&mut empty_release_ctx);
    let _: Result<(), AccessError> =
        PERMIT_ATTR_POOL.try_with(|cell: &RefCell<Vec<(String, Arc<ConcurrencyPermit>)>>| {
            let mut pool: RefMut<'_, Vec<(String, Arc<ConcurrencyPermit>)>> = cell.borrow_mut();
            pool.clear();
            pool.push((
                ATTR_CONCURRENCY_PERMIT_MAP_KEY.to_owned(),
                Arc::clone(&shared_permit_arc),
            ));
        });
    insert_hook_permit(
        &mut empty_release_ctx,
        LimiterRef::Empty,
        None,
        0,
        NO_PREFIX_SLOT,
    );
    release_and_recycle_hook_permit(&mut empty_release_ctx);
    let _: Result<(), AccessError> =
        PERMIT_ATTR_POOL.try_with(|cell: &RefCell<Vec<(String, Arc<ConcurrencyPermit>)>>| {
            let mut pool: RefMut<'_, Vec<(String, Arc<ConcurrencyPermit>)>> = cell.borrow_mut();
            pool.push((
                ATTR_CONCURRENCY_PERMIT_MAP_KEY.to_owned(),
                Arc::new(ConcurrencyPermit { inner: None }),
            ));
        });
    insert_hook_permit(
        &mut empty_release_ctx,
        LimiterRef::Empty,
        None,
        0,
        NO_PREFIX_SLOT,
    );
    release_and_recycle_hook_permit(&mut empty_release_ctx);
    let _: Result<(), AccessError> =
        PERMIT_ATTR_POOL.try_with(|cell: &RefCell<Vec<(String, Arc<ConcurrencyPermit>)>>| {
            let mut pool: RefMut<'_, Vec<(String, Arc<ConcurrencyPermit>)>> = cell.borrow_mut();
            pool.push((
                ATTR_CONCURRENCY_PERMIT_MAP_KEY.to_owned(),
                Arc::new(ConcurrencyPermit {
                    inner: Some(Arc::clone(&shared_inner2)),
                }),
            ));
        });
    insert_hook_permit(
        &mut empty_release_ctx,
        LimiterRef::Empty,
        None,
        0,
        NO_PREFIX_SLOT,
    );
    let _: Result<(), AccessError> =
        PERMIT_ATTR_POOL.try_with(|cell: &RefCell<Vec<(String, Arc<ConcurrencyPermit>)>>| {
            let _borrowed: RefMut<'_, Vec<(String, Arc<ConcurrencyPermit>)>> = cell.borrow_mut();
            release_and_recycle_hook_permit(&mut empty_release_ctx);
        });
    let mut attr_ctxs: Vec<Context> = Vec::with_capacity(ATTR_ENTRY_POOL_CAP + 2);
    for _ in 0..(ATTR_ENTRY_POOL_CAP + 2) {
        let mut c: Context = Context::default();
        insert_hook_permit(&mut c, LimiterRef::Empty, None, 0, NO_PREFIX_SLOT);
        attr_ctxs.push(c);
    }
    for c in &mut attr_ctxs {
        release_and_recycle_hook_permit(c);
    }
    drop(shared_inner2);
    drop(shared_permit_arc);
    let global_wait_adaptive: ConcurrencyLimiter = ConcurrencyLimiter::new(
        ConcurrencyConfig::new(2)
            .with_wait_timeout_ms(20)
            .with_adaptive(AdaptiveShedConfig::new(10, 1).with_decrease_percent(50))
            .with_prefix_limit(PrefixConcurrencyLimit::new("/pwait", 1).with_wait_timeout_ms(20))
            .with_prefix_limit(PrefixConcurrencyLimit::new("/pnowait", 1)),
    );
    assert!(global_wait_adaptive.has_wait_queue());
    match global_wait_adaptive.try_acquire_for_hook("/pnowait/1") {
        HookAcquireOutcome::Admitted(sem, ts, slot) => {
            assert!(ts > 0);
            let perm: ConcurrencyPermit = acquire_pooled_permit(
                LimiterRef::Shared(Arc::clone(&global_wait_adaptive.inner)),
                sem,
                ts,
                slot,
            );
            perm.release();
        }
        HookAcquireOutcome::Shed | HookAcquireOutcome::NeedsWaitQueue => {
            panic!("expected adaptive prefix admission");
        }
    }
    let gp1: ConcurrencyPermit = global_wait_adaptive.try_acquire("/pwait/1").unwrap();
    assert_eq!(
        global_wait_adaptive.try_acquire("/pwait/2").err(),
        Some(ShedReason::PrefixLimitExceeded)
    );
    assert!(matches!(
        global_wait_adaptive.try_acquire_for_hook("/pwait/2"),
        HookAcquireOutcome::NeedsWaitQueue
    ));
    let gp2: ConcurrencyPermit = global_wait_adaptive.try_acquire("/pnowait/1").unwrap();
    assert_eq!(
        global_wait_adaptive.try_acquire("/other").err(),
        Some(ShedReason::GlobalLimitExceeded)
    );
    drop(gp1);
    drop(gp2);
    global_wait_adaptive.record_latency_us(100_000);
    let gp_eff: ConcurrencyPermit = global_wait_adaptive.try_acquire("/other").unwrap();
    assert_eq!(
        global_wait_adaptive.try_acquire("/other").err(),
        Some(ShedReason::GlobalLimitExceeded)
    );
    assert!(matches!(
        global_wait_adaptive.try_acquire_for_hook("/other"),
        HookAcquireOutcome::Shed
    ));
    assert_eq!(
        global_wait_adaptive.acquire("/other").await.err(),
        Some(ShedReason::GlobalLimitExceeded)
    );
    drop(gp_eff);
    let global_wait_no_adapt: ConcurrencyLimiter = ConcurrencyLimiter::new(
        ConcurrencyConfig::new(2)
            .with_wait_timeout_ms(20)
            .with_prefix_limit(PrefixConcurrencyLimit::new("/pnowait", 1)),
    );
    let pn1: ConcurrencyPermit = global_wait_no_adapt.acquire("/pnowait/1").await.unwrap();
    assert_eq!(
        global_wait_no_adapt.acquire("/pnowait/2").await.err(),
        Some(ShedReason::PrefixLimitExceeded)
    );
    assert!(matches!(
        global_wait_no_adapt.try_acquire_for_hook("/pnowait/2"),
        HookAcquireOutcome::Shed
    ));
    drop(pn1);
    let prefix_only_wait: ConcurrencyLimiter = ConcurrencyLimiter::new(
        ConcurrencyConfig::new(2)
            .with_adaptive(AdaptiveShedConfig::new(500, 1))
            .with_prefix_limit(PrefixConcurrencyLimit::new("/pw", 1).with_wait_timeout_ms(80)),
    );
    let plain_on_pw: ConcurrencyPermit = prefix_only_wait.acquire("/other").await.unwrap();
    drop(plain_on_pw);
    let held_pw: ConcurrencyPermit = prefix_only_wait.acquire("/pw/1").await.unwrap();
    let ready: Arc<Notify> = Arc::new(Notify::new());
    let ready_c: Arc<Notify> = Arc::clone(&ready);
    let pw_clone: ConcurrencyLimiter = prefix_only_wait.clone();
    let waiter: JoinHandle<Result<ConcurrencyPermit, ShedReason>> = spawn(async move {
        ready_c.notify_one();
        pw_clone.acquire("/pw/2").await
    });
    ready.notified().await;
    sleep(Duration::from_millis(15)).await;
    held_pw.release();
    let waited_pw: ConcurrencyPermit = waiter.await.unwrap().unwrap();
    assert_eq!(
        prefix_only_wait.acquire("/pw/3").await.err(),
        Some(ShedReason::WaitTimedOut)
    );
    let p_glob2: ConcurrencyPermit = prefix_only_wait.try_acquire("/other").unwrap();
    assert_eq!(
        prefix_only_wait.acquire("/pw/4").await.err(),
        Some(ShedReason::GlobalLimitExceeded)
    );
    drop(p_glob2);
    drop(waited_pw);
    let prefix_only_no_adapt: ConcurrencyLimiter = ConcurrencyLimiter::new(
        ConcurrencyConfig::new(2)
            .with_prefix_limit(PrefixConcurrencyLimit::new("/pw", 1).with_wait_timeout_ms(20)),
    );
    let p_na: ConcurrencyPermit = prefix_only_no_adapt.try_acquire("/pw/1").unwrap();
    drop(p_na);
    match prefix_only_no_adapt.try_acquire_for_hook("/pw/1") {
        HookAcquireOutcome::Admitted(sem, ts, slot) => {
            let perm: ConcurrencyPermit = acquire_pooled_permit(
                LimiterRef::Shared(Arc::clone(&prefix_only_no_adapt.inner)),
                sem,
                ts,
                slot,
            );
            perm.release();
        }
        HookAcquireOutcome::Shed | HookAcquireOutcome::NeedsWaitQueue => {
            panic!("expected prefix-wait admission");
        }
    }
    let p_na_acq: ConcurrencyPermit = prefix_only_no_adapt.acquire("/pw/1").await.unwrap();
    drop(p_na_acq);
}

#[test]
fn test_concurrency_wait_queue_hook_sync_fast_path() {
    let limiter: ConcurrencyLimiter =
        ConcurrencyLimiter::new(ConcurrencyConfig::new(1).with_wait_timeout_ms(50));
    match limiter.try_acquire_for_hook("/work") {
        HookAcquireOutcome::Admitted(sem, ts, slot) => {
            let permit: ConcurrencyPermit = acquire_pooled_permit(
                LimiterRef::Shared(Arc::clone(&limiter.inner)),
                sem,
                ts,
                slot,
            );
            assert!(matches!(
                limiter.try_acquire_for_hook("/work"),
                HookAcquireOutcome::NeedsWaitQueue
            ));
            assert_eq!(limiter.snapshot().get_total_shed(), 0u64);
            permit.release();
        }
        HookAcquireOutcome::Shed | HookAcquireOutcome::NeedsWaitQueue => {
            panic!("expected immediate admission on idle wait-queued limiter");
        }
    }
    assert_eq!(limiter.snapshot().get_in_flight(), 0usize);
}

#[test]
fn bench_concurrency_lock_free_acquire_release() {
    let limiter: ConcurrencyLimiter = ConcurrencyLimiter::new(
        ConcurrencyConfig::new(1024).with_prefix_limit(PrefixConcurrencyLimit::new("/api/v1", 512)),
    );
    let iters: usize = 300_000;
    let start: Instant = Instant::now();
    for _ in 0..iters {
        let permit: ConcurrencyPermit = limiter.try_acquire(black_box("/api/v1/items")).unwrap();
        permit.release();
    }
    let elapsed_ns: u128 = start.elapsed().as_nanos();
    let ns_per_op: f64 = elapsed_ns as f64 / iters as f64;
    let ops_per_sec: f64 = 1e9 / ns_per_op;
    assert_eq!(limiter.snapshot().get_in_flight(), 0usize);
    println!(
        "[bench] concurrency lock-free acquire+release: {:.2} ns/op ({:.2}M ops/sec)",
        ns_per_op,
        ops_per_sec / 1e6
    );
}

#[test]
fn test_concurrency_wave10_shed_slot_and_fast_recycle() {
    let mut ctx: Context = Context::default();
    ctx.set_attribute("other", "1".to_owned());
    stash_concurrency_shed(&mut ctx);
    stash_concurrency_shed(&mut ctx);
    assert!(
        ctx.get_mut_attributes()
            .remove(ATTR_CONCURRENCY_SHED_MAP_KEY)
            .is_some()
    );

    let mut multi_ctx: Context = Context::default();
    multi_ctx.set_attribute("other", "1".to_owned());
    insert_hook_permit(&mut multi_ctx, LimiterRef::Empty, None, 0, NO_PREFIX_SLOT);
    release_and_recycle_hook_permit(&mut multi_ctx);
    let mut single_ctx1: Context = Context::default();
    let mut single_ctx2: Context = Context::default();
    insert_hook_permit(&mut single_ctx1, LimiterRef::Empty, None, 0, NO_PREFIX_SLOT);
    insert_hook_permit(&mut single_ctx2, LimiterRef::Empty, None, 0, NO_PREFIX_SLOT);
    let _: Result<(), AccessError> =
        PERMIT_ATTR_POOL.try_with(|cell: &RefCell<Vec<(String, Arc<ConcurrencyPermit>)>>| {
            let _borrowed: RefMut<'_, Vec<(String, Arc<ConcurrencyPermit>)>> = cell.borrow_mut();
            release_and_recycle_hook_permit(&mut single_ctx1);
            release_and_recycle_hook_permit(&mut single_ctx2);
        });

    let mut large_ctx: Context = Context::default();
    for idx in 0..20usize {
        large_ctx.set_attribute(format!("k{idx}"), "v".to_owned());
    }
    stash_concurrency_shed(&mut large_ctx);
    stash_concurrency_shed(&mut large_ctx);
    assert!(
        large_ctx
            .get_mut_attributes()
            .remove(ATTR_CONCURRENCY_SHED_MAP_KEY)
            .is_some()
    );

    let root_pref: ConcurrencyLimiter = ConcurrencyLimiter::new(
        ConcurrencyConfig::new(4)
            .with_exempt_paths(["/", "/healthz"])
            .with_prefix_limit(PrefixConcurrencyLimit::new("/", 2)),
    );
    assert!(root_pref.is_path_exempt("/"));
    assert!(root_pref.is_path_exempt("/healthz"));
    assert!(!root_pref.is_path_exempt("/z"));
    assert!(!root_pref.is_path_exempt("/xhealth"));
    assert!(!root_pref.is_path_exempt("/h_other"));
    assert!(!root_pref.is_path_exempt("/very/long/nonexempt"));
    assert_eq!(root_pref.match_prefix_slot("/any"), 0u32);

    let scoped_pref: ConcurrencyLimiter = ConcurrencyLimiter::new(
        ConcurrencyConfig::new(4).with_prefix_limit(PrefixConcurrencyLimit::new("/api", 2)),
    );
    assert_eq!(scoped_pref.match_prefix_slot("/"), NO_PREFIX_SLOT);
    assert_eq!(scoped_pref.match_prefix_slot("/other"), NO_PREFIX_SLOT);
    assert_eq!(scoped_pref.match_prefix_slot("/app"), NO_PREFIX_SLOT);
}

#[test]
fn test_concurrency_wave20_find_attr_ref_full_coverage() {
    let empty_attrs: HashMap<String, ArcAnySendSync> = HashMap::new();
    assert!(find_attr_ref(&empty_attrs, "k").is_none());
    let mut small_attrs: HashMap<String, ArcAnySendSync> = HashMap::new();
    let _: Option<ArcAnySendSync> = small_attrs.insert("a".to_owned(), Arc::new(1u8));
    assert!(find_attr_ref(&small_attrs, "a").is_some());
    assert!(find_attr_ref(&small_attrs, "missing").is_none());
    let mut large_attrs: HashMap<String, ArcAnySendSync> = HashMap::with_capacity(32);
    let _: Option<ArcAnySendSync> = large_attrs.insert("target".to_owned(), Arc::new(2u8));
    assert!(find_attr_ref(&large_attrs, "target").is_some());
    assert!(find_attr_ref(&large_attrs, "missing").is_none());
}

#[test]
fn test_concurrency_wave27_prefilter_and_rollback_coverage() {
    let saturated: AtomicUsize = AtomicUsize::new(1);
    assert!(!try_increment_bounded_from(&saturated, 1, 0));
    assert_eq!(saturated.load(Ordering::Relaxed), 1);
    assert_eq!(path_mix_byte(b"/a", 2), b'a');
    let multi_pfx: ConcurrencyLimiter = ConcurrencyLimiter::new(
        ConcurrencyConfig::new(4)
            .with_prefix_limit(PrefixConcurrencyLimit::new("/api/v1", 2))
            .with_prefix_limit(PrefixConcurrencyLimit::new("/v2/wrk", 2))
            .with_prefix_limit(PrefixConcurrencyLimit::new("/v2/work", 2))
            .with_exempt_paths(["/", "/a", "/healthz"]),
    );
    assert_eq!(multi_pfx.match_prefix_slot("/"), NO_PREFIX_SLOT);
    assert_eq!(multi_pfx.match_prefix_slot("/x"), NO_PREFIX_SLOT);
    assert_eq!(multi_pfx.match_prefix_slot("/zzzzzzzz"), NO_PREFIX_SLOT);
    assert_eq!(multi_pfx.match_prefix_slot("/apx/1"), NO_PREFIX_SLOT);
    assert_eq!(multi_pfx.match_prefix_slot("/api-miss"), NO_PREFIX_SLOT);
    assert_eq!(multi_pfx.match_prefix_slot("/v2/work/1"), 0u32);
    assert_eq!(multi_pfx.match_prefix_slot("/api/v1/1"), 1u32);
    assert!(multi_pfx.is_path_exempt("/"));
    assert!(multi_pfx.is_path_exempt("/a"));
    assert!(!multi_pfx.is_path_exempt("/foo"));
    assert!(!multi_pfx.is_path_exempt("x"));
    assert!(!multi_pfx.is_path_exempt("/zzzzzzzzzz"));
    assert!(!multi_pfx.is_path_exempt("/healtxx"));
    let root_and_sub: ConcurrencyLimiter = ConcurrencyLimiter::new(
        ConcurrencyConfig::new(4)
            .with_prefix_limit(PrefixConcurrencyLimit::new("/", 2))
            .with_prefix_limit(PrefixConcurrencyLimit::new("/api/v1", 2)),
    );
    assert_eq!(root_and_sub.match_prefix_slot("/"), 1u32);
    assert_eq!(root_and_sub.match_prefix_slot("/x"), 1u32);
    assert_eq!(root_and_sub.match_prefix_slot("/api/v1/ok"), 0u32);
    let non_root_exempt: ConcurrencyLimiter =
        ConcurrencyLimiter::new(ConcurrencyConfig::new(4).with_exempt_paths(["/healthz"]));
    assert!(!non_root_exempt.is_path_exempt("/"));
    assert!(!non_root_exempt.is_path_exempt("/x"));
    assert!(!non_root_exempt.is_path_exempt("/zzzzzzzzzz"));
    assert!(!non_root_exempt.is_path_exempt("/healtxx"));
    assert!(non_root_exempt.is_path_exempt("/healthz"));
}
