use super::*;

struct BulkheadSlowRoute;

impl ServerHook for BulkheadSlowRoute {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        if ctx.get_request().get_path().as_str() == "/slow" {
            sleep(Duration::from_millis(60)).await;
        }
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Ok.code())
            .set_header(CONTENT_TYPE, "text/plain")
            .set_body("ok");
        Status::Continue
    }
}

struct BulkheadSendMiddleware;

impl ServerHook for BulkheadSendMiddleware {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Continue
    }
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client_task: JoinHandle<TcpStream> =
        spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let client_tcp: TcpStream = client_task.await.unwrap();
    let stream: Stream = Stream::new(server_tcp, Default::default(), false);
    (stream, client_tcp)
}

fn make_request(path: &str, tenant: Option<&str>) -> Request {
    let mut req: Request = Request::default();
    req.set_method(Method::Get)
        .set_version(HttpVersion::Http1_1)
        .set_path(path.to_owned());
    if let Some(t) = tenant {
        let mut vals: VecDeque<String> = VecDeque::new();
        vals.push_back(t.to_owned());
        req.get_mut_headers().insert("x-tenant-id".to_owned(), vals);
    }
    req
}

#[test]
fn config_builders_and_partition_matching_work() {
    let adaptive: BulkheadAdaptiveConfig = BulkheadAdaptiveConfig::new(2, 16, 50)
        .with_additive_increase(2)
        .with_decrease_percent(75);
    assert_eq!(adaptive.get_min_limit(), 2);
    assert_eq!(adaptive.get_max_limit(), 16);
    assert_eq!(adaptive.get_target_latency_ms(), 50);
    assert_eq!(adaptive.get_additive_increase(), 2);
    assert_eq!(adaptive.get_decrease_percent(), 75);
    let default_adaptive: BulkheadAdaptiveConfig = BulkheadAdaptiveConfig::default();
    assert!(default_adaptive.get_min_limit() >= 1);
    assert!(default_adaptive.get_max_limit() >= default_adaptive.get_min_limit());

    let payments: BulkheadPartitionConfig = BulkheadPartitionConfig::new("payments", 4)
        .with_max_wait_queue(2)
        .with_max_wait_ms(100)
        .with_adaptive(adaptive)
        .with_path_prefix("/api/payments/")
        .with_path_prefix("api/billing")
        .with_tenant_value("gold");
    assert_eq!(payments.get_name(), "payments");
    assert_eq!(payments.get_max_concurrent(), 4);
    assert_eq!(payments.get_max_wait_queue(), 2);
    assert_eq!(payments.get_max_wait_ms(), 100);
    assert_eq!(payments.try_get_adaptive(), Some(adaptive));

    let root_part: BulkheadPartitionConfig =
        BulkheadPartitionConfig::new("root-special", 3).with_path_prefix("/");
    let cfg: BulkheadConfig = BulkheadConfig::new(8)
        .with_default_partition(BulkheadPartitionConfig::new("global", 8))
        .with_partition(payments)
        .with_partition(root_part)
        .with_tenant_header("X-Tenant-Id")
        .with_exempt_path("/healthz")
        .with_exempt_path("/readyz")
        .with_exempt_path("/livez")
        .with_exempt_path("/metrics")
        .with_exempt_path("/status")
        .with_emit_headers(true)
        .with_retry_after_secs(2)
        .with_reject_response("application/json", b"{\"error\":\"bulkhead\"}".to_vec());
    assert_eq!(cfg.get_retry_after_secs(), 2);
    assert!(cfg.get_emit_headers());

    let engine: BulkheadEngine = BulkheadEngine::new(cfg);
    assert_eq!(engine.get_config().get_retry_after_secs(), 2);
    assert!(engine.is_path_exempt("/healthz"));
    assert!(!engine.is_path_exempt("/api/payments"));
    assert_eq!(
        engine.resolve_partition_name(&make_request("/api/payments/charge", None)),
        "payments"
    );
    assert_eq!(
        engine.resolve_partition_name(&make_request("/api/billing", None)),
        "payments"
    );
    assert_eq!(
        engine.resolve_partition_name(&make_request("/other", Some("gold"))),
        "payments"
    );
    assert_eq!(
        engine.resolve_partition_name(&make_request("/anything", None)),
        "root-special"
    );
    assert!(engine.partition_snapshot("payments").is_some());
    assert!(engine.partition_snapshot("missing").is_none());
    assert_eq!(BulkheadRejectReason::QueueFull.to_string(), "queue_full");
    assert_eq!(
        BulkheadRejectReason::WaitTimeout.to_string(),
        "wait_timeout"
    );
}

#[test]
fn immediate_acquire_release_isolation_and_drop_safety() {
    let cfg: BulkheadConfig = BulkheadConfig::new(1)
        .with_partition(BulkheadPartitionConfig::new("payments", 1).with_path_prefix("/payments"))
        .with_exempt_path("/ping");
    let engine: BulkheadEngine = BulkheadEngine::new(cfg);
    assert!(engine.is_path_exempt("/ping"));
    assert!(!engine.is_path_exempt("/payments"));

    let p1: BulkheadPermit = engine
        .try_acquire(&make_request("/payments/1", None))
        .unwrap();
    assert_eq!(p1.partition_name(), "payments");
    assert!(!p1.is_released());
    assert_eq!(
        engine.try_acquire(&make_request("/payments/2", None)).err(),
        Some(BulkheadRejectReason::QueueFull)
    );
    let g1: BulkheadPermit = engine.try_acquire(&make_request("/other", None)).unwrap();
    assert_eq!(g1.partition_name(), DEFAULT_PARTITION_NAME);

    let p1_clone: BulkheadPermit = p1.clone();
    p1.release();
    assert!(p1.is_released());
    assert!(p1_clone.is_released());
    p1_clone.release();
    drop(p1);
    drop(p1_clone);

    let p2: BulkheadPermit = engine
        .try_acquire(&make_request("/payments/3", None))
        .unwrap();
    drop(p2);
    drop(g1);

    let snap: BulkheadPartitionSnapshot = engine.partition_snapshot("payments").unwrap();
    assert_eq!(snap.get_active_permits(), 0);
    assert_eq!(snap.get_queued_waiters(), 0);
    let metrics: BulkheadMetricsSnapshot = engine.metrics();
    assert_eq!(metrics.get_acquired_immediate(), 3);
    assert_eq!(metrics.get_rejected_full(), 1);
    assert_eq!(metrics.get_released(), 3);
}

#[tokio::test]
async fn bounded_fifo_queue_wakeup_timeout_full_and_cancellation() {
    let cfg: BulkheadConfig = BulkheadConfig::default().with_default_partition(
        BulkheadPartitionConfig::new("work", 1)
            .with_max_wait_queue(2)
            .with_max_wait_ms(200),
    );
    let engine: Arc<BulkheadEngine> = Arc::new(BulkheadEngine::new(cfg));
    let req: Request = make_request("/work", None);
    let first: BulkheadPermit = engine.acquire(&req).await.unwrap();

    let order: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let e2: Arc<BulkheadEngine> = Arc::clone(&engine);
    let o2: Arc<AtomicUsize> = Arc::clone(&order);
    let w2_started: Arc<Notify> = Arc::new(Notify::new());
    let w2_notify: Arc<Notify> = Arc::clone(&w2_started);
    let h2: JoinHandle<usize> = spawn(async move {
        w2_notify.notify_one();
        let p: BulkheadPermit = e2.acquire(&make_request("/work", None)).await.unwrap();
        let rank: usize = o2.fetch_add(1, Ordering::SeqCst);
        sleep(Duration::from_millis(15)).await;
        p.release();
        rank
    });
    w2_started.notified().await;
    sleep(Duration::from_millis(15)).await;

    let e3: Arc<BulkheadEngine> = Arc::clone(&engine);
    let o3: Arc<AtomicUsize> = Arc::clone(&order);
    let h3: JoinHandle<usize> = spawn(async move {
        let p: BulkheadPermit = e3.acquire(&make_request("/work", None)).await.unwrap();
        let rank: usize = o3.fetch_add(1, Ordering::SeqCst);
        p.release();
        rank
    });
    sleep(Duration::from_millis(15)).await;

    let full_err: BulkheadRejectReason = engine.acquire(&req).await.unwrap_err();
    assert_eq!(full_err, BulkheadRejectReason::QueueFull);

    first.release();
    assert_eq!(h2.await.unwrap(), 0);
    assert_eq!(h3.await.unwrap(), 1);

    let short_cfg: BulkheadConfig = BulkheadConfig::default().with_default_partition(
        BulkheadPartitionConfig::new("short", 1)
            .with_max_wait_queue(1)
            .with_max_wait_ms(25),
    );
    let short_engine: Arc<BulkheadEngine> = Arc::new(BulkheadEngine::new(short_cfg));
    let hold: BulkheadPermit = short_engine.acquire(&req).await.unwrap();
    let timeout_err: BulkheadRejectReason = short_engine.acquire(&req).await.unwrap_err();
    assert_eq!(timeout_err, BulkheadRejectReason::WaitTimeout);

    let se_cancel: Arc<BulkheadEngine> = Arc::clone(&short_engine);
    let cancelled_task: JoinHandle<()> = spawn(async move {
        let _: Result<BulkheadPermit, BulkheadRejectReason> =
            se_cancel.acquire(&make_request("/work", None)).await;
    });
    sleep(Duration::from_millis(10)).await;
    cancelled_task.abort();
    let _: Result<(), JoinError> = cancelled_task.await;
    hold.release();
    let after_cancel: BulkheadPermit = short_engine.acquire(&req).await.unwrap();
    after_cancel.release();
    let snap: BulkheadPartitionSnapshot = short_engine.partition_snapshot("short").unwrap();
    assert_eq!(snap.get_active_permits(), 0);
    assert_eq!(snap.get_queued_waiters(), 0);

    let metrics: BulkheadMetricsSnapshot = engine.metrics();
    assert_eq!(metrics.get_acquired_immediate(), 1);
    assert_eq!(metrics.get_acquired_queued(), 2);
    assert_eq!(metrics.get_rejected_full(), 1);
    let short_metrics: BulkheadMetricsSnapshot = short_engine.metrics();
    assert_eq!(short_metrics.get_rejected_timeout(), 1);
}

#[tokio::test]
async fn adaptive_aimd_ceiling_adjusts_on_latency_and_rejection() {
    let adaptive: BulkheadAdaptiveConfig = BulkheadAdaptiveConfig::new(2, 6, 5)
        .with_additive_increase(1)
        .with_decrease_percent(50);
    let cfg: BulkheadConfig = BulkheadConfig::default().with_default_partition(
        BulkheadPartitionConfig::new("adaptive", 4)
            .with_adaptive(adaptive)
            .with_max_wait_queue(0),
    );
    let engine: BulkheadEngine = BulkheadEngine::new(cfg);
    let req: Request = make_request("/api", None);

    let fast: BulkheadPermit = engine.try_acquire(&req).unwrap();
    fast.release();
    let after_fast: BulkheadPartitionSnapshot = engine.partition_snapshot("adaptive").unwrap();
    assert_eq!(after_fast.get_effective_limit(), 5);

    for _ in 0..5 {
        let slow: BulkheadPermit = engine.try_acquire(&req).unwrap();
        sleep(Duration::from_millis(15)).await;
        slow.release();
    }
    let after_slow: BulkheadPartitionSnapshot = engine.partition_snapshot("adaptive").unwrap();
    assert!(after_slow.get_effective_limit() < after_fast.get_effective_limit());
    assert!(after_slow.get_ewma_latency_us() > 5_000);

    let mut held: Vec<BulkheadPermit> = Vec::new();
    let cur_limit: usize = after_slow.get_effective_limit();
    for _ in 0..cur_limit {
        held.push(engine.try_acquire(&req).unwrap());
    }
    assert_eq!(
        engine.try_acquire(&req).err(),
        Some(BulkheadRejectReason::QueueFull)
    );
    drop(held);
}

#[tokio::test]
async fn hooks_and_real_tcp_wire_isolation_work() {
    let mut uninit_ctx: Context = Context::default();
    let (mut uninit_stream, _uninit_client): (Stream, TcpStream) = make_stream_pair().await;
    if BulkheadPlugin::get().is_none() {
        assert_eq!(
            BulkheadRequestHook::try_handle_sync(&mut uninit_stream, &mut uninit_ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            BulkheadRequestHook::new(&mut uninit_stream, &mut uninit_ctx)
                .await
                .handle(&mut uninit_stream, &mut uninit_ctx)
                .await,
            Status::Continue
        );
        assert_eq!(
            BulkheadResponseHook::try_handle_sync(&mut uninit_stream, &mut uninit_ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            BulkheadResponseHook::new(&mut uninit_stream, &mut uninit_ctx)
                .await
                .handle(&mut uninit_stream, &mut uninit_ctx)
                .await,
            Status::Continue
        );
    }

    let cfg: BulkheadConfig = BulkheadConfig::new(2)
        .with_partition(
            BulkheadPartitionConfig::new("slow-zone", 1)
                .with_max_wait_queue(0)
                .with_path_prefix("/slow"),
        )
        .with_partition(
            BulkheadPartitionConfig::new("queued-zone", 1)
                .with_max_wait_queue(1)
                .with_max_wait_ms(100)
                .with_path_prefix("/queued"),
        )
        .with_exempt_path("/exempt")
        .with_emit_headers(true)
        .with_retry_after_secs(3);
    let plugin: &'static BulkheadPlugin = BulkheadPlugin::init(cfg);
    assert!(BulkheadPlugin::get().is_some());
    assert!(BulkheadPlugin::metrics().is_some());

    let mut ctx_exempt: Context = Context::default();
    ctx_exempt.set_request(make_request("/exempt", None));
    let (mut stream_ex, _client_ex): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        BulkheadRequestHook::try_handle_sync(&mut stream_ex, &mut ctx_exempt),
        Some(Status::Continue)
    );
    assert!(BulkheadPermit::from_context(&ctx_exempt).is_none());

    let mut ctx_ok: Context = Context::default();
    ctx_ok.set_request(make_request("/slow", None));
    let (mut stream_ok, _client_ok): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        BulkheadRequestHook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert!(BulkheadPermit::from_context(&ctx_ok).is_some());

    let mut ctx_h1_rej: Context = Context::default();
    ctx_h1_rej.set_request(make_request("/slow", None));
    let (mut stream_h1, mut client_h1): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        BulkheadRequestHook::try_handle_sync(&mut stream_h1, &mut ctx_h1_rej),
        None
    );
    assert_eq!(
        BulkheadRequestHook::new(&mut stream_h1, &mut ctx_h1_rej)
            .await
            .handle(&mut stream_h1, &mut ctx_h1_rej)
            .await,
        Status::Reject
    );
    drop(stream_h1);
    let mut wire_h1: Vec<u8> = Vec::new();
    let _: usize = client_h1.read_to_end(&mut wire_h1).await.unwrap();
    let wire_h1_str: String = String::from_utf8_lossy(&wire_h1).into_owned();
    assert!(wire_h1_str.contains("503 Service Unavailable"));
    assert!(wire_h1_str.contains("retry-after:3") || wire_h1_str.contains("retry-after: 3"));

    let mut ctx_h2_rej: Context = Context::default();
    let mut h2_req: Request = make_request("/slow", None);
    h2_req.set_version(HttpVersion::Http2);
    ctx_h2_rej.set_request(h2_req);
    let (mut stream_h2, mut client_h2): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        BulkheadRequestHook::new(&mut stream_h2, &mut ctx_h2_rej)
            .await
            .handle(&mut stream_h2, &mut ctx_h2_rej)
            .await,
        Status::Reject
    );
    drop(stream_h2);
    let mut wire_h2: Vec<u8> = Vec::new();
    let _: usize = client_h2.read_to_end(&mut wire_h2).await.unwrap();
    let wire_h2_str: String = String::from_utf8_lossy(&wire_h2).into_owned();
    assert!(wire_h2_str.contains("503"));

    assert_eq!(
        BulkheadResponseHook::new(&mut stream_ok, &mut ctx_ok)
            .await
            .handle(&mut stream_ok, &mut ctx_ok)
            .await,
        Status::Continue
    );
    assert!(ctx_ok.get_response().has_header(HEADER_BULKHEAD_PARTITION));
    assert!(ctx_ok.get_response().has_header(HEADER_BULKHEAD_INFLIGHT));

    let hold_queued: BulkheadPermit = plugin
        .get_engine()
        .try_acquire(&make_request("/queued", None))
        .unwrap();
    let mut ctx_q: Context = Context::default();
    ctx_q.set_request(make_request("/queued", None));
    let (mut stream_q, _client_q): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        BulkheadRequestHook::try_handle_sync(&mut stream_q, &mut ctx_q),
        None
    );
    let release_task: JoinHandle<()> = spawn(async move {
        sleep(Duration::from_millis(20)).await;
        hold_queued.release();
    });
    assert_eq!(
        BulkheadRequestHook::new(&mut stream_q, &mut ctx_q)
            .await
            .handle(&mut stream_q, &mut ctx_q)
            .await,
        Status::Continue
    );
    release_task.await.unwrap();
    assert_eq!(
        BulkheadResponseHook::try_handle_sync(&mut stream_q, &mut ctx_q),
        Some(Status::Continue)
    );

    let probe: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port: u16 = probe.local_addr().unwrap().port();
    drop(probe);
    let mut server_cfg: ServerConfig = ServerConfig::default();
    server_cfg.set_address(format!("127.0.0.1:{port}"));
    let mut server: Server = Server::default();
    server
        .server_config(server_cfg)
        .request_middleware::<BulkheadRequestHook>()
        .route::<BulkheadSlowRoute>("/slow")
        .route::<BulkheadSlowRoute>("/fast")
        .response_middleware::<BulkheadResponseHook>()
        .response_middleware::<BulkheadSendMiddleware>();
    let control: ServerControlHook = server.run().await.unwrap();
    sleep(Duration::from_millis(30)).await;

    let req_bytes: &'static [u8] =
        b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let c1: JoinHandle<String> = spawn(async move {
        let mut s: TcpStream = TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .unwrap();
        s.write_all(req_bytes).await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let _: usize = s.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    });
    sleep(Duration::from_millis(15)).await;
    let c2: JoinHandle<String> = spawn(async move {
        let mut s: TcpStream = TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .unwrap();
        s.write_all(req_bytes).await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let _: usize = s.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    });
    let r1: String = c1.await.unwrap();
    let r2: String = c2.await.unwrap();
    assert!(r1.contains("200 OK") && r2.contains("503 Service Unavailable"));
    assert!(
        r1.to_ascii_lowercase()
            .contains("x-bulkhead-partition:slow-zone")
            || r1
                .to_ascii_lowercase()
                .contains("x-bulkhead-partition: slow-zone")
    );

    control.shutdown().await;
    control.wait().await;

    let mut ctx_ex: Context = Context::default();
    ctx_ex.set_request(make_request("/exempt", None));
    let (mut stream_ex2, _cl_ex2): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        BulkheadRequestHook::new(&mut stream_ex2, &mut ctx_ex)
            .await
            .handle(&mut stream_ex2, &mut ctx_ex)
            .await,
        Status::Continue
    );
    assert_eq!(
        BulkheadResponseHook::try_handle_sync(&mut stream_ex2, &mut ctx_ex),
        Some(Status::Continue)
    );

    let hold_slow: BulkheadPermit = plugin
        .get_engine()
        .try_acquire(&make_request("/slow", None))
        .unwrap();
    let mut ctx_direct_rej: Context = Context::default();
    ctx_direct_rej.set_request(make_request("/slow", None));
    let (mut stream_dr, mut client_dr): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        BulkheadRequestHook::new(&mut stream_dr, &mut ctx_direct_rej)
            .await
            .handle(&mut stream_dr, &mut ctx_direct_rej)
            .await,
        Status::Reject
    );
    drop(stream_dr);
    let mut wire_dr: Vec<u8> = Vec::new();
    let _: usize = client_dr.read_to_end(&mut wire_dr).await.unwrap();
    assert!(String::from_utf8_lossy(&wire_dr).contains("503"));
    hold_slow.release();
    let (mut stream_ka, _client_ka): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_hook: Context = Context::default();
    ctx_hook.set_request(make_request("/hook", None));
    assert_eq!(
        BulkheadRequestHook::try_handle_sync(&mut stream_ka, &mut ctx_hook),
        Some(Status::Continue)
    );
    assert_eq!(
        BulkheadResponseHook::try_handle_sync(&mut stream_ka, &mut ctx_hook),
        Some(Status::Continue)
    );
    assert_eq!(
        BulkheadResponseHook::try_handle_sync(&mut stream_ka, &mut ctx_hook),
        Some(Status::Continue)
    );
    assert_eq!(
        BulkheadRequestHook::try_handle_sync(&mut stream_ka, &mut ctx_hook),
        Some(Status::Continue)
    );
    let p_clone: BulkheadPermit = BulkheadPermit::from_context(&ctx_hook).unwrap();
    assert_eq!(
        BulkheadResponseHook::try_handle_sync(&mut stream_ka, &mut ctx_hook),
        Some(Status::Continue)
    );
    drop(p_clone);
    assert_eq!(
        BulkheadRequestHook::try_handle_sync(&mut stream_ka, &mut ctx_hook),
        Some(Status::Continue)
    );
    let outer_clone: ArcAnySendSync = ctx_hook
        .get_attributes()
        .get(ATTR_BULKHEAD_PERMIT_MAP_KEY)
        .unwrap()
        .clone();
    assert_eq!(
        BulkheadResponseHook::try_handle_sync(&mut stream_ka, &mut ctx_hook),
        Some(Status::Continue)
    );
    assert_eq!(
        BulkheadResponseHook::try_handle_sync(&mut stream_ka, &mut ctx_hook),
        Some(Status::Continue)
    );
    drop(outer_clone);
}

#[tokio::test]
async fn edge_cases_for_full_line_and_branch_coverage() {
    assert_eq!(normalize_prefix(""), "/");
    assert_eq!(normalize_prefix("   "), "/");
    let adaptive: BulkheadAdaptiveConfig = BulkheadAdaptiveConfig::new(1, 6, 50)
        .with_additive_increase(1)
        .with_decrease_percent(50);
    let cfg: BulkheadConfig = BulkheadConfig::default()
        .with_default_partition(
            BulkheadPartitionConfig::new("adaptive-q", 4)
                .with_max_wait_queue(2)
                .with_max_wait_ms(200)
                .with_adaptive(adaptive),
        )
        .with_partition(
            BulkheadPartitionConfig::new("zero-wait", 1)
                .with_max_wait_queue(2)
                .with_max_wait_ms(0)
                .with_path_prefix("")
                .with_tenant_value("   ")
                .with_tenant_value("vip"),
        )
        .with_tenant_header("X-Tenant-Id")
        .with_emit_headers(false);
    let engine: Arc<BulkheadEngine> = Arc::new(BulkheadEngine::new(cfg));
    assert_eq!(
        engine.resolve_partition_name(&make_request("/no-hdr", None)),
        "zero-wait"
    );
    let mut req_empty_vec: Request = make_request("/empty-hdr", None);
    req_empty_vec
        .get_mut_headers()
        .insert("x-tenant-id".to_owned(), VecDeque::new());
    assert_eq!(engine.resolve_partition_name(&req_empty_vec), "zero-wait");
    assert_eq!(
        engine.resolve_partition_name(&make_request("/other", Some("unknown"))),
        "zero-wait"
    );

    let cfg_no_root: BulkheadConfig = BulkheadConfig::default()
        .with_default_partition(
            BulkheadPartitionConfig::new("def", 4)
                .with_max_wait_queue(2)
                .with_max_wait_ms(200)
                .with_adaptive(adaptive),
        )
        .with_partition(
            BulkheadPartitionConfig::new("zero-ms", 1)
                .with_max_wait_queue(2)
                .with_max_wait_ms(0)
                .with_path_prefix("/zms")
                .with_tenant_value("vip"),
        )
        .with_tenant_header("X-Tenant-Id")
        .with_emit_headers(false);
    let eng2: Arc<BulkheadEngine> = Arc::new(BulkheadEngine::new(cfg_no_root));
    assert_eq!(
        eng2.resolve_partition_name(&make_request("/plain", None)),
        "def"
    );
    let mut req_ev: Request = make_request("/plain", None);
    req_ev
        .get_mut_headers()
        .insert("x-tenant-id".to_owned(), VecDeque::new());
    assert_eq!(eng2.resolve_partition_name(&req_ev), "def");
    assert_eq!(
        eng2.resolve_partition_name(&make_request("/plain", Some("other"))),
        "def"
    );

    let z_hold: BulkheadPermit = eng2.acquire(&make_request("/zms", None)).await.unwrap();
    assert_eq!(
        eng2.acquire(&make_request("/zms", None)).await.err(),
        Some(BulkheadRejectReason::QueueFull)
    );
    z_hold.release();

    let mut held_def: Vec<BulkheadPermit> = Vec::new();
    for _ in 0..4usize {
        held_def.push(eng2.try_acquire(&make_request("/plain", None)).unwrap());
    }
    assert_eq!(
        eng2.try_acquire(&make_request("/plain", None)).err(),
        Some(BulkheadRejectReason::QueueFull)
    );
    assert_eq!(
        eng2.partition_snapshot("def")
            .unwrap()
            .get_effective_limit(),
        2
    );
    let eng2_q: Arc<BulkheadEngine> = Arc::clone(&eng2);
    let waiter_task: JoinHandle<Result<BulkheadPermit, BulkheadRejectReason>> =
        spawn(async move { eng2_q.acquire(&make_request("/plain", None)).await });
    sleep(Duration::from_millis(10)).await;
    for p in held_def {
        p.release();
    }
    let queued_p: BulkheadPermit = waiter_task.await.unwrap().unwrap();
    queued_p.release();

    let def_part: &CompiledPartition = &eng2.inner.partitions[0];
    def_part.queued_waiters.fetch_add(1, Ordering::AcqRel);
    def_part.wake_next_waiter();
    let orphan_waiter: Arc<Notify> = Arc::new(Notify::new());
    let orphan_guard: QueueWaitGuard<'_> = QueueWaitGuard {
        partition: def_part,
        waiter: orphan_waiter,
        active: true,
    };
    drop(orphan_guard);
    assert_eq!(def_part.queued_waiters.load(Ordering::Acquire), 0);

    let mut ctx_no_emit: Context = Context::default();
    let p_no_emit: BulkheadPermit = eng2.try_acquire(&make_request("/plain", None)).unwrap();
    eng2.apply_diagnostic_headers(&mut ctx_no_emit, &p_no_emit);
    assert!(
        !ctx_no_emit
            .get_response()
            .has_header(HEADER_BULKHEAD_PARTITION)
    );
    p_no_emit.release();

    let cfg_empty_tenants: BulkheadConfig =
        BulkheadConfig::new(2).with_tenant_header("X-Tenant-Id");
    let eng_empty_tenants: BulkheadEngine = BulkheadEngine::new(cfg_empty_tenants);
    assert_eq!(
        eng_empty_tenants.resolve_partition_name(&make_request("/plain", Some("gold"))),
        DEFAULT_PARTITION_NAME
    );

    let mut ctx_head: Context = Context::default();
    let mut req_head: Request = make_request("/zms", None);
    req_head.set_method(Method::Head);
    ctx_head.set_request(req_head);
    let (mut stream_head, mut client_head): (Stream, TcpStream) = make_stream_pair().await;
    eng2.send_reject(&mut stream_head, &mut ctx_head).await;
    drop(stream_head);
    let mut wire_head: Vec<u8> = Vec::new();
    let _: usize = client_head.read_to_end(&mut wire_head).await.unwrap();
    assert!(String::from_utf8_lossy(&wire_head).contains("503"));
    let mut stack_digits: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    assert_eq!(format_usize_stack(42, &mut stack_digits), "42");
    assert_eq!(format_usize_stack(0, &mut stack_digits), "0");
    let mut ctx_mark: Context = Context::default();
    mark_reject_pending(&mut ctx_mark);
    mark_reject_pending(&mut ctx_mark);
    assert!(take_reject_pending(&mut ctx_mark));
    let eng_no_exempt: BulkheadEngine = BulkheadEngine::new(BulkheadConfig::new(2));
    assert!(!eng_no_exempt.is_path_exempt("/any"));
    let cfg_t_only: BulkheadConfig = BulkheadConfig::new(2)
        .with_partition(BulkheadPartitionConfig::new("p1", 1).with_path_prefix("/p1"))
        .with_tenant_header("x-tenant-id");
    let eng_t_only: BulkheadEngine = BulkheadEngine::new(cfg_t_only);
    assert_eq!(
        eng_t_only.resolve_partition_name(&make_request("/any", Some("vip"))),
        DEFAULT_PARTITION_NAME
    );
    let cfg_t_routes: BulkheadConfig = BulkheadConfig::new(2)
        .with_partition(
            BulkheadPartitionConfig::new("vip-part", 1)
                .with_path_prefix("/vip")
                .with_tenant_value("vip"),
        )
        .with_tenant_header("x-tenant-id");
    let eng_t_routes: BulkheadEngine = BulkheadEngine::new(cfg_t_routes);
    let mut req_no_tenant: Request = make_request("/any", None);
    req_no_tenant
        .get_mut_headers()
        .insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    assert_eq!(
        eng_t_routes.resolve_partition_name(&req_no_tenant),
        DEFAULT_PARTITION_NAME
    );
    let mut ctx_wrong_attr: Context = Context::default();
    ctx_wrong_attr.set_attribute("other", 1u8);
    let (mut stream_wa, _client_wa): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        BulkheadResponseHook::try_handle_sync(&mut stream_wa, &mut ctx_wrong_attr),
        Some(Status::Continue)
    );
    ctx_wrong_attr
        .get_mut_attributes()
        .insert(ATTR_BULKHEAD_PERMIT_MAP_KEY.to_owned(), Arc::new(1u8));
    assert_eq!(
        BulkheadResponseHook::try_handle_sync(&mut stream_wa, &mut ctx_wrong_attr),
        Some(Status::Continue)
    );
    let counter: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let barrier: Arc<Barrier> = Arc::new(Barrier::new(4));
    let mut race_handles: Vec<thread::JoinHandle<()>> = Vec::with_capacity(4);
    for _ in 0..4usize {
        let c: Arc<AtomicUsize> = Arc::clone(&counter);
        let b: Arc<Barrier> = Arc::clone(&barrier);
        race_handles.push(thread::spawn(move || {
            for _ in 0..2000usize {
                let _: BarrierWaitResult = b.wait();
                if try_cas_inc_bounded(&c, 1).is_some() {
                    let _: usize = c.fetch_sub(1, Ordering::AcqRel);
                }
                let _: BarrierWaitResult = b.wait();
            }
        }));
    }
    for h in race_handles {
        h.join().unwrap();
    }
}

#[test]
fn bulkhead_wave15_lut_large_maps_and_mask_edges() {
    let mut buf: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    assert_eq!(format_usize_stack(5, &mut buf), "5");
    assert_eq!(format_usize_stack(42, &mut buf), "42");
    assert_eq!(format_usize_stack(12345, &mut buf), "12345");
    let huge_u: usize = FAST_DIV100_MAX.saturating_add(54321);
    assert_eq!(format_usize_stack(huge_u, &mut buf), huge_u.to_string());

    assert!(!prefix_matches("", "/"));
    assert!(!prefix_matches("abc", "/"));
    assert!(!prefix_matches("/paymentsx", "/payments"));
    assert!(!prefix_matches("/paymentx", "/payments"));
    assert!(prefix_matches("/payments/1", "/payments"));

    let (mask, min_len, no_root): ([u64; 4], usize, bool) = build_path_mix_mask(&["/payments"]);
    assert!(!no_root);
    assert_eq!(min_len, 9);
    assert!(!path_mix_may_match("/", &mask, min_len, no_root));
    assert!(path_mix_may_match("/payments/1", &mask, min_len, no_root));
    let (mask2, min_len2, has_root2): ([u64; 4], usize, bool) =
        build_path_mix_mask(&["/", "/a", "/api"]);
    assert!(has_root2);
    assert_eq!(min_len2, 2);
    assert!(path_mix_may_match("/x", &mask2, min_len2, has_root2));
    assert!(path_mix_may_match("/a/1", &mask2, min_len2, false));
    assert!(!path_mix_may_match("/z/1", &mask2, min_len2, false));

    let mut small_resp: Response = Response::default();
    upsert_response_header_fast(&mut small_resp, HEADER_BULKHEAD_PARTITION, "default");
    upsert_response_header_fast(&mut small_resp, HEADER_BULKHEAD_PARTITION, "default");
    upsert_response_header_fast(&mut small_resp, HEADER_BULKHEAD_PARTITION, "payments");
    assert_eq!(
        small_resp.try_get_header_front(HEADER_BULKHEAD_PARTITION),
        Some("payments".to_owned())
    );
    let _: Option<VecDeque<String>> = small_resp
        .get_mut_headers()
        .insert(HEADER_BULKHEAD_PARTITION.to_owned(), VecDeque::new());
    upsert_response_header_fast(&mut small_resp, HEADER_BULKHEAD_PARTITION, "empty-slot");
    assert_eq!(
        small_resp.try_get_header_front(HEADER_BULKHEAD_PARTITION),
        Some("empty-slot".to_owned())
    );
    let mut large_resp: Response = Response::default();
    for i in 0..24usize {
        large_resp.set_header(format!("x-bh-{i}"), "1");
    }
    upsert_response_header_fast(&mut large_resp, HEADER_BULKHEAD_PARTITION, "large");
    assert_eq!(
        large_resp.try_get_header_front(HEADER_BULKHEAD_PARTITION),
        Some("large".to_owned())
    );

    let mut big_req: Request = Request::default();
    for i in 0..24usize {
        let _: Option<VecDeque<String>> = big_req
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from([format!("v-{i}")]));
    }
    assert_eq!(
        find_req_header_front(big_req.get_headers(), "x-h-3"),
        Some("v-3")
    );
    assert_eq!(
        find_req_header_front(big_req.get_headers(), "x-missing"),
        None
    );

    let mut big_ctx: Context = Context::default();
    assert!(!take_reject_pending(&mut big_ctx));
    for i in 0..24usize {
        big_ctx.set_attribute(format!("k{i}"), i);
    }
    assert!(!take_reject_pending(&mut big_ctx));
    mark_reject_pending(&mut big_ctx);
    assert!(take_reject_pending(&mut big_ctx));

    let mut small_ctx: Context = Context::default();
    small_ctx.set_attribute("other", 1u8);
    assert!(BulkheadPermit::from_context(&small_ctx).is_none());

    let engine: BulkheadEngine = BulkheadEngine::new(
        BulkheadConfig::default()
            .with_partition(BulkheadPartitionConfig::new("pay", 4).with_path_prefix("/payments")),
    );
    let req_miss: Request = make_request("/other", None);
    assert_eq!(
        engine.resolve_partition_name(&req_miss),
        DEFAULT_PARTITION_NAME
    );
    let req_same_b1: Request = make_request("/p_other", None);
    assert_eq!(
        engine.resolve_partition_name(&req_same_b1),
        DEFAULT_PARTITION_NAME
    );

    let tenant_only: BulkheadEngine = BulkheadEngine::new(
        BulkheadConfig::default()
            .with_tenant_header("x-tenant-id")
            .with_partition(BulkheadPartitionConfig::new("vip", 4).with_tenant_value("v1"))
            .with_partition(BulkheadPartitionConfig::new("vip2", 4).with_tenant_value("v2")),
    );
    assert_eq!(
        tenant_only.resolve_partition_name(&req_miss),
        DEFAULT_PARTITION_NAME
    );
    let req_empty_tenant: Request = make_request("/other", Some(""));
    assert_eq!(
        tenant_only.resolve_partition_name(&req_empty_tenant),
        DEFAULT_PARTITION_NAME
    );
    let req_unknown_tenant: Request = make_request("/other", Some("v999"));
    assert_eq!(
        tenant_only.resolve_partition_name(&req_unknown_tenant),
        DEFAULT_PARTITION_NAME
    );

    let mut many_cfg: BulkheadConfig = BulkheadConfig::default().with_tenant_header("x-tenant-id");
    for idx in 0..10usize {
        many_cfg = many_cfg.with_partition(
            BulkheadPartitionConfig::new(format!("p{idx}"), 4)
                .with_tenant_value(format!("tenant-{idx}")),
        );
    }
    let many_eng: BulkheadEngine = BulkheadEngine::new(many_cfg);
    assert_eq!(
        many_eng.resolve_partition_name(&make_request("/any", Some("tenant-7"))),
        "p7"
    );
    assert_eq!(
        many_eng.resolve_partition_name(&make_request("/any", Some("tenant-miss"))),
        DEFAULT_PARTITION_NAME
    );
}

#[test]
fn test_bulkhead_r88_keepalive_permit_slot_and_long_exempt() {
    let mut empty_ctx: Context = Context::default();
    assert!(
        find_attr_slot_mut(empty_ctx.get_mut_attributes(), ATTR_BULKHEAD_PERMIT_MAP_KEY).is_none()
    );
    empty_ctx.set_attribute("other", 1u8);
    assert!(
        find_attr_slot_mut(empty_ctx.get_mut_attributes(), ATTR_BULKHEAD_PERMIT_MAP_KEY).is_none()
    );
    let mut big_ctx: Context = Context::default();
    for i in 0..20usize {
        big_ctx.set_attribute(format!("bk-{i}"), i);
    }
    assert!(
        find_attr_slot_mut(big_ctx.get_mut_attributes(), ATTR_BULKHEAD_PERMIT_MAP_KEY).is_none()
    );
    let long_ex: String = format!("/{}", "e".repeat(66));
    let long_miss: String = format!("/{}", "f".repeat(66));
    let cfg: BulkheadConfig = BulkheadConfig::new(8)
        .with_exempt_path("/ok")
        .with_exempt_path(long_ex.as_str())
        .with_partition(
            BulkheadPartitionConfig::new("adapt", 4)
                .with_path_prefix("/adapt")
                .with_adaptive(BulkheadAdaptiveConfig::default()),
        );
    let eng: BulkheadEngine = BulkheadEngine::new(cfg);
    assert!(eng.is_path_exempt(long_ex.as_str()));
    assert!(!eng.is_path_exempt(long_miss.as_str()));
    assert!(!eng.is_path_exempt("/1234567"));
    let mut ctx_ka: Context = Context::default();
    let idx_adapt: usize = eng.resolve_partition_index(&make_request("/adapt/x", None));
    let inf1: usize = eng.try_acquire_raw_index(idx_adapt, true).unwrap();
    eng.store_or_reuse_permit_slot(&mut ctx_ka, idx_adapt, inf1);
    let inf2: usize = eng.try_acquire_raw_index(idx_adapt, true).unwrap();
    eng.store_or_reuse_permit_slot(&mut ctx_ka, idx_adapt, inf2);
    if let Some(slot) =
        find_attr_slot_mut(ctx_ka.get_mut_attributes(), ATTR_BULKHEAD_PERMIT_MAP_KEY)
        && let Some(any_m) = Arc::get_mut(slot)
        && let Some(p_m) = any_m.downcast_mut::<BulkheadPermit>()
        && let Some(in_m) = Arc::get_mut(&mut p_m.inner)
    {
        in_m.release_exclusive();
        in_m.release_exclusive();
    }
    let inf3: usize = eng.try_acquire_raw_index(idx_adapt, true).unwrap();
    eng.store_or_reuse_permit_slot(&mut ctx_ka, idx_adapt, inf3);
    let held_clone: BulkheadPermit = BulkheadPermit::from_context(&ctx_ka).unwrap();
    let inf4: usize = eng.try_acquire_raw_index(idx_adapt, true).unwrap();
    eng.store_or_reuse_permit_slot(&mut ctx_ka, idx_adapt, inf4);
    held_clone.release();
    let other_eng: BulkheadEngine = BulkheadEngine::new(BulkheadConfig::new(4));
    let inf5: usize = other_eng.try_acquire_raw_index(0, true).unwrap();
    other_eng.store_or_reuse_permit_slot(&mut ctx_ka, 0, inf5);
    let outer_slot_clone: ArcAnySendSync = ctx_ka
        .get_attributes()
        .get(ATTR_BULKHEAD_PERMIT_MAP_KEY)
        .unwrap()
        .clone();
    let inf6: usize = other_eng.try_acquire_raw_index(0, true).unwrap();
    other_eng.store_or_reuse_permit_slot(&mut ctx_ka, 0, inf6);
    drop(outer_slot_clone);
    ctx_ka
        .get_mut_attributes()
        .insert(ATTR_BULKHEAD_PERMIT_MAP_KEY.to_owned(), Arc::new(1u8));
    let inf7: usize = other_eng.try_acquire_raw_index(0, true).unwrap();
    other_eng.store_or_reuse_permit_slot(&mut ctx_ka, 0, inf7);
}
