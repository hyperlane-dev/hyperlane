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
        let wire: ResponseData = ctx.get_mut_response().build();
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
        let wire: ResponseData = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Reject
    }
}

async fn start_server(server: &mut Server) -> Result<(ServerControlHook, u16), String> {
    let listener: TcpListener =
        TcpListener::bind(("127.0.0.1", 0)).map_err(|e: io::Error| format!("bind failed: {e}"))?;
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
    ctrl.shutdown().await;
    ctrl.wait().await;
    Ok(())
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
