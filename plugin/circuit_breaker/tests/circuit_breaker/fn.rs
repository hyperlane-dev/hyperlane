use super::*;

static FAIL_BACKEND: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Default)]
struct FlakyRoute;

impl ServerHook for FlakyRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        if FAIL_BACKEND.load(Ordering::Acquire) {
            ctx.get_mut_response()
                .set_status_code(HttpStatus::InternalServerError.code())
                .set_body(b"boom");
        } else {
            ctx.get_mut_response()
                .set_status_code(HttpStatus::Ok.code())
                .set_body(b"healthy");
        }
        let wire: ResponseData = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Continue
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
fn test_circuit_breaker_closed_open_half_open_probe_gating_and_recovery() {
    let rule: BreakerRule = BreakerRule::new("/api/pay")
        .with_failure_rate_threshold(0.5)
        .with_minimum_requests(4)
        .with_window(5_000, 5)
        .with_open_duration_ms(40)
        .with_half_open(1, 2)
        .with_retry_after_secs(3);
    let custom_rule: BreakerRule = BreakerRule::new("/api/custom")
        .with_minimum_requests(2)
        .with_failure_rate_threshold(0.5)
        .with_failure_predicate(|code: usize| code == 429 || code >= 500);
    let engine: CircuitBreakerEngine =
        CircuitBreakerEngine::new(CircuitBreakerConfig::new(rule).with_rule(custom_rule));
    assert!(engine.before_request("/unrelated").unwrap().is_none());
    let p1: BreakerPermit = engine.before_request("/api/pay/charge").unwrap().unwrap();
    engine.after_response(&p1, 200);
    let p2: BreakerPermit = engine.before_request("/api/pay/charge").unwrap().unwrap();
    engine.after_response(&p2, 200);
    let p3: BreakerPermit = engine.before_request("/api/pay/charge").unwrap().unwrap();
    engine.after_response(&p3, 502);
    assert_eq!(
        engine.snapshot("/api/pay").unwrap().get_state(),
        CircuitState::Closed
    );
    let p4: BreakerPermit = engine.before_request("/api/pay/charge").unwrap().unwrap();
    engine.after_response(&p4, 503);
    let snap_open: BreakerSnapshot = engine.snapshot("/api/pay").unwrap();
    assert_eq!(snap_open.get_state(), CircuitState::Open);
    assert_eq!(snap_open.get_tripped_count(), 1u64);
    assert!(engine.before_request("/api/pay/charge").is_err());
    assert_eq!(
        engine.snapshot("/api/pay").unwrap().get_rejected_count(),
        1u64
    );
    thread::sleep(Duration::from_millis(55));
    let probe1: BreakerPermit = engine.before_request("/api/pay/charge").unwrap().unwrap();
    assert_eq!(
        engine.snapshot("/api/pay").unwrap().get_state(),
        CircuitState::HalfOpen
    );
    assert!(engine.before_request("/api/pay/charge").is_err());
    engine.after_response(&probe1, 200);
    assert_eq!(
        engine.snapshot("/api/pay").unwrap().get_state(),
        CircuitState::HalfOpen
    );
    let probe2: BreakerPermit = engine.before_request("/api/pay/charge").unwrap().unwrap();
    engine.after_response(&probe2, 200);
    assert_eq!(
        engine.snapshot("/api/pay").unwrap().get_state(),
        CircuitState::Closed
    );
    let c1: BreakerPermit = engine.before_request("/api/custom").unwrap().unwrap();
    engine.after_response(&c1, 429);
    let c2: BreakerPermit = engine.before_request("/api/custom").unwrap().unwrap();
    engine.after_response(&c2, 429);
    assert_eq!(
        engine.snapshot("/api/custom").unwrap().get_state(),
        CircuitState::Open
    );
}

#[tokio::test]
async fn test_circuit_breaker_end_to_end_hyperlane_server() -> Result<(), String> {
    FAIL_BACKEND.store(false, Ordering::Release);
    let mut unconfigured: Server = Server::default();
    unconfigured
        .request_middleware::<CircuitBreakerRequestHook>()
        .response_middleware::<CircuitBreakerResponseHook>()
        .route::<FlakyRoute>("/svc");
    let (ctrl0, port0): (ServerControlHook, u16) = start_server(&mut unconfigured).await?;
    let resp0: String = send_raw(
        port0,
        "GET /svc HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    ctrl0.shutdown().await;
    ctrl0.wait().await;
    assert!(resp0.starts_with("HTTP/1.1 200 OK"), "got: {resp0}");
    let rule: BreakerRule = BreakerRule::new("/svc")
        .with_minimum_requests(2)
        .with_failure_rate_threshold(0.5)
        .with_open_duration_ms(60)
        .with_half_open(1, 1)
        .with_retry_after_secs(4)
        .with_reject_body("text/plain; charset=utf-8", b"breaker-open".to_vec());
    let plugin: &CircuitBreakerPlugin = CircuitBreakerPlugin::init(CircuitBreakerConfig::new(rule));
    let mut server: Server = Server::default();
    server
        .request_middleware::<CircuitBreakerRequestHook>()
        .response_middleware::<CircuitBreakerResponseHook>()
        .route::<FlakyRoute>("/svc");
    let (ctrl, port): (ServerControlHook, u16) = start_server(&mut server).await?;
    let req: &str = "GET /svc HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    FAIL_BACKEND.store(true, Ordering::Release);
    let r1: String = send_raw(port, req).await?;
    let r2: String = send_raw(port, req).await?;
    assert!(r1.starts_with("HTTP/1.1 500"), "got r1: {r1}");
    assert!(r2.starts_with("HTTP/1.1 500"), "got r2: {r2}");
    let r_open: String = send_raw(port, req).await?;
    assert!(
        r_open.starts_with("HTTP/1.1 503 Service Unavailable"),
        "got: {r_open}"
    );
    assert!(
        r_open.contains("retry-after:4") || r_open.contains("retry-after: 4"),
        "got: {r_open}"
    );
    assert!(r_open.ends_with("breaker-open"), "got: {r_open}");
    FAIL_BACKEND.store(false, Ordering::Release);
    sleep(Duration::from_millis(80)).await;
    let r_probe: String = send_raw(port, req).await?;
    assert!(r_probe.starts_with("HTTP/1.1 200 OK"), "got: {r_probe}");
    assert_eq!(
        plugin.get_engine().snapshot("/svc").unwrap().get_state(),
        CircuitState::Closed
    );
    ctrl.shutdown().await;
    ctrl.wait().await;
    Ok(())
}

#[test]
fn bench_circuit_breaker_closed_fast_path() {
    let engine: CircuitBreakerEngine = CircuitBreakerEngine::new(CircuitBreakerConfig::new(
        BreakerRule::new("/api").with_minimum_requests(100),
    ));
    let iters: usize = 500_000;
    let start: Instant = Instant::now();
    for _ in 0..iters {
        let permit: BreakerPermit = engine
            .before_request(black_box("/api/orders"))
            .unwrap()
            .unwrap();
        engine.after_response(&permit, black_box(200));
    }
    let elapsed_ns: u128 = start.elapsed().as_nanos();
    let ns_per_op: f64 = elapsed_ns as f64 / iters as f64;
    let ops_per_sec: f64 = 1e9 / ns_per_op;
    let snap: BreakerSnapshot = engine.snapshot("/api").unwrap();
    assert_eq!(snap.get_state(), CircuitState::Closed);
    println!(
        "[bench] circuit_breaker closed before+after: {:.2} ns/op ({:.2}M ops/sec)",
        ns_per_op,
        ops_per_sec / 1e6
    );
}
