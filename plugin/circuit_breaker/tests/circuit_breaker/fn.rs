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
        let wire: Vec<u8> = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Continue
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
    let direct_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_addr: SocketAddr = direct_listener.local_addr().unwrap();
    let direct_client: TcpStream = TcpStream::connect(direct_addr).await.unwrap();
    let (direct_server, _): (TcpStream, SocketAddr) = direct_listener.accept().await.unwrap();
    let mut direct_stream: Stream = Stream::new(direct_server, RequestConfig::default(), false);
    let mut direct_ctx: Context = Context::default();
    direct_ctx.get_mut_request().set_path("/svc".to_owned());
    let req_uninit: CircuitBreakerRequestHook =
        CircuitBreakerRequestHook::new(&mut direct_stream, &mut direct_ctx).await;
    assert_eq!(
        req_uninit.handle(&mut direct_stream, &mut direct_ctx).await,
        Status::Continue
    );
    let resp_uninit: CircuitBreakerResponseHook =
        CircuitBreakerResponseHook::new(&mut direct_stream, &mut direct_ctx).await;
    assert_eq!(
        resp_uninit
            .handle(&mut direct_stream, &mut direct_ctx)
            .await,
        Status::Continue
    );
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
    let mut hook_ctx: Context = Context::default();
    hook_ctx.get_mut_request().set_path("/unmatched".to_owned());
    assert_eq!(
        CircuitBreakerRequestHook::try_handle_sync(&mut direct_stream, &mut hook_ctx),
        Some(Status::Continue)
    );
    let req_closed: CircuitBreakerRequestHook =
        CircuitBreakerRequestHook::new(&mut direct_stream, &mut hook_ctx).await;
    assert_eq!(
        req_closed.handle(&mut direct_stream, &mut hook_ctx).await,
        Status::Continue
    );
    let resp_unmatched: CircuitBreakerResponseHook =
        CircuitBreakerResponseHook::new(&mut direct_stream, &mut hook_ctx).await;
    assert_eq!(
        resp_unmatched
            .handle(&mut direct_stream, &mut hook_ctx)
            .await,
        Status::Continue
    );
    hook_ctx.get_mut_request().set_path("/svc".to_owned());
    hook_ctx.set_attribute("unrelated", "1".to_owned());
    assert_eq!(
        CircuitBreakerResponseHook::try_handle_sync(&mut direct_stream, &mut hook_ctx),
        Some(Status::Continue)
    );
    let _: Option<ArcAnySendSync> = hook_ctx.get_mut_attributes().insert(
        ATTR_CIRCUIT_BREAKER_TOKEN_MAP_KEY.to_owned(),
        Arc::new("wrong-type".to_owned()),
    );
    assert_eq!(
        CircuitBreakerResponseHook::try_handle_sync(&mut direct_stream, &mut hook_ctx),
        Some(Status::Continue)
    );
    let mut oob_ctx: Context = Context::default();
    oob_ctx.get_mut_request().set_path("/svc".to_owned());
    stash_rejected_slot(&mut oob_ctx, 999);
    let req_oob: CircuitBreakerRequestHook =
        CircuitBreakerRequestHook::new(&mut direct_stream, &mut oob_ctx).await;
    assert_eq!(
        req_oob.handle(&mut direct_stream, &mut oob_ctx).await,
        Status::Continue
    );
    let engine_ref: &CircuitBreakerEngine = plugin.get_engine();
    let breaker0: &CompiledBreaker = &engine_ref.breakers[0];
    breaker0.trip_open(STATE_CLOSED, breaker0.now_ms());
    let mut direct_open_ctx: Context = Context::default();
    direct_open_ctx
        .get_mut_request()
        .set_path("/svc".to_owned());
    let req_open_direct: CircuitBreakerRequestHook =
        CircuitBreakerRequestHook::new(&mut direct_stream, &mut direct_open_ctx).await;
    assert_eq!(
        req_open_direct
            .handle(&mut direct_stream, &mut direct_open_ctx)
            .await,
        Status::Reject
    );
    let mut direct_h2_open_ctx: Context = Context::default();
    direct_h2_open_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_path("/svc".to_owned());
    let req_h2_open: CircuitBreakerRequestHook =
        CircuitBreakerRequestHook::new(&mut direct_stream, &mut direct_h2_open_ctx).await;
    assert_eq!(
        req_h2_open
            .handle(&mut direct_stream, &mut direct_h2_open_ctx)
            .await,
        Status::Reject
    );
    assert_eq!(direct_h2_open_ctx.get_response().get_status_code(), 503);
    sleep(Duration::from_millis(80)).await;
    let mut direct_probe_ctx: Context = Context::default();
    direct_probe_ctx
        .get_mut_request()
        .set_path("/svc".to_owned());
    let req_probe_direct: CircuitBreakerRequestHook =
        CircuitBreakerRequestHook::new(&mut direct_stream, &mut direct_probe_ctx).await;
    assert_eq!(
        req_probe_direct
            .handle(&mut direct_stream, &mut direct_probe_ctx)
            .await,
        Status::Continue
    );
    direct_probe_ctx.get_mut_response().set_status_code(200);
    let resp_probe_direct: CircuitBreakerResponseHook =
        CircuitBreakerResponseHook::new(&mut direct_stream, &mut direct_probe_ctx).await;
    assert_eq!(
        resp_probe_direct
            .handle(&mut direct_stream, &mut direct_probe_ctx)
            .await,
        Status::Continue
    );
    drop(direct_stream);
    drop(direct_client);
    drop(direct_listener);
    ctrl.shutdown().await;
    ctrl.wait().await;
    Ok(())
}

#[test]
fn test_circuit_breaker_helpers_fast_div_stripes_and_cas_paths() {
    assert_eq!(normalize_prefix("/"), "/");
    assert_eq!(normalize_prefix("///"), "/");
    assert_eq!(normalize_prefix("/api/"), "/api");
    assert!(!path_matches_non_root_prefix(b"/ap", b"/api"));
    assert!(!path_matches_non_root_prefix(b"/api2", b"/api"));
    assert!(!path_matches_non_root_prefix(b"/apx", b"/api"));
    assert!(!path_matches_non_root_prefix(b"/xxi", b"/api"));
    assert!(path_matches_non_root_prefix(b"/api/a", b"/api"));
    assert!(path_matches_non_root_prefix(b"/api", b"/api"));
    let mut ctx: Context = Context::default();
    assert_eq!(take_rejected_slot(&mut ctx), None);
    ctx.set_attribute("other", "1".to_owned());
    assert_eq!(take_rejected_slot(&mut ctx), None);
    stash_rejected_slot(&mut ctx, 1);
    stash_rejected_slot(&mut ctx, 2);
    assert_eq!(take_rejected_slot(&mut ctx), Some(2));
    assert_eq!(take_rejected_slot(&mut ctx), None);
    stash_rejected_slot(&mut ctx, 3);
    let shared_reject: ArcAnySendSync = Arc::clone(
        ctx.get_attributes()
            .get(ATTR_CIRCUIT_BREAKER_REJECT_MAP_KEY)
            .unwrap(),
    );
    assert_eq!(take_rejected_slot(&mut ctx), Some(3));
    stash_rejected_slot(&mut ctx, 4);
    drop(shared_reject);
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_CIRCUIT_BREAKER_REJECT_MAP_KEY.to_owned(),
        Arc::new("wrong-type".to_owned()),
    );
    assert_eq!(take_rejected_slot(&mut ctx), None);
    let shared_wrong: ArcAnySendSync = Arc::clone(
        ctx.get_attributes()
            .get(ATTR_CIRCUIT_BREAKER_REJECT_MAP_KEY)
            .unwrap(),
    );
    assert_eq!(take_rejected_slot(&mut ctx), None);
    drop(shared_wrong);
    stash_rejected_slot(&mut ctx, 5);
    assert_eq!(take_rejected_slot(&mut ctx), Some(5));
    let rule_dbg_none: String = format!("{:?}", BreakerRule::default());
    assert!(rule_dbg_none.contains(DEBUG_BREAKER_RULE));
    let rule_dbg_some: String = format!(
        "{:?}",
        BreakerRule::default().with_failure_predicate(|c: usize| c >= 500)
    );
    assert!(rule_dbg_some.contains(DEBUG_FAILURE_PREDICATE));
    let default_cfg: CircuitBreakerConfig = CircuitBreakerConfig::default();
    assert!(default_cfg.get_rules().is_empty());
    let d_pow2: FastDiv64 = FastDiv64::new(8);
    assert_eq!(d_pow2.div(80), 10);
    assert_eq!(d_pow2.rem(83), 3);
    let d_huge: FastDiv64 = FastDiv64::new(FAST_DIV_MAX + 1);
    assert_eq!(d_huge.div(FAST_DIV_MAX + 5), 1);
    assert_eq!(d_huge.rem(FAST_DIV_MAX + 5), 4);
    let d_five: FastDiv64 = FastDiv64::new(5);
    assert_eq!(d_five.div(100), 20);
    assert_eq!(d_five.div(FAST_DIV_MAX + 5), (FAST_DIV_MAX + 5) / 5);
    assert_eq!(d_five.rem(103), 3);
    let mid_stripe_breaker: CompiledBreaker =
        CompiledBreaker::compile(BreakerRule::new("/mid").with_window(10_000, 100));
    assert_eq!(mid_stripe_breaker.stripe_mask, WINDOW_MID_STRIPES - 1);
    let min_stripe_breaker: CompiledBreaker =
        CompiledBreaker::compile(BreakerRule::new("/min").with_window(10_000, 300));
    assert_eq!(min_stripe_breaker.stripe_mask, WINDOW_MIN_STRIPES - 1);
    let catch_all_engine: CircuitBreakerEngine =
        CircuitBreakerEngine::new(CircuitBreakerConfig::new(BreakerRule::new("/")));
    assert_eq!(catch_all_engine.match_slot("/anything"), Some(0));
    let multi_engine: CircuitBreakerEngine = CircuitBreakerEngine::new(
        CircuitBreakerConfig::new(BreakerRule::new("/api")).with_rule(BreakerRule::new("/")),
    );
    assert_eq!(multi_engine.match_slot("/other"), Some(1));
    multi_engine.after_response(&BreakerPermit::Closed { slot_idx: 999 }, 200);
    let rule: BreakerRule = BreakerRule::new("/cas")
        .with_minimum_requests(4)
        .with_failure_rate_threshold(0.5)
        .with_window(5_000, 5)
        .with_open_duration_ms(1)
        .with_half_open(3, 1);
    let engine: CircuitBreakerEngine = CircuitBreakerEngine::new(CircuitBreakerConfig::new(rule));
    let b: &CompiledBreaker = &engine.breakers[0];
    b.record_window_sample_slot(30, true);
    let (tot_future, fail_future): (u64, u64) = b.read_window_totals_for_slot(20);
    assert_eq!((tot_future, fail_future), (0, 0));
    let (tot_ok, fail_ok): (u64, u64) = b.read_window_totals_for_slot(30);
    assert_eq!((tot_ok, fail_ok), (1, 1));
    let bucket0: &WindowBucket = &b.buckets[0];
    bucket0.epoch_slot.store(50, Ordering::Release);
    CompiledBreaker::record_bucket_sample(bucket0, 49, 50, true);
    CompiledBreaker::record_bucket_sample(bucket0, 49, 50, false);
    assert_eq!(bucket0.total.load(Ordering::Relaxed), 2);
    assert_eq!(bucket0.failures.load(Ordering::Relaxed), 1);
    b.trip_open(STATE_HALF_OPEN, 0);
    assert_eq!(
        decode_state(b.state.load(Ordering::Acquire)),
        CircuitState::Closed
    );
    b.reset_window();
    b.record_closed_outcome(200);
    b.record_closed_outcome(200);
    b.record_closed_outcome(200);
    b.record_closed_outcome(500);
    assert_eq!(
        decode_state(b.state.load(Ordering::Acquire)),
        CircuitState::Closed
    );
    b.state.store(STATE_OPEN, Ordering::Release);
    b.record_closed_outcome(500);
    assert!(
        CompiledBreaker::try_admit_non_closed(
            &engine.breakers,
            &engine.active_probes,
            0,
            STATE_HALF_OPEN
        )
        .is_none()
    );
    b.state.store(STATE_CLOSED, Ordering::Release);
    b.counters.opened_at_ms.store(0, Ordering::Release);
    thread::sleep(Duration::from_millis(5));
    let closed_fallback: Option<BreakerPermit> = CompiledBreaker::try_admit_non_closed(
        &engine.breakers,
        &engine.active_probes,
        0,
        STATE_OPEN,
    );
    assert!(matches!(
        closed_fallback,
        Some(BreakerPermit::Closed { .. })
    ));
    b.state.store(STATE_HALF_OPEN, Ordering::Release);
    b.counters.half_open_in_flight.store(1, Ordering::Release);
    let cas_retry_probe: BreakerPermit =
        CompiledBreaker::try_admit_half_open_loop(&engine.breakers, &engine.active_probes, 0, 0)
            .unwrap();
    drop(cas_retry_probe);
    let probe_double: BreakerPermit =
        CompiledBreaker::try_admit(&engine.breakers, &engine.active_probes, 0).unwrap();
    b.record_outcome(&probe_double, 500);
    b.record_outcome(&probe_double, 200);
    assert_eq!(
        decode_state(b.state.load(Ordering::Acquire)),
        CircuitState::Open
    );
    b.state.store(STATE_HALF_OPEN, Ordering::Release);
    b.counters.half_open_in_flight.store(0, Ordering::Release);
    let probe_race: BreakerPermit =
        CompiledBreaker::try_admit(&engine.breakers, &engine.active_probes, 0).unwrap();
    b.state.store(STATE_OPEN, Ordering::Release);
    b.record_outcome(&probe_race, 200);
    assert_eq!(
        decode_state(b.state.load(Ordering::Acquire)),
        CircuitState::Open
    );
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

#[test]
fn test_circuit_breaker_multithreaded_striped_window_aggregation() {
    let engine: CircuitBreakerEngine = CircuitBreakerEngine::new(CircuitBreakerConfig::new(
        BreakerRule::new("/mt")
            .with_minimum_requests(10_000)
            .with_failure_rate_threshold(0.5)
            .with_window(60_000, 10),
    ));
    let mut handles: Vec<JoinHandle<()>> = Vec::with_capacity(8);
    for tid in 0..8usize {
        let eng: CircuitBreakerEngine = engine.clone();
        handles.push(thread::spawn(move || {
            for i in 0..100usize {
                let permit: BreakerPermit = eng.before_request("/mt/work").unwrap().unwrap();
                let code: usize = if (tid + i).is_multiple_of(4) {
                    500
                } else {
                    200
                };
                eng.after_response(&permit, code);
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    let snap: BreakerSnapshot = engine.snapshot("/mt").unwrap();
    assert_eq!(snap.get_state(), CircuitState::Closed);
    assert_eq!(snap.get_window_total(), 800u64);
    assert_eq!(snap.get_window_failures(), 200u64);
    let catch_all_eng: CircuitBreakerEngine = CircuitBreakerEngine::new(CircuitBreakerConfig::new(
        BreakerRule::new("/")
            .with_minimum_requests(2)
            .with_failure_rate_threshold(0.5)
            .with_open_duration_ms(10)
            .with_half_open(1, 1),
    ));
    let mut ctx_ca: Context = Context::default();
    ctx_ca.get_mut_request().set_path("/anything".to_owned());
    ctx_ca
        .get_mut_response()
        .set_status_code(HttpStatus::InternalServerError.code());
    assert_eq!(
        catch_all_eng.try_handle_request_sync(&mut ctx_ca),
        Some(Status::Continue)
    );
    catch_all_eng.try_handle_response_sync(&mut ctx_ca);
    assert_eq!(
        catch_all_eng.try_handle_request_sync(&mut ctx_ca),
        Some(Status::Continue)
    );
    catch_all_eng.try_handle_response_sync(&mut ctx_ca);
    assert_eq!(catch_all_eng.try_handle_request_sync(&mut ctx_ca), None);
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let mut client: TcpStream = TcpStream::connect(addr).await.unwrap();
        let (server_sock, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
        let mut stream: Stream = Stream::new(server_sock, RequestConfig::default(), false);
        let mut ctx_head: Context = Context::default();
        ctx_head
            .get_mut_request()
            .set_method(Method::Head)
            .set_path("/anything".to_owned())
            .set_version(HttpVersion::Http1_1);
        catch_all_eng.breakers[0]
            .send_reject(&mut stream, &mut ctx_head)
            .await;
        drop(stream);
        let mut buf: Vec<u8> = Vec::new();
        let _: usize = client.read_to_end(&mut buf).await.unwrap();
        assert!(from_utf8(&buf).unwrap().ends_with("\r\n\r\n"));
        sleep(Duration::from_millis(20)).await;
    });
    let mut ctx_probe: Context = Context::default();
    ctx_probe.get_mut_request().set_path("/probe".to_owned());
    assert_eq!(
        catch_all_eng.try_handle_request_sync(&mut ctx_probe),
        Some(Status::Continue)
    );
    let mut ctx_empty_attr: Context = Context::default();
    ctx_empty_attr
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code());
    catch_all_eng.try_handle_response_sync(&mut ctx_empty_attr);
    let mut ctx_other_attr: Context = Context::default();
    ctx_other_attr.set_attribute("unrelated", 1u8);
    ctx_other_attr
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code());
    catch_all_eng.try_handle_response_sync(&mut ctx_other_attr);
    let mut ctx_wrong_type: Context = Context::default();
    ctx_wrong_type
        .get_mut_attributes()
        .insert(ATTR_CIRCUIT_BREAKER_TOKEN_MAP_KEY.to_owned(), Arc::new(1u8));
    ctx_wrong_type
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code());
    catch_all_eng.try_handle_response_sync(&mut ctx_wrong_type);
    ctx_probe
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code());
    catch_all_eng.try_handle_response_sync(&mut ctx_probe);
}

#[test]
fn test_circuit_breaker_wave15_mask_and_large_attr_edges() {
    let mut big_ctx: Context = Context::default();
    for i in 0..24usize {
        big_ctx.set_attribute(format!("k{i}"), i);
    }
    assert!(take_rejected_slot(&mut big_ctx).is_none());
    stash_rejected_slot(&mut big_ctx, 2);
    assert_eq!(take_rejected_slot(&mut big_ctx), Some(2));

    let eng_empty: CircuitBreakerEngine =
        CircuitBreakerEngine::new(CircuitBreakerConfig::default());
    assert!(eng_empty.match_slot("/any").is_none());

    let eng_dups: CircuitBreakerEngine = CircuitBreakerEngine::new(
        CircuitBreakerConfig::default()
            .with_rule(BreakerRule::new("/payments"))
            .with_rule(BreakerRule::new("x"))
            .with_rule(BreakerRule::new("/"))
            .with_rule(BreakerRule::new("/")),
    );
    assert_eq!(eng_dups.match_slot("/payments/1"), Some(0));
    assert!(eng_dups.match_slot("/").is_some());
    assert!(eng_dups.match_slot("/other").is_some());
    assert!(eng_dups.match_slot("/p_miss").is_some());

    let eng_two: CircuitBreakerEngine = CircuitBreakerEngine::new(
        CircuitBreakerConfig::default()
            .with_rule(BreakerRule::new("/a"))
            .with_rule(BreakerRule::new("/api")),
    );
    assert_eq!(eng_two.match_slot("/a/1"), Some(1));
    assert_eq!(eng_two.match_slot("/api/1"), Some(0));
    assert!(eng_two.match_slot("/b").is_none());

    let mut cfg_csr: CircuitBreakerConfig = CircuitBreakerConfig::default();
    for p in ["/alpha", "/beta", "/gamma", "/delta", "/epsilon", "/zeta"] {
        cfg_csr = cfg_csr.with_rule(BreakerRule::new(p).with_window(8_000, 8));
    }
    let eng_csr: CircuitBreakerEngine = CircuitBreakerEngine::new(cfg_csr);
    assert!(eng_csr.match_slot("/alpha/1").is_some());
    assert!(eng_csr.match_slot("/zeta/9").is_some());
    assert!(eng_csr.match_slot("/omega/1").is_none());
    let permit: BreakerPermit = eng_csr.before_request("/alpha/1").unwrap().unwrap();
    eng_csr.after_response(&permit, 200);
}
