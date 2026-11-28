use super::*;

static CHARGE_COUNT: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Default)]
struct CreateOrderRoute;

impl ServerHook for CreateOrderRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if ctx.get_request().get_path() == "/orders/slow" {
            sleep(Duration::from_millis(80)).await;
        }
        let seq: usize = CHARGE_COUNT.fetch_add(1, Ordering::AcqRel) + 1;
        let payload: String = format!("order-{seq}");
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Created.code())
            .set_header(CONTENT_TYPE, "text/plain; charset=utf-8")
            .set_body(payload.into_bytes());
        Status::Continue
    }
}

#[derive(Clone, Copy, Default)]
struct SendResponseHook;

impl ServerHook for SendResponseHook {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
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
fn test_idempotency_store_acquire_conflict_mismatch_replay_and_drop_cleanup() {
    let store: InMemoryIdempotencyStore = InMemoryIdempotencyStore::new(128, 1024 * 1024);
    let fp1: u64 = compute_request_fingerprint(&Method::Post, "/pay", b"{\"amount\":100}");
    let fp2: u64 = compute_request_fingerprint(&Method::Post, "/pay", b"{\"amount\":200}");
    assert_ne!(fp1, fp2);
    assert!(matches!(
        store.acquire_sync("POST|/pay|k1", fp1, 5_000),
        IdempotencyLookup::Acquired
    ));
    assert!(matches!(
        store.acquire_sync("POST|/pay|k1", fp1, 5_000),
        IdempotencyLookup::InFlight
    ));
    assert!(matches!(
        store.acquire_sync("POST|/pay|k1", fp2, 5_000),
        IdempotencyLookup::FingerprintMismatch
    ));
    let stored: Arc<StoredIdempotentResponse> = Arc::new(StoredIdempotentResponse::from_parts(
        HttpStatus::Created.code(),
        vec![("x-order-id".to_owned(), "ord-99".to_owned())],
        b"created".to_vec(),
    ));
    store.complete_sync("POST|/pay|k1".to_owned(), fp1, Arc::clone(&stored), 60_000);
    match store.acquire_sync("POST|/pay|k1", fp1, 5_000) {
        IdempotencyLookup::Replayed(replayed) => {
            assert_eq!(replayed.get_status_code(), HttpStatus::Created.code());
            assert_eq!(replayed.get_body().as_slice(), b"created");
            let wire_str: &str = from_utf8(replayed.get_replayed_wire()).unwrap();
            assert!(
                wire_str.contains("idempotent-replayed:true")
                    || wire_str.contains("idempotent-replayed: true")
            );
            assert!(
                wire_str.contains("x-order-id:ord-99") || wire_str.contains("x-order-id: ord-99")
            );
        }
        other => panic!("expected replay, got {other:?}"),
    }
    assert!(matches!(
        store.acquire_sync("POST|/pay|k1", fp2, 5_000),
        IdempotencyLookup::FingerprintMismatch
    ));
    let shared: SharedIdempotencyStore = Arc::new(store.clone());
    assert!(matches!(
        store.acquire_sync("POST|/pay|k-drop", fp1, 5_000),
        IdempotencyLookup::Acquired
    ));
    let guard: IdempotencyInFlightGuard = IdempotencyInFlightGuard {
        inner: Arc::new(IdempotencyInFlightGuardInner {
            settled: AtomicBool::new(false),
            storage_key: "POST|/pay|k-drop".to_owned(),
            fingerprint: fp1,
            store: shared,
        }),
    };
    drop(guard);
    assert!(matches!(
        store.acquire_sync("POST|/pay|k-drop", fp1, 5_000),
        IdempotencyLookup::Acquired
    ));
}

#[tokio::test]
async fn test_idempotency_end_to_end_hyperlane_server() -> Result<(), String> {
    CHARGE_COUNT.store(0, Ordering::Release);
    let mut unconfigured: Server = Server::default();
    unconfigured
        .request_middleware::<IdempotencyRequestHook>()
        .response_middleware::<IdempotencyResponseHook>()
        .response_middleware::<SendResponseHook>()
        .route::<CreateOrderRoute>("/orders");
    let (ctrl0, port0): (ServerControlHook, u16) = start_server(&mut unconfigured).await?;
    let resp0: String = send_raw(
        port0,
        "POST /orders HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nConnection: close\r\n\r\ninit",
    )
    .await?;
    ctrl0.shutdown().await;
    ctrl0.wait().await;
    assert!(resp0.starts_with("HTTP/1.1 201 Created"), "got: {resp0}");
    assert!(resp0.ends_with("order-1"), "got: {resp0}");
    CHARGE_COUNT.store(0, Ordering::Release);
    let cfg: IdempotencyConfig = IdempotencyConfig::default()
        .with_ttl_ms(60_000)
        .with_require_key_prefixes(["/orders/required"]);
    let _: &IdempotencyPlugin = IdempotencyPlugin::init(cfg);
    let mut server: Server = Server::default();
    server
        .request_middleware::<IdempotencyRequestHook>()
        .response_middleware::<IdempotencyResponseHook>()
        .response_middleware::<SendResponseHook>()
        .route::<CreateOrderRoute>("/orders")
        .route::<CreateOrderRoute>("/orders/slow")
        .route::<CreateOrderRoute>("/orders/required");
    let (ctrl, port): (ServerControlHook, u16) = start_server(&mut server).await?;
    let r1: String = send_raw(
        port,
        "POST /orders HTTP/1.1\r\nHost: 127.0.0.1\r\nIdempotency-Key: key-abc\r\nContent-Length: 5\r\nConnection: close\r\n\r\nitem1",
    )
    .await?;
    assert!(r1.starts_with("HTTP/1.1 201 Created"), "got r1: {r1}");
    assert!(r1.ends_with("order-1"), "got r1: {r1}");
    assert!(!r1.contains("idempotent-replayed"), "got r1: {r1}");
    let r2: String = send_raw(
        port,
        "POST /orders HTTP/1.1\r\nHost: 127.0.0.1\r\nIdempotency-Key: key-abc\r\nContent-Length: 5\r\nConnection: close\r\n\r\nitem1",
    )
    .await?;
    assert!(r2.starts_with("HTTP/1.1 201 Created"), "got r2: {r2}");
    assert!(
        r2.contains("idempotent-replayed:true") || r2.contains("idempotent-replayed: true"),
        "got r2: {r2}"
    );
    assert!(r2.ends_with("order-1"), "got r2: {r2}");
    assert_eq!(CHARGE_COUNT.load(Ordering::Acquire), 1usize);
    let r_mismatch: String = send_raw(
        port,
        "POST /orders HTTP/1.1\r\nHost: 127.0.0.1\r\nIdempotency-Key: key-abc\r\nContent-Length: 5\r\nConnection: close\r\n\r\nitem2",
    )
    .await?;
    assert!(
        r_mismatch.starts_with("HTTP/1.1 422 Unprocessable Entity"),
        "got: {r_mismatch}"
    );
    let r_missing: String = send_raw(
        port,
        "POST /orders/required HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    )
    .await?;
    assert!(
        r_missing.starts_with("HTTP/1.1 400 Bad Request"),
        "got: {r_missing}"
    );
    let slow_req: &str = "POST /orders/slow HTTP/1.1\r\nHost: 127.0.0.1\r\nIdempotency-Key: key-slow\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow";
    let h1: JoinHandle<Result<String, String>> =
        spawn(async move { send_raw(port, slow_req).await });
    sleep(Duration::from_millis(20)).await;
    let r_conflict: String = send_raw(port, slow_req).await?;
    let r_slow_ok: String = h1.await.map_err(|e: JoinError| e.to_string())??;
    assert!(
        r_conflict.starts_with("HTTP/1.1 409 Conflict"),
        "got conflict: {r_conflict}"
    );
    assert!(
        r_slow_ok.starts_with("HTTP/1.1 201 Created"),
        "got slow ok: {r_slow_ok}"
    );
    ctrl.shutdown().await;
    ctrl.wait().await;
    Ok(())
}

#[test]
fn bench_idempotency_fingerprint_and_replay_lookup() {
    let store: InMemoryIdempotencyStore = InMemoryIdempotencyStore::new(4096, 16 * 1024 * 1024);
    let body: &[u8] = b"{\"order_id\":\"ord_123456\",\"amount\":4999,\"currency\":\"USD\"}";
    let fp: u64 = compute_request_fingerprint(&Method::Post, "/v1/charges", body);
    let stored: Arc<StoredIdempotentResponse> = Arc::new(StoredIdempotentResponse::from_parts(
        HttpStatus::Created.code(),
        vec![("content-type".to_owned(), "application/json".to_owned())],
        b"{\"status\":\"ok\"}".to_vec(),
    ));
    let key: &str = "POST|/v1/charges|idem-hot-key-001";
    store.complete_sync(key.to_owned(), fp, stored, 60_000);
    let iters: usize = 300_000;
    let start: Instant = Instant::now();
    for _ in 0..iters {
        let computed: u64 =
            compute_request_fingerprint(&Method::Post, black_box("/v1/charges"), black_box(body));
        let lookup: IdempotencyLookup = store.acquire_sync(black_box(key), computed, 5_000);
        let _: IdempotencyLookup = black_box(lookup);
    }
    let elapsed_ns: u128 = start.elapsed().as_nanos();
    let ns_per_op: f64 = elapsed_ns as f64 / iters as f64;
    let ops_per_sec: f64 = 1e9 / ns_per_op;
    println!(
        "[bench] idempotency fingerprint + 64-shard replay hit: {:.2} ns/op ({:.2}M ops/sec)",
        ns_per_op,
        ops_per_sec / 1e6
    );
}
