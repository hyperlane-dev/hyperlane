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
        let wire: Vec<u8> = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Continue
    }
}

#[derive(Clone, Default)]
struct MinimalCustomStore {
    inner: InMemoryIdempotencyStore,
}

impl IdempotencyStore for MinimalCustomStore {
    fn acquire<'a>(
        &'a self,
        key: &'a str,
        fingerprint: u64,
        in_flight_ttl_ms: u64,
    ) -> IdempotencyFuture<'a, IdempotencyLookup> {
        let outcome: IdempotencyLookup =
            self.inner.acquire_sync(key, fingerprint, in_flight_ttl_ms);
        Box::pin(ready(outcome))
    }

    fn complete<'a>(
        &'a self,
        key: String,
        fingerprint: u64,
        response: Arc<StoredIdempotentResponse>,
        ttl_ms: u64,
    ) -> IdempotencyFuture<'a, ()> {
        self.inner.complete_sync(key, fingerprint, response, ttl_ms);
        Box::pin(ready(()))
    }

    fn release<'a>(&'a self, key: &'a str) -> IdempotencyFuture<'a, ()> {
        self.inner.release_sync(key);
        Box::pin(ready(()))
    }
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    (Stream::new(server, RequestConfig::default(), false), client)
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

fn run_subprocess_test(exact_name: &str) {
    let exe: PathBuf = env::current_exe().unwrap();
    let output: Output = Command::new(exe)
        .env("IDEMPOTENCY_SUBPROCESS", "1")
        .arg("--exact")
        .arg(exact_name)
        .arg("--nocapture")
        .output()
        .unwrap();
    let stdout: &str = from_utf8(&output.stdout).unwrap_or("");
    let stderr: &str = from_utf8(&output.stderr).unwrap_or("");
    assert!(
        output.status.success(),
        "subprocess {exact_name} failed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("1 passed"),
        "subprocess {exact_name} did not run 1 test: stdout={stdout}"
    );
}

fn find_key_for_shard(prefix: &str, target_shard: usize, start_idx: usize) -> String {
    let mut i: usize = start_idx;
    loop {
        let candidate: String = format!("{prefix}-{i}");
        if idempotency_shard_index(&candidate) == target_shard {
            return candidate;
        }
        i += 1;
    }
}

fn find_key_not_in_shard(prefix: &str, excluded_shard: usize) -> String {
    let mut i: usize = 0;
    loop {
        let candidate: String = format!("{prefix}-{i}");
        if idempotency_shard_index(&candidate) != excluded_shard {
            return candidate;
        }
        i += 1;
    }
}

fn make_post_ctx(path: &str, key: Option<&str>, body: &[u8]) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Post)
        .set_path(path.to_owned())
        .set_body(body.to_vec());
    if let Some(val) = key {
        ctx.get_mut_request().get_mut_headers().insert(
            DEFAULT_IDEMPOTENCY_KEY_HEADER.to_owned(),
            VecDeque::from([val.to_owned()]),
        );
    }
    ctx
}

#[test]
fn test_idempotency_store_acquire_conflict_mismatch_replay_and_drop_cleanup() {
    let store: InMemoryIdempotencyStore = InMemoryIdempotencyStore::new(128, 1024 * 1024);
    let fp1: u64 =
        IdempotencyPlugin::compute_request_fingerprint(&Method::Post, "/pay", b"{\"amount\":100}");
    let fp2: u64 =
        IdempotencyPlugin::compute_request_fingerprint(&Method::Post, "/pay", b"{\"amount\":200}");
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
    let shared: Arc<dyn IdempotencyStore> = Arc::new(store.clone());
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

#[test]
fn test_idempotency_fingerprint_methods_keys_and_prefixes() {
    let methods: [Method; 10] = [
        Method::Get,
        Method::Post,
        Method::Put,
        Method::Delete,
        Method::Patch,
        Method::Head,
        Method::Options,
        Method::Connect,
        Method::Trace,
        Method::Unknown("PURGE".to_owned()),
    ];
    let expected_strs: [&str; 10] = [
        GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS, CONNECT, TRACE, "PURGE",
    ];
    for (idx, method) in methods.iter().enumerate() {
        let fp_empty: u64 = IdempotencyPlugin::compute_request_fingerprint(method, "/p", b"");
        let fp_one: u64 = IdempotencyPlugin::compute_request_fingerprint(method, "/p", b"a");
        let fp_two: u64 = IdempotencyPlugin::compute_request_fingerprint(method, "/p", b"ab");
        let fp_three: u64 = IdempotencyPlugin::compute_request_fingerprint(method, "/p", b"abc");
        let fp_four: u64 = IdempotencyPlugin::compute_request_fingerprint(method, "/p", b"abcd");
        let fp_eight: u64 =
            IdempotencyPlugin::compute_request_fingerprint(method, "/p", b"abcdefgh");
        let fp_sixteen: u64 =
            IdempotencyPlugin::compute_request_fingerprint(method, "/p", b"0123456789abcdef");
        assert_ne!(fp_empty, fp_one);
        assert_ne!(fp_two, fp_three);
        assert_ne!(fp_four, fp_eight);
        assert_ne!(fp_eight, fp_sixteen);
        assert_eq!(method_as_str(method), expected_strs[idx]);
        let bit: u16 = method_bit(method);
        if idx < 9 {
            assert_eq!(bit, 1u16 << idx);
        } else {
            assert_eq!(bit, 0u16);
        }
        let owned_key: String = build_storage_key(method, "/x", "k");
        assert_eq!(owned_key, format!("{}|/x|k", expected_strs[idx]));
        let mut stack_buf: [MaybeUninit<u8>; STACK_STORAGE_KEY_CAP] =
            [MaybeUninit::uninit(); STACK_STORAGE_KEY_CAP];
        let stack_key: Option<&str> = build_storage_key_stack(method, "/x", "k", &mut stack_buf);
        assert_eq!(stack_key, Some(owned_key.as_str()));
    }
    let long_path: String = format!("/{}", "p".repeat(250));
    let mut overflow_buf: [MaybeUninit<u8>; STACK_STORAGE_KEY_CAP] =
        [MaybeUninit::uninit(); STACK_STORAGE_KEY_CAP];
    assert!(
        build_storage_key_stack(&Method::Post, &long_path, "key-overflow", &mut overflow_buf)
            .is_none()
    );
    let mut dec_buf: [MaybeUninit<u8>; DEC_STACK_BUF_LEN] =
        [MaybeUninit::uninit(); DEC_STACK_BUF_LEN];
    assert_eq!(format_usize_stack(0, &mut dec_buf), b"0");
    assert_eq!(format_usize_stack(409, &mut dec_buf), b"409");
    assert!(is_wire_safe_value_bytes(
        b"0123456789abcdef_clean_header_value",
        true
    ));
    assert!(!is_wire_safe_value_bytes(
        b"01234567\n89abcdef_bad_header_value",
        true
    ));
    assert!(is_wire_safe_value_bytes(
        b"01234567\t89abcdef_tab_header_value",
        true
    ));
    assert!(!is_wire_safe_value_bytes(
        b"01234567\t89abcdef_tab_not_allowed",
        false
    ));
    let empty_headers: RequestHeaders = HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    assert!(find_header_back_ref(&empty_headers, DEFAULT_IDEMPOTENCY_KEY_HEADER).is_none());
    let mut populated_headers: RequestHeaders = HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    populated_headers.insert(
        DEFAULT_IDEMPOTENCY_KEY_HEADER.to_owned(),
        VecDeque::from(["k1".to_owned(), "k2".to_owned()]),
    );
    assert_eq!(
        find_header_back_ref(&populated_headers, DEFAULT_IDEMPOTENCY_KEY_HEADER),
        Some("k2")
    );
    assert!(!is_valid_idempotency_key("", 16));
    assert!(!is_valid_idempotency_key("12345", 4));
    assert!(!is_valid_idempotency_key("bad\x1fkey", 16));
    assert!(!is_valid_idempotency_key("bad\x7fkey", 16));
    assert!(is_valid_idempotency_key("good-key_1", 16));
    assert_eq!(normalize_prefix("/"), "/");
    assert_eq!(normalize_prefix("///"), "/");
    assert_eq!(normalize_prefix(" /orders/ "), "/orders");
    assert!(path_matches_prefix("/anything", "/"));
    assert!(!path_matches_prefix("/other", "/orders"));
    assert!(path_matches_prefix("/orders", "/orders"));
    assert!(path_matches_prefix("/orders/123", "/orders"));
    assert!(!path_matches_prefix("/orders2", "/orders"));
}

#[test]
fn test_idempotency_wire_serialization_and_response_capture() {
    assert!(!is_wire_safe_header("", "ok"));
    assert!(!is_wire_safe_header("bad name", "ok"));
    assert!(!is_wire_safe_header("bad\x7fname", "ok"));
    assert!(!is_wire_safe_header("bad:name", "ok"));
    assert!(is_wire_safe_header("x-tab", "a\tb"));
    assert!(!is_wire_safe_header("x-cr", "a\rb"));
    assert!(!is_wire_safe_header("x-del", "a\x7fb"));
    let wire_empty_body: Vec<u8> = build_replayed_wire(
        HttpStatus::Ok.code(),
        &[
            (HEADER_IDEMPOTENT_REPLAYED.to_owned(), "old".to_owned()),
            ("x-custom".to_owned(), "val".to_owned()),
        ],
        b"",
    );
    let wire_empty_str: &str = from_utf8(&wire_empty_body).unwrap();
    assert!(wire_empty_str.contains("content-length:0\r\n"));
    assert!(wire_empty_str.contains("connection:keep-alive\r\n"));
    assert!(wire_empty_str.contains("content-type:text/html; charset=utf-8\r\n"));
    assert!(wire_empty_str.contains("x-custom:val\r\n"));
    let wire_conn_ct: Vec<u8> = build_replayed_wire(
        HttpStatus::Ok.code(),
        &[
            (CONNECTION.to_owned(), "close".to_owned()),
            (CONTENT_TYPE.to_owned(), "application/json".to_owned()),
        ],
        b"ok",
    );
    let wire_conn_ct_str: &str = from_utf8(&wire_conn_ct).unwrap();
    assert!(wire_conn_ct_str.contains("connection:close\r\n"));
    assert!(!wire_conn_ct_str.contains("connection:keep-alive\r\n"));
    assert!(wire_conn_ct_str.contains("content-length:2\r\n"));
    let wire_102: Vec<u8> = build_replayed_wire(102, &[], b"ignored");
    assert!(!from_utf8(&wire_102).unwrap().contains("content-length:"));
    let wire_204: Vec<u8> = build_replayed_wire(
        HttpStatus::NoContent.code(),
        &[(CONTENT_TYPE.to_owned(), "text/plain".to_owned())],
        b"ignored",
    );
    assert!(!from_utf8(&wire_204).unwrap().contains("content-length:"));
    let wire_205: Vec<u8> = build_replayed_wire(HttpStatus::ResetContent.code(), &[], b"ignored");
    assert!(
        from_utf8(&wire_205)
            .unwrap()
            .contains("content-length:0\r\n")
    );
    let wire_304: Vec<u8> = build_replayed_wire(HttpStatus::NotModified.code(), &[], b"ignored");
    assert!(!from_utf8(&wire_304).unwrap().contains("content-length:"));
    let wire_unsafe: Vec<u8> = build_replayed_wire(
        HttpStatus::Ok.code(),
        &[("x-unsafe".to_owned(), "bad\r\nval".to_owned())],
        b"body",
    );
    assert!(!wire_unsafe.is_empty());
    let wire_ce: Vec<u8> = build_replayed_wire(
        HttpStatus::Ok.code(),
        &[
            (CONTENT_ENCODING.to_owned(), "gzip".to_owned()),
            (HEADER_IDEMPOTENT_REPLAYED.to_owned(), "true".to_owned()),
            ("x-keep".to_owned(), "yes".to_owned()),
        ],
        b"gz",
    );
    let wire_ce_str: String = String::from_utf8_lossy(&wire_ce).into_owned();
    assert!(wire_ce_str.contains("x-keep"));
    assert!(wire_ce_str.contains(HEADER_IDEMPOTENT_REPLAYED));
    let wire_te: Vec<u8> = build_replayed_wire(
        HttpStatus::Ok.code(),
        &[(TRANSFER_ENCODING.to_owned(), "chunked".to_owned())],
        b"chunk",
    );
    assert!(!wire_te.is_empty());
    let wire_cl: Vec<u8> = build_replayed_wire(
        HttpStatus::Ok.code(),
        &[(CONTENT_LENGTH.to_owned(), "4".to_owned())],
        b"body",
    );
    assert!(!wire_cl.is_empty());
    let wire_sse: Vec<u8> = build_replayed_wire(
        HttpStatus::Ok.code(),
        &[(
            CONTENT_TYPE.to_owned(),
            "text/event-stream; charset=utf-8".to_owned(),
        )],
        b"data: 1\n\n",
    );
    assert!(!wire_sse.is_empty());
    let mut raw_resp: Response = Response::default();
    raw_resp
        .set_status_code(HttpStatus::Accepted.code())
        .set_header(HEADER_IDEMPOTENT_REPLAYED, "true")
        .set_header("x-trace", "t1")
        .set_body(b"accepted");
    raw_resp
        .get_mut_headers()
        .insert("x-empty-vals".to_owned(), VecDeque::new());
    let captured: StoredIdempotentResponse = StoredIdempotentResponse::capture(&raw_resp);
    assert_eq!(captured.get_status_code(), HttpStatus::Accepted.code());
    assert_eq!(captured.get_headers().len(), 1usize);
    let mut target: Response = Response::default();
    captured.apply_to_response(&mut target);
    assert_eq!(target.get_status_code(), HttpStatus::Accepted.code());
    assert_eq!(target.get_body().as_slice(), b"accepted");
    assert_eq!(
        target
            .get_headers()
            .get(HEADER_IDEMPOTENT_REPLAYED)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some(HEADER_VALUE_REPLAYED_TRUE)
    );
}

#[tokio::test]
async fn test_idempotency_config_store_and_trait_edge_cases() {
    let custom_cfg: IdempotencyConfig = IdempotencyConfig::default()
        .with_header_name("  X-Idem-Key  ")
        .with_ttl_ms(0)
        .with_in_flight_ttl_ms(0)
        .with_limits(0, 0)
        .with_methods(vec![Method::Post, Method::Unknown("CUSTOM".to_owned())])
        .with_cache_server_errors(true);
    assert_eq!(custom_cfg.get_header_name(), "x-idem-key");
    assert_eq!(custom_cfg.get_ttl_ms(), 1u64);
    assert_eq!(custom_cfg.get_in_flight_ttl_ms(), 1u64);
    assert_eq!(custom_cfg.get_max_entries(), 1usize);
    assert_eq!(custom_cfg.get_max_bytes(), 1usize);
    assert!(custom_cfg.get_cache_server_errors());
    let default_store: InMemoryIdempotencyStore = InMemoryIdempotencyStore::default();
    assert!(default_store.is_empty());
    assert_eq!(default_store.len(), 0usize);
    assert_eq!(default_store.total_bytes(), 0usize);
    assert_eq!(default_store.purge_expired(), 0usize);
    let minimal: MinimalCustomStore = MinimalCustomStore::default();
    minimal.release_on_drop("unused");
    assert_eq!(minimal.purge_expired(), 0usize);
    assert!(matches!(
        default_store.acquire("POST|/async|k1", 11, 5_000).await,
        IdempotencyLookup::Acquired
    ));
    let async_resp: Arc<StoredIdempotentResponse> = Arc::new(StoredIdempotentResponse::from_parts(
        HttpStatus::Ok.code(),
        Vec::new(),
        b"ok".to_vec(),
    ));
    default_store
        .complete(
            "POST|/async|k1".to_owned(),
            11,
            Arc::clone(&async_resp),
            60_000,
        )
        .await;
    default_store.release("POST|/async|k1").await;
    assert_eq!(default_store.len(), 1usize);
    assert!(default_store.total_bytes() > 0usize);
    assert_eq!(default_store.purge_expired(), 0usize);
    default_store.release("POST|/async|missing").await;
    assert!(matches!(
        default_store.acquire("POST|/async|k2", 22, 5_000).await,
        IdempotencyLookup::Acquired
    ));
    default_store.release("POST|/async|k2").await;
    assert_eq!(default_store.len(), 1usize);
    let expire_store: InMemoryIdempotencyStore = InMemoryIdempotencyStore::new(16, 1024 * 1024);
    assert!(matches!(
        expire_store.acquire_sync("POST|/exp|k1", 1, 1),
        IdempotencyLookup::Acquired
    ));
    sleep(Duration::from_millis(5)).await;
    assert!(matches!(
        expire_store.acquire_sync("POST|/exp|k1", 2, 5_000),
        IdempotencyLookup::Acquired
    ));
    let big_resp: Arc<StoredIdempotentResponse> = Arc::new(StoredIdempotentResponse::from_parts(
        HttpStatus::Ok.code(),
        Vec::new(),
        vec![b'x'; 256],
    ));
    expire_store.complete_sync("POST|/exp|k1".to_owned(), 2, Arc::clone(&big_resp), 1);
    let small_resp: Arc<StoredIdempotentResponse> = Arc::new(StoredIdempotentResponse::from_parts(
        HttpStatus::Ok.code(),
        Vec::new(),
        b"a".to_vec(),
    ));
    expire_store.complete_sync("POST|/exp|k1".to_owned(), 2, Arc::clone(&small_resp), 1);
    expire_store.complete_sync(
        "POST|/exp|k-fresh".to_owned(),
        3,
        Arc::clone(&small_resp),
        60_000,
    );
    sleep(Duration::from_millis(5)).await;
    assert!(matches!(
        expire_store.acquire_sync("POST|/exp|k1", 4, 1),
        IdempotencyLookup::Acquired
    ));
    sleep(Duration::from_millis(5)).await;
    assert_eq!(expire_store.purge_expired(), 1usize);
    let race_store: InMemoryIdempotencyStore = InMemoryIdempotencyStore::new(16, 1024 * 1024);
    let race_key: &str = "POST|/race|k1";
    let race_idx: usize = idempotency_shard_index(race_key);
    let future_ms: u64 = idempotency_now_ms().saturating_add(60_000);
    {
        let mut guard: RwLockWriteGuard<'_, HashMapXxHash3_64<String, IdempotencySlot>> =
            race_store.inner.shards[race_idx].map.write().unwrap();
        guard.insert(
            race_key.to_owned(),
            IdempotencySlot {
                fingerprint: 100,
                state: IdempotencySlotState::InFlight,
                expires_at_ms: future_ms,
                footprint_bytes: race_key.len() + ENTRY_OVERHEAD_BYTES,
            },
        );
    }
    assert!(matches!(
        race_store.acquire_sync(race_key, 999, 5_000),
        IdempotencyLookup::FingerprintMismatch
    ));
    assert!(matches!(
        race_store.acquire_sync(race_key, 100, 5_000),
        IdempotencyLookup::InFlight
    ));
    {
        let mut guard: RwLockWriteGuard<'_, HashMapXxHash3_64<String, IdempotencySlot>> =
            race_store.inner.shards[race_idx].map.write().unwrap();
        guard.get_mut(race_key).unwrap().state =
            IdempotencySlotState::Completed(Arc::clone(&small_resp));
    }
    assert!(matches!(
        race_store.acquire_sync(race_key, 100, 5_000),
        IdempotencyLookup::Replayed(_)
    ));
    let k_s0_a: String = find_key_for_shard("POST|/evict|a", 0, 0);
    let k_s0_b: String = find_key_for_shard("POST|/evict|b", 0, 1);
    let k_other: String = find_key_not_in_shard("POST|/evict|other", 0);
    let cap_entries_store: InMemoryIdempotencyStore = InMemoryIdempotencyStore::new(1, 1024 * 1024);
    assert!(matches!(
        cap_entries_store.acquire_sync(&k_s0_a, 1, 5_000),
        IdempotencyLookup::Acquired
    ));
    assert!(matches!(
        cap_entries_store.acquire_sync(&k_s0_b, 2, 5_000),
        IdempotencyLookup::Acquired
    ));
    assert_eq!(cap_entries_store.len(), 1usize);
    assert!(matches!(
        cap_entries_store.acquire_sync(&k_other, 3, 5_000),
        IdempotencyLookup::Acquired
    ));
    let k_s0_c: String = find_key_for_shard("POST|/evict|c", 0, 10);
    let k_other2: String =
        find_key_not_in_shard("POST|/evict|other2", idempotency_shard_index(&k_s0_c));
    let cap_bytes_store: InMemoryIdempotencyStore = InMemoryIdempotencyStore::new(10, 200);
    assert!(matches!(
        cap_bytes_store.acquire_sync(&k_s0_a, 1, 5_000),
        IdempotencyLookup::Acquired
    ));
    assert!(matches!(
        cap_bytes_store.acquire_sync(&k_s0_b, 2, 5_000),
        IdempotencyLookup::Acquired
    ));
    let oversized_resp: Arc<StoredIdempotentResponse> = Arc::new(
        StoredIdempotentResponse::from_parts(HttpStatus::Ok.code(), Vec::new(), vec![b'z'; 512]),
    );
    cap_bytes_store.complete_sync(k_s0_b.clone(), 2, oversized_resp, 60_000);
    assert_eq!(cap_bytes_store.len(), 0usize);
    let med_resp: Arc<StoredIdempotentResponse> = Arc::new(StoredIdempotentResponse::from_parts(
        HttpStatus::Ok.code(),
        Vec::new(),
        vec![b'm'; 140],
    ));
    let med_fp: usize = estimate_response_bytes(&k_s0_a, &med_resp);
    let inflight_b_fp: usize = k_s0_b.len() + ENTRY_OVERHEAD_BYTES;
    let proj_store: InMemoryIdempotencyStore =
        InMemoryIdempotencyStore::new(10, med_fp + inflight_b_fp + 20);
    assert!(matches!(
        proj_store.acquire_sync(&k_s0_a, 1, 5_000),
        IdempotencyLookup::Acquired
    ));
    proj_store.complete_sync(k_s0_a.clone(), 1, Arc::clone(&med_resp), 60_000);
    assert!(matches!(
        proj_store.acquire_sync(&k_s0_b, 2, 5_000),
        IdempotencyLookup::Acquired
    ));
    assert_eq!(proj_store.len(), 2usize);
    proj_store.complete_sync(k_s0_b.clone(), 2, Arc::clone(&med_resp), 60_000);
    assert_eq!(proj_store.len(), 1usize);
    let complete_evict_store: InMemoryIdempotencyStore =
        InMemoryIdempotencyStore::new(1, 1024 * 1024);
    complete_evict_store.complete_sync(k_s0_a.clone(), 1, Arc::clone(&small_resp), 60_000);
    complete_evict_store.complete_sync(k_s0_c.clone(), 2, Arc::clone(&small_resp), 60_000);
    assert_eq!(complete_evict_store.len(), 1usize);
    complete_evict_store.complete_sync(k_other2.clone(), 3, Arc::clone(&small_resp), 60_000);
    let poison_store: InMemoryIdempotencyStore = InMemoryIdempotencyStore::new(16, 1024 * 1024);
    let poison_key: &str = "POST|/poison|k1";
    let poison_idx: usize = idempotency_shard_index(poison_key);
    assert!(matches!(
        poison_store.acquire_sync("POST|/poison|other", 1, 5_000),
        IdempotencyLookup::Acquired
    ));
    poison_store.complete_sync(poison_key.to_owned(), 7, Arc::clone(&small_resp), 60_000);
    let poison_clone: InMemoryIdempotencyStore = poison_store.clone();
    let handle: thread::JoinHandle<()> = thread::spawn(move || {
        let _guard: RwLockWriteGuard<'_, HashMapXxHash3_64<String, IdempotencySlot>> =
            poison_clone.inner.shards[poison_idx].map.write().unwrap();
        panic!("intentional rwlock poison");
    });
    assert!(handle.join().is_err());
    assert!(matches!(
        poison_store.acquire_sync(poison_key, 7, 5_000),
        IdempotencyLookup::Acquired
    ));
    poison_store.complete_sync(poison_key.to_owned(), 7, Arc::clone(&small_resp), 60_000);
    poison_store.release_sync(poison_key);
    let _: usize = poison_store.purge_expired();

    let evict_comp_store: InMemoryIdempotencyStore = InMemoryIdempotencyStore::new(1, 1024 * 1024);
    evict_comp_store.complete_sync(k_s0_a.clone(), 1, Arc::clone(&small_resp), 60_000);
    assert!(matches!(
        evict_comp_store.acquire_sync(&k_s0_a, 1, 5_000),
        IdempotencyLookup::Replayed(_)
    ));
    assert!(matches!(
        evict_comp_store.acquire_sync(&k_s0_b, 2, 5_000),
        IdempotencyLookup::Acquired
    ));
    assert_eq!(evict_comp_store.len(), 1usize);

    let evict_inflight_comp: InMemoryIdempotencyStore =
        InMemoryIdempotencyStore::new(1, 1024 * 1024);
    assert!(matches!(
        evict_inflight_comp.acquire_sync(&k_s0_a, 1, 5_000),
        IdempotencyLookup::Acquired
    ));
    evict_inflight_comp.complete_sync(k_s0_b.clone(), 2, Arc::clone(&small_resp), 60_000);
    assert_eq!(evict_inflight_comp.len(), 1usize);

    let re_complete_big_resp: Arc<StoredIdempotentResponse> = Arc::new(
        StoredIdempotentResponse::from_parts(HttpStatus::Ok.code(), Vec::new(), vec![b'q'; 200]),
    );
    let small_fp: usize = estimate_response_bytes(&k_s0_a, &small_resp);
    let big_fp: usize = estimate_response_bytes(&k_s0_a, &re_complete_big_resp);
    let re_complete_store: InMemoryIdempotencyStore =
        InMemoryIdempotencyStore::new(10, small_fp + big_fp - 10);
    re_complete_store.complete_sync(k_s0_a.clone(), 1, Arc::clone(&small_resp), 60_000);
    re_complete_store.complete_sync(k_s0_b.clone(), 2, Arc::clone(&small_resp), 60_000);
    re_complete_store.complete_sync(k_s0_a.clone(), 1, Arc::clone(&re_complete_big_resp), 60_000);
    assert_eq!(re_complete_store.len(), 1usize);

    let purge_comp_store: InMemoryIdempotencyStore = InMemoryIdempotencyStore::new(8, 1024 * 1024);
    purge_comp_store.complete_sync(k_s0_a.clone(), 1, Arc::clone(&small_resp), 0);
    assert!(matches!(
        purge_comp_store.acquire_sync(&k_s0_b, 2, 0),
        IdempotencyLookup::Acquired
    ));
    thread::sleep(Duration::from_millis(2));
    assert_eq!(purge_comp_store.purge_expired(), 2usize);

    let evict_hit_store: InMemoryIdempotencyStore = InMemoryIdempotencyStore::new(1, 1024 * 1024);
    assert!(matches!(
        evict_hit_store.acquire_sync(&k_s0_a, 1, 5_000),
        IdempotencyLookup::Acquired
    ));
    assert!(matches!(
        evict_hit_store.acquire_sync(&k_s0_a, 1, 5_000),
        IdempotencyLookup::InFlight
    ));
    assert!(matches!(
        evict_hit_store.acquire_sync(&k_s0_a, 99, 5_000),
        IdempotencyLookup::FingerprintMismatch
    ));
    let shared_read_inflight: InMemoryIdempotencyStore =
        InMemoryIdempotencyStore::new(8, 1024 * 1024);
    shared_read_inflight.complete_sync(k_s0_a.clone(), 1, Arc::clone(&small_resp), 60_000);
    assert!(matches!(
        shared_read_inflight.acquire_sync(&k_s0_b, 2, 5_000),
        IdempotencyLookup::Acquired
    ));
    assert!(matches!(
        shared_read_inflight.acquire_sync(&k_s0_b, 2, 5_000),
        IdempotencyLookup::InFlight
    ));
}

#[test]
fn test_idempotency_plugin_helpers_and_local_methods() {
    let local: InMemoryIdempotencyStore = InMemoryIdempotencyStore::new(32, 1024 * 1024);
    let store: Arc<dyn IdempotencyStore> = Arc::new(local.clone());
    let cfg_no_unknown: IdempotencyConfig = IdempotencyConfig::default();
    let standalone: IdempotencyPlugin =
        IdempotencyPlugin::new_instance(cfg_no_unknown.clone(), Arc::clone(&store));
    assert_eq!(standalone.get_config(), &cfg_no_unknown);
    assert_eq!(standalone.get_store().purge_expired(), 0usize);
    assert!(!standalone.is_guarded_method(&Method::Get));
    assert!(standalone.is_guarded_method(&Method::Post));
    assert!(!standalone.is_guarded_method(&Method::Unknown("CUSTOM".to_owned())));
    assert!(!standalone.requires_key("/orders"));
    let mut cfg_unknown: IdempotencyConfig = IdempotencyConfig::default()
        .with_methods(vec![Method::Post, Method::Unknown("CUSTOM".to_owned())])
        .with_require_key_prefixes(["", "/orders"])
        .with_cache_server_errors(false);
    cfg_unknown.set_max_body_bytes(4);
    let plugin_local: IdempotencyPlugin = IdempotencyPlugin::new_instance_with_local(
        cfg_unknown,
        Arc::clone(&store),
        Some(local.clone()),
    );
    assert!(plugin_local.is_guarded_method(&Method::Unknown("CUSTOM".to_owned())));
    assert!(!plugin_local.is_guarded_method(&Method::Unknown("OTHER".to_owned())));
    assert!(plugin_local.requires_key("/orders/1"));
    assert!(!plugin_local.requires_key("/users"));
    let mut ctx: Context = Context::default();
    assert!(IdempotencyPlugin::take_guard(&mut ctx).is_none());
    assert!(IdempotencyPlugin::take_pending_reject(&mut ctx).is_none());
    let mk_guard: fn(&str, Arc<dyn IdempotencyStore>) -> IdempotencyInFlightGuard =
        |k: &str, s: Arc<dyn IdempotencyStore>| IdempotencyInFlightGuard {
            inner: Arc::new(IdempotencyInFlightGuardInner {
                settled: AtomicBool::new(true),
                storage_key: k.to_owned(),
                fingerprint: 1,
                store: s,
            }),
        };
    IdempotencyPlugin::put_guard(&mut ctx, mk_guard("k1", Arc::clone(&store)));
    IdempotencyPlugin::put_guard(&mut ctx, mk_guard("k2", Arc::clone(&store)));
    let held: Option<ArcAnySendSync> = ctx
        .get_attributes()
        .get(ATTR_IDEMPOTENCY_GUARD_MAP_KEY)
        .cloned();
    assert!(held.is_some());
    IdempotencyPlugin::put_guard(&mut ctx, mk_guard("k3", Arc::clone(&store)));
    drop(held);
    ctx.get_mut_attributes()
        .insert(ATTR_IDEMPOTENCY_GUARD_MAP_KEY.to_owned(), Arc::new(42u32));
    IdempotencyPlugin::put_guard(&mut ctx, mk_guard("k4", Arc::clone(&store)));
    let taken: IdempotencyInFlightGuard = IdempotencyPlugin::take_guard(&mut ctx).unwrap();
    assert_eq!(taken.storage_key(), "k4");
    let long_path: String = format!("/{}", "a".repeat(250));
    let long_acq: Result<(String, u64), IdempotencyPendingReject> =
        plugin_local.acquire_local_sync(&local, &Method::Post, &long_path, "long-k1", b"body1");
    let (long_key, long_fp): (String, u64) = match long_acq {
        Ok(pair) => pair,
        Err(_) => panic!("expected Ok on long key acquire"),
    };
    assert!(matches!(
        plugin_local.acquire_local_sync(&local, &Method::Post, &long_path, "long-k1", b"body1"),
        Err(IdempotencyPendingReject::InFlight)
    ));
    assert!(matches!(
        plugin_local.acquire_local_sync(&local, &Method::Post, &long_path, "long-k1", b"body2"),
        Err(IdempotencyPendingReject::FingerprintMismatch)
    ));
    let guard_long: IdempotencyInFlightGuard = IdempotencyInFlightGuard {
        inner: Arc::new(IdempotencyInFlightGuardInner {
            settled: AtomicBool::new(false),
            storage_key: long_key,
            fingerprint: long_fp,
            store: Arc::clone(&store),
        }),
    };
    let guard_long_clone: IdempotencyInFlightGuard = guard_long.clone();
    let mut ok_ctx: Context = Context::default();
    ok_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body(b"ok");
    plugin_local.settle_local_sync(&local, guard_long, &ok_ctx);
    drop(guard_long_clone);
    assert!(matches!(
        plugin_local.acquire_local_sync(&local, &Method::Post, &long_path, "long-k1", b"body1"),
        Err(IdempotencyPendingReject::Replayed(_))
    ));
    let settled_guard: IdempotencyInFlightGuard = mk_guard("already-settled", Arc::clone(&store));
    plugin_local.settle_local_sync(&local, settled_guard, &ok_ctx);
    let (k_500, fp_500): (String, u64) =
        match plugin_local.acquire_local_sync(&local, &Method::Post, "/p", "k-500", b"b") {
            Ok(pair) => pair,
            Err(_) => panic!("expected Ok"),
        };
    let guard_500: IdempotencyInFlightGuard = IdempotencyInFlightGuard {
        inner: Arc::new(IdempotencyInFlightGuardInner {
            settled: AtomicBool::new(false),
            storage_key: k_500,
            fingerprint: fp_500,
            store: Arc::clone(&store),
        }),
    };
    let mut err_ctx: Context = Context::default();
    err_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::InternalServerError.code())
        .set_body(b"err");
    plugin_local.settle_local_sync(&local, guard_500, &err_ctx);
    assert!(
        plugin_local
            .acquire_local_sync(&local, &Method::Post, "/p", "k-500", b"b")
            .is_ok()
    );
    let (k_big, fp_big): (String, u64) =
        match plugin_local.acquire_local_sync(&local, &Method::Post, "/p", "k-big", b"b") {
            Ok(pair) => pair,
            Err(_) => panic!("expected Ok"),
        };
    let guard_big: IdempotencyInFlightGuard = IdempotencyInFlightGuard {
        inner: Arc::new(IdempotencyInFlightGuardInner {
            settled: AtomicBool::new(false),
            storage_key: k_big,
            fingerprint: fp_big,
            store: Arc::clone(&store),
        }),
    };
    let mut big_ctx: Context = Context::default();
    big_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body(b"123456789");
    plugin_local.settle_local_sync(&local, guard_big, &big_ctx);
    let cfg_cache_5xx: IdempotencyConfig =
        IdempotencyConfig::default().with_cache_server_errors(true);
    let plugin_5xx: IdempotencyPlugin = IdempotencyPlugin::new_instance_with_local(
        cfg_cache_5xx,
        Arc::clone(&store),
        Some(local.clone()),
    );
    let (k_5xx_ok, fp_5xx_ok): (String, u64) =
        match plugin_5xx.acquire_local_sync(&local, &Method::Post, "/p", "k-5xx-cache", b"b") {
            Ok(pair) => pair,
            Err(_) => panic!("expected Ok"),
        };
    let guard_5xx: IdempotencyInFlightGuard = IdempotencyInFlightGuard {
        inner: Arc::new(IdempotencyInFlightGuardInner {
            settled: AtomicBool::new(false),
            storage_key: k_5xx_ok,
            fingerprint: fp_5xx_ok,
            store: Arc::clone(&store),
        }),
    };
    plugin_5xx.settle_local_sync(&local, guard_5xx, &err_ctx);
    assert!(matches!(
        plugin_5xx.acquire_local_sync(&local, &Method::Post, "/p", "k-5xx-cache", b"b"),
        Err(IdempotencyPendingReject::Replayed(_))
    ));
}

#[tokio::test]
async fn test_idempotency_end_to_end_hyperlane_server() -> Result<(), String> {
    CHARGE_COUNT.store(0, Ordering::Release);
    let (mut uninit_stream, _uninit_client): (Stream, TcpStream) = make_stream_pair().await;
    let mut uninit_ctx: Context = make_post_ctx("/orders", Some("k0"), b"x");
    assert_eq!(
        IdempotencyRequestHook::new(&mut uninit_stream, &mut uninit_ctx)
            .await
            .handle(&mut uninit_stream, &mut uninit_ctx)
            .await,
        Status::Continue
    );
    assert_eq!(
        IdempotencyResponseHook::new(&mut uninit_stream, &mut uninit_ctx)
            .await
            .handle(&mut uninit_stream, &mut uninit_ctx)
            .await,
        Status::Continue
    );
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
    let (mut stream, _client): (Stream, TcpStream) = make_stream_pair().await;
    let mut get_ctx: Context = Context::default();
    get_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/orders".to_owned());
    assert_eq!(
        IdempotencyRequestHook::try_handle_sync(&mut stream, &mut get_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut get_ctx)
            .await
            .handle(&mut stream, &mut get_ctx)
            .await,
        Status::Continue
    );
    assert_eq!(
        IdempotencyResponseHook::try_handle_sync(&mut stream, &mut get_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        IdempotencyResponseHook::new(&mut stream, &mut get_ctx)
            .await
            .handle(&mut stream, &mut get_ctx)
            .await,
        Status::Continue
    );
    let mut no_key_ctx: Context = make_post_ctx("/orders", None, b"ok");
    assert_eq!(
        IdempotencyRequestHook::try_handle_sync(&mut stream, &mut no_key_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut no_key_ctx)
            .await
            .handle(&mut stream, &mut no_key_ctx)
            .await,
        Status::Continue
    );
    assert_eq!(
        IdempotencyResponseHook::try_handle_sync(&mut stream, &mut no_key_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        IdempotencyResponseHook::new(&mut stream, &mut no_key_ctx)
            .await
            .handle(&mut stream, &mut no_key_ctx)
            .await,
        Status::Continue
    );
    no_key_ctx
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1u8));
    assert_eq!(
        IdempotencyResponseHook::try_handle_sync(&mut stream, &mut no_key_ctx),
        Some(Status::Continue)
    );
    let mut bad_key_sync_ctx: Context = make_post_ctx("/orders", Some("   "), b"ok");
    assert_eq!(
        IdempotencyRequestHook::try_handle_sync(&mut stream, &mut bad_key_sync_ctx),
        None
    );
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut bad_key_sync_ctx)
            .await
            .handle(&mut stream, &mut bad_key_sync_ctx)
            .await,
        Status::Reject
    );
    let mut req_missing_ctx: Context = make_post_ctx("/orders/required", None, b"ok");
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut req_missing_ctx)
            .await
            .handle(&mut stream, &mut req_missing_ctx)
            .await,
        Status::Reject
    );
    let mut bad_key_direct_ctx: Context = make_post_ctx("/orders", Some("bad\x01k"), b"ok");
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut bad_key_direct_ctx)
            .await
            .handle(&mut stream, &mut bad_key_direct_ctx)
            .await,
        Status::Reject
    );
    let mut direct_ctx: Context = make_post_ctx("/orders", Some("direct-local-1"), b"p1");
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut direct_ctx)
            .await
            .handle(&mut stream, &mut direct_ctx)
            .await,
        Status::Continue
    );
    let mut direct_conflict_ctx: Context = make_post_ctx("/orders", Some("direct-local-1"), b"p1");
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut direct_conflict_ctx)
            .await
            .handle(&mut stream, &mut direct_conflict_ctx)
            .await,
        Status::Reject
    );
    direct_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body(b"done");
    assert_eq!(
        IdempotencyResponseHook::new(&mut stream, &mut direct_ctx)
            .await
            .handle(&mut stream, &mut direct_ctx)
            .await,
        Status::Continue
    );
    let mut direct_replay_ctx: Context = make_post_ctx("/orders", Some("direct-local-1"), b"p1");
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut direct_replay_ctx)
            .await
            .handle(&mut stream, &mut direct_replay_ctx)
            .await,
        Status::Reject
    );
    run_subprocess_test("tests::idempotency::r#fn::subprocess_custom_store_default");
    run_subprocess_test("tests::idempotency::r#fn::subprocess_custom_store_cache_5xx");
    Ok(())
}

#[tokio::test]
async fn subprocess_custom_store_default() {
    if env::var("IDEMPOTENCY_SUBPROCESS").ok().as_deref() != Some("1") {
        return;
    }
    let mut cfg: IdempotencyConfig = IdempotencyConfig::default().with_ttl_ms(60_000);
    cfg.set_max_body_bytes(8);
    let store: Arc<dyn IdempotencyStore> = Arc::new(MinimalCustomStore::default());
    let _: &IdempotencyPlugin = IdempotencyPlugin::init_with_store(cfg, Arc::clone(&store));
    let (mut stream, _client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx1: Context = make_post_ctx("/custom", Some("ck1"), b"payload1");
    assert_eq!(
        IdempotencyRequestHook::try_handle_sync(&mut stream, &mut ctx1),
        None
    );
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut ctx1)
            .await
            .handle(&mut stream, &mut ctx1)
            .await,
        Status::Continue
    );
    let mut ctx_inflight: Context = make_post_ctx("/custom", Some("ck1"), b"payload1");
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut ctx_inflight)
            .await
            .handle(&mut stream, &mut ctx_inflight)
            .await,
        Status::Reject
    );
    let mut ctx_mismatch: Context = make_post_ctx("/custom", Some("ck1"), b"payload2");
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut ctx_mismatch)
            .await
            .handle(&mut stream, &mut ctx_mismatch)
            .await,
        Status::Reject
    );
    let mut no_guard_ctx: Context = make_post_ctx("/custom", None, b"x");
    no_guard_ctx
        .get_mut_attributes()
        .insert("k".to_owned(), Arc::new(1u8));
    assert_eq!(
        IdempotencyResponseHook::try_handle_sync(&mut stream, &mut no_guard_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        IdempotencyResponseHook::try_handle_sync(&mut stream, &mut ctx1),
        None
    );
    ctx1.get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body(b"ok");
    assert_eq!(
        IdempotencyResponseHook::new(&mut stream, &mut ctx1)
            .await
            .handle(&mut stream, &mut ctx1)
            .await,
        Status::Continue
    );
    let mut ctx_replay: Context = make_post_ctx("/custom", Some("ck1"), b"payload1");
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut ctx_replay)
            .await
            .handle(&mut stream, &mut ctx_replay)
            .await,
        Status::Reject
    );
    let mut ctx_cloned: Context = make_post_ctx("/custom", Some("ck2"), b"p2");
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut ctx_cloned)
            .await
            .handle(&mut stream, &mut ctx_cloned)
            .await,
        Status::Continue
    );
    let cloned_guard: IdempotencyInFlightGuard = ctx_cloned
        .get_attributes()
        .get(ATTR_IDEMPOTENCY_GUARD_MAP_KEY)
        .and_then(|a: &ArcAnySendSync| a.downcast_ref::<IdempotencyInFlightGuard>())
        .cloned()
        .unwrap();
    ctx_cloned
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body(b"ok2");
    assert_eq!(
        IdempotencyResponseHook::new(&mut stream, &mut ctx_cloned)
            .await
            .handle(&mut stream, &mut ctx_cloned)
            .await,
        Status::Continue
    );
    drop(cloned_guard);
    let mut ctx_settled: Context = make_post_ctx("/custom", None, b"p");
    let pre_settled: IdempotencyInFlightGuard = IdempotencyInFlightGuard {
        inner: Arc::new(IdempotencyInFlightGuardInner {
            settled: AtomicBool::new(true),
            storage_key: "POST|/custom|settled".to_owned(),
            fingerprint: 1,
            store: Arc::clone(&store),
        }),
    };
    IdempotencyPlugin::put_guard(&mut ctx_settled, pre_settled);
    assert_eq!(
        IdempotencyResponseHook::new(&mut stream, &mut ctx_settled)
            .await
            .handle(&mut stream, &mut ctx_settled)
            .await,
        Status::Continue
    );
    let mut ctx_500: Context = make_post_ctx("/custom", Some("ck-500"), b"p500");
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut ctx_500)
            .await
            .handle(&mut stream, &mut ctx_500)
            .await,
        Status::Continue
    );
    ctx_500
        .get_mut_response()
        .set_status_code(HttpStatus::InternalServerError.code())
        .set_body(b"err");
    assert_eq!(
        IdempotencyResponseHook::new(&mut stream, &mut ctx_500)
            .await
            .handle(&mut stream, &mut ctx_500)
            .await,
        Status::Continue
    );
    let mut ctx_big: Context = make_post_ctx("/custom", Some("ck-big"), b"pbig");
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut ctx_big)
            .await
            .handle(&mut stream, &mut ctx_big)
            .await,
        Status::Continue
    );
    ctx_big
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body(b"0123456789");
    assert_eq!(
        IdempotencyResponseHook::new(&mut stream, &mut ctx_big)
            .await
            .handle(&mut stream, &mut ctx_big)
            .await,
        Status::Continue
    );
}

#[tokio::test]
async fn subprocess_custom_store_cache_5xx() {
    if env::var("IDEMPOTENCY_SUBPROCESS").ok().as_deref() != Some("1") {
        return;
    }
    let cfg: IdempotencyConfig = IdempotencyConfig::default()
        .with_ttl_ms(60_000)
        .with_cache_server_errors(true);
    let store: Arc<dyn IdempotencyStore> = Arc::new(MinimalCustomStore::default());
    let _: &IdempotencyPlugin = IdempotencyPlugin::init_with_store(cfg, store);
    let (mut stream, _client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_500: Context = make_post_ctx("/custom", Some("ck-5xx"), b"p500");
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut ctx_500)
            .await
            .handle(&mut stream, &mut ctx_500)
            .await,
        Status::Continue
    );
    ctx_500
        .get_mut_response()
        .set_status_code(HttpStatus::InternalServerError.code())
        .set_body(b"err");
    assert_eq!(
        IdempotencyResponseHook::new(&mut stream, &mut ctx_500)
            .await
            .handle(&mut stream, &mut ctx_500)
            .await,
        Status::Continue
    );
    let mut ctx_replay: Context = make_post_ctx("/custom", Some("ck-5xx"), b"p500");
    assert_eq!(
        IdempotencyRequestHook::new(&mut stream, &mut ctx_replay)
            .await
            .handle(&mut stream, &mut ctx_replay)
            .await,
        Status::Reject
    );
}

#[test]
fn bench_idempotency_fingerprint_and_replay_lookup() {
    let store: InMemoryIdempotencyStore = InMemoryIdempotencyStore::new(4096, 16 * 1024 * 1024);
    let body: &[u8] = b"{\"order_id\":\"ord_123456\",\"amount\":4999,\"currency\":\"USD\"}";
    let fp: u64 =
        IdempotencyPlugin::compute_request_fingerprint(&Method::Post, "/v1/charges", body);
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
        let computed: u64 = IdempotencyPlugin::compute_request_fingerprint(
            &Method::Post,
            black_box("/v1/charges"),
            black_box(body),
        );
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

#[test]
fn test_idempotency_wave16_small_large_maps_and_prefilter_branches() {
    let mut hdrs_large: RequestHeaders = RequestHeaders::default();
    assert_eq!(find_header_back_ref(&hdrs_large, "idempotency-key"), None);
    let mut hdrs_small_same_len: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> = hdrs_small_same_len.insert(
        "x-other-15-byte".to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    assert_eq!(
        find_header_back_ref(&hdrs_small_same_len, "idempotency-key"),
        None
    );
    for idx in 0..20usize {
        let _: Option<VecDeque<String>> =
            hdrs_large.insert(format!("x-h-{idx}"), VecDeque::from(["1".to_owned()]));
    }
    assert_eq!(find_header_back_ref(&hdrs_large, "idempotency-key"), None);
    let _: Option<VecDeque<String>> = hdrs_large.insert(
        "idempotency-key".to_owned(),
        VecDeque::from(["k-large".to_owned()]),
    );
    assert_eq!(
        find_header_back_ref(&hdrs_large, "idempotency-key"),
        Some("k-large")
    );

    let mut attrs_large: HashMap<String, ArcAnySendSync> = HashMap::new();
    assert!(find_attr_slot_mut(&mut attrs_large, "missing").is_none());
    assert!(!contains_attr_key(&attrs_large, "missing"));
    for idx in 0..20usize {
        let _: Option<ArcAnySendSync> = attrs_large.insert(format!("k{idx}"), Arc::new(idx));
    }
    assert!(find_attr_slot_mut(&mut attrs_large, "missing").is_none());
    assert!(find_attr_slot_mut(&mut attrs_large, "k4").is_some());
    assert!(!contains_attr_key(&attrs_large, "missing"));
    assert!(contains_attr_key(&attrs_large, "k4"));

    let store: Arc<dyn IdempotencyStore> = Arc::new(InMemoryIdempotencyStore::new(16, 1024));
    let root_plugin: IdempotencyPlugin = IdempotencyPlugin::new_instance_with_local(
        IdempotencyConfig::default().with_require_key_prefixes(["/"]),
        Arc::clone(&store),
        None,
    );
    assert!(root_plugin.requires_key("/anything"));

    let scoped_plugin: IdempotencyPlugin = IdempotencyPlugin::new_instance_with_local(
        IdempotencyConfig::default().with_require_key_prefixes(["/orders"]),
        Arc::clone(&store),
        None,
    );
    assert!(!scoped_plugin.requires_key("/"));
    assert!(!scoped_plugin.requires_key("/zzzzzzz"));
    assert!(!scoped_plugin.requires_key("/other/x"));
    assert!(scoped_plugin.requires_key("/orders/1"));

    let mut ctx_guard: Context = Context::default();
    assert!(IdempotencyPlugin::take_guard(&mut ctx_guard).is_none());
    ctx_guard.set_attribute("other", "1".to_owned());
    assert!(IdempotencyPlugin::take_guard(&mut ctx_guard).is_none());
    let g1: IdempotencyInFlightGuard = IdempotencyInFlightGuard {
        inner: Arc::new(IdempotencyInFlightGuardInner {
            settled: AtomicBool::new(true),
            storage_key: "k1".to_owned(),
            fingerprint: 1,
            store: Arc::clone(&store),
        }),
    };
    IdempotencyPlugin::put_guard(&mut ctx_guard, g1);
    assert!(IdempotencyPlugin::take_guard(&mut ctx_guard).is_some());
    assert!(IdempotencyPlugin::take_guard(&mut ctx_guard).is_none());

    let mut ctx_pending: Context = Context::default();
    assert!(IdempotencyPlugin::take_pending_reject(&mut ctx_pending).is_none());
    ctx_pending.set_attribute("other", "1".to_owned());
    assert!(IdempotencyPlugin::take_pending_reject(&mut ctx_pending).is_none());
    IdempotencyPlugin::put_pending_reject(&mut ctx_pending, IdempotencyPendingReject::BadKey);
    IdempotencyPlugin::put_pending_reject(&mut ctx_pending, IdempotencyPendingReject::InFlight);
    let shared_pending: ArcAnySendSync = Arc::clone(
        ctx_pending
            .get_attributes()
            .get(ATTR_IDEMPOTENCY_PENDING_REJECT_MAP_KEY)
            .unwrap(),
    );
    IdempotencyPlugin::put_pending_reject(
        &mut ctx_pending,
        IdempotencyPendingReject::FingerprintMismatch,
    );
    drop(shared_pending);
    let _: Option<ArcAnySendSync> = ctx_pending.get_mut_attributes().insert(
        ATTR_IDEMPOTENCY_PENDING_REJECT_MAP_KEY.to_owned(),
        Arc::new(1u8),
    );
    IdempotencyPlugin::put_pending_reject(
        &mut ctx_pending,
        IdempotencyPendingReject::FingerprintMismatch,
    );
    assert!(matches!(
        IdempotencyPlugin::take_pending_reject(&mut ctx_pending),
        Some(IdempotencyPendingReject::FingerprintMismatch)
    ));
    assert!(IdempotencyPlugin::take_pending_reject(&mut ctx_pending).is_none());

    let mut dec_buf: [MaybeUninit<u8>; DEC_STACK_BUF_LEN] =
        [MaybeUninit::uninit(); DEC_STACK_BUF_LEN];
    let big_val: usize = FAST_DIV100_MAX.saturating_add(12_345);
    assert_eq!(
        format_usize_stack(big_val, &mut dec_buf),
        big_val.to_string().as_bytes()
    );

    assert!(!is_wire_safe_value_bytes(b"0123456789abcdef\x01xyz", false));
    assert!(!is_wire_safe_value_bytes(b"0123456789abcdef\x01xyz", true));
    assert!(!is_wire_safe_value_bytes(b"0123456789abcdef\txyz", false));
    assert!(is_wire_safe_value_bytes(b"0123456789abcdef\txyz", true));
    assert!(is_wire_safe_value_bytes(
        b"0123456789abcdef0123456789abcdef",
        false
    ));
    assert!(is_wire_safe_value_bytes(
        b"0123456789abcdef0123456789abcdef",
        true
    ));
    assert!(!path_matches_prefix("/api/v2", "/api/v1"));

    let custom_len_headers: Vec<(String, String)> = vec![
        ("x-ten-byte".to_owned(), "v10".to_owned()),
        ("x-twelve-chr".to_owned(), "v12".to_owned()),
        ("x-fourteen-chr".to_owned(), "v14".to_owned()),
        ("x-sixteen-chars1".to_owned(), "v16".to_owned()),
        ("x-seventeen-char1".to_owned(), "v17".to_owned()),
        ("x-nineteen-chars-19".to_owned(), "v19".to_owned()),
    ];
    let wire_fast: Vec<u8> = build_replayed_wire(200, &custom_len_headers, b"ok");
    assert!(
        from_utf8(&wire_fast)
            .unwrap()
            .contains("x-nineteen-chars-19:v19\r\n")
    );
    let mut fallback_headers: Vec<(String, String)> = custom_len_headers.clone();
    fallback_headers.push((CONTENT_LENGTH.to_owned(), "2".to_owned()));
    let wire_fallback: Vec<u8> = build_replayed_wire(200, &fallback_headers, b"ok");
    assert!(
        from_utf8(&wire_fallback)
            .unwrap()
            .contains("x-nineteen-chars-19")
    );
    let mut cap_resp: Response = Response::default();
    cap_resp
        .set_status_code(200)
        .set_header("x-nineteen-chars-19", "v19")
        .set_body(b"ok");
    let captured: StoredIdempotentResponse = StoredIdempotentResponse::capture(&cap_resp);
    assert_eq!(captured.get_headers().len(), 1);

    IdempotencyPlugin::put_pending_reject(&mut ctx_pending, IdempotencyPendingReject::BadKey);
    let shared_take: ArcAnySendSync = Arc::clone(
        ctx_pending
            .get_attributes()
            .get(ATTR_IDEMPOTENCY_PENDING_REJECT_MAP_KEY)
            .unwrap(),
    );
    assert!(matches!(
        IdempotencyPlugin::take_pending_reject(&mut ctx_pending),
        Some(IdempotencyPendingReject::BadKey)
    ));
    drop(shared_take);
    let _: Option<ArcAnySendSync> = ctx_pending.get_mut_attributes().insert(
        ATTR_IDEMPOTENCY_PENDING_REJECT_MAP_KEY.to_owned(),
        Arc::new(1u8),
    );
    assert!(IdempotencyPlugin::take_pending_reject(&mut ctx_pending).is_none());
}
