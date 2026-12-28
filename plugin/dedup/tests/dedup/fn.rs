use super::*;

async fn make_test_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

async fn read_wire_bytes(client: &mut TcpStream) -> Vec<u8> {
    let mut buf: Vec<u8> = vec![0u8; 4096];
    let n: usize = timeout(Duration::from_secs(2), client.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    buf.truncate(n);
    buf
}

fn build_get_context(path: &str, version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Get)
        .set_version(version)
        .set_path(path.to_owned());
    ctx
}

#[test]
fn test_dedup_config_status_display_and_key_derivation() {
    assert_eq!(DedupStatus::Leader.to_string(), DEDUP_STATUS_LEADER);
    assert_eq!(DedupStatus::Coalesced.to_string(), DEDUP_STATUS_COALESCED);
    assert_eq!(DedupStatus::Bypass.to_string(), DEDUP_STATUS_BYPASS);
    let cfg: DedupConfig = DedupConfig::default()
        .with_max_inflight_flights(0)
        .with_max_body_bytes(4096)
        .with_wait_timeout_ms(250)
        .with_include_query(true)
        .with_bypass_authenticated(true)
        .with_coalesce_error_statuses(false)
        .with_emit_status_header(true)
        .with_vary_headers(["Accept-Encoding", "  ", "X-Region"])
        .with_bypass_paths(["/health", "/metrics", "/livez", "/readyz", "/status"])
        .with_bypass_prefixes(["/admin/", "/internal", ""]);
    assert_eq!(cfg.get_max_inflight_flights(), 1);
    assert_eq!(cfg.get_max_body_bytes(), 4096);
    assert_eq!(cfg.get_wait_timeout_ms(), 250);
    assert!(cfg.get_include_query());
    assert!(cfg.get_bypass_authenticated());
    assert!(!cfg.get_coalesce_error_statuses());
    assert!(cfg.get_emit_status_header());
    let engine: DedupEngine = DedupEngine::new(cfg.clone());
    assert_eq!(engine.get_config(), &cfg);
    let mut req: Request = Request::default();
    req.set_method(Method::Get).set_path("/items".to_owned());
    req.get_mut_querys().insert(
        "b".to_owned(),
        VecDeque::from(["2".to_owned(), "3".to_owned()]),
    );
    req.get_mut_querys()
        .insert("a".to_owned(), VecDeque::from(["1".to_owned()]));
    req.get_mut_headers().insert(
        "accept-encoding".to_owned(),
        VecDeque::from(["br".to_owned(), "gzip".to_owned()]),
    );
    let key1: String = engine.derive_key(&req).unwrap();
    assert!(key1.contains("/items"));
    assert!(key1.contains("a=1&b=2,3"));
    assert!(key1.contains("accept-encoding=br,gzip"));
    let mut head_req: Request = Request::default();
    head_req
        .set_method(Method::Head)
        .set_path("/items".to_owned());
    let head_key: String = engine.derive_key(&head_req).unwrap();
    assert_ne!(head_key, key1);
    let mut post_req: Request = Request::default();
    post_req
        .set_method(Method::Post)
        .set_path("/items".to_owned());
    assert!(engine.derive_key(&post_req).is_none());
    let mut auth_req: Request = Request::default();
    auth_req
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    auth_req.get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from(["Bearer tok".to_owned()]),
    );
    assert!(engine.derive_key(&auth_req).is_none());
    let mut cookie_req: Request = Request::default();
    cookie_req
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    cookie_req
        .get_mut_headers()
        .insert(COOKIE.to_owned(), VecDeque::from(["sid=abc".to_owned()]));
    assert!(engine.derive_key(&cookie_req).is_none());
    let mut bypass_exact: Request = Request::default();
    bypass_exact
        .set_method(Method::Get)
        .set_path("/health".to_owned());
    assert!(engine.derive_key(&bypass_exact).is_none());
    let mut bypass_pref: Request = Request::default();
    bypass_pref
        .set_method(Method::Get)
        .set_path("/admin/users".to_owned());
    assert!(engine.derive_key(&bypass_pref).is_none());
    let mut bypass_pref_exact: Request = Request::default();
    bypass_pref_exact
        .set_method(Method::Get)
        .set_path("/admin".to_owned());
    assert!(engine.derive_key(&bypass_pref_exact).is_none());
    let mut non_matching_prefix: Request = Request::default();
    non_matching_prefix
        .set_method(Method::Get)
        .set_path("/administrator".to_owned());
    assert!(engine.derive_key(&non_matching_prefix).is_some());
    let small_engine: DedupEngine = DedupEngine::new(
        DedupConfig::default()
            .with_include_query(false)
            .with_bypass_authenticated(false)
            .with_bypass_paths(["/skip"]),
    );
    let mut auth_allowed: Request = Request::default();
    auth_allowed
        .set_method(Method::Get)
        .set_path("/open".to_owned());
    auth_allowed.get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from(["Bearer ok".to_owned()]),
    );
    auth_allowed
        .get_mut_querys()
        .insert("k".to_owned(), VecDeque::from(["v".to_owned()]));
    let open_key: String = small_engine.derive_key(&auth_allowed).unwrap();
    assert!(!open_key.contains("k=v"));
    let mut skip_req: Request = Request::default();
    skip_req
        .set_method(Method::Get)
        .set_path("/skip".to_owned());
    assert!(small_engine.derive_key(&skip_req).is_none());
    let root_bypass_engine: DedupEngine =
        DedupEngine::new(DedupConfig::default().with_bypass_prefixes(["/"]));
    assert!(root_bypass_engine.derive_key(&req).is_none());
}

#[tokio::test]
async fn test_dedup_thundering_herd_coalescing_and_prebuilt_wire() {
    let engine: Arc<DedupEngine> = Arc::new(DedupEngine::new(DedupConfig::default()));
    let (mut leader_stream, _leader_client): (Stream, TcpStream) = make_test_stream().await;
    let mut leader_ctx: Context = build_get_context("/catalog", HttpVersion::Http1_1);
    let leader_status: Status = engine
        .handle_request(&mut leader_stream, &mut leader_ctx)
        .await;
    assert_eq!(leader_status, Status::Continue);
    assert_eq!(engine.metrics().get_active_flights(), 1);
    assert_eq!(engine.metrics().get_leaders_total(), 1);
    let mut follower_handles: Vec<JoinHandle<(Status, Vec<u8>)>> = Vec::with_capacity(4);
    for idx in 0..4usize {
        let eng: Arc<DedupEngine> = Arc::clone(&engine);
        follower_handles.push(spawn(async move {
            let (mut f_stream, mut f_client): (Stream, TcpStream) = make_test_stream().await;
            let version: HttpVersion = if idx < 2 {
                HttpVersion::Http1_1
            } else if idx == 2 {
                HttpVersion::Http2
            } else {
                HttpVersion::Http3
            };
            let mut f_ctx: Context = build_get_context("/catalog", version);
            let status: Status = eng.handle_request(&mut f_stream, &mut f_ctx).await;
            let _: Result<(), ResponseError> = f_stream.try_flush().await;
            let wire: Vec<u8> = read_wire_bytes(&mut f_client).await;
            (status, wire)
        }));
    }
    sleep(Duration::from_millis(25)).await;
    leader_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_header(CONTENT_TYPE, "application/json")
        .set_header(HEADER_X_DEDUP_STATUS, "stale")
        .set_body(b"{\"items\":[1,2,3]}");
    assert_eq!(engine.handle_response(&mut leader_ctx), Status::Continue);
    assert_eq!(
        leader_ctx
            .get_response()
            .try_get_header_front(HEADER_X_DEDUP_STATUS)
            .as_deref(),
        Some(DEDUP_STATUS_LEADER)
    );
    for handle in follower_handles {
        let (st, wire): (Status, Vec<u8>) = handle.await.unwrap();
        assert_eq!(st, Status::Reject);
        let text: String = String::from_utf8_lossy(&wire).into_owned();
        assert!(text.contains("200 OK"), "wire: {text}");
        assert!(text.contains("COALESCED"), "wire: {text}");
        assert!(text.contains("{\"items\":[1,2,3]}"), "wire: {text}");
    }
    let snap: DedupMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_leaders_total(), 1);
    assert_eq!(snap.get_coalesced_total(), 4);
    assert_eq!(snap.get_active_flights(), 0);
}

#[tokio::test]
async fn test_dedup_head_request_timeout_abort_body_cap_and_bounds() {
    let engine: Arc<DedupEngine> = Arc::new(DedupEngine::new(
        DedupConfig::default()
            .with_max_inflight_flights(1)
            .with_max_body_bytes(8)
            .with_wait_timeout_ms(30),
    ));
    let (mut l_stream, _l_cl): (Stream, TcpStream) = make_test_stream().await;
    let mut l_ctx: Context = build_get_context("/slow", HttpVersion::Http1_1);
    assert_eq!(
        engine.handle_request(&mut l_stream, &mut l_ctx).await,
        Status::Continue
    );
    let (mut cap_stream, _cap_cl): (Stream, TcpStream) = make_test_stream().await;
    let mut cap_ctx: Context = build_get_context("/other-over-cap", HttpVersion::Http1_1);
    assert_eq!(
        engine.handle_request(&mut cap_stream, &mut cap_ctx).await,
        Status::Continue
    );
    assert_eq!(engine.handle_response(&mut cap_ctx), Status::Continue);
    assert_eq!(
        cap_ctx
            .get_response()
            .try_get_header_front(HEADER_X_DEDUP_STATUS)
            .as_deref(),
        Some(DEDUP_STATUS_BYPASS)
    );
    let (mut t_stream, _t_cl): (Stream, TcpStream) = make_test_stream().await;
    let mut t_ctx: Context = build_get_context("/slow", HttpVersion::Http1_1);
    assert_eq!(
        engine.handle_request(&mut t_stream, &mut t_ctx).await,
        Status::Continue
    );
    assert_eq!(engine.metrics().get_timed_out_total(), 1);
    drop(l_ctx);
    assert_eq!(engine.metrics().get_aborted_total(), 1);
    assert_eq!(engine.metrics().get_active_flights(), 0);
    let (mut big_l_stream, _big_l_cl): (Stream, TcpStream) = make_test_stream().await;
    let mut big_l_ctx: Context = build_get_context("/big", HttpVersion::Http1_1);
    assert_eq!(
        engine
            .handle_request(&mut big_l_stream, &mut big_l_ctx)
            .await,
        Status::Continue
    );
    let eng_abort: Arc<DedupEngine> = Arc::clone(&engine);
    let follower_abort: JoinHandle<Status> = spawn(async move {
        let (mut fs, _fc): (Stream, TcpStream) = make_test_stream().await;
        let mut fc_ctx: Context = build_get_context("/big", HttpVersion::Http1_1);
        eng_abort.handle_request(&mut fs, &mut fc_ctx).await
    });
    sleep(Duration::from_millis(10)).await;
    big_l_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body(b"0123456789_too_large");
    assert_eq!(engine.handle_response(&mut big_l_ctx), Status::Continue);
    assert_eq!(follower_abort.await.unwrap(), Status::Continue);
    let (mut err_l_stream, _err_l_cl): (Stream, TcpStream) = make_test_stream().await;
    let mut err_l_ctx: Context = build_get_context("/err", HttpVersion::Http1_1);
    assert_eq!(
        engine
            .handle_request(&mut err_l_stream, &mut err_l_ctx)
            .await,
        Status::Continue
    );
    err_l_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::InternalServerError.code())
        .set_body(b"fail");
    assert_eq!(engine.handle_response(&mut err_l_ctx), Status::Continue);
    assert_eq!(engine.metrics().get_active_flights(), 0);
    let head_engine: Arc<DedupEngine> = Arc::new(DedupEngine::new(
        DedupConfig::default()
            .with_wait_timeout_ms(0)
            .with_coalesce_error_statuses(true)
            .with_emit_status_header(false),
    ));
    let (mut h_leader_s, _h_leader_c): (Stream, TcpStream) = make_test_stream().await;
    let mut h_leader_ctx: Context = Context::default();
    h_leader_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_version(HttpVersion::Http1_1)
        .set_path("/head-item".to_owned());
    assert_eq!(
        head_engine
            .handle_request(&mut h_leader_s, &mut h_leader_ctx)
            .await,
        Status::Continue
    );
    let head_eng_clone: Arc<DedupEngine> = Arc::clone(&head_engine);
    let head_follower: JoinHandle<(Status, Vec<u8>)> = spawn(async move {
        let (mut fs, mut fc): (Stream, TcpStream) = make_test_stream().await;
        let mut fctx: Context = Context::default();
        fctx.get_mut_request()
            .set_method(Method::Head)
            .set_version(HttpVersion::Http1_1)
            .set_path("/head-item".to_owned());
        let st: Status = head_eng_clone.handle_request(&mut fs, &mut fctx).await;
        let _: Result<(), ResponseError> = fs.try_flush().await;
        let wire: Vec<u8> = read_wire_bytes(&mut fc).await;
        (st, wire)
    });
    sleep(Duration::from_millis(15)).await;
    h_leader_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::NotFound.code())
        .set_body(b"not found");
    assert_eq!(
        head_engine.handle_response(&mut h_leader_ctx),
        Status::Continue
    );
    assert!(
        h_leader_ctx
            .get_response()
            .try_get_header_front(HEADER_X_DEDUP_STATUS)
            .is_none()
    );
    let (h_st, h_wire): (Status, Vec<u8>) = head_follower.await.unwrap();
    assert_eq!(h_st, Status::Reject);
    let h_text: String = String::from_utf8_lossy(&h_wire).into_owned();
    assert!(h_text.contains("404"));
    assert!(!h_text.ends_with("not found"));
    let mut post_bypass_ctx: Context = Context::default();
    post_bypass_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_version(HttpVersion::Http1_1)
        .set_path("/mutate".to_owned());
    let (mut pb_s, _pb_c): (Stream, TcpStream) = make_test_stream().await;
    assert_eq!(
        head_engine
            .handle_request(&mut pb_s, &mut post_bypass_ctx)
            .await,
        Status::Continue
    );
    assert_eq!(
        head_engine.handle_response(&mut post_bypass_ctx),
        Status::Continue
    );
    assert!(
        post_bypass_ctx
            .get_response()
            .try_get_header_front(HEADER_X_DEDUP_STATUS)
            .is_none()
    );
    let (mut no_hdr_l_s, _no_hdr_l_c): (Stream, TcpStream) = make_test_stream().await;
    let mut no_hdr_l_ctx: Context = build_get_context("/no-hdr", HttpVersion::Http1_1);
    assert_eq!(
        head_engine
            .handle_request(&mut no_hdr_l_s, &mut no_hdr_l_ctx)
            .await,
        Status::Continue
    );
    let no_hdr_eng: Arc<DedupEngine> = Arc::clone(&head_engine);
    let no_hdr_f1: JoinHandle<(Status, Vec<u8>)> = spawn(async move {
        let (mut fs, mut fc): (Stream, TcpStream) = make_test_stream().await;
        let mut fctx: Context = build_get_context("/no-hdr", HttpVersion::Http1_1);
        let st: Status = no_hdr_eng.handle_request(&mut fs, &mut fctx).await;
        let _: Result<(), ResponseError> = fs.try_flush().await;
        let wire: Vec<u8> = read_wire_bytes(&mut fc).await;
        (st, wire)
    });
    let no_hdr_eng2: Arc<DedupEngine> = Arc::clone(&head_engine);
    let no_hdr_f2: JoinHandle<(Status, Vec<u8>)> = spawn(async move {
        let (mut fs, mut fc): (Stream, TcpStream) = make_test_stream().await;
        let mut fctx: Context = build_get_context("/no-hdr", HttpVersion::Http1_1);
        fctx.get_mut_response().set_header("x-pre-existing", "1");
        let st: Status = no_hdr_eng2.handle_request(&mut fs, &mut fctx).await;
        let _: Result<(), ResponseError> = fs.try_flush().await;
        let wire: Vec<u8> = read_wire_bytes(&mut fc).await;
        (st, wire)
    });
    sleep(Duration::from_millis(15)).await;
    no_hdr_l_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body(b"clean");
    assert_eq!(
        head_engine.handle_response(&mut no_hdr_l_ctx),
        Status::Continue
    );
    let (st1, w1): (Status, Vec<u8>) = no_hdr_f1.await.unwrap();
    let (st2, w2): (Status, Vec<u8>) = no_hdr_f2.await.unwrap();
    assert_eq!(st1, Status::Reject);
    assert_eq!(st2, Status::Reject);
    assert!(!String::from_utf8_lossy(&w1).contains("COALESCED"));
    assert!(String::from_utf8_lossy(&w2).contains("x-pre-existing"));
}

#[tokio::test]
async fn test_dedup_plugin_singleton_hooks_poison_and_end_to_end() {
    let local_slot: OnceLock<DedupPlugin> = OnceLock::new();
    let plugin: &DedupPlugin = DedupPlugin::init_in(&local_slot, DedupConfig::default());
    let poison_key: &str = "GET\x1f/poison";
    let shard_idx: usize = dedup_shard_index(poison_key);
    let eng_clone: DedupEngine = plugin.get_engine().as_ref().clone();
    let join_res: thread::Result<()> = thread::spawn(move || {
        let _guard: MutexGuard<'_, HashMapXxHash3_64<Arc<str>, Arc<DedupFlight>>> =
            eng_clone.inner.shards[shard_idx].flights.lock().unwrap();
        panic!("poison dedup shard");
    })
    .join();
    assert!(join_res.is_err());
    let (mut p_stream, _p_cl): (Stream, TcpStream) = make_test_stream().await;
    let mut p_ctx: Context = build_get_context("/poison", HttpVersion::Http1_1);
    assert_eq!(
        plugin
            .get_engine()
            .handle_request(&mut p_stream, &mut p_ctx)
            .await,
        Status::Continue
    );
    assert_eq!(
        plugin.get_engine().handle_response(&mut p_ctx),
        Status::Continue
    );
    let mut non_matching_guard_ctx: Context = build_get_context("/replaced", HttpVersion::Http1_1);
    let (mut r_stream, _r_cl): (Stream, TcpStream) = make_test_stream().await;
    assert_eq!(
        plugin
            .get_engine()
            .handle_request(&mut r_stream, &mut non_matching_guard_ctx)
            .await,
        Status::Continue
    );
    let rep_idx: usize = dedup_shard_index("GET\x1f/replaced");
    {
        let mut guard: MutexGuard<'_, HashMapXxHash3_64<Arc<str>, Arc<DedupFlight>>> =
            lock_shard(&plugin.get_engine().inner.shards[rep_idx]);
        let _: Option<Arc<DedupFlight>> = guard.remove("GET\x1f/replaced");
    }
    assert_eq!(
        plugin
            .get_engine()
            .handle_response(&mut non_matching_guard_ctx),
        Status::Continue
    );
    let mut drop_replaced_ctx: Context = build_get_context("/drop-replaced", HttpVersion::Http1_1);
    assert_eq!(
        plugin
            .get_engine()
            .handle_request(&mut r_stream, &mut drop_replaced_ctx)
            .await,
        Status::Continue
    );
    let dr_idx: usize = dedup_shard_index("GET\x1f/drop-replaced");
    {
        let mut guard: MutexGuard<'_, HashMapXxHash3_64<Arc<str>, Arc<DedupFlight>>> =
            lock_shard(&plugin.get_engine().inner.shards[dr_idx]);
        let _: Option<Arc<DedupFlight>> = guard.remove("GET\x1f/drop-replaced");
    }
    drop(drop_replaced_ctx);
    assert!(DedupPlugin::get().is_none());
    assert!(DedupPlugin::metrics().is_none());
    let (mut s0, _c0): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx0: Context = build_get_context("/uninit", HttpVersion::Http1_1);
    assert_eq!(
        DedupRequestHook::try_handle_sync(&mut s0, &mut ctx0),
        Some(Status::Continue)
    );
    assert_eq!(
        DedupResponseHook::try_handle_sync(&mut s0, &mut ctx0),
        Some(Status::Continue)
    );
    let req_hook0: DedupRequestHook = DedupRequestHook::new(&mut s0, &mut ctx0).await;
    assert_eq!(req_hook0.handle(&mut s0, &mut ctx0).await, Status::Continue);
    let resp_hook0: DedupResponseHook = DedupResponseHook::new(&mut s0, &mut ctx0).await;
    assert_eq!(
        resp_hook0.handle(&mut s0, &mut ctx0).await,
        Status::Continue
    );
    let global: &'static DedupPlugin = DedupPlugin::init(DedupConfig::default());
    assert!(DedupPlugin::get().is_some());
    assert!(DedupPlugin::metrics().is_some());
    let mut post_ctx: Context = Context::default();
    post_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/write".to_owned());
    assert_eq!(
        DedupRequestHook::try_handle_sync(&mut s0, &mut post_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        DedupRequestHook::try_handle_sync(&mut s0, &mut ctx0),
        Some(Status::Continue)
    );
    let mut ctx0_follow: Context = build_get_context("/uninit", HttpVersion::Http1_1);
    assert_eq!(
        DedupRequestHook::try_handle_sync(&mut s0, &mut ctx0_follow),
        None
    );
    ctx0.get_mut_response()
        .set_status_code(200)
        .set_body(b"sync-leader-ok");
    assert_eq!(
        DedupResponseHook::try_handle_sync(&mut s0, &mut ctx0),
        Some(Status::Continue)
    );
    let req_hook_follow: DedupRequestHook = DedupRequestHook::new(&mut s0, &mut ctx0_follow).await;
    assert_eq!(
        req_hook_follow.handle(&mut s0, &mut ctx0_follow).await,
        Status::Reject
    );
    let mut ctx_direct: Context = build_get_context("/direct-async", HttpVersion::Http1_1);
    let req_hook1: DedupRequestHook = DedupRequestHook::new(&mut s0, &mut ctx_direct).await;
    assert_eq!(
        req_hook1.handle(&mut s0, &mut ctx_direct).await,
        Status::Continue
    );
    let resp_hook1: DedupResponseHook = DedupResponseHook::new(&mut s0, &mut ctx_direct).await;
    assert_eq!(
        resp_hook1.handle(&mut s0, &mut ctx_direct).await,
        Status::Continue
    );
    assert!(global.get_engine().metrics().get_leaders_total() >= 1);
    BACKEND_CALLS.store(0, Ordering::SeqCst);
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    drop(listener);
    let mut cfg: ServerConfig = ServerConfig::default();
    cfg.set_address(addr.to_string())
        .set_protocol(ServerProtocol::Http1);
    let mut server: Server = Server::from(cfg);
    server
        .request_middleware::<DedupRequestHook>()
        .route::<SlowBackendRoute>("/expensive")
        .response_middleware::<DedupResponseHook>()
        .response_middleware::<SendRespHook>();
    let control: ServerControlHook = server.run().await.unwrap();
    sleep(Duration::from_millis(30)).await;
    let mut clients: Vec<JoinHandle<String>> = Vec::with_capacity(3);
    for _ in 0..3usize {
        clients.push(spawn(async move {
            let mut tcp: TcpStream = TcpStream::connect(addr).await.unwrap();
            tcp.write_all(
                b"GET /expensive HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut resp: Vec<u8> = Vec::new();
            let _: usize = timeout(Duration::from_secs(3), tcp.read_to_end(&mut resp))
                .await
                .unwrap()
                .unwrap();
            String::from_utf8_lossy(&resp).into_owned()
        }));
    }
    sleep(Duration::from_millis(20)).await;
    if let Some(gate) = BACKEND_GATE.get() {
        gate.notify_waiters();
    }
    let mut leader_count: usize = 0;
    let mut coalesced_count: usize = 0;
    for handle in clients {
        let raw: String = handle.await.unwrap();
        assert!(raw.contains("200 OK"), "raw: {raw}");
        assert!(raw.contains("singleflight-ok"), "raw: {raw}");
        if raw.contains("LEADER") {
            leader_count += 1;
        }
        if raw.contains("COALESCED") {
            coalesced_count += 1;
        }
    }
    assert_eq!(leader_count, 1);
    assert_eq!(coalesced_count, 2);
    assert_eq!(BACKEND_CALLS.load(Ordering::SeqCst), 1);
    control.shutdown().await;
}

struct SlowBackendRoute;

static BACKEND_CALLS: AtomicUsize = AtomicUsize::new(0);
static BACKEND_GATE: OnceLock<Arc<Notify>> = OnceLock::new();

impl ServerHook for SlowBackendRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        BACKEND_CALLS.fetch_add(1, Ordering::SeqCst);
        let gate: &Arc<Notify> = BACKEND_GATE.get_or_init(|| Arc::new(Notify::new()));
        let _: Result<(), Elapsed> = timeout(Duration::from_millis(80), gate.notified()).await;
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Ok.code())
            .set_body(b"singleflight-ok");
        Status::Continue
    }
}

struct SendRespHook;

impl ServerHook for SendRespHook {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Continue
    }
}

#[tokio::test]
async fn test_dedup_wave6_slot_reuse_query_sort_and_bypass_sync() {
    let engine: DedupEngine = DedupEngine::new(DedupConfig::default().with_include_query(true));
    let mut req1: Request = Request::default();
    req1.set_method(Method::Get).set_path("/q1".to_owned());
    let _: Option<VecDeque<String>> = req1.get_mut_querys().insert(
        "k".to_owned(),
        VecDeque::from(["1".to_owned(), "2".to_owned()]),
    );
    assert_eq!(
        engine.derive_key(&req1).as_deref(),
        Some("GET\x1f/q1?k=1,2")
    );
    let mut req4: Request = Request::default();
    req4.set_method(Method::Get).set_path("/q4".to_owned());
    for (k, v) in [
        ("z", VecDeque::from(["9".to_owned(), "8".to_owned()])),
        ("a", VecDeque::from(["1".to_owned()])),
        ("m", VecDeque::from(["5".to_owned()])),
    ] {
        let _: Option<VecDeque<String>> = req4.get_mut_querys().insert(k.to_owned(), v);
    }
    assert_eq!(
        engine.derive_key(&req4).as_deref(),
        Some("GET\x1f/q4?a=1&m=5&z=9,8")
    );
    let mut req10: Request = Request::default();
    req10.set_method(Method::Get).set_path("/q10".to_owned());
    for idx in (0..10usize).rev() {
        let _: Option<VecDeque<String>> = req10.get_mut_querys().insert(
            format!("k{idx}"),
            VecDeque::from([format!("v{idx}"), format!("w{idx}")]),
        );
    }
    let key10: String = engine.derive_key(&req10).unwrap();
    assert!(key10.starts_with("GET\x1f/q10?k0=v0,w0&k1=v1,w1"));
    let mut empty_ctx: Context = Context::default();
    assert!(take_leader_guard(&mut empty_ctx).is_none());
    assert!(!take_bypassed(&mut empty_ctx));
    mark_bypassed(&mut empty_ctx);
    mark_bypassed(&mut empty_ctx);
    let shared_bypass: ArcAnySendSync =
        Arc::clone(empty_ctx.get_attributes().get(ATTR_DEDUP_BYPASSED).unwrap());
    mark_bypassed(&mut empty_ctx);
    drop(shared_bypass);
    let shared_bypass2: ArcAnySendSync =
        Arc::clone(empty_ctx.get_attributes().get(ATTR_DEDUP_BYPASSED).unwrap());
    assert!(take_bypassed(&mut empty_ctx));
    drop(shared_bypass2);
    mark_bypassed(&mut empty_ctx);
    assert!(take_bypassed(&mut empty_ctx));
    assert!(!take_bypassed(&mut empty_ctx));
    let _: Option<ArcAnySendSync> = empty_ctx
        .get_mut_attributes()
        .insert(ATTR_DEDUP_BYPASSED.to_owned(), Arc::new(99u32));
    mark_bypassed(&mut empty_ctx);
    let _: Option<ArcAnySendSync> = empty_ctx
        .get_mut_attributes()
        .insert(ATTR_DEDUP_BYPASSED.to_owned(), Arc::new(99u32));
    assert!(take_bypassed(&mut empty_ctx));
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut leader_ctx: Context = build_get_context("/reuse-leader", HttpVersion::Http1_1);
    assert_eq!(
        engine.handle_request(&mut stream, &mut leader_ctx).await,
        Status::Continue
    );
    assert_eq!(engine.handle_response(&mut leader_ctx), Status::Continue);
    assert_eq!(
        engine.handle_request(&mut stream, &mut leader_ctx).await,
        Status::Continue
    );
    let shared_guard: ArcAnySendSync = Arc::clone(
        leader_ctx
            .get_attributes()
            .get(ATTR_DEDUP_LEADER_GUARD)
            .unwrap(),
    );
    assert!(take_leader_guard(&mut leader_ctx).is_some());
    drop(shared_guard);
    let shared_guard2: ArcAnySendSync = Arc::clone(
        leader_ctx
            .get_attributes()
            .get(ATTR_DEDUP_LEADER_GUARD)
            .unwrap(),
    );
    assert_eq!(
        engine.handle_request(&mut stream, &mut leader_ctx).await,
        Status::Continue
    );
    drop(shared_guard2);
    assert_eq!(engine.handle_response(&mut leader_ctx), Status::Continue);
    let _: Option<ArcAnySendSync> = leader_ctx
        .get_mut_attributes()
        .insert(ATTR_DEDUP_LEADER_GUARD.to_owned(), Arc::new(123u32));
    assert_eq!(
        engine.handle_request(&mut stream, &mut leader_ctx).await,
        Status::Continue
    );
    assert_eq!(engine.handle_response(&mut leader_ctx), Status::Continue);
    let _: Option<ArcAnySendSync> = leader_ctx
        .get_mut_attributes()
        .insert(ATTR_DEDUP_LEADER_GUARD.to_owned(), Arc::new(123u32));
    assert!(take_leader_guard(&mut leader_ctx).is_none());
}

#[tokio::test]
async fn test_dedup_wave7_direct_h11_wire_and_head_fallback() {
    assert!(!is_valid_wire_header_name(""));
    assert!(!is_valid_wire_header_name("bad header"));
    assert!(is_valid_wire_header_name("x-ok"));
    assert!(is_valid_wire_header_value("ok\tval"));
    assert!(!is_valid_wire_header_value("bad\nval"));
    assert!(!is_valid_wire_header_value("bad\x7fval"));
    for status in [101usize, 204, 205, 304] {
        let resp: CoalescedResponse = CoalescedResponse {
            status_code: status,
            headers: Vec::new(),
            body: Vec::new(),
        };
        assert!(!build_coalesced_h11_wire(&resp, true, false).is_empty());
        assert!(!build_coalesced_h11_wire(&resp, false, true).is_empty());
    }
    let fallback_cases: [Vec<(String, String)>; 5] = [
        vec![("content-encoding".to_owned(), "gzip".to_owned())],
        vec![("transfer-encoding".to_owned(), "chunked".to_owned())],
        vec![("bad name".to_owned(), "v".to_owned())],
        vec![("x-ok".to_owned(), "bad\r\nv".to_owned())],
        vec![("content-type".to_owned(), "text/event-stream".to_owned())],
    ];
    for hdrs in fallback_cases {
        let resp: CoalescedResponse = CoalescedResponse {
            status_code: 200,
            headers: hdrs,
            body: b"hi".to_vec(),
        };
        assert!(!build_coalesced_h11_wire(&resp, true, false).is_empty());
    }
    let custom_resp: CoalescedResponse = CoalescedResponse {
        status_code: 200,
        headers: vec![
            ("connection".to_owned(), "close".to_owned()),
            ("content-length".to_owned(), "99".to_owned()),
            ("x-dedup-status".to_owned(), "OLD".to_owned()),
            ("x-custom".to_owned(), "val".to_owned()),
        ],
        body: Vec::new(),
    };
    let wire_get: Vec<u8> = build_coalesced_h11_wire(&custom_resp, true, false);
    assert!(wire_get.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let wire_head_empty: Vec<u8> = build_coalesced_h11_wire(&custom_resp, false, true);
    assert!(wire_head_empty.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let payload: CoalescedPayload = CoalescedPayload {
        response: CoalescedResponse {
            status_code: 200,
            headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
            body: b"12345".to_vec(),
        },
        wire_h11: OnceLock::new(),
        wire_h11_head: OnceLock::new(),
    };
    let head_wire: &[u8] = payload.get_h11_wire_head(true);
    assert!(
        from_utf8(head_wire)
            .unwrap()
            .contains("content-length: 5\r\n")
    );
    let engine: DedupEngine = DedupEngine::new(DedupConfig::default());
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let _client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let mut h2_head_ctx: Context = Context::default();
    h2_head_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_version(HttpVersion::Http2);
    let mut leader_ctx: Context = Context::default();
    leader_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_version(HttpVersion::Http2)
        .set_path("/h2-head".to_owned());
    h2_head_ctx
        .get_mut_request()
        .set_path("/h2-head".to_owned());
    assert_eq!(
        engine.handle_request(&mut stream, &mut leader_ctx).await,
        Status::Continue
    );
    let (follower_status, ()): (Status, ()) = tokio::join!(
        engine.handle_request(&mut stream, &mut h2_head_ctx),
        async {
            tokio::task::yield_now().await;
            leader_ctx
                .get_mut_response()
                .set_status_code(200)
                .set_body(b"abc");
            let _: Status = engine.handle_response(&mut leader_ctx);
        }
    );
    assert_eq!(follower_status, Status::Reject);
}

#[test]
fn test_wave14_branch_coverage() {
    assert!(!is_valid_wire_header_value("01234567\r89abcdef0123456789"));
    assert!(!is_valid_wire_header_value(
        "0123456789abcdef\x7f0123456789"
    ));
    let engine: DedupEngine = DedupEngine::new(
        DedupConfig::default()
            .with_bypass_authenticated(true)
            .with_vary_headers(["accept-encoding"])
            .with_bypass_prefixes(["/admin"]),
    );
    let mut req_large: Request = Request::default();
    req_large.set_method(Method::Get).set_path("/".to_owned());
    for i in 0..20usize {
        req_large
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
    }
    assert!(engine.derive_key(&req_large).is_some());
    req_large.set_path("/other".to_owned());
    assert!(engine.derive_key(&req_large).is_some());
    req_large
        .get_mut_headers()
        .insert(COOKIE.to_owned(), VecDeque::from(["a=1".to_owned()]));
    assert!(engine.derive_key(&req_large).is_none());
    req_large.get_mut_headers().remove(COOKIE);
    req_large.get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from(["Bearer x".to_owned()]),
    );
    assert!(engine.derive_key(&req_large).is_none());
    let mut large_ctx: Context = Context::default();
    for i in 0..20usize {
        large_ctx.set_attribute(format!("a-{i}"), i);
    }
    mark_bypassed(&mut large_ctx);
    assert!(take_bypassed(&mut large_ctx));
    assert!(!take_bypassed(&mut large_ctx));

    assert!(!path_matches_prefix("/a", "/api"));
    assert!(!path_matches_prefix("/apx", "/api"));
    assert_eq!(path_mix_bit(b"/a", 2), b'a' as usize);

    let mut stack_buf: MaybeUninit<[u8; U64_STACK_BUF_LEN]> = MaybeUninit::uninit();
    let big_val: usize = FAST_DIV100_MAX.saturating_add(98_765);
    assert_eq!(
        format_usize_stack(big_val, &mut stack_buf),
        big_val.to_string().as_bytes()
    );

    assert!(!is_valid_wire_header_name("x-invalid-header-16\x01"));
    assert!(is_valid_wire_header_name("x-valid-header-name1"));
    assert!(is_valid_wire_header_name(
        "x-valid-header-name-32-bytes-len"
    ));
    assert!(is_valid_wire_header_value(
        "0123456789abcdef0123456789abcdef"
    ));
    assert!(is_valid_wire_header_value("0123456789abcdef01234"));

    let mut resp_upsert: Response = Response::default();
    resp_upsert.set_header("x-other", "1");
    let _: Option<VecDeque<String>> = resp_upsert
        .get_mut_headers()
        .insert(HEADER_X_DEDUP_STATUS.to_owned(), VecDeque::new());
    upsert_response_header_fast(&mut resp_upsert, HEADER_X_DEDUP_STATUS, DEDUP_STATUS_LEADER);
    upsert_response_header_fast(&mut resp_upsert, "x-brand-new", "v1");
    assert_eq!(
        resp_upsert.try_get_header_front(HEADER_X_DEDUP_STATUS),
        Some(DEDUP_STATUS_LEADER.to_owned())
    );
    let mut large_resp: Response = Response::default();
    for i in 0..20usize {
        large_resp.set_header(format!("x-r-{i}"), "1");
    }
    upsert_response_header_fast(&mut large_resp, HEADER_X_DEDUP_STATUS, DEDUP_STATUS_LEADER);
    assert_eq!(
        large_resp.try_get_header_front(HEADER_X_DEDUP_STATUS),
        Some(DEDUP_STATUS_LEADER.to_owned())
    );

    let mut req_non_auth: Request = Request::default();
    req_non_auth
        .get_mut_headers()
        .insert("x-six6".to_owned(), VecDeque::from(["1".to_owned()]));
    req_non_auth
        .get_mut_headers()
        .insert("x-thirteen-13".to_owned(), VecDeque::from(["1".to_owned()]));
    assert!(!has_auth_or_cookie_header(req_non_auth.get_headers()));

    let wire_resp: CoalescedResponse = CoalescedResponse {
        status_code: 200,
        headers: vec![
            ("x-ten-byte".to_owned(), "v10".to_owned()),
            ("x-twelve-chr".to_owned(), "v12".to_owned()),
            ("x-fourteen-chr".to_owned(), "v14".to_owned()),
            ("x-sixteen-chars1".to_owned(), "v16".to_owned()),
            ("x-seventeen-char1".to_owned(), "v17".to_owned()),
        ],
        body: b"ok".to_vec(),
    };
    let wire_bytes: Vec<u8> = build_coalesced_h11_wire(&wire_resp, true, false);
    assert!(
        from_utf8(&wire_bytes)
            .unwrap()
            .contains("x-fourteen-chr: v14\r\n")
    );

    let eng_small_bp: DedupEngine = DedupEngine::new(
        DedupConfig::default()
            .with_bypass_paths(["/alpha"])
            .with_bypass_prefixes(["/a"]),
    );
    let mut req_bp_miss: Request = Request::default();
    req_bp_miss.set_method(Method::Get);
    req_bp_miss.set_path("/al-other".to_owned());
    assert!(eng_small_bp.derive_key(&req_bp_miss).is_some());

    let many_paths: Vec<String> = (0..10usize).map(|idx: usize| format!("/bp{idx}")).collect();
    let eng_many_bp: DedupEngine =
        DedupEngine::new(DedupConfig::default().with_bypass_paths(many_paths));
    let mut req_many_miss: Request = Request::default();
    req_many_miss.set_method(Method::Get);
    req_many_miss.set_path("/bp-other".to_owned());
    assert!(eng_many_bp.derive_key(&req_many_miss).is_some());

    let eng_vary: DedupEngine = DedupEngine::new(
        DedupConfig::default()
            .with_include_query(true)
            .with_vary_headers(["accept-language"]),
    );
    let mut ctx_q: Context = Context::default();
    ctx_q.get_mut_request().set_method(Method::Get);
    ctx_q.get_mut_request().set_path("/items".to_owned());
    ctx_q
        .get_mut_request()
        .get_mut_querys()
        .insert("k".to_owned(), VecDeque::from(["v".to_owned()]));
    let rt_key: Runtime = Runtime::new().unwrap();
    rt_key.block_on(async {
        let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
        assert_eq!(
            eng_vary.handle_request(&mut stream, &mut ctx_q).await,
            Status::Continue
        );
        ctx_q.get_mut_response().set_status_code(200).set_body(b"q");
        eng_vary.handle_response(&mut ctx_q);
    });
    let mut ctx_long: Context = Context::default();
    ctx_long.get_mut_request().set_method(Method::Get);
    ctx_long
        .get_mut_request()
        .set_path(format!("/{}", "a".repeat(300)));
    let eng_plain: DedupEngine = DedupEngine::new(DedupConfig::default());
    rt_key.block_on(async {
        let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
        assert_eq!(
            eng_plain.handle_request(&mut stream, &mut ctx_long).await,
            Status::Continue
        );
        ctx_long
            .get_mut_response()
            .set_status_code(200)
            .set_body(b"long");
        eng_plain.handle_response(&mut ctx_long);
    });
    let mut ctx_vary_only: Context = Context::default();
    ctx_vary_only.get_mut_request().set_method(Method::Get);
    ctx_vary_only.get_mut_request().set_path("/v".to_owned());
    let mut key_buf: [MaybeUninit<u8>; STACK_KEY_CAP] =
        [const { MaybeUninit::uninit() }; STACK_KEY_CAP];
    assert!(
        eng_vary
            .try_derive_simple_key_stack(ctx_vary_only.get_request(), &mut key_buf)
            .is_none()
    );
    let eng_no_query: DedupEngine =
        DedupEngine::new(DedupConfig::default().with_include_query(false));
    assert!(
        eng_no_query
            .try_derive_simple_key_stack(ctx_q.get_request(), &mut key_buf)
            .is_some()
    );

    assert_eq!(length_mask_bit(70), 1u64);
    let flight_a: Arc<DedupFlight> = Arc::new(DedupFlight {
        notify: Notify::new(),
        outcome: OnceLock::new(),
    });
    let flight_b: Arc<DedupFlight> = Arc::new(DedupFlight {
        notify: Notify::new(),
        outcome: OnceLock::new(),
    });
    let mut pf_ctx: Context = Context::default();
    put_pending_flight(&mut pf_ctx, Arc::clone(&flight_a));
    put_pending_flight(&mut pf_ctx, Arc::clone(&flight_b));
    let shared_pf: ArcAnySendSync = Arc::clone(
        pf_ctx
            .get_attributes()
            .get(ATTR_DEDUP_PENDING_FLIGHT)
            .unwrap(),
    );
    put_pending_flight(&mut pf_ctx, Arc::clone(&flight_a));
    drop(shared_pf);
    let shared_pf2: ArcAnySendSync = Arc::clone(
        pf_ctx
            .get_attributes()
            .get(ATTR_DEDUP_PENDING_FLIGHT)
            .unwrap(),
    );
    assert!(take_pending_flight(&mut pf_ctx).is_some());
    drop(shared_pf2);
    let _: Option<ArcAnySendSync> = pf_ctx
        .get_mut_attributes()
        .insert(ATTR_DEDUP_PENDING_FLIGHT.to_owned(), Arc::new(55u32));
    put_pending_flight(&mut pf_ctx, Arc::clone(&flight_a));
    let _: Option<ArcAnySendSync> = pf_ctx
        .get_mut_attributes()
        .insert(ATTR_DEDUP_PENDING_FLIGHT.to_owned(), Arc::new(55u32));
    assert!(take_pending_flight(&mut pf_ctx).is_none());

    let mut fresh_resp_ctx: Context = Context::default();
    assert_eq!(
        eng_plain.handle_response(&mut fresh_resp_ctx),
        Status::Continue
    );

    let eng_root_bp: DedupEngine = DedupEngine::new(
        DedupConfig::default()
            .with_bypass_paths(["/", "/bp-root"])
            .with_emit_status_header(false),
    );
    let mut req_bp_root: Request = Request::default();
    req_bp_root.set_method(Method::Get).set_path("/".to_owned());
    assert!(eng_root_bp.derive_key(&req_bp_root).is_none());

    let mut req_bp_len_hit_miss: Request = Request::default();
    req_bp_len_hit_miss
        .set_method(Method::Get)
        .set_path("/bp-miss".to_owned());
    assert!(eng_root_bp.derive_key(&req_bp_len_hit_miss).is_some());

    let mut many_miss_same_len: Request = Request::default();
    many_miss_same_len
        .set_method(Method::Get)
        .set_path("/bpz".to_owned());
    assert!(eng_many_bp.derive_key(&many_miss_same_len).is_some());

    rt_key.block_on(async {
        let (mut s_nohdr, _c_nohdr): (Stream, TcpStream) = make_test_stream().await;
        let mut ctx_l: Context = build_get_context("/no-hdr-lead", HttpVersion::Http1_1);
        assert_eq!(
            eng_root_bp.handle_request(&mut s_nohdr, &mut ctx_l).await,
            Status::Continue
        );
        ctx_l
            .get_mut_response()
            .set_status_code(200)
            .set_body(b"ok");
        assert_eq!(eng_root_bp.handle_response(&mut ctx_l), Status::Continue);

        let mut ctx_b: Context = Context::default();
        ctx_b
            .get_mut_request()
            .set_method(Method::Post)
            .set_path("/post".to_owned());
        assert_eq!(
            eng_root_bp.handle_request(&mut s_nohdr, &mut ctx_b).await,
            Status::Continue
        );
        assert_eq!(eng_root_bp.handle_response(&mut ctx_b), Status::Continue);

        let eng_cap0: DedupEngine = DedupEngine::new(
            DedupConfig::default()
                .with_max_inflight_flights(1)
                .with_wait_timeout_ms(1)
                .with_emit_status_header(false),
        );
        let mut ctx_c1: Context = build_get_context("/cap-1", HttpVersion::Http1_1);
        assert_eq!(
            eng_cap0.handle_request(&mut s_nohdr, &mut ctx_c1).await,
            Status::Continue
        );
        let mut ctx_c2: Context = build_get_context("/cap-2", HttpVersion::Http1_1);
        assert_eq!(
            eng_cap0.handle_request(&mut s_nohdr, &mut ctx_c2).await,
            Status::Continue
        );
        let mut ctx_to: Context = build_get_context("/cap-1", HttpVersion::Http1_1);
        assert_eq!(
            eng_cap0.handle_request(&mut s_nohdr, &mut ctx_to).await,
            Status::Continue
        );
        let mut ctx_ab: Context = build_get_context("/cap-1", HttpVersion::Http1_1);
        let (st_ab, ()): (Status, ()) =
            tokio::join!(eng_cap0.handle_request(&mut s_nohdr, &mut ctx_ab), async {
                tokio::task::yield_now().await;
                let _: Option<DedupLeaderGuard> = take_leader_guard(&mut ctx_c1);
            });
        assert_eq!(st_ab, Status::Continue);
    });
}
