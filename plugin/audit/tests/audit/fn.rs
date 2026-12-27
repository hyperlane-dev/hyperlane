use super::*;

struct VecAuditSink {
    events: Mutex<Vec<AuditRecord>>,
}

impl AuditSink for VecAuditSink {
    fn record(&self, event: AuditRecord) {
        let Self { events } = self;
        if let Ok(mut guard) = events.lock() {
            guard.push(event);
        }
    }
}

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

#[test]
fn test_audit_hash_chain_redaction_and_tamper_detection() {
    let config: AuditConfig = AuditConfig::default()
        .with_mutations_only(true)
        .with_exclude_prefixes(["/healthz"])
        .with_capture_headers(["authorization", "x-client"]);
    let plugin: AuditPlugin = AuditPlugin::new(config);
    let mut get_ctx: Context = Context::default();
    get_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/api/orders".to_owned());
    assert!(!plugin.should_audit(get_ctx.get_request()));
    let mut ctx1: Context = Context::default();
    ctx1.get_mut_request()
        .set_method(Method::Post)
        .set_path("/api/orders".to_owned());
    put_req_header(ctx1.get_mut_request(), "authorization", "Bearer secret-jwt");
    put_req_header(ctx1.get_mut_request(), "x-client", "web-app");
    ctx1.get_mut_response().set_status_code(201);
    AuditPlugin::set_audit_actor(&mut ctx1, "user:42");
    AuditPlugin::set_audit_action(&mut ctx1, "order.create");
    let r1: AuditRecord = plugin.record_context(&ctx1);
    let mut ctx2: Context = Context::default();
    ctx2.get_mut_request()
        .set_method(Method::Delete)
        .set_path("/api/orders/9".to_owned());
    ctx2.get_mut_response().set_status_code(204);
    let r2: AuditRecord = plugin.record_context(&ctx2);
    assert_eq!(r1.get_prev_hash(), AUDIT_GENESIS_HASH);
    assert_eq!(r2.get_prev_hash(), r1.get_entry_hash());
    assert_eq!(r1.get_actor(), "user:42");
    assert_eq!(r1.get_action(), "order.create");
    assert_eq!(AuditRecord::compute_record_hash(&r1), *r1.get_entry_hash());
    assert!(
        r1.get_headers()
            .iter()
            .any(|(k, v): &(String, String)| k == "authorization" && v == REDACTED_VALUE)
    );
    let mut snap: Vec<AuditRecord> = plugin.memory_sink().unwrap().snapshot();
    assert!(AuditRecord::verify_audit_chain(&snap));
    assert!(AuditRecord::verify_audit_chain(&[]));
    let broken_link: Vec<AuditRecord> = vec![r1.clone(), r1.clone()];
    assert!(!AuditRecord::verify_audit_chain(&broken_link));
    snap[0].status_code = 500;
    assert!(!AuditRecord::verify_audit_chain(&snap));
    let mut sha: AuditSha256 = AuditSha256::new();
    sha.update(b"abc");
    let hex_bytes: [u8; 64] = sha.finalize_hex();
    assert_eq!(
        from_utf8(&hex_bytes).unwrap(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn test_audit_sha256_hw_and_sw_kernels_streaming_and_helpers() {
    let mut block: [u8; 64] = [0u8; 64];
    for (idx, slot) in block.iter_mut().enumerate() {
        *slot = (idx as u8).wrapping_mul(17).wrapping_add(3);
    }
    let mut sw_state: [u32; 8] = SHA256_H0;
    sha256_compress_sw(&mut sw_state, &block);
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        let mut sw_via_dispatch: [u32; 8] = SHA256_H0;
        sha256_compress_aarch64_or_sw(&mut sw_via_dispatch, &block, false);
        assert_eq!(sw_via_dispatch, sw_state);
        if has_aarch64_sha2() {
            let mut hw_via_dispatch: [u32; 8] = SHA256_H0;
            sha256_compress_aarch64_or_sw(&mut hw_via_dispatch, &block, true);
            assert_eq!(hw_via_dispatch, sw_state);
            let long58: [u8; 122] = [b'x'; 122];
            assert_eq!(
                sha256_oneshot_aarch64_or_sw(&long58, true),
                sha256_oneshot_aarch64_or_sw(&long58, false)
            );
            assert_eq!(
                sha256_oneshot_aarch64_or_sw(b"abc", true),
                sha256_oneshot_aarch64_or_sw(b"abc", false)
            );
        }
    }
    let mut byte_hasher: AuditSha256 = AuditSha256::new();
    byte_hasher.update(b"");
    for byte in block {
        byte_hasher.update_byte(byte);
    }
    let byte_hex: [u8; 64] = byte_hasher.finalize_hex();
    let mut slice_hasher: AuditSha256 = AuditSha256::new();
    slice_hasher.update(&block);
    assert_eq!(byte_hex, slice_hasher.finalize_hex());
    let mut multi_hasher: AuditSha256 = AuditSha256::new();
    let data128: [u8; 128] = [0x61u8; 128];
    multi_hasher.update(&data128[..10]);
    multi_hasher.update(&data128[10..20]);
    multi_hasher.update(&data128[20..]);
    let multi_hex: [u8; 64] = multi_hasher.finalize_hex();
    let mut direct_hasher: AuditSha256 = AuditSha256::new();
    direct_hasher.update(&data128);
    assert_eq!(multi_hex, direct_hasher.finalize_hex());
    let mut pad56: AuditSha256 = AuditSha256::new();
    pad56.update(&[b'x'; 56]);
    assert_eq!(pad56.finalize_hex().len(), 64);
    assert_eq!(method_as_str(&Method::Get), GET);
    assert_eq!(method_as_str(&Method::Post), POST);
    assert_eq!(method_as_str(&Method::Put), PUT);
    assert_eq!(method_as_str(&Method::Delete), DELETE);
    assert_eq!(method_as_str(&Method::Patch), PATCH);
    assert_eq!(method_as_str(&Method::Head), HEAD);
    assert_eq!(method_as_str(&Method::Options), OPTIONS);
    assert_eq!(method_as_str(&Method::Connect), CONNECT);
    assert_eq!(method_as_str(&Method::Trace), TRACE);
    assert_eq!(
        method_as_str(&Method::Unknown("PROPFIND".to_owned())),
        "PROPFIND"
    );
    let mut num_buf: [u8; U64_STACK_BUF_LEN] = [0u8; U64_STACK_BUF_LEN];
    assert_eq!(format_u64_bytes(0, &mut num_buf), b"0");
    assert_eq!(format_u64_bytes(9, &mut num_buf), b"9");
    assert_eq!(format_u64_bytes(10, &mut num_buf), b"10");
    assert_eq!(format_u64_bytes(42, &mut num_buf), b"42");
    assert_eq!(format_u64_bytes(9999, &mut num_buf), b"9999");
    let mut uninit_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
        [const { MaybeUninit::uninit() }; U64_STACK_BUF_LEN];
    assert_eq!(format_u64_uninit(0, &mut uninit_buf), b"0");
    assert_eq!(format_u64_uninit(9, &mut uninit_buf), b"9");
    assert_eq!(format_u64_uninit(10, &mut uninit_buf), b"10");
    assert_eq!(format_u64_uninit(42, &mut uninit_buf), b"42");
    assert_eq!(format_u64_uninit(9999, &mut uninit_buf), b"9999");
    let before_epoch: SystemTime = UNIX_EPOCH.checked_sub(Duration::from_secs(1)).unwrap();
    assert_eq!(unix_ms_from_system_time(before_epoch), 0);
    assert!(unix_ms_from_system_time(UNIX_EPOCH + Duration::from_millis(25)) == 25);
    assert_eq!(normalize_prefix(""), "/");
    assert_eq!(normalize_prefix("/"), "/");
    assert_eq!(normalize_prefix("   /  "), "/");
    assert_eq!(normalize_prefix("api/v1/"), "/api/v1");
    assert_eq!(normalize_prefix("/api/v1/"), "/api/v1");
    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("a", "a"));
    assert!(!path_matches_prefix("b", "a"));
    assert!(!path_matches_prefix("/ap", "/api"));
    assert!(!path_matches_prefix("/api2", "/api"));
    assert!(path_matches_prefix("/api/v1", "/api"));
    assert!(!path_matches_prefix("/apx", "/api"));
    assert!(!path_matches_prefix("/xxi", "/api"));
    assert!(path_matches_prefix("/api", "/api"));
    assert!(!is_mutating_method(&Method::Get));
    assert!(!is_mutating_method(&Method::Head));
    assert!(!is_mutating_method(&Method::Options));
    assert!(is_mutating_method(&Method::Post));
}

#[test]
fn test_audit_sink_filters_headers_heap_suffix_and_poisoned_locks() {
    let mem_sink: InMemoryAuditSink = InMemoryAuditSink::new(2);
    assert!(mem_sink.is_empty());
    assert_eq!(mem_sink.len(), 0);
    let mut cfg: AuditConfig = AuditConfig::default()
        .with_mutations_only(false)
        .with_include_prefixes(["/api", " ", "admin/"])
        .with_exclude_prefixes(["/api/health", ""])
        .with_capture_headers(["authorization", "x-client", "x-missing", "x-empty", ""]);
    cfg.set_in_memory_capacity(2);
    let plugin: AuditPlugin = AuditPlugin::new(cfg);
    let mut req: Request = Request::default();
    req.set_method(Method::Get)
        .set_path("/api/health/live".to_owned());
    assert!(!plugin.should_audit(&req));
    req.set_path("/other".to_owned());
    assert!(!plugin.should_audit(&req));
    req.set_path("/api/items".to_owned());
    assert!(plugin.should_audit(&req));
    let open_plugin: AuditPlugin =
        AuditPlugin::new(AuditConfig::default().with_mutations_only(false));
    assert!(open_plugin.should_audit(&req));
    let include_only: AuditPlugin = AuditPlugin::new(
        AuditConfig::default()
            .with_mutations_only(false)
            .with_include_prefixes(["/api"]),
    );
    assert!(include_only.should_audit(&req));
    let exclude_only: AuditPlugin = AuditPlugin::new(
        AuditConfig::default()
            .with_mutations_only(false)
            .with_exclude_prefixes(["/skip"]),
    );
    assert!(exclude_only.should_audit(&req));
    let mut ctx_long: Context = Context::default();
    ctx_long
        .get_mut_request()
        .set_method(Method::Post)
        .set_path(format!("/api/{}", "a".repeat(600)));
    put_req_header(ctx_long.get_mut_request(), "x-request-id", "req-99");
    put_req_header(ctx_long.get_mut_request(), "x-client", "cli");
    let _: Option<VecDeque<String>> = ctx_long
        .get_mut_request()
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    AuditPlugin::put_audit_start(&mut ctx_long, Instant::now());
    AuditPlugin::put_audit_start(&mut ctx_long, Instant::now());
    let shared_slot: ArcAnySendSync = Arc::clone(
        ctx_long
            .get_attributes()
            .get(ATTR_AUDIT_START_MAP_KEY)
            .unwrap(),
    );
    AuditPlugin::put_audit_start(&mut ctx_long, Instant::now());
    drop(shared_slot);
    let _: Option<ArcAnySendSync> = ctx_long.get_mut_attributes().insert(
        ATTR_AUDIT_START_MAP_KEY.to_owned(),
        Arc::new("wrong-type".to_owned()),
    );
    AuditPlugin::put_audit_start(&mut ctx_long, Instant::now());
    let rec_start_only: AuditRecord = plugin.record_context(&ctx_long);
    assert_eq!(rec_start_only.get_request_id(), "req-99");
    assert_eq!(rec_start_only.get_actor(), ANONYMOUS_ACTOR);
    assert_eq!(rec_start_only.get_action(), EMPTY_STR);
    AuditPlugin::set_audit_actor(&mut ctx_long, "svc");
    let rec_with_start_and_actor: AuditRecord = plugin.record_context(&ctx_long);
    assert_eq!(rec_with_start_and_actor.get_actor(), "svc");
    let rec_evict: AuditRecord = plugin.record_context(&ctx_long);
    assert_eq!(rec_evict.get_sequence(), 3);
    let sink_ref: &Arc<InMemoryAuditSink> = plugin.memory_sink().unwrap();
    assert_eq!(sink_ref.len(), 2);
    assert!(!sink_ref.is_empty());
    sink_ref.clear();
    assert!(sink_ref.is_empty());
    let mut no_req_id_cfg: AuditConfig = AuditConfig::default().with_mutations_only(false);
    no_req_id_cfg.set_request_id_header(String::new());
    let custom_events: Arc<VecAuditSink> = Arc::new(VecAuditSink {
        events: Mutex::new(Vec::new()),
    });
    let custom_sink: Arc<dyn AuditSink> = Arc::clone(&custom_events) as Arc<dyn AuditSink>;
    let custom_plugin: AuditPlugin =
        AuditPlugin::with_sink(no_req_id_cfg, Arc::clone(&custom_sink));
    assert!(custom_plugin.memory_sink().is_none());
    let mut hdr_ctx: Context = Context::default();
    hdr_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/x".to_owned());
    put_req_header(hdr_ctx.get_mut_request(), "x-any", "v");
    let _: Option<ArcAnySendSync> = hdr_ctx.get_mut_attributes().insert(
        ATTR_AUDIT_START_MAP_KEY.to_owned(),
        Arc::new("not-instant".to_owned()),
    );
    let _: AuditRecord = custom_plugin.record_context(&hdr_ctx);
    assert_eq!(custom_events.events.lock().unwrap().len(), 1);
    let local_slot_1: OnceLock<AuditPlugin> = OnceLock::new();
    let _: &AuditPlugin = AuditPlugin::init_in(&local_slot_1, AuditConfig::default());
    let local_slot_2: OnceLock<AuditPlugin> = OnceLock::new();
    let _: &AuditPlugin =
        AuditPlugin::init_with_sink_in(&local_slot_2, AuditConfig::default(), custom_sink);
    let _: Result<(), Box<dyn Any + Send>> = catch_unwind(AssertUnwindSafe(|| {
        let _guard: MutexGuard<'_, VecDeque<AuditRecord>> = mem_sink.records.lock().unwrap();
        panic!("poison sink");
    }));
    assert!(mem_sink.snapshot().is_empty());
    mem_sink.clear();
    mem_sink.record(rec_start_only);
    let _: Result<(), Box<dyn Any + Send>> = catch_unwind(AssertUnwindSafe(|| {
        let _guard: MutexGuard<'_, AuditChainHead> = custom_plugin.chain.inner.lock().unwrap();
        panic!("poison chain");
    }));
    let poisoned_rec: AuditRecord = custom_plugin.record_context(&hdr_ctx);
    assert_eq!(poisoned_rec.get_sequence(), 1);
}

#[tokio::test]
async fn test_audit_hooks_uninitialized_and_initialized_lifecycle() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Post)
        .set_path("/orders".to_owned());
    assert!(AuditPlugin::get().is_none());
    let req_hook_uninit: AuditRequestHook = AuditRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let resp_hook_uninit: AuditResponseHook = AuditResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let plugin: &AuditPlugin = AuditPlugin::init(AuditConfig::default().with_mutations_only(true));
    let dummy_sink: Arc<dyn AuditSink> = Arc::new(InMemoryAuditSink::new(4));
    let same_plugin: &AuditPlugin = AuditPlugin::init_with_sink(AuditConfig::default(), dummy_sink);
    assert!(same_plugin.memory_sink().is_some());
    let req_hook: AuditRequestHook = AuditRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let resp_hook: AuditResponseHook = AuditResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    assert_eq!(plugin.memory_sink().unwrap().len(), 1);
    let mut skip_ctx: Context = Context::default();
    skip_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/orders".to_owned());
    assert_eq!(
        AuditRequestHook::try_handle_sync(&mut stream, &mut skip_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        AuditResponseHook::try_handle_sync(&mut stream, &mut skip_ctx),
        Some(Status::Continue)
    );
    assert_eq!(plugin.memory_sink().unwrap().len(), 1);
    drop(stream);
    drop(client);
    drop(listener);
}

#[test]
fn test_audit_large_attr_and_header_maps_and_edge_branches() {
    let audit: AuditPlugin = AuditPlugin::new(AuditConfig::default().with_mutations_only(false));
    let mut ctx_large: Context = Context::default();
    ctx_large
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/large".to_owned());
    for i in 0..8usize {
        ctx_large.set_attribute(format!("extra_{i}"), i);
        ctx_large
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-extra-{i}"), VecDeque::from([format!("val-{i}")]));
    }
    ctx_large.get_mut_request().get_mut_headers().insert(
        "x-request-id".to_owned(),
        VecDeque::from(["req-large-1".to_owned()]),
    );
    AuditPlugin::put_audit_start(&mut ctx_large, Instant::now());
    AuditPlugin::put_audit_start(&mut ctx_large, Instant::now());
    AuditPlugin::set_audit_actor(&mut ctx_large, "actor-large");
    AuditPlugin::set_audit_action(&mut ctx_large, "action-large");
    let rec_large: AuditRecord = audit.record_context(&ctx_large);
    assert_eq!(rec_large.get_actor(), "actor-large");
    assert_eq!(rec_large.get_action(), "action-large");
    assert_eq!(rec_large.get_request_id(), "req-large-1");

    let mut ctx_large_only_start: Context = Context::default();
    ctx_large_only_start
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/only-start".to_owned());
    ctx_large_only_start.get_mut_attributes().reserve(32);
    AuditPlugin::put_audit_start(&mut ctx_large_only_start, Instant::now());
    let rec_only: AuditRecord = audit.record_context(&ctx_large_only_start);
    assert_eq!(rec_only.get_actor(), "anonymous");
    assert_eq!(rec_only.get_action(), "");

    let mut ctx_large_no_actor: Context = Context::default();
    ctx_large_no_actor
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/no-actor".to_owned());
    for i in 0..9usize {
        ctx_large_no_actor.set_attribute(format!("k_{i}"), i);
    }
    let rec_no: AuditRecord = audit.record_context(&ctx_large_no_actor);
    assert_eq!(rec_no.get_actor(), "anonymous");

    let mut ctx_large_one_other: Context = Context::default();
    ctx_large_one_other
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/one-other".to_owned());
    ctx_large_one_other.get_mut_attributes().reserve(32);
    ctx_large_one_other.set_attribute("only_unrelated", 1usize);
    let rec_one_other: AuditRecord = audit.record_context(&ctx_large_one_other);
    assert_eq!(rec_one_other.get_actor(), "anonymous");

    let mut ctx_small_bad_types: Context = Context::default();
    ctx_small_bad_types
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/bad-types".to_owned());
    ctx_small_bad_types
        .get_mut_attributes()
        .insert(ATTR_AUDIT_START_MAP_KEY.to_owned(), Arc::new(1usize));
    ctx_small_bad_types
        .get_mut_attributes()
        .insert(ATTR_AUDIT_ACTOR_MAP_KEY.to_owned(), Arc::new(2usize));
    ctx_small_bad_types
        .get_mut_attributes()
        .insert(ATTR_AUDIT_ACTION_MAP_KEY.to_owned(), Arc::new(3usize));
    ctx_small_bad_types
        .get_mut_request()
        .get_mut_headers()
        .insert("x-request-id".to_owned(), VecDeque::new());
    let rec_bad: AuditRecord = audit.record_context(&ctx_small_bad_types);
    assert_eq!(rec_bad.get_actor(), "anonymous");
    assert_eq!(rec_bad.get_request_id(), "");
    AuditPlugin::put_audit_start(&mut ctx_small_bad_types, Instant::now());

    let mut ctx_small_miss: Context = Context::default();
    ctx_small_miss.set_attribute("unrelated", 1usize);
    ctx_small_miss
        .get_mut_request()
        .get_mut_headers()
        .insert("x-other".to_owned(), VecDeque::from(["v".to_owned()]));
    AuditPlugin::put_audit_start(&mut ctx_small_miss, Instant::now());
    let rec_miss: AuditRecord = audit.record_context(&ctx_small_miss);
    assert_eq!(rec_miss.get_request_id(), "");

    let root_excl: AuditPlugin = AuditPlugin::new(
        AuditConfig::default()
            .with_mutations_only(false)
            .with_exclude_prefixes(["/"]),
    );
    let mut req_root: Request = Request::default();
    req_root.set_path("/anything".to_owned());
    assert!(!root_excl.should_audit(&req_root));

    let root_incl: AuditPlugin = AuditPlugin::new(
        AuditConfig::default()
            .with_mutations_only(false)
            .with_include_prefixes(["/"]),
    );
    assert!(root_incl.should_audit(&req_root));

    let scoped_audit: AuditPlugin = AuditPlugin::new(
        AuditConfig::default()
            .with_mutations_only(false)
            .with_exclude_prefixes(["/healthz"])
            .with_include_prefixes(["/admin"])
            .with_capture_headers(["x-cap", "authorization"]),
    );
    let mut req_short: Request = Request::default();
    req_short.set_path("/a".to_owned());
    assert!(!scoped_audit.should_audit(&req_short));
    let mut req_mask_miss: Request = Request::default();
    req_mask_miss.set_path("/zzz/item".to_owned());
    assert!(!scoped_audit.should_audit(&req_mask_miss));
    let mut req_prefix_miss: Request = Request::default();
    req_prefix_miss.set_path("/about/item".to_owned());
    assert!(!scoped_audit.should_audit(&req_prefix_miss));
    let mut req_excl_miss: Request = Request::default();
    req_excl_miss.set_path("/help/item".to_owned());
    assert!(!scoped_audit.should_audit(&req_excl_miss));

    let mut ctx_small_cap: Context = Context::default();
    ctx_small_cap
        .get_mut_request()
        .set_path("/admin/1".to_owned());
    ctx_small_cap
        .get_mut_request()
        .get_mut_headers()
        .insert("x-cap".to_owned(), VecDeque::from(["val".to_owned()]));
    ctx_small_cap.get_mut_request().get_mut_headers().insert(
        "x-request-i1".to_owned(),
        VecDeque::from(["rid".to_owned()]),
    );
    ctx_small_cap.get_mut_request().get_mut_headers().insert(
        "authorization".to_owned(),
        VecDeque::from(["secret".to_owned()]),
    );
    let rec_sc: AuditRecord = scoped_audit.record_context(&ctx_small_cap);
    assert_eq!(rec_sc.get_request_id(), "");
    assert_eq!(rec_sc.get_headers().len(), 2);

    let mut ctx_small_empty_dq: Context = Context::default();
    ctx_small_empty_dq
        .get_mut_request()
        .set_path("/admin/2".to_owned());
    ctx_small_empty_dq
        .get_mut_request()
        .get_mut_headers()
        .insert("x-ca1".to_owned(), VecDeque::from(["val".to_owned()]));
    ctx_small_empty_dq
        .get_mut_request()
        .get_mut_headers()
        .insert("x-request-id".to_owned(), VecDeque::new());
    ctx_small_empty_dq
        .get_mut_request()
        .get_mut_headers()
        .insert("authorization".to_owned(), VecDeque::new());
    let rec_se: AuditRecord = scoped_audit.record_context(&ctx_small_empty_dq);
    assert_eq!(rec_se.get_request_id(), "");
    assert!(rec_se.get_headers().is_empty());

    let mut ctx_big: Context = Context::default();
    ctx_big
        .get_mut_request()
        .set_path(format!("/admin/{}", "p".repeat(300)));
    for i in 0..20usize {
        ctx_big.set_attribute(format!("k_{i}"), i);
        ctx_big
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["v".to_owned()]));
    }
    AuditPlugin::set_audit_actor(&mut ctx_big, "bob");
    AuditPlugin::set_audit_action(&mut ctx_big, "delete");
    ctx_big
        .get_mut_request()
        .get_mut_headers()
        .insert("x-cap".to_owned(), VecDeque::from(["ok".to_owned()]));
    ctx_big
        .get_mut_request()
        .get_mut_headers()
        .insert("authorization".to_owned(), VecDeque::new());
    ctx_big.get_mut_request().get_mut_headers().insert(
        "x-request-id".to_owned(),
        VecDeque::from(["big-rid".to_owned()]),
    );
    AuditPlugin::put_audit_start(&mut ctx_big, Instant::now());
    AuditPlugin::put_audit_start(&mut ctx_big, Instant::now());
    let rec_big: AuditRecord = scoped_audit.record_context(&ctx_big);
    assert_eq!(rec_big.get_actor(), "bob");
    assert_eq!(rec_big.get_action(), "delete");
    assert_eq!(
        AuditRecord::compute_record_hash(&rec_big),
        *rec_big.get_entry_hash()
    );
    assert!(AuditRecord::verify_audit_chain(&[rec_big]));

    let mut ctx_big_redact: Context = Context::default();
    ctx_big_redact
        .get_mut_request()
        .set_path("/admin/3".to_owned());
    for i in 0..5usize {
        ctx_big_redact
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["v".to_owned()]));
    }
    ctx_big_redact.get_mut_request().get_mut_headers().insert(
        "authorization".to_owned(),
        VecDeque::from(["secret".to_owned()]),
    );
    let rec_br: AuditRecord = scoped_audit.record_context(&ctx_big_redact);
    assert_eq!(rec_br.get_headers()[0].1, REDACTED_VALUE);
}

#[test]
fn test_audit_r88_slot_reuse_and_long_header_edges() {
    let mut ctx: Context = Context::default();
    AuditPlugin::set_audit_actor(&mut ctx, "alice");
    AuditPlugin::set_audit_actor(&mut ctx, "alice");
    AuditPlugin::set_audit_actor(&mut ctx, "bob");
    assert_eq!(
        ctx.try_get_attribute::<String, _>(ATTR_AUDIT_ACTOR)
            .as_deref(),
        Some("bob")
    );
    let shared_clone: ArcAnySendSync = ctx
        .get_attributes()
        .get(ATTR_AUDIT_ACTOR_MAP_KEY)
        .unwrap()
        .clone();
    AuditPlugin::set_audit_actor(&mut ctx, "carol");
    drop(shared_clone);
    assert_eq!(
        ctx.try_get_attribute::<String, _>(ATTR_AUDIT_ACTOR)
            .as_deref(),
        Some("carol")
    );
    ctx.get_mut_attributes()
        .insert(ATTR_AUDIT_ACTION_MAP_KEY.to_owned(), Arc::new(7u8));
    AuditPlugin::set_audit_action(&mut ctx, "create");
    assert_eq!(
        ctx.try_get_attribute::<String, _>(ATTR_AUDIT_ACTION)
            .as_deref(),
        Some("create")
    );
    let mut big_ctx: Context = Context::default();
    for i in 0..20usize {
        big_ctx.set_attribute(format!("k-{i}"), i);
    }
    AuditPlugin::set_audit_actor(&mut big_ctx, "big-a");
    AuditPlugin::set_audit_actor(&mut big_ctx, "big-b");
    assert_eq!(
        big_ctx
            .try_get_attribute::<String, _>(ATTR_AUDIT_ACTOR)
            .as_deref(),
        Some("big-b")
    );
    let long_hdr: String = format!("x-{}", "a".repeat(66));
    let mut cfg_long: AuditConfig = AuditConfig::default()
        .with_mutations_only(false)
        .with_capture_headers([long_hdr.as_str(), "x-ok"]);
    cfg_long.set_request_id_header(String::new());
    let plugin_long: AuditPlugin = AuditPlugin::new(cfg_long);
    let mut ctx_long_sm: Context = Context::default();
    ctx_long_sm.get_mut_request().set_path("/ok".to_owned());
    ctx_long_sm
        .get_mut_request()
        .get_mut_headers()
        .insert(long_hdr.clone(), VecDeque::from(["vlong".to_owned()]));
    let rec_sm: AuditRecord = plugin_long.record_context(&ctx_long_sm);
    assert_eq!(rec_sm.get_headers().len(), 1);
    let mut ctx_long_big: Context = Context::default();
    ctx_long_big.get_mut_request().set_path("/ok".to_owned());
    for i in 0..20usize {
        ctx_long_big
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-pad-{i}"), VecDeque::from(["p".to_owned()]));
    }
    ctx_long_big
        .get_mut_request()
        .get_mut_headers()
        .insert("x-ok".to_owned(), VecDeque::from(["plain".to_owned()]));
    let rec_lb: AuditRecord = plugin_long.record_context(&ctx_long_big);
    assert_eq!(rec_lb.get_headers()[0].1, "plain");
    let mut cfg_nocap: AuditConfig = AuditConfig::default().with_mutations_only(false);
    cfg_nocap.set_request_id_header(String::new());
    let plugin_nocap: AuditPlugin = AuditPlugin::new(cfg_nocap);
    let rec_nc: AuditRecord = plugin_nocap.record_context(&ctx_long_big);
    assert!(rec_nc.get_headers().is_empty());
    let cfg_nine: AuditConfig = AuditConfig::default()
        .with_mutations_only(false)
        .with_capture_headers([
            "authorization",
            "x-c1",
            "x-c2",
            "x-c3",
            "x-c4",
            "x-c5",
            "x-c6",
            "x-c7",
            "x-c8",
        ]);
    let plugin_nine: AuditPlugin = AuditPlugin::new(cfg_nine);
    let mut ctx_nine: Context = Context::default();
    ctx_nine.get_mut_request().set_path("/ok".to_owned());
    ctx_nine.get_mut_request().get_mut_headers().insert(
        "authorization".to_owned(),
        VecDeque::from(["tok".to_owned()]),
    );
    let rec_nine: AuditRecord = plugin_nine.record_context(&ctx_nine);
    assert_eq!(rec_nine.get_headers()[0].1, REDACTED_VALUE);
}
