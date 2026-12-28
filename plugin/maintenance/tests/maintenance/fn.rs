use super::*;

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

#[test]
fn test_maintenance_live_mode_switching_and_bypasses() {
    let config: MaintenanceConfig = MaintenanceConfig::default()
        .with_initial_mode(MaintenanceMode::Active)
        .with_exempt_paths(["/healthz"])
        .with_exempt_prefixes(["/ops"])
        .with_bypass_tokens("X-Maintenance-Bypass", ["secret-ops-key"]);
    let plugin: MaintenancePlugin = MaintenancePlugin::new(config);
    let mut get_req: Request = Request::default();
    get_req
        .set_method(Method::Get)
        .set_path("/api/orders".to_owned());
    let mut post_req: Request = Request::default();
    post_req
        .set_method(Method::Post)
        .set_path("/api/orders".to_owned());
    assert_eq!(plugin.evaluate(&get_req), MaintenanceDecision::Allow);
    assert_eq!(plugin.evaluate(&post_req), MaintenanceDecision::Allow);
    plugin.set_mode(MaintenanceMode::ReadOnly);
    assert_eq!(plugin.evaluate(&get_req), MaintenanceDecision::Allow);
    assert_eq!(
        plugin.evaluate(&post_req),
        MaintenanceDecision::RejectReadOnly
    );
    let mut bypass_post: Request = Request::default();
    bypass_post
        .set_method(Method::Post)
        .set_path("/api/orders".to_owned());
    put_req_header(&mut bypass_post, "x-maintenance-bypass", "secret-ops-key");
    assert_eq!(plugin.evaluate(&bypass_post), MaintenanceDecision::Bypassed);
    plugin.set_mode(MaintenanceMode::Maintenance);
    assert_eq!(
        plugin.evaluate(&get_req),
        MaintenanceDecision::RejectMaintenance
    );
    let mut health_req: Request = Request::default();
    health_req
        .set_method(Method::Get)
        .set_path("/healthz".to_owned());
    assert_eq!(plugin.evaluate(&health_req), MaintenanceDecision::Bypassed);
    let mut ops_req: Request = Request::default();
    ops_req
        .set_method(Method::Post)
        .set_path("/ops/status".to_owned());
    assert_eq!(plugin.evaluate(&ops_req), MaintenanceDecision::Bypassed);
    let wire: String = String::from_utf8(
        plugin
            .reject_wire(MaintenanceDecision::RejectMaintenance)
            .to_vec(),
    )
    .unwrap();
    assert!(wire.starts_with("HTTP/1.1 503"));
    let lower: String = wire.to_ascii_lowercase();
    assert!(lower.contains("retry-after:120") || lower.contains("retry-after: 120"));
}

#[test]
fn test_maintenance_config_builders_large_exempt_set_and_bypass_edges() {
    let paths: Vec<String> = (0..10usize).map(|i: usize| format!("/exact/{i}")).collect();
    let cfg: MaintenanceConfig = MaintenanceConfig::default()
        .with_initial_mode(MaintenanceMode::Maintenance)
        .with_exempt_paths(paths)
        .with_exempt_prefixes(["/", "ops/"])
        .with_retry_after_secs(None)
        .with_bodies("text/plain", b"down".to_vec(), b"ro".to_vec());
    let plugin: MaintenancePlugin = MaintenancePlugin::new(cfg);
    assert_eq!(plugin.get_config().get_content_type(), "text/plain");
    assert!(plugin.is_path_exempt("/exact/3"));
    assert!(plugin.is_path_exempt("/anything"));
    let ro_wire: String = String::from_utf8(
        plugin
            .reject_wire(MaintenanceDecision::RejectReadOnly)
            .to_vec(),
    )
    .unwrap();
    assert!(ro_wire.ends_with("ro"));
    assert!(!ro_wire.to_ascii_lowercase().contains("retry-after"));
    let mut no_prefix_paths: Vec<String> = (0..10usize).map(|i: usize| format!("/p/{i}")).collect();
    no_prefix_paths.push(String::new());
    let set_only: MaintenancePlugin = MaintenancePlugin::new(
        MaintenanceConfig::default()
            .with_initial_mode(MaintenanceMode::Maintenance)
            .with_exempt_paths(no_prefix_paths)
            .with_bypass_tokens("   ", ["secret"]),
    );
    assert!(set_only.is_path_exempt("/p/0"));
    assert!(!set_only.is_path_exempt("/miss"));
    let mut req: Request = Request::default();
    req.set_method(Method::Get).set_path("/miss".to_owned());
    assert!(!set_only.has_valid_bypass_token(&req));
    let no_tokens: MaintenancePlugin = MaintenancePlugin::new(
        MaintenanceConfig::default()
            .with_initial_mode(MaintenanceMode::ReadOnly)
            .with_exempt_prefixes(["ops"]),
    );
    assert!(!no_tokens.has_valid_bypass_token(&req));
    assert!(no_tokens.is_path_exempt("/ops"));
    assert!(no_tokens.is_path_exempt("/ops/info"));
    assert!(!no_tokens.is_path_exempt("/opsv2"));
    assert!(!no_tokens.is_path_exempt("/other"));
    for method in [Method::Get, Method::Head, Method::Options] {
        let mut ro_req: Request = Request::default();
        ro_req.set_method(method).set_path("/api".to_owned());
        assert_eq!(no_tokens.evaluate(&ro_req), MaintenanceDecision::Allow);
    }
    let with_token: MaintenancePlugin = MaintenancePlugin::new(
        MaintenanceConfig::default()
            .with_initial_mode(MaintenanceMode::Maintenance)
            .with_bypass_tokens("X-Bypass", ["secret-123"]),
    );
    assert!(!with_token.has_valid_bypass_token(&req));
    let mut other_hdr: Request = Request::default();
    other_hdr
        .set_method(Method::Get)
        .set_path("/api".to_owned());
    put_req_header(&mut other_hdr, "x-other", "val");
    assert!(!with_token.has_valid_bypass_token(&other_hdr));
    let mut empty_dq: Request = Request::default();
    empty_dq.set_method(Method::Get).set_path("/api".to_owned());
    let _: Option<VecDeque<String>> = empty_dq
        .get_mut_headers()
        .insert("x-bypass".to_owned(), VecDeque::new());
    assert!(!with_token.has_valid_bypass_token(&empty_dq));
    let mut wrong_len: Request = Request::default();
    wrong_len
        .set_method(Method::Get)
        .set_path("/api".to_owned());
    put_req_header(&mut wrong_len, "x-bypass", "short");
    assert!(!with_token.has_valid_bypass_token(&wrong_len));
    let mut wrong_val: Request = Request::default();
    wrong_val
        .set_method(Method::Get)
        .set_path("/api".to_owned());
    put_req_header(&mut wrong_val, "x-bypass", "secret-999");
    assert!(!with_token.has_valid_bypass_token(&wrong_val));
}

async fn make_test_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

#[tokio::test]
async fn test_maintenance_global_singleton_and_hook() {
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    assert!(MaintenancePlugin::get().is_none());
    assert!(!MaintenancePlugin::switch_global_mode(
        MaintenanceMode::Maintenance
    ));
    assert_eq!(
        MaintenanceHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let hook_uninit: MaintenanceHook = MaintenanceHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let _: &MaintenancePlugin = MaintenancePlugin::init(
        MaintenanceConfig::default()
            .with_initial_mode(MaintenanceMode::Active)
            .with_exempt_paths(["/ok"]),
    );
    assert!(MaintenancePlugin::get().is_some());
    let mut active_ctx: Context = Context::default();
    active_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/write".to_owned());
    assert_eq!(
        MaintenanceHook::try_handle_sync(&mut stream, &mut active_ctx),
        Some(Status::Continue)
    );
    let active_hook: MaintenanceHook = MaintenanceHook::new(&mut stream, &mut active_ctx).await;
    assert_eq!(
        active_hook.handle(&mut stream, &mut active_ctx).await,
        Status::Continue
    );
    assert!(MaintenancePlugin::switch_global_mode(
        MaintenanceMode::ReadOnly
    ));
    let mut stashed_ctx: Context = Context::default();
    stashed_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/write".to_owned());
    assert_eq!(
        MaintenanceHook::try_handle_sync(&mut stream, &mut stashed_ctx),
        None
    );
    let stashed_hook: MaintenanceHook = MaintenanceHook::new(&mut stream, &mut stashed_ctx).await;
    assert_eq!(
        stashed_hook.handle(&mut stream, &mut stashed_ctx).await,
        Status::Reject
    );
    assert!(MaintenancePlugin::switch_global_mode(
        MaintenanceMode::Maintenance
    ));
    let mut direct_reject_ctx: Context = Context::default();
    direct_reject_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/blocked".to_owned());
    let direct_hook: MaintenanceHook =
        MaintenanceHook::new(&mut stream, &mut direct_reject_ctx).await;
    assert_eq!(
        direct_hook
            .handle(&mut stream, &mut direct_reject_ctx)
            .await,
        Status::Reject
    );
    let mut exempt_ctx: Context = Context::default();
    exempt_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/ok".to_owned());
    assert_eq!(
        MaintenanceHook::try_handle_sync(&mut stream, &mut exempt_ctx),
        Some(Status::Continue)
    );
    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/api", "/api"));
    assert!(path_matches_prefix("/api/v1", "/api"));
    assert!(!path_matches_prefix("/a", "/api"));
    assert!(!path_matches_prefix("/apix", "/api"));
    assert!(!path_matches_prefix("/apx", "/api"));
    assert!(!path_matches_prefix("/xpi", "/api"));
    assert!(constant_time_eq(
        b"0123456789abcdef0123456789abcdef_tail",
        b"0123456789abcdef0123456789abcdef_tail"
    ));
    assert!(!constant_time_eq(
        b"0123456789abcdef0123456789abcdef_tail",
        b"0123456789abcdef0123456789abcdef_diff"
    ));
    assert!(!constant_time_eq(
        b"0123456789abcdef0123456789abcdef",
        b"X123456789abcdef0123456789abcdef"
    ));
    assert!(!constant_time_eq(
        b"0123456789abcdef0123456789abcdef",
        b"0123456789abcdefX123456789abcdef"
    ));
    let mut slot_ctx: Context = Context::default();
    assert!(take_reject_decision(&mut slot_ctx).is_none());
    stash_reject_decision(&mut slot_ctx, MaintenanceDecision::RejectReadOnly);
    stash_reject_decision(&mut slot_ctx, MaintenanceDecision::RejectMaintenance);
    assert_eq!(
        take_reject_decision(&mut slot_ctx),
        Some(MaintenanceDecision::RejectMaintenance)
    );
    assert!(take_reject_decision(&mut slot_ctx).is_none());
    let shared_slot: ArcAnySendSync = Arc::clone(
        slot_ctx
            .get_attributes()
            .get(ATTR_MAINTENANCE_REJECT_MAP_KEY)
            .unwrap(),
    );
    stash_reject_decision(&mut slot_ctx, MaintenanceDecision::RejectReadOnly);
    drop(shared_slot);
    let shared_slot2: ArcAnySendSync = Arc::clone(
        slot_ctx
            .get_attributes()
            .get(ATTR_MAINTENANCE_REJECT_MAP_KEY)
            .unwrap(),
    );
    assert_eq!(
        take_reject_decision(&mut slot_ctx),
        Some(MaintenanceDecision::RejectReadOnly)
    );
    drop(shared_slot2);
    let _: Option<ArcAnySendSync> = slot_ctx
        .get_mut_attributes()
        .insert(ATTR_MAINTENANCE_REJECT_MAP_KEY.to_owned(), Arc::new(9u32));
    stash_reject_decision(&mut slot_ctx, MaintenanceDecision::RejectMaintenance);
    let _: Option<ArcAnySendSync> = slot_ctx
        .get_mut_attributes()
        .insert(ATTR_MAINTENANCE_REJECT_MAP_KEY.to_owned(), Arc::new(9u32));
    assert!(take_reject_decision(&mut slot_ctx).is_none());

    let mut ctx_small_miss: Context = Context::default();
    ctx_small_miss.set_attribute("other", 1usize);
    assert!(take_reject_decision(&mut ctx_small_miss).is_none());
    stash_reject_decision(&mut ctx_small_miss, MaintenanceDecision::RejectMaintenance);
    assert_eq!(
        take_reject_decision(&mut ctx_small_miss),
        Some(MaintenanceDecision::RejectMaintenance)
    );

    let mut ctx_large: Context = Context::default();
    for i in 0..9usize {
        ctx_large.set_attribute(format!("k_{i}"), i);
    }
    assert!(take_reject_decision(&mut ctx_large).is_none());
    stash_reject_decision(&mut ctx_large, MaintenanceDecision::RejectReadOnly);
    stash_reject_decision(&mut ctx_large, MaintenanceDecision::RejectMaintenance);
    assert_eq!(
        take_reject_decision(&mut ctx_large),
        Some(MaintenanceDecision::RejectMaintenance)
    );

    let bypass_plugin: MaintenancePlugin = MaintenancePlugin::new(
        MaintenanceConfig::default()
            .with_initial_mode(MaintenanceMode::Maintenance)
            .with_bypass_tokens("x-bypass", ["0123456789abcdef012345"]),
    );
    let mut req_large_hit: Request = Request::default();
    for i in 0..20usize {
        req_large_hit
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["v".to_owned()]));
    }
    assert!(!bypass_plugin.has_valid_bypass_token(&req_large_hit));
    req_large_hit.get_mut_headers().insert(
        "x-bypass".to_owned(),
        VecDeque::from(["0123456789abcdef012345".to_owned()]),
    );
    assert!(bypass_plugin.has_valid_bypass_token(&req_large_hit));
    let mut req_small_miss: Request = Request::default();
    req_small_miss
        .get_mut_headers()
        .insert("x-other".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(!bypass_plugin.has_valid_bypass_token(&req_small_miss));
    req_small_miss
        .get_mut_headers()
        .insert("x-bypas1".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(!bypass_plugin.has_valid_bypass_token(&req_small_miss));

    let empty_ex: MaintenancePlugin = MaintenancePlugin::new(
        MaintenanceConfig::default().with_initial_mode(MaintenanceMode::Maintenance),
    );
    assert!(!empty_ex.is_path_exempt("/any"));

    let root_ex: MaintenancePlugin = MaintenancePlugin::new(
        MaintenanceConfig::default()
            .with_initial_mode(MaintenanceMode::Maintenance)
            .with_exempt_paths(["/"])
            .with_exempt_prefixes(["/"]),
    );
    assert!(root_ex.is_path_exempt("/"));

    let pfx_only: MaintenancePlugin = MaintenancePlugin::new(
        MaintenanceConfig::default()
            .with_initial_mode(MaintenanceMode::Maintenance)
            .with_exempt_paths(["/healthz"])
            .with_exempt_prefixes(["/admin"]),
    );
    assert!(!pfx_only.is_path_exempt("/"));
    assert!(!pfx_only.is_path_exempt("/zzz"));
    assert!(!pfx_only.is_path_exempt("/help"));
    assert!(!pfx_only.is_path_exempt("/about"));
    assert!(!pfx_only.is_path_exempt("/hellozz"));

    let long_exempt: String = format!("/{}", "a".repeat(66));
    let long_miss: String = format!("/{}", "b".repeat(66));
    let len_mask_plugin: MaintenancePlugin = MaintenancePlugin::new(
        MaintenanceConfig::default()
            .with_initial_mode(MaintenanceMode::Maintenance)
            .with_exempt_paths(["/a", "/abcdef", long_exempt.as_str()]),
    );
    assert!(len_mask_plugin.is_path_exempt(&long_exempt));
    assert!(!len_mask_plugin.is_path_exempt(&long_miss));
    assert!(!len_mask_plugin.is_path_exempt("/abc"));

    let large_exempt_paths: Vec<String> =
        (0..12usize).map(|i: usize| format!("/ex-{i:02}")).collect();
    let large_ex_plugin: MaintenancePlugin = MaintenancePlugin::new(
        MaintenanceConfig::default()
            .with_initial_mode(MaintenanceMode::Maintenance)
            .with_exempt_paths(large_exempt_paths),
    );
    assert!(large_ex_plugin.is_path_exempt("/ex-05"));
    assert!(!large_ex_plugin.is_path_exempt("/ex-99"));
    assert!(!large_ex_plugin.is_path_exempt("/zz-99"));

    let mut ctx_large: Context = Context::default();
    for i in 0..20usize {
        ctx_large.set_attribute(format!("k_{i}"), i);
    }
    assert!(take_reject_decision(&mut ctx_large).is_none());
    stash_reject_decision(&mut ctx_large, MaintenanceDecision::RejectMaintenance);
    stash_reject_decision(&mut ctx_large, MaintenanceDecision::RejectReadOnly);
    assert_eq!(
        take_reject_decision(&mut ctx_large),
        Some(MaintenanceDecision::RejectReadOnly)
    );
    assert!(!constant_time_eq(b"abc", b"abcd"));
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(constant_time_eq(b"abcd", b"abcd"));
    assert!(!constant_time_eq(b"abcd", b"abce"));
    assert!(constant_time_eq(b"abcdefg", b"abcdefg"));
    assert!(!constant_time_eq(b"abcdefg", b"abcdefx"));
    assert!(constant_time_eq(b"abcdefgh", b"abcdefgh"));
    assert!(!constant_time_eq(b"abcdefgh", b"abcdefgx"));
    assert!(constant_time_eq(b"abcdefghijkl", b"abcdefghijkl"));
    assert!(!constant_time_eq(b"abcdefghijkl", b"abcdefghijkx"));
    let mut ctx_same_len_attr: Context = Context::default();
    let dummy_attr_key: String = "x".repeat(ATTR_MAINTENANCE_REJECT_MAP_KEY.len());
    ctx_same_len_attr
        .get_mut_attributes()
        .insert(dummy_attr_key, Arc::new(1u8));
    assert!(take_reject_decision(&mut ctx_same_len_attr).is_none());
    stash_reject_decision(
        &mut ctx_same_len_attr,
        MaintenanceDecision::RejectMaintenance,
    );
    assert_eq!(
        take_reject_decision(&mut ctx_same_len_attr),
        Some(MaintenanceDecision::RejectMaintenance)
    );
    let long_tok: String = "T".repeat(70);
    let multi_tok_plugin: MaintenancePlugin = MaintenancePlugin::new(
        MaintenanceConfig::default()
            .with_initial_mode(MaintenanceMode::Maintenance)
            .with_exempt_paths(["/", "/abx"])
            .with_bypass_tokens("x-bypass", ["0123456789", "abcde", long_tok.as_str()]),
    );
    assert!(multi_tok_plugin.is_path_exempt("/"));
    assert!(!multi_tok_plugin.is_path_exempt(""));
    assert!(!multi_tok_plugin.is_path_exempt("x"));
    assert!(!multi_tok_plugin.is_path_exempt("/zbx"));
    assert!(!multi_tok_plugin.is_path_exempt("/abz"));
    let mut req_tok: Request = Request::default();
    req_tok
        .get_mut_headers()
        .insert("x-bypass".to_owned(), VecDeque::from(["1234".to_owned()]));
    assert!(!multi_tok_plugin.has_valid_bypass_token(&req_tok));
    req_tok
        .get_mut_headers()
        .insert("x-bypass".to_owned(), VecDeque::from(["Z".repeat(72)]));
    assert!(!multi_tok_plugin.has_valid_bypass_token(&req_tok));
    req_tok.get_mut_headers().insert(
        "x-bypass".to_owned(),
        VecDeque::from(["1234567".to_owned()]),
    );
    assert!(!multi_tok_plugin.has_valid_bypass_token(&req_tok));
    req_tok
        .get_mut_headers()
        .insert("x-bypass".to_owned(), VecDeque::from(["abcde".to_owned()]));
    assert!(multi_tok_plugin.has_valid_bypass_token(&req_tok));
    req_tok
        .get_mut_headers()
        .insert("x-bypass".to_owned(), VecDeque::from([long_tok.clone()]));
    assert!(multi_tok_plugin.has_valid_bypass_token(&req_tok));
    req_tok
        .get_mut_headers()
        .insert("x-bypass".to_owned(), VecDeque::from(["U".repeat(70)]));
    assert!(!multi_tok_plugin.has_valid_bypass_token(&req_tok));
}
