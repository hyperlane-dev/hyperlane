use super::*;

async fn make_connected_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let client: TcpStream = TcpStream::connect(addr).await.expect("connect");
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.expect("accept");
    let stream: Stream = Stream::new(server, RequestConfig::low_security(), false);
    (stream, client)
}

fn make_ctx(method: Method, path: &str) -> Context {
    let mut ctx: Context = Context::default();
    let _: &mut Request = ctx
        .get_mut_request()
        .set_method(method)
        .set_path(path.to_owned())
        .set_version(HttpVersion::Http1_1);
    let _: &mut Response = ctx
        .get_mut_response()
        .set_status_code(200)
        .set_reason_phrase("OK")
        .set_body(b"payload");
    ctx
}

fn insert_req_header(ctx: &mut Context, name: &str, value: &str) {
    let mut queue: VecDeque<String> = VecDeque::new();
    queue.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(name.to_owned(), queue);
}

fn insert_req_query(ctx: &mut Context, name: &str, value: &str) {
    let mut queue: VecDeque<String> = VecDeque::new();
    queue.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_querys()
        .insert(name.to_owned(), queue);
}

#[test]
fn test_config_validation_and_error_display() {
    let err_path: RequestCoalesceError = RequestCoalesceError::InvalidPathRule("bad".to_owned());
    assert!(err_path.to_string().contains("bad"));
    let err_hdr: RequestCoalesceError = RequestCoalesceError::InvalidHeaderName("bad!".to_owned());
    assert!(err_hdr.to_string().contains("bad!"));
    let err_mask: RequestCoalesceError = RequestCoalesceError::InvalidMethodMask;
    assert!(!err_mask.to_string().is_empty());
    let err_cap: RequestCoalesceError = RequestCoalesceError::InvalidMaxInflightKeys;
    assert!(!err_cap.to_string().is_empty());
    let err_status: RequestCoalesceError = RequestCoalesceError::InvalidOverflowStatus(200);
    assert!(err_status.to_string().contains("200"));
    let err_val: RequestCoalesceError = RequestCoalesceError::InvalidHeaderValue("".to_owned());
    assert!(!err_val.to_string().is_empty());
    let err_init: RequestCoalesceError = RequestCoalesceError::AlreadyInitialized;
    assert!(!err_init.to_string().is_empty());
    let mut zero_mask: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = zero_mask.set_allowed_methods_mask(0);
    assert_eq!(
        RequestCoalesceEngine::new(zero_mask).err(),
        Some(RequestCoalesceError::InvalidMethodMask)
    );
    let mut bad_mask: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = bad_mask.set_allowed_methods_mask(0x80);
    assert_eq!(
        RequestCoalesceEngine::new(bad_mask).err(),
        Some(RequestCoalesceError::InvalidMethodMask)
    );
    let mut zero_cap: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = zero_cap.set_max_inflight_keys(0);
    assert_eq!(
        RequestCoalesceEngine::new(zero_cap).err(),
        Some(RequestCoalesceError::InvalidMaxInflightKeys)
    );
    let mut bad_status_low: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = bad_status_low.set_overflow_status(200);
    assert_eq!(
        RequestCoalesceEngine::new(bad_status_low).err(),
        Some(RequestCoalesceError::InvalidOverflowStatus(200))
    );
    let mut bad_status_high: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = bad_status_high.set_overflow_status(600);
    assert_eq!(
        RequestCoalesceEngine::new(bad_status_high).err(),
        Some(RequestCoalesceError::InvalidOverflowStatus(600))
    );
    let mut empty_ct: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = empty_ct.set_overflow_content_type("   ".to_owned());
    assert!(matches!(
        RequestCoalesceEngine::new(empty_ct).err(),
        Some(RequestCoalesceError::InvalidHeaderValue(_))
    ));
    let mut ctl_ct: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig =
        ctl_ct.set_overflow_content_type("text/plain\r\n".to_owned());
    assert!(matches!(
        RequestCoalesceEngine::new(ctl_ct).err(),
        Some(RequestCoalesceError::InvalidHeaderValue(_))
    ));
    let mut del_ct: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = del_ct.set_overflow_content_type("text/\x7f".to_owned());
    assert!(matches!(
        RequestCoalesceEngine::new(del_ct).err(),
        Some(RequestCoalesceError::InvalidHeaderValue(_))
    ));
    let mut tab_ct: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig =
        tab_ct.set_overflow_content_type("text/plain;\tutf-8".to_owned());
    assert!(RequestCoalesceEngine::new(tab_ct).is_ok());
    let mut empty_vary: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = empty_vary.set_vary_headers(vec!["".to_owned()]);
    assert!(matches!(
        RequestCoalesceEngine::new(empty_vary).err(),
        Some(RequestCoalesceError::InvalidHeaderName(_))
    ));
    let mut bad_vary: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = bad_vary.set_vary_headers(vec!["Bad Header".to_owned()]);
    assert!(matches!(
        RequestCoalesceEngine::new(bad_vary).err(),
        Some(RequestCoalesceError::InvalidHeaderName(_))
    ));
    let mut bad_tenant: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = bad_tenant.set_tenant_header(Some("bad:hdr".to_owned()));
    assert!(matches!(
        RequestCoalesceEngine::new(bad_tenant).err(),
        Some(RequestCoalesceError::InvalidHeaderName(_))
    ));
    let mut empty_path: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = empty_path.set_excluded_paths(vec!["".to_owned()]);
    assert!(matches!(
        RequestCoalesceEngine::new(empty_path).err(),
        Some(RequestCoalesceError::InvalidPathRule(_))
    ));
    let mut no_slash_path: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = no_slash_path.set_excluded_paths(vec!["api".to_owned()]);
    assert!(matches!(
        RequestCoalesceEngine::new(no_slash_path).err(),
        Some(RequestCoalesceError::InvalidPathRule(_))
    ));
    let mut query_path: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = query_path.set_excluded_paths(vec!["/api?x=1".to_owned()]);
    assert!(matches!(
        RequestCoalesceEngine::new(query_path).err(),
        Some(RequestCoalesceError::InvalidPathRule(_))
    ));
    let mut hash_path: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = hash_path.set_excluded_paths(vec!["/api#frag".to_owned()]);
    assert!(matches!(
        RequestCoalesceEngine::new(hash_path).err(),
        Some(RequestCoalesceError::InvalidPathRule(_))
    ));
    let mut ctl_path: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = ctl_path.set_excluded_paths(vec!["/api test".to_owned()]);
    assert!(matches!(
        RequestCoalesceEngine::new(ctl_path).err(),
        Some(RequestCoalesceError::InvalidPathRule(_))
    ));
    let mut del_path: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = del_path.set_excluded_paths(vec!["/api\x7f".to_owned()]);
    assert!(matches!(
        RequestCoalesceEngine::new(del_path).err(),
        Some(RequestCoalesceError::InvalidPathRule(_))
    ));
    let mut bad_prefix: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig =
        bad_prefix.set_excluded_prefixes(vec!["no-slash".to_owned()]);
    assert!(matches!(
        RequestCoalesceEngine::new(bad_prefix).err(),
        Some(RequestCoalesceError::InvalidPathRule(_))
    ));
    assert_eq!(normalize_path_rule("/api/v1/").expect("norm"), "/api/v1");
    assert_eq!(normalize_path_rule("///").expect("root"), "/");
    assert_eq!(normalize_path_rule("/").expect("single root"), "/");
}

#[test]
fn test_presets_methods_status_and_helpers() {
    let presets: [RequestCoalescePreset; 5] = [
        RequestCoalescePreset::CdnOriginShield,
        RequestCoalescePreset::ApiReadHeavy,
        RequestCoalescePreset::StrictSingleflight,
        RequestCoalescePreset::MicroCacheBurst,
        RequestCoalescePreset::MonitorAudit,
    ];
    for preset in presets {
        let engine: RequestCoalesceEngine = RequestCoalesceEngine::from_preset(preset);
        assert_eq!(engine.stats().get_total_requests(), 0);
    }
    assert_eq!(method_bit(&Method::Get), METHOD_MASK_GET);
    assert_eq!(method_bit(&Method::Head), METHOD_MASK_HEAD);
    assert_eq!(method_bit(&Method::Options), METHOD_MASK_OPTIONS);
    assert_eq!(method_bit(&Method::Post), METHOD_MASK_POST);
    assert_eq!(method_bit(&Method::Delete), 0);
    assert_eq!(
        overflow_reason_phrase(STATUS_SERVICE_UNAVAILABLE),
        REASON_SERVICE_UNAVAILABLE
    );
    assert_eq!(
        overflow_reason_phrase(STATUS_TOO_MANY_REQUESTS),
        REASON_TOO_MANY_REQUESTS
    );
    assert_eq!(overflow_reason_phrase(500), REASON_COALESCE_OVERFLOW);
    assert!(status_is_shareable(
        CoalesceStatusPolicy::CacheableOnly,
        200
    ));
    assert!(!status_is_shareable(
        CoalesceStatusPolicy::CacheableOnly,
        500
    ));
    assert!(status_is_shareable(CoalesceStatusPolicy::SuccessOnly, 206));
    assert!(!status_is_shareable(CoalesceStatusPolicy::SuccessOnly, 404));
    assert!(status_is_shareable(
        CoalesceStatusPolicy::AllNonServerError,
        418
    ));
    assert!(!status_is_shareable(
        CoalesceStatusPolicy::AllNonServerError,
        503
    ));
    assert!(status_is_shareable(CoalesceStatusPolicy::AllStatuses, 503));
    assert!(!status_is_shareable(CoalesceStatusPolicy::AllStatuses, 99));
    let mut stack: [MaybeUninit<u8>; DECIMAL_STACK_CAP] =
        [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    assert_eq!(format_usize_stack(0, &mut stack), "0");
    assert_eq!(format_usize_stack(12345, &mut stack), "12345");
}

#[test]
fn test_simd_swar_cache_control_scanner() {
    assert!(!has_no_cache_or_no_store_directive(b"short"));
    assert!(has_no_cache_or_no_store_directive(b"no-cache"));
    assert!(has_no_cache_or_no_store_directive(b"NO-STORE"));
    assert!(has_no_cache_or_no_store_directive(
        b"no-cache=\"Set-Cookie\""
    ));
    assert!(has_no_cache_or_no_store_directive(
        b"public, max-age=3600, must-revalidate, NO-CACHE"
    ));
    assert!(has_no_cache_or_no_store_directive(
        b"public, max-age=3600, s-maxage=7200, no-store, private"
    ));
    assert!(has_no_cache_or_no_store_directive(b"private,\tno-cache"));
    assert!(!has_no_cache_or_no_store_directive(
        b"public, max-age=3600, immutable, s-maxage=86400"
    ));
    assert!(!has_no_cache_or_no_store_directive(
        b"x-no-cache, no-cache-extra, max-age=10, no-tr"
    ));
    assert!(!has_no_cache_or_no_store_directive(
        b"not-real, public, max-age=60"
    ));
    assert_eq!(find_next_ascii_n_swar(b"abcdefgh12345678", 0), None);
    assert_eq!(find_next_ascii_n_swar(b"abcdefgh1234N678", 0), Some(12));
    assert_eq!(find_next_ascii_n_swar(b"abcdeN", 0), Some(5));
    assert_eq!(find_next_ascii_n_swar(b"abcdef", 0), None);
}

#[test]
fn test_path_tables_and_composite_key() {
    let small: ExactPathTable =
        ExactPathTable::compile(vec!["/health".to_owned(), "/live".to_owned()]);
    assert!(small.contains("/health"));
    assert!(!small.contains("/other"));
    let mut many_paths: Vec<String> = Vec::new();
    let mut idx: usize = 0;
    while idx < 20 {
        many_paths.push(format!("/p{idx}"));
        idx += 1;
    }
    let large: ExactPathTable = ExactPathTable::compile(many_paths);
    assert!(large.contains("/p19"));
    assert!(!large.contains("/missing"));
    let root_pref: PrefixExclusionTable = PrefixExclusionTable::compile(vec!["/".to_owned()]);
    assert!(root_pref.matches("/anything"));
    let pref: PrefixExclusionTable =
        PrefixExclusionTable::compile(vec!["/admin".to_owned(), "/admin/secret".to_owned()]);
    assert!(pref.matches("/admin"));
    assert!(pref.matches("/admin/users"));
    assert!(!pref.matches("/administrator"));
    assert!(!pref.matches("/"));
    assert!(!pref.matches("/public"));
    let mut ctx_a: Context = make_ctx(Method::Get, "/items");
    insert_req_query(&mut ctx_a, "b", "2");
    insert_req_query(&mut ctx_a, "a", "1");
    insert_req_header(&mut ctx_a, "accept-encoding", "gzip");
    insert_req_header(&mut ctx_a, "x-tenant", "acme");
    let mut ctx_b: Context = make_ctx(Method::Get, "/items");
    insert_req_query(&mut ctx_b, "a", "1");
    insert_req_query(&mut ctx_b, "b", "2");
    insert_req_header(&mut ctx_b, "accept-encoding", "gzip");
    insert_req_header(&mut ctx_b, "x-tenant", "acme");
    let vary: Vec<String> = vec!["accept-encoding".to_owned(), "accept".to_owned()];
    let key_a: (u64, Vec<u8>) =
        build_composite_key(ctx_a.get_request(), true, &vary, Some("x-tenant"));
    let key_b: (u64, Vec<u8>) =
        build_composite_key(ctx_b.get_request(), true, &vary, Some("x-tenant"));
    assert_eq!(key_a, key_b);
    let ctx_c: Context = make_ctx(Method::Get, "/items");
    let key_c: (u64, Vec<u8>) =
        build_composite_key(ctx_c.get_request(), false, &vary, Some("x-tenant"));
    assert_ne!(key_a.0, key_c.0);
    let key_no_query: (u64, Vec<u8>) = build_composite_key(ctx_c.get_request(), true, &[], None);
    assert_ne!(key_no_query.0, 0);
}

#[test]
fn test_slot_reuse_and_sync_bypass_paths() {
    let mut cfg: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = cfg
        .set_excluded_paths(vec!["/health".to_owned()])
        .set_excluded_prefixes(vec!["/private".to_owned()]);
    let engine: RequestCoalesceEngine = RequestCoalesceEngine::new(cfg).expect("engine");
    let mut ctx: Context = make_ctx(Method::Get, "/items");
    let _: &mut Context = ctx.set_attribute("unrelated.key", 42usize);
    write_summary_in_place(
        &mut ctx,
        RequestCoalesceDecision::BypassDisabled,
        COALESCE_STATUS_BYPASS,
        0,
        0,
        SUMMARY_FLAG_BYPASSED,
    );
    write_summary_in_place(
        &mut ctx,
        RequestCoalesceDecision::BypassDisabled,
        COALESCE_STATUS_BYPASS,
        0,
        0,
        SUMMARY_FLAG_BYPASSED,
    );
    stash_state_reusing_slot(
        &mut ctx,
        RequestCoalesceState {
            leader_guard: None,
            status_label: COALESCE_STATUS_BYPASS,
            stamp_response: false,
        },
    );
    stash_state_reusing_slot(
        &mut ctx,
        RequestCoalesceState {
            leader_guard: None,
            status_label: COALESCE_STATUS_BYPASS,
            stamp_response: false,
        },
    );
    let mut disabled_cfg: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = disabled_cfg.set_enabled(false);
    let disabled: RequestCoalesceEngine =
        RequestCoalesceEngine::new(disabled_cfg).expect("disabled");
    let mut d_ctx: Context = make_ctx(Method::Get, "/items");
    assert_eq!(
        disabled.process_request_sync(&mut d_ctx),
        Some(Status::Continue)
    );
    let d_summary: RequestCoalesceSummary = disabled.evaluate_response(&mut d_ctx);
    assert_eq!(
        d_summary.get_decision(),
        RequestCoalesceDecision::BypassDisabled
    );
    assert!(matches!(
        disabled.evaluate_request_ingress(&mut d_ctx),
        RequestIngressAction::SyncContinue
    ));
    let mut m_ctx: Context = make_ctx(Method::Post, "/items");
    assert_eq!(
        engine.process_request_sync(&mut m_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        RequestCoalescePlugin::summary(&m_ctx)
            .expect("summary")
            .get_decision(),
        RequestCoalesceDecision::BypassMethod
    );
    let mut ep_ctx: Context = make_ctx(Method::Get, "/health");
    assert_eq!(
        engine.process_request_sync(&mut ep_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        RequestCoalescePlugin::summary(&ep_ctx)
            .expect("summary")
            .get_decision(),
        RequestCoalesceDecision::BypassExcludedPath
    );
    let mut pref_ctx: Context = make_ctx(Method::Get, "/private/doc");
    assert_eq!(
        engine.process_request_sync(&mut pref_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        RequestCoalescePlugin::summary(&pref_ctx)
            .expect("summary")
            .get_decision(),
        RequestCoalesceDecision::BypassExcludedPath
    );
    let mut auth_ctx: Context = make_ctx(Method::Get, "/items");
    insert_req_header(&mut auth_ctx, AUTHORIZATION, "Bearer tok");
    assert_eq!(
        engine.process_request_sync(&mut auth_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        RequestCoalescePlugin::summary(&auth_ctx)
            .expect("summary")
            .get_decision(),
        RequestCoalesceDecision::BypassAuthOrCookie
    );
    let mut ck_ctx: Context = make_ctx(Method::Get, "/items");
    insert_req_header(&mut ck_ctx, COOKIE, "sid=1");
    assert_eq!(
        engine.process_request_sync(&mut ck_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        RequestCoalescePlugin::summary(&ck_ctx)
            .expect("summary")
            .get_decision(),
        RequestCoalesceDecision::BypassAuthOrCookie
    );
    let mut cc_ctx: Context = make_ctx(Method::Get, "/items");
    insert_req_header(&mut cc_ctx, CACHE_CONTROL, "public, no-cache");
    assert_eq!(
        engine.process_request_sync(&mut cc_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        RequestCoalescePlugin::summary(&cc_ctx)
            .expect("summary")
            .get_decision(),
        RequestCoalesceDecision::BypassCacheControl
    );
    let mut cc_ok_ctx: Context = make_ctx(Method::Get, "/items");
    insert_req_header(&mut cc_ok_ctx, CACHE_CONTROL, "public, max-age=60");
    assert_eq!(
        engine.process_request_sync(&mut cc_ok_ctx),
        Some(Status::Continue)
    );
    let _: RequestCoalesceSummary = engine.evaluate_response(&mut cc_ok_ctx);
    let mut manual_ctx: Context = make_ctx(Method::Get, "/items");
    RequestCoalescePlugin::bypass_request(&mut manual_ctx);
    assert_eq!(
        engine.process_request_sync(&mut manual_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        RequestCoalescePlugin::summary(&manual_ctx)
            .expect("summary")
            .get_decision(),
        RequestCoalesceDecision::BypassManual
    );
    let manual_resp: RequestCoalesceSummary = engine.evaluate_response(&mut manual_ctx);
    assert_eq!(
        manual_resp.get_decision(),
        RequestCoalesceDecision::BypassManual
    );
    assert_eq!(
        manual_ctx
            .get_response()
            .try_get_header_front(HEADER_COALESCE_STATUS)
            .as_deref(),
        Some(COALESCE_STATUS_BYPASS)
    );
    let mut no_state_ctx: Context = make_ctx(Method::Get, "/items");
    let no_state_summary: RequestCoalesceSummary = engine.evaluate_response(&mut no_state_ctx);
    assert_eq!(
        no_state_summary.get_decision(),
        RequestCoalesceDecision::BypassDisabled
    );
    let mon_engine: RequestCoalesceEngine =
        RequestCoalesceEngine::from_preset(RequestCoalescePreset::MonitorAudit);
    let mut mon_ctx: Context = make_ctx(Method::Get, "/items");
    assert_eq!(
        mon_engine.process_request_sync(&mut mon_ctx),
        Some(Status::Continue)
    );
    let mon_summary: RequestCoalesceSummary =
        RequestCoalescePlugin::summary(&mon_ctx).expect("mon summary");
    assert_eq!(
        mon_summary.get_decision(),
        RequestCoalesceDecision::MonitorObserved
    );
    assert!(mon_summary.get_monitor_only());
    let mut no_hdr_cfg: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = no_hdr_cfg
        .set_emit_headers(false)
        .set_skip_on_authorization(false)
        .set_skip_on_cookie(false)
        .set_skip_on_no_cache(false);
    let no_hdr_engine: RequestCoalesceEngine = RequestCoalesceEngine::new(no_hdr_cfg).expect("eng");
    let mut nh_ctx: Context = make_ctx(Method::Post, "/items");
    assert_eq!(
        no_hdr_engine.process_request_sync(&mut nh_ctx),
        Some(Status::Continue)
    );
    let _: RequestCoalesceSummary = no_hdr_engine.evaluate_response(&mut nh_ctx);
    assert!(
        nh_ctx
            .get_response()
            .try_get_header_front(HEADER_COALESCE_STATUS)
            .is_none()
    );
    let mut allow_priv_ctx: Context = make_ctx(Method::Get, "/items");
    insert_req_header(&mut allow_priv_ctx, AUTHORIZATION, "Bearer allow");
    insert_req_header(&mut allow_priv_ctx, COOKIE, "sid=allow");
    insert_req_header(&mut allow_priv_ctx, CACHE_CONTROL, "no-store");
    assert_eq!(
        no_hdr_engine.process_request_sync(&mut allow_priv_ctx),
        Some(Status::Continue)
    );
    let mut allow_priv_follower: Context = make_ctx(Method::Get, "/items");
    insert_req_header(&mut allow_priv_follower, AUTHORIZATION, "Bearer allow");
    insert_req_header(&mut allow_priv_follower, COOKIE, "sid=allow");
    insert_req_header(&mut allow_priv_follower, CACHE_CONTROL, "no-store");
    assert_eq!(
        no_hdr_engine.process_request_sync(&mut allow_priv_follower),
        None
    );
    let _: RequestCoalesceSummary = no_hdr_engine.evaluate_response(&mut allow_priv_ctx);
    let stats: RequestCoalesceStats = engine.stats();
    assert_eq!(stats.get_total_requests(), 8);
    assert_eq!(stats.get_bypass_method(), 1);
    assert_eq!(stats.get_bypass_excluded(), 3);
    assert_eq!(stats.get_bypass_private_header(), 2);
    assert_eq!(stats.get_bypass_cache_control(), 1);
    engine.reset_stats();
    assert_eq!(engine.stats().get_total_requests(), 0);
}

#[tokio::test]
async fn test_singleflight_leader_follower_and_micro_ttl() {
    let mut cfg: RequestCoalesceConfig = RequestCoalesceConfig::cdn_origin_shield();
    let _: &mut RequestCoalesceConfig = cfg.set_share_window_ms(200).set_wait_timeout_ms(0);
    let engine: RequestCoalesceEngine = RequestCoalesceEngine::new(cfg).expect("engine");
    let (mut leader_stream, _leader_client): (Stream, TcpStream) = make_connected_stream().await;
    let mut leader_ctx: Context = make_ctx(Method::Get, "/catalog");
    insert_req_header(&mut leader_ctx, "accept-encoding", "gzip");
    let leader_status: Status = engine
        .process_request_async(&mut leader_stream, &mut leader_ctx)
        .await;
    assert_eq!(leader_status, Status::Continue);
    assert_eq!(engine.stats().get_active_inflight_keys(), 1);
    let engine_f: RequestCoalesceEngine = engine.clone();
    let follower_task: JoinHandle<(Status, Vec<u8>, Option<RequestCoalesceSummary>)> =
        spawn(async move {
            let (mut f_stream, mut f_client): (Stream, TcpStream) = make_connected_stream().await;
            let mut f_ctx: Context = make_ctx(Method::Get, "/catalog");
            insert_req_header(&mut f_ctx, "accept-encoding", "gzip");
            let st: Status = engine_f
                .process_request_async(&mut f_stream, &mut f_ctx)
                .await;
            let mut buf: Vec<u8> = vec![0u8; 512];
            let n: usize = f_client.read(&mut buf).await.expect("read follower");
            buf.truncate(n);
            (st, buf, RequestCoalescePlugin::summary(&f_ctx))
        });
    sleep(Duration::from_millis(25)).await;
    let _: &mut Response = leader_ctx
        .get_mut_response()
        .set_header(HEADER_COALESCE_STATUS, "stale")
        .set_header(HEADER_COALESCE_WAITERS, "99")
        .set_header("x-origin", "yes")
        .set_body(b"shared-body");
    let leader_summary: RequestCoalesceSummary = engine.evaluate_response(&mut leader_ctx);
    assert_eq!(
        leader_summary.get_decision(),
        RequestCoalesceDecision::Leader
    );
    assert_eq!(leader_summary.get_waiters(), 1);
    assert_eq!(engine.stats().get_active_inflight_keys(), 0);
    let (f_status, f_wire, f_summary_opt): (Status, Vec<u8>, Option<RequestCoalesceSummary>) =
        follower_task.await.expect("join follower");
    assert_eq!(f_status, Status::Reject);
    let f_text: String = String::from_utf8_lossy(&f_wire).into_owned();
    assert!(f_text.contains("shared-body"));
    assert!(f_text.contains("x-origin:yes"));
    assert!(
        f_text.contains("X-Coalesce-Status:follower")
            || f_text.contains("x-coalesce-status:follower")
    );
    let f_summary: RequestCoalesceSummary = f_summary_opt.expect("follower summary");
    assert_eq!(f_summary.get_decision(), RequestCoalesceDecision::Follower);
    assert!(f_summary.get_coalesced());
    assert!(!f_summary.get_shared_window());
    let (mut sw_stream, mut sw_client): (Stream, TcpStream) = make_connected_stream().await;
    let mut sw_ctx: Context = make_ctx(Method::Get, "/catalog");
    insert_req_header(&mut sw_ctx, "accept-encoding", "gzip");
    let sw_status: Status = engine
        .process_request_async(&mut sw_stream, &mut sw_ctx)
        .await;
    assert_eq!(sw_status, Status::Reject);
    let mut sw_buf: Vec<u8> = vec![0u8; 512];
    let sw_n: usize = sw_client
        .read(&mut sw_buf)
        .await
        .expect("read shared window");
    assert!(String::from_utf8_lossy(&sw_buf[..sw_n]).contains("shared-body"));
    let sw_summary: RequestCoalesceSummary =
        RequestCoalescePlugin::summary(&sw_ctx).expect("sw summary");
    assert_eq!(
        sw_summary.get_decision(),
        RequestCoalesceDecision::SharedWindowHit
    );
    assert!(sw_summary.get_shared_window());
    sleep(Duration::from_millis(220)).await;
    let (mut exp_stream, _exp_client): (Stream, TcpStream) = make_connected_stream().await;
    let mut exp_ctx: Context = make_ctx(Method::Get, "/catalog");
    insert_req_header(&mut exp_ctx, "accept-encoding", "gzip");
    let exp_status: Status = engine
        .process_request_async(&mut exp_stream, &mut exp_ctx)
        .await;
    assert_eq!(exp_status, Status::Continue);
    let _: RequestCoalesceSummary = engine.evaluate_response(&mut exp_ctx);
    engine.clear_shared_window();
    let stats: RequestCoalesceStats = engine.stats();
    assert_eq!(stats.get_leader_requests(), 2);
    assert_eq!(stats.get_follower_coalesced(), 1);
    assert_eq!(stats.get_shared_window_hits(), 1);
}

#[tokio::test]
async fn test_overflow_timeout_cap_abort_and_ineligible_paths() {
    let mut strict_cfg: RequestCoalesceConfig = RequestCoalesceConfig::strict_singleflight();
    let _: &mut RequestCoalesceConfig = strict_cfg
        .set_max_waiters_per_key(0)
        .set_max_inflight_keys(1);
    let strict_engine: RequestCoalesceEngine =
        RequestCoalesceEngine::new(strict_cfg).expect("strict");
    let (mut s1, _c1): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx1: Context = make_ctx(Method::Get, "/hot");
    assert_eq!(
        strict_engine
            .process_request_async(&mut s1, &mut ctx1)
            .await,
        Status::Continue
    );
    let (mut s_ov_get, mut c_ov_get): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_ov_get: Context = make_ctx(Method::Get, "/hot");
    assert_eq!(
        strict_engine
            .process_request_async(&mut s_ov_get, &mut ctx_ov_get)
            .await,
        Status::Reject
    );
    let mut buf: Vec<u8> = vec![0u8; 512];
    let n: usize = c_ov_get.read(&mut buf).await.expect("read 503");
    let text: String = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(text.contains("503 Service Unavailable"));
    assert!(text.contains(DEFAULT_OVERFLOW_BODY));
    let mut h2_cfg: RequestCoalesceConfig = RequestCoalesceConfig::strict_singleflight();
    let _: &mut RequestCoalesceConfig = h2_cfg
        .set_max_waiters_per_key(0)
        .set_overflow_retry_after_secs(None)
        .set_emit_headers(false);
    let h2_engine: RequestCoalesceEngine = RequestCoalesceEngine::new(h2_cfg).expect("h2");
    let (mut h2_l_s, _h2_l_c): (Stream, TcpStream) = make_connected_stream().await;
    let mut h2_l_ctx: Context = make_ctx(Method::Head, "/head-hot");
    assert_eq!(
        h2_engine
            .process_request_async(&mut h2_l_s, &mut h2_l_ctx)
            .await,
        Status::Continue
    );
    let (mut h1_head_s, mut h1_head_c): (Stream, TcpStream) = make_connected_stream().await;
    let mut h1_head_ctx: Context = make_ctx(Method::Head, "/head-hot");
    assert_eq!(
        h2_engine
            .process_request_async(&mut h1_head_s, &mut h1_head_ctx)
            .await,
        Status::Reject
    );
    let mut head_buf: Vec<u8> = vec![0u8; 512];
    let head_n: usize = h1_head_c.read(&mut head_buf).await.expect("read head 503");
    let head_text: String = String::from_utf8_lossy(&head_buf[..head_n]).into_owned();
    assert!(head_text.contains("503 Service Unavailable"));
    assert!(!head_text.contains(DEFAULT_OVERFLOW_BODY));
    let (mut h2_s, mut h2_c): (Stream, TcpStream) = make_connected_stream().await;
    let mut h2_ctx: Context = make_ctx(Method::Head, "/head-hot");
    let _: &mut Request = h2_ctx.get_mut_request().set_version(HttpVersion::Http2);
    assert_eq!(
        h2_engine
            .process_request_async(&mut h2_s, &mut h2_ctx)
            .await,
        Status::Reject
    );
    let mut h2_buf: Vec<u8> = vec![0u8; 512];
    let h2_n: usize = h2_c.read(&mut h2_buf).await.expect("read h2 fallback");
    assert!(h2_n > 0);
    let (mut h2_retry_s, mut h2_retry_c): (Stream, TcpStream) = make_connected_stream().await;
    let mut h2_retry_ctx: Context = make_ctx(Method::Get, "/hot");
    let _: &mut Request = h2_retry_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2);
    assert_eq!(
        strict_engine
            .process_request_async(&mut h2_retry_s, &mut h2_retry_ctx)
            .await,
        Status::Reject
    );
    let mut h2_retry_buf: Vec<u8> = vec![0u8; 512];
    let h2_retry_n: usize = h2_retry_c
        .read(&mut h2_retry_buf)
        .await
        .expect("read h2 retry");
    let h2_retry_text: String = String::from_utf8_lossy(&h2_retry_buf[..h2_retry_n]).into_owned();
    assert!(h2_retry_text.contains(RETRY_AFTER) || h2_retry_text.contains("retry-after"));
    let (mut cap_s, _cap_c): (Stream, TcpStream) = make_connected_stream().await;
    let mut cap_ctx: Context = make_ctx(Method::Get, "/other-key");
    assert_eq!(
        strict_engine
            .process_request_async(&mut cap_s, &mut cap_ctx)
            .await,
        Status::Continue
    );
    assert_eq!(
        RequestCoalescePlugin::summary(&cap_ctx)
            .expect("cap summary")
            .get_decision(),
        RequestCoalesceDecision::BypassInflightCap
    );
    drop(ctx1);
    assert_eq!(strict_engine.stats().get_leader_aborted(), 1);
    assert_eq!(strict_engine.stats().get_active_inflight_keys(), 0);
    drop(h2_l_ctx);
    let mut bypass_ov_cfg: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = bypass_ov_cfg
        .set_max_waiters_per_key(0)
        .set_overflow_policy(OverflowPolicy::Bypass);
    let bypass_ov_engine: RequestCoalesceEngine =
        RequestCoalesceEngine::new(bypass_ov_cfg).expect("bypass ov");
    let (mut bo_s1, _bo_c1): (Stream, TcpStream) = make_connected_stream().await;
    let mut bo_ctx1: Context = make_ctx(Method::Get, "/ov-bypass");
    assert_eq!(
        bypass_ov_engine
            .process_request_async(&mut bo_s1, &mut bo_ctx1)
            .await,
        Status::Continue
    );
    let (mut bo_s2, _bo_c2): (Stream, TcpStream) = make_connected_stream().await;
    let mut bo_ctx2: Context = make_ctx(Method::Get, "/ov-bypass");
    assert_eq!(
        bypass_ov_engine
            .process_request_async(&mut bo_s2, &mut bo_ctx2)
            .await,
        Status::Continue
    );
    assert_eq!(
        RequestCoalescePlugin::summary(&bo_ctx2)
            .expect("bo")
            .get_decision(),
        RequestCoalesceDecision::BypassWaiterOverflow
    );
    let _: RequestCoalesceSummary = bypass_ov_engine.evaluate_response(&mut bo_ctx1);
    let mut to_cfg: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = to_cfg
        .set_wait_timeout_ms(25)
        .set_max_body_bytes(4)
        .set_emit_headers(false);
    let to_engine: RequestCoalesceEngine = RequestCoalesceEngine::new(to_cfg).expect("to");
    let (mut to_l_s, _to_l_c): (Stream, TcpStream) = make_connected_stream().await;
    let mut to_l_ctx: Context = make_ctx(Method::Get, "/slow");
    assert_eq!(
        to_engine
            .process_request_async(&mut to_l_s, &mut to_l_ctx)
            .await,
        Status::Continue
    );
    let (mut to_f_s, _to_f_c): (Stream, TcpStream) = make_connected_stream().await;
    let mut to_f_ctx: Context = make_ctx(Method::Get, "/slow");
    assert_eq!(
        to_engine
            .process_request_async(&mut to_f_s, &mut to_f_ctx)
            .await,
        Status::Continue
    );
    assert_eq!(
        RequestCoalescePlugin::summary(&to_f_ctx)
            .expect("to")
            .get_decision(),
        RequestCoalesceDecision::FollowerTimeout
    );
    let _: &mut Response = to_l_ctx.get_mut_response().set_body(b"too-large-body");
    let _: RequestCoalesceSummary = to_engine.evaluate_response(&mut to_l_ctx);
    assert_eq!(to_engine.stats().get_body_too_large_skips(), 1);
    let (mut err_l_s, _err_l_c): (Stream, TcpStream) = make_connected_stream().await;
    let mut err_l_ctx: Context = make_ctx(Method::Get, "/err500");
    assert_eq!(
        to_engine
            .process_request_async(&mut err_l_s, &mut err_l_ctx)
            .await,
        Status::Continue
    );
    let to_engine_f: RequestCoalesceEngine = to_engine.clone();
    let err_follower: JoinHandle<Status> = spawn(async move {
        let (mut f_s, _f_c): (Stream, TcpStream) = make_connected_stream().await;
        let mut f_ctx: Context = make_ctx(Method::Get, "/err500");
        to_engine_f
            .process_request_async(&mut f_s, &mut f_ctx)
            .await
    });
    sleep(Duration::from_millis(5)).await;
    let _: &mut Response = err_l_ctx
        .get_mut_response()
        .set_status_code(500)
        .set_body(b"err");
    let _: RequestCoalesceSummary = to_engine.evaluate_response(&mut err_l_ctx);
    assert_eq!(err_follower.await.expect("join"), Status::Continue);
    assert_eq!(to_engine.stats().get_status_ineligible_skips(), 1);
}

#[tokio::test]
async fn test_shard_collisions_eviction_and_early_outcome() {
    let mut cfg: RequestCoalesceConfig = RequestCoalesceConfig::default();
    let _: &mut RequestCoalesceConfig = cfg.set_share_window_ms(500).set_emit_headers(false);
    let engine: RequestCoalesceEngine = RequestCoalesceEngine::new(cfg).expect("eng");
    let dummy_entry: Arc<InflightEntry> = Arc::new(InflightEntry {
        key_bytes: vec![9, 9, 9],
        notify: Notify::new(),
        outcome: Mutex::new(None),
        waiters: AtomicUsize::new(0),
    });
    engine.inner.remove_inflight_entry(12345, &dummy_entry);
    let mut ctx: Context = make_ctx(Method::Get, "/collide");
    let (key_hash, key_bytes): (u64, Vec<u8>) =
        build_composite_key(ctx.get_request(), true, &[], None);
    let shard_idx: usize = (key_hash as usize) & SINGLEFLIGHT_SHARD_MASK;
    {
        let mut guard: MutexGuard<'_, SingleflightShardState> = engine.inner.shards[shard_idx]
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .inflight
            .entry(key_hash)
            .or_default()
            .push(Arc::clone(&dummy_entry));
        let _: Option<SharedWindowEntry> = guard.shared_window.insert(
            key_hash,
            SharedWindowEntry {
                key_bytes: vec![7, 7, 7],
                expires_at: Instant::now() + Duration::from_secs(10),
                response: Arc::new(CoalescedResponse {
                    status_code: 200,
                    reason_phrase: "OK".to_owned(),
                    headers: Vec::new(),
                    body: Vec::new(),
                }),
            },
        );
        let mut fill_idx: u64 = 1;
        while guard.shared_window.len() < MAX_SHARED_ENTRIES_PER_SHARD {
            let k: u64 = fill_idx * 64 + (shard_idx as u64);
            if k != key_hash {
                let expires: Instant = if fill_idx == 1 {
                    Instant::now() - Duration::from_secs(1)
                } else {
                    Instant::now() + Duration::from_secs(60)
                };
                let _: Option<SharedWindowEntry> = guard.shared_window.insert(
                    k,
                    SharedWindowEntry {
                        key_bytes: vec![1],
                        expires_at: expires,
                        response: Arc::new(CoalescedResponse {
                            status_code: 200,
                            reason_phrase: "OK".to_owned(),
                            headers: Vec::new(),
                            body: Vec::new(),
                        }),
                    },
                );
            }
            fill_idx += 1;
        }
    }
    let (mut s, _c): (Stream, TcpStream) = make_connected_stream().await;
    assert_eq!(
        engine.process_request_async(&mut s, &mut ctx).await,
        Status::Continue
    );
    let _: RequestCoalesceSummary = engine.evaluate_response(&mut ctx);
    {
        let mut guard: MutexGuard<'_, SingleflightShardState> = engine.inner.shards[shard_idx]
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut fill_idx: u64 = 1000;
        while guard.shared_window.len() < MAX_SHARED_ENTRIES_PER_SHARD {
            let k: u64 = fill_idx * 64 + (shard_idx as u64);
            let _: Option<SharedWindowEntry> = guard.shared_window.insert(
                k,
                SharedWindowEntry {
                    key_bytes: vec![2],
                    expires_at: Instant::now() + Duration::from_secs(60),
                    response: Arc::new(CoalescedResponse {
                        status_code: 200,
                        reason_phrase: "OK".to_owned(),
                        headers: Vec::new(),
                        body: Vec::new(),
                    }),
                },
            );
            fill_idx += 1;
        }
    }
    engine.inner.store_shared_window(
        key_hash,
        key_bytes,
        Arc::new(CoalescedResponse {
            status_code: 200,
            reason_phrase: "OK".to_owned(),
            headers: Vec::new(),
            body: b"fresh".to_vec(),
        }),
        Duration::from_secs(5),
    );
    let ready_entry: Arc<InflightEntry> = Arc::new(InflightEntry {
        key_bytes: vec![3],
        notify: Notify::new(),
        outcome: Mutex::new(Some(SharedResponseOutcome::Shared(Arc::new(
            CoalescedResponse {
                status_code: 200,
                reason_phrase: "OK".to_owned(),
                headers: Vec::new(),
                body: b"instant".to_vec(),
            },
        )))),
        waiters: AtomicUsize::new(1),
    });
    let (mut rs, mut rc): (Stream, TcpStream) = make_connected_stream().await;
    let mut rctx: Context = make_ctx(Method::Get, "/instant");
    let rst: Status = engine
        .await_leader_response(&mut rs, &mut rctx, &ready_entry, 777)
        .await;
    assert_eq!(rst, Status::Reject);
    let mut rbuf: Vec<u8> = vec![0u8; 256];
    let rn: usize = rc.read(&mut rbuf).await.expect("read instant");
    assert!(String::from_utf8_lossy(&rbuf[..rn]).contains("instant"));
    let other_entry: Arc<InflightEntry> = Arc::new(InflightEntry {
        key_bytes: vec![4],
        notify: Notify::new(),
        outcome: Mutex::new(None),
        waiters: AtomicUsize::new(0),
    });
    engine.inner.remove_inflight_entry(key_hash, &other_entry);
    engine.inner.remove_inflight_entry(key_hash, &dummy_entry);
}

#[tokio::test]
async fn test_global_plugin_hooks_lifecycle() {
    let (mut s, _c): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx: Context = make_ctx(Method::Get, "/hook");
    assert!(RequestCoalescePlugin::engine().is_none());
    assert_eq!(RequestCoalescePlugin::stats().get_total_requests(), 0);
    let req_hook_pre: RequestCoalesceRequestHook =
        RequestCoalesceRequestHook::new(&mut s, &mut ctx).await;
    assert_eq!(
        RequestCoalesceRequestHook::try_handle_sync(&mut s, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        req_hook_pre.handle(&mut s, &mut ctx).await,
        Status::Continue
    );
    let resp_hook_pre: RequestCoalesceResponseHook =
        RequestCoalesceResponseHook::new(&mut s, &mut ctx).await;
    assert_eq!(
        RequestCoalesceResponseHook::try_handle_sync(&mut s, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        resp_hook_pre.handle(&mut s, &mut ctx).await,
        Status::Continue
    );
    let engine: RequestCoalesceEngine =
        RequestCoalescePlugin::init(RequestCoalesceConfig::default()).expect("init");
    assert!(RequestCoalescePlugin::engine().is_some());
    assert_eq!(
        RequestCoalescePlugin::init(RequestCoalesceConfig::default()).err(),
        Some(RequestCoalesceError::AlreadyInitialized)
    );
    let req_hook_post: RequestCoalesceRequestHook =
        RequestCoalesceRequestHook::new(&mut s, &mut ctx).await;
    assert_eq!(
        RequestCoalesceRequestHook::try_handle_sync(&mut s, &mut ctx),
        Some(Status::Continue)
    );
    let resp_hook_post: RequestCoalesceResponseHook =
        RequestCoalesceResponseHook::new(&mut s, &mut ctx).await;
    assert_eq!(
        RequestCoalesceResponseHook::try_handle_sync(&mut s, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        resp_hook_post.handle(&mut s, &mut ctx).await,
        Status::Continue
    );
    let mut ctx_async: Context = make_ctx(Method::Get, "/hook-async-leader");
    assert_eq!(
        req_hook_post.handle(&mut s, &mut ctx_async).await,
        Status::Continue
    );
    let _: Option<Status> = RequestCoalesceResponseHook::try_handle_sync(&mut s, &mut ctx_async);
    assert!(RequestCoalescePlugin::stats().get_total_requests() >= 1);
    assert_eq!(
        engine.stats().get_total_requests(),
        RequestCoalescePlugin::stats().get_total_requests()
    );
    let mut dummy_ctx: Context = make_ctx(Method::Get, "/hook-waiter-check");
    let _: u64 = engine
        .inner
        .telemetry_stripe()
        .total_requests
        .load(Ordering::Relaxed);
    let _: Option<Status> = engine.process_response_sync(&mut dummy_ctx);

    let mut big_req_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..24usize {
        big_req_hdrs.insert(format!("x-bh-{i}"), VecDeque::from(["1".to_owned()]));
    }
    assert!(find_req_header_values(&big_req_hdrs, "x-bh-5").is_some());
    assert!(find_req_header_values(&big_req_hdrs, "x-missing").is_none());

    for code in [200usize, 203, 204, 206, 301, 404, 410] {
        assert!(status_is_shareable(
            CoalesceStatusPolicy::CacheableOnly,
            code
        ));
    }
    assert!(!status_is_shareable(
        CoalesceStatusPolicy::CacheableOnly,
        500
    ));
    for code in [200usize, 203, 204, 206] {
        assert!(status_is_shareable(CoalesceStatusPolicy::SuccessOnly, code));
    }
    assert!(!status_is_shareable(CoalesceStatusPolicy::SuccessOnly, 301));

    let mut stack_buf: [MaybeUninit<u8>; STACK_KEY_CAP] =
        [const { MaybeUninit::uninit() }; STACK_KEY_CAP];
    let mut long_path_req: Request = Request::default();
    long_path_req.set_path(format!("/{}", "a".repeat(STACK_KEY_CAP)));
    assert!(
        try_write_composite_key_stack(&long_path_req, true, &[], None, &mut stack_buf).is_none()
    );
    let mut one_q_req: Request = Request::default();
    one_q_req.set_path("/q1".to_owned());
    one_q_req
        .get_mut_querys()
        .insert("k".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(
        try_write_composite_key_stack(
            &one_q_req,
            true,
            &["accept".to_owned()],
            Some("x-tenant"),
            &mut stack_buf
        )
        .is_some()
    );
    let mut multi_q_req: Request = Request::default();
    multi_q_req.set_path("/q2".to_owned());
    multi_q_req
        .get_mut_querys()
        .insert("b".to_owned(), VecDeque::from(["2".to_owned()]));
    multi_q_req
        .get_mut_querys()
        .insert("a".to_owned(), VecDeque::from(["1".to_owned()]));
    multi_q_req.get_mut_headers().insert(
        "accept".to_owned(),
        VecDeque::from([" application/json ".to_owned()]),
    );
    multi_q_req
        .get_mut_headers()
        .insert("x-tenant".to_owned(), VecDeque::from(["t1".to_owned()]));
    assert!(
        try_write_composite_key_stack(
            &multi_q_req,
            true,
            &["accept".to_owned()],
            Some("x-tenant"),
            &mut stack_buf
        )
        .is_some()
    );
    let mut too_many_q_req: Request = Request::default();
    too_many_q_req.set_path("/qm".to_owned());
    for i in 0..=STACK_QUERY_SORT_CAP {
        too_many_q_req
            .get_mut_querys()
            .insert(format!("k{i}"), VecDeque::from(["1".to_owned()]));
    }
    assert!(
        try_write_composite_key_stack(&too_many_q_req, true, &[], None, &mut stack_buf).is_none()
    );
    let mut ovf_qk_req: Request = Request::default();
    ovf_qk_req.set_path("/qk".to_owned());
    ovf_qk_req
        .get_mut_querys()
        .insert("k".repeat(STACK_KEY_CAP), VecDeque::from(["1".to_owned()]));
    assert!(try_write_composite_key_stack(&ovf_qk_req, true, &[], None, &mut stack_buf).is_none());
    let mut ovf_qv_req: Request = Request::default();
    ovf_qv_req.set_path("/qv".to_owned());
    ovf_qv_req
        .get_mut_querys()
        .insert("k".to_owned(), VecDeque::from(["v".repeat(STACK_KEY_CAP)]));
    assert!(try_write_composite_key_stack(&ovf_qv_req, true, &[], None, &mut stack_buf).is_none());
    let mut ovf_hk_req: Request = Request::default();
    ovf_hk_req.set_path("/hk".to_owned());
    assert!(
        try_write_composite_key_stack(
            &ovf_hk_req,
            false,
            &["h".repeat(STACK_KEY_CAP)],
            None,
            &mut stack_buf
        )
        .is_none()
    );
    let mut ovf_hv_req: Request = Request::default();
    ovf_hv_req.set_path("/hv".to_owned());
    ovf_hv_req.get_mut_headers().insert(
        "x-v".to_owned(),
        VecDeque::from(["v".repeat(STACK_KEY_CAP)]),
    );
    assert!(
        try_write_composite_key_stack(
            &ovf_hv_req,
            false,
            &["x-v".to_owned()],
            None,
            &mut stack_buf
        )
        .is_none()
    );

    let mut attr_cov_ctx: Context = Context::default();
    for i in 0..24usize {
        attr_cov_ctx.set_attribute(format!("ka-{i}"), i);
    }
    assert!(find_attr_ref(attr_cov_ctx.get_attributes(), "missing").is_none());
    assert!(find_attr_mut(attr_cov_ctx.get_mut_attributes(), "missing").is_none());
    write_summary_in_place(
        &mut attr_cov_ctx,
        RequestCoalesceDecision::Leader,
        COALESCE_STATUS_LEADER,
        1,
        0,
        0,
    );
    write_summary_in_place(
        &mut attr_cov_ctx,
        RequestCoalesceDecision::Leader,
        COALESCE_STATUS_LEADER,
        2,
        1,
        SUMMARY_FLAG_COALESCED,
    );
    write_summary_in_place(
        &mut attr_cov_ctx,
        RequestCoalesceDecision::BypassManual,
        COALESCE_STATUS_BYPASS,
        3,
        0,
        SUMMARY_FLAG_BYPASSED,
    );
    let pinned_sum: ArcAnySendSync = Arc::clone(
        attr_cov_ctx
            .get_attributes()
            .get(REQUEST_COALESCE_ATTR_MAP_KEY)
            .unwrap(),
    );
    write_summary_in_place(
        &mut attr_cov_ctx,
        RequestCoalesceDecision::BypassManual,
        COALESCE_STATUS_BYPASS,
        4,
        0,
        0,
    );
    drop(pinned_sum);
    attr_cov_ctx
        .get_mut_attributes()
        .insert(REQUEST_STATE_ATTR_MAP_KEY.to_owned(), Arc::new(99u32));
    assert!(take_request_state(&mut attr_cov_ctx).is_none());
    stash_state_reusing_slot(
        &mut attr_cov_ctx,
        RequestCoalesceState {
            leader_guard: None,
            status_label: COALESCE_STATUS_BYPASS,
            stamp_response: false,
        },
    );
    let pinned_st: ArcAnySendSync = Arc::clone(
        attr_cov_ctx
            .get_attributes()
            .get(REQUEST_STATE_ATTR_MAP_KEY)
            .unwrap(),
    );
    stash_state_reusing_slot(
        &mut attr_cov_ctx,
        RequestCoalesceState {
            leader_guard: None,
            status_label: COALESCE_STATUS_BYPASS,
            stamp_response: false,
        },
    );
    drop(pinned_st);
    assert!(take_request_state(&mut attr_cov_ctx).is_some());
    assert!(take_request_state(&mut attr_cov_ctx).is_none());

    stash_pending_action(&mut attr_cov_ctx, RequestIngressAction::SyncContinue);
    stash_pending_action(&mut attr_cov_ctx, RequestIngressAction::SyncContinue);
    let pinned_act: ArcAnySendSync = Arc::clone(
        attr_cov_ctx
            .get_attributes()
            .get(PENDING_ACTION_ATTR_MAP_KEY)
            .unwrap(),
    );
    stash_pending_action(&mut attr_cov_ctx, RequestIngressAction::SyncContinue);
    drop(pinned_act);
    assert!(take_pending_action(&mut attr_cov_ctx).is_some());
    assert!(take_pending_action(&mut attr_cov_ctx).is_none());

    let mut hdr_reuse_resp: Response = Response::default();
    stamp_coalesce_headers(&mut hdr_reuse_resp, COALESCE_STATUS_LEADER, 0);
    stamp_coalesce_headers(&mut hdr_reuse_resp, COALESCE_STATUS_LEADER, 0);
    stamp_coalesce_headers(&mut hdr_reuse_resp, COALESCE_STATUS_BYPASS, 2);
    hdr_reuse_resp
        .get_mut_headers()
        .get_mut(HEADER_COALESCE_STATUS)
        .unwrap()
        .clear();
    stamp_coalesce_headers(&mut hdr_reuse_resp, COALESCE_STATUS_LEADER, 0);
    for i in 0..24usize {
        hdr_reuse_resp.set_header(format!("x-rh-{i}"), "1");
    }
    stamp_coalesce_headers(&mut hdr_reuse_resp, COALESCE_STATUS_BYPASS, 1);

    let many_ex: Vec<String> = (0..20usize).map(|i: usize| format!("/ex-{i:02}")).collect();
    let ex_tbl: ExactPathTable = ExactPathTable::compile(many_ex);
    assert!(ex_tbl.contains("/ex-05"));
    assert!(!ex_tbl.contains("/ex-99"));
    assert!(!ex_tbl.contains("/zz-99"));
    let small_ex: ExactPathTable = ExactPathTable::compile(vec!["/ok".to_owned()]);
    assert!(!small_ex.contains("/oz"));
    assert!(!small_ex.contains("/zz"));
    assert!(!small_ex.contains("/"));

    let mut long_ctx: Context = make_ctx(Method::Get, &format!("/{}", "l".repeat(STACK_KEY_CAP)));
    assert_eq!(
        engine.process_request_sync(&mut long_ctx),
        Some(Status::Continue)
    );
    let _: RequestCoalesceSummary = engine.evaluate_response(&mut long_ctx);

    let mut small_body_cfg: RequestCoalesceConfig = RequestCoalesceConfig::default();
    small_body_cfg.set_max_body_bytes(4);
    let small_body_eng: RequestCoalesceEngine =
        RequestCoalesceEngine::new(small_body_cfg).expect("sb");
    let mut sb_ctx: Context = make_ctx(Method::Get, "/too-big-body");
    assert_eq!(
        small_body_eng.process_request_sync(&mut sb_ctx),
        Some(Status::Continue)
    );
    sb_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_body(b"1234567890");
    let _: RequestCoalesceSummary = small_body_eng.evaluate_response(&mut sb_ctx);
    assert_eq!(small_body_eng.stats().get_body_too_large_skips(), 1);

    let mut small_attr_miss: Context = Context::default();
    small_attr_miss.get_mut_attributes().insert(
        "a".repeat(REQUEST_COALESCE_ATTR_MAP_KEY.len()),
        Arc::new(1u8),
    );
    assert!(
        find_attr_ref(
            small_attr_miss.get_attributes(),
            REQUEST_COALESCE_ATTR_MAP_KEY
        )
        .is_none()
    );
    assert!(
        find_attr_mut(
            small_attr_miss.get_mut_attributes(),
            REQUEST_COALESCE_ATTR_MAP_KEY
        )
        .is_none()
    );
    small_attr_miss
        .get_mut_attributes()
        .insert(REQUEST_COALESCE_ATTR_MAP_KEY.to_owned(), Arc::new(7u32));
    write_summary_in_place(
        &mut small_attr_miss,
        RequestCoalesceDecision::Leader,
        COALESCE_STATUS_LEADER,
        9,
        0,
        0,
    );
    small_attr_miss
        .get_mut_attributes()
        .insert(PENDING_ACTION_ATTR_MAP_KEY.to_owned(), Arc::new(7u32));
    stash_pending_action(&mut small_attr_miss, RequestIngressAction::SyncContinue);
    assert!(find_attr_ref(attr_cov_ctx.get_attributes(), REQUEST_COALESCE_ATTR_MAP_KEY).is_some());

    let mut small_resp_same_len: Response = Response::default();
    small_resp_same_len.set_header("x".repeat(HEADER_COALESCE_STATUS.len()), "1");
    stamp_coalesce_headers(&mut small_resp_same_len, COALESCE_STATUS_LEADER, 0);

    let root_ex: ExactPathTable = ExactPathTable::compile(vec!["/".to_owned()]);
    assert!(root_ex.contains("/"));
}
