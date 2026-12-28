use super::*;

fn make_ctx(method: Method, path: &str, headers: &[(&str, &str)], version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(method)
        .set_path(path.to_owned())
        .set_version(version);
    for &(k, v) in headers {
        let lower: String = k.to_ascii_lowercase();
        let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
        vals.push_back(v.to_owned());
        ctx.get_mut_request().get_mut_headers().insert(lower, vals);
    }
    ctx
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client_io: TcpStream = client_res.unwrap();
    let (server_io, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let stream: Stream = Stream::from_transport(server_io, RequestConfig::default(), false);
    (stream, client_io)
}

#[test]
fn quota_config_validation_and_error_display() {
    let errors: [QuotaError; 8] = [
        QuotaError::EmptyPlanName,
        QuotaError::InvalidWindowSecs,
        QuotaError::InvalidBudget,
        QuotaError::InvalidSoftWarnBps,
        QuotaError::NoPlansConfigured,
        QuotaError::UnknownDefaultPlan,
        QuotaError::EmptyRoutePath,
        QuotaError::InvalidRouteCost,
    ];
    for err in errors {
        assert!(!err.to_string().is_empty());
    }
    assert_eq!(
        QuotaPlugin::compile(QuotaConfig::with_default_plan_name("free")).err(),
        Some(QuotaError::NoPlansConfigured)
    );
    assert_eq!(
        QuotaPlugin::compile(
            QuotaConfig::with_default_plan_name("free").with_plan(QuotaPlan::new("  ", 60, 100))
        )
        .err(),
        Some(QuotaError::EmptyPlanName)
    );
    assert_eq!(
        QuotaPlugin::compile(
            QuotaConfig::with_default_plan_name("free").with_plan(QuotaPlan::new("free", 0, 100))
        )
        .err(),
        Some(QuotaError::InvalidWindowSecs)
    );
    assert_eq!(
        QuotaPlugin::compile(
            QuotaConfig::with_default_plan_name("free").with_plan(QuotaPlan::new("free", 60, 0))
        )
        .err(),
        Some(QuotaError::InvalidBudget)
    );
    assert_eq!(
        QuotaPlugin::compile(
            QuotaConfig::with_default_plan_name("free")
                .with_plan(QuotaPlan::new("free", 60, 100).with_soft_warn_bps(10_001))
        )
        .err(),
        Some(QuotaError::InvalidSoftWarnBps)
    );
    assert_eq!(
        QuotaPlugin::compile(
            QuotaConfig::with_default_plan_name("missing")
                .with_plan(QuotaPlan::new("free", 60, 100))
        )
        .err(),
        Some(QuotaError::UnknownDefaultPlan)
    );
    assert_eq!(
        QuotaPlugin::compile(QuotaConfig::default().with_default_cost(0)).err(),
        Some(QuotaError::InvalidRouteCost)
    );
    assert_eq!(
        QuotaPlugin::compile(QuotaConfig::default().with_route(RouteCost::exact("   ", 5))).err(),
        Some(QuotaError::EmptyRoutePath)
    );
    assert_eq!(
        QuotaPlugin::compile(QuotaConfig::default().with_route(RouteCost::prefix("/api", 0))).err(),
        Some(QuotaError::InvalidRouteCost)
    );
}

#[test]
fn quota_multi_tier_weighted_routes_soft_warn_overage_and_sliding_window() {
    let cfg: QuotaConfig = QuotaConfig::with_default_plan_name("free")
        .with_plan(
            QuotaPlan::new("free", 10, 10)
                .with_soft_warn_bps(8_000)
                .with_overage_limit(5),
        )
        .with_plan(QuotaPlan::new("pro", 10, 100).with_soft_warn_bps(9_000))
        .with_route(RouteCost::exact("/v1/search", 4).with_methods(QUOTA_METHOD_POST))
        .with_route(RouteCost::exact("/v1/any-exact", 3))
        .with_route(RouteCost::prefix("/v1", 2))
        .with_route(RouteCost::prefix("v1/ai", 6).with_methods(QUOTA_METHOD_POST))
        .with_exempt_prefix("/healthz")
        .with_exempt_prefix("")
        .with_exempt_prefix("/")
        .with_key_header("X-Api-Key")
        .with_tier_header("X-Quota-Tier")
        .with_default_cost(1)
        .with_max_keys(128)
        .with_include_headers(true);
    let mut non_root_cfg: QuotaConfig = cfg.clone();
    non_root_cfg.set_exempt_prefixes(vec!["/healthz".to_owned(), "   ".to_owned()]);
    let plugin: QuotaPlugin = QuotaPlugin::compile(non_root_cfg).unwrap();
    let mut ctx_exempt: Context = make_ctx(Method::Get, "/healthz/live", &[], HttpVersion::Http1_1);
    let d_exempt: QuotaDecision = plugin.evaluate_at_ms(&mut ctx_exempt, 0);
    assert_eq!(d_exempt.get_outcome(), QuotaOutcome::Bypassed);
    assert_eq!(QuotaPlugin::decision(&ctx_exempt), Some(d_exempt));
    let mut ctx_get_search: Context = make_ctx(
        Method::Get,
        "/v1/search",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    let d1: QuotaDecision = plugin.evaluate_at_ms(&mut ctx_get_search, 1_000);
    assert_eq!(d1.get_outcome(), QuotaOutcome::Allowed);
    assert_eq!(d1.get_cost(), 2);
    assert_eq!(d1.get_used(), 2);
    assert_eq!(d1.get_remaining(), 8);
    assert_eq!(
        ctx_get_search
            .get_response()
            .try_get_header_front(HEADER_X_QUOTA_LIMIT)
            .as_deref(),
        Some("10")
    );
    assert_eq!(
        ctx_get_search
            .get_response()
            .try_get_header_front(HEADER_X_QUOTA_REMAINING)
            .as_deref(),
        Some("8")
    );
    assert_eq!(
        ctx_get_search
            .get_response()
            .try_get_header_front(HEADER_X_QUOTA_RESET)
            .as_deref(),
        Some("9")
    );
    assert!(
        ctx_get_search
            .get_response()
            .try_get_header_front(HEADER_X_QUOTA_WARNING)
            .is_none()
    );
    let mut ctx_ai: Context = make_ctx(
        Method::Post,
        "/v1/ai/complete",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    let d2: QuotaDecision = plugin.evaluate_at_ms(&mut ctx_ai, 2_000);
    assert_eq!(d2.get_outcome(), QuotaOutcome::Warned);
    assert_eq!(d2.get_cost(), 6);
    assert_eq!(d2.get_used(), 8);
    assert_eq!(d2.get_remaining(), 2);
    assert_eq!(
        ctx_ai
            .get_response()
            .try_get_header_front(HEADER_X_QUOTA_WARNING)
            .as_deref(),
        Some(QUOTA_WARNING_SOFT)
    );
    let mut ctx_over: Context = make_ctx(
        Method::Post,
        "/v1/search",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    let d3: QuotaDecision = plugin.evaluate_at_ms(&mut ctx_over, 3_000);
    assert_eq!(d3.get_outcome(), QuotaOutcome::OverageAllowed);
    assert_eq!(d3.get_cost(), 4);
    assert_eq!(d3.get_used(), 12);
    assert_eq!(d3.get_remaining(), 0);
    assert_eq!(
        ctx_over
            .get_response()
            .try_get_header_front(HEADER_X_QUOTA_WARNING)
            .as_deref(),
        Some(QUOTA_WARNING_OVERAGE)
    );
    let mut ctx_rej: Context = make_ctx(
        Method::Post,
        "/v1/search",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    let d4: QuotaDecision = plugin.evaluate_at_ms(&mut ctx_rej, 4_000);
    assert_eq!(d4.get_outcome(), QuotaOutcome::Rejected);
    assert_eq!(d4.get_retry_after_secs(), 6);
    assert_eq!(d4.get_remaining(), 0);
    let mut ctx_slide: Context = make_ctx(
        Method::Get,
        "/other",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    let d5: QuotaDecision = plugin.evaluate_at_ms(&mut ctx_slide, 15_000);
    assert_eq!(d5.get_outcome(), QuotaOutcome::Allowed);
    assert_eq!(d5.get_cost(), 1);
    assert_eq!(d5.get_used(), 7);
    let mut ctx_reset: Context = make_ctx(
        Method::Get,
        "/other",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    let d6: QuotaDecision = plugin.evaluate_at_ms(&mut ctx_reset, 40_000);
    assert_eq!(d6.get_outcome(), QuotaOutcome::Allowed);
    assert_eq!(d6.get_used(), 1);
    let mut ctx_pro: Context = make_ctx(
        Method::Put,
        "/v1/items",
        &[("x-api-key", "k-pro"), ("x-quota-tier", "PRO")],
        HttpVersion::Http1_1,
    );
    let d_pro: QuotaDecision = plugin.evaluate_at_ms(&mut ctx_pro, 40_000);
    assert_eq!(d_pro.get_plan(), "pro");
    assert_eq!(d_pro.get_limit(), 100);
    let mut ctx_subj: Context = make_ctx(Method::Delete, "/other", &[], HttpVersion::Http1_1);
    QuotaPlugin::attach_subject(&mut ctx_subj, QuotaSubject::new("sub-1").with_tier("pro"));
    let d_subj: QuotaDecision = plugin.evaluate(&mut ctx_subj);
    assert_eq!(d_subj.get_plan(), "pro");
    let mut ctx_blank_subj: Context = make_ctx(
        Method::Get,
        "/v1/any-exact",
        &[("x-api-key", "k-pro")],
        HttpVersion::Http1_1,
    );
    QuotaPlugin::attach_subject(&mut ctx_blank_subj, QuotaSubject::new("   "));
    let d_blank_subj: QuotaDecision = plugin.evaluate_at_ms(&mut ctx_blank_subj, 40_000);
    assert_eq!(d_blank_subj.get_cost(), 3);
    assert_eq!(d_blank_subj.get_outcome(), QuotaOutcome::Allowed);
    let mut ctx_unknown_tier: Context = make_ctx(
        Method::Patch,
        "/other",
        &[("x-api-key", "  "), ("x-quota-tier", "unknown")],
        HttpVersion::Http1_1,
    );
    let d_anon: QuotaDecision = plugin.evaluate_at_ms(&mut ctx_unknown_tier, 50_000);
    assert_eq!(d_anon.get_plan(), "free");
    assert_eq!(d_anon.get_outcome(), QuotaOutcome::Allowed);
    let stats: QuotaMetricsSnapshot = plugin.stats();
    assert_eq!(stats.get_bypassed(), 1);
    assert_eq!(stats.get_allowed(), 7);
    assert_eq!(stats.get_warned(), 1);
    assert_eq!(stats.get_overage_allowed(), 1);
    assert_eq!(stats.get_rejected_quota(), 1);
    assert_eq!(plugin.tracked_keys(), 4);
}

#[test]
fn quota_root_exempt_methods_bounded_eviction_and_concurrency() {
    let root_plugin: QuotaPlugin = QuotaPlugin::compile(
        QuotaConfig::default()
            .with_exempt_prefix("/")
            .with_include_headers(false),
    )
    .unwrap();
    let mut ctx_root: Context = make_ctx(Method::Options, "/any", &[], HttpVersion::Http1_1);
    assert_eq!(
        root_plugin.evaluate(&mut ctx_root).get_outcome(),
        QuotaOutcome::Bypassed
    );
    assert_eq!(method_to_bit(&Method::Head), QUOTA_METHOD_HEAD);
    assert_eq!(method_to_bit(&Method::Options), QUOTA_METHOD_OPTIONS);
    assert_eq!(method_to_bit(&Method::Connect), 0);
    assert!(!path_matches_prefix("/v10/items", "/v1"));
    assert!(path_matches_prefix("/v1", "/v1"));
    assert!(path_matches_prefix("/v1/items", "/v1"));
    let cap_plugin: QuotaPlugin = QuotaPlugin::compile(
        QuotaConfig::with_default_plan_name("tiny")
            .with_plan(QuotaPlan::new("tiny", 1, 10_000))
            .with_max_keys(1)
            .with_include_headers(false),
    )
    .unwrap();
    let mut same_shard_keys: Vec<String> = Vec::new();
    let mut candidate: usize = 0;
    while same_shard_keys.len() < 4 {
        let key: String = format!("evict-key-{candidate}");
        if quota_shard_idx(&key) == 0 {
            same_shard_keys.push(key);
        }
        candidate += 1;
    }
    let mut c0: Context = make_ctx(
        Method::Get,
        "/",
        &[("x-api-key", &same_shard_keys[0])],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        cap_plugin.evaluate_at_ms(&mut c0, 100).get_outcome(),
        QuotaOutcome::Allowed
    );
    let mut c1: Context = make_ctx(
        Method::Get,
        "/",
        &[("x-api-key", &same_shard_keys[1])],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        cap_plugin.evaluate_at_ms(&mut c1, 200).get_outcome(),
        QuotaOutcome::Allowed
    );
    let mut c2: Context = make_ctx(
        Method::Get,
        "/",
        &[("x-api-key", &same_shard_keys[2])],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        cap_plugin.evaluate_at_ms(&mut c2, 5_000).get_outcome(),
        QuotaOutcome::Allowed
    );
    assert!(cap_plugin.tracked_keys() <= 1);
    let existing_slot: Arc<QuotaSlot> = cap_plugin.inner.store.get_or_insert_slow(
        &same_shard_keys[2],
        quota_shard_idx(&same_shard_keys[2]),
        5_000,
    );
    let plan_ref: &CompiledPlan = &cap_plugin.inner.plans[0];
    existing_slot.charge_unconditional(plan_ref, 2, 5_000);
    existing_slot.charge_unconditional(plan_ref, 3, 6_000);
    existing_slot.charge_unconditional(plan_ref, 4, 20_000);
    let conc_plugin: QuotaPlugin = QuotaPlugin::compile(
        QuotaConfig::with_default_plan_name("burst")
            .with_plan(QuotaPlan::new("burst", 60, 50))
            .with_include_headers(false),
    )
    .unwrap();
    let allowed_total: usize = scope(|s: &Scope<'_, '_>| -> usize {
        let mut handles: Vec<ScopedJoinHandle<'_, usize>> = Vec::new();
        for _ in 0..4usize {
            let p: QuotaPlugin = conc_plugin.clone();
            handles.push(s.spawn(move || -> usize {
                let mut ok: usize = 0;
                for _ in 0..25usize {
                    let mut c: Context = make_ctx(
                        Method::Get,
                        "/burst",
                        &[("x-api-key", "shared")],
                        HttpVersion::Http1_1,
                    );
                    if p.evaluate_at_ms(&mut c, 1_000).get_outcome() == QuotaOutcome::Allowed {
                        ok += 1;
                    }
                }
                ok
            }));
        }
        handles
            .into_iter()
            .map(|h: ScopedJoinHandle<'_, usize>| h.join().unwrap())
            .sum::<usize>()
    });
    assert_eq!(allowed_total, 50);
}

#[tokio::test]
async fn quota_hooks_wire_429_monitor_and_response_byte_metering() {
    let (mut uninit_stream, _uninit_client): (Stream, TcpStream) = make_stream_pair().await;
    let mut uninit_ctx: Context = make_ctx(Method::Get, "/", &[], HttpVersion::Http1_1);
    assert_eq!(
        QuotaRequestHook::try_handle_sync(&mut uninit_stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_hook_u: QuotaRequestHook =
        QuotaRequestHook::new(&mut uninit_stream, &mut uninit_ctx).await;
    assert_eq!(
        req_hook_u.handle(&mut uninit_stream, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        QuotaResponseHook::try_handle_sync(&mut uninit_stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let resp_hook_u: QuotaResponseHook =
        QuotaResponseHook::new(&mut uninit_stream, &mut uninit_ctx).await;
    assert_eq!(
        resp_hook_u
            .handle(&mut uninit_stream, &mut uninit_ctx)
            .await,
        Status::Continue
    );
    let monitor_plugin: QuotaPlugin = QuotaPlugin::compile(
        QuotaConfig::with_default_plan_name("mon")
            .with_plan(QuotaPlan::new("mon", 60, 1))
            .with_mode(QuotaMode::Monitor),
    )
    .unwrap();
    let mut mon_ctx1: Context = make_ctx(
        Method::Get,
        "/m",
        &[("x-api-key", "m1")],
        HttpVersion::Http1_1,
    );
    assert!(monitor_plugin.try_enforce_sync(&mut mon_ctx1));
    let mut mon_ctx2: Context = make_ctx(
        Method::Get,
        "/m",
        &[("x-api-key", "m1")],
        HttpVersion::Http1_1,
    );
    assert!(monitor_plugin.try_enforce_sync(&mut mon_ctx2));
    assert_eq!(
        QuotaPlugin::decision(&mon_ctx2).unwrap().get_outcome(),
        QuotaOutcome::Rejected
    );
    let meter_disabled: QuotaPlugin = QuotaPlugin::compile(QuotaConfig::default()).unwrap();
    assert_eq!(meter_disabled.meter_response_bytes(&mon_ctx1), 0);
    let _: &QuotaPlugin = QuotaPlugin::init(
        QuotaConfig::with_default_plan_name("api")
            .with_plan(QuotaPlan::new("api", 60, 4))
            .with_response_bytes_per_unit(100),
    )
    .unwrap();
    assert!(QuotaPlugin::get().is_some());
    let (mut stream1, _client1): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx1: Context = make_ctx(
        Method::Get,
        "/data",
        &[("x-api-key", "hook-user")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        QuotaRequestHook::try_handle_sync(&mut stream1, &mut ctx1),
        Some(Status::Continue)
    );
    ctx1.get_mut_response().set_body(vec![b'x'; 250]);
    assert_eq!(
        QuotaResponseHook::try_handle_sync(&mut stream1, &mut ctx1),
        Some(Status::Continue)
    );
    let mut empty_body_ctx: Context = make_ctx(
        Method::Get,
        "/data",
        &[("x-api-key", "hook-user-empty")],
        HttpVersion::Http1_1,
    );
    let resp_hook_empty: QuotaResponseHook =
        QuotaResponseHook::new(&mut stream1, &mut empty_body_ctx).await;
    assert_eq!(
        resp_hook_empty
            .handle(&mut stream1, &mut empty_body_ctx)
            .await,
        Status::Continue
    );
    let mut no_key_ctx: Context = make_ctx(Method::Get, "/untracked", &[], HttpVersion::Http1_1);
    no_key_ctx.get_mut_response().set_body(vec![b'z'; 120]);
    assert_eq!(
        QuotaPlugin::get()
            .unwrap()
            .meter_response_bytes(&no_key_ctx),
        0
    );
    let (mut stream2, mut client2): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx2: Context = make_ctx(
        Method::Get,
        "/data",
        &[("x-api-key", "hook-user")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        QuotaRequestHook::try_handle_sync(&mut stream2, &mut ctx2),
        None
    );
    let req_hook2: QuotaRequestHook = QuotaRequestHook::new(&mut stream2, &mut ctx2).await;
    assert_eq!(
        req_hook2.handle(&mut stream2, &mut ctx2).await,
        Status::Reject
    );
    drop(stream2);
    let mut wire_h1: Vec<u8> = Vec::new();
    let _: usize = client2.read_to_end(&mut wire_h1).await.unwrap();
    let text_h1: String = String::from_utf8(wire_h1).unwrap();
    assert!(text_h1.starts_with("HTTP/1.1 429 Too Many Requests\r\n"));
    assert!(text_h1.contains("retry-after:"));
    assert!(text_h1.ends_with("{\"error\":\"quota_exceeded\",\"status\":429}"));
    let (mut stream3, mut client3): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx3: Context = make_ctx(
        Method::Get,
        "/data",
        &[("x-api-key", "hook-user")],
        HttpVersion::Http2,
    );
    let req_hook3: QuotaRequestHook = QuotaRequestHook::new(&mut stream3, &mut ctx3).await;
    assert_eq!(
        req_hook3.handle(&mut stream3, &mut ctx3).await,
        Status::Reject
    );
    drop(stream3);
    let mut wire_h2: Vec<u8> = Vec::new();
    let _: usize = client3.read_to_end(&mut wire_h2).await.unwrap();
    let text_h2: String = String::from_utf8(wire_h2).unwrap();
    assert!(text_h2.contains("429 Too Many Requests"));
    assert!(text_h2.contains(CONTENT_TYPE));
    let (mut stream4, mut client4): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx4: Context = make_ctx(
        Method::Head,
        "/data",
        &[("x-api-key", "hook-user")],
        HttpVersion::Http1_1,
    );
    let req_hook4: QuotaRequestHook = QuotaRequestHook::new(&mut stream4, &mut ctx4).await;
    assert_eq!(
        req_hook4.handle(&mut stream4, &mut ctx4).await,
        Status::Reject
    );
    drop(stream4);
    let mut wire_head: Vec<u8> = Vec::new();
    let _: usize = client4.read_to_end(&mut wire_head).await.unwrap();
    let text_head: String = String::from_utf8(wire_head).unwrap();
    assert!(text_head.contains("429 Too Many Requests"));
    assert!(!text_head.contains("quota_exceeded"));
    let (mut stream5, _client5): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx5: Context = make_ctx(
        Method::Get,
        "/data",
        &[("x-api-key", "fresh-direct-handle")],
        HttpVersion::Http1_1,
    );
    let req_hook5: QuotaRequestHook = QuotaRequestHook::new(&mut stream5, &mut ctx5).await;
    assert_eq!(
        req_hook5.handle(&mut stream5, &mut ctx5).await,
        Status::Continue
    );
}

#[test]
fn quota_shard_word_and_u64_stack_formatting_edges() {
    assert!(quota_shard_idx("12345678") < QUOTA_SHARD_COUNT);
    assert!(quota_shard_idx("1234567890abcdef") < QUOTA_SHARD_COUNT);
    assert!(quota_shard_idx("short") < QUOTA_SHARD_COUNT);
    assert!(quota_shard_idx("1234567890") < QUOTA_SHARD_COUNT);
    let mut buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    assert_eq!(format_u64_uninit(0, &mut buf), "0");
    assert_eq!(format_u64_uninit(9, &mut buf), "9");
    assert_eq!(format_u64_uninit(42, &mut buf), "42");
    assert_eq!(format_u64_uninit(100, &mut buf), "100");
    assert_eq!(format_u64_uninit(123_456_789, &mut buf), "123456789");
    let mut wire_buf: [MaybeUninit<u8>; 256] = [MaybeUninit::uninit(); 256];
    let wire: &[u8] = build_429_wire_uninit(42, &mut wire_buf);
    assert!(String::from_utf8_lossy(wire).contains("retry-after:42\r\n\r\n"));
    let mut ka_ctx: Context = Context::default();
    assert!(take_quota_reject(&mut ka_ctx).is_none());
    store_quota_reject(&mut ka_ctx, 5);
    store_quota_reject(&mut ka_ctx, 9);
    assert_eq!(take_quota_reject(&mut ka_ctx), Some(9));
    assert!(take_quota_reject(&mut ka_ctx).is_none());
    let shared_q: ArcAnySendSync = Arc::clone(
        ka_ctx
            .get_attributes()
            .get(ATTR_QUOTA_REJECT_MAP_KEY)
            .unwrap(),
    );
    assert!(take_quota_reject(&mut ka_ctx).is_none());
    store_quota_reject(&mut ka_ctx, 11);
    drop(shared_q);
    assert_eq!(take_quota_reject(&mut ka_ctx), Some(11));
    ka_ctx
        .get_mut_attributes()
        .insert(ATTR_QUOTA_REJECT_MAP_KEY.to_owned(), Arc::new(1u8));
    assert!(take_quota_reject(&mut ka_ctx).is_none());
    store_quota_reject(&mut ka_ctx, 3);
    assert_eq!(take_quota_reject(&mut ka_ctx), Some(3));
    let dec: QuotaDecision = QuotaDecision {
        outcome: QuotaOutcome::Allowed,
        plan: "p".to_owned(),
        cost: 1,
        limit: 10,
        used: 1,
        remaining: 9,
        reset_after_secs: 60,
        retry_after_secs: 0,
    };
    let summary: QuotaEvalSummary = QuotaEvalSummary {
        outcome: dec.get_outcome(),
        plan_idx: 0,
        cost: dec.get_cost(),
        limit: dec.get_limit(),
        used: dec.get_used(),
        remaining: dec.get_remaining(),
        reset_after_secs: dec.get_reset_after_secs(),
        retry_after_secs: dec.get_retry_after_secs(),
    };
    store_quota_state_in_place(&mut ka_ctx, summary, dec.get_plan().as_str(), None);
    store_quota_state_in_place(&mut ka_ctx, summary, dec.get_plan().as_str(), None);
    let shared_d: ArcAnySendSync = Arc::clone(
        ka_ctx
            .get_attributes()
            .get(ATTR_QUOTA_DECISION_MAP_KEY)
            .unwrap(),
    );
    store_quota_state_in_place(&mut ka_ctx, summary, dec.get_plan().as_str(), None);
    drop(shared_d);
    ka_ctx
        .get_mut_attributes()
        .insert(ATTR_QUOTA_DECISION_MAP_KEY.to_owned(), Arc::new(1u8));
    store_quota_state_in_place(&mut ka_ctx, summary, dec.get_plan().as_str(), None);

    let mut multi_cfg: QuotaConfig =
        QuotaConfig::with_default_plan_name("p0").with_response_bytes_per_unit(64);
    for i in 0..6usize {
        multi_cfg = multi_cfg.with_plan(QuotaPlan::new(format!("p{i}"), 60, 1000));
    }
    let multi_plugin: QuotaPlugin = QuotaPlugin::compile(multi_cfg).unwrap();
    let long_key: String = "k".repeat(150);
    let mut ctx_long: Context = make_ctx(
        Method::Get,
        "/api/data",
        &[("x-api-key", long_key.as_str()), ("x-quota-tier", "P3")],
        HttpVersion::Http1_1,
    );
    let d_long: QuotaDecision = multi_plugin.evaluate(&mut ctx_long);
    assert_eq!(d_long.get_plan().as_str(), "p3");
    let mut ctx_long_tier: Context = make_ctx(
        Method::Get,
        "/api/data",
        &[("x-api-key", "u1"), ("x-quota-tier", &"T".repeat(80))],
        HttpVersion::Http1_1,
    );
    let d_fallback: QuotaDecision = multi_plugin.evaluate(&mut ctx_long_tier);
    assert_eq!(d_fallback.get_plan().as_str(), "p0");
    let mut ctx_exact_tier: Context = make_ctx(
        Method::Get,
        "/api/data",
        &[("x-api-key", "u2"), ("x-quota-tier", "p2")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        multi_plugin
            .evaluate(&mut ctx_exact_tier)
            .get_plan()
            .as_str(),
        "p2"
    );

    let mut ctx_subj: Context = make_ctx(Method::Get, "/api/data", &[], HttpVersion::Http1_1);
    QuotaPlugin::attach_subject(&mut ctx_subj, QuotaSubject::new("sub-user").with_tier("p4"));
    assert_eq!(
        multi_plugin.evaluate(&mut ctx_subj).get_plan().as_str(),
        "p4"
    );

    let mut ctx_empty_hdr: Context = Context::default();
    let _: Option<VecDeque<String>> = ctx_empty_hdr
        .get_mut_request()
        .get_mut_headers()
        .insert("x-api-key".to_owned(), VecDeque::new());
    let mut ws_dq: VecDeque<String> = VecDeque::new();
    ws_dq.push_back("   ".to_owned());
    let _: Option<VecDeque<String>> = ctx_empty_hdr
        .get_mut_request()
        .get_mut_headers()
        .insert("x-quota-tier".to_owned(), ws_dq);
    assert_eq!(
        request_key_tier_headers(ctx_empty_hdr.get_request(), "x-api-key", "x-quota-tier"),
        (None, None)
    );

    let mut meter_ctx: Context = Context::default();
    assert!(find_attr_ref(meter_ctx.get_attributes(), ATTR_QUOTA_DECISION_MAP_KEY).is_none());
    meter_ctx.set_attribute("pad0", 1u8);
    assert!(find_attr_ref(meter_ctx.get_attributes(), ATTR_QUOTA_DECISION_MAP_KEY).is_none());
    store_quota_state_in_place(&mut meter_ctx, summary, "p0", Some(("k1", 0)));
    store_quota_state_in_place(&mut meter_ctx, summary, "p1", Some(("k1", 1)));
    store_quota_state_in_place(&mut meter_ctx, summary, "p1", Some(("k2", 2)));
    let sk: ArcAnySendSync = Arc::clone(
        meter_ctx
            .get_attributes()
            .get(ATTR_QUOTA_RESOLVED_KEY_MAP_KEY)
            .unwrap(),
    );
    let sp: ArcAnySendSync = Arc::clone(
        meter_ctx
            .get_attributes()
            .get(ATTR_QUOTA_PLAN_IDX_MAP_KEY)
            .unwrap(),
    );
    store_quota_state_in_place(&mut meter_ctx, summary, "p1", Some(("k3", 3)));
    drop(sk);
    drop(sp);
    let _: Option<ArcAnySendSync> = meter_ctx
        .get_mut_attributes()
        .insert(ATTR_QUOTA_RESOLVED_KEY_MAP_KEY.to_owned(), Arc::new(1u8));
    let _: Option<ArcAnySendSync> = meter_ctx
        .get_mut_attributes()
        .insert(ATTR_QUOTA_PLAN_IDX_MAP_KEY.to_owned(), Arc::new(1u8));
    store_quota_state_in_place(&mut meter_ctx, summary, "p1", Some(("k4", 4)));
    for i in 1..7usize {
        meter_ctx.set_attribute(format!("pad_{i}"), i);
    }
    assert!(find_attr_ref(meter_ctx.get_attributes(), ATTR_QUOTA_DECISION_MAP_KEY).is_some());
    store_quota_state_in_place(&mut meter_ctx, summary, "p2", Some(("k5", 5)));
    let mut big_miss_ctx: Context = Context::default();
    for i in 0..7usize {
        big_miss_ctx.set_attribute(format!("bm_{i}"), i);
    }
    assert!(find_attr_ref(big_miss_ctx.get_attributes(), ATTR_QUOTA_DECISION_MAP_KEY).is_none());
    store_quota_state_in_place(&mut big_miss_ctx, summary, "p0", Some(("k6", 0)));

    let mut cold_meter_ctx: Context = Context::default();
    let _: &mut Response = cold_meter_ctx.get_mut_response().set_body(vec![b'x'; 128]);
    store_quota_state_in_place(
        &mut cold_meter_ctx,
        summary,
        "p0",
        Some(("never-seen-key", 0)),
    );
    assert_eq!(multi_plugin.meter_response_bytes(&cold_meter_ctx), 2);

    assert!(QuotaPlugin::init(QuotaConfig::with_default_plan_name("missing")).is_err());
    let empty_req: Request = Request::default();
    assert_eq!(
        request_key_tier_headers(&empty_req, "x-api-key", "x-quota-tier"),
        (None, None)
    );
    let mut ctx_tier_extra: Context = make_ctx(
        Method::Get,
        "/api/data",
        &[
            ("x-quota-tier", "p1"),
            ("x-unrelated-1", "v1"),
            ("x-unrelated-2", "v2"),
        ],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        request_key_tier_headers(ctx_tier_extra.get_request(), "x-api-key", "x-quota-tier"),
        (None, Some("p1"))
    );
    QuotaPlugin::attach_subject(&mut ctx_tier_extra, QuotaSubject::new("only-key-no-tier"));
    assert_eq!(
        multi_plugin
            .evaluate(&mut ctx_tier_extra)
            .get_plan()
            .as_str(),
        "p1"
    );
    let mut ctx_no_rej: Context = Context::default();
    ctx_no_rej.set_attribute("other", 1u8);
    assert!(take_quota_reject(&mut ctx_no_rej).is_none());
}

#[test]
fn quota_wave15_large_maps_upsert_and_many_plans_edges() {
    assert!(!path_matches_prefix("", "/"));
    assert!(!path_matches_prefix("no-leading-slash", "/"));
    assert!(!path_matches_prefix("/a", "/api"));
    assert!(!path_matches_prefix("/apx", "/api"));
    assert!(path_matches_prefix("/api/1", "/api"));

    let big_ms: u64 = FAST_DIV1000_MAX + 5_000;
    assert_eq!(div_ceil_1000_fast(big_ms), big_ms.div_ceil(1_000));
    let mut num_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let big_u64: u64 = FAST_DIV100_MAX + 12_345;
    assert_eq!(
        format_u64_uninit(big_u64, &mut num_buf),
        big_u64.to_string()
    );

    let (mask, min_len, no_root): ([u64; 4], usize, bool) = build_path_mix_mask(&["/api"]);
    assert!(!no_root);
    assert!(!path_mix_may_match("/", &mask, min_len, no_root));
    let (mask2, min_len2, has_root2): ([u64; 4], usize, bool) =
        build_path_mix_mask(&["/", "/a", "/b"]);
    assert!(has_root2);
    assert_eq!(min_len2, 2);
    assert!(path_mix_may_match("/a/1", &mask2, min_len2, false));
    assert!(!path_mix_may_match("/z/1", &mask2, min_len2, false));

    let fd_pow2: FastDiv64 = FastDiv64::new(1024);
    assert_eq!(fd_pow2.div_rem(4099), (4, 3));
    let fd_norm: FastDiv64 = FastDiv64::new(60_000);
    let huge_n: u64 = FAST_DIV_MAX + 123_456;
    assert_eq!(fd_norm.div_rem(huge_n), (huge_n / 60_000, huge_n % 60_000));
    let fd_huge: FastDiv64 = FastDiv64::new(FAST_DIV_MAX + 1);
    assert_eq!(fd_huge.div_rem((FAST_DIV_MAX + 1) * 2 + 9), (2, 9));

    let mut sp_resp: Response = Response::default();
    sp_resp
        .set_header("x-thirteen-13", "1")
        .set_header("x-fifteen-char1", "1")
        .set_header("x-seventeen-char1", "1")
        .set_header(HEADER_X_QUOTA_LIMIT, "100")
        .set_header(HEADER_X_QUOTA_RESET, "60")
        .set_header(HEADER_X_QUOTA_REMAINING, "50");
    let _: Option<VecDeque<String>> = sp_resp
        .get_mut_headers()
        .insert(HEADER_X_QUOTA_WARNING.to_owned(), VecDeque::new());
    upsert_quota_headers_single_pass(&mut sp_resp, "100", "49", "59", Some("soft-limit"));
    assert_eq!(
        sp_resp
            .try_get_header_back(HEADER_X_QUOTA_WARNING)
            .as_deref(),
        Some("soft-limit")
    );
    let mut sp_miss_warn: Response = Response::default();
    sp_miss_warn.set_header("x-pre", "1");
    upsert_quota_headers_single_pass(&mut sp_miss_warn, "10", "9", "5", Some("warn"));
    assert_eq!(
        sp_miss_warn
            .try_get_header_back(HEADER_X_QUOTA_WARNING)
            .as_deref(),
        Some("warn")
    );
    let mut sp_only_warn: Response = Response::default();
    sp_only_warn.set_header(HEADER_X_QUOTA_WARNING, "old-warn");
    upsert_quota_headers_single_pass(&mut sp_only_warn, "10", "9", "5", Some("new-warn"));
    assert_eq!(
        sp_only_warn
            .try_get_header_back(HEADER_X_QUOTA_WARNING)
            .as_deref(),
        Some("new-warn")
    );
    let mut sp_large: Response = Response::default();
    for i in 0..24usize {
        sp_large.set_header(format!("x-ql-{i}"), "1");
    }
    upsert_quota_headers_single_pass(&mut sp_large, "10", "8", "5", None);
    upsert_quota_headers_single_pass(&mut sp_large, "10", "7", "5", Some("warn-large"));
    assert_eq!(
        sp_large
            .try_get_header_back(HEADER_X_QUOTA_WARNING)
            .as_deref(),
        Some("warn-large")
    );

    let mut req_large_kt: Request = Request::default();
    for i in 0..24usize {
        let _: Option<VecDeque<String>> = req_large_kt
            .get_mut_headers()
            .insert(format!("x-lk-{i}"), VecDeque::from(["1".to_owned()]));
    }
    let _: Option<VecDeque<String>> = req_large_kt
        .get_mut_headers()
        .insert("x-api-key".to_owned(), VecDeque::from(["k-big".to_owned()]));
    let _: Option<VecDeque<String>> = req_large_kt.get_mut_headers().insert(
        "x-quota-tier".to_owned(),
        VecDeque::from(["pro".to_owned()]),
    );
    assert_eq!(
        request_key_tier_headers(&req_large_kt, "x-api-key", "x-quota-tier"),
        (Some("k-big"), Some("pro"))
    );
    let mut req_tier_first: Request = Request::default();
    let _: Option<VecDeque<String>> = req_tier_first
        .get_mut_headers()
        .insert("x-tier-a".to_owned(), VecDeque::from(["t1".to_owned()]));
    let _: Option<VecDeque<String>> = req_tier_first
        .get_mut_headers()
        .insert("x-key-b".to_owned(), VecDeque::from(["k1".to_owned()]));
    assert_eq!(
        request_key_tier_headers(&req_tier_first, "x-key-b", "x-tier-a"),
        (Some("k1"), Some("t1"))
    );
    assert_eq!(
        request_key_tier_headers(&req_tier_first, "x-tier-a", "x-key-b"),
        (Some("t1"), Some("k1"))
    );

    let huge_win_plugin: QuotaPlugin = QuotaPlugin::compile(
        QuotaConfig::with_default_plan_name("huge")
            .with_plan(QuotaPlan::new("huge", 2_000_000, u64::from(u32::MAX)))
            .with_route(RouteCost::prefix("/bulk", u64::from(u32::MAX))),
    )
    .expect("compile huge");
    let mut ctx_huge: Context = make_ctx(
        Method::Get,
        "/bulk/run",
        &[("x-api-key", "huge-u1")],
        HttpVersion::Http1_1,
    );
    let d_h1: QuotaDecision = huge_win_plugin.evaluate_at_ms(&mut ctx_huge, 1_000);
    assert_eq!(d_h1.get_outcome(), QuotaOutcome::Allowed);
    let mut ctx_huge2: Context = make_ctx(
        Method::Get,
        "/other",
        &[("x-api-key", "huge-u1")],
        HttpVersion::Http1_1,
    );
    let d_h2: QuotaDecision = huge_win_plugin.evaluate_at_ms(&mut ctx_huge2, 2_000_001_000);
    assert_eq!(d_h2.get_outcome(), QuotaOutcome::Allowed);

    let exact_only_plugin: QuotaPlugin = QuotaPlugin::compile(
        QuotaConfig::with_default_plan_name("p")
            .with_plan(QuotaPlan::new("p", 60, 100))
            .with_route(RouteCost::exact("/only-exact", 5)),
    )
    .expect("compile exact");
    let mut ctx_eo: Context = make_ctx(
        Method::Get,
        "/miss",
        &[("x-api-key", "u-eo")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        exact_only_plugin
            .evaluate_at_ms(&mut ctx_eo, 1_000)
            .get_cost(),
        1
    );
    let prefix_only_plugin: QuotaPlugin = QuotaPlugin::compile(
        QuotaConfig::with_default_plan_name("p")
            .with_plan(QuotaPlan::new("p", 60, 100))
            .with_route(RouteCost::prefix("/api", 5)),
    )
    .expect("compile prefix");
    let mut ctx_po: Context = make_ctx(
        Method::Get,
        "/apx",
        &[("x-api-key", "u-po")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        prefix_only_plugin
            .evaluate_at_ms(&mut ctx_po, 1_000)
            .get_cost(),
        1
    );

    let mut small_resp: Response = Response::default();
    let _: Option<VecDeque<String>> = small_resp
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    upsert_response_header_fast(&mut small_resp, "x-empty", "v1");
    upsert_response_header_fast(&mut small_resp, "x-empty", "v2");
    upsert_response_header_fast(&mut small_resp, "x-new", "v3");
    assert_eq!(
        small_resp.try_get_header_back("x-empty").as_deref(),
        Some("v2")
    );
    let mut big_resp: Response = Response::default();
    for i in 0..24usize {
        big_resp.set_header(format!("x-h-{i}"), format!("v-{i}"));
    }
    upsert_response_header_fast(&mut big_resp, "x-new", "v4");
    assert_eq!(big_resp.try_get_header_back("x-new").as_deref(), Some("v4"));

    let mut big_ctx: Context = Context::default();
    for i in 0..24usize {
        big_ctx.set_attribute(format!("k{i}"), i);
    }
    assert!(QuotaPlugin::decision(&big_ctx).is_none());
    store_quota_reject(&mut big_ctx, 7);
    assert_eq!(take_quota_reject(&mut big_ctx), Some(7));

    let mut plans: Vec<QuotaPlan> = Vec::new();
    for i in 0..18usize {
        plans.push(
            QuotaPlan::new(format!("plan_{i}"), 60, 10)
                .with_soft_warn_bps(5_000)
                .with_overage_limit(5),
        );
    }
    let long_plan_name: String = format!("long_{}", "x".repeat(70));
    plans.push(QuotaPlan::new(long_plan_name.clone(), 60, 100));
    let mut cfg: QuotaConfig = QuotaConfig::with_default_plan_name("plan_0");
    cfg.set_plans(plans);
    cfg.set_routes(vec![
        RouteCost::exact("/exact_only", 3),
        RouteCost::prefix("/prefix_only", 4),
    ]);
    cfg.set_exempt_prefixes(vec!["/healthz".to_owned()]);
    cfg.set_include_headers(true);
    let plugin: QuotaPlugin = QuotaPlugin::compile(cfg).expect("compile");

    let mut ctx_keepalive: Context = make_ctx(
        Method::Get,
        "/unmatched",
        &[("x-api-key", "k1"), ("x-quota-tier", "PLAN_1")],
        HttpVersion::Http1_1,
    );
    ctx_keepalive.get_mut_response().set_header("x-pre", "1");
    let d1: QuotaDecision = plugin.evaluate_at_ms(&mut ctx_keepalive, 1_000);
    assert_eq!(d1.get_plan(), "plan_1");
    for step in 0..12u64 {
        let _: QuotaDecision = plugin.evaluate_at_ms(&mut ctx_keepalive, 1_001 + step);
    }

    let mut ctx_exact_tier: Context = make_ctx(
        Method::Get,
        "/unmatched",
        &[("x-api-key", "k2"), ("x-quota-tier", "plan_2")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        plugin.evaluate_at_ms(&mut ctx_exact_tier, 1_000).get_plan(),
        "plan_2"
    );

    let upper_long: String = long_plan_name.to_ascii_uppercase();
    let mut ctx_long_tier: Context = make_ctx(
        Method::Get,
        "/unmatched",
        &[("x-api-key", "k3"), ("x-quota-tier", upper_long.as_str())],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        plugin.evaluate_at_ms(&mut ctx_long_tier, 1_000).get_plan(),
        long_plan_name.as_str()
    );

    let mut ctx_unknown_tier: Context = make_ctx(
        Method::Get,
        "/unmatched",
        &[("x-api-key", "k4"), ("x-quota-tier", "NO_SUCH_TIER")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        plugin
            .evaluate_at_ms(&mut ctx_unknown_tier, 1_000)
            .get_plan(),
        "plan_0"
    );

    let mut ctx_root_exempt_miss: Context = make_ctx(
        Method::Get,
        "/",
        &[("x-api-key", "k5")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        plugin
            .evaluate_at_ms(&mut ctx_root_exempt_miss, 1_000)
            .get_outcome(),
        QuotaOutcome::Allowed
    );
    let mut ctx_prefix_b1_miss: Context = make_ctx(
        Method::Get,
        "/p_other",
        &[("x-api-key", "k6")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        plugin
            .evaluate_at_ms(&mut ctx_prefix_b1_miss, 1_000)
            .get_cost(),
        1
    );

    assert!(quota_shard_idx("") < QUOTA_SHARD_COUNT);
    assert!(quota_shard_idx("abc") < QUOTA_SHARD_COUNT);
    assert!(quota_shard_idx("0123456789abcdef0123") < QUOTA_SHARD_COUNT);

    let mut qtable: QuotaShardTable = QuotaShardTable::new();
    for i in 0..12usize {
        let slot: Arc<QuotaSlot> = Arc::new(QuotaSlot::new(100 + (i as u64) * 10));
        qtable.insert_new(format!("k-{i}"), slot);
    }
    assert_eq!(qtable.len(), 12);
    assert!(qtable.large.is_some());
    assert!(qtable.get("k-0").is_some());
    assert!(qtable.get("missing").is_none());
    let ev_large: usize = qtable.evict_stale_or_oldest(150, 45, 5);
    assert!(ev_large >= 1);
    let ev_large_under: usize = qtable.evict_stale_or_oldest(150, 1_000, 100);
    assert_eq!(ev_large_under, 0);
    let mut qtable_small: QuotaShardTable = QuotaShardTable::new();
    qtable_small.insert_new("aaa".to_owned(), Arc::new(QuotaSlot::new(100)));
    qtable_small.insert_new("aa".to_owned(), Arc::new(QuotaSlot::new(100)));
    qtable_small.insert_new("bb".to_owned(), Arc::new(QuotaSlot::new(50)));
    qtable_small.insert_new("cc".to_owned(), Arc::new(QuotaSlot::new(200)));
    assert!(qtable_small.get("dd").is_none());
    assert_eq!(qtable_small.evict_stale_or_oldest(250, 1_000, 2), 1);
    assert_eq!(qtable_small.evict_stale_or_oldest(250, 1_000, 10), 0);

    let mut r_part: Response = Response::default();
    r_part.set_header(HEADER_X_QUOTA_LIMIT, "10");
    upsert_quota_headers_single_pass(&mut r_part, "20", "19", "60", Some("warn"));
    let mut r_part2: Response = Response::default();
    r_part2.set_header(HEADER_X_QUOTA_REMAINING, "5");
    r_part2.set_header(HEADER_X_QUOTA_WARNING, "old");
    upsert_quota_headers_single_pass(&mut r_part2, "20", "19", "60", Some("new"));
    let mut r_part3: Response = Response::default();
    r_part3.set_header(HEADER_X_QUOTA_RESET, "1");
    upsert_quota_headers_single_pass(&mut r_part3, "20", "19", "60", None);
    let mut r_big: Response = Response::default();
    for i in 0..24usize {
        r_big.set_header(format!("x-q-{i}"), "1");
    }
    upsert_quota_headers_single_pass(&mut r_big, "20", "19", "60", Some("w"));
    upsert_quota_headers_single_pass(&mut r_big, "20", "18", "59", None);

    let sum_stub: QuotaEvalSummary = QuotaEvalSummary {
        outcome: QuotaOutcome::Allowed,
        plan_idx: 0,
        cost: 1,
        limit: 100,
        used: 1,
        remaining: 99,
        reset_after_secs: 60,
        retry_after_secs: 0,
    };
    let mut ctx_s: Context = Context::default();
    ctx_s.set_attribute("other", 1u8);
    store_quota_state_in_place(&mut ctx_s, sum_stub, "p1", None);
    store_quota_state_in_place(&mut ctx_s, sum_stub, "p1", Some(("u1", 0)));
    store_quota_state_in_place(&mut ctx_s, sum_stub, "p1", Some(("u1", 0)));
    store_quota_state_in_place(&mut ctx_s, sum_stub, "p2", Some(("u2", 1)));
    let _: Option<ArcAnySendSync> = ctx_s
        .get_mut_attributes()
        .insert(ATTR_QUOTA_DECISION_MAP_KEY.to_owned(), Arc::new(1u8));
    let _: Option<ArcAnySendSync> = ctx_s
        .get_mut_attributes()
        .insert(ATTR_QUOTA_RESOLVED_KEY_MAP_KEY.to_owned(), Arc::new(1u8));
    let _: Option<ArcAnySendSync> = ctx_s
        .get_mut_attributes()
        .insert(ATTR_QUOTA_PLAN_IDX_MAP_KEY.to_owned(), Arc::new(1u8));
    store_quota_state_in_place(&mut ctx_s, sum_stub, "p3", Some(("u3", 2)));
    assert_eq!(
        find_meter_attrs_single_pass(ctx_s.get_attributes()),
        Some(("u3", 2))
    );

    let mut ctx_partial_key: Context = Context::default();
    store_quota_state_in_place(&mut ctx_partial_key, sum_stub, "p0", None);
    let _: Option<ArcAnySendSync> = ctx_partial_key.get_mut_attributes().insert(
        ATTR_QUOTA_RESOLVED_KEY_MAP_KEY.to_owned(),
        Arc::new("k0".to_owned()),
    );
    assert_eq!(
        find_meter_attrs_single_pass(ctx_partial_key.get_attributes()),
        Some(("k0", 0))
    );
    store_quota_state_in_place(&mut ctx_partial_key, sum_stub, "p1", Some(("k1", 1)));
    let mut ctx_partial_plan: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_partial_plan
        .get_mut_attributes()
        .insert(ATTR_QUOTA_PLAN_IDX_MAP_KEY.to_owned(), Arc::new(0usize));
    store_quota_state_in_place(&mut ctx_partial_plan, sum_stub, "p1", Some(("k2", 2)));

    let mut ctx_big: Context = Context::default();
    for i in 0..24usize {
        ctx_big.set_attribute(format!("k{i}"), i);
    }
    assert!(find_meter_attrs_single_pass(ctx_big.get_attributes()).is_none());
    store_quota_state_in_place(&mut ctx_big, sum_stub, "p1", None);
    store_quota_state_in_place(&mut ctx_big, sum_stub, "p1", Some(("u1", 0)));
    store_quota_state_in_place(&mut ctx_big, sum_stub, "p1", Some(("u1", 0)));
    store_quota_state_in_place(&mut ctx_big, sum_stub, "p2", Some(("u2", 1)));
    let shared_b_dec: ArcAnySendSync = ctx_big
        .get_attributes()
        .get(ATTR_QUOTA_DECISION_MAP_KEY)
        .unwrap()
        .clone();
    let shared_b_key: ArcAnySendSync = ctx_big
        .get_attributes()
        .get(ATTR_QUOTA_RESOLVED_KEY_MAP_KEY)
        .unwrap()
        .clone();
    let shared_b_plan: ArcAnySendSync = ctx_big
        .get_attributes()
        .get(ATTR_QUOTA_PLAN_IDX_MAP_KEY)
        .unwrap()
        .clone();
    store_quota_state_in_place(&mut ctx_big, sum_stub, "p3", Some(("u3", 2)));
    drop(shared_b_dec);
    drop(shared_b_key);
    drop(shared_b_plan);
    let _: Option<ArcAnySendSync> = ctx_big
        .get_mut_attributes()
        .insert(ATTR_QUOTA_DECISION_MAP_KEY.to_owned(), Arc::new(1u8));
    let _: Option<ArcAnySendSync> = ctx_big
        .get_mut_attributes()
        .insert(ATTR_QUOTA_RESOLVED_KEY_MAP_KEY.to_owned(), Arc::new(1u8));
    let _: Option<ArcAnySendSync> = ctx_big
        .get_mut_attributes()
        .insert(ATTR_QUOTA_PLAN_IDX_MAP_KEY.to_owned(), Arc::new(1u8));
    store_quota_state_in_place(&mut ctx_big, sum_stub, "p4", Some(("u4", 3)));
    assert_eq!(
        find_meter_attrs_single_pass(ctx_big.get_attributes()),
        Some(("u4", 3))
    );

    let mut csr_cfg: QuotaConfig = QuotaConfig::with_default_plan_name("p")
        .with_plan(QuotaPlan::new("p", 60, 100))
        .with_route(RouteCost::prefix("/alpha", 2))
        .with_route(RouteCost::prefix("/beta", 3).with_methods(QUOTA_METHOD_POST))
        .with_route(RouteCost::prefix("/gamma", 4))
        .with_route(RouteCost::prefix("/delta", 5))
        .with_route(RouteCost::prefix("/epsilon", 6))
        .with_route(RouteCost::prefix("/zeta", 7))
        .with_route(RouteCost::prefix("/", 11).with_methods(QUOTA_METHOD_POST))
        .with_route(RouteCost::prefix("/", 9));
    csr_cfg = csr_cfg.with_route(RouteCost::prefix("/eta", 8));
    let csr_plugin: QuotaPlugin = QuotaPlugin::compile(csr_cfg).expect("compile csr");
    let mut c_hit: Context = make_ctx(
        Method::Get,
        "/alpha/1",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    assert_eq!(csr_plugin.evaluate_at_ms(&mut c_hit, 1_000).get_cost(), 2);
    let mut c_post: Context = make_ctx(
        Method::Post,
        "/beta/1",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    assert_eq!(csr_plugin.evaluate_at_ms(&mut c_post, 1_000).get_cost(), 3);
    let mut c_beta_get: Context = make_ctx(
        Method::Get,
        "/beta/1",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        csr_plugin.evaluate_at_ms(&mut c_beta_get, 1_000).get_cost(),
        9
    );
    let mut c_apx: Context = make_ctx(
        Method::Post,
        "/apx/1",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    assert_eq!(csr_plugin.evaluate_at_ms(&mut c_apx, 1_000).get_cost(), 11);
    let mut c_root: Context = make_ctx(
        Method::Get,
        "/unmatched",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    assert_eq!(csr_plugin.evaluate_at_ms(&mut c_root, 1_000).get_cost(), 9);
    let mut c_slash: Context = make_ctx(
        Method::Get,
        "/",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    assert_eq!(csr_plugin.evaluate_at_ms(&mut c_slash, 1_000).get_cost(), 9);
    let mut c_empty: Context = make_ctx(
        Method::Get,
        "",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    assert_eq!(csr_plugin.evaluate_at_ms(&mut c_empty, 1_000).get_cost(), 1);

    let all_root_csr: QuotaPlugin = QuotaPlugin::compile(
        QuotaConfig::with_default_plan_name("p")
            .with_plan(QuotaPlan::new("p", 60, 100))
            .with_route(RouteCost::prefix("/", 2).with_methods(QUOTA_METHOD_POST))
            .with_route(RouteCost::prefix("/", 3).with_methods(QUOTA_METHOD_PUT))
            .with_route(RouteCost::prefix("/", 4).with_methods(QUOTA_METHOD_DELETE))
            .with_route(RouteCost::prefix("/", 5).with_methods(QUOTA_METHOD_PATCH))
            .with_route(RouteCost::prefix("/", 6).with_methods(QUOTA_METHOD_HEAD))
            .with_route(RouteCost::prefix("/", 7).with_methods(QUOTA_METHOD_GET)),
    )
    .expect("compile all root csr");
    let mut c_all_root: Context = make_ctx(
        Method::Get,
        "/anything",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        all_root_csr
            .evaluate_at_ms(&mut c_all_root, 1_000)
            .get_cost(),
        7
    );
    let mut many_ex_cfg: QuotaConfig =
        QuotaConfig::default().with_plan(QuotaPlan::new("p", 60, 1000));
    let _: &mut QuotaConfig = many_ex_cfg.set_default_plan("p".to_owned());
    for i in 0..20usize {
        many_ex_cfg = many_ex_cfg.with_route(
            RouteCost::exact(format!("/r-{i:02}"), (i as u64) + 1).with_methods(QUOTA_METHOD_GET),
        );
    }
    many_ex_cfg = many_ex_cfg.with_route(RouteCost::exact("/r-any", 9));
    let many_ex_plugin: QuotaPlugin = QuotaPlugin::compile(many_ex_cfg).unwrap();
    let mut c_hit: Context = make_ctx(
        Method::Get,
        "/r-05",
        &[
            ("x-api-key", "k1"),
            ("x-other-9", "a"),
            ("x-other-12!!", "b"),
        ],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        many_ex_plugin.evaluate_at_ms(&mut c_hit, 1_000).get_cost(),
        6
    );
    let mut c_any: Context = make_ctx(
        Method::Post,
        "/r-any",
        &[("x-other-9", "a")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        many_ex_plugin.evaluate_at_ms(&mut c_any, 1_000).get_cost(),
        9
    );
    let mut c_mm: Context = make_ctx(
        Method::Post,
        "/r-05",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        many_ex_plugin.evaluate_at_ms(&mut c_mm, 1_000).get_cost(),
        1
    );
    let mut c_miss: Context = make_ctx(
        Method::Get,
        "/r-99",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        many_ex_plugin.evaluate_at_ms(&mut c_miss, 1_000).get_cost(),
        1
    );
    let mut c_mask_miss: Context = make_ctx(
        Method::Get,
        "/z-99",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        many_ex_plugin
            .evaluate_at_ms(&mut c_mask_miss, 1_000)
            .get_cost(),
        1
    );
    let mut small_ex_cfg: QuotaConfig = QuotaConfig::default()
        .with_plan(QuotaPlan::new("p", 60, 1000))
        .with_route(RouteCost::exact("/a", 2))
        .with_route(RouteCost::exact("/acde", 5));
    let _: &mut QuotaConfig = small_ex_cfg.set_default_plan("p".to_owned());
    let small_ex_plugin: QuotaPlugin = QuotaPlugin::compile(small_ex_cfg).unwrap();
    let mut c_sm: Context = make_ctx(
        Method::Get,
        "/acxe",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        small_ex_plugin.evaluate_at_ms(&mut c_sm, 1_000).get_cost(),
        1
    );
    let mut c_sm2: Context = make_ctx(
        Method::Get,
        "/acdx",
        &[("x-api-key", "k1")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        small_ex_plugin.evaluate_at_ms(&mut c_sm2, 1_000).get_cost(),
        1
    );
    let mut q_tbl: QuotaShardTable = QuotaShardTable::new();
    let qh: u64 = quota_key_hash("k1");
    q_tbl.insert_new_hashed(qh, "k1".to_owned(), Arc::new(QuotaSlot::new(0)));
    assert!(q_tbl.get_hashed(qh, "k2").is_none());
    assert!(q_tbl.get_hashed(qh, "k11").is_none());
    let mut big_plan_cfg: QuotaConfig =
        QuotaConfig::default().with_plan(QuotaPlan::new("big", 5_000_000, 10_000_000_000u64));
    let _: &mut QuotaConfig = big_plan_cfg.set_default_plan("big".to_owned());
    let big_plan_plugin: QuotaPlugin = QuotaPlugin::compile(big_plan_cfg).unwrap();
    let big_plan: &CompiledPlan = big_plan_plugin.inner.plans.last().unwrap();
    let win_ms: u64 = big_plan.window_ms;
    let big_slot: QuotaSlot = QuotaSlot::new(0);
    let _: (QuotaOutcome, u64, u64, u64, u64) =
        big_slot.evaluate_and_charge(big_plan, 4_000_000_000u64, 1_000);
    let _: (QuotaOutcome, u64, u64, u64, u64) =
        big_slot.evaluate_and_charge(big_plan, 1u64, win_ms + 1_000);
    let med_slot: QuotaSlot = QuotaSlot::new(0);
    let _: (QuotaOutcome, u64, u64, u64, u64) =
        med_slot.evaluate_and_charge(big_plan, 1_000u64, 1_000);
    let _: (QuotaOutcome, u64, u64, u64, u64) =
        med_slot.evaluate_and_charge(big_plan, 1u64, win_ms + 1_000);
}
