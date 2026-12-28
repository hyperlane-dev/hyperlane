use super::*;

fn make_ctx(path: &str, method: Method, version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    let _: &mut Request = ctx
        .get_mut_request()
        .set_path(path.to_owned())
        .set_method(method)
        .set_version(version);
    ctx
}

fn set_req_header(ctx: &mut Context, key: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::new();
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), vals);
}

async fn make_connected_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server, RequestConfig::default(), false);
    (stream, client)
}

#[test]
fn test_math_and_validators() {
    assert_eq!(ceil_kib(0), 0);
    assert_eq!(ceil_kib(1), 1);
    assert_eq!(ceil_kib(1024), 1);
    assert_eq!(ceil_kib(1025), 2);
    assert_eq!(scale_by_bps(500, COST_BPS_SCALE), 500);
    assert_eq!(scale_by_bps(500, 0), 0);
    assert_eq!(scale_by_bps(0, 20_000), 0);
    assert_eq!(scale_by_bps(100, 25_000), 250);
    assert_eq!(scale_by_bps(u64::MAX, 20_000), u64::MAX);
    assert_ne!(fnv1a_hash(b"acme"), 0);
    let mut buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    assert_eq!(format_u64_stack(0, &mut buf), "0");
    assert_eq!(format_u64_stack(123_456_789, &mut buf), "123456789");
    assert!(!validate_tenant_id(b""));
    let over64: [u8; 65] = [b'a'; 65];
    assert!(!validate_tenant_id(&over64));
    assert!(validate_tenant_id(b"acme-01_prod.us:1"));
    assert!(validate_tenant_id(b"short_ok"));
    assert!(!validate_tenant_id(b"bad space"));
    assert!(!validate_tenant_id(b"0123456789abcdef!tail"));
    assert!(!validate_tenant_id(b"0123456789abcde!valid_tail"));
    assert!(validate_tenant_id(
        b"tenant_0123456789_ABCDEFGHIJ_klmn.us:west-2"
    ));
    let exact64: [u8; 64] = [b'Z'; 64];
    assert!(validate_tenant_id(&exact64));
    assert!(validate_tenant_id_swar(b"short_1"));
    assert!(validate_tenant_id_swar(b"tenant_0123456789_valid"));
    assert!(!validate_tenant_id_swar(b"bad_ch!12345678"));
    assert!(!validate_tenant_id_swar(b"good1234bad!"));
    assert!(!validate_tenant_id_swar(&[0xFF; 8]));
    assert!(!validate_tenant_id_swar(b"good1234\x80"));
    assert!(!is_valid_token_name(b""));
    assert!(is_valid_token_name(b"X-Tenant_Id.1"));
    assert!(!is_valid_token_name(b"bad name"));
    assert!(!is_valid_header_value(b""));
    assert!(is_valid_header_value(b"text/plain; charset=utf-8"));
    assert!(!is_valid_header_value(b"bad\r\nvalue"));
    assert!(!is_valid_header_value(b"bad\x7fvalue"));
    assert_eq!(reject_reason_phrase(402), REASON_PAYMENT_REQUIRED);
    assert_eq!(reject_reason_phrase(429), REASON_TOO_MANY_REQUESTS);
    assert_eq!(reject_reason_phrase(403), REASON_BUDGET_EXCEEDED);
    assert!(normalize_path_rule("").is_err());
    assert!(normalize_path_rule("   ").is_err());
    assert!(normalize_path_rule("/bad path").is_err());
    assert!(normalize_path_rule("/bad\x7f").is_err());
    assert!(normalize_path_rule("/bad#frag").is_err());
    assert!(path_matches_segment_prefix("/v1/gpu", "/v1/gpu"));
    let mut hdr_ctx: Context = make_ctx("/test", Method::Get, HttpVersion::Http1_1);
    let _: Option<VecDeque<String>> = hdr_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert("x-tenant-id".to_owned(), VecDeque::new());
    assert!(extract_header_value(hdr_ctx.get_request().get_headers(), "x-tenant-id").is_none());
    set_req_header(&mut hdr_ctx, "x-tenant-id", "   ");
    assert!(extract_header_value(hdr_ctx.get_request().get_headers(), "x-tenant-id").is_none());
    let mut mixed_ctx: Context = make_ctx("/test", Method::Get, HttpVersion::Http1_1);
    let _: Option<VecDeque<String>> = mixed_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert("X-Other-Key".to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = mixed_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert("X-Tenant-Id".to_owned(), VecDeque::new());
    assert!(extract_header_value(mixed_ctx.get_request().get_headers(), "x-tenant-id").is_none());
    set_req_header(&mut mixed_ctx, "X-Tenant-Id", "   ");
    assert!(extract_header_value(mixed_ctx.get_request().get_headers(), "x-tenant-id").is_none());
    let mut no_cookie_ctx: Context = make_ctx("/test", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut no_cookie_ctx, "X-Test", "ignore=1");
    set_req_header(&mut no_cookie_ctx, "X-Longer-Hdr", "ignore=2");
    assert!(extract_cookie_value(no_cookie_ctx.get_request().get_headers(), "tid").is_none());
    let mut cookie_ctx: Context = make_ctx("/test", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut cookie_ctx, COOKIE, "novalue; other=1; tid=ok-1");
    assert_eq!(
        extract_cookie_value(cookie_ctx.get_request().get_headers(), "tid"),
        Some("ok-1")
    );
    let mut cl_ctx: Context = make_ctx("/test", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut cl_ctx, CONTENT_LENGTH, "not-a-number");
    assert_eq!(
        extract_request_ingress_bytes(cl_ctx.get_request().get_headers(), 77),
        77
    );
    let mut resp_ctx: Context = make_ctx("/test", Method::Get, HttpVersion::Http1_1);
    let _: &mut Response = resp_ctx
        .get_mut_response()
        .set_header("X-Other-Route-Tie", "keep");
    set_response_header_case_insensitive(
        resp_ctx.get_mut_response().get_mut_headers(),
        HEADER_COST_ROUTE_TIER,
        "tier-a",
    );
    assert_eq!(
        resp_ctx
            .get_response()
            .try_get_header_front(HEADER_COST_ROUTE_TIER)
            .as_deref(),
        Some("tier-a")
    );
    let slot: TenantLedgerSlot = TenantLedgerSlot::default();
    let hash_a: u64 = fnv1a_hash(b"abcd");
    slot.key_hash.store(hash_a, Ordering::Relaxed);
    slot.name_len.store(4, Ordering::Relaxed);
    slot.name_bytes[0].store(b'a', Ordering::Relaxed);
    slot.name_bytes[1].store(b'b', Ordering::Relaxed);
    slot.name_bytes[2].store(b'c', Ordering::Relaxed);
    slot.name_bytes[3].store(b'd', Ordering::Relaxed);
    assert!(slot_matches_tenant(&slot, hash_a, b"abcd"));
    assert!(!slot_matches_tenant(&slot, hash_a, b"abc"));
    assert!(!slot_matches_tenant(&slot, hash_a, b"abce"));
    let mut bad_route_cfg: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig =
        bad_route_cfg.add_route_rule(CostRouteRule::new("no-slash", "tier", 10_000));
    assert!(matches!(
        CostAttributionEngine::new(bad_route_cfg).err(),
        Some(CostAttributionError::InvalidPathRule(_))
    ));
}

#[test]
fn test_error_display_and_config_validation() {
    let errors: [CostAttributionError; 9] = [
        CostAttributionError::InvalidPathRule("bad".to_owned()),
        CostAttributionError::InvalidRouteTier("bad\n".to_owned()),
        CostAttributionError::InvalidMultiplier,
        CostAttributionError::InvalidExtractorName("bad name".to_owned()),
        CostAttributionError::InvalidTenantId("bad id".to_owned()),
        CostAttributionError::InvalidBudgetRange,
        CostAttributionError::InvalidRejectStatus(200),
        CostAttributionError::InvalidHeaderValue("".to_owned()),
        CostAttributionError::AlreadyInitialized,
    ];
    for err in &errors {
        assert!(!err.to_string().is_empty());
    }
    let mut cfg: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg.set_default_tenant("bad tenant".to_owned());
    assert!(matches!(
        CostAttributionEngine::new(cfg),
        Err(CostAttributionError::InvalidTenantId(_))
    ));
    let mut cfg2: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg2.set_default_tier("bad\ntier".to_owned());
    assert!(matches!(
        CostAttributionEngine::new(cfg2),
        Err(CostAttributionError::InvalidRouteTier(_))
    ));
    let mut cfg3: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg3.set_reject_status(200);
    assert!(matches!(
        CostAttributionEngine::new(cfg3),
        Err(CostAttributionError::InvalidRejectStatus(200))
    ));
    let mut cfg4: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg4.set_reject_content_type("".to_owned());
    assert!(matches!(
        CostAttributionEngine::new(cfg4),
        Err(CostAttributionError::InvalidHeaderValue(_))
    ));
    let mut cfg5: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg5
        .set_soft_budget_units(Some(200))
        .set_hard_budget_units(Some(100));
    assert_eq!(
        CostAttributionEngine::new(cfg5).err(),
        Some(CostAttributionError::InvalidBudgetRange)
    );
    let mut cfg6: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig =
        cfg6.set_tenant_extractor(TenantExtractor::Header("bad header".to_owned()));
    assert!(matches!(
        CostAttributionEngine::new(cfg6),
        Err(CostAttributionError::InvalidExtractorName(_))
    ));
    let mut cfg7: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig =
        cfg7.set_tenant_extractor(TenantExtractor::Cookie("bad cookie".to_owned()));
    assert!(matches!(
        CostAttributionEngine::new(cfg7),
        Err(CostAttributionError::InvalidExtractorName(_))
    ));
    let mut cfg8: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig =
        cfg8.add_tenant_budget(TenantBudgetRule::new("bad id", Some(10), Some(20)));
    assert!(matches!(
        CostAttributionEngine::new(cfg8),
        Err(CostAttributionError::InvalidTenantId(_))
    ));
    let mut cfg9: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig =
        cfg9.add_tenant_budget(TenantBudgetRule::new("acme", Some(50), Some(10)));
    assert_eq!(
        CostAttributionEngine::new(cfg9).err(),
        Some(CostAttributionError::InvalidBudgetRange)
    );
    let mut cfg10: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg10.add_excluded_path("no-slash");
    assert!(matches!(
        CostAttributionEngine::new(cfg10),
        Err(CostAttributionError::InvalidPathRule(_))
    ));
    let mut cfg11: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg11.add_excluded_prefix("/bad?query");
    assert!(matches!(
        CostAttributionEngine::new(cfg11),
        Err(CostAttributionError::InvalidPathRule(_))
    ));
    let mut cfg12: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig =
        cfg12.add_route_rule(CostRouteRule::new("/bad", "", 10_000));
    assert!(matches!(
        CostAttributionEngine::new(cfg12),
        Err(CostAttributionError::InvalidRouteTier(_))
    ));
    let mut cfg13: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig =
        cfg13.add_route_rule(CostRouteRule::new("/zero", "tier", 0));
    assert_eq!(
        CostAttributionEngine::new(cfg13).err(),
        Some(CostAttributionError::InvalidMultiplier)
    );
    let mut cfg14: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig =
        cfg14.add_route_rule(CostRouteRule::new("noslash", "t", 10_000));
    assert!(matches!(
        CostAttributionEngine::new(cfg14),
        Err(CostAttributionError::InvalidPathRule(_))
    ));
}

#[test]
fn test_presets_and_status_policies() {
    let p_saas: CostAttributionConfig = CostAttributionConfig::saas_api_tiered();
    let p_cdn: CostAttributionConfig = CostAttributionConfig::egress_metered_cdn();
    let p_ai: CostAttributionConfig = CostAttributionConfig::compute_heavy_ai();
    let p_prepaid: CostAttributionConfig = CostAttributionConfig::strict_prepaid_budget();
    let p_monitor: CostAttributionConfig = CostAttributionConfig::monitor_audit();
    assert!(CostAttributionEngine::new(p_saas).is_ok());
    assert!(CostAttributionEngine::new(p_cdn).is_ok());
    assert!(CostAttributionEngine::new(p_ai).is_ok());
    assert!(CostAttributionEngine::new(p_prepaid).is_ok());
    assert!(CostAttributionEngine::new(p_monitor).is_ok());
    let policy_all: StatusCostPolicy = StatusCostPolicy::charge_all();
    assert_eq!(policy_all.weight_for_status(200), COST_BPS_SCALE);
    assert_eq!(policy_all.weight_for_status(302), COST_BPS_SCALE);
    assert_eq!(policy_all.weight_for_status(404), COST_BPS_SCALE);
    assert_eq!(policy_all.weight_for_status(503), COST_BPS_SCALE);
    let policy_2xx: StatusCostPolicy = StatusCostPolicy::charge_2xx_only();
    assert_eq!(policy_2xx.weight_for_status(201), COST_BPS_SCALE);
    assert_eq!(policy_2xx.weight_for_status(301), 0);
    assert_eq!(policy_2xx.weight_for_status(400), 0);
    assert_eq!(policy_2xx.weight_for_status(500), 0);
    let policy_waive: StatusCostPolicy = StatusCostPolicy::waive_errors();
    assert_eq!(policy_waive.weight_for_status(200), COST_BPS_SCALE);
    assert_eq!(policy_waive.weight_for_status(304), COST_BPS_SCALE);
    assert_eq!(policy_waive.weight_for_status(404), 0);
    assert_eq!(policy_waive.weight_for_status(502), 0);
}

#[test]
fn test_cost_calculation_routes_and_status_weights() {
    let mut cfg: CostAttributionConfig = CostAttributionConfig::saas_api_tiered();
    let mut gpu_rule: CostRouteRule = CostRouteRule::new("/v1/gpu/", "gpu-heavy", 20_000);
    let _: &mut CostRouteRule = gpu_rule
        .with_base_request_units(500)
        .with_ingress_units_per_kib(10)
        .with_egress_units_per_kib(20)
        .with_compute_units_per_ms(50);
    let root_rule: CostRouteRule = CostRouteRule::new("/", "catch-all", 10_000);
    let _: &mut CostAttributionConfig = cfg
        .add_route_rule(gpu_rule)
        .add_route_rule(root_rule)
        .add_route_rule(CostRouteRule::new("/", "dup-root", 10_000))
        .set_status_policy(StatusCostPolicy::waive_errors());
    let engine: CostAttributionEngine = CostAttributionEngine::new(cfg).unwrap();
    let mut ctx: Context = make_ctx("/v1/gpu/run", Method::Post, HttpVersion::Http1_1);
    set_req_header(&mut ctx, "X-Tenant-Id", "acme");
    set_req_header(&mut ctx, CONTENT_LENGTH, "2048");
    let _: &mut Request = ctx.get_mut_request().set_body(vec![b'a'; 1024]);
    let (req_sum, rejected): (CostAttributionSummary, bool) = engine.evaluate_request(&mut ctx);
    assert!(!rejected);
    assert_eq!(req_sum.get_tenant(), "acme");
    assert_eq!(req_sum.get_route_tier(), "gpu-heavy");
    assert_eq!(req_sum.get_ingress_bytes(), 2048);
    let _: &mut Response = ctx
        .get_mut_response()
        .set_status_code(200)
        .set_body(vec![b'b'; 3000]);
    let resp_sum: CostAttributionSummary =
        engine.evaluate_response_with_compute_ms(&mut ctx, Some(4));
    let expected_raw: u64 = 500 + 2 * 10 + 3 * 20 + 4 * 50;
    assert_eq!(resp_sum.get_request_cost_units(), expected_raw * 2);
    assert_eq!(resp_sum.get_tenant_total_units(), expected_raw * 2);
    assert_eq!(resp_sum.get_egress_bytes(), 3000);
    assert_eq!(resp_sum.get_compute_ms(), 4);
    assert_eq!(resp_sum.get_status_weight_bps(), COST_BPS_SCALE);
    assert_eq!(
        ctx.get_response()
            .try_get_header_front(HEADER_REQUEST_COST_UNITS)
            .as_deref(),
        Some("1560")
    );
    assert_eq!(
        ctx.get_response()
            .try_get_header_front(HEADER_TENANT_COST_TOTAL)
            .as_deref(),
        Some("1560")
    );
    assert_eq!(
        ctx.get_response()
            .try_get_header_front(HEADER_COST_ROUTE_TIER)
            .as_deref(),
        Some("gpu-heavy")
    );
    let mut ctx_500: Context = make_ctx("/v1/gpu2/other", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx_500, "x-tenant-id", "acme");
    let (_, rej500): (CostAttributionSummary, bool) = engine.evaluate_request(&mut ctx_500);
    assert!(!rej500);
    let _: &mut Response = ctx_500.get_mut_response().set_status_code(500);
    let sum_500: CostAttributionSummary =
        engine.evaluate_response_with_compute_ms(&mut ctx_500, Some(10));
    assert_eq!(sum_500.get_route_tier(), "catch-all");
    assert_eq!(sum_500.get_request_cost_units(), 0);
    assert_eq!(sum_500.get_tenant_total_units(), 1560);
    let snap: TenantCostSnapshot = engine.tenant_snapshot("acme").unwrap();
    assert_eq!(snap.get_tenant(), "acme");
    assert_eq!(snap.get_total_units(), 1560);
    assert_eq!(snap.get_request_count(), 2);
    assert_eq!(snap.get_ingress_bytes(), 2048);
    assert_eq!(snap.get_egress_bytes(), 3000);
    assert_eq!(snap.get_compute_ms_total(), 14);
}

#[test]
fn test_extractors_exclusions_and_large_exact_table() {
    let mut cfg_cookie: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg_cookie
        .set_tenant_extractor(TenantExtractor::Cookie("tenant_tok".to_owned()))
        .add_excluded_prefix("/status")
        .add_excluded_prefix("/health");
    for idx in 0..18usize {
        let _: &mut CostAttributionConfig = cfg_cookie.add_excluded_path(format!("/skip/{idx}"));
    }
    let engine_cookie: CostAttributionEngine = CostAttributionEngine::new(cfg_cookie).unwrap();
    let mut ctx: Context = make_ctx("/api/orders", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx, COOKIE, "a=1; tenant_tok=beta-co; b=2");
    let (s1, _): (CostAttributionSummary, bool) = engine_cookie.evaluate_request(&mut ctx);
    assert_eq!(s1.get_tenant(), "beta-co");
    let _: CostAttributionSummary = engine_cookie.evaluate_response(&mut ctx);
    let mut ctx_empty_cookie: Context = make_ctx("/api/orders", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx_empty_cookie, COOKIE, "tenant_tok=   ; other=1");
    let (s_fb, _): (CostAttributionSummary, bool) =
        engine_cookie.evaluate_request(&mut ctx_empty_cookie);
    assert_eq!(s_fb.get_tenant(), DEFAULT_TENANT_ID);
    let mut ctx_ex: Context = make_ctx("/skip/7", Method::Get, HttpVersion::Http1_1);
    let (s_ex, _): (CostAttributionSummary, bool) = engine_cookie.evaluate_request(&mut ctx_ex);
    assert_eq!(
        s_ex.get_decision(),
        CostAttributionDecision::AllowExcludedPath
    );
    let s_ex_resp: CostAttributionSummary = engine_cookie.evaluate_response(&mut ctx_ex);
    assert_eq!(
        s_ex_resp.get_decision(),
        CostAttributionDecision::AllowExcludedPath
    );
    let mut ctx_pref: Context = make_ctx("/health/live", Method::Get, HttpVersion::Http1_1);
    let (s_pref, _): (CostAttributionSummary, bool) = engine_cookie.evaluate_request(&mut ctx_pref);
    assert_eq!(
        s_pref.get_decision(),
        CostAttributionDecision::AllowExcludedPath
    );
    let mut ctx_pref_miss: Context = make_ctx("/healthcheck", Method::Get, HttpVersion::Http1_1);
    let (s_pm, _): (CostAttributionSummary, bool) =
        engine_cookie.evaluate_request(&mut ctx_pref_miss);
    assert_eq!(
        s_pm.get_decision(),
        CostAttributionDecision::MeteredWithinBudget
    );
    let mut ctx_root_path: Context = make_ctx("/", Method::Get, HttpVersion::Http1_1);
    let (s_rp, _): (CostAttributionSummary, bool) =
        engine_cookie.evaluate_request(&mut ctx_root_path);
    assert_eq!(
        s_rp.get_decision(),
        CostAttributionDecision::MeteredWithinBudget
    );
    let mut cfg_seg: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg_seg
        .set_tenant_extractor(TenantExtractor::PathSegment(1))
        .set_route_rules(Vec::new())
        .add_excluded_path("/ping");
    let engine_seg: CostAttributionEngine = CostAttributionEngine::new(cfg_seg).unwrap();
    let mut ctx_seg: Context =
        make_ctx("/tenants/gamma_1/items", Method::Get, HttpVersion::Http1_1);
    let (s_seg, _): (CostAttributionSummary, bool) = engine_seg.evaluate_request(&mut ctx_seg);
    assert_eq!(s_seg.get_tenant(), "gamma_1");
    let mut ctx_short_seg: Context = make_ctx("/onlyone", Method::Get, HttpVersion::Http1_1);
    let (s_ss, _): (CostAttributionSummary, bool) = engine_seg.evaluate_request(&mut ctx_short_seg);
    assert_eq!(s_ss.get_tenant(), DEFAULT_TENANT_ID);
    let mut ctx_ping: Context = make_ctx("/ping", Method::Get, HttpVersion::Http1_1);
    let (s_ping, _): (CostAttributionSummary, bool) = engine_seg.evaluate_request(&mut ctx_ping);
    assert_eq!(
        s_ping.get_decision(),
        CostAttributionDecision::AllowExcludedPath
    );
    let mut cfg_root_ex: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg_root_ex.add_excluded_prefix("/");
    let engine_root_ex: CostAttributionEngine = CostAttributionEngine::new(cfg_root_ex).unwrap();
    let mut ctx_any: Context = make_ctx("/anything", Method::Get, HttpVersion::Http1_1);
    let (s_any, _): (CostAttributionSummary, bool) = engine_root_ex.evaluate_request(&mut ctx_any);
    assert_eq!(
        s_any.get_decision(),
        CostAttributionDecision::AllowExcludedPath
    );
}

#[test]
fn test_disabled_bypass_and_response_only_paths() {
    let mut cfg_dis: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg_dis.set_enabled(false);
    let engine_dis: CostAttributionEngine = CostAttributionEngine::new(cfg_dis).unwrap();
    let mut ctx_dis: Context = make_ctx("/api", Method::Get, HttpVersion::Http1_1);
    let (s_req, rej): (CostAttributionSummary, bool) = engine_dis.evaluate_request(&mut ctx_dis);
    assert!(!rej);
    assert_eq!(s_req.get_decision(), CostAttributionDecision::AllowDisabled);
    let s_resp: CostAttributionSummary = engine_dis.evaluate_response(&mut ctx_dis);
    assert_eq!(
        s_resp.get_decision(),
        CostAttributionDecision::AllowDisabled
    );
    assert_eq!(engine_dis.stats().get_allowed_disabled(), 1);
    let mut cfg: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg.add_excluded_path("/metrics").set_emit_headers(false);
    let engine: CostAttributionEngine = CostAttributionEngine::new(cfg).unwrap();
    let mut ctx_bp: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    CostAttributionPlugin::bypass_request(&mut ctx_bp);
    let (s_bp, _): (CostAttributionSummary, bool) = engine.evaluate_request(&mut ctx_bp);
    assert_eq!(s_bp.get_decision(), CostAttributionDecision::AllowBypassed);
    let s_bp2: CostAttributionSummary = engine.evaluate_response(&mut ctx_bp);
    assert_eq!(s_bp2.get_decision(), CostAttributionDecision::AllowBypassed);
    let mut ctx_bp_only: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    CostAttributionPlugin::bypass_request(&mut ctx_bp_only);
    let s_bp_only: CostAttributionSummary = engine.evaluate_response(&mut ctx_bp_only);
    assert_eq!(
        s_bp_only.get_decision(),
        CostAttributionDecision::AllowBypassed
    );
    let mut ctx_ex_only: Context = make_ctx("/metrics", Method::Get, HttpVersion::Http1_1);
    let s_ex_only: CostAttributionSummary = engine.evaluate_response(&mut ctx_ex_only);
    assert_eq!(
        s_ex_only.get_decision(),
        CostAttributionDecision::AllowExcludedPath
    );
    let mut ctx_resp_only: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    let s_ro: CostAttributionSummary = engine.evaluate_response(&mut ctx_resp_only);
    assert_eq!(s_ro.get_tenant(), DEFAULT_TENANT_ID);
    assert!(
        ctx_resp_only
            .get_response()
            .try_get_header_front(HEADER_REQUEST_COST_UNITS)
            .is_none()
    );
    let mut ctx_hdr_cases: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    let mut multi: VecDeque<String> = VecDeque::new();
    multi.push_back("a".to_owned());
    multi.push_back("b".to_owned());
    let _: Option<VecDeque<String>> = ctx_hdr_cases
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_REQUEST_COST_UNITS.to_owned(), multi);
    set_response_header_case_insensitive(
        ctx_hdr_cases.get_mut_response().get_mut_headers(),
        HEADER_REQUEST_COST_UNITS,
        "100",
    );
    set_response_header_case_insensitive(
        ctx_hdr_cases.get_mut_response().get_mut_headers(),
        HEADER_REQUEST_COST_UNITS,
        "100",
    );
    set_response_header_case_insensitive(
        ctx_hdr_cases.get_mut_response().get_mut_headers(),
        HEADER_REQUEST_COST_UNITS,
        "200",
    );
    let _: &mut Response = ctx_hdr_cases
        .get_mut_response()
        .set_header("x-cost-route-tier", "old");
    set_response_header_case_insensitive(
        ctx_hdr_cases.get_mut_response().get_mut_headers(),
        HEADER_COST_ROUTE_TIER,
        "new",
    );
    assert_eq!(
        ctx_hdr_cases
            .get_response()
            .try_get_header_front("x-cost-route-tier")
            .as_deref(),
        Some("new")
    );
}

#[tokio::test]
async fn test_soft_hard_budget_monitor_only_and_wire_frames() {
    let mut cfg: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg
        .set_base_request_units(100)
        .set_ingress_units_per_kib(0)
        .set_egress_units_per_kib(0)
        .set_compute_units_per_ms(0)
        .set_soft_budget_units(Some(150))
        .set_hard_budget_units(Some(200))
        .add_tenant_budget(TenantBudgetRule::new("vip", Some(500), Some(1000)));
    let engine: CostAttributionEngine = CostAttributionEngine::new(cfg).unwrap();
    let mut ctx1: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx1, "x-tenant-id", "acme");
    let (_, rej1): (CostAttributionSummary, bool) = engine.evaluate_request(&mut ctx1);
    assert!(!rej1);
    let sum1: CostAttributionSummary = engine.evaluate_response(&mut ctx1);
    assert_eq!(
        sum1.get_decision(),
        CostAttributionDecision::MeteredWithinBudget
    );
    assert_eq!(sum1.get_tenant_total_units(), 100);
    let mut ctx2: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx2, "x-tenant-id", "acme");
    let (_, rej2): (CostAttributionSummary, bool) = engine.evaluate_request(&mut ctx2);
    assert!(!rej2);
    let sum2: CostAttributionSummary = engine.evaluate_response(&mut ctx2);
    assert_eq!(
        sum2.get_decision(),
        CostAttributionDecision::MeteredSoftWarning
    );
    assert!(sum2.get_soft_budget_warned());
    assert_eq!(
        ctx2.get_response()
            .try_get_header_front(HEADER_COST_BUDGET_WARNING)
            .as_deref(),
        Some(BUDGET_WARNING_SOFT)
    );
    let mut ctx3: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx3, "x-tenant-id", "acme");
    let (mut stream_h1, mut client_h1): (Stream, TcpStream) = make_connected_stream().await;
    assert!(engine.process_request_sync(&mut ctx3).is_none());
    let st3: Status = engine
        .process_request_async(&mut stream_h1, &mut ctx3)
        .await;
    assert_eq!(st3, Status::Reject);
    drop(stream_h1);
    let mut wire_h1: Vec<u8> = Vec::new();
    let _: usize = client_h1.read_to_end(&mut wire_h1).await.unwrap();
    let wire_h1_str: String = String::from_utf8(wire_h1).unwrap();
    assert!(wire_h1_str.starts_with("HTTP/1.1 402 Payment Required\r\n"));
    assert!(wire_h1_str.ends_with(DEFAULT_REJECT_BODY));
    let mut ctx_head: Context = make_ctx("/api/v1", Method::Head, HttpVersion::Http1_1);
    set_req_header(&mut ctx_head, "x-tenant-id", "acme");
    let (mut stream_head, mut client_head): (Stream, TcpStream) = make_connected_stream().await;
    let st_head: Status = engine
        .process_request_async(&mut stream_head, &mut ctx_head)
        .await;
    assert_eq!(st_head, Status::Reject);
    drop(stream_head);
    let mut wire_head: Vec<u8> = Vec::new();
    let _: usize = client_head.read_to_end(&mut wire_head).await.unwrap();
    let wire_head_str: String = String::from_utf8(wire_head).unwrap();
    assert!(wire_head_str.starts_with("HTTP/1.1 402 Payment Required\r\n"));
    assert!(wire_head_str.ends_with("\r\n\r\n"));
    let mut ctx_h2: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http2);
    set_req_header(&mut ctx_h2, "x-tenant-id", "acme");
    let (mut stream_h2, _client_h2): (Stream, TcpStream) = make_connected_stream().await;
    let st_h2: Status = engine
        .process_request_async(&mut stream_h2, &mut ctx_h2)
        .await;
    assert_eq!(st_h2, Status::Reject);
    assert_eq!(ctx_h2.get_response().get_status_code(), 402);
    let mut ctx_vip: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx_vip, "x-tenant-id", "vip");
    let (mut stream_vip, _client_vip): (Stream, TcpStream) = make_connected_stream().await;
    let st_vip: Status = engine
        .process_request_async(&mut stream_vip, &mut ctx_vip)
        .await;
    assert_eq!(st_vip, Status::Continue);
    let _: CostAttributionSummary = engine.evaluate_response(&mut ctx_vip);
    let mut ctx_soft_in: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx_soft_in, "x-tenant-id", "soft_tenant");
    let mut cfg_soft: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg_soft
        .set_base_request_units(100)
        .set_soft_budget_units(Some(100))
        .set_hard_budget_units(Some(500));
    let eng_soft: CostAttributionEngine = CostAttributionEngine::new(cfg_soft).unwrap();
    let (_, _): (CostAttributionSummary, bool) = eng_soft.evaluate_request(&mut ctx_soft_in);
    let _: CostAttributionSummary = eng_soft.evaluate_response(&mut ctx_soft_in);
    let (sum_soft_in, rej_soft_in): (CostAttributionSummary, bool) =
        eng_soft.evaluate_request(&mut ctx_soft_in);
    assert!(!rej_soft_in);
    assert_eq!(
        sum_soft_in.get_decision(),
        CostAttributionDecision::MeteredSoftWarning
    );
    let mut cfg_mon: CostAttributionConfig = CostAttributionConfig::monitor_audit();
    let _: &mut CostAttributionConfig = cfg_mon
        .set_base_request_units(100)
        .set_soft_budget_units(Some(50))
        .set_hard_budget_units(Some(100));
    let eng_mon: CostAttributionEngine = CostAttributionEngine::new(cfg_mon).unwrap();
    let mut ctx_m1: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx_m1, "x-tenant-id", "mon1");
    let (_, rej_m1): (CostAttributionSummary, bool) = eng_mon.evaluate_request(&mut ctx_m1);
    assert!(!rej_m1);
    let sm1: CostAttributionSummary = eng_mon.evaluate_response(&mut ctx_m1);
    assert_eq!(
        sm1.get_decision(),
        CostAttributionDecision::MonitoredHardExceeded
    );
    let mut ctx_m2: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx_m2, "x-tenant-id", "mon1");
    let (sm2_req, rej_m2): (CostAttributionSummary, bool) = eng_mon.evaluate_request(&mut ctx_m2);
    assert!(!rej_m2);
    assert_eq!(
        sm2_req.get_decision(),
        CostAttributionDecision::MonitoredHardExceeded
    );
    let sm2: CostAttributionSummary = eng_mon.evaluate_response(&mut ctx_m2);
    assert_eq!(
        sm2.get_decision(),
        CostAttributionDecision::MonitoredHardExceeded
    );
    assert_eq!(
        ctx_m2
            .get_response()
            .try_get_header_front(HEADER_COST_BUDGET_WARNING)
            .as_deref(),
        Some(BUDGET_WARNING_HARD_MONITORED)
    );
    assert_eq!(eng_mon.stats().get_monitor_only_violations(), 1);
    let mut cfg_h2_nohdr: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg_h2_nohdr
        .set_base_request_units(100)
        .set_hard_budget_units(Some(0))
        .set_emit_headers(false);
    let eng_nohdr: CostAttributionEngine = CostAttributionEngine::new(cfg_h2_nohdr).unwrap();
    let mut ctx_nh: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http2);
    set_req_header(&mut ctx_nh, "x-tenant-id", "nh1");
    let (mut s_nh, _c_nh): (Stream, TcpStream) = make_connected_stream().await;
    let st_nh: Status = eng_nohdr
        .process_request_async(&mut s_nh, &mut ctx_nh)
        .await;
    assert_eq!(st_nh, Status::Reject);
    assert!(
        ctx_nh
            .get_response()
            .try_get_header_front(HEADER_COST_BUDGET_WARNING)
            .is_none()
    );
    let snap_after: CostAttributionSummary = eng_nohdr.evaluate_response(&mut ctx_nh);
    assert!(snap_after.get_blocked());
    let mut ctx_inv_tenant: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx_inv_tenant, "x-tenant-id", "bad tenant!");
    let (sum_inv, _): (CostAttributionSummary, bool) =
        eng_mon.evaluate_request(&mut ctx_inv_tenant);
    assert_eq!(sum_inv.get_tenant(), DEFAULT_TENANT_ID);
    let mut cfg_mon_low: CostAttributionConfig = CostAttributionConfig::monitor_audit();
    let _: &mut CostAttributionConfig = cfg_mon_low
        .set_base_request_units(50)
        .set_soft_budget_units(Some(250))
        .set_hard_budget_units(Some(500));
    let eng_mon_low: CostAttributionEngine = CostAttributionEngine::new(cfg_mon_low).unwrap();
    let mut ctx_ml: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx_ml, "x-tenant-id", "ml1");
    let (_, rej_ml): (CostAttributionSummary, bool) = eng_mon_low.evaluate_request(&mut ctx_ml);
    assert!(!rej_ml);
    let sm_ml: CostAttributionSummary = eng_mon_low.evaluate_response(&mut ctx_ml);
    assert_eq!(
        sm_ml.get_decision(),
        CostAttributionDecision::MeteredWithinBudget
    );
    let mut cfg_ro_excl: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg_ro_excl.add_excluded_prefix("/health");
    let eng_ro_excl: CostAttributionEngine = CostAttributionEngine::new(cfg_ro_excl).unwrap();
    let mut ctx_ro_pref: Context = make_ctx("/health/live", Method::Get, HttpVersion::Http1_1);
    let s_ro_pref: CostAttributionSummary = eng_ro_excl.evaluate_response(&mut ctx_ro_pref);
    assert_eq!(
        s_ro_pref.get_decision(),
        CostAttributionDecision::AllowExcludedPath
    );
    let mut ctx_ro_nonbp: Context = make_ctx("/api/work", Method::Get, HttpVersion::Http1_1);
    let _: &mut Context =
        ctx_ro_nonbp.set_attribute(COST_ATTRIBUTION_ATTR, CostAttributionSummary::default());
    let s_ro_nonbp: CostAttributionSummary = eng_ro_excl.evaluate_response(&mut ctx_ro_nonbp);
    assert_eq!(
        s_ro_nonbp.get_decision(),
        CostAttributionDecision::MeteredWithinBudget
    );
}

#[test]
fn test_snapshots_reset_drain_and_shard_overflow() {
    let engine: CostAttributionEngine =
        CostAttributionEngine::new(CostAttributionConfig::default()).unwrap();
    assert!(engine.tenant_snapshot("invalid id").is_none());
    assert!(engine.tenant_snapshot("missing").is_none());
    assert!(!engine.reset_tenant("invalid id"));
    assert!(!engine.reset_tenant("missing"));
    let mut shard0_tenants: Vec<String> = Vec::new();
    let mut candidate: usize = 0;
    while shard0_tenants.len() < 18 {
        let name: String = format!("t_{candidate}");
        let hash: u64 = fnv1a_hash(name.as_bytes());
        if ((hash as usize) & LEDGER_SHARD_MASK) == 0 {
            shard0_tenants.push(name);
        }
        candidate += 1;
    }
    for tenant in &shard0_tenants {
        let mut ctx: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
        set_req_header(&mut ctx, "x-tenant-id", tenant);
        let (_, _): (CostAttributionSummary, bool) = engine.evaluate_request(&mut ctx);
        let _: CostAttributionSummary = engine.evaluate_response(&mut ctx);
    }
    let existing_hash: u64 = fnv1a_hash(shard0_tenants[0].as_bytes());
    assert!(
        engine
            .inner
            .claim_ledger_slot_locked(&shard0_tenants[0], existing_hash)
            .is_some()
    );
    let overflow_hash: u64 = fnv1a_hash(shard0_tenants[17].as_bytes());
    engine
        .inner
        .record_tenant_rejection(&shard0_tenants[17], overflow_hash);
    let stats: CostAttributionStats = engine.stats();
    assert_eq!(stats.get_metered_requests(), 18);
    assert_eq!(stats.get_ledger_overflow_events(), 2);
    assert!(engine.tenant_snapshot(&shard0_tenants[17]).is_none());
    let all: Vec<TenantCostSnapshot> = engine.all_snapshots();
    assert_eq!(all.len(), 16);
    assert!(engine.reset_tenant(&shard0_tenants[0]));
    let reset_snap: TenantCostSnapshot = engine.tenant_snapshot(&shard0_tenants[0]).unwrap();
    assert_eq!(reset_snap.get_total_units(), 0);
    assert_eq!(reset_snap.get_request_count(), 0);
    let drained: Vec<TenantCostSnapshot> = engine.drain_snapshots();
    assert_eq!(drained.len(), 15);
    let drained_again: Vec<TenantCostSnapshot> = engine.drain_snapshots();
    assert!(drained_again.is_empty());
    let mut cfg_drain_edge: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg_drain_edge
        .set_base_request_units(0)
        .set_ingress_units_per_kib(0)
        .set_egress_units_per_kib(0)
        .set_compute_units_per_ms(0)
        .add_tenant_budget(TenantBudgetRule::new("rej_only", None, Some(0)));
    let eng_drain: CostAttributionEngine = CostAttributionEngine::new(cfg_drain_edge).unwrap();
    let mut ctx_zero_cost: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx_zero_cost, "x-tenant-id", "zero_cost");
    let (_, _): (CostAttributionSummary, bool) = eng_drain.evaluate_request(&mut ctx_zero_cost);
    let _: CostAttributionSummary = eng_drain.evaluate_response(&mut ctx_zero_cost);
    let mut ctx_rej_only: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx_rej_only, "x-tenant-id", "rej_only");
    let (_, rej_flag): (CostAttributionSummary, bool) =
        eng_drain.evaluate_request(&mut ctx_rej_only);
    assert!(rej_flag);
    let edge_drained: Vec<TenantCostSnapshot> = eng_drain.drain_snapshots();
    assert_eq!(edge_drained.len(), 2);
    let shared: Arc<CostAttributionEngine> = Arc::new(engine);
    let mut handles: Vec<thread::JoinHandle<()>> = Vec::new();
    for tid in 0..4usize {
        let cloned: Arc<CostAttributionEngine> = Arc::clone(&shared);
        handles.push(thread::spawn(move || {
            for iter in 0..8usize {
                let mut ctx: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
                let tenant: String = format!("worker_{}_{}", tid, iter % 2);
                set_req_header(&mut ctx, "x-tenant-id", &tenant);
                let (_, _): (CostAttributionSummary, bool) = cloned.evaluate_request(&mut ctx);
                let _: CostAttributionSummary = cloned.evaluate_response(&mut ctx);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert!(shared.stats().get_metered_requests() >= 50);
}

#[tokio::test]
async fn test_global_plugin_lifecycle_and_hooks() {
    let (mut stream, _client): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_uninit: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    assert!(CostAttributionPlugin::engine().is_none());
    assert_eq!(CostAttributionPlugin::stats().get_total_requests(), 0);
    assert_eq!(
        CostAttributionRequestHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert_eq!(
        CostAttributionResponseHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let req_hook: CostAttributionRequestHook =
        CostAttributionRequestHook::new(&mut stream, &mut ctx_uninit).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut ctx_uninit).await,
        Status::Continue
    );
    let resp_hook: CostAttributionResponseHook =
        CostAttributionResponseHook::new(&mut stream, &mut ctx_uninit).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx_uninit).await,
        Status::Continue
    );
    let mut bad_init: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = bad_init.set_default_tenant("bad tenant".to_owned());
    assert!(CostAttributionPlugin::init(bad_init).is_err());
    let mut cfg: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg
        .set_base_request_units(100)
        .set_hard_budget_units(Some(100));
    let engine: CostAttributionEngine = CostAttributionPlugin::init(cfg.clone()).unwrap();
    assert_eq!(
        CostAttributionPlugin::init(cfg).err(),
        Some(CostAttributionError::AlreadyInitialized)
    );
    assert!(CostAttributionPlugin::engine().is_some());
    let mut ctx: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx, "x-tenant-id", "glob1");
    assert_eq!(
        CostAttributionRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CostAttributionResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let summary: CostAttributionSummary = CostAttributionPlugin::summary(&ctx).unwrap();
    assert_eq!(summary.get_tenant(), "glob1");
    assert_eq!(summary.get_tenant_total_units(), 100);
    let mut ctx2: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx2, "x-tenant-id", "glob1");
    assert!(CostAttributionRequestHook::try_handle_sync(&mut stream, &mut ctx2).is_none());
    let req_hook2: CostAttributionRequestHook =
        CostAttributionRequestHook::new(&mut stream, &mut ctx2).await;
    assert_eq!(
        req_hook2.handle(&mut stream, &mut ctx2).await,
        Status::Reject
    );
    let mut ctx3: Context = make_ctx("/api/v1", Method::Get, HttpVersion::Http1_1);
    set_req_header(&mut ctx3, "x-tenant-id", "glob2");
    let resp_hook2: CostAttributionResponseHook =
        CostAttributionResponseHook::new(&mut stream, &mut ctx3).await;
    assert_eq!(
        resp_hook2.handle(&mut stream, &mut ctx3).await,
        Status::Continue
    );
    assert!(CostAttributionPlugin::stats().get_total_requests() >= 2);
    assert!(engine.tenant_snapshot("glob2").is_some());
}

#[test]
fn test_cost_attribution_r100_coverage_edges() {
    let mut cfg: CostAttributionConfig = CostAttributionConfig::default();
    let _: &mut CostAttributionConfig = cfg
        .set_base_request_units(50)
        .set_soft_budget_units(Some(50));
    let eng: CostAttributionEngine = CostAttributionEngine::new(cfg).unwrap();

    let mut ctx_sm: Context = make_ctx("/api/v1", Method::Post, HttpVersion::Http1_1);
    set_req_header(&mut ctx_sm, "x-tenant-id", "t1");
    set_req_header(&mut ctx_sm, "content-length", "128");
    let _: (CostAttributionSummary, bool) = eng.evaluate_request(&mut ctx_sm);
    ctx_sm.get_mut_response().set_header("x-seed", "1");
    let _: CostAttributionSummary = eng.evaluate_response_with_compute_ms(&mut ctx_sm, Some(1));
    let _: (CostAttributionSummary, bool) = eng.evaluate_request(&mut ctx_sm);
    let _: CostAttributionSummary = eng.evaluate_response_with_compute_ms(&mut ctx_sm, Some(1));

    let mut ctx_sm_ci: Context = make_ctx("/api/v1", Method::Post, HttpVersion::Http1_1);
    set_req_header(&mut ctx_sm_ci, "X-Tenant-Id", "t2");
    set_req_header(&mut ctx_sm_ci, "Content-Length", "256");
    let _: (CostAttributionSummary, bool) = eng.evaluate_request(&mut ctx_sm_ci);
    let h_ci: &mut ResponseHeaders = ctx_sm_ci.get_mut_response().get_mut_headers();
    let _: Option<VecDeque<String>> = h_ci.insert(
        "x-request-cost-units".to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    let _: Option<VecDeque<String>> = h_ci.insert(
        "x-tenant-cost-total".to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    let _: Option<VecDeque<String>> = h_ci.insert(
        "x-cost-route-tier".to_owned(),
        VecDeque::from(["old".to_owned()]),
    );
    let _: Option<VecDeque<String>> = h_ci.insert(
        "x-cost-budget-warning".to_owned(),
        VecDeque::from(["old".to_owned()]),
    );
    let _: CostAttributionSummary = eng.evaluate_response_with_compute_ms(&mut ctx_sm_ci, Some(1));

    let mut ctx_sm_empty_dq: Context = make_ctx("/api/v1", Method::Post, HttpVersion::Http1_1);
    set_req_header(&mut ctx_sm_empty_dq, "x-tenant-id", "t3");
    let _: (CostAttributionSummary, bool) = eng.evaluate_request(&mut ctx_sm_empty_dq);
    let _: Option<VecDeque<String>> = ctx_sm_empty_dq
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_REQUEST_COST_UNITS.to_owned(), VecDeque::new());
    ctx_sm_empty_dq
        .get_mut_response()
        .set_header("x-twenty-byte-header", "1")
        .set_header("x-nineteen-byte-hdr", "1")
        .set_header("x-seventeen-bytes", "1")
        .set_header("x-twenty-one-byte-hdr", "1");
    let _: CostAttributionSummary =
        eng.evaluate_response_with_compute_ms(&mut ctx_sm_empty_dq, Some(1));

    let mut ctx_no_warn: Context = make_ctx("/api/v1", Method::Post, HttpVersion::Http1_1);
    let no_warn_eng: CostAttributionEngine =
        CostAttributionEngine::new(CostAttributionConfig::default()).unwrap();
    set_req_header(&mut ctx_no_warn, "x-tenant-id", "t4");
    let _: (CostAttributionSummary, bool) = no_warn_eng.evaluate_request(&mut ctx_no_warn);
    ctx_no_warn.get_mut_response().set_header("x-seed", "1");
    let _: CostAttributionSummary =
        no_warn_eng.evaluate_response_with_compute_ms(&mut ctx_no_warn, Some(1));
    ctx_no_warn.get_mut_response().get_mut_headers().reserve(32);
    let _: (CostAttributionSummary, bool) = no_warn_eng.evaluate_request(&mut ctx_no_warn);
    let _: CostAttributionSummary =
        no_warn_eng.evaluate_response_with_compute_ms(&mut ctx_no_warn, Some(1));

    let mut ctx_lg: Context = make_ctx("/api/v1", Method::Post, HttpVersion::Http1_1);
    for i in 0..20usize {
        set_req_header(&mut ctx_lg, &format!("x-r-{i}"), "1");
        ctx_lg
            .get_mut_response()
            .set_header(format!("x-s-{i}"), "1");
        ctx_lg.set_attribute(format!("a-{i}"), i);
    }
    set_req_header(&mut ctx_lg, "x-tenant-id", "t5");
    set_req_header(&mut ctx_lg, "content-length", "64");
    let _: (CostAttributionSummary, bool) = eng.evaluate_request(&mut ctx_lg);
    let _: CostAttributionSummary = eng.evaluate_response_with_compute_ms(&mut ctx_lg, Some(1));

    let mut lg_hdrs: RequestHeaders = RequestHeaders::default();
    lg_hdrs.reserve(32);
    lg_hdrs.insert("x-seed".to_owned(), VecDeque::from(["1".to_owned()]));
    lg_hdrs.insert("X-Ten-Ci".to_owned(), VecDeque::from(["val".to_owned()]));
    lg_hdrs.insert("x-empty-v".to_owned(), VecDeque::from(["  ".to_owned()]));
    lg_hdrs.insert("X-Empty-Ci".to_owned(), VecDeque::from(["  ".to_owned()]));
    lg_hdrs.insert("x-empty-dq".to_owned(), VecDeque::new());
    lg_hdrs.insert("X-Empty-Dq-Ci".to_owned(), VecDeque::new());
    assert_eq!(extract_header_value(&lg_hdrs, "x-ten-ci"), Some("val"));
    assert_eq!(extract_header_value(&lg_hdrs, "x-empty-v"), None);
    assert_eq!(extract_header_value(&lg_hdrs, "x-empty-ci"), None);
    assert_eq!(extract_header_value(&lg_hdrs, "x-empty-dq"), None);
    assert_eq!(extract_header_value(&lg_hdrs, "x-empty-dq-ci"), None);
    assert_eq!(extract_header_value(&lg_hdrs, "x-missing"), None);
    let mut sm_hdrs: RequestHeaders = RequestHeaders::default();
    sm_hdrs.insert("x-tenant-id".to_owned(), VecDeque::from(["  ".to_owned()]));
    sm_hdrs.insert(
        "content-length".to_owned(),
        VecDeque::from(["bad".to_owned()]),
    );
    assert_eq!(
        extract_tenant_header_and_ingress(&sm_hdrs, "x-tenant-id", 10),
        (None, 10)
    );
    let mut sm_hdrs_empty_dq: RequestHeaders = RequestHeaders::default();
    sm_hdrs_empty_dq.insert("x-tenant-id".to_owned(), VecDeque::new());
    sm_hdrs_empty_dq.insert("content-length".to_owned(), VecDeque::new());
    assert_eq!(
        extract_tenant_header_and_ingress(&sm_hdrs_empty_dq, "x-tenant-id", 10),
        (None, 10)
    );
    let mut sm_hdrs_ci: RequestHeaders = RequestHeaders::default();
    sm_hdrs_ci.insert("x-eleven-ch".to_owned(), VecDeque::from(["1".to_owned()]));
    sm_hdrs_ci.insert(
        "x-fourteen-chr".to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    assert_eq!(
        extract_tenant_header_and_ingress(&sm_hdrs_ci, "x-tenant-id", 10),
        (None, 10)
    );
    assert_eq!(
        extract_tenant_header_and_ingress(&RequestHeaders::default(), "x-tenant-id", 5),
        (None, 5)
    );
    let mut rh_ci: ResponseHeaders = ResponseHeaders::default();
    rh_ci.insert("x-test".to_owned(), VecDeque::new());
    set_response_header_case_insensitive(&mut rh_ci, "x-test", "v1");

    let mut ctx_attrs: Context = Context::default();
    assert!(find_summary_ref(&ctx_attrs).is_none());
    ctx_attrs.set_attribute("unrelated", 1u8);
    assert!(find_summary_ref(&ctx_attrs).is_none());
    let shared_sum: ArcAnySendSync = Arc::new(CostAttributionSummary::default());
    let _keep_sum: ArcAnySendSync = Arc::clone(&shared_sum);
    ctx_attrs
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), shared_sum);
    set_summary_attr_reusing_slot(&mut ctx_attrs, CostAttributionSummary::default());
    set_summary_attr_reusing_slot(&mut ctx_attrs, CostAttributionSummary::default());
    let shared_sum2: ArcAnySendSync = Arc::new(CostAttributionSummary::default());
    let _keep_sum2: ArcAnySendSync = Arc::clone(&shared_sum2);
    ctx_attrs
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), shared_sum2);
    write_summary_fields_in_place(
        &mut ctx_attrs,
        "t",
        "tier",
        CostAttributionDecision::MeteredWithinBudget,
        (1, 2, 3, 4, 5, 10000),
        (false, false, false, false),
    );
    fn make_req_state(active: bool) -> RequestCostState {
        RequestCostState {
            active,
            started_at: Instant::now(),
            tenant_buf: [0u8; MAX_TENANT_ID_LEN],
            tenant_len: 1,
            tenant_hash: 1,
            ingress_bytes: 1,
            matched_rule_index: None,
            soft_budget_units: None,
            hard_budget_units: None,
            bypassed: false,
            rejected_on_ingress: false,
            monitored_hard_exceeded: false,
        }
    }
    let shared_req: ArcAnySendSync = Arc::new(make_req_state(true));
    let _keep_req: ArcAnySendSync = Arc::clone(&shared_req);
    ctx_attrs
        .get_mut_attributes()
        .insert(ATTR_REQUEST_STATE_MAP_KEY.to_owned(), shared_req);
    assert!(take_request_cost_state(&mut ctx_attrs).is_some());
    let shared_req2: ArcAnySendSync = Arc::new(make_req_state(false));
    let _keep_req2: ArcAnySendSync = Arc::clone(&shared_req2);
    ctx_attrs
        .get_mut_attributes()
        .insert(ATTR_REQUEST_STATE_MAP_KEY.to_owned(), shared_req2);
    assert!(take_request_cost_state(&mut ctx_attrs).is_none());
    set_request_cost_state(&mut ctx_attrs, make_req_state(false));
    assert!(take_request_cost_state(&mut ctx_attrs).is_none());
    let mut ctx_wrong: Context = Context::default();
    ctx_wrong
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(1u64));
    ctx_wrong
        .get_mut_attributes()
        .insert(ATTR_REQUEST_STATE_MAP_KEY.to_owned(), Arc::new(2u64));
    set_summary_attr_reusing_slot(&mut ctx_wrong, CostAttributionSummary::default());
    let mut ctx_wrong2: Context = Context::default();
    ctx_wrong2
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(1u64));
    ctx_wrong2
        .get_mut_attributes()
        .insert(ATTR_REQUEST_STATE_MAP_KEY.to_owned(), Arc::new(2u64));
    write_summary_fields_in_place(
        &mut ctx_wrong2,
        "t",
        "tier",
        CostAttributionDecision::MeteredWithinBudget,
        (1, 2, 3, 4, 5, 10000),
        (false, false, false, false),
    );
    assert!(take_request_cost_state(&mut ctx_wrong2).is_none());
    set_request_cost_state(&mut ctx_wrong, make_req_state(true));
    let mut ctx_big_attr: Context = Context::default();
    for i in 0..20usize {
        ctx_big_attr.set_attribute(format!("ba-{i}"), i);
    }
    assert!(find_summary_ref(&ctx_big_attr).is_none());
    assert!(take_request_cost_state(&mut ctx_big_attr).is_none());
    let mut ctx_empty_attr: Context = Context::default();
    assert!(take_request_cost_state(&mut ctx_empty_attr).is_none());
}
