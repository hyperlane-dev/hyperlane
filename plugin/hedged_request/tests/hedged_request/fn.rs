use super::*;

fn add_req_header(ctx: &mut Context, key: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), vals);
}

fn make_ctx(method: Method, path: &str) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method);
    req.set_path(path.to_owned());
    ctx
}

#[test]
fn test_presets_and_validation_errors() {
    let p1: HedgedRequestConfig =
        HedgedRequestConfig::from_preset(HedgedRequestPreset::TailAtScaleP95);
    assert_eq!(p1, HedgedRequestConfig::default());
    let p2: HedgedRequestConfig =
        HedgedRequestConfig::from_preset(HedgedRequestPreset::AggressiveReadP90);
    assert_eq!(p2.get_target_quantile_bps(), 9_000);
    let p3: HedgedRequestConfig =
        HedgedRequestConfig::from_preset(HedgedRequestPreset::Conservative5PctBudget);
    assert_eq!(p3.get_max_hedge_ratio_bps(), 500);
    assert!(!p3.get_allow_idempotent_writes());
    let p4: HedgedRequestConfig =
        HedgedRequestConfig::from_preset(HedgedRequestPreset::FixedDelayEdge);
    assert_eq!(p4.get_delay_mode(), HedgeDelayMode::Fixed);
    let p5: HedgedRequestConfig =
        HedgedRequestConfig::from_preset(HedgedRequestPreset::MonitorAudit);
    assert!(p5.get_monitor_only());
    for cfg in [p1, p2, p3, p4, p5] {
        let engine: HedgedRequestEngine = HedgedRequestEngine::compile(cfg).unwrap();
        let dbg_str: String = format!("{engine:?}");
        assert!(dbg_str.contains("HedgedRequestEngine"));
    }
    let bad_cases: Vec<(HedgedRequestConfig, HedgedRequestError)> = vec![
        (
            HedgedRequestConfig::default().with_allowed_methods(0),
            HedgedRequestError::EmptyMethodMask,
        ),
        (
            HedgedRequestConfig::default().with_idempotency_key_header(""),
            HedgedRequestError::InvalidHeaderName(String::new()),
        ),
        (
            HedgedRequestConfig::default().with_idempotency_key_header("bad header"),
            HedgedRequestError::InvalidHeaderName("bad header".to_owned()),
        ),
        (
            HedgedRequestConfig::default().with_min_hedge_delay_ms(0),
            HedgedRequestError::InvalidDelayBounds,
        ),
        (
            HedgedRequestConfig::default()
                .with_min_hedge_delay_ms(100)
                .with_initial_hedge_delay_ms(50),
            HedgedRequestError::InvalidDelayBounds,
        ),
        (
            HedgedRequestConfig::default()
                .with_initial_hedge_delay_ms(500)
                .with_max_hedge_delay_ms(200),
            HedgedRequestError::InvalidDelayBounds,
        ),
        (
            HedgedRequestConfig::default().with_target_quantile_bps(4_999),
            HedgedRequestError::InvalidQuantile,
        ),
        (
            HedgedRequestConfig::default().with_target_quantile_bps(10_000),
            HedgedRequestError::InvalidQuantile,
        ),
        (
            HedgedRequestConfig::default().with_rolling_window_samples(0),
            HedgedRequestError::InvalidRollingWindow,
        ),
        (
            HedgedRequestConfig::default()
                .with_min_samples(64)
                .with_rolling_window_samples(32),
            HedgedRequestError::InvalidRollingWindow,
        ),
        (
            HedgedRequestConfig::default().with_max_hedge_ratio_bps(0),
            HedgedRequestError::InvalidHedgeRatio,
        ),
        (
            HedgedRequestConfig::default().with_max_hedge_ratio_bps(5_001),
            HedgedRequestError::InvalidHedgeRatio,
        ),
        (
            HedgedRequestConfig::default().with_budget_burst_tokens(0),
            HedgedRequestError::InvalidBudgetCap,
        ),
        (
            HedgedRequestConfig::default().with_max_inflight_hedges(0),
            HedgedRequestError::InvalidBudgetCap,
        ),
        (
            HedgedRequestConfig::default().with_deadline_budget_ms(0),
            HedgedRequestError::InvalidDeadlineBudget,
        ),
        (
            HedgedRequestConfig::default().with_max_attempts(1),
            HedgedRequestError::InvalidMaxAttempts,
        ),
        (
            HedgedRequestConfig::default().with_max_attempts(5),
            HedgedRequestError::InvalidMaxAttempts,
        ),
        (
            HedgedRequestConfig::default().with_excluded_paths(["no-slash"]),
            HedgedRequestError::InvalidPath("no-slash".to_owned()),
        ),
        (
            HedgedRequestConfig::default().with_excluded_paths(["/has space"]),
            HedgedRequestError::InvalidPath("/has space".to_owned()),
        ),
        (
            HedgedRequestConfig::default()
                .with_excluded_paths(["/long-path-with-control\x07-byte"]),
            HedgedRequestError::InvalidPath("/long-path-with-control\x07-byte".to_owned()),
        ),
        (
            HedgedRequestConfig::default().with_excluded_paths(["/long-path-with-del\x7f-byte"]),
            HedgedRequestError::InvalidPath("/long-path-with-del\x7f-byte".to_owned()),
        ),
        (
            HedgedRequestConfig::default().with_excluded_paths(["/bad\x01"]),
            HedgedRequestError::InvalidPath("/bad\x01".to_owned()),
        ),
        (
            HedgedRequestConfig::default().with_excluded_paths(["/bad\x7f"]),
            HedgedRequestError::InvalidPath("/bad\x7f".to_owned()),
        ),
        (
            HedgedRequestConfig::default().with_excluded_prefixes([""]),
            HedgedRequestError::InvalidPath(String::new()),
        ),
        (
            HedgedRequestConfig::default()
                .with_route_rule(HedgedRouteRule::new("/api/v1"))
                .with_route_rule(HedgedRouteRule::new("/api/v1/")),
            HedgedRequestError::DuplicateRouteRule("/api/v1".to_owned()),
        ),
        (
            HedgedRequestConfig::default()
                .with_route_rule(HedgedRouteRule::new("/api").with_max_attempts(1)),
            HedgedRequestError::InvalidMaxAttempts,
        ),
    ];
    for (cfg, expected) in bad_cases {
        let err: HedgedRequestError = HedgedRequestEngine::compile(cfg).unwrap_err();
        assert_eq!(err, expected);
        assert!(!err.to_string().is_empty());
    }
    let mut too_many: HedgedRequestConfig = HedgedRequestConfig::default();
    let mut i: usize = 0;
    while i <= MAX_ROUTE_RULES {
        too_many = too_many.with_route_rule(HedgedRouteRule::new(format!("/r{i}")));
        i += 1;
    }
    let err_many: HedgedRequestError = HedgedRequestEngine::compile(too_many).unwrap_err();
    assert_eq!(err_many, HedgedRequestError::TooManyRouteRules);
    assert!(!err_many.to_string().is_empty());
    assert!(
        !HedgedRequestError::AlreadyInitialized
            .to_string()
            .is_empty()
    );
}

#[test]
fn test_simd_and_helper_boundaries() {
    assert!(!has_control_bytes_simd(b""));
    assert!(!has_control_bytes_simd(b"/short-ok"));
    assert!(has_control_bytes_simd(b"/short\x01"));
    assert!(has_control_bytes_simd(b"/short\x7f"));
    assert!(!has_control_bytes_simd(b"/exactly-16bytes"));
    assert!(!has_control_bytes_simd(
        b"/longer-than-sixteen-bytes-clean-path-1234567890"
    ));
    assert!(has_control_bytes_simd(
        b"/longer-than-sixteen-bytes-tail-ctl-\x0a"
    ));
    assert!(has_control_bytes_simd(
        b"/longer-than-sixteen-bytes-tail-del-\x7f"
    ));
    assert_eq!(latency_ms_to_bucket(0), 0);
    assert_eq!(latency_ms_to_bucket(1), 0);
    assert_eq!(latency_ms_to_bucket(2), 1);
    assert_eq!(latency_ms_to_bucket(3), 2);
    assert_eq!(latency_ms_to_bucket(4), 2);
    assert_eq!(latency_ms_to_bucket(u64::MAX), HISTOGRAM_BUCKETS - 1);
    assert_eq!(bucket_to_latency_ms(0), 1);
    assert_eq!(bucket_to_latency_ms(5), 32);
    assert_eq!(normalize_runtime_path("/"), "/");
    assert_eq!(normalize_runtime_path("///"), "/");
    assert_eq!(normalize_runtime_path("/api/v1/"), "/api/v1");
    assert_eq!(normalize_runtime_path("/api/v1"), "/api/v1");
    assert!(!cache_control_has_no_store("max-age"));
    assert!(!cache_control_has_no_store("public, max-age=60"));
    assert!(cache_control_has_no_store("private, no-store, max-age=0"));
    assert!(cache_control_has_no_store("NO-STORE"));
    assert!(is_no_hedge_opt_out("1"));
    assert!(is_no_hedge_opt_out(" true "));
    assert!(!is_no_hedge_opt_out("0"));
    assert_eq!(parse_hedge_attempt_header(""), None);
    assert_eq!(parse_hedge_attempt_header("0"), None);
    assert_eq!(parse_hedge_attempt_header("abc"), None);
    assert_eq!(parse_hedge_attempt_header("1234"), None);
    assert_eq!(parse_hedge_attempt_header("1"), Some(1));
    assert_eq!(parse_hedge_attempt_header("2"), Some(2));
    assert_eq!(parse_hedge_attempt_header("999"), Some(u8::MAX));
    let mut buf: MaybeUninit<[u8; U64_STACK_CAP]> = MaybeUninit::uninit();
    assert_eq!(format_u64_stack(0, &mut buf), "0");
    assert_eq!(format_u64_stack(9, &mut buf), "9");
    assert_eq!(format_u64_stack(42, &mut buf), "42");
    assert_eq!(format_u64_stack(12_345, &mut buf), "12345");
    assert_eq!(format_u64_stack(u64::MAX, &mut buf), "18446744073709551615");
    assert_eq!(method_to_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_to_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_to_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(method_to_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_to_bit(&Method::Trace), 0);
}

#[test]
fn test_eligibility_exclusions_route_rules_and_headers() {
    let cfg: HedgedRequestConfig = HedgedRequestConfig::tail_at_scale_p95()
        .with_route_rule(
            HedgedRouteRule::new("/api/v1/search")
                .with_delay_mode(HedgeDelayMode::Fixed)
                .with_min_hedge_delay_ms(5)
                .with_initial_hedge_delay_ms(25)
                .with_max_hedge_delay_ms(200)
                .with_target_quantile_bps(9_500)
                .with_min_samples(4)
                .with_rolling_window_samples(16)
                .with_max_hedge_ratio_bps(2_000)
                .with_budget_burst_tokens(4)
                .with_max_inflight_hedges(2)
                .with_deadline_budget_ms(1_500)
                .with_max_attempts(3),
        )
        .with_route_rule(HedgedRouteRule::new("/"))
        .with_excluded_paths(["/healthz", "/readyz"])
        .with_excluded_prefixes(["/internal"]);
    let engine: HedgedRequestEngine = HedgedRequestEngine::compile(cfg).unwrap();
    let mut ctx: Context = make_ctx(Method::Get, "/api/v1/search/items");
    ctx.set_attribute("unrelated_attr", 123u32);
    add_req_header(&mut ctx, "x-unrelated", "val");
    let sum1: HedgedRequestSummary = engine.process_request(&mut ctx);
    assert_eq!(sum1.get_eligibility(), HedgeEligibility::Eligible);
    assert!(sum1.get_eligibility().can_hedge());
    assert_eq!(sum1.get_hedge_delay_ms(), 25);
    assert_eq!(sum1.get_rule_index(), Some(0));
    assert_eq!(sum1.get_max_attempts(), 3);
    assert_eq!(sum1.get_deadline_budget_ms(), 1_500);
    assert_eq!(HedgedRequestPlugin::summary(&ctx), Some(sum1));
    assert!(HedgedRequestPlugin::remaining_deadline_ms(&ctx).is_some());
    ctx.get_mut_response()
        .set_header("x-unrelated-resp", "keep");
    assert!(engine.process_response(&mut ctx));
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_X_HEDGE_POLICY)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("fixed")
    );
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_X_HEDGE_DELAY_MS)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("25")
    );
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_X_HEDGE_ELIGIBLE)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("1")
    );
    let sum_reuse: HedgedRequestSummary = engine.process_request(&mut ctx);
    assert_eq!(sum_reuse.get_eligibility(), HedgeEligibility::Eligible);
    assert!(engine.process_response(&mut ctx));
    let mut ctx_post_no_key: Context = make_ctx(Method::Post, "/api/v1/search");
    let sum_post_no: HedgedRequestSummary = engine.process_request(&mut ctx_post_no_key);
    assert_eq!(
        sum_post_no.get_eligibility(),
        HedgeEligibility::SkippedMethod
    );
    assert!(!sum_post_no.get_idempotent_write_opt_in());
    assert!(engine.process_response(&mut ctx_post_no_key));
    let mut ctx_post_key: Context = make_ctx(Method::Post, "/api/v1/search");
    add_req_header(&mut ctx_post_key, DEFAULT_IDEMPOTENCY_KEY_HEADER, "req-123");
    let sum_post_ok: HedgedRequestSummary = engine.process_request(&mut ctx_post_key);
    assert_eq!(sum_post_ok.get_eligibility(), HedgeEligibility::Eligible);
    assert!(sum_post_ok.get_idempotent_write_opt_in());
    let mut ctx_put_key: Context = make_ctx(Method::Put, "/other");
    add_req_header(&mut ctx_put_key, DEFAULT_IDEMPOTENCY_KEY_HEADER, "put-1");
    let sum_put_ok: HedgedRequestSummary = engine.process_request(&mut ctx_put_key);
    assert_eq!(sum_put_ok.get_eligibility(), HedgeEligibility::Eligible);
    assert_eq!(sum_put_ok.get_rule_index(), Some(1));
    let mut ctx_probe: Context = make_ctx(Method::Get, "/api/v1/search");
    add_req_header(&mut ctx_probe, HEADER_X_HEDGE_ATTEMPT, "2");
    let sum_probe: HedgedRequestSummary = engine.process_request(&mut ctx_probe);
    assert_eq!(
        sum_probe.get_eligibility(),
        HedgeEligibility::SkippedUpstreamProbe
    );
    assert_eq!(sum_probe.get_attempt_number(), 2);
    let mut ctx_no_store: Context = make_ctx(Method::Get, "/api/v1/search");
    add_req_header(&mut ctx_no_store, CACHE_CONTROL, "private, no-store");
    let sum_ns: HedgedRequestSummary = engine.process_request(&mut ctx_no_store);
    assert_eq!(sum_ns.get_eligibility(), HedgeEligibility::SkippedOptOut);
    let mut ctx_no_hedge: Context = make_ctx(Method::Get, "/api/v1/search");
    add_req_header(&mut ctx_no_hedge, HEADER_X_NO_HEDGE, "1");
    let sum_nh: HedgedRequestSummary = engine.process_request(&mut ctx_no_hedge);
    assert_eq!(sum_nh.get_eligibility(), HedgeEligibility::SkippedOptOut);
    let mut ctx_excl_exact: Context = make_ctx(Method::Get, "/healthz");
    let sum_ex1: HedgedRequestSummary = engine.process_request(&mut ctx_excl_exact);
    assert_eq!(sum_ex1.get_eligibility(), HedgeEligibility::SkippedBypass);
    assert!(engine.process_response(&mut ctx_excl_exact));
    assert_eq!(
        ctx_excl_exact
            .get_response()
            .get_headers()
            .get(HEADER_X_HEDGE_POLICY)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("bypass")
    );
    let mut ctx_excl_prefix: Context = make_ctx(Method::Get, "/internal/metrics");
    let sum_ex2: HedgedRequestSummary = engine.process_request(&mut ctx_excl_prefix);
    assert_eq!(sum_ex2.get_eligibility(), HedgeEligibility::SkippedBypass);
    let snap_route: HedgeTierSnapshot = engine.route_tier_snapshot(0).unwrap();
    assert!(snap_route.get_total_samples() >= 2);
    assert!(engine.route_tier_snapshot(99).is_none());
    let stats: HedgedRequestStats = engine.stats();
    assert!(stats.get_total_requests() >= 8);
    assert!(stats.get_eligible_requests() >= 4);
    assert_eq!(stats.get_bypassed_requests(), 2);
    assert_eq!(stats.get_skipped_method(), 1);
    assert_eq!(stats.get_skipped_opt_out(), 2);
    assert_eq!(stats.get_suppressed_upstream_probes(), 1);
    engine.reset_stats();
    assert_eq!(engine.stats().get_total_requests(), 0);
}

#[test]
fn test_disabled_monitor_and_no_headers_paths() {
    let cfg_off: HedgedRequestConfig = HedgedRequestConfig::default().with_enabled(false);
    let eng_off: HedgedRequestEngine = HedgedRequestEngine::compile(cfg_off).unwrap();
    let mut ctx_off: Context = make_ctx(Method::Get, "/a");
    let sum_off: HedgedRequestSummary = eng_off.process_request(&mut ctx_off);
    assert_eq!(sum_off.get_eligibility(), HedgeEligibility::SkippedBypass);
    assert!(!eng_off.process_response(&mut ctx_off));
    let cfg_no_hdr: HedgedRequestConfig = HedgedRequestConfig::default()
        .with_emit_headers(false)
        .with_excluded_paths(["/skip"]);
    let eng_no_hdr: HedgedRequestEngine = HedgedRequestEngine::compile(cfg_no_hdr).unwrap();
    let mut ctx_empty: Context = make_ctx(Method::Get, "/none");
    assert!(!eng_no_hdr.process_response(&mut ctx_empty));
    assert_eq!(HedgedRequestPlugin::remaining_deadline_ms(&ctx_empty), None);
    let mut ctx_skip: Context = make_ctx(Method::Get, "/skip");
    let _: HedgedRequestSummary = eng_no_hdr.process_request(&mut ctx_skip);
    assert!(!eng_no_hdr.process_response(&mut ctx_skip));
    let mut ctx_ok: Context = make_ctx(Method::Get, "/work");
    let _: HedgedRequestSummary = eng_no_hdr.process_request(&mut ctx_ok);
    assert!(!eng_no_hdr.process_response(&mut ctx_ok));
    let eng_mon: HedgedRequestEngine =
        HedgedRequestEngine::compile(HedgedRequestConfig::monitor_audit()).unwrap();
    let mut ctx_mon: Context = make_ctx(Method::Get, "/audit");
    let sum_mon: HedgedRequestSummary = eng_mon.process_request(&mut ctx_mon);
    assert_eq!(sum_mon.get_eligibility(), HedgeEligibility::MonitorOnly);
    assert!(eng_mon.try_acquire_hedge_permit(&ctx_mon).is_none());
    assert!(eng_mon.process_response(&mut ctx_mon));
    assert_eq!(
        ctx_mon
            .get_response()
            .get_headers()
            .get(HEADER_X_HEDGE_POLICY)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("monitor")
    );
}

#[test]
fn test_large_maps_and_exclusion_sets_and_adaptive_histogram_decay() {
    let mut excl_paths: Vec<String> = Vec::with_capacity(20);
    let mut i: usize = 0;
    while i < 20 {
        excl_paths.push(format!("/excl/path{i}"));
        i += 1;
    }
    excl_paths.push("/".to_owned());
    let cfg: HedgedRequestConfig = HedgedRequestConfig::tail_at_scale_p95()
        .with_min_hedge_delay_ms(4)
        .with_initial_hedge_delay_ms(50)
        .with_max_hedge_delay_ms(500)
        .with_min_samples(8)
        .with_rolling_window_samples(16)
        .with_route_rule(HedgedRouteRule::new("/catalog"))
        .with_excluded_paths(excl_paths)
        .with_excluded_prefixes(["/admin"]);
    let engine: HedgedRequestEngine = HedgedRequestEngine::compile(cfg).unwrap();
    let mut ctx_root: Context = make_ctx(Method::Get, "/");
    assert_eq!(
        engine.process_request(&mut ctx_root).get_eligibility(),
        HedgeEligibility::SkippedBypass
    );
    let mut ctx_set_hit: Context = make_ctx(Method::Get, "/excl/path12");
    assert_eq!(
        engine.process_request(&mut ctx_set_hit).get_eligibility(),
        HedgeEligibility::SkippedBypass
    );
    let mut ctx_set_miss: Context = make_ctx(Method::Get, "/excl/path99");
    assert_eq!(
        engine.process_request(&mut ctx_set_miss).get_eligibility(),
        HedgeEligibility::Eligible
    );
    let mut ctx_big: Context = make_ctx(Method::Post, "/catalog/books");
    let mut k: usize = 0;
    while k < 24 {
        add_req_header(&mut ctx_big, &format!("x-extra-{k}"), "v");
        ctx_big.set_attribute(format!("extra_attr_{k}"), k);
        ctx_big
            .get_mut_response()
            .set_header(format!("x-resp-{k}"), "v");
        k += 1;
    }
    add_req_header(&mut ctx_big, DEFAULT_IDEMPOTENCY_KEY_HEADER, "big-key");
    let sum_big: HedgedRequestSummary = engine.process_request(&mut ctx_big);
    assert_eq!(sum_big.get_eligibility(), HedgeEligibility::Eligible);
    assert!(engine.process_response(&mut ctx_big));
    let mut ctx_big2: Context = make_ctx(Method::Get, "/catalog/books");
    let mut m: usize = 0;
    while m < 24 {
        add_req_header(&mut ctx_big2, &format!("x-extra-{m}"), "v");
        m += 1;
    }
    assert_eq!(
        engine.process_request(&mut ctx_big2).get_eligibility(),
        HedgeEligibility::Eligible
    );
    let mut ctx_empty_vec: Context = make_ctx(Method::Get, "/catalog/books");
    let _: HedgedRequestSummary = engine.process_request(&mut ctx_empty_vec);
    let _: Option<VecDeque<String>> = ctx_empty_vec
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_X_HEDGE_POLICY.to_owned(), VecDeque::new());
    assert!(engine.process_response(&mut ctx_empty_vec));
    let mut ctx_shared_arc: Context = make_ctx(Method::Get, "/catalog/books");
    let _: HedgedRequestSummary = engine.process_request(&mut ctx_shared_arc);
    let cloned_slot: ArcAnySendSync = Arc::clone(
        ctx_shared_arc
            .get_attributes()
            .get(HEDGED_REQUEST_ATTR_MAP_KEY)
            .unwrap(),
    );
    let _: HedgedRequestSummary = engine.process_request(&mut ctx_shared_arc);
    drop(cloned_slot);
    let mut s: u64 = 0;
    while s < 24 {
        let sample_ms: u64 = if s.is_multiple_of(10) { 120 } else { 12 };
        engine.observe_latency_ms(None, sample_ms);
        s += 1;
    }
    let gsnap: HedgeTierSnapshot = engine.global_tier_snapshot();
    assert!(!gsnap.get_in_cold_start());
    assert!(gsnap.get_hedge_delay_ms() >= 4 && gsnap.get_hedge_delay_ms() <= 500);
    let cfg_root_excl: HedgedRequestConfig =
        HedgedRequestConfig::default().with_excluded_prefixes(["/"]);
    let eng_root_excl: HedgedRequestEngine = HedgedRequestEngine::compile(cfg_root_excl).unwrap();
    let mut ctx_re: Context = make_ctx(Method::Get, "/anything");
    assert_eq!(
        eng_root_excl.process_request(&mut ctx_re).get_eligibility(),
        HedgeEligibility::SkippedBypass
    );
}

#[test]
fn test_token_budget_and_inflight_circuit_breaker() {
    let cfg: HedgedRequestConfig = HedgedRequestConfig::default()
        .with_max_hedge_ratio_bps(5_000)
        .with_budget_burst_tokens(2)
        .with_max_inflight_hedges(1);
    let engine: HedgedRequestEngine = HedgedRequestEngine::compile(cfg).unwrap();
    let mut ctx: Context = make_ctx(Method::Get, "/items");
    assert!(engine.try_acquire_hedge_permit(&ctx).is_none());
    let _: HedgedRequestSummary = engine.process_request(&mut ctx);
    let p1: HedgePermit = engine.try_acquire_hedge_permit(&ctx).unwrap();
    assert_eq!(p1.attempt_number(), 2);
    assert_eq!(p1.rule_index(), None);
    assert!(format!("{p1:?}").contains("HedgePermit"));
    assert_eq!(engine.global_tier_snapshot().get_inflight_hedges(), 1);
    assert!(engine.try_acquire_hedge_permit(&ctx).is_none());
    drop(p1);
    assert_eq!(engine.global_tier_snapshot().get_inflight_hedges(), 0);
    let p2: HedgePermit = engine.try_acquire_hedge_permit(&ctx).unwrap();
    drop(p2);
    assert!(engine.try_acquire_hedge_permit(&ctx).is_none());
    let sum_throttled: HedgedRequestSummary = engine.process_request(&mut ctx);
    assert_eq!(
        sum_throttled.get_eligibility(),
        HedgeEligibility::ThrottledBudget
    );
    let sum_replenished: HedgedRequestSummary = engine.process_request(&mut ctx);
    assert_eq!(
        sum_replenished.get_eligibility(),
        HedgeEligibility::Eligible
    );
}

#[tokio::test]
async fn test_execute_hedged_races_and_global_hooks() {
    let mut ctx_uninit: Context = make_ctx(Method::Get, "/uninit");
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client_stream: TcpStream = TcpStream::connect(addr).await.unwrap();
    let mut stream: Stream = Stream::new(client_stream, RequestConfig::default(), false);
    assert_eq!(
        HedgedRequestHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert_eq!(
        HedgedResponseHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert_eq!(HedgedRequestPlugin::stats().get_total_requests(), 0);
    async fn run_engine_hedged(
        engine: &HedgedRequestEngine,
        ctx: &Context,
        primary_ms: u64,
        hedge_ms: u64,
    ) -> HedgeExecutionOutcome<u32> {
        engine
            .execute_hedged(
                ctx,
                async move {
                    if primary_ms > 0 {
                        sleep(Duration::from_millis(primary_ms)).await;
                    }
                    1u32
                },
                move |_p: HedgePermit| async move {
                    if hedge_ms > 0 {
                        sleep(Duration::from_millis(hedge_ms)).await;
                    }
                    2u32
                },
            )
            .await
    }
    async fn run_plugin_hedged(
        ctx: &Context,
        primary_ms: u64,
        hedge_ms: u64,
    ) -> HedgeExecutionOutcome<u32> {
        HedgedRequestPlugin::execute_hedged(
            ctx,
            async move {
                if primary_ms > 0 {
                    sleep(Duration::from_millis(primary_ms)).await;
                }
                1u32
            },
            move |_p: HedgePermit| async move {
                if hedge_ms > 0 {
                    sleep(Duration::from_millis(hedge_ms)).await;
                }
                2u32
            },
        )
        .await
    }
    let uninit_out: HedgeExecutionOutcome<u32> = run_plugin_hedged(&ctx_uninit, 0, 0).await;
    assert_eq!(uninit_out.get_value(), &1u32);
    assert_eq!(uninit_out.get_winner(), HedgeExecutionWinner::Primary);
    assert!(!uninit_out.get_hedge_dispatched());
    let cfg: HedgedRequestConfig = HedgedRequestConfig::fixed_delay_edge()
        .with_min_hedge_delay_ms(5)
        .with_initial_hedge_delay_ms(10)
        .with_max_hedge_delay_ms(50)
        .with_budget_burst_tokens(1)
        .with_max_hedge_ratio_bps(1_000)
        .with_max_inflight_hedges(4);
    let engine: HedgedRequestEngine = HedgedRequestPlugin::init(cfg.clone()).unwrap();
    assert_eq!(
        HedgedRequestPlugin::init(cfg).unwrap_err(),
        HedgedRequestError::AlreadyInitialized
    );
    assert!(HedgedRequestPlugin::engine().is_some());
    let ctx_no_sum: Context = make_ctx(Method::Get, "/no-sum");
    let out_no_sum: HedgeExecutionOutcome<u32> =
        run_engine_hedged(&engine, &ctx_no_sum, 0, 0).await;
    assert_eq!(out_no_sum.get_winner(), HedgeExecutionWinner::Primary);
    assert!(!out_no_sum.get_hedge_dispatched());
    let mut ctx_post: Context = make_ctx(Method::Delete, "/no-hedge");
    let req_hook: HedgedRequestHook = HedgedRequestHook::new(&mut stream, &mut ctx_post).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut ctx_post).await,
        Status::Continue
    );
    let out_inelig: HedgeExecutionOutcome<u32> = run_plugin_hedged(&ctx_post, 0, 0).await;
    assert_eq!(out_inelig.get_value(), &1u32);
    assert!(!out_inelig.get_hedge_dispatched());
    let mut ctx_fast: Context = make_ctx(Method::Get, "/fast");
    let _: Option<Status> = HedgedRequestHook::try_handle_sync(&mut stream, &mut ctx_fast);
    let out_fast: HedgeExecutionOutcome<u32> = run_plugin_hedged(&ctx_fast, 0, 0).await;
    assert_eq!(*out_fast.get_value(), 1u32);
    assert_eq!(out_fast.get_winner(), HedgeExecutionWinner::Primary);
    assert!(!out_fast.get_hedge_dispatched());
    let mut ctx_hedge_win: Context = make_ctx(Method::Get, "/slow-primary");
    let _: Option<Status> = HedgedRequestHook::try_handle_sync(&mut stream, &mut ctx_hedge_win);
    let out_hw: HedgeExecutionOutcome<u32> = run_plugin_hedged(&ctx_hedge_win, 80, 0).await;
    assert_eq!(*out_hw.get_value(), 2u32);
    assert_eq!(out_hw.get_winner(), HedgeExecutionWinner::Hedge);
    assert!(out_hw.get_hedge_dispatched());
    for _ in 0..10usize {
        let mut ctx_rep: Context = make_ctx(Method::Get, "/replenish-mid");
        let _: HedgedRequestSummary = engine.process_request(&mut ctx_rep);
    }
    let mut ctx_plug_throt: Context = make_ctx(Method::Get, "/plugin-throttle");
    let _: HedgedRequestSummary = engine.process_request(&mut ctx_plug_throt);
    let hold_plug_permit: HedgePermit =
        HedgedRequestPlugin::try_acquire_hedge_permit(&ctx_plug_throt).unwrap();
    let out_pt: HedgeExecutionOutcome<u32> = run_plugin_hedged(&ctx_plug_throt, 25, 0).await;
    drop(hold_plug_permit);
    assert_eq!(*out_pt.get_value(), 1u32);
    assert!(!out_pt.get_hedge_dispatched());
    for _ in 0..10usize {
        let mut ctx_rep: Context = make_ctx(Method::Get, "/replenish");
        let _: HedgedRequestSummary = engine.process_request(&mut ctx_rep);
    }
    let mut ctx_plug_pw: Context = make_ctx(Method::Get, "/plugin-primary-wins");
    let _: HedgedRequestSummary = engine.process_request(&mut ctx_plug_pw);
    let out_ppw: HedgeExecutionOutcome<u32> = run_plugin_hedged(&ctx_plug_pw, 25, 80).await;
    assert_eq!(*out_ppw.get_value(), 1u32);
    assert_eq!(out_ppw.get_winner(), HedgeExecutionWinner::Primary);
    assert!(out_ppw.get_hedge_dispatched());
    let mut ctx_exhausted: Context = make_ctx(Method::Get, "/no-budget-now");
    let _: HedgedRequestSummary = engine.process_request(&mut ctx_exhausted);
    let mut ctx_exhausted_race: Context = make_ctx(Method::Get, "/exhausted-race");
    let _: HedgedRequestSummary = engine.process_request(&mut ctx_exhausted_race);
    let out_ex: HedgeExecutionOutcome<u32> =
        run_engine_hedged(&engine, &ctx_exhausted_race, 20, 0).await;
    assert_eq!(*out_ex.get_value(), 1u32);
    assert!(!out_ex.get_hedge_dispatched());
    let eng_pw: HedgedRequestEngine = HedgedRequestEngine::compile(
        HedgedRequestConfig::fixed_delay_edge()
            .with_min_hedge_delay_ms(5)
            .with_initial_hedge_delay_ms(5)
            .with_max_hedge_delay_ms(50)
            .with_budget_burst_tokens(4),
    )
    .unwrap();
    let mut ctx_pw: Context = make_ctx(Method::Get, "/primary-wins-race");
    let _: HedgedRequestSummary = eng_pw.process_request(&mut ctx_pw);
    let out_pw: HedgeExecutionOutcome<u32> = run_engine_hedged(&eng_pw, &ctx_pw, 20, 80).await;
    assert_eq!(*out_pw.get_value(), 1u32);
    assert_eq!(out_pw.get_winner(), HedgeExecutionWinner::Primary);
    assert!(out_pw.get_hedge_dispatched());
    let mut ctx_hw2: Context = make_ctx(Method::Get, "/hedge-wins-engine");
    let _: HedgedRequestSummary = eng_pw.process_request(&mut ctx_hw2);
    let out_hw2: HedgeExecutionOutcome<u32> = run_engine_hedged(&eng_pw, &ctx_hw2, 80, 0).await;
    assert_eq!(*out_hw2.get_value(), 2u32);
    assert_eq!(out_hw2.get_winner(), HedgeExecutionWinner::Hedge);
    let mut ctx_fast2: Context = make_ctx(Method::Get, "/fast-engine");
    let _: HedgedRequestSummary = eng_pw.process_request(&mut ctx_fast2);
    let out_f2: HedgeExecutionOutcome<u32> = run_engine_hedged(&eng_pw, &ctx_fast2, 0, 0).await;
    assert_eq!(*out_f2.get_value(), 1u32);
    let mut ctx_throttle_mid: Context = make_ctx(Method::Get, "/mid-race-throttle");
    let eng_mid: HedgedRequestEngine = HedgedRequestEngine::compile(
        HedgedRequestConfig::fixed_delay_edge()
            .with_min_hedge_delay_ms(5)
            .with_initial_hedge_delay_ms(10)
            .with_max_hedge_delay_ms(50)
            .with_budget_burst_tokens(1),
    )
    .unwrap();
    let _: HedgedRequestSummary = eng_mid.process_request(&mut ctx_throttle_mid);
    let hold_permit: HedgePermit = eng_mid.try_acquire_hedge_permit(&ctx_throttle_mid).unwrap();
    let out_mid: HedgeExecutionOutcome<u32> =
        run_engine_hedged(&eng_mid, &ctx_throttle_mid, 25, 0).await;
    drop(hold_permit);
    assert_eq!(*out_mid.get_value(), 1u32);
    assert!(!out_mid.get_hedge_dispatched());
    let resp_hook: HedgedResponseHook = HedgedResponseHook::new(&mut stream, &mut ctx_fast).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx_fast).await,
        Status::Continue
    );
    let _: Option<Status> = HedgedResponseHook::try_handle_sync(&mut stream, &mut ctx_hedge_win);
    assert!(HedgedRequestPlugin::try_acquire_hedge_permit(&ctx_post).is_none());
    assert!(HedgedRequestPlugin::stats().get_hedge_wins() >= 1);
    let worker: thread::JoinHandle<usize> = thread::spawn(current_telemetry_stripe);
    let stripe_idx: usize = worker.join().unwrap();
    assert!(stripe_idx < TELEMETRY_STRIPES);
    assert!(!matches_segment_prefix("/apix", "/api", false));
    assert!(!matches_segment_prefix("/api", "/api/v1", false));
    assert!(!matches_segment_prefix("/zpi", "/api", false));
    assert!(!matches_segment_prefix("/apz", "/api", false));
    assert!(!cache_control_has_no_store("no-cache, private"));
    assert_eq!(parse_hedge_attempt_header(""), None);
    assert_eq!(parse_hedge_attempt_header("/"), None);
    assert_eq!(parse_hedge_attempt_header("0"), None);
    assert_eq!(parse_hedge_attempt_header("not-a-num"), None);
    let mut hdrs_edge: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> =
        hdrs_edge.insert("x-thirteen-ab".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> =
        hdrs_edge.insert("x-no-hedgx".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> = hdrs_edge.insert(
        "x-hedge-attempx".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    let _: Option<VecDeque<String>> = hdrs_edge.insert(
        "x-idempotency-k".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    assert_eq!(
        extract_request_hedge_signals(&hdrs_edge, true, DEFAULT_IDEMPOTENCY_KEY_HEADER),
        (None, None, None, None)
    );
    let mut big_hdrs_hr: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        let _: Option<VecDeque<String>> =
            big_hdrs_hr.insert(format!("x-bh-{i}"), VecDeque::from(["v".to_owned()]));
    }
    let _: Option<VecDeque<String>> = big_hdrs_hr.insert(
        CACHE_CONTROL.to_owned(),
        VecDeque::from(["no-store".to_owned()]),
    );
    let _: Option<VecDeque<String>> = big_hdrs_hr.insert(
        HEADER_X_NO_HEDGE.to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    let _: Option<VecDeque<String>> = big_hdrs_hr.insert(
        HEADER_X_HEDGE_ATTEMPT.to_owned(),
        VecDeque::from(["2".to_owned()]),
    );
    let _: Option<VecDeque<String>> = big_hdrs_hr.insert(
        DEFAULT_IDEMPOTENCY_KEY_HEADER.to_owned(),
        VecDeque::from(["key-1".to_owned()]),
    );
    assert_eq!(
        extract_request_hedge_signals(&big_hdrs_hr, true, DEFAULT_IDEMPOTENCY_KEY_HEADER),
        (Some("no-store"), Some("1"), Some("2"), Some("key-1"))
    );
    let mut ctx_resp_ow: Context = make_ctx(Method::Get, "/ow");
    upsert_response_header_fast(
        ctx_resp_ow.get_mut_response().get_mut_headers(),
        HEADER_X_HEDGE_POLICY,
        "adaptive",
    );
    upsert_response_header_fast(
        ctx_resp_ow.get_mut_response().get_mut_headers(),
        HEADER_X_HEDGE_POLICY,
        "fixed",
    );
    assert_eq!(
        ctx_resp_ow
            .get_response()
            .try_get_header_front(HEADER_X_HEDGE_POLICY)
            .as_deref(),
        Some("fixed")
    );
    let eng_edge_hr: HedgedRequestEngine = HedgedRequestEngine::compile(
        HedgedRequestConfig::monitor_audit()
            .with_allow_idempotent_writes(true)
            .with_excluded_paths(["/aa", "/skip-long"])
            .with_excluded_prefixes(["/ex-aa", "/ex-bb", "/ex-longer-prefix"])
            .with_route_rule(
                HedgedRouteRule::new("/ap-aa")
                    .with_delay_mode(HedgeDelayMode::Fixed)
                    .with_initial_hedge_delay_ms(10),
            )
            .with_route_rule(
                HedgedRouteRule::new("/ap-bb")
                    .with_delay_mode(HedgeDelayMode::Fixed)
                    .with_initial_hedge_delay_ms(10),
            )
            .with_route_rule(
                HedgedRouteRule::new("/ap-longer-rule")
                    .with_delay_mode(HedgeDelayMode::Fixed)
                    .with_initial_hedge_delay_ms(20),
            ),
    )
    .unwrap();
    let mut ctx_unrel: Context = make_ctx(Method::Get, "/u");
    ctx_unrel.set_attribute("unrelated", 1u8);
    assert!(find_summary_ref(ctx_unrel.get_attributes()).is_none());
    let sample_sum: HedgedRequestSummary = eng_edge_hr.process_request(&mut ctx_unrel);
    stash_summary_reusing_slot(&mut ctx_unrel, sample_sum);
    ctx_unrel
        .get_mut_attributes()
        .insert(HEDGED_REQUEST_ATTR_MAP_KEY.to_owned(), Arc::new(7u8));
    stash_summary_reusing_slot(&mut ctx_unrel, sample_sum);
    let mut ctx_big_sum: Context = make_ctx(Method::Get, "/big-sum");
    for i in 0..20usize {
        ctx_big_sum.set_attribute(format!("a-{i}"), i);
    }
    assert!(find_summary_ref(ctx_big_sum.get_attributes()).is_none());
    stash_summary_reusing_slot(&mut ctx_big_sum, sample_sum);
    assert!(find_summary_ref(ctx_big_sum.get_attributes()).is_some());
    let mut ctx_ex_hit: Context = make_ctx(Method::Get, "/aa");
    let _: HedgedRequestSummary = eng_edge_hr.process_request(&mut ctx_ex_hit);
    let mut ctx_ex_len_miss: Context = make_ctx(Method::Get, "/bbbb");
    let _: HedgedRequestSummary = eng_edge_hr.process_request(&mut ctx_ex_len_miss);
    let mut ctx_put_opt: Context = make_ctx(Method::Put, "/item");
    let _: HedgedRequestSummary = eng_edge_hr.process_request(&mut ctx_put_opt);
    let mut ctx_del_opt: Context = make_ctx(Method::Delete, "/item");
    let _: HedgedRequestSummary = eng_edge_hr.process_request(&mut ctx_del_opt);
    let mut ctx_mon_edge: Context = make_ctx(Method::Get, "/skip-miss");
    let _: HedgedRequestSummary = eng_edge_hr.process_request(&mut ctx_mon_edge);
    assert!(
        eng_edge_hr
            .try_acquire_hedge_permit(&ctx_mon_edge)
            .is_none()
    );
    assert!(eng_edge_hr.resolve_hedge_delay(&ctx_mon_edge).is_none());
    let mut ctx_ex_miss_pfx: Context = make_ctx(Method::Get, "/ex-other");
    let _: HedgedRequestSummary = eng_edge_hr.process_request(&mut ctx_ex_miss_pfx);
    let mut ctx_rr_miss_pfx: Context = make_ctx(Method::Get, "/ap-other");
    let _: HedgedRequestSummary = eng_edge_hr.process_request(&mut ctx_rr_miss_pfx);
    let eng_no_ex: HedgedRequestEngine = HedgedRequestEngine::compile(
        HedgedRequestConfig::fixed_delay_edge()
            .with_allow_idempotent_writes(false)
            .with_excluded_paths(Vec::<String>::new())
            .with_excluded_prefixes(Vec::<String>::new()),
    )
    .unwrap();
    let mut ctx_ne: Context = make_ctx(Method::Get, "/plain");
    let _: HedgedRequestSummary = eng_no_ex.process_request(&mut ctx_ne);
    eng_edge_hr.observe_latency_ms(Some(0), 12);
    eng_edge_hr.observe_latency_ms(Some(99), 15);
}
