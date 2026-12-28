use super::*;

fn set_req_header(req: &mut Request, key: &str, val: &str) {
    let _: Option<VecDeque<String>> = req
        .get_mut_headers()
        .insert(key.to_owned(), VecDeque::from([val.to_owned()]));
}

fn make_ctx(method: Method, path: &str, version: HttpVersion, headers: &[(&str, &str)]) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method);
    req.set_path(path.to_owned());
    req.set_version(version);
    for &(k, v) in headers {
        set_req_header(req, k, v);
    }
    ctx
}

async fn loopback_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

#[test]
fn test_simd_parsers_buckets_and_helpers_full_coverage() {
    assert!(!contains_ctl_simd(b""));
    assert!(!contains_ctl_simd(b"short-ok"));
    assert!(contains_ctl_simd(b"bad\r\n"));
    assert!(contains_ctl_simd(b"del\x7f"));
    assert!(!contains_ctl_simd(b"application/json; charset=utf-8"));
    assert!(contains_ctl_simd(b"0123456789abcdef\n0123456789abcdef"));
    assert!(contains_ctl_simd(b"0123456789abcdef0123456789abcde\x7f"));
    assert!(contains_ctl_simd(b"0123456789abcdef0123456789a\r\n"));
    assert!(is_valid_http_token("X-Adaptive-Timeout-Ms"));
    assert!(is_valid_http_token("x-custom!#$%&'*+-.^_`|~"));
    assert!(!is_valid_http_token(""));
    assert!(!is_valid_http_token("bad header"));
    assert!(!is_valid_http_token("bad\r\nheader"));
    assert!(!is_valid_http_token("bad:header"));

    assert_eq!(normalize_path("/").unwrap(), "/");
    assert_eq!(normalize_path("///").unwrap(), "/");
    assert_eq!(normalize_path("/api/v1/").unwrap(), "/api/v1");
    assert!(normalize_path("").is_err());
    assert!(normalize_path("no-slash").is_err());
    assert!(normalize_path("/has space").is_err());
    assert!(normalize_path("/has\r\nctl").is_err());

    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/api", "/api"));
    assert!(path_matches_prefix("/api/v1", "/api"));
    assert!(!path_matches_prefix("/apiv2", "/api"));
    assert!(!path_matches_prefix("/a", "/api"));
    assert!(!path_matches_prefix("/apx", "/api"));

    assert_eq!(latency_us_to_bucket(0), 0);
    assert_eq!(latency_us_to_bucket(1), 1);
    assert_eq!(latency_us_to_bucket(2), 2);
    assert_eq!(latency_us_to_bucket(3), 3);
    assert_eq!(latency_us_to_bucket(4), 4);
    assert_eq!(latency_us_to_bucket(6), 5);
    assert_eq!(latency_us_to_bucket(10_000), 26);
    assert_eq!(latency_us_to_bucket(u64::MAX), HISTOGRAM_BUCKETS - 1);
    assert_eq!(bucket_upper_bound_us(0), 0);
    assert_eq!(bucket_upper_bound_us(1), 1);
    assert_eq!(bucket_upper_bound_us(2), 3);
    assert_eq!(bucket_upper_bound_us(3), 4);
    assert_eq!(bucket_upper_bound_us(4), 6);
    assert_eq!(bucket_upper_bound_us(5), 8);
    assert_eq!(us_to_ms_ceil(0), 0);
    assert_eq!(us_to_ms_ceil(1), 1);
    assert_eq!(us_to_ms_ceil(1_000), 1);
    assert_eq!(us_to_ms_ceil(1_001), 2);

    assert_eq!(parse_ascii_u64_swar(b""), None);
    assert_eq!(parse_ascii_u64_swar(b"+"), None);
    assert_eq!(parse_ascii_u64_swar(b"+42"), Some(42));
    assert_eq!(parse_ascii_u64_swar(b"2500"), Some(2500));
    assert_eq!(parse_ascii_u64_swar(b"25x0"), None);
    assert_eq!(parse_ascii_u64_swar(b"12a"), None);
    assert_eq!(
        parse_ascii_u64_swar(b"18446744073709551615"),
        Some(u64::MAX)
    );
    assert_eq!(parse_ascii_u64_swar(b"18446744073709551616"), None);
    assert_eq!(parse_ascii_u64_swar(b"1844674407370955161x"), None);

    assert_eq!(parse_http_timeout_ms(""), None);
    assert_eq!(parse_http_timeout_ms("   "), None);
    assert_eq!(parse_http_timeout_ms("0"), None);
    assert_eq!(parse_http_timeout_ms("2500"), Some(2500));
    assert_eq!(parse_http_timeout_ms(" 2500 "), Some(2500));
    assert_eq!(parse_http_timeout_ms("2500ms"), Some(2500));
    assert_eq!(parse_http_timeout_ms("2500 ms"), Some(2500));
    assert_eq!(parse_http_timeout_ms("5s"), Some(5_000));
    assert_eq!(parse_http_timeout_ms("5 s"), Some(5_000));
    assert_eq!(parse_http_timeout_ms("s"), None);
    assert_eq!(parse_http_timeout_ms("ms"), None);
    assert_eq!(parse_http_timeout_ms("5x"), None);

    assert_eq!(parse_grpc_timeout_ms(""), None);
    assert_eq!(parse_grpc_timeout_ms("m"), None);
    assert_eq!(parse_grpc_timeout_ms("0m"), None);
    assert_eq!(parse_grpc_timeout_ms("1H"), Some(3_600_000));
    assert_eq!(parse_grpc_timeout_ms("2M"), Some(120_000));
    assert_eq!(parse_grpc_timeout_ms("3S"), Some(3_000));
    assert_eq!(parse_grpc_timeout_ms("450m"), Some(450));
    assert_eq!(parse_grpc_timeout_ms("500u"), Some(1));
    assert_eq!(parse_grpc_timeout_ms("2500u"), Some(3));
    assert_eq!(parse_grpc_timeout_ms("100n"), Some(1));
    assert_eq!(parse_grpc_timeout_ms("100z"), None);

    let mut stack: MaybeUninit<[u8; U64_STACK_CAP]> = MaybeUninit::uninit();
    assert_eq!(format_u64_stack(0, &mut stack), "0");
    assert_eq!(format_u64_stack(9, &mut stack), "9");
    assert_eq!(format_u64_stack(42, &mut stack), "42");
    assert_eq!(format_u64_stack(123_456, &mut stack), "123456");
    assert_eq!(
        format_u64_stack(u64::MAX, &mut stack),
        "18446744073709551615"
    );

    let mut large_req: Request = Request::default();
    for i in 0..20 {
        set_req_header(&mut large_req, &format!("x-pad-{i}"), "1");
    }
    set_req_header(&mut large_req, GRPC_TIMEOUT_HEADER, "250m");
    let scanned_large: ScannedTimeoutHeaders<'_> =
        scan_client_timeout_headers(large_req.get_headers(), DEFAULT_CLIENT_TIMEOUT_HEADER, true);
    assert_eq!(scanned_large, (None, Some("250m")));
    let scanned_no_grpc: ScannedTimeoutHeaders<'_> = scan_client_timeout_headers(
        large_req.get_headers(),
        DEFAULT_CLIENT_TIMEOUT_HEADER,
        false,
    );
    assert_eq!(scanned_no_grpc, (None, None));
    set_req_header(&mut large_req, DEFAULT_CLIENT_TIMEOUT_HEADER, "500ms");
    let scanned_primary: ScannedTimeoutHeaders<'_> =
        scan_client_timeout_headers(large_req.get_headers(), DEFAULT_CLIENT_TIMEOUT_HEADER, true);
    assert_eq!(scanned_primary, (Some("500ms"), None));

    let mut small_req: Request = Request::default();
    set_req_header(&mut small_req, "x-other", "1");
    set_req_header(&mut small_req, GRPC_TIMEOUT_HEADER, "100m");
    assert_eq!(
        scan_client_timeout_headers(small_req.get_headers(), DEFAULT_CLIENT_TIMEOUT_HEADER, true),
        (None, Some("100m"))
    );
    set_req_header(&mut small_req, DEFAULT_CLIENT_TIMEOUT_HEADER, "200ms");
    assert_eq!(
        scan_client_timeout_headers(small_req.get_headers(), DEFAULT_CLIENT_TIMEOUT_HEADER, true).0,
        Some("200ms")
    );
    let empty_req: Request = Request::default();
    assert_eq!(
        scan_client_timeout_headers(empty_req.get_headers(), DEFAULT_CLIENT_TIMEOUT_HEADER, true),
        (None, None)
    );

    let mut resp: Response = Response::default();
    set_response_header_reused(&mut resp, DEFAULT_ADAPTIVE_TIMEOUT_HEADER, "100");
    set_response_header_reused(&mut resp, DEFAULT_ADAPTIVE_TIMEOUT_HEADER, "100");
    set_response_header_reused(&mut resp, DEFAULT_ADAPTIVE_TIMEOUT_HEADER, "250");
    resp.add_header(DEFAULT_ADAPTIVE_TIMEOUT_HEADER, "999");
    set_response_header_reused(&mut resp, DEFAULT_ADAPTIVE_TIMEOUT_HEADER, "300");
    for i in 0..20 {
        resp.set_header(format!("x-h-{i}"), "v");
    }
    set_response_header_reused(&mut resp, DEFAULT_ADAPTIVE_TIMEOUT_HEADER, "400");
    assert_eq!(
        resp.get_headers()
            .get(DEFAULT_ADAPTIVE_TIMEOUT_HEADER)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("400")
    );
}

#[test]
fn test_config_presets_validation_and_error_display() {
    let presets: [AdaptiveTimeoutPreset; 5] = [
        AdaptiveTimeoutPreset::LowLatencyApi,
        AdaptiveTimeoutPreset::BalancedWeb,
        AdaptiveTimeoutPreset::StrictGateway,
        AdaptiveTimeoutPreset::TolerantBatch,
        AdaptiveTimeoutPreset::MonitorAudit,
    ];
    for preset in presets {
        let cfg: AdaptiveTimeoutConfig = AdaptiveTimeoutConfig::from_preset(preset);
        let engine: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(cfg).unwrap();
        let dbg: String = format!("{engine:?}");
        assert!(dbg.contains("AdaptiveTimeoutEngine"));
    }

    let errors: [AdaptiveTimeoutError; 12] = [
        AdaptiveTimeoutError::InvalidBounds,
        AdaptiveTimeoutError::InvalidMultiplier,
        AdaptiveTimeoutError::InvalidPercentile,
        AdaptiveTimeoutError::InvalidEwmaAlpha,
        AdaptiveTimeoutError::InvalidRollingWindow,
        AdaptiveTimeoutError::InvalidHeaderName("bad hdr".to_owned()),
        AdaptiveTimeoutError::InvalidPath("bad".to_owned()),
        AdaptiveTimeoutError::DuplicateRouteRule("/api".to_owned()),
        AdaptiveTimeoutError::TooManyRouteRules,
        AdaptiveTimeoutError::InvalidContentType,
        AdaptiveTimeoutError::AlreadyInitialized,
        AdaptiveTimeoutError::DeadlineExceeded,
    ];
    for err in &errors {
        assert!(!err.to_string().is_empty());
    }

    assert_eq!(
        AdaptiveTimeoutEngine::compile(AdaptiveTimeoutConfig::default().with_min_timeout_ms(0))
            .unwrap_err(),
        AdaptiveTimeoutError::InvalidBounds
    );
    assert_eq!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default()
                .with_min_timeout_ms(500)
                .with_initial_timeout_ms(200)
        )
        .unwrap_err(),
        AdaptiveTimeoutError::InvalidBounds
    );
    assert_eq!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default()
                .with_initial_timeout_ms(5_000)
                .with_max_timeout_ms(4_000)
        )
        .unwrap_err(),
        AdaptiveTimeoutError::InvalidBounds
    );
    assert_eq!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default().with_base_multiplier_millis(999)
        )
        .unwrap_err(),
        AdaptiveTimeoutError::InvalidMultiplier
    );
    assert_eq!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default().with_target_percentile_bps(4_000)
        )
        .unwrap_err(),
        AdaptiveTimeoutError::InvalidPercentile
    );
    assert_eq!(
        AdaptiveTimeoutEngine::compile(AdaptiveTimeoutConfig::default().with_ewma_alpha_256(0))
            .unwrap_err(),
        AdaptiveTimeoutError::InvalidEwmaAlpha
    );
    assert_eq!(
        AdaptiveTimeoutEngine::compile(AdaptiveTimeoutConfig::default().with_ewma_alpha_256(300))
            .unwrap_err(),
        AdaptiveTimeoutError::InvalidEwmaAlpha
    );
    assert_eq!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default()
                .with_min_samples(32)
                .with_rolling_window_samples(16)
        )
        .unwrap_err(),
        AdaptiveTimeoutError::InvalidRollingWindow
    );
    assert_eq!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default().with_rolling_window_samples(0)
        )
        .unwrap_err(),
        AdaptiveTimeoutError::InvalidRollingWindow
    );
    assert!(matches!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default().with_client_timeout_header("bad header")
        ),
        Err(AdaptiveTimeoutError::InvalidHeaderName(_))
    ));
    assert!(matches!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default().with_timeout_header_name("bad\r\nhdr")
        ),
        Err(AdaptiveTimeoutError::InvalidHeaderName(_))
    ));
    assert!(matches!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default().with_p99_header_name("bad:hdr")
        ),
        Err(AdaptiveTimeoutError::InvalidHeaderName(_))
    ));
    assert_eq!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default().with_timeout_content_type("")
        )
        .unwrap_err(),
        AdaptiveTimeoutError::InvalidContentType
    );
    assert_eq!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default().with_timeout_content_type("text/plain\r\n")
        )
        .unwrap_err(),
        AdaptiveTimeoutError::InvalidContentType
    );
    assert!(matches!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default()
                .with_route_rule(AdaptiveRouteRule::new("/api"))
                .with_route_rule(AdaptiveRouteRule::new("/api/"))
        ),
        Err(AdaptiveTimeoutError::DuplicateRouteRule(_))
    ));
    assert!(matches!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default()
                .with_route_rule(AdaptiveRouteRule::new("/api").with_min_timeout_ms(0))
        ),
        Err(AdaptiveTimeoutError::InvalidBounds)
    ));
    assert!(matches!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default().with_route_rule(AdaptiveRouteRule::new("invalid"))
        ),
        Err(AdaptiveTimeoutError::InvalidPath(_))
    ));
    let mut too_many_cfg: AdaptiveTimeoutConfig = AdaptiveTimeoutConfig::default();
    for i in 0..=MAX_ROUTE_RULES {
        too_many_cfg = too_many_cfg.with_route_rule(AdaptiveRouteRule::new(format!("/r{i}")));
    }
    assert_eq!(
        AdaptiveTimeoutEngine::compile(too_many_cfg).unwrap_err(),
        AdaptiveTimeoutError::TooManyRouteRules
    );
    assert!(matches!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default().with_excluded_paths(["bad"])
        ),
        Err(AdaptiveTimeoutError::InvalidPath(_))
    ));
    assert!(matches!(
        AdaptiveTimeoutEngine::compile(
            AdaptiveTimeoutConfig::default().with_excluded_prefixes(["bad"])
        ),
        Err(AdaptiveTimeoutError::InvalidPath(_))
    ));
}

#[test]
fn test_ewma_p99_adaptation_window_decay_and_route_rules() {
    let cfg: AdaptiveTimeoutConfig = AdaptiveTimeoutConfig::default()
        .with_min_timeout_ms(50)
        .with_initial_timeout_ms(1_500)
        .with_max_timeout_ms(5_000)
        .with_base_multiplier_millis(2_000)
        .with_target_percentile_bps(9_900)
        .with_min_samples(8)
        .with_ewma_alpha_256(64)
        .with_rolling_window_samples(16)
        .with_emit_timeout_header(true)
        .with_emit_p99_header(true)
        .with_route_rule(
            AdaptiveRouteRule::new("/api/fast")
                .with_min_timeout_ms(20)
                .with_initial_timeout_ms(400)
                .with_max_timeout_ms(1_000)
                .with_base_multiplier_millis(2_500)
                .with_target_percentile_bps(9_500)
                .with_min_samples(4)
                .with_ewma_alpha_256(32)
                .with_rolling_window_samples(8),
        )
        .with_route_rule(
            AdaptiveRouteRule::new("/")
                .with_min_timeout_ms(100)
                .with_initial_timeout_ms(2_000)
                .with_max_timeout_ms(8_000)
                .with_min_samples(4)
                .with_rolling_window_samples(16),
        );
    let engine: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(cfg).unwrap();
    engine.inner.global_tracker.recompute_cached(0);

    let cold_metrics: AdaptiveTrackerMetrics = engine.tracker_metrics_for_path("/api/fast/items");
    assert!(cold_metrics.get_in_cold_start());
    assert_eq!(cold_metrics.get_effective_timeout_ms(), 400);

    for _ in 0..12 {
        engine.record_latency_us("/api/fast/items", 40_000);
    }
    let warm_fast: AdaptiveTrackerMetrics = engine.tracker_metrics_for_path("/api/fast/items");
    assert!(!warm_fast.get_in_cold_start());
    assert!(warm_fast.get_p99_ms() >= 40 && warm_fast.get_p99_ms() <= 70);
    assert!(warm_fast.get_ewma_ms() >= 35 && warm_fast.get_ewma_ms() <= 45);
    assert!(
        warm_fast.get_effective_timeout_ms() >= 80 && warm_fast.get_effective_timeout_ms() <= 200
    );

    for _ in 0..24 {
        engine.record_latency_us("/other/route", 200_000);
    }
    let warm_root: AdaptiveTrackerMetrics = engine.tracker_metrics_for_path("/other/route");
    assert!(!warm_root.get_in_cold_start());
    assert!(warm_root.get_effective_timeout_ms() >= 400);

    let global_only: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(
        AdaptiveTimeoutConfig::default()
            .with_min_samples(4)
            .with_rolling_window_samples(8),
    )
    .unwrap();
    for _ in 0..10 {
        global_only.record_latency_us("/global", 50_000);
    }
    let g_metrics: AdaptiveTrackerMetrics = global_only.global_tracker_metrics();
    assert!(!g_metrics.get_in_cold_start());
    assert_eq!(g_metrics.get_total_samples(), 10);
    global_only.inner.global_tracker.decay_window();

    let non_root_rule_engine: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(
        AdaptiveTimeoutConfig::default().with_route_rule(AdaptiveRouteRule::new("/payments")),
    )
    .unwrap();
    assert_eq!(non_root_rule_engine.match_route_rule("/"), None);
    assert_eq!(non_root_rule_engine.match_route_rule("/orders"), None);
    assert_eq!(
        non_root_rule_engine.match_route_rule("/payments/charge"),
        Some(0)
    );
    assert_eq!(non_root_rule_engine.match_route_rule("/pay"), None);
}

#[test]
fn test_exclusions_client_clamping_context_reuse_and_telemetry() {
    let mut exact_paths: Vec<String> = Vec::new();
    exact_paths.push("/".to_owned());
    for i in 0..18 {
        exact_paths.push(format!("/excl-{i}"));
    }
    exact_paths.push("/excl-0".to_owned());
    let large_excl_engine: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(
        AdaptiveTimeoutConfig::default()
            .with_excluded_paths(exact_paths)
            .with_excluded_prefixes(["/internal", "/internal/", "/debug"]),
    )
    .unwrap();
    assert!(large_excl_engine.is_path_excluded("/"));
    assert!(large_excl_engine.is_path_excluded("/excl-5"));
    assert!(large_excl_engine.is_path_excluded("/internal/metrics"));
    assert!(!large_excl_engine.is_path_excluded("/api/orders"));

    let root_prefix_engine: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(
        AdaptiveTimeoutConfig::default().with_excluded_prefixes(["/"]),
    )
    .unwrap();
    assert!(root_prefix_engine.is_path_excluded("/anything"));

    let disabled_engine: AdaptiveTimeoutEngine =
        AdaptiveTimeoutEngine::compile(AdaptiveTimeoutConfig::default().with_enabled(false))
            .unwrap();
    let mut dis_ctx: Context = make_ctx(Method::Get, "/api", HttpVersion::Http1_1, &[]);
    let dis_sum: AdaptiveTimeoutSummary = disabled_engine.evaluate_request(&mut dis_ctx);
    assert!(dis_sum.get_bypassed());
    assert_eq!(dis_sum.get_action(), AdaptiveTimeoutAction::Bypassed);
    assert_eq!(AdaptiveTimeoutPlugin::remaining_budget_ms(&dis_ctx), None);
    let _: Option<AdaptiveTimeoutSummary> = disabled_engine.evaluate_response(&mut dis_ctx);

    let engine: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(
        AdaptiveTimeoutConfig::default()
            .with_min_timeout_ms(100)
            .with_initial_timeout_ms(2_000)
            .with_max_timeout_ms(5_000)
            .with_min_samples(4)
            .with_rolling_window_samples(16)
            .with_emit_timeout_header(true)
            .with_emit_p99_header(true)
            .with_excluded_paths(["/healthz"])
            .with_excluded_prefixes(["/metrics"]),
    )
    .unwrap();

    let mut excl_ctx: Context = make_ctx(Method::Get, "/healthz", HttpVersion::Http1_1, &[]);
    let excl_sum: AdaptiveTimeoutSummary = engine.evaluate_request(&mut excl_ctx);
    assert!(excl_sum.get_bypassed());
    let mut pref_ctx: Context = make_ctx(Method::Get, "/metrics/prom", HttpVersion::Http1_1, &[]);
    assert!(engine.evaluate_request(&mut pref_ctx).get_bypassed());

    let mut clamp_ctx: Context = make_ctx(
        Method::Get,
        "/api/items",
        HttpVersion::Http1_1,
        &[(DEFAULT_CLIENT_TIMEOUT_HEADER, "50ms")],
    );
    let clamp_sum: AdaptiveTimeoutSummary = engine.evaluate_request(&mut clamp_ctx);
    assert_eq!(clamp_sum.get_action(), AdaptiveTimeoutAction::ClientClamped);
    assert_eq!(clamp_sum.get_budget_ms(), 100);
    assert_eq!(clamp_sum.get_client_requested_ms(), Some(50));
    assert!(clamp_sum.elapsed_ms() <= 1_000);
    assert!(!clamp_sum.is_expired());
    assert!(AdaptiveTimeoutPlugin::remaining_budget_ms(&clamp_ctx).is_some());

    let mut grpc_ctx: Context = make_ctx(
        Method::Get,
        "/grpc.Service/Call",
        HttpVersion::Http2,
        &[(GRPC_TIMEOUT_HEADER, "400m")],
    );
    let grpc_sum: AdaptiveTimeoutSummary = engine.evaluate_request(&mut grpc_ctx);
    assert_eq!(grpc_sum.get_action(), AdaptiveTimeoutAction::ClientClamped);
    assert_eq!(grpc_sum.get_budget_ms(), 400);

    let mut over_ctx: Context = make_ctx(
        Method::Get,
        "/api/items",
        HttpVersion::Http1_1,
        &[(DEFAULT_CLIENT_TIMEOUT_HEADER, "99999ms")],
    );
    let over_sum: AdaptiveTimeoutSummary = engine.evaluate_request(&mut over_ctx);
    assert_eq!(over_sum.get_action(), AdaptiveTimeoutAction::ColdStart);
    assert_eq!(over_sum.get_budget_ms(), 2_000);

    let _: Option<AdaptiveTimeoutSummary> = engine.evaluate_response(&mut over_ctx);
    assert!(
        over_ctx
            .get_response()
            .get_headers()
            .contains_key(DEFAULT_ADAPTIVE_TIMEOUT_HEADER)
    );
    assert!(
        over_ctx
            .get_response()
            .get_headers()
            .contains_key(DEFAULT_ADAPTIVE_P99_HEADER)
    );

    let _: AdaptiveTimeoutSummary = engine.evaluate_request(&mut over_ctx);
    let shared_clone: ArcAnySendSync = Arc::clone(
        over_ctx
            .get_attributes()
            .get(ADAPTIVE_TIMEOUT_ATTR_MAP_KEY)
            .unwrap(),
    );
    let _: AdaptiveTimeoutSummary = engine.evaluate_request(&mut over_ctx);
    drop(shared_clone);

    let mut large_attr_ctx: Context = make_ctx(Method::Get, "/api/big", HttpVersion::Http1_1, &[]);
    for i in 0..20 {
        large_attr_ctx.set_attribute(format!("k{i}"), i);
    }
    let _: AdaptiveTimeoutSummary = engine.evaluate_request(&mut large_attr_ctx);
    assert!(AdaptiveTimeoutPlugin::summary(&large_attr_ctx).is_some());
    let _: AdaptiveTimeoutSummary = engine.evaluate_request(&mut large_attr_ctx);
    let shared_big: ArcAnySendSync = Arc::clone(
        large_attr_ctx
            .get_attributes()
            .get(ADAPTIVE_TIMEOUT_ATTR_MAP_KEY)
            .unwrap(),
    );
    let _: AdaptiveTimeoutSummary = engine.evaluate_request(&mut large_attr_ctx);
    drop(shared_big);

    for _ in 0..6 {
        engine.record_latency_us("/api/items", 80_000);
    }
    let mut adapt_ctx: Context = make_ctx(Method::Get, "/api/items", HttpVersion::Http1_1, &[]);
    let adapt_sum: AdaptiveTimeoutSummary = engine.evaluate_request(&mut adapt_ctx);
    assert_eq!(adapt_sum.get_action(), AdaptiveTimeoutAction::Adaptive);

    let no_hdr_engine: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(
        AdaptiveTimeoutConfig::default()
            .with_honor_client_timeout(false)
            .with_emit_timeout_header(false)
            .with_emit_p99_header(false),
    )
    .unwrap();
    let mut no_hdr_ctx: Context = make_ctx(
        Method::Get,
        "/plain",
        HttpVersion::Http1_1,
        &[(DEFAULT_CLIENT_TIMEOUT_HEADER, "50ms")],
    );
    let no_hdr_sum: AdaptiveTimeoutSummary = no_hdr_engine.evaluate_request(&mut no_hdr_ctx);
    assert_eq!(no_hdr_sum.get_budget_ms(), DEFAULT_INITIAL_TIMEOUT_MS);
    let _: Option<AdaptiveTimeoutSummary> = no_hdr_engine.evaluate_response(&mut no_hdr_ctx);
    assert!(no_hdr_ctx.get_response().get_headers().is_empty());

    let empty_ctx: Context = Context::default();
    assert_eq!(AdaptiveTimeoutPlugin::summary(&empty_ctx), None);
    let mut empty_resp_ctx: Context = Context::default();
    assert_eq!(no_hdr_engine.evaluate_response(&mut empty_resp_ctx), None);

    let mut handles: Vec<thread::JoinHandle<()>> = Vec::new();
    for _ in 0..4 {
        let eng_clone: AdaptiveTimeoutEngine = engine.clone();
        handles.push(thread::spawn(move || {
            let mut tctx: Context = make_ctx(Method::Get, "/api/mt", HttpVersion::Http1_1, &[]);
            let _: AdaptiveTimeoutSummary = eng_clone.evaluate_request(&mut tctx);
            let _: Option<AdaptiveTimeoutSummary> = eng_clone.evaluate_response(&mut tctx);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let stats: AdaptiveTimeoutStats = engine.stats();
    assert!(stats.get_total_requests() >= 10);
    assert!(stats.get_bypassed() >= 2);
    assert!(stats.get_client_clamped() >= 2);
    assert!(stats.get_samples_recorded() >= 10);
    assert!(stats.get_headers_emitted() >= 5);
    assert!(stats.get_global_fallback_hits() >= 5);
    engine.reset_stats();
    assert_eq!(engine.stats(), AdaptiveTimeoutStats::default());
}

async fn budget_test_fut(delay_ms: u64, val: u32) -> u32 {
    if delay_ms > 0 {
        sleep(Duration::from_millis(delay_ms)).await;
    }
    val
}

#[tokio::test]
async fn test_run_with_budget_wire_504_monitor_and_global_hooks() {
    let no_sum_ctx: Context = Context::default();
    let res_unbounded: u32 =
        AdaptiveTimeoutPlugin::run_with_budget(&no_sum_ctx, budget_test_fut(0, 7))
            .await
            .unwrap();
    assert_eq!(res_unbounded, 7);
    let disabled_engine: AdaptiveTimeoutEngine =
        AdaptiveTimeoutEngine::compile(AdaptiveTimeoutConfig::default().with_enabled(false))
            .unwrap();
    let mut bypassed_ctx: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1, &[]);
    let _: AdaptiveTimeoutSummary = disabled_engine.evaluate_request(&mut bypassed_ctx);
    let res_bypassed: u32 =
        AdaptiveTimeoutPlugin::run_with_budget(&bypassed_ctx, budget_test_fut(0, 9))
            .await
            .unwrap();
    assert_eq!(res_bypassed, 9);
    let tight_engine: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(
        AdaptiveTimeoutConfig::default()
            .with_min_timeout_ms(10)
            .with_initial_timeout_ms(40)
            .with_max_timeout_ms(100),
    )
    .unwrap();
    let mut ok_ctx: Context = make_ctx(Method::Get, "/fast", HttpVersion::Http1_1, &[]);
    let _: AdaptiveTimeoutSummary = tight_engine.evaluate_request(&mut ok_ctx);
    let res_ok: u32 = AdaptiveTimeoutPlugin::run_with_budget(&ok_ctx, budget_test_fut(0, 42))
        .await
        .unwrap();
    assert_eq!(res_ok, 42);
    let mut slow_ctx: Context = make_ctx(Method::Get, "/slow", HttpVersion::Http1_1, &[]);
    let _: AdaptiveTimeoutSummary = tight_engine.evaluate_request(&mut slow_ctx);
    let err_timeout: AdaptiveTimeoutError =
        AdaptiveTimeoutPlugin::run_with_budget(&slow_ctx, budget_test_fut(120, 1))
            .await
            .unwrap_err();
    assert_eq!(err_timeout, AdaptiveTimeoutError::DeadlineExceeded);
    let err_expired: AdaptiveTimeoutError =
        AdaptiveTimeoutPlugin::run_with_budget(&slow_ctx, budget_test_fut(0, 1))
            .await
            .unwrap_err();
    assert_eq!(err_expired, AdaptiveTimeoutError::DeadlineExceeded);

    let mon_engine: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(
        AdaptiveTimeoutConfig::monitor_audit()
            .with_min_timeout_ms(10)
            .with_initial_timeout_ms(15)
            .with_max_timeout_ms(100),
    )
    .unwrap();
    let mut mon_ctx: Context = make_ctx(Method::Get, "/mon", HttpVersion::Http1_1, &[]);
    let _: AdaptiveTimeoutSummary = mon_engine.evaluate_request(&mut mon_ctx);
    sleep(Duration::from_millis(25)).await;
    let mon_after: AdaptiveTimeoutSummary = mon_engine.evaluate_response(&mut mon_ctx).unwrap();
    assert!(mon_after.get_timed_out());
    assert_eq!(
        mon_after.get_action(),
        AdaptiveTimeoutAction::MonitorExceeded
    );
    assert_eq!(mon_engine.stats().get_monitor_observations(), 1);

    let mut h2_ctx: Context = make_ctx(Method::Get, "/h2", HttpVersion::Http2, &[]);
    let _: AdaptiveTimeoutSummary = tight_engine.evaluate_request(&mut h2_ctx);
    sleep(Duration::from_millis(55)).await;
    assert_eq!(
        tight_engine.evaluate_response_internal(&mut h2_ctx),
        Ok(Status::Reject)
    );
    assert_eq!(
        h2_ctx.get_response().get_status_code(),
        HttpStatus::GatewayTimeout.code()
    );

    let mut head_ctx: Context = make_ctx(Method::Head, "/head", HttpVersion::Http2, &[]);
    let _: AdaptiveTimeoutSummary = tight_engine.evaluate_request(&mut head_ctx);
    sleep(Duration::from_millis(55)).await;
    let _: Result<Status, PendingTimeoutWire> =
        tight_engine.evaluate_response_internal(&mut head_ctx);
    assert!(head_ctx.get_response().get_body().is_empty());

    let (mut srv_stream, mut cli_tcp): (Stream, TcpStream) = loopback_stream_pair().await;
    send_h1_504_wire(
        &mut srv_stream,
        tight_engine.inner.wire_504_prefix.as_ref(),
        40,
        tight_engine.inner.timeout_body.as_ref(),
        false,
    )
    .await;
    drop(srv_stream);
    let mut wire_bytes: Vec<u8> = Vec::new();
    let _: usize = cli_tcp.read_to_end(&mut wire_bytes).await.unwrap();
    let wire_text: String = String::from_utf8(wire_bytes).unwrap();
    assert!(wire_text.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"));
    assert!(wire_text.contains("retry-after: 2\r\n"));
    assert!(wire_text.contains("x-adaptive-timeout-ms: 40\r\n\r\n"));
    assert!(wire_text.contains("adaptive request timeout exceeded"));

    let (mut srv_head, mut cli_head): (Stream, TcpStream) = loopback_stream_pair().await;
    send_h1_504_wire(
        &mut srv_head,
        tight_engine.inner.wire_504_prefix.as_ref(),
        40,
        tight_engine.inner.timeout_body.as_ref(),
        true,
    )
    .await;
    drop(srv_head);
    let mut head_bytes: Vec<u8> = Vec::new();
    let _: usize = cli_head.read_to_end(&mut head_bytes).await.unwrap();
    let head_text: String = String::from_utf8(head_bytes).unwrap();
    assert!(head_text.ends_with("x-adaptive-timeout-ms: 40\r\n\r\n"));

    let big_body: Vec<u8> = vec![b'x'; WIRE_504_STACK_CAP + 64];
    let big_engine: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(
        AdaptiveTimeoutConfig::default().with_timeout_body(big_body.clone()),
    )
    .unwrap();
    let (mut srv_big, mut cli_big): (Stream, TcpStream) = loopback_stream_pair().await;
    send_h1_504_wire(
        &mut srv_big,
        big_engine.inner.wire_504_prefix.as_ref(),
        120,
        big_engine.inner.timeout_body.as_ref(),
        false,
    )
    .await;
    drop(srv_big);
    let mut big_wire: Vec<u8> = Vec::new();
    let _: usize = cli_big.read_to_end(&mut big_wire).await.unwrap();
    assert!(big_wire.len() > WIRE_504_STACK_CAP);

    let mut stash_ctx: Context = Context::default();
    assert_eq!(take_pending_wire(&mut stash_ctx), None);
    let pending: PendingTimeoutWire = PendingTimeoutWire {
        budget_ms: 50,
        is_head: false,
    };
    stash_pending_wire(&mut stash_ctx, pending);
    stash_pending_wire(&mut stash_ctx, pending);
    assert_eq!(take_pending_wire(&mut stash_ctx), Some(pending));
    for i in 0..20 {
        stash_ctx.set_attribute(format!("p{i}"), i);
    }
    stash_pending_wire(&mut stash_ctx, pending);
    stash_pending_wire(&mut stash_ctx, pending);
    assert_eq!(take_pending_wire(&mut stash_ctx), Some(pending));

    let (mut uninit_stream, _): (Stream, TcpStream) = loopback_stream_pair().await;
    let mut uninit_ctx: Context = make_ctx(Method::Get, "/uninit", HttpVersion::Http1_1, &[]);
    assert!(!AdaptiveTimeoutPlugin::is_initialized());
    assert!(AdaptiveTimeoutPlugin::engine().is_none());
    assert_eq!(
        AdaptiveTimeoutPlugin::stats(),
        AdaptiveTimeoutStats::default()
    );
    AdaptiveTimeoutPlugin::reset_stats();
    assert_eq!(
        AdaptiveTimeoutRequestHook::try_handle_sync(&mut uninit_stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_hook_u: AdaptiveTimeoutRequestHook =
        AdaptiveTimeoutRequestHook::new(&mut uninit_stream, &mut uninit_ctx).await;
    assert_eq!(
        req_hook_u.handle(&mut uninit_stream, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        AdaptiveTimeoutResponseHook::try_handle_sync(&mut uninit_stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let resp_hook_u: AdaptiveTimeoutResponseHook =
        AdaptiveTimeoutResponseHook::new(&mut uninit_stream, &mut uninit_ctx).await;
    assert_eq!(
        resp_hook_u
            .handle(&mut uninit_stream, &mut uninit_ctx)
            .await,
        Status::Continue
    );

    let global_cfg: AdaptiveTimeoutConfig = AdaptiveTimeoutConfig::low_latency_api()
        .with_min_timeout_ms(10)
        .with_initial_timeout_ms(25)
        .with_max_timeout_ms(500)
        .with_emit_timeout_header(true)
        .with_emit_p99_header(true);
    let _: AdaptiveTimeoutEngine = AdaptiveTimeoutPlugin::init(global_cfg.clone()).unwrap();
    assert_eq!(
        AdaptiveTimeoutPlugin::init(global_cfg).unwrap_err(),
        AdaptiveTimeoutError::AlreadyInitialized
    );
    assert!(AdaptiveTimeoutPlugin::is_initialized());
    assert!(AdaptiveTimeoutPlugin::engine().is_some());

    let (mut h_stream, mut h_cli): (Stream, TcpStream) = loopback_stream_pair().await;
    let mut hook_ctx: Context = make_ctx(Method::Get, "/hook-ok", HttpVersion::Http1_1, &[]);
    assert_eq!(
        AdaptiveTimeoutRequestHook::try_handle_sync(&mut h_stream, &mut hook_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        AdaptiveTimeoutResponseHook::try_handle_sync(&mut h_stream, &mut hook_ctx),
        Some(Status::Continue)
    );

    let mut exp_ctx: Context = make_ctx(Method::Get, "/hook-exp", HttpVersion::Http1_1, &[]);
    let req_hook: AdaptiveTimeoutRequestHook =
        AdaptiveTimeoutRequestHook::new(&mut h_stream, &mut exp_ctx).await;
    assert_eq!(
        req_hook.handle(&mut h_stream, &mut exp_ctx).await,
        Status::Continue
    );
    sleep(Duration::from_millis(35)).await;
    assert_eq!(
        AdaptiveTimeoutResponseHook::try_handle_sync(&mut h_stream, &mut exp_ctx),
        None
    );
    let resp_hook: AdaptiveTimeoutResponseHook =
        AdaptiveTimeoutResponseHook::new(&mut h_stream, &mut exp_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut h_stream, &mut exp_ctx).await,
        Status::Reject
    );
    drop(h_stream);
    let mut got: Vec<u8> = Vec::new();
    let _: usize = h_cli.read_to_end(&mut got).await.unwrap();
    assert!(String::from_utf8(got).unwrap().starts_with("HTTP/1.1 504"));

    let (mut dir_stream, mut dir_cli): (Stream, TcpStream) = loopback_stream_pair().await;
    let mut dir_ctx: Context = make_ctx(Method::Get, "/hook-direct", HttpVersion::Http1_1, &[]);
    let _: Option<Status> =
        AdaptiveTimeoutRequestHook::try_handle_sync(&mut dir_stream, &mut dir_ctx);
    sleep(Duration::from_millis(35)).await;
    let resp_hook_d: AdaptiveTimeoutResponseHook =
        AdaptiveTimeoutResponseHook::new(&mut dir_stream, &mut dir_ctx).await;
    assert_eq!(
        resp_hook_d.handle(&mut dir_stream, &mut dir_ctx).await,
        Status::Reject
    );
    drop(dir_stream);
    let mut dir_got: Vec<u8> = Vec::new();
    let _: usize = dir_cli.read_to_end(&mut dir_got).await.unwrap();
    assert!(
        String::from_utf8(dir_got)
            .unwrap()
            .starts_with("HTTP/1.1 504")
    );

    let (mut dir_ok_stream, _): (Stream, TcpStream) = loopback_stream_pair().await;
    let mut dir_ok_ctx: Context =
        make_ctx(Method::Get, "/hook-direct-ok", HttpVersion::Http1_1, &[]);
    let _: Option<Status> =
        AdaptiveTimeoutRequestHook::try_handle_sync(&mut dir_ok_stream, &mut dir_ok_ctx);
    let resp_hook_ok: AdaptiveTimeoutResponseHook =
        AdaptiveTimeoutResponseHook::new(&mut dir_ok_stream, &mut dir_ok_ctx).await;
    assert_eq!(
        resp_hook_ok
            .handle(&mut dir_ok_stream, &mut dir_ok_ctx)
            .await,
        Status::Continue
    );

    assert!(AdaptiveTimeoutPlugin::stats().get_timeouts_enforced() >= 2);
    AdaptiveTimeoutPlugin::reset_stats();
    assert_eq!(
        AdaptiveTimeoutPlugin::stats(),
        AdaptiveTimeoutStats::default()
    );

    let probe_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port: u16 = probe_listener.local_addr().unwrap().port();
    drop(probe_listener);
    let mut server: Server = Server::default();
    let mut scfg: ServerConfig = ServerConfig::default();
    scfg.set_address(format!("127.0.0.1:{port}"));
    server.server_config(scfg);
    server.request_middleware::<AdaptiveTimeoutRequestHook>();
    server.response_middleware::<AdaptiveTimeoutResponseHook>();
    let control: ServerControlHook = server.run().await.unwrap();
    let mut tcp: TcpStream = TcpStream::connect(format!("127.0.0.1:{port}"))
        .await
        .unwrap();
    tcp.write_all(b"GET /live HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp_buf: Vec<u8> = Vec::new();
    let _: usize = tcp.read_to_end(&mut resp_buf).await.unwrap();
    control.shutdown().await;
    control.wait().await;
    assert!(AdaptiveTimeoutPlugin::stats().get_total_requests() >= 1);
    assert_eq!(parse_http_timeout_ms("1000 "), Some(1_000));
    let mut scan_hdrs: RequestHeaders = RequestHeaders::default();
    let sl_primary: String = "z".repeat(DEFAULT_CLIENT_TIMEOUT_HEADER.len());
    let sl_grpc: String = "z".repeat(GRPC_TIMEOUT_HEADER.len());
    scan_hdrs.insert(sl_primary, VecDeque::from(["100ms".to_owned()]));
    scan_hdrs.insert(sl_grpc, VecDeque::from(["100m".to_owned()]));
    scan_hdrs.insert(DEFAULT_CLIENT_TIMEOUT_HEADER.to_owned(), VecDeque::new());
    let (p_empty, g_empty): ScannedTimeoutHeaders<'_> =
        scan_client_timeout_headers(&scan_hdrs, DEFAULT_CLIENT_TIMEOUT_HEADER, true);
    assert!(p_empty.is_none() && g_empty.is_none());
    let (_, g_off): ScannedTimeoutHeaders<'_> =
        scan_client_timeout_headers(&scan_hdrs, DEFAULT_CLIENT_TIMEOUT_HEADER, false);
    assert!(g_off.is_none());
    let mut sl_ctx: Context = make_ctx(Method::Get, "/api/fast/x", HttpVersion::Http1_1, &[]);
    sl_ctx.set_attribute("s", 1u8);
    let sl_sum_key: String = "z".repeat(ADAPTIVE_TIMEOUT_ATTR_MAP_KEY.len());
    let sl_wire_key: String = "z".repeat(PENDING_TIMEOUT_WIRE_MAP_KEY.len());
    let sl_resp_key: String = "z".repeat(DEFAULT_ADAPTIVE_TIMEOUT_HEADER.len());
    sl_ctx
        .get_mut_attributes()
        .insert(sl_sum_key, Arc::new(1u8));
    sl_ctx
        .get_mut_attributes()
        .insert(sl_wire_key, Arc::new(1u8));
    assert!(read_summary_attr(&sl_ctx).is_none());
    let route_eng: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(
        AdaptiveTimeoutConfig::default()
            .with_honor_grpc_timeout(false)
            .with_min_samples(5)
            .with_emit_timeout_header(true)
            .with_emit_p99_header(false)
            .with_route_rule(AdaptiveRouteRule::new("/api/fast"))
            .with_route_rule(AdaptiveRouteRule::new("/api/fast/sub"))
            .with_excluded_paths(["/ok", "/healthz"])
            .with_excluded_prefixes(["/pub", "/public/long"]),
    )
    .unwrap();
    let _: AdaptiveTimeoutSummary = route_eng.evaluate_request(&mut sl_ctx);
    sl_ctx
        .get_mut_attributes()
        .insert(ADAPTIVE_TIMEOUT_ATTR_MAP_KEY.to_owned(), Arc::new(1u8));
    let r_sum: AdaptiveTimeoutSummary = route_eng.evaluate_request(&mut sl_ctx);
    assert_eq!(r_sum.get_rule_index(), Some(1));
    sl_ctx.get_mut_response().set_header(sl_resp_key, "1");
    let _: Option<AdaptiveTimeoutSummary> = route_eng.evaluate_response(&mut sl_ctx);
    stash_pending_wire(
        &mut sl_ctx,
        PendingTimeoutWire {
            budget_ms: 100,
            is_head: false,
        },
    );
    let _: Option<PendingTimeoutWire> = take_pending_wire(&mut sl_ctx);
    route_eng.record_latency_us("/api/fast/x", 10_000_000_000);
    route_eng.inner.route_rules[1].tracker.recompute_cached(1);
    assert!(!route_eng.is_path_excluded("/"));
    assert!(!route_eng.is_path_excluded("/aaaa"));
    assert!(!route_eng.is_path_excluded("/zzzzzzz"));
    assert!(!route_eng.is_path_excluded("/healthx"));
    assert!(!route_eng.is_path_excluded("/p_other"));
    assert!(!route_eng.is_path_excluded("/zzz"));
    assert_eq!(route_eng.match_route_rule("/zzz/item"), None);
    assert_eq!(route_eng.match_route_rule("/another/long/path"), None);
    assert_eq!(
        AdaptiveTimeoutPlugin::remaining_budget_ms(&Context::default()),
        None
    );
    let mut big_excl: Vec<String> = Vec::new();
    for i in 0..18usize {
        big_excl.push(format!("/ex-{i:02}"));
    }
    let only_exact_eng: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(
        AdaptiveTimeoutConfig::default()
            .with_emit_timeout_header(false)
            .with_emit_p99_header(true)
            .with_excluded_paths(big_excl),
    )
    .unwrap();
    assert!(!only_exact_eng.is_path_excluded("/ex-99"));
    let mut p99_only_ctx: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1, &[]);
    let _: AdaptiveTimeoutSummary = only_exact_eng.evaluate_request(&mut p99_only_ctx);
    let _: Option<AdaptiveTimeoutSummary> = only_exact_eng.evaluate_response(&mut p99_only_ctx);
    let no_hdr_eng: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(
        AdaptiveTimeoutConfig::default()
            .with_emit_timeout_header(false)
            .with_emit_p99_header(false),
    )
    .unwrap();
    let mut no_hdr_ctx: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1, &[]);
    let _: AdaptiveTimeoutSummary = no_hdr_eng.evaluate_request(&mut no_hdr_ctx);
    let _: Option<AdaptiveTimeoutSummary> = no_hdr_eng.evaluate_response(&mut no_hdr_ctx);

    assert_eq!(route_mix_byte(b"/a", 2), b'a');
    assert_eq!(parse_4digits_swar(b"12a4"), None);
    assert_eq!(parse_http_timeout_ms(""), None);
    assert_eq!(parse_http_timeout_ms("0000ms"), None);
    assert_eq!(parse_http_timeout_ms("12a4ms"), None);
    assert_eq!(parse_http_timeout_ms("1234mx"), None);
    assert_eq!(
        parse_http_timeout_ms("1234567890123456789"),
        Some(1_234_567_890_123_456_789)
    );
    assert_eq!(parse_http_timeout_ms("50mx"), None);
    assert_eq!(parse_http_timeout_ms(" 0ms "), None);
    assert_eq!(parse_http_timeout_ms("0"), None);
    assert_eq!(parse_http_timeout_ms("1000"), Some(1_000));
    assert_eq!(parse_grpc_timeout_ms("0000m"), None);
    assert_eq!(parse_grpc_timeout_ms("12a4m"), None);
    assert_eq!(parse_grpc_timeout_ms("500x"), None);
    assert_eq!(parse_grpc_timeout_ms("12a45m"), None);
    assert_eq!(
        parse_grpc_timeout_ms("12345678901234567890m"),
        Some(12_345_678_901_234_567_890)
    );
    assert_eq!(parse_grpc_timeout_ms("99999999999999999999m"), None);
    assert_eq!(parse_grpc_timeout_ms(" x "), None);
    assert_eq!(parse_grpc_timeout_ms(" 0m "), None);
    assert_eq!(parse_grpc_timeout_ms(" 1H "), Some(3_600_000));
    assert_eq!(parse_grpc_timeout_ms(" 1M "), Some(60_000));
    assert_eq!(parse_grpc_timeout_ms(" 1S "), Some(1_000));
    assert_eq!(parse_grpc_timeout_ms(" 5m "), Some(5));
    assert_eq!(parse_grpc_timeout_ms(" 500u "), Some(1));
    assert_eq!(parse_grpc_timeout_ms(" 500n "), Some(1));
    assert_eq!(parse_grpc_timeout_ms(" 5x "), None);
    assert_eq!(parse_grpc_timeout_ms(" 1a "), None);

    let mut resp_single_big: Response = Response::default();
    for i in 0..20usize {
        resp_single_big.set_header(format!("x-s-{i}"), "1");
    }
    set_response_header_reused(&mut resp_single_big, "x-k1", "10");
    set_response_header_reused(&mut resp_single_big, "x-k1", "20");

    let mut resp_pair: Response = Response::default();
    resp_pair.set_header("x-other-header", "0");
    set_response_headers_pair_reused(&mut resp_pair, "x-t1", "10", "x-p2", "20");
    set_response_headers_pair_reused(&mut resp_pair, "x-t1", "10", "x-p2", "20");
    set_response_headers_pair_reused(&mut resp_pair, "x-p2", "20", "x-t1", "10");
    set_response_headers_pair_reused(&mut resp_pair, "x-t1", "11", "x-p2", "21");
    resp_pair.get_mut_headers().insert(
        "x-t1".to_owned(),
        VecDeque::from(["a".to_owned(), "b".to_owned()]),
    );
    resp_pair.get_mut_headers().insert(
        "x-p2".to_owned(),
        VecDeque::from(["c".to_owned(), "d".to_owned()]),
    );
    set_response_headers_pair_reused(&mut resp_pair, "x-t1", "12", "x-p2", "22");
    let mut resp_pair_partial: Response = Response::default();
    resp_pair_partial.set_header("x-z1", "0");
    resp_pair_partial.set_header("x-t1", "10");
    set_response_headers_pair_reused(&mut resp_pair_partial, "x-t1", "10", "x-p2", "20");
    let mut resp_pair_p2_only: Response = Response::default();
    resp_pair_p2_only.set_header("x-p2", "20");
    set_response_headers_pair_reused(&mut resp_pair_p2_only, "x-t1", "10", "x-p2", "20");
    let mut resp_pair_big: Response = Response::default();
    for i in 0..20usize {
        resp_pair_big.set_header(format!("x-b-{i}"), "1");
    }
    set_response_headers_pair_reused(&mut resp_pair_big, "x-t1", "10", "x-p2", "20");

    let mut big_attr_ctx: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1, &[]);
    for i in 0..20usize {
        big_attr_ctx.set_attribute(format!("at-{i}"), i);
    }
    let s_big: AdaptiveTimeoutSummary = no_hdr_eng.evaluate_request(&mut big_attr_ctx);
    store_summary_attr_reuse(&mut big_attr_ctx, s_big);
    let held_s_big: ArcAnySendSync = Arc::clone(
        big_attr_ctx
            .get_attributes()
            .get(ADAPTIVE_TIMEOUT_ATTR_MAP_KEY)
            .unwrap(),
    );
    store_summary_attr_reuse(&mut big_attr_ctx, s_big);
    drop(held_s_big);
    big_attr_ctx
        .get_mut_attributes()
        .insert(ADAPTIVE_TIMEOUT_ATTR_MAP_KEY.to_owned(), Arc::new(1u8));
    store_summary_attr_reuse(&mut big_attr_ctx, s_big);

    let full_route_eng: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(
        AdaptiveTimeoutConfig::default()
            .with_min_samples(2)
            .with_min_timeout_ms(10)
            .with_max_timeout_ms(10_000)
            .with_route_rule(
                AdaptiveRouteRule::new("/a")
                    .with_min_samples(2)
                    .with_min_timeout_ms(10)
                    .with_max_timeout_ms(10_000),
            )
            .with_route_rule(AdaptiveRouteRule::new("/")),
    )
    .unwrap();
    let mut ctx_r_clamp: Context = make_ctx(
        Method::Get,
        "/a/1",
        HttpVersion::Http1_1,
        &[(DEFAULT_CLIENT_TIMEOUT_HEADER, "100ms")],
    );
    assert_eq!(
        full_route_eng
            .evaluate_request(&mut ctx_r_clamp)
            .get_action(),
        AdaptiveTimeoutAction::ClientClamped
    );
    full_route_eng.record_latency_us("/a/1", 1u64 << 56);
    full_route_eng.record_latency_us("/a/1", 1u64 << 56);
    let mut ctx_r_adap: Context = make_ctx(Method::Get, "/a/1", HttpVersion::Http1_1, &[]);
    assert_eq!(
        full_route_eng
            .evaluate_request(&mut ctx_r_adap)
            .get_action(),
        AdaptiveTimeoutAction::Adaptive
    );

    let non_root_route_eng: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(
        AdaptiveTimeoutConfig::default()
            .with_min_samples(2)
            .with_min_timeout_ms(10)
            .with_max_timeout_ms(10_000)
            .with_route_rule(AdaptiveRouteRule::new("/a")),
    )
    .unwrap();
    let mut ctx_g_clamp: Context = make_ctx(
        Method::Get,
        "/other",
        HttpVersion::Http1_1,
        &[(DEFAULT_CLIENT_TIMEOUT_HEADER, "100ms")],
    );
    assert_eq!(
        non_root_route_eng
            .evaluate_request(&mut ctx_g_clamp)
            .get_action(),
        AdaptiveTimeoutAction::ClientClamped
    );
    non_root_route_eng.record_latency_us("/other", 50_000);
    non_root_route_eng.record_latency_us("/other", 50_000);
    let mut ctx_g_adap: Context = make_ctx(Method::Get, "/other", HttpVersion::Http1_1, &[]);
    assert_eq!(
        non_root_route_eng
            .evaluate_request(&mut ctx_g_adap)
            .get_action(),
        AdaptiveTimeoutAction::Adaptive
    );
    let mut ctx_r_hit: Context = make_ctx(Method::Get, "/a/item", HttpVersion::Http1_1, &[]);
    assert_eq!(
        non_root_route_eng
            .evaluate_request(&mut ctx_r_hit)
            .get_rule_index(),
        Some(0)
    );
    assert_eq!(non_root_route_eng.match_route_rule("/ab"), None);
}
