use super::*;

async fn make_loopback_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    (Stream::new(server, RequestConfig::default(), false), client)
}

fn set_req_header(ctx: &mut Context, key: &str, val: &str) {
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), VecDeque::from([val.to_owned()]));
}

fn make_ctx(path: &str) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Get)
        .set_path(path.to_owned());
    ctx
}

#[test]
fn test_simd_scanners_tokens_descriptions_and_paths() {
    assert!(!has_invalid_header_bytes_simd(b""));
    assert!(!has_invalid_header_bytes_simd(b"short-ok"));
    assert!(has_invalid_header_bytes_simd(b"bad\nshort"));
    assert!(has_invalid_header_bytes_simd(b"bad\x7fshort"));
    assert!(has_invalid_header_bytes_simd(b"bad\x80short"));
    assert!(!has_invalid_header_bytes_simd(
        b"0123456789abcdef0123456789abcdef-valid-tail"
    ));
    assert!(has_invalid_header_bytes_simd(
        b"0123456789abcdef\r123456789abcdef-invalid-mid"
    ));
    assert!(has_invalid_header_bytes_simd(
        b"0123456789abcdef0123456789abcdef-tail\x7f"
    ));
    assert!(has_invalid_header_bytes_simd(
        b"0123456789abcdef0123456789abcdef-tail\x01"
    ));

    assert!(!has_quote_or_backslash_simd(b""));
    assert!(!has_quote_or_backslash_simd(b"plain-short"));
    assert!(has_quote_or_backslash_simd(b"has\"quote"));
    assert!(has_quote_or_backslash_simd(b"has\\slash"));
    assert!(!has_quote_or_backslash_simd(
        b"0123456789abcdef0123456789abcdef-clean-long"
    ));
    assert!(has_quote_or_backslash_simd(
        b"0123456789abcdef\"123456789abcdef-mid-quote"
    ));
    assert!(has_quote_or_backslash_simd(
        b"0123456789abcdef0123456789abcdef-tail\\"
    ));

    assert!(ServerTimingPlugin::is_valid_metric_name("db"));
    assert!(ServerTimingPlugin::is_valid_metric_name("cache_l1-v2.0"));
    assert!(!ServerTimingPlugin::is_valid_metric_name(""));
    assert!(!ServerTimingPlugin::is_valid_metric_name("bad name"));
    assert!(!ServerTimingPlugin::is_valid_metric_name("bad\r\n"));
    assert!(!ServerTimingPlugin::is_valid_metric_name(
        "metric_long_name_bad\r\n"
    ));
    assert!(!ServerTimingPlugin::is_valid_metric_name(
        "metric_long_name_with space"
    ));
    let oversized_name: String = "a".repeat(MAX_METRIC_NAME_LEN + 1);
    assert!(!ServerTimingPlugin::is_valid_metric_name(&oversized_name));

    assert_eq!(scan_description_simd("CacheHit"), DescScanKind::PureToken);
    assert_eq!(
        scan_description_simd("Primary Postgres Query"),
        DescScanKind::NeedsQuoting
    );
    assert_eq!(scan_description_simd(""), DescScanKind::NeedsQuoting);
    assert_eq!(
        scan_description_simd("Quote \"and\" \\ slash"),
        DescScanKind::NeedsEscaping
    );
    assert_eq!(scan_description_simd("bad\nctrl"), DescScanKind::Invalid);
    let oversized_desc: String = "d".repeat(MAX_METRIC_DESC_LEN + 1);
    assert_eq!(
        scan_description_simd(&oversized_desc),
        DescScanKind::Invalid
    );

    assert_eq!(
        format_desc_suffix("CacheHit", DescScanKind::PureToken),
        ";desc=CacheHit"
    );
    assert_eq!(
        format_desc_suffix("SQL Query", DescScanKind::NeedsQuoting),
        ";desc=\"SQL Query\""
    );
    assert_eq!(
        format_desc_suffix("a\"b\\c", DescScanKind::NeedsEscaping),
        ";desc=\"a\\\"b\\\\c\""
    );
    assert_eq!(
        format_desc_suffix("raw", DescScanKind::Invalid),
        ";desc=\"raw\""
    );

    assert_eq!(normalize_path("/").unwrap().as_ref(), "/");
    assert_eq!(normalize_path("///").unwrap().as_ref(), "/");
    assert_eq!(normalize_path("/api/v1/").unwrap().as_ref(), "/api/v1");
    assert!(normalize_path("").is_err());
    assert!(normalize_path("relative").is_err());
    assert!(normalize_path("/bad\npath").is_err());

    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/api", "/api"));
    assert!(path_matches_prefix("/api/v1", "/api"));
    assert!(!path_matches_prefix("/apiv2", "/api"));
    assert!(!path_matches_prefix("/a", "/api"));
}

#[test]
fn test_config_presets_errors_and_fixed_point_formatting() {
    let errors: [ServerTimingError; 9] = [
        ServerTimingError::InvalidMetricName("bad name".to_owned()),
        ServerTimingError::InvalidDescription,
        ServerTimingError::InvalidTimingAllowOrigin,
        ServerTimingError::InvalidOptInHeader("bad hdr".to_owned()),
        ServerTimingError::InvalidOptInValue,
        ServerTimingError::InvalidPath("no-slash".to_owned()),
        ServerTimingError::InvalidMaxMetrics(99),
        ServerTimingError::InvalidPrecisionDigits(5),
        ServerTimingError::AlreadyInitialized,
    ];
    for err in &errors {
        assert!(!format!("{err}").is_empty());
    }

    assert_eq!(
        ServerTimingEngine::compile(
            ServerTimingConfig::default().with_total_metric_name("bad name")
        )
        .err(),
        Some(ServerTimingError::InvalidMetricName("bad name".to_owned()))
    );
    assert_eq!(
        ServerTimingEngine::compile(
            ServerTimingConfig::default().with_total_description("bad\x07")
        )
        .err(),
        Some(ServerTimingError::InvalidDescription)
    );
    assert_eq!(
        ServerTimingEngine::compile(ServerTimingConfig::default().with_precision_digits(4)).err(),
        Some(ServerTimingError::InvalidPrecisionDigits(4))
    );
    assert_eq!(
        ServerTimingEngine::compile(ServerTimingConfig::default().with_max_metrics(65)).err(),
        Some(ServerTimingError::InvalidMaxMetrics(65))
    );
    assert_eq!(
        ServerTimingEngine::compile(ServerTimingConfig::default().with_timing_allow_origin("   "))
            .err(),
        Some(ServerTimingError::InvalidTimingAllowOrigin)
    );
    let long_tao: String = "x".repeat(MAX_TAO_LEN + 1);
    assert_eq!(
        ServerTimingEngine::compile(
            ServerTimingConfig::default().with_timing_allow_origin(long_tao)
        )
        .err(),
        Some(ServerTimingError::InvalidTimingAllowOrigin)
    );
    assert_eq!(
        ServerTimingEngine::compile(
            ServerTimingConfig::default().with_timing_allow_origin("bad\r\norigin")
        )
        .err(),
        Some(ServerTimingError::InvalidTimingAllowOrigin)
    );
    assert_eq!(
        ServerTimingEngine::compile(
            ServerTimingConfig::default().with_opt_in_header("bad header", Option::<&str>::None)
        )
        .err(),
        Some(ServerTimingError::InvalidOptInHeader(
            "bad header".to_owned()
        ))
    );
    assert_eq!(
        ServerTimingEngine::compile(
            ServerTimingConfig::default().with_opt_in_header("x-debug", Some("   "))
        )
        .err(),
        Some(ServerTimingError::InvalidOptInValue)
    );
    assert_eq!(
        ServerTimingEngine::compile(
            ServerTimingConfig::default().with_opt_in_header("x-debug", Some("bad\nval"))
        )
        .err(),
        Some(ServerTimingError::InvalidOptInValue)
    );
    assert_eq!(
        ServerTimingEngine::compile(ServerTimingConfig::default().with_included_prefix("bad"))
            .err(),
        Some(ServerTimingError::InvalidPath("bad".to_owned()))
    );
    assert_eq!(
        ServerTimingEngine::compile(ServerTimingConfig::default().with_excluded_path("bad")).err(),
        Some(ServerTimingError::InvalidPath("bad".to_owned()))
    );
    assert_eq!(
        ServerTimingEngine::compile(ServerTimingConfig::default().with_excluded_prefix("bad"))
            .err(),
        Some(ServerTimingError::InvalidPath("bad".to_owned()))
    );

    let p0: ServerTimingEngine = ServerTimingEngine::compile(
        ServerTimingConfig::default()
            .with_precision_digits(0)
            .with_total_metric_name("app"),
    )
    .unwrap();
    assert_eq!(p0.format_header(12_345, &[]), "app;dur=12");

    let p2: ServerTimingEngine = ServerTimingEngine::compile(ServerTimingConfig::from_preset(
        ServerTimingPreset::DetailedWithOrigin,
    ))
    .unwrap();
    let sample_metrics: Vec<ServerTimingMetric> = vec![
        ServerTimingMetric {
            name: "cache".to_owned(),
            duration_micros: None,
            description: Some("Hit".to_owned()),
        },
        ServerTimingMetric {
            name: "db".to_owned(),
            duration_micros: Some(125_450),
            description: Some("SQL \"primary\" \\ read".to_owned()),
        },
        ServerTimingMetric {
            name: "render".to_owned(),
            duration_micros: Some(5_000),
            description: Some("Template Render".to_owned()),
        },
        ServerTimingMetric {
            name: "tiny".to_owned(),
            duration_micros: Some(5),
            description: None,
        },
        ServerTimingMetric {
            name: "sub".to_owned(),
            duration_micros: Some(10_500),
            description: None,
        },
    ];
    let formatted: String = p2.format_header(250_070, &sample_metrics);
    assert_eq!(
        formatted,
        "cache;desc=Hit, db;dur=125.45;desc=\"SQL \\\"primary\\\" \\\\ read\", render;dur=5;desc=\"Template Render\", tiny;dur=0, sub;dur=10.5, total;dur=250.07;desc=\"Total Request\""
    );

    let p3: ServerTimingEngine = ServerTimingEngine::compile(
        ServerTimingConfig::default()
            .with_precision_digits(3)
            .with_include_total(false),
    )
    .unwrap();
    let m3: Vec<ServerTimingMetric> = vec![ServerTimingMetric {
        name: "io".to_owned(),
        duration_micros: Some(1_005),
        description: None,
    }];
    assert_eq!(p3.format_header(999_999, &m3), "io;dur=1.005");
}

#[test]
fn test_engine_lifecycle_keepalive_reuse_header_modes_and_filters() {
    let tao_origin: String = format!("https:{0}{0}app.example.com", '/');
    let engine: ServerTimingEngine = ServerTimingEngine::compile(
        ServerTimingConfig::from_preset(ServerTimingPreset::DetailedWithOrigin)
            .with_timing_allow_origin(tao_origin.clone())
            .with_max_metrics(2)
            .with_included_prefix("/api")
            .with_excluded_path("/api/health")
            .with_excluded_prefix("/api/internal"),
    )
    .unwrap();

    let mut ctx: Context = make_ctx("/api/orders");
    assert!(ServerTimingPlugin::state(&ctx).is_none());
    assert!(!ServerTimingPlugin::record_marker(&mut ctx, "miss", None));
    engine.apply_response(&mut ctx);
    assert!(!ctx.get_response().has_header(HEADER_SERVER_TIMING));

    engine.apply_request(&mut ctx);
    assert!(ServerTimingPlugin::state(&ctx).is_some());
    assert!(ServerTimingPlugin::state(&ctx).unwrap().get_allowed());
    assert!(ServerTimingPlugin::record_metric(
        &mut ctx,
        "db",
        Duration::from_micros(4_250),
        Some("Postgres")
    ));
    assert!(ServerTimingPlugin::record_elapsed(
        &mut ctx,
        "auth",
        Instant::now(),
        Some("JWT Verify")
    ));
    assert!(!ServerTimingPlugin::record_duration_micros(
        &mut ctx, "overflow", 100, None
    ));
    assert!(!ServerTimingPlugin::record_metric(
        &mut ctx,
        "bad name",
        Duration::from_micros(10),
        None
    ));
    assert!(!ServerTimingPlugin::record_metric(
        &mut ctx,
        "ok",
        Duration::from_micros(10),
        Some("bad\ndesc")
    ));

    engine.apply_response(&mut ctx);
    let st_hdr: String = ctx
        .get_response()
        .try_get_header_back(HEADER_SERVER_TIMING)
        .unwrap();
    assert!(st_hdr.contains("db;dur=4.25;desc=Postgres"));
    assert!(st_hdr.contains("auth;dur="));
    assert!(st_hdr.contains("total;dur="));
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(HEADER_TIMING_ALLOW_ORIGIN)
            .as_deref(),
        Some(tao_origin.as_str())
    );

    ctx.get_mut_response().get_mut_headers().clear();
    ctx.get_mut_response()
        .set_header(HEADER_SERVER_TIMING, "upstream;dur=1.5");
    engine.apply_request(&mut ctx);
    assert!(ServerTimingPlugin::record_marker(
        &mut ctx,
        "cache",
        Some("L1 Hit")
    ));
    engine.apply_response(&mut ctx);
    let merged: String = ctx
        .get_response()
        .try_get_header_back(HEADER_SERVER_TIMING)
        .unwrap();
    assert!(merged.starts_with("upstream;dur=1.5, cache;desc=\"L1 Hit\", total;dur="));

    ctx.get_mut_response().get_mut_headers().clear();
    ctx.get_mut_response()
        .set_header(HEADER_SERVER_TIMING, "   \t  ");
    ctx.get_mut_response()
        .set_header(HEADER_TIMING_ALLOW_ORIGIN, "https:existing");
    engine.apply_request(&mut ctx);
    engine.apply_response(&mut ctx);
    let trimmed_replace: String = ctx
        .get_response()
        .try_get_header_back(HEADER_SERVER_TIMING)
        .unwrap();
    assert!(trimmed_replace.starts_with("total;dur="));
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(HEADER_TIMING_ALLOW_ORIGIN)
            .as_deref(),
        Some("https:existing")
    );

    let mut excl_exact: Context = make_ctx("/api/health");
    engine.apply_request(&mut excl_exact);
    assert!(!ServerTimingPlugin::record_marker(
        &mut excl_exact,
        "m",
        None
    ));
    engine.apply_response(&mut excl_exact);
    assert!(!excl_exact.get_response().has_header(HEADER_SERVER_TIMING));
    assert!(
        !excl_exact
            .get_response()
            .has_header(HEADER_TIMING_ALLOW_ORIGIN)
    );

    let mut excl_prefix: Context = make_ctx("/api/internal/stats");
    engine.apply_request(&mut excl_prefix);
    engine.apply_response(&mut excl_prefix);
    assert!(!excl_prefix.get_response().has_header(HEADER_SERVER_TIMING));

    let mut outside_inc: Context = make_ctx("/public/home");
    engine.apply_request(&mut outside_inc);
    engine.apply_response(&mut outside_inc);
    assert!(!outside_inc.get_response().has_header(HEADER_SERVER_TIMING));

    let snap: ServerTimingMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_total_requests(), 6);
    assert_eq!(snap.get_allowed_requests(), 3);
    assert_eq!(snap.get_skipped_path(), 3);
    assert_eq!(snap.get_headers_emitted(), 3);
    assert_eq!(snap.get_tao_headers_emitted(), 2);
    assert_eq!(snap.get_custom_metrics_emitted(), 3);
    assert_eq!(snap.get_custom_metrics_dropped(), 3);

    engine.reset_metrics();
    assert_eq!(engine.metrics(), ServerTimingMetricsSnapshot::default());
}

#[test]
fn test_opt_in_replace_mode_large_maps_shared_arc_overflow_and_disabled() {
    let internal: ServerTimingEngine = ServerTimingEngine::compile(
        ServerTimingConfig::from_preset(ServerTimingPreset::InternalOnly)
            .with_header_mode(ServerTimingHeaderMode::Replace)
            .with_timing_allow_origin(TIMING_ALLOW_ORIGIN_WILDCARD)
            .with_only_when_allowed(false)
            .with_skip_tao_if_present(false),
    )
    .unwrap();

    let mut denied_ctx: Context = make_ctx("/orders");
    internal.apply_request(&mut denied_ctx);
    internal.apply_response(&mut denied_ctx);
    assert!(!denied_ctx.get_response().has_header(HEADER_SERVER_TIMING));
    assert_eq!(
        denied_ctx
            .get_response()
            .try_get_header_back(HEADER_TIMING_ALLOW_ORIGIN)
            .as_deref(),
        Some("*")
    );

    let mut wrong_val: Context = make_ctx("/orders");
    set_req_header(&mut wrong_val, DEFAULT_OPT_IN_HEADER, "0");
    internal.apply_request(&mut wrong_val);
    internal.apply_response(&mut wrong_val);
    assert!(!wrong_val.get_response().has_header(HEADER_SERVER_TIMING));

    let mut ok_ctx: Context = make_ctx("/orders");
    for i in 0..10usize {
        set_req_header(&mut ok_ctx, &format!("x-extra-{i}"), "v");
    }
    set_req_header(&mut ok_ctx, DEFAULT_OPT_IN_HEADER, " 1 ");
    for i in 0..10usize {
        ok_ctx.set_attribute(format!("attr-{i}"), i);
    }
    internal.apply_request(&mut ok_ctx);
    assert!(ServerTimingPlugin::state(&ok_ctx).is_some());

    let shared_arc: ArcAnySendSync = Arc::clone(
        ok_ctx
            .get_attributes()
            .get(ATTR_SERVER_TIMING_STATE_MAP_KEY)
            .unwrap(),
    );
    assert!(ServerTimingPlugin::record_duration_micros(
        &mut ok_ctx,
        "shared",
        500,
        None
    ));
    internal.apply_request(&mut ok_ctx);
    drop(shared_arc);

    let bad_slot_ctx_arc: ArcAnySendSync = Arc::new(42u32);
    let mut bad_slot_ctx: Context = make_ctx("/bad");
    let _: Option<ArcAnySendSync> = bad_slot_ctx.get_mut_attributes().insert(
        ATTR_SERVER_TIMING_STATE_MAP_KEY.to_owned(),
        bad_slot_ctx_arc,
    );
    assert!(!ServerTimingPlugin::record_marker(
        &mut bad_slot_ctx,
        "x",
        None
    ));

    ok_ctx
        .get_mut_response()
        .set_header(HEADER_SERVER_TIMING, "old;dur=9");
    internal.apply_response(&mut ok_ctx);
    let replaced: String = ok_ctx
        .get_response()
        .try_get_header_back(HEADER_SERVER_TIMING)
        .unwrap();
    assert!(!replaced.contains("old;dur=9"));
    assert!(replaced.starts_with("total;dur="));
    assert_eq!(internal.metrics().get_skipped_opt_in(), 2);

    let any_val_engine: ServerTimingEngine = ServerTimingEngine::compile(
        ServerTimingConfig::default()
            .with_opt_in_header("x-trace-timing", Option::<&str>::None)
            .with_include_total(false)
            .with_timing_allow_origin(TIMING_ALLOW_ORIGIN_WILDCARD),
    )
    .unwrap();
    let mut any_ctx: Context = make_ctx("/v1");
    set_req_header(&mut any_ctx, "x-trace-timing", "enabled");
    any_val_engine.apply_request(&mut any_ctx);
    any_val_engine.apply_response(&mut any_ctx);
    assert!(!any_ctx.get_response().has_header(HEADER_SERVER_TIMING));
    assert_eq!(
        any_ctx
            .get_response()
            .try_get_header_back(HEADER_TIMING_ALLOW_ORIGIN)
            .as_deref(),
        Some("*")
    );
    any_ctx
        .get_mut_response()
        .set_header(HEADER_TIMING_ALLOW_ORIGIN, "keep");
    any_val_engine.apply_response(&mut any_ctx);
    assert_eq!(
        any_ctx
            .get_response()
            .try_get_header_back(HEADER_TIMING_ALLOW_ORIGIN)
            .as_deref(),
        Some("keep")
    );

    let mut many_excl_cfg: ServerTimingConfig =
        ServerTimingConfig::default().with_max_metrics(MAX_ALLOWED_METRICS);
    for i in 0..12usize {
        many_excl_cfg = many_excl_cfg.with_excluded_path(format!("/skip/{i}"));
    }
    let many_excl_engine: ServerTimingEngine = ServerTimingEngine::compile(many_excl_cfg).unwrap();
    let mut skip_set_ctx: Context = make_ctx("/skip/5");
    many_excl_engine.apply_request(&mut skip_set_ctx);
    assert!(
        !ServerTimingPlugin::state(&skip_set_ctx)
            .unwrap()
            .get_allowed()
    );

    let mut heap_ctx: Context = make_ctx("/large");
    for i in 0..10usize {
        heap_ctx
            .get_mut_response()
            .set_header(format!("x-r-{i}"), "1");
    }
    many_excl_engine.apply_request(&mut heap_ctx);
    for i in 0..12usize {
        let name: String = format!("stage_{i}");
        let desc: String = format!("Very Long Stage Description Number {i} With Details");
        assert!(ServerTimingPlugin::record_duration_micros(
            &mut heap_ctx,
            &name,
            1_234,
            Some(&desc)
        ));
    }
    many_excl_engine.apply_response(&mut heap_ctx);
    let big_st: String = heap_ctx
        .get_response()
        .try_get_header_back(HEADER_SERVER_TIMING)
        .unwrap();
    assert!(big_st.len() > STACK_HEADER_CAP);
    assert!(big_st.contains("stage_11;dur=1.23"));

    let mut large_resp_append: Context = make_ctx("/large-append");
    for i in 0..10usize {
        large_resp_append
            .get_mut_response()
            .set_header(format!("x-r-{i}"), "1");
    }
    large_resp_append
        .get_mut_response()
        .set_header(HEADER_SERVER_TIMING, "pre;dur=1");
    many_excl_engine.apply_request(&mut large_resp_append);
    many_excl_engine.apply_response(&mut large_resp_append);
    let appended_large: String = large_resp_append
        .get_response()
        .try_get_header_back(HEADER_SERVER_TIMING)
        .unwrap();
    assert!(appended_large.starts_with("pre;dur=1, total;dur="));

    let disabled: ServerTimingEngine = ServerTimingEngine::compile(
        ServerTimingConfig::from_preset(ServerTimingPreset::Disabled).with_enabled(false),
    )
    .unwrap();
    let mut dis_ctx: Context = make_ctx("/any");
    disabled.apply_request(&mut dis_ctx);
    disabled.apply_response(&mut dis_ctx);
    assert!(ServerTimingPlugin::state(&dis_ctx).is_none());
    assert!(!dis_ctx.get_response().has_header(HEADER_SERVER_TIMING));
    assert_eq!(disabled.metrics().get_skipped_path(), 1);

    let mut small_non_match: Context = make_ctx("/non-match");
    set_req_header(&mut small_non_match, "host", "example.com");
    assert!(
        request_header_back(small_non_match.get_request().get_headers(), "x-missing").is_none()
    );
    small_non_match
        .get_mut_response()
        .set_header("x-other", "1");
    assert!(!response_has_header(
        small_non_match.get_response().get_headers(),
        HEADER_TIMING_ALLOW_ORIGIN
    ));
    for i in 0..10usize {
        small_non_match
            .get_mut_response()
            .set_header(format!("x-k-{i}"), "1");
    }
    assert!(!response_has_header(
        small_non_match.get_response().get_headers(),
        HEADER_TIMING_ALLOW_ORIGIN
    ));
    small_non_match.set_attribute("other", 1u8);
    assert!(find_timing_state_ref(&small_non_match).is_none());
    assert!(!record_metric_on_ctx(&mut small_non_match, "m", None, None));
}

#[tokio::test]
async fn test_global_plugin_singleton_and_hooks_sync_and_async() {
    let (mut stream, _client): (Stream, TcpStream) = make_loopback_stream().await;
    let mut uninit_ctx: Context = make_ctx("/pre-init");
    assert!(ServerTimingPlugin::get().is_none());
    assert!(ServerTimingPlugin::metrics().is_none());
    assert_eq!(
        ServerTimingRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ServerTimingResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_hook: ServerTimingRequestHook =
        ServerTimingRequestHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    let resp_hook: ServerTimingResponseHook =
        ServerTimingResponseHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );

    let installed: &'static ServerTimingEngine = ServerTimingPlugin::init(
        ServerTimingConfig::from_preset(ServerTimingPreset::DetailedWithOrigin),
    )
    .unwrap();
    assert_eq!(
        ServerTimingPlugin::init(ServerTimingConfig::default()).err(),
        Some(ServerTimingError::AlreadyInitialized)
    );
    assert!(ServerTimingPlugin::get().is_some());

    let mut ctx: Context = make_ctx("/v1/users");
    assert_eq!(
        ServerTimingRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert!(ServerTimingPlugin::record_duration_micros(
        &mut ctx,
        "db",
        2_500,
        Some("Select Users")
    ));
    assert_eq!(
        ServerTimingResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let header: String = ctx
        .get_response()
        .try_get_header_back(HEADER_SERVER_TIMING)
        .unwrap();
    assert!(header.contains("db;dur=2.5;desc=\"Select Users\""));
    assert!(header.contains("total;dur="));
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(HEADER_TIMING_ALLOW_ORIGIN)
            .as_deref(),
        Some("*")
    );

    ctx.get_mut_response().get_mut_headers().clear();
    let req_hook2: ServerTimingRequestHook =
        ServerTimingRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_hook2.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let resp_hook2: ServerTimingResponseHook =
        ServerTimingResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook2.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    assert!(ctx.get_response().has_header(HEADER_SERVER_TIMING));
    assert!(ServerTimingPlugin::metrics().unwrap().get_headers_emitted() >= 2);
    assert!(installed.metrics().get_total_requests() >= 2);
}

#[test]
fn test_large_maps_tao_edge_cases_and_invalid_init() {
    assert!(
        ServerTimingPlugin::init(ServerTimingConfig::default().with_precision_digits(9)).is_err()
    );

    let excl_prefix_only: ServerTimingEngine = ServerTimingEngine::compile(
        ServerTimingConfig::default()
            .with_excluded_prefix("/admin")
            .with_include_total(false),
    )
    .unwrap();
    let mut admin_ctx: Context = make_ctx("/admin/panel");
    excl_prefix_only.apply_request(&mut admin_ctx);
    excl_prefix_only.apply_response(&mut admin_ctx);
    assert!(!admin_ctx.get_response().has_header(HEADER_SERVER_TIMING));

    let mut no_total_ctx: Context = make_ctx("/v1/ping");
    excl_prefix_only.apply_request(&mut no_total_ctx);
    excl_prefix_only.apply_response(&mut no_total_ctx);
    assert!(!no_total_ctx.get_response().has_header(HEADER_SERVER_TIMING));

    let mut large_ctx: Context = make_ctx("/v1/large");
    for i in 0..20usize {
        set_req_header(&mut large_ctx, &format!("x-req-{i}"), "v");
        large_ctx.set_attribute(format!("attr-{i}"), i);
        large_ctx
            .get_mut_response()
            .set_header(format!("x-resp-{i}"), "v");
    }
    assert!(request_header_back(large_ctx.get_request().get_headers(), "x-missing").is_none());
    set_req_header(&mut large_ctx, DEFAULT_OPT_IN_HEADER, "1");
    assert_eq!(
        request_header_back(large_ctx.get_request().get_headers(), DEFAULT_OPT_IN_HEADER),
        Some("1")
    );
    assert!(!response_has_header(
        large_ctx.get_response().get_headers(),
        HEADER_TIMING_ALLOW_ORIGIN
    ));
    large_ctx
        .get_mut_response()
        .set_header(HEADER_TIMING_ALLOW_ORIGIN, "*");
    assert!(response_has_header(
        large_ctx.get_response().get_headers(),
        HEADER_TIMING_ALLOW_ORIGIN
    ));
    assert!(find_timing_state_ref(&large_ctx).is_none());
    assert!(!record_metric_on_ctx(&mut large_ctx, "m", None, None));

    let engine: ServerTimingEngine = ServerTimingEngine::compile(ServerTimingConfig::from_preset(
        ServerTimingPreset::DetailedWithOrigin,
    ))
    .unwrap();
    engine.apply_request(&mut large_ctx);
    assert!(find_timing_state_ref(&large_ctx).is_some());
    assert!(ServerTimingPlugin::record_duration_micros(
        &mut large_ctx,
        "db",
        1_500,
        None
    ));
    engine.apply_request(&mut large_ctx);
    engine.apply_response(&mut large_ctx);
    assert!(large_ctx.get_response().has_header(HEADER_SERVER_TIMING));

    let mut small_shared_ctx: Context = make_ctx("/shared-small");
    engine.apply_request(&mut small_shared_ctx);
    let pinned: ArcAnySendSync = Arc::clone(
        small_shared_ctx
            .get_attributes()
            .get(ATTR_SERVER_TIMING_STATE_MAP_KEY)
            .unwrap(),
    );
    engine.apply_request(&mut small_shared_ctx);
    drop(pinned);

    let mut non_empty_no_st: Context = make_ctx("/append-missing");
    non_empty_no_st
        .get_mut_response()
        .set_header("x-other", "1");
    engine.apply_request(&mut non_empty_no_st);
    engine.apply_response(&mut non_empty_no_st);
    assert!(
        non_empty_no_st
            .get_response()
            .has_header(HEADER_SERVER_TIMING)
    );
    assert!(
        non_empty_no_st
            .get_response()
            .has_header(HEADER_TIMING_ALLOW_ORIGIN)
    );

    let mut empty_st_dq: Context = make_ctx("/empty-dq");
    let _: Option<VecDeque<String>> = empty_st_dq
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_SERVER_TIMING.to_owned(), VecDeque::new());
    engine.apply_request(&mut empty_st_dq);
    engine.apply_response(&mut empty_st_dq);
    assert!(empty_st_dq.get_response().has_header(HEADER_SERVER_TIMING));

    let total_only: ServerTimingEngine =
        ServerTimingEngine::compile(ServerTimingConfig::default().with_excluded_path("/skip"))
            .unwrap();
    let mut fresh_ctx: Context = make_ctx("/fresh");
    total_only.apply_request(&mut fresh_ctx);
    total_only.apply_response(&mut fresh_ctx);
    assert!(fresh_ctx.get_response().has_header(HEADER_SERVER_TIMING));
    assert!(
        !fresh_ctx
            .get_response()
            .has_header(HEADER_TIMING_ALLOW_ORIGIN)
    );

    let mut wrong_type_ctx: Context = make_ctx("/wrong-type");
    let _: Option<ArcAnySendSync> = wrong_type_ctx
        .get_mut_attributes()
        .insert(ATTR_SERVER_TIMING_STATE_MAP_KEY.to_owned(), Arc::new(99u32));
    total_only.apply_request(&mut wrong_type_ctx);
    assert!(ServerTimingPlugin::state(&wrong_type_ctx).is_some());

    let mut custom_no_total: Context = make_ctx("/v1/custom");
    excl_prefix_only.apply_request(&mut custom_no_total);
    assert!(ServerTimingPlugin::record_marker(
        &mut custom_no_total,
        "hit",
        None
    ));
    excl_prefix_only.apply_response(&mut custom_no_total);
    assert_eq!(
        custom_no_total
            .get_response()
            .try_get_header_back(HEADER_SERVER_TIMING)
            .as_deref(),
        Some("hit")
    );

    let (_m_r, has_r): ([u64; 4], bool) = build_path_first_mask(&["/".into()], &[]);
    assert!(has_r);
    assert!(path_mask_may_match("/any", &[0u64; 4], true));
    assert!(!path_mask_may_match("/", &[0u64; 4], false));

    let mut inc_cfg: ServerTimingConfig =
        ServerTimingConfig::default().with_included_prefix("/api");
    for i in 0..12usize {
        inc_cfg = inc_cfg.with_excluded_path(format!("/e{i}"));
    }
    let inc_eng: ServerTimingEngine = ServerTimingEngine::compile(inc_cfg).unwrap();
    let mut miss_inc: Context = make_ctx("/other");
    inc_eng.apply_request(&mut miss_inc);
    inc_eng.apply_response(&mut miss_inc);
    assert!(!miss_inc.get_response().has_header(HEADER_SERVER_TIMING));
    let mut near_inc: Context = make_ctx("/assets");
    inc_eng.apply_request(&mut near_inc);
    inc_eng.apply_response(&mut near_inc);
    assert!(!near_inc.get_response().has_header(HEADER_SERVER_TIMING));
    let mut excl_miss_set: Context = make_ctx("/e-not-excluded");
    inc_eng.apply_request(&mut excl_miss_set);
    inc_eng.apply_response(&mut excl_miss_set);
    assert!(
        !excl_miss_set
            .get_response()
            .has_header(HEADER_SERVER_TIMING)
    );
    let mut excl_hit_set: Context = make_ctx("/e0");
    inc_eng.apply_request(&mut excl_hit_set);
    inc_eng.apply_response(&mut excl_hit_set);
    assert!(!excl_hit_set.get_response().has_header(HEADER_SERVER_TIMING));

    let mut ubuf: [u8; 32] = [0u8; 32];
    let mut upos: usize = 0;
    unsafe {
        write_u64_raw(ubuf.as_mut_ptr(), &mut upos, 1234);
    }
    assert_eq!(&ubuf[..upos], b"1234");

    let mut rep_resp: Response = Response::default();
    rep_resp.set_header("x-a", "1");
    assert!(!stamp_response_headers(
        &mut rep_resp,
        "total;dur=1",
        ServerTimingHeaderMode::Replace,
        None,
        false
    ));
    rep_resp
        .get_mut_headers()
        .get_mut(HEADER_SERVER_TIMING)
        .unwrap()
        .clear();
    assert!(!stamp_response_headers(
        &mut rep_resp,
        "total;dur=2",
        ServerTimingHeaderMode::Replace,
        None,
        false
    ));
    for i in 0..20usize {
        rep_resp.set_header(format!("x-m-{i}"), "1");
    }
    assert!(!stamp_response_headers(
        &mut rep_resp,
        "total;dur=3",
        ServerTimingHeaderMode::Replace,
        None,
        false
    ));

    assert!(!has_quote_or_backslash_simd(b"12345678"));
    assert!(has_quote_or_backslash_simd(b"123\"5678"));
    assert!(has_quote_or_backslash_simd(b"123456789\"a"));
    assert!(!has_quote_or_backslash_simd(b"1234567890a"));
    assert!(has_quote_or_backslash_simd(b"12\"4"));
    assert!(!has_quote_or_backslash_simd(b"1234"));

    let mut small_hdrs_cov: RequestHeaders = RequestHeaders::default();
    small_hdrs_cov.insert("x-same-len".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(request_header_back(&small_hdrs_cov, "x-diff-len").is_none());
    assert!(request_header_back(&small_hdrs_cov, "x-otherkey").is_none());
    let mut small_resp_cov: ResponseHeaders = ResponseHeaders::default();
    small_resp_cov.insert("x-same-len".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(response_has_header(&small_resp_cov, "x-same-len"));
    assert!(!response_has_header(&small_resp_cov, "x-otherkey"));
    let mut small_attr_cov: Context = Context::default();
    small_attr_cov.set_attribute("a".repeat(ATTR_SERVER_TIMING_STATE_MAP_KEY.len()), 1u8);
    assert!(find_timing_state_ref(&small_attr_cov).is_none());

    let mut big_cap_ctx: Context = make_ctx("/bigcap");
    let pool_eng: ServerTimingEngine =
        ServerTimingEngine::compile(ServerTimingConfig::default().with_max_metrics(64)).unwrap();
    THREAD_STRING_POOL.with(|cell: &RefCell<Vec<String>>| {
        cell.borrow_mut().clear();
    });
    pool_eng.apply_request(&mut big_cap_ctx);
    let mut big_name_str: String = String::with_capacity(512);
    big_name_str.push_str("nm");
    let mut big_desc_str: String = String::with_capacity(512);
    big_desc_str.push_str("ds");
    let empty_name_str: String = String::new();
    let empty_desc_str: String = String::new();
    if let Some(slot) = big_cap_ctx
        .get_mut_attributes()
        .get_mut(ATTR_SERVER_TIMING_STATE_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(st) = any_mut.downcast_mut::<ServerTimingState>()
    {
        st.metrics.push(ServerTimingMetric {
            name: big_name_str,
            duration_micros: Some(1),
            description: Some(big_desc_str),
        });
        st.metrics.push(ServerTimingMetric {
            name: empty_name_str,
            duration_micros: None,
            description: Some(empty_desc_str),
        });
    }
    pool_eng.apply_request(&mut big_cap_ctx);
    let mut pool_ctx: Context = make_ctx("/pool");
    pool_eng.apply_request(&mut pool_ctx);
    for i in 0..40usize {
        assert!(record_metric_on_ctx(
            &mut pool_ctx,
            &format!("m{i}"),
            Some(100),
            Some(&format!("desc {i}"))
        ));
    }
    let big_desc: String = "d".repeat(64);
    assert!(record_metric_on_ctx(
        &mut pool_ctx,
        "big_m",
        Some(100),
        Some(&big_desc)
    ));
    let long_name: String = "n".repeat(64);
    assert!(record_metric_on_ctx(
        &mut pool_ctx,
        &long_name,
        Some(100),
        None
    ));
    assert!(!record_metric_on_ctx(
        &mut pool_ctx,
        "bad_desc",
        Some(100),
        Some(&"x".repeat(MAX_METRIC_DESC_LEN + 1))
    ));
    pool_eng.apply_request(&mut pool_ctx);

    let mut dis_ctx: Context = make_ctx("/dis");
    upsert_disallowed_timing_state(&mut dis_ctx);
    upsert_disallowed_timing_state(&mut dis_ctx);
    pool_eng.apply_request(&mut dis_ctx);
    assert!(record_metric_on_ctx(&mut dis_ctx, "m", Some(10), Some("d")));
    upsert_disallowed_timing_state(&mut dis_ctx);
    let pinned_dis: ArcAnySendSync = Arc::clone(
        dis_ctx
            .get_attributes()
            .get(ATTR_SERVER_TIMING_STATE_MAP_KEY)
            .unwrap(),
    );
    upsert_disallowed_timing_state(&mut dis_ctx);
    drop(pinned_dis);
    let mut dis_large_ctx: Context = make_ctx("/dis-large");
    for i in 0..24usize {
        dis_large_ctx.set_attribute(format!("p-{i}"), i);
    }
    upsert_disallowed_timing_state(&mut dis_large_ctx);
    upsert_disallowed_timing_state(&mut dis_large_ctx);

    let mut ms_buf: [u8; 32] = [0u8; 32];
    let mut ms_pos: usize = 0;
    unsafe {
        write_duration_ms_raw(ms_buf.as_mut_ptr(), &mut ms_pos, 5_000, 3);
    }
    assert_eq!(&ms_buf[..ms_pos], b"5");
    ms_pos = 0;
    unsafe {
        write_duration_ms_raw(ms_buf.as_mut_ptr(), &mut ms_pos, 5_050, 1);
    }
    assert_eq!(&ms_buf[..ms_pos], b"5");

    let mut empty_desc_ctx: Context = make_ctx("/empty-desc");
    pool_eng.apply_request(&mut empty_desc_ctx);
    assert!(record_metric_on_ctx(
        &mut empty_desc_ctx,
        "ed",
        Some(1_000),
        Some("")
    ));
    pool_eng.apply_response(&mut empty_desc_ctx);
    assert!(
        empty_desc_ctx
            .get_response()
            .try_get_header_back(HEADER_SERVER_TIMING)
            .unwrap()
            .contains("ed;dur=1;desc=\"\"")
    );

    let mut tao_resp1: Response = Response::default();
    tao_resp1.set_header(HEADER_TIMING_ALLOW_ORIGIN, "https://a.test");
    tao_resp1.set_header(HEADER_SERVER_TIMING, "old;dur=1");
    assert!(stamp_response_headers(
        &mut tao_resp1,
        "new;dur=2",
        ServerTimingHeaderMode::AppendExisting,
        Some("*"),
        false
    ));
    assert!(!stamp_response_headers(
        &mut tao_resp1,
        "new;dur=3",
        ServerTimingHeaderMode::AppendExisting,
        Some("*"),
        true
    ));
    tao_resp1
        .get_mut_headers()
        .get_mut(HEADER_TIMING_ALLOW_ORIGIN)
        .unwrap()
        .clear();
    assert!(stamp_response_headers(
        &mut tao_resp1,
        "new;dur=4",
        ServerTimingHeaderMode::Replace,
        Some("*"),
        true
    ));
    let mut tao_resp2: Response = Response::default();
    tao_resp2.set_header(HEADER_SERVER_TIMING, "old;dur=1");
    tao_resp2.set_header(HEADER_TIMING_ALLOW_ORIGIN, "https://a.test");
    assert!(stamp_response_headers(
        &mut tao_resp2,
        "new;dur=2",
        ServerTimingHeaderMode::Replace,
        Some("*"),
        false
    ));
    let mut tao_large_resp: Response = Response::default();
    for i in 0..24usize {
        tao_large_resp.set_header(format!("x-t-{i}"), "1");
    }
    assert!(stamp_response_headers(
        &mut tao_large_resp,
        "total;dur=1",
        ServerTimingHeaderMode::AppendExisting,
        Some("*"),
        false
    ));
    assert!(!stamp_response_headers(
        &mut tao_large_resp,
        "total;dur=2",
        ServerTimingHeaderMode::AppendExisting,
        Some("*"),
        true
    ));
    assert!(stamp_response_headers(
        &mut tao_large_resp,
        "total;dur=3",
        ServerTimingHeaderMode::Replace,
        Some("*"),
        false
    ));

    let mut sl_find_ctx: Context = make_ctx("/sl-find");
    sl_find_ctx
        .get_mut_attributes()
        .insert("x".to_owned(), Arc::new(1u8));
    sl_find_ctx.get_mut_attributes().insert(
        "z".repeat(ATTR_SERVER_TIMING_STATE_MAP_KEY.len()),
        Arc::new(1u8),
    );
    assert!(find_timing_state_ref(&sl_find_ctx).is_none());
    upsert_disallowed_timing_state(&mut sl_find_ctx);
    sl_find_ctx
        .get_mut_attributes()
        .insert(ATTR_SERVER_TIMING_STATE_MAP_KEY.to_owned(), Arc::new(9u32));
    upsert_disallowed_timing_state(&mut sl_find_ctx);

    let mut st_same_len: Response = Response::default();
    st_same_len.set_header("z".repeat(HEADER_SERVER_TIMING.len()), "1");
    st_same_len.set_header("y".repeat(HEADER_TIMING_ALLOW_ORIGIN.len()), "2");
    assert!(stamp_response_headers(
        &mut st_same_len,
        "total;dur=1",
        ServerTimingHeaderMode::Replace,
        Some("*"),
        false
    ));
    for pad in 0..8usize {
        let mut ord_resp: Response = Response::default();
        for p in 0..pad {
            ord_resp.set_header(format!("x-ord-{p}"), "1");
        }
        ord_resp.set_header(HEADER_SERVER_TIMING, "a;dur=1");
        ord_resp.set_header(HEADER_TIMING_ALLOW_ORIGIN, "*");
        let _: bool = stamp_response_headers(
            &mut ord_resp,
            "b;dur=2",
            ServerTimingHeaderMode::AppendExisting,
            Some("*"),
            false,
        );
    }
    let mut tao_large_skip_absent: Response = Response::default();
    for i in 0..24usize {
        tao_large_skip_absent.set_header(format!("x-sa-{i}"), "1");
    }
    assert!(stamp_response_headers(
        &mut tao_large_skip_absent,
        "total;dur=1",
        ServerTimingHeaderMode::Replace,
        Some("*"),
        true
    ));
}
