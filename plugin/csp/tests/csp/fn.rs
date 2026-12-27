use super::*;

fn set_req_path(ctx: &mut Context, path: &str) {
    ctx.get_mut_request().set_path(path.to_owned());
}

fn set_req_header(ctx: &mut Context, key: &str, value: &str) {
    ctx.get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), VecDeque::from([value.to_owned()]));
}

async fn loopback_stream() -> (TcpStream, Stream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (cli_res, srv_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let cli: TcpStream = cli_res.unwrap();
    let (srv, _): (TcpStream, SocketAddr) = srv_res.unwrap();
    let stream: Stream = Stream::from_transport(srv, RequestConfig::default(), false);
    (cli, stream)
}

#[test]
fn chacha20_matches_rfc8439_section_2_3_2_test_vector() {
    let key: [u32; 8] = [
        0x0302_0100,
        0x0706_0504,
        0x0b0a_0908,
        0x0f0e_0d0c,
        0x1312_1110,
        0x1716_1514,
        0x1b1a_1918,
        0x1f1e_1d1c,
    ];
    let nonce: [u32; 3] = [0x0900_0000, 0x4a00_0000, 0x0000_0000];
    let block: [u8; CHACHA_BLOCK_BYTES] = chacha20_block(&key, 1, &nonce);
    let expected: [u8; 64] = [
        0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71,
        0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a, 0xc3, 0xd4,
        0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2, 0xd7, 0x05, 0xd9,
        0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9, 0xcb, 0xd0, 0x83, 0xe8,
        0xa2, 0x50, 0x3c, 0x4e,
    ];
    assert_eq!(block, expected);
}

#[test]
fn chacha20_rng_rekeys_on_counter_wrap_and_generates_unique_nonces() {
    let mut rng: ChaCha20Rng = seed_chacha20_rng();
    rng.counter = u32::MAX;
    rng.offset = CHACHA_BLOCK_BYTES;
    let first: [u8; NONCE_RAW_BYTES] = rng.next_16_bytes();
    assert_eq!(rng.counter, 1);
    let second: [u8; NONCE_RAW_BYTES] = rng.next_16_bytes();
    let third: [u8; NONCE_RAW_BYTES] = rng.next_16_bytes();
    let fourth: [u8; NONCE_RAW_BYTES] = rng.next_16_bytes();
    let fifth: [u8; NONCE_RAW_BYTES] = rng.next_16_bytes();
    assert_ne!(first, second);
    assert_ne!(second, third);
    assert_ne!(third, fourth);
    assert_ne!(fourth, fifth);
    let n1: CspNonce = CspNonce::generate();
    let n2: CspNonce = CspNonce::generate();
    assert_eq!(n1.as_str().len(), CSP_NONCE_LEN);
    assert_eq!(n1.as_ref().len(), CSP_NONCE_LEN);
    assert_eq!(format!("{n1}"), n1.as_str());
    assert_eq!(n1.get_bytes().len(), CSP_NONCE_LEN);
    assert_ne!(n1, n2);
    let fixed: CspNonce = CspNonce::from_raw_bytes([
        0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8b, 0x30, 0xd3, 0x8f, 0x41, 0x14, 0x93,
        0xfb,
    ]);
    assert_eq!(fixed.as_str(), "ABCDEFGHIJKLMNOPQRST-w==");
}

#[test]
fn config_errors_and_validation_branches_are_covered() {
    let all_errors: [CspConfigError; 7] = [
        CspConfigError::EmptyPolicy,
        CspConfigError::InvalidDirective,
        CspConfigError::InvalidEndpoint,
        CspConfigError::InvalidPath,
        CspConfigError::InvalidReportLimit,
        CspConfigError::TooManyRules,
        CspConfigError::AlreadyInitialized,
    ];
    for err in all_errors {
        assert!(!err.to_string().is_empty());
        let _: &dyn Error = &err;
    }
    assert_eq!(
        CspEngine::compile(CspConfig::default().with_policy(CspPolicy::empty())).unwrap_err(),
        CspConfigError::EmptyPolicy
    );
    assert_eq!(
        CspEngine::compile(CspConfig::default().with_max_report_bytes(0)).unwrap_err(),
        CspConfigError::InvalidReportLimit
    );
    assert_eq!(
        CspEngine::compile(CspConfig::default().with_max_report_bytes(MAX_REPORT_BYTES_LIMIT + 1))
            .unwrap_err(),
        CspConfigError::InvalidReportLimit
    );
    let mut too_many: CspConfig = CspConfig::default();
    for i in 0..=MAX_ROUTE_RULES {
        too_many = too_many.with_route_rule(CspRouteRule::skip_prefix(format!("/r{i}")));
    }
    assert_eq!(
        CspEngine::compile(too_many).unwrap_err(),
        CspConfigError::TooManyRules
    );
    assert_eq!(
        CspEngine::compile(
            CspConfig::default().with_policy(CspPolicy::empty().with_default_src("'self'; bad"))
        )
        .unwrap_err(),
        CspConfigError::InvalidDirective
    );
    assert_eq!(
        CspEngine::compile(
            CspConfig::default().with_policy(CspPolicy::empty().with_default_src("   "))
        )
        .unwrap_err(),
        CspConfigError::InvalidDirective
    );
    assert_eq!(
        CspEngine::compile(
            CspConfig::default().with_policy(CspPolicy::empty().with_script_src("bad\r\nvalue"))
        )
        .unwrap_err(),
        CspConfigError::InvalidDirective
    );
    assert_eq!(
        CspEngine::compile(
            CspConfig::default().with_policy(CspPolicy::default().with_report_to("bad group"))
        )
        .unwrap_err(),
        CspConfigError::InvalidDirective
    );
    assert_eq!(
        CspEngine::compile(
            CspConfig::default().with_policy(CspPolicy::default().with_report_uri("bad;uri"))
        )
        .unwrap_err(),
        CspConfigError::InvalidDirective
    );
    assert_eq!(
        CspEngine::compile(
            CspConfig::default()
                .with_policy(CspPolicy::default().with_extra_directive("bad name", "'none'"))
        )
        .unwrap_err(),
        CspConfigError::InvalidDirective
    );
    assert_eq!(
        CspEngine::compile(
            CspConfig::default()
                .with_policy(CspPolicy::default().with_extra_directive("object-src", "bad;val"))
        )
        .unwrap_err(),
        CspConfigError::InvalidDirective
    );
    assert_eq!(
        CspEngine::compile(CspConfig::default().with_report_only_policy(CspPolicy::empty()))
            .unwrap_err(),
        CspConfigError::EmptyPolicy
    );
    assert_eq!(
        CspEngine::compile(
            CspConfig::default()
                .with_reporting_endpoint(CspReportingEndpoint::new("bad group", "https://a.test"))
        )
        .unwrap_err(),
        CspConfigError::InvalidEndpoint
    );
    assert_eq!(
        CspEngine::compile(
            CspConfig::default()
                .with_reporting_endpoint(CspReportingEndpoint::new("csp", "https://a.test/\"bad"))
        )
        .unwrap_err(),
        CspConfigError::InvalidEndpoint
    );
    assert_eq!(
        CspEngine::compile(
            CspConfig::default().with_reporting_endpoint(CspReportingEndpoint::new("csp", "   "))
        )
        .unwrap_err(),
        CspConfigError::InvalidEndpoint
    );
    assert_eq!(
        CspEngine::compile(CspConfig::default().with_violation_report_path("no-slash"))
            .unwrap_err(),
        CspConfigError::InvalidPath
    );
    assert_eq!(
        CspEngine::compile(CspConfig::default().with_exempt_path("/bad path")).unwrap_err(),
        CspConfigError::InvalidPath
    );
    assert_eq!(
        CspEngine::compile(CspConfig::default().with_exempt_prefix("")).unwrap_err(),
        CspConfigError::InvalidPath
    );
    assert_eq!(
        CspEngine::compile(CspConfig::default().with_route_rule(CspRouteRule::new("relative")))
            .unwrap_err(),
        CspConfigError::InvalidPath
    );
    assert_eq!(
        CspEngine::compile(
            CspConfig::default()
                .with_route_rule(CspRouteRule::new("/bad").with_policy(CspPolicy::empty()))
        )
        .unwrap_err(),
        CspConfigError::EmptyPolicy
    );
    assert!(!is_valid_http_token("", 10));
    assert!(!is_valid_http_token("abcdefghijk", 5));
    assert!(!is_valid_directive_value("abcdef", 3));
    assert!(!is_valid_directive_value("bad\x7fval", 32));
    assert!(!is_valid_endpoint_url(&"a".repeat(MAX_ENDPOINT_LEN + 1)));
    assert!(!is_valid_endpoint_url("https://a.test/\x7f"));
    assert!(!is_valid_endpoint_url("https://a.test/\\bad"));
    assert!(!is_valid_endpoint_url("https://a.test/ bad"));
    assert_eq!(
        normalize_path(&format!("/{}", "a".repeat(MAX_ENDPOINT_LEN))).unwrap_err(),
        CspConfigError::InvalidPath
    );
    assert_eq!(
        normalize_path("/a\x7fb").unwrap_err(),
        CspConfigError::InvalidPath
    );
    assert_eq!(normalize_path("/").unwrap(), "/");
    assert_eq!(normalize_path("/api/").unwrap(), "/api");
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(matches_segment_prefix("/api/v1", "/api"));
    assert!(!matches_segment_prefix("/apiv1", "/api"));
    let script_no_nonce: CspEngine = CspEngine::compile(
        CspConfig::default().with_policy(
            CspPolicy::empty()
                .with_script_src("'self'")
                .with_strict_dynamic(true),
        ),
    )
    .unwrap();
    let mut ctx_sn: Context = Context::default();
    set_req_path(&mut ctx_sn, "/sn");
    assert!(script_no_nonce.apply_response(&mut ctx_sn));
    let strict_only: CspEngine = CspEngine::compile(
        CspConfig::default().with_policy(
            CspPolicy::empty()
                .with_strict_dynamic(true)
                .with_style_nonce(true),
        ),
    )
    .unwrap();
    let mut ctx_so: Context = Context::default();
    set_req_path(&mut ctx_so, "/so");
    assert!(strict_only.apply_response(&mut ctx_so));
    let mut ctx_miss_hdr: Context = Context::default();
    ctx_miss_hdr
        .get_mut_response()
        .set_header("x-custom-abc", "1");
    assert!(
        find_header_ignore_ascii_case(ctx_miss_hdr.get_response().get_headers(), CONTENT_TYPE)
            .is_none()
    );
}

#[test]
fn policy_compilation_nonce_splicing_modes_filters_and_overrides() {
    let full_policy: CspPolicy = CspPolicy::strict_dynamic_nonce()
        .with_default_src("'none'")
        .with_script_src("'self'")
        .with_style_src("'self'")
        .with_img_src("'self' data:")
        .with_connect_src("'self'")
        .with_font_src("'self'")
        .with_frame_ancestors("'none'")
        .with_base_uri("'none'")
        .with_form_action("'self'")
        .with_upgrade_insecure_requests(true)
        .with_strict_dynamic(true)
        .with_script_nonce(true)
        .with_style_nonce(true)
        .with_report_to("csp-group")
        .with_report_uri("/csp-report")
        .with_extra_directive("object-src", "'none'")
        .with_extra_directive("sandbox", "");
    let ro_policy: CspPolicy = CspPolicy::empty()
        .with_script_nonce(true)
        .with_strict_dynamic(true);
    let mut cfg: CspConfig = CspConfig::default()
        .with_mode(CspMode::Enforce)
        .with_policy(full_policy)
        .with_report_only_policy(ro_policy)
        .with_content_type_filter(CspContentTypeFilter::HtmlOnly)
        .with_skip_if_present(true)
        .with_reporting_endpoint(CspReportingEndpoint::new("csp-group", "https://r.test/csp"))
        .with_reporting_endpoint(CspReportingEndpoint::new("backup", "https://r.test/b"))
        .with_route_rule(
            CspRouteRule::new("/api")
                .with_policy(CspPolicy::strict_api())
                .with_mode(CspMode::Enforce)
                .with_content_type_filter(CspContentTypeFilter::All),
        )
        .with_route_rule(
            CspRouteRule::new("/api/report")
                .with_policy(CspPolicy::strict_api())
                .with_mode(CspMode::ReportOnly)
                .with_content_type_filter(CspContentTypeFilter::All),
        )
        .with_route_rule(
            CspRouteRule::new("/docs")
                .with_mode(CspMode::Monitor)
                .with_content_type_filter(CspContentTypeFilter::DocumentsAndScripts),
        )
        .with_route_rule(CspRouteRule::skip_prefix("/skip-rule"))
        .with_exempt_prefix("/health");
    for i in 0..=EXACT_SET_THRESHOLD {
        cfg = cfg.with_exempt_path(format!("/exempt-{i}"));
    }
    let engine: CspEngine = CspEngine::compile(cfg).unwrap();
    assert!(format!("{engine:?}").contains("CspEngine"));

    let mut ctx_html: Context = Context::default();
    set_req_path(&mut ctx_html, "/home");
    let dec: CspDecision = engine.evaluate_request(&mut ctx_html);
    let CspDecision::NonceGenerated(nonce) = dec else {
        panic!("expected nonce");
    };
    ctx_html
        .get_mut_response()
        .set_header("Content-Type", "text/html; charset=utf-8");
    assert!(engine.apply_response(&mut ctx_html));
    let csp_val: String = ctx_html
        .get_response()
        .try_get_header_back(CSP_HEADER)
        .unwrap();
    let expected_nonce_token: String = format!("'nonce-{}'", nonce.as_str());
    assert!(csp_val.contains(&expected_nonce_token));
    assert!(csp_val.contains("'strict-dynamic'"));
    assert!(csp_val.contains("upgrade-insecure-requests"));
    assert!(csp_val.contains("report-to csp-group"));
    assert!(csp_val.contains("report-uri /csp-report"));
    assert!(csp_val.contains("object-src 'none'"));
    assert!(csp_val.contains("sandbox"));
    let ro_val: String = ctx_html
        .get_response()
        .try_get_header_back(CSP_REPORT_ONLY_HEADER)
        .unwrap();
    assert!(ro_val.contains(&expected_nonce_token));
    let rep_val: String = ctx_html
        .get_response()
        .try_get_header_back(REPORTING_ENDPOINTS_HEADER)
        .unwrap();
    assert_eq!(
        rep_val,
        "csp-group=\"https://r.test/csp\", backup=\"https://r.test/b\""
    );
    assert!(!engine.apply_response(&mut ctx_html));

    let mut ctx_no_ct: Context = Context::default();
    set_req_path(&mut ctx_no_ct, "/home");
    assert!(!engine.apply_response(&mut ctx_no_ct));

    let mut ctx_empty_ct: Context = Context::default();
    set_req_path(&mut ctx_empty_ct, "/home");
    ctx_empty_ct
        .get_mut_response()
        .get_mut_headers()
        .insert("content-type".to_owned(), VecDeque::new());
    assert!(!engine.apply_response(&mut ctx_empty_ct));

    let mut ctx_xhtml: Context = Context::default();
    set_req_path(&mut ctx_xhtml, "/home");
    ctx_xhtml
        .get_mut_response()
        .set_header("content-type", "application/xhtml+xml");
    assert!(engine.apply_response(&mut ctx_xhtml));

    let mut ctx_json: Context = Context::default();
    set_req_path(&mut ctx_json, "/home");
    ctx_json
        .get_mut_response()
        .set_header("content-type", "application/json");
    assert!(!engine.apply_response(&mut ctx_json));

    let mut ctx_api: Context = Context::default();
    set_req_path(&mut ctx_api, "/api/items");
    assert!(matches!(
        engine.evaluate_request(&mut ctx_api),
        CspDecision::NonceGenerated(_)
    ));
    assert!(engine.apply_response(&mut ctx_api));
    assert_eq!(
        ctx_api
            .get_response()
            .try_get_header_back(CSP_HEADER)
            .unwrap(),
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    );

    let mut ctx_ro: Context = Context::default();
    set_req_path(&mut ctx_ro, "/api/report/v1");
    assert!(engine.apply_response(&mut ctx_ro));
    assert!(
        ctx_ro
            .get_response()
            .try_get_header_back(CSP_REPORT_ONLY_HEADER)
            .is_some()
    );
    assert!(!engine.apply_response(&mut ctx_ro));

    let mut ctx_docs: Context = Context::default();
    set_req_path(&mut ctx_docs, "/docs/page");
    ctx_docs
        .get_mut_response()
        .set_header("content-type", "application/pdf");
    assert!(!engine.apply_response(&mut ctx_docs));

    let mut ctx_skip_rule: Context = Context::default();
    set_req_path(&mut ctx_skip_rule, "/skip-rule/x");
    assert_eq!(
        engine.evaluate_request(&mut ctx_skip_rule),
        CspDecision::Skipped
    );
    assert!(!engine.apply_response(&mut ctx_skip_rule));

    let mut ctx_exempt_exact: Context = Context::default();
    set_req_path(&mut ctx_exempt_exact, "/exempt-0");
    assert_eq!(
        engine.evaluate_request(&mut ctx_exempt_exact),
        CspDecision::Skipped
    );
    assert!(!engine.apply_response(&mut ctx_exempt_exact));

    let mut ctx_exempt_prefix: Context = Context::default();
    set_req_path(&mut ctx_exempt_prefix, "/health/live");
    assert_eq!(
        engine.evaluate_request(&mut ctx_exempt_prefix),
        CspDecision::Skipped
    );
    assert!(!engine.apply_response(&mut ctx_exempt_prefix));

    let snap: CspMetricsSnapshot = engine.metrics();
    assert!(snap.get_applied() >= 2);
    assert!(snap.get_report_only_applied() >= 3);
    assert!(snap.get_nonces_generated() >= 2);
    assert!(snap.get_skipped() >= 7);
    assert!(snap.get_overridden() >= 5);
}

#[test]
fn static_only_engine_content_type_variants_and_small_exempt_list() {
    let cfg: CspConfig = CspConfig::default()
        .with_policy(CspPolicy::strict_api())
        .with_content_type_filter(CspContentTypeFilter::DocumentsAndScripts)
        .with_skip_if_present(false)
        .with_exempt_path("/ping");
    let engine: CspEngine = CspEngine::compile(cfg).unwrap();

    let mut ctx_ping: Context = Context::default();
    set_req_path(&mut ctx_ping, "/ping");
    assert_eq!(engine.evaluate_request(&mut ctx_ping), CspDecision::Skipped);

    for ct in [
        "text/html",
        "application/xhtml+xml",
        "application/javascript",
        "text/javascript",
        "image/svg+xml",
        "application/pdf",
    ] {
        let mut ctx: Context = Context::default();
        set_req_path(&mut ctx, "/asset");
        assert_eq!(engine.evaluate_request(&mut ctx), CspDecision::Continue);
        ctx.get_mut_response().set_header("content-type", ct);
        assert!(engine.apply_response(&mut ctx));
    }

    let mut ctx_other: Context = Context::default();
    set_req_path(&mut ctx_other, "/asset");
    ctx_other
        .get_mut_response()
        .set_header("x-custom-abc", "1")
        .set_header("content-type", "application/octet-stream");
    assert!(!engine.apply_response(&mut ctx_other));

    let overwrite_ro_engine: CspEngine = CspEngine::compile(
        CspConfig::default()
            .with_mode(CspMode::Enforce)
            .with_policy(CspPolicy::strict_api())
            .with_report_only_policy(CspPolicy::strict_api())
            .with_skip_if_present(false),
    )
    .unwrap();
    let mut ctx_ow: Context = Context::default();
    set_req_path(&mut ctx_ow, "/ow");
    ctx_ow
        .get_mut_response()
        .set_header(CSP_REPORT_ONLY_HEADER, "default-src 'self'");
    assert!(overwrite_ro_engine.apply_response(&mut ctx_ow));

    let ro_overwrite_engine: CspEngine = CspEngine::compile(
        CspConfig::default()
            .with_mode(CspMode::ReportOnly)
            .with_policy(CspPolicy::strict_api())
            .with_skip_if_present(false),
    )
    .unwrap();
    assert!(ro_overwrite_engine.apply_response(&mut ctx_ow));

    let mut ctx_preset_endpoints: Context = Context::default();
    set_req_path(&mut ctx_preset_endpoints, "/asset");
    ctx_preset_endpoints
        .get_mut_response()
        .set_header("content-type", "text/html")
        .set_header(REPORTING_ENDPOINTS_HEADER, "existing=\"https://x.test\"");
    let ep_engine: CspEngine = CspEngine::compile(
        CspConfig::default()
            .with_policy(CspPolicy::strict_api())
            .with_reporting_endpoint(CspReportingEndpoint::new("csp", "https://y.test")),
    )
    .unwrap();
    assert!(ep_engine.apply_response(&mut ctx_preset_endpoints));
    assert_eq!(
        ctx_preset_endpoints
            .get_response()
            .try_get_header_back(REPORTING_ENDPOINTS_HEADER)
            .unwrap(),
        "existing=\"https://x.test\""
    );
}

#[test]
fn violation_report_collector_parses_legacy_and_reporting_api_formats() {
    let captured: Arc<Mutex<Vec<CspViolationReport>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_cb: Arc<Mutex<Vec<CspViolationReport>>> = Arc::clone(&captured);
    let cfg: CspConfig = CspConfig::default()
        .with_violation_report_path("/csp-report")
        .with_max_report_bytes(512);
    let engine: CspEngine = CspEngine::compile_with_handler(cfg, move |r: &CspViolationReport| {
        captured_cb.lock().unwrap().push(r.clone());
    })
    .unwrap();

    let mut ctx_get: Context = Context::default();
    ctx_get.get_mut_request().set_method(Method::Get);
    set_req_path(&mut ctx_get, "/csp-report");
    assert_eq!(engine.evaluate_request(&mut ctx_get), CspDecision::Continue);

    let mut ctx_big: Context = Context::default();
    ctx_big
        .get_mut_request()
        .set_method(Method::Post)
        .set_body(vec![b'a'; 513]);
    set_req_path(&mut ctx_big, "/csp-report");
    assert_eq!(
        engine.evaluate_request(&mut ctx_big),
        CspDecision::ViolationHandled(CspViolationStatus::PayloadTooLarge)
    );

    let mut ctx_no_ct: Context = Context::default();
    ctx_no_ct
        .get_mut_request()
        .set_method(Method::Post)
        .set_body(b"{}".to_vec());
    set_req_path(&mut ctx_no_ct, "/csp-report");
    assert_eq!(
        engine.evaluate_request(&mut ctx_no_ct),
        CspDecision::ViolationHandled(CspViolationStatus::UnsupportedMediaType)
    );

    let mut ctx_bad_ct: Context = Context::default();
    ctx_bad_ct
        .get_mut_request()
        .set_method(Method::Post)
        .set_body(b"{}".to_vec());
    set_req_path(&mut ctx_bad_ct, "/csp-report");
    set_req_header(&mut ctx_bad_ct, "content-type", "text/plain");
    assert_eq!(
        engine.evaluate_request(&mut ctx_bad_ct),
        CspDecision::ViolationHandled(CspViolationStatus::UnsupportedMediaType)
    );

    for bad_body in [
        &b""[..],
        &b"not-json"[..],
        &b"123"[..],
        &b"{}"[..],
        &b"{\"csp-report\":{}}"[..],
        &b"[123, {\"type\":\"deprecation\",\"body\":{\"documentURL\":\"https://a.test\"}}, {\"type\":\"csp-violation\",\"body\":{}}]"[..],
    ] {
        let mut ctx_bad: Context = Context::default();
        ctx_bad
            .get_mut_request()
            .set_method(Method::Post)
            .set_body(bad_body.to_vec());
        set_req_path(&mut ctx_bad, "/csp-report");
        set_req_header(
            &mut ctx_bad,
            "content-type",
            "application/csp-report; charset=utf-8",
        );
        assert_eq!(
            engine.evaluate_request(&mut ctx_bad),
            CspDecision::ViolationHandled(CspViolationStatus::BadRequest)
        );
    }

    let legacy_json: &[u8] =
        b"{\"csp-report\":{\"document-uri\":\"https:\x2f\x2fapp.test/\",\"violated-directive\":\"script-src\",\"effective-directive\":\"script-src-elem\",\"blocked-uri\":\"https:\x2f\x2fevil.test/x.js\",\"disposition\":\"enforce\",\"status-code\":200}}";
    let mut ctx_legacy: Context = Context::default();
    ctx_legacy
        .get_mut_request()
        .set_method(Method::Post)
        .set_body(legacy_json.to_vec());
    set_req_path(&mut ctx_legacy, "/csp-report");
    set_req_header(&mut ctx_legacy, "content-type", "application/csp-report");
    assert_eq!(
        engine.evaluate_request(&mut ctx_legacy),
        CspDecision::ViolationHandled(CspViolationStatus::Accepted)
    );

    let batch_json: &[u8] =
        b"[{\"type\":\"csp-violation\",\"body\":{\"documentURL\":\"https:\x2f\x2fapp.test/p\",\"effectiveDirective\":\"img-src\",\"blockedURL\":\"https:\x2f\x2fcdn.evil/a.png\",\"disposition\":\"report\",\"statusCode\":200}}]";
    let mut ctx_batch: Context = Context::default();
    ctx_batch
        .get_mut_request()
        .set_method(Method::Post)
        .set_body(batch_json.to_vec());
    set_req_path(&mut ctx_batch, "/csp-report");
    set_req_header(&mut ctx_batch, "content-type", "application/reports+json");
    assert_eq!(
        engine.evaluate_request(&mut ctx_batch),
        CspDecision::ViolationHandled(CspViolationStatus::Accepted)
    );

    let no_cb_engine: CspEngine =
        CspEngine::compile(CspConfig::default().with_violation_report_path("/csp-report")).unwrap();
    let mut ctx_json_ct: Context = Context::default();
    ctx_json_ct
        .get_mut_request()
        .set_method(Method::Post)
        .set_body(legacy_json.to_vec());
    set_req_path(&mut ctx_json_ct, "/csp-report");
    set_req_header(&mut ctx_json_ct, "content-type", "application/json");
    assert_eq!(
        no_cb_engine.evaluate_request(&mut ctx_json_ct),
        CspDecision::ViolationHandled(CspViolationStatus::Accepted)
    );

    let partial_reports: [&[u8]; 4] = [
        b"{\"violated-directive\":\"script-src\"}",
        b"{\"violated-directive\":\"\",\"effective-directive\":\"img-src\"}",
        b"{\"blocked-uri\":\"inline\"}",
        b"[{\"body\":{\"documentURL\":\"https:\x2f\x2fapp.test/notype\"}}]",
    ];
    for payload in partial_reports {
        assert!(parse_csp_violation_reports(payload).is_some());
    }

    let reports: Vec<CspViolationReport> = captured.lock().unwrap().clone();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0].get_document_uri(), "https://app.test/");
    assert_eq!(reports[0].get_violated_directive(), "script-src");
    assert_eq!(reports[0].get_effective_directive(), "script-src-elem");
    assert_eq!(reports[0].get_blocked_uri(), "https://evil.test/x.js");
    assert_eq!(reports[0].get_disposition(), "enforce");
    assert_eq!(reports[0].get_status_code(), 200);
    assert_eq!(reports[1].get_violated_directive(), "img-src");
    assert_eq!(engine.metrics().get_violations_received(), 2);
}

struct HtmlNonceRoute;

impl ServerHook for HtmlNonceRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let nonce_text: String = CspPlugin::nonce(ctx)
            .map(|n: CspNonce| n.as_str().to_owned())
            .unwrap_or_default();
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Ok.code())
            .set_header("content-type", "text/html; charset=utf-8")
            .set_body(format!("<script nonce=\"{nonce_text}\"></script>"));
        Status::Continue
    }
}

struct SendResponseHook;

impl ServerHook for SendResponseHook {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let data: Vec<u8> = ctx.build_response();
        let _: Result<(), ResponseError> = stream.try_send(data).await;
        Status::Continue
    }
}

async fn send_raw_http1(addr: &str, raw: &[u8]) -> String {
    let mut conn: TcpStream = TcpStream::connect(addr).await.unwrap();
    conn.write_all(raw).await.unwrap();
    let _: io::Result<()> = conn.shutdown().await;
    let mut out: Vec<u8> = Vec::new();
    let _: Result<io::Result<usize>, Elapsed> =
        timeout(Duration::from_secs(3), conn.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn end_to_end_plugin_lifecycle_hooks_and_protocol_responses() {
    assert!(!CspPlugin::is_initialized());
    assert!(CspPlugin::engine().is_none());
    assert_eq!(CspPlugin::metrics(), CspMetricsSnapshot::default());

    let (client_stream, mut mock_stream): (TcpStream, Stream) = loopback_stream().await;
    let mut mock_ctx: Context = Context::default();
    assert_eq!(
        CspRequestHook::try_handle_sync(&mut mock_stream, &mut mock_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CspResponseHook::try_handle_sync(&mut mock_stream, &mut mock_ctx),
        Some(Status::Continue)
    );
    let req_hook: CspRequestHook = CspRequestHook::new(&mut mock_stream, &mut mock_ctx).await;
    assert_eq!(
        req_hook.handle(&mut mock_stream, &mut mock_ctx).await,
        Status::Continue
    );
    let resp_hook: CspResponseHook = CspResponseHook::new(&mut mock_stream, &mut mock_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut mock_stream, &mut mock_ctx).await,
        Status::Continue
    );
    drop(client_stream);

    assert_eq!(
        CspPlugin::init_with_handler(
            CspConfig::default().with_policy(CspPolicy::empty()),
            |_: &CspViolationReport| {}
        )
        .unwrap_err(),
        CspConfigError::EmptyPolicy
    );

    let seen_violations: Arc<AtomicU64> = Arc::new(AtomicU64::new(0));
    let seen_cb: Arc<AtomicU64> = Arc::clone(&seen_violations);
    let cfg: CspConfig = CspConfig::default()
        .with_policy(
            CspPolicy::strict_dynamic_nonce()
                .with_report_to("csp-ep")
                .with_report_uri("/csp-report"),
        )
        .with_reporting_endpoint(CspReportingEndpoint::new("csp-ep", "/csp-report"))
        .with_violation_report_path("/csp-report")
        .with_max_report_bytes(256);
    CspPlugin::init_with_handler(cfg.clone(), move |_: &CspViolationReport| {
        seen_cb.fetch_add(1, Ordering::Relaxed);
    })
    .unwrap();
    assert!(CspPlugin::is_initialized());
    assert!(CspPlugin::engine().is_some());
    assert_eq!(
        CspPlugin::init(cfg.clone()).unwrap_err(),
        CspConfigError::AlreadyInitialized
    );
    assert_eq!(
        CspPlugin::init_with_handler(cfg, |_: &CspViolationReport| {}).unwrap_err(),
        CspConfigError::AlreadyInitialized
    );

    for (version, method, status) in [
        (
            HttpVersion::Http2,
            Method::Post,
            CspViolationStatus::Accepted,
        ),
        (
            HttpVersion::Http2,
            Method::Post,
            CspViolationStatus::BadRequest,
        ),
        (
            HttpVersion::Http3,
            Method::Post,
            CspViolationStatus::PayloadTooLarge,
        ),
        (
            HttpVersion::Http1_1,
            Method::Head,
            CspViolationStatus::UnsupportedMediaType,
        ),
    ] {
        let (mut cli, mut s): (TcpStream, Stream) = loopback_stream().await;
        let mut c: Context = Context::default();
        c.get_mut_request().set_version(version).set_method(method);
        send_violation_response(status, &mut s, &mut c).await;
        drop(s);
        let mut buf: Vec<u8> = Vec::new();
        let _: io::Result<usize> = cli.read_to_end(&mut buf).await;
        assert!(!buf.is_empty());
    }

    let mut fallback_ctx: Context = Context::default();
    set_req_path(&mut fallback_ctx, "/fallback");
    let (_, mut s2): (TcpStream, Stream) = loopback_stream().await;
    let resp_hook_init: CspResponseHook = CspResponseHook::new(&mut s2, &mut fallback_ctx).await;
    assert_eq!(
        resp_hook_init.handle(&mut s2, &mut fallback_ctx).await,
        Status::Continue
    );
    assert!(
        fallback_ctx
            .get_response()
            .try_get_header_back(CSP_HEADER)
            .is_some()
    );

    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port: u16 = listener.local_addr().unwrap().port();
    drop(listener);
    let addr: String = format!("127.0.0.1:{port}");
    let mut server_cfg: ServerConfig = ServerConfig::default();
    server_cfg
        .set_address(addr.clone())
        .set_protocol(ServerProtocol::Http1);
    let mut server: Server = Server::default();
    server
        .server_config(server_cfg)
        .request_middleware::<CspRequestHook>()
        .route::<HtmlNonceRoute>("/page")
        .response_middleware::<CspResponseHook>()
        .response_middleware::<SendResponseHook>();
    let control: ServerControlHook = server.run().await.unwrap();

    let raw_page: String = send_raw_http1(
        &addr,
        b"GET /page HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(raw_page.contains("200 OK"));
    assert!(raw_page.contains("content-security-policy:"));
    assert!(raw_page.contains("'strict-dynamic'"));
    assert!(raw_page.contains("reporting-endpoints:"));
    assert!(raw_page.contains("csp-ep=\"/csp-report\""));

    let valid_body: &str = "{\"csp-report\":{\"document-uri\":\"https://a.test\",\"violated-directive\":\"script-src\"}}";
    let raw_204: String = send_raw_http1(
        &addr,
        format!(
            "POST /csp-report HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/csp-report\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            valid_body.len(),
            valid_body
        )
        .as_bytes(),
    )
    .await;
    assert!(raw_204.contains("204 No Content"));

    let raw_400: String = send_raw_http1(
        &addr,
        b"POST /csp-report HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/csp-report\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert!(raw_400.contains("400 Bad Request"));

    let big_payload: String = "x".repeat(300);
    let raw_413: String = send_raw_http1(
        &addr,
        format!(
            "POST /csp-report HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/csp-report\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            big_payload.len(),
            big_payload
        )
        .as_bytes(),
    )
    .await;
    assert!(raw_413.contains("413 Payload Too Large"));

    let raw_415: String = send_raw_http1(
        &addr,
        b"POST /csp-report HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert!(raw_415.contains("415 Unsupported Media Type"));

    control.shutdown().await;
    control.wait().await;
    assert_eq!(seen_violations.load(Ordering::Relaxed), 1);
    assert!(CspPlugin::metrics().get_violations_received() >= 1);
}

#[test]
fn large_maps_and_heap_nonce_policy_coverage() {
    let mut ctx: Context = Context::default();
    for i in 0..20usize {
        set_req_header(&mut ctx, &format!("x-req-{i}"), "v");
        ctx.set_attribute(format!("attr-{i}"), i);
        ctx.get_mut_response()
            .set_header(format!("x-resp-{i}"), "v");
    }
    assert!(request_header_back(ctx.get_request().get_headers(), "x-missing").is_none());
    set_req_header(&mut ctx, CONTENT_TYPE, MIME_JSON);
    assert_eq!(
        request_header_back(ctx.get_request().get_headers(), CONTENT_TYPE),
        Some(MIME_JSON)
    );
    assert!(find_attr_ref(ctx.get_attributes(), CSP_NONCE_ATTR_MAP_KEY).is_none());
    set_attr_reuse(
        &mut ctx,
        CSP_NONCE_ATTR_MAP_KEY,
        Arc::new(CspNonce::generate()),
    );
    set_attr_reuse(
        &mut ctx,
        CSP_NONCE_ATTR_MAP_KEY,
        Arc::new(CspNonce::generate()),
    );
    assert!(find_attr_ref(ctx.get_attributes(), CSP_NONCE_ATTR_MAP_KEY).is_some());

    assert!(find_header_ignore_ascii_case(ctx.get_response().get_headers(), CSP_HEADER).is_none());
    ctx.get_mut_response()
        .set_header("Content-Security-Policy", "default-src 'none'");
    assert!(find_header_ignore_ascii_case(ctx.get_response().get_headers(), CSP_HEADER).is_some());
    ctx.get_mut_response()
        .set_header(CONTENT_TYPE, MIME_TEXT_HTML);
    assert!(
        find_header_ignore_ascii_case(ctx.get_response().get_headers(), CONTENT_TYPE).is_some()
    );

    let mut small_attr_ctx: Context = Context::default();
    small_attr_ctx.set_attribute("other", 1u8);
    set_req_header(&mut small_attr_ctx, "x-other", "v");
    assert!(
        request_header_back(small_attr_ctx.get_request().get_headers(), CONTENT_TYPE).is_none()
    );
    set_attr_reuse(
        &mut small_attr_ctx,
        CSP_NONCE_ATTR_MAP_KEY,
        Arc::new(CspNonce::generate()),
    );
    set_attr_reuse(
        &mut small_attr_ctx,
        CSP_NONCE_ATTR_MAP_KEY,
        Arc::new(CspNonce::generate()),
    );
    assert!(
        find_attr_ref(
            small_attr_ctx.get_attributes(),
            CSP_VIOLATION_STATUS_MAP_KEY
        )
        .is_none()
    );
    ctx.get_mut_response()
        .set_header("x-012345678901234567890", "v");
    assert!(
        find_header_ignore_ascii_case(ctx.get_response().get_headers(), "x-aaaaaaaaaaaaaaaaaaaaa")
            .is_none()
    );

    let long_src: String = format!("'self' {}", "https:cdn.example.com ".repeat(30));
    let mut long_policy: CspPolicy = CspPolicy::strict_dynamic_nonce().with_default_src(long_src);
    long_policy.set_nonce_in_style_src(true);
    let long_engine: CspEngine =
        CspEngine::compile(CspConfig::default().with_policy(long_policy)).unwrap();
    let mut long_ctx: Context = Context::default();
    set_req_path(&mut long_ctx, "/big");
    long_ctx
        .get_mut_response()
        .set_header(CONTENT_TYPE, MIME_TEXT_HTML);
    let _: CspDecision = long_engine.evaluate_request(&mut long_ctx);
    assert!(long_engine.apply_response(&mut long_ctx));
    assert!(
        long_ctx
            .get_response()
            .try_get_header_back(CSP_HEADER)
            .unwrap()
            .len()
            > 512
    );

    let mut nonce_ctx: Context = Context::default();
    nonce_ctx.set_attribute("other", 1u8);
    stash_nonce_in_place(&mut nonce_ctx, CspNonce::generate());
    stash_nonce_in_place(&mut nonce_ctx, CspNonce::generate());
    let shared_n: ArcAnySendSync = Arc::clone(
        nonce_ctx
            .get_attributes()
            .get(CSP_NONCE_ATTR_MAP_KEY)
            .unwrap(),
    );
    stash_nonce_in_place(&mut nonce_ctx, CspNonce::generate());
    let _keep_n: ArcAnySendSync = shared_n;
    let mut wrong_n: Context = Context::default();
    let _: Option<ArcAnySendSync> = wrong_n
        .get_mut_attributes()
        .insert(CSP_NONCE_ATTR_MAP_KEY.to_owned(), Arc::new(1u8));
    stash_nonce_in_place(&mut wrong_n, CspNonce::generate());
    let mut large_n: Context = Context::default();
    large_n.get_mut_attributes().reserve(32);
    large_n.set_attribute("k", 1u8);
    stash_nonce_in_place(&mut large_n, CspNonce::generate());
    stash_nonce_in_place(&mut large_n, CspNonce::generate());

    let mut dq_static: VecDeque<String> = VecDeque::new();
    dq_static.push_back("old".to_owned());
    let static_eng: CspEngine = CspEngine::compile(
        CspConfig::default()
            .with_skip_if_present(false)
            .with_policy(CspPolicy::strict_api()),
    )
    .unwrap();
    let mut s_ctx: Context = Context::default();
    set_req_path(&mut s_ctx, "/a");
    s_ctx.get_mut_response().set_header(CSP_HEADER, "old");
    assert!(static_eng.apply_response(&mut s_ctx));
    assert!(static_eng.apply_response(&mut s_ctx));
    let mut empty_dq_ctx: Context = Context::default();
    set_req_path(&mut empty_dq_ctx, "/a");
    let _: Option<VecDeque<String>> = empty_dq_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert(CSP_HEADER.to_owned(), VecDeque::new());
    assert!(static_eng.apply_response(&mut empty_dq_ctx));

    let mut nonce_overwrite_ctx: Context = Context::default();
    set_req_path(&mut nonce_overwrite_ctx, "/big");
    nonce_overwrite_ctx
        .get_mut_response()
        .set_header(CONTENT_TYPE, MIME_TEXT_HTML)
        .set_header(CSP_HEADER, "x");
    let nonce_overwrite_eng: CspEngine = CspEngine::compile(
        CspConfig::default()
            .with_skip_if_present(false)
            .with_policy(CspPolicy::strict_dynamic_nonce()),
    )
    .unwrap();
    let _: CspDecision = nonce_overwrite_eng.evaluate_request(&mut nonce_overwrite_ctx);
    assert!(nonce_overwrite_eng.apply_response(&mut nonce_overwrite_ctx));
    assert!(nonce_overwrite_eng.apply_response(&mut nonce_overwrite_ctx));

    let mut large_resp_csp: Context = Context::default();
    set_req_path(&mut large_resp_csp, "/big");
    large_resp_csp
        .get_mut_response()
        .get_mut_headers()
        .reserve(32);
    large_resp_csp
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/html ")
        .set_header(CSP_HEADER, "x");
    assert!(nonce_overwrite_eng.apply_response(&mut large_resp_csp));

    let mut ct_tab_headers: ResponseHeaders = ResponseHeaders::default();
    let mut dq_tab: VecDeque<String> = VecDeque::new();
    dq_tab.push_back("text/html\tcharset=utf-8".to_owned());
    let _: Option<VecDeque<String>> = ct_tab_headers.insert(CONTENT_TYPE.to_owned(), dq_tab);
    assert!(matches_content_type(
        &ct_tab_headers,
        CspContentTypeFilter::HtmlOnly
    ));
    let mut ct_short_headers: ResponseHeaders = ResponseHeaders::default();
    let mut dq_short: VecDeque<String> = VecDeque::new();
    dq_short.push_back("text/css".to_owned());
    let _: Option<VecDeque<String>> = ct_short_headers.insert(CONTENT_TYPE.to_owned(), dq_short);
    assert!(!matches_content_type(
        &ct_short_headers,
        CspContentTypeFilter::HtmlOnly
    ));
    let mut ct_sp_headers: ResponseHeaders = ResponseHeaders::default();
    let mut dq_sp: VecDeque<String> = VecDeque::new();
    dq_sp.push_back("text/html ".to_owned());
    let _: Option<VecDeque<String>> = ct_sp_headers.insert(CONTENT_TYPE.to_owned(), dq_sp);
    assert!(matches_content_type(
        &ct_sp_headers,
        CspContentTypeFilter::HtmlOnly
    ));
    let mut ct_bad_sep: ResponseHeaders = ResponseHeaders::default();
    let mut dq_sep: VecDeque<String> = VecDeque::new();
    dq_sep.push_back("text/htmlx".to_owned());
    let _: Option<VecDeque<String>> = ct_bad_sep.insert(CONTENT_TYPE.to_owned(), dq_sep);
    assert!(!matches_content_type(
        &ct_bad_sep,
        CspContentTypeFilter::HtmlOnly
    ));

    let skip_ci_eng: CspEngine = CspEngine::compile(
        CspConfig::default()
            .with_skip_if_present(true)
            .with_content_type_filter(CspContentTypeFilter::HtmlOnly),
    )
    .unwrap();
    let mut ci_ctx: Context = Context::default();
    set_req_path(&mut ci_ctx, "/p");
    ci_ctx
        .get_mut_response()
        .set_header("x-len12-xxxx", "v")
        .set_header("x-len23-xxxxxxxxxxxxxxx", "v")
        .set_header(CONTENT_TYPE, MIME_TEXT_HTML);
    let mut dq_ci: VecDeque<String> = VecDeque::new();
    dq_ci.push_back("default-src 'none'".to_owned());
    let _: Option<VecDeque<String>> = ci_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert("Content-Security-Policy".to_owned(), dq_ci.clone());
    assert!(!skip_ci_eng.apply_response(&mut ci_ctx));
    let mut exact_skip_ctx: Context = Context::default();
    set_req_path(&mut exact_skip_ctx, "/p");
    exact_skip_ctx
        .get_mut_response()
        .set_header(CONTENT_TYPE, MIME_TEXT_HTML)
        .set_header(CSP_HEADER, "default-src 'none'");
    assert!(!skip_ci_eng.apply_response(&mut exact_skip_ctx));
    let mut ci_noskip_ctx: Context = Context::default();
    set_req_path(&mut ci_noskip_ctx, "/p");
    let _: Option<VecDeque<String>> = ci_noskip_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert("Content-Security-Policy".to_owned(), dq_ci);
    assert!(static_eng.apply_response(&mut ci_noskip_ctx));

    let long_exempt: String = format!("/{}", "e".repeat(70));
    let mut ex_cfg: CspConfig = CspConfig::default()
        .with_exempt_path("/")
        .with_exempt_path(long_exempt.clone())
        .with_exempt_prefix("/ex")
        .with_exempt_prefix("/ex-longer")
        .with_route_rule(CspRouteRule::new("/rr"))
        .with_route_rule(CspRouteRule::new("/r2"))
        .with_route_rule(CspRouteRule::new("/rr-longer"))
        .with_route_rule(CspRouteRule::new("/"));
    for idx in 0..10usize {
        ex_cfg = ex_cfg.with_exempt_path(format!("/ex-item-{idx}"));
    }
    let ex_eng: CspEngine = CspEngine::compile(ex_cfg).unwrap();
    let mut root_ex: Context = Context::default();
    set_req_path(&mut root_ex, "/");
    assert_eq!(ex_eng.evaluate_request(&mut root_ex), CspDecision::Skipped);
    let mut long_ex_ctx: Context = Context::default();
    set_req_path(&mut long_ex_ctx, &long_exempt);
    assert_eq!(
        ex_eng.evaluate_request(&mut long_ex_ctx),
        CspDecision::Skipped
    );
    let mut miss_ex_ctx: Context = Context::default();
    set_req_path(&mut miss_ex_ctx, "/ex-item-z");
    assert_eq!(
        ex_eng.evaluate_request(&mut miss_ex_ctx),
        CspDecision::Continue
    );

    let root_pref_ex: CspEngine =
        CspEngine::compile(CspConfig::default().with_exempt_prefix("/")).unwrap();
    let mut rp_ctx: Context = Context::default();
    set_req_path(&mut rp_ctx, "/any");
    assert_eq!(
        root_pref_ex.evaluate_request(&mut rp_ctx),
        CspDecision::Skipped
    );

    let small_ex_eng: CspEngine = CspEngine::compile(
        CspConfig::default()
            .with_exempt_path("/ex1")
            .with_route_rule(CspRouteRule::new("/long-route")),
    )
    .unwrap();
    let mut sm_miss: Context = Context::default();
    set_req_path(&mut sm_miss, "/ex2");
    assert_eq!(
        small_ex_eng.evaluate_request(&mut sm_miss),
        CspDecision::Continue
    );
    let mut sm_len_miss: Context = Context::default();
    set_req_path(&mut sm_len_miss, "/ex123456");
    assert_eq!(
        small_ex_eng.evaluate_request(&mut sm_len_miss),
        CspDecision::Continue
    );
    let mut sm_short: Context = Context::default();
    set_req_path(&mut sm_short, "/a");
    assert_eq!(
        small_ex_eng.evaluate_request(&mut sm_short),
        CspDecision::Continue
    );
    assert!(CspPlugin::init(CspConfig::default().with_exempt_path("bad")).is_err());

    let mut two_seg_pol: CspPolicy = CspPolicy::empty().with_script_src("'self'");
    two_seg_pol.set_nonce_in_script_src(true);
    let two_seg_eng: CspEngine = CspEngine::compile(
        CspConfig::default()
            .with_skip_if_present(false)
            .with_policy(two_seg_pol),
    )
    .unwrap();
    let mut two_seg_ctx: Context = Context::default();
    set_req_path(&mut two_seg_ctx, "/two");
    two_seg_ctx
        .get_mut_response()
        .set_header(CONTENT_TYPE, MIME_TEXT_HTML);
    assert!(two_seg_eng.apply_response(&mut two_seg_ctx));
    assert!(two_seg_eng.apply_response(&mut two_seg_ctx));

    let ro_skip_eng: CspEngine = CspEngine::compile(
        CspConfig::default()
            .with_mode(CspMode::ReportOnly)
            .with_content_type_filter(CspContentTypeFilter::HtmlOnly)
            .with_skip_if_present(true)
            .with_policy(CspPolicy::default()),
    )
    .unwrap();
    let mut ro_plain: Context = Context::default();
    set_req_path(&mut ro_plain, "/ro");
    ro_plain
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/plain");
    assert!(!ro_skip_eng.apply_response(&mut ro_plain));
    let mut ro_fresh: Context = Context::default();
    set_req_path(&mut ro_fresh, "/ro");
    ro_fresh
        .get_mut_response()
        .set_header(CONTENT_TYPE, MIME_TEXT_HTML)
        .set_header("x-1234567890", "v")
        .set_header("x-012345678901234567890123456789012", "v");
    assert!(ro_skip_eng.apply_response(&mut ro_fresh));
    assert!(!ro_skip_eng.apply_response(&mut ro_fresh));
    let mut ro_ci: Context = Context::default();
    set_req_path(&mut ro_ci, "/ro");
    ro_ci
        .get_mut_response()
        .set_header(CONTENT_TYPE, MIME_TEXT_HTML)
        .set_header("Content-Security-Policy-Report-Only", "default-src 'none'");
    assert!(!ro_skip_eng.apply_response(&mut ro_ci));
    let ro_overwrite_eng: CspEngine = CspEngine::compile(
        CspConfig::default()
            .with_mode(CspMode::ReportOnly)
            .with_content_type_filter(CspContentTypeFilter::All)
            .with_skip_if_present(false)
            .with_policy(CspPolicy::default()),
    )
    .unwrap();
    assert!(ro_overwrite_eng.apply_response(&mut ro_ci));
    let mut ro_large: Context = Context::default();
    set_req_path(&mut ro_large, "/ro-big");
    for i in 0..20usize {
        ro_large
            .get_mut_response()
            .set_header(format!("x-ro-{i}"), "v");
    }
    ro_large
        .get_mut_response()
        .set_header(CONTENT_TYPE, MIME_TEXT_HTML);
    assert!(ro_skip_eng.apply_response(&mut ro_large));
    assert!(!ro_skip_eng.apply_response(&mut ro_large));
    assert!(ro_overwrite_eng.apply_response(&mut ro_large));

    assert!(parse_csp_violation_reports(b"123").is_none());
    assert!(parse_csp_violation_reports(b"[123]").is_none());
    assert!(parse_csp_violation_reports(b"{\"csp-report\":123}").is_none());
}
