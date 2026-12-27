use super::*;

fn add_req_header(req: &mut Request, name: &str, value: &str) {
    let mut vals: VecDeque<String> = req
        .get_mut_headers()
        .remove(name)
        .unwrap_or_else(|| VecDeque::with_capacity(1));
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(name.to_owned(), vals);
}

fn add_req_query(req: &mut Request, key: &str, value: Option<&str>) {
    let mut vals: VecDeque<String> = req
        .get_mut_querys()
        .remove(key)
        .unwrap_or_else(|| VecDeque::with_capacity(1));
    if let Some(v) = value {
        vals.push_back(v.to_owned());
    }
    let _: Option<VecDeque<String>> = req.get_mut_querys().insert(key.to_owned(), vals);
}

async fn make_connected_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (server_res, client_res): (io::Result<(TcpStream, SocketAddr)>, io::Result<TcpStream>) =
        tokio::join!(listener.accept(), TcpStream::connect(addr));
    let (server_tcp, _): (TcpStream, SocketAddr) = server_res.unwrap();
    let client_tcp: TcpStream = client_res.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client_tcp)
}

async fn read_wire_response(mut client: TcpStream) -> String {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk: [u8; 512] = [0u8; 512];
    let n: usize = client.read(&mut chunk).await.unwrap();
    buf.extend_from_slice(&chunk[..n]);
    from_utf8(&buf).unwrap().to_owned()
}

#[test]
fn test_simd_ctl_scanners_and_helpers() {
    assert!(!has_forbidden_header_ctl(b"short-clean\tok"));
    assert!(has_forbidden_header_ctl(b"bad\x00nul"));
    assert!(has_forbidden_header_ctl(b"bad\rcr"));
    assert!(has_forbidden_header_ctl(b"bad\nlf"));
    assert!(has_forbidden_header_ctl(b"bad\x7fdel"));
    assert!(!has_forbidden_header_ctl(
        b"0123456789abcdef\t0123456789abcdef-clean"
    ));
    assert!(has_forbidden_header_ctl(
        b"01234567\r89abcdef0123456789abcdef"
    ));
    assert!(has_forbidden_header_ctl(
        b"0123456789abcdef01234567\x7f89abcdef"
    ));
    assert!(has_forbidden_header_ctl(
        b"0123456789abcdef0123456789abcdef\n"
    ));

    assert!(!has_forbidden_uri_ctl(b"/api/v1/ok"));
    assert!(has_forbidden_uri_ctl(b"/api bad"));
    assert!(has_forbidden_uri_ctl(b"/api\r\n"));
    assert!(has_forbidden_uri_ctl(b"/api\x7f"));
    assert!(!has_forbidden_uri_ctl(
        b"/api/v1/very-long-clean-request-path/items/42"
    ));
    assert!(has_forbidden_uri_ctl(
        b"/api/v1/very long space inside sixteen bytes"
    ));
    assert!(has_forbidden_uri_ctl(
        b"/api/v1/sixteen-clean-bytes-then\x7fdel"
    ));
    assert!(has_forbidden_uri_ctl(
        b"/api/v1/sixteen-clean-bytes-tail-is-bad\n"
    ));

    assert_eq!(normalize_config_path(" /api/v1/ ").unwrap(), "/api/v1");
    assert_eq!(normalize_config_path("/").unwrap(), "/");
    let multi_slash: String = "/".repeat(3);
    assert_eq!(normalize_config_path(&multi_slash).unwrap(), "/");
    assert!(normalize_config_path("").is_err());
    assert!(normalize_config_path("api/no-slash").is_err());
    assert!(normalize_config_path("/bad space").is_err());
    assert!(normalize_config_path("/bad\x7f").is_err());
    let oversized_path: String = format!("/{}", "a".repeat(MAX_PATH_LEN));
    assert!(normalize_config_path(&oversized_path).is_err());

    assert_eq!(
        normalize_header_name(" Authorization ").unwrap(),
        "authorization"
    );
    assert!(normalize_header_name("").is_err());
    assert!(normalize_header_name("Bad Header").is_err());
    let oversized_hdr: String = "x".repeat(MAX_CONFIG_NAME_LEN + 1);
    assert!(normalize_header_name(&oversized_hdr).is_err());

    let mut num_buf: MaybeUninit<[u8; USIZE_STACK_BUF_LEN]> = MaybeUninit::uninit();
    assert_eq!(format_usize_stack(0, &mut num_buf), "0");
    assert_eq!(format_usize_stack(7, &mut num_buf), "7");
    assert_eq!(format_usize_stack(42, &mut num_buf), "42");
    assert_eq!(format_usize_stack(105, &mut num_buf), "105");
    assert_eq!(format_usize_stack(12345, &mut num_buf), "12345");
    assert_eq!(
        format_usize_stack(usize::MAX, &mut num_buf),
        usize::MAX.to_string()
    );

    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/api", "/api"));
    assert!(path_matches_prefix("/api/v1", "/api"));
    assert!(!path_matches_prefix("/api2", "/api"));
    assert!(!path_matches_prefix("/ap", "/api"));
    assert!(!path_matches_prefix("/apx", "/api"));

    let e1: HeaderSizeGuardError = HeaderSizeGuardError::InvalidPath("bad".to_owned());
    let e2: HeaderSizeGuardError = HeaderSizeGuardError::InvalidHeaderName("bad:".to_owned());
    let e3: HeaderSizeGuardError = HeaderSizeGuardError::AlreadyInitialized;
    assert!(e1.to_string().contains("bad"));
    assert!(e2.to_string().contains("bad:"));
    assert!(e3.to_string().contains("already initialized"));

    assert_eq!(
        HeaderSizeGuardViolation::HeaderCountExceeded.status_code(),
        431
    );
    assert_eq!(
        HeaderSizeGuardViolation::HeaderNameTooLong.status_code(),
        431
    );
    assert_eq!(
        HeaderSizeGuardViolation::HeaderValueTooLong.status_code(),
        431
    );
    assert_eq!(
        HeaderSizeGuardViolation::TotalHeaderBytesExceeded.status_code(),
        431
    );
    assert_eq!(
        HeaderSizeGuardViolation::CookieBytesExceeded.status_code(),
        431
    );
    assert_eq!(HeaderSizeGuardViolation::UriTooLong.status_code(), 414);
    assert_eq!(HeaderSizeGuardViolation::QueryTooLong.status_code(), 414);
    assert_eq!(
        HeaderSizeGuardViolation::ControlCharDetected.status_code(),
        400
    );

    assert_eq!(action_header_label(HeaderSizeGuardAction::Allowed), "allow");
    assert_eq!(
        action_header_label(HeaderSizeGuardAction::Monitored),
        "monitor"
    );
    assert_eq!(
        action_header_label(HeaderSizeGuardAction::Rejected),
        "reject"
    );
    assert_eq!(
        action_header_label(HeaderSizeGuardAction::Bypassed),
        "bypass"
    );
}

#[test]
fn test_presets_builders_compilation_and_debug() {
    let std_cfg: HeaderSizeGuardConfig = HeaderSizeGuardConfig::default();
    assert!(std_cfg.get_enabled());
    assert!(!std_cfg.get_monitor_only());
    assert_eq!(std_cfg.get_max_header_count(), DEFAULT_MAX_HEADER_COUNT);

    let strict_cfg: HeaderSizeGuardConfig =
        HeaderSizeGuardConfig::from_preset(HeaderSizeGuardPreset::StrictEdge);
    assert_eq!(strict_cfg.get_max_header_count(), STRICT_MAX_HEADER_COUNT);
    assert!(strict_cfg.get_emit_diagnostic_headers());

    let web_cfg: HeaderSizeGuardConfig =
        HeaderSizeGuardConfig::from_preset(HeaderSizeGuardPreset::LargeCookieWeb);
    assert_eq!(web_cfg.get_max_cookie_bytes(), LARGE_WEB_MAX_COOKIE_BYTES);

    let audit_cfg: HeaderSizeGuardConfig =
        HeaderSizeGuardConfig::from_preset(HeaderSizeGuardPreset::AuditOnly);
    assert!(audit_cfg.get_monitor_only());
    assert!(audit_cfg.get_emit_diagnostic_headers());

    let disabled_cfg: HeaderSizeGuardConfig =
        HeaderSizeGuardConfig::from_preset(HeaderSizeGuardPreset::Disabled);
    assert!(!disabled_cfg.get_enabled());

    let custom_rule: HeaderSizeGuardPathRule = HeaderSizeGuardPathRule::new("/api/auth")
        .with_monitor_only(false)
        .with_max_header_count(10)
        .with_max_header_name_bytes(32)
        .with_max_header_value_bytes(256)
        .with_max_total_header_bytes(1024)
        .with_max_cookie_bytes(128)
        .with_max_uri_bytes(512)
        .with_max_query_bytes(256)
        .with_reject_control_chars(true);

    let cfg: HeaderSizeGuardConfig = HeaderSizeGuardConfig::default()
        .with_enabled(true)
        .with_monitor_only(false)
        .with_max_header_count(20)
        .with_max_header_name_bytes(64)
        .with_max_header_value_bytes(512)
        .with_max_total_header_bytes(2048)
        .with_max_cookie_bytes(256)
        .with_max_uri_bytes(1024)
        .with_max_query_bytes(512)
        .with_reject_control_chars(true)
        .with_exempt_header("Authorization")
        .with_exempt_header("authorization")
        .with_emit_diagnostic_headers(true)
        .with_path_rule(custom_rule)
        .with_path_rule(HeaderSizeGuardPathRule::disabled("/bypass-rule"))
        .with_excluded_path("/healthz")
        .with_excluded_path("/healthz")
        .with_excluded_prefix("/static")
        .with_excluded_prefix("/static");
    let engine: HeaderSizeGuardEngine = HeaderSizeGuardEngine::compile(cfg).unwrap();
    let dbg: String = format!("{engine:?}");
    assert!(dbg.contains("HeaderSizeGuardEngine"));
    assert!(dbg.contains("exempt_header_count: 1"));

    let mut large_cfg: HeaderSizeGuardConfig = HeaderSizeGuardConfig::default();
    for i in 0..10usize {
        large_cfg = large_cfg
            .with_exempt_header(format!("x-exempt-{i}"))
            .with_excluded_path(format!("/excluded-{i}"));
    }
    let large_engine: HeaderSizeGuardEngine = HeaderSizeGuardEngine::compile(large_cfg).unwrap();
    let large_dbg: String = format!("{large_engine:?}");
    assert!(large_dbg.contains("exempt_header_count: 10"));
    assert!(large_engine.is_path_excluded("/excluded-5"));
    assert!(!large_engine.is_path_excluded("/e-not-in-set"));
    assert!(!large_engine.is_path_excluded("/"));
    assert!(!large_engine.is_path_excluded("/other"));

    let bad_rule_cfg: HeaderSizeGuardConfig =
        HeaderSizeGuardConfig::default().with_path_rule(HeaderSizeGuardPathRule::new("no-slash"));
    assert!(HeaderSizeGuardEngine::compile(bad_rule_cfg).is_err());

    let bad_hdr_cfg: HeaderSizeGuardConfig =
        HeaderSizeGuardConfig::default().with_exempt_header("bad header");
    assert!(HeaderSizeGuardEngine::compile(bad_hdr_cfg).is_err());

    let bad_excl_cfg: HeaderSizeGuardConfig =
        HeaderSizeGuardConfig::default().with_excluded_path("no-slash");
    assert!(HeaderSizeGuardEngine::compile(bad_excl_cfg).is_err());

    let bad_pre_cfg: HeaderSizeGuardConfig =
        HeaderSizeGuardConfig::default().with_excluded_prefix("no-slash");
    assert!(HeaderSizeGuardEngine::compile(bad_pre_cfg).is_err());
}

#[test]
fn test_all_budget_violations_exemptions_path_rules_and_monitor_mode() {
    let cfg: HeaderSizeGuardConfig = HeaderSizeGuardConfig::default()
        .with_max_header_count(4)
        .with_max_header_name_bytes(16)
        .with_max_header_value_bytes(32)
        .with_max_total_header_bytes(256)
        .with_max_cookie_bytes(24)
        .with_max_uri_bytes(64)
        .with_max_query_bytes(32)
        .with_exempt_header("Authorization")
        .with_path_rule(
            HeaderSizeGuardPathRule::new("/api/strict")
                .with_max_header_count(2)
                .with_max_cookie_bytes(10),
        )
        .with_path_rule(HeaderSizeGuardPathRule::new("/api/audit").with_monitor_only(true))
        .with_path_rule(HeaderSizeGuardPathRule::disabled("/api/disabled"))
        .with_path_rule(
            HeaderSizeGuardPathRule::new("/api/no-ctl")
                .with_reject_control_chars(false)
                .with_max_header_count(0)
                .with_max_header_name_bytes(0)
                .with_max_header_value_bytes(0)
                .with_max_total_header_bytes(0)
                .with_max_cookie_bytes(0)
                .with_max_uri_bytes(0)
                .with_max_query_bytes(0),
        )
        .with_excluded_path("/healthz")
        .with_excluded_prefix("/static");
    let engine: HeaderSizeGuardEngine = HeaderSizeGuardEngine::compile(cfg).unwrap();

    let mut clean: Request = Request::default();
    clean.set_path("/v1/ok".to_owned());
    add_req_header(&mut clean, "host", "example.com");
    add_req_header(&mut clean, "cookie", "sid=12345");
    add_req_header(
        &mut clean,
        "authorization",
        "Bearer 0123456789012345678901234567890123456789",
    );
    add_req_query(&mut clean, "flag", None);
    add_req_query(&mut clean, "page", Some("1"));
    let clean_sum: HeaderBudgetSummary = engine.evaluate_request(&clean);
    assert_eq!(clean_sum.get_action(), HeaderSizeGuardAction::Allowed);
    assert_eq!(clean_sum.get_violation(), None);
    assert_eq!(clean_sum.get_header_count(), 3);
    assert_eq!(clean_sum.get_cookie_bytes(), 9);
    assert!(clean_sum.get_total_header_bytes() > 0);
    assert!(clean_sum.get_uri_bytes() > 6);
    assert!(clean_sum.get_query_bytes() > 0);
    assert!(engine.is_path_excluded("/static/app.js"));
    assert!(!engine.is_path_excluded("/status"));

    let mut excl_exact: Request = Request::default();
    excl_exact.set_path("/healthz".to_owned());
    assert_eq!(
        engine.evaluate_request(&excl_exact).get_action(),
        HeaderSizeGuardAction::Bypassed
    );

    let mut excl_pre: Request = Request::default();
    excl_pre.set_path("/static/app.js".to_owned());
    assert_eq!(
        engine.evaluate_request(&excl_pre).get_action(),
        HeaderSizeGuardAction::Bypassed
    );

    let mut disabled_req: Request = Request::default();
    disabled_req.set_path("/api/disabled/page".to_owned());
    assert_eq!(
        engine.evaluate_request(&disabled_req).get_action(),
        HeaderSizeGuardAction::Bypassed
    );

    let mut too_many_hdrs: Request = Request::default();
    too_many_hdrs.set_path("/v1/items".to_owned());
    for i in 0..5usize {
        add_req_header(&mut too_many_hdrs, &format!("x-h-{i}"), "ok");
    }
    let s_count: HeaderBudgetSummary = engine.evaluate_request(&too_many_hdrs);
    assert_eq!(s_count.get_action(), HeaderSizeGuardAction::Rejected);
    assert_eq!(
        s_count.get_violation(),
        Some(HeaderSizeGuardViolation::HeaderCountExceeded)
    );

    let mut long_name: Request = Request::default();
    long_name.set_path("/v1/items".to_owned());
    add_req_header(&mut long_name, "x-very-long-header-name-over-limit", "v");
    assert_eq!(
        engine.evaluate_request(&long_name).get_violation(),
        Some(HeaderSizeGuardViolation::HeaderNameTooLong)
    );

    let mut long_val: Request = Request::default();
    long_val.set_path("/v1/items".to_owned());
    add_req_header(&mut long_val, "x-custom", &"v".repeat(40));
    assert_eq!(
        engine.evaluate_request(&long_val).get_violation(),
        Some(HeaderSizeGuardViolation::HeaderValueTooLong)
    );

    let mut long_cookie: Request = Request::default();
    long_cookie.set_path("/v1/items".to_owned());
    add_req_header(&mut long_cookie, "cookie", "session=12345678901234567890");
    assert_eq!(
        engine.evaluate_request(&long_cookie).get_violation(),
        Some(HeaderSizeGuardViolation::CookieBytesExceeded)
    );

    let mut total_over: Request = Request::default();
    total_over.set_path("/v1/items".to_owned());
    add_req_header(&mut total_over, "authorization", &"a".repeat(250));
    assert_eq!(
        engine.evaluate_request(&total_over).get_violation(),
        Some(HeaderSizeGuardViolation::TotalHeaderBytesExceeded)
    );

    let mut long_uri: Request = Request::default();
    long_uri.set_path(format!("/{}", "p".repeat(70)));
    assert_eq!(
        engine.evaluate_request(&long_uri).get_violation(),
        Some(HeaderSizeGuardViolation::UriTooLong)
    );

    let mut long_query: Request = Request::default();
    long_query.set_path("/v1".to_owned());
    add_req_query(&mut long_query, "q", Some(&"x".repeat(40)));
    assert_eq!(
        engine.evaluate_request(&long_query).get_violation(),
        Some(HeaderSizeGuardViolation::QueryTooLong)
    );

    let mut ctl_path: Request = Request::default();
    ctl_path.set_path("/v1/bad\rpath".to_owned());
    assert_eq!(
        engine.evaluate_request(&ctl_path).get_violation(),
        Some(HeaderSizeGuardViolation::ControlCharDetected)
    );

    let mut ctl_qkey: Request = Request::default();
    ctl_qkey.set_path("/v1/ok".to_owned());
    add_req_query(&mut ctl_qkey, "bad\nkey", Some("1"));
    assert_eq!(
        engine.evaluate_request(&ctl_qkey).get_violation(),
        Some(HeaderSizeGuardViolation::ControlCharDetected)
    );

    let mut ctl_qval: Request = Request::default();
    ctl_qval.set_path("/v1/ok".to_owned());
    add_req_query(&mut ctl_qval, "k", Some("bad\x00val"));
    assert_eq!(
        engine.evaluate_request(&ctl_qval).get_violation(),
        Some(HeaderSizeGuardViolation::ControlCharDetected)
    );

    let mut ctl_hname: Request = Request::default();
    ctl_hname.set_path("/v1/ok".to_owned());
    add_req_header(&mut ctl_hname, "x-bad\r", "v");
    assert_eq!(
        engine.evaluate_request(&ctl_hname).get_violation(),
        Some(HeaderSizeGuardViolation::ControlCharDetected)
    );

    let mut ctl_hval: Request = Request::default();
    ctl_hval.set_path("/v1/ok".to_owned());
    add_req_header(&mut ctl_hval, "x-ok", "bad\nvalue");
    assert_eq!(
        engine.evaluate_request(&ctl_hval).get_violation(),
        Some(HeaderSizeGuardViolation::ControlCharDetected)
    );

    let mut strict_req: Request = Request::default();
    strict_req.set_path("/api/strict/login".to_owned());
    add_req_header(&mut strict_req, "cookie", "12345678901");
    assert_eq!(
        engine.evaluate_request(&strict_req).get_violation(),
        Some(HeaderSizeGuardViolation::CookieBytesExceeded)
    );

    let mut audit_req: Request = Request::default();
    audit_req.set_path("/api/audit/items".to_owned());
    add_req_header(&mut audit_req, "x-custom", &"v".repeat(40));
    let audit_sum: HeaderBudgetSummary = engine.evaluate_request(&audit_req);
    assert_eq!(audit_sum.get_action(), HeaderSizeGuardAction::Monitored);
    assert_eq!(
        audit_sum.get_violation(),
        Some(HeaderSizeGuardViolation::HeaderValueTooLong)
    );

    let mut no_ctl_req: Request = Request::default();
    no_ctl_req.set_path("/api/no-ctl/bad space".to_owned());
    add_req_query(&mut no_ctl_req, "bad\nkey", Some("bad\nval"));
    add_req_header(
        &mut no_ctl_req,
        "cookie",
        "session=1234567890123456789012345",
    );
    add_req_header(&mut no_ctl_req, "x-huge-name-is-ok-here", "bad\nval");
    assert_eq!(
        engine.evaluate_request(&no_ctl_req).get_action(),
        HeaderSizeGuardAction::Allowed
    );
    let mut prior_viol_req: Request = Request::default();
    prior_viol_req.set_path("/v1/bad\rpath".to_owned());
    add_req_header(&mut prior_viol_req, "x-ok", "v");
    assert_eq!(
        engine.evaluate_request(&prior_viol_req).get_violation(),
        Some(HeaderSizeGuardViolation::ControlCharDetected)
    );

    let root_rule_cfg: HeaderSizeGuardConfig = HeaderSizeGuardConfig::default()
        .with_path_rule(HeaderSizeGuardPathRule::new("/").with_max_header_count(1))
        .with_excluded_prefix("/");
    let root_engine: HeaderSizeGuardEngine = HeaderSizeGuardEngine::compile(root_rule_cfg).unwrap();
    let mut root_req: Request = Request::default();
    root_req.set_path("/a".to_owned());
    assert_eq!(
        root_engine.evaluate_request(&root_req).get_action(),
        HeaderSizeGuardAction::Bypassed
    );

    let root_only_rule_cfg: HeaderSizeGuardConfig = HeaderSizeGuardConfig::default()
        .with_path_rule(HeaderSizeGuardPathRule::new("/").with_max_header_count(1));
    let root_only_engine: HeaderSizeGuardEngine =
        HeaderSizeGuardEngine::compile(root_only_rule_cfg).unwrap();
    let mut r2: Request = Request::default();
    r2.set_path("/x".to_owned());
    add_req_header(&mut r2, "a", "1");
    add_req_header(&mut r2, "b", "2");
    assert_eq!(
        root_only_engine.evaluate_request(&r2).get_violation(),
        Some(HeaderSizeGuardViolation::HeaderCountExceeded)
    );

    let mut many_exempt_cfg: HeaderSizeGuardConfig =
        HeaderSizeGuardConfig::default().with_max_header_value_bytes(4);
    for i in 0..10usize {
        many_exempt_cfg = many_exempt_cfg.with_exempt_header(format!("x-ex-{i}"));
    }
    let many_exempt_engine: HeaderSizeGuardEngine =
        HeaderSizeGuardEngine::compile(many_exempt_cfg).unwrap();
    let mut ex_req: Request = Request::default();
    ex_req.set_path("/ok".to_owned());
    add_req_header(&mut ex_req, "x-ex-5", "0123456789");
    assert_eq!(
        many_exempt_engine.evaluate_request(&ex_req).get_action(),
        HeaderSizeGuardAction::Allowed
    );

    let no_exempt_cfg: HeaderSizeGuardConfig =
        HeaderSizeGuardConfig::default().with_max_header_value_bytes(4);
    let no_exempt_engine: HeaderSizeGuardEngine =
        HeaderSizeGuardEngine::compile(no_exempt_cfg).unwrap();
    assert_eq!(
        no_exempt_engine.evaluate_request(&ex_req).get_violation(),
        Some(HeaderSizeGuardViolation::HeaderValueTooLong)
    );
}

#[test]
fn test_context_slot_reuse_large_maps_and_response_diagnostics() {
    let mut ctx: Context = Context::default();
    assert!(read_budget_summary(&ctx).is_none());
    assert!(take_guard_reject(&mut ctx).is_none());

    let s1: HeaderBudgetSummary = HeaderBudgetSummary {
        header_count: 2,
        total_header_bytes: 40,
        cookie_bytes: 0,
        uri_bytes: 4,
        query_bytes: 0,
        action: HeaderSizeGuardAction::Allowed,
        violation: None,
    };
    store_budget_summary(&mut ctx, s1);
    assert_eq!(read_budget_summary(&ctx), Some(s1));

    let s2: HeaderBudgetSummary = HeaderBudgetSummary {
        header_count: 3,
        total_header_bytes: 99,
        ..s1
    };
    store_budget_summary(&mut ctx, s2);
    assert_eq!(read_budget_summary(&ctx), Some(s2));

    let pinned: ArcAnySendSync = Arc::clone(
        ctx.get_attributes()
            .get(ATTR_HEADER_BUDGET_SUMMARY_MAP_KEY)
            .unwrap(),
    );
    store_budget_summary(&mut ctx, s1);
    assert_eq!(read_budget_summary(&ctx), Some(s1));
    drop(pinned);

    stash_guard_reject(&mut ctx, HeaderSizeGuardViolation::UriTooLong);
    stash_guard_reject(&mut ctx, HeaderSizeGuardViolation::ControlCharDetected);
    assert_eq!(
        take_guard_reject(&mut ctx),
        Some(HeaderSizeGuardViolation::ControlCharDetected)
    );
    assert!(take_guard_reject(&mut ctx).is_none());

    let pinned_rej: ArcAnySendSync = Arc::clone(
        ctx.get_attributes()
            .get(ATTR_HEADER_GUARD_REJECT_MAP_KEY)
            .unwrap(),
    );
    stash_guard_reject(&mut ctx, HeaderSizeGuardViolation::CookieBytesExceeded);
    drop(pinned_rej);
    assert_eq!(
        take_guard_reject(&mut ctx),
        Some(HeaderSizeGuardViolation::CookieBytesExceeded)
    );

    let mut large_ctx: Context = Context::default();
    for i in 0..20usize {
        large_ctx.set_attribute(format!("k_{i}"), i);
    }
    assert!(read_budget_summary(&large_ctx).is_none());
    store_budget_summary(&mut large_ctx, s1);
    assert_eq!(read_budget_summary(&large_ctx), Some(s1));
    stash_guard_reject(&mut large_ctx, HeaderSizeGuardViolation::QueryTooLong);
    assert_eq!(
        take_guard_reject(&mut large_ctx),
        Some(HeaderSizeGuardViolation::QueryTooLong)
    );

    let mut wrong_type_ctx: Context = Context::default();
    wrong_type_ctx.set_attribute("other_key", 1u32);
    assert!(read_budget_summary(&wrong_type_ctx).is_none());
    wrong_type_ctx
        .get_mut_attributes()
        .insert(ATTR_HEADER_BUDGET_SUMMARY_MAP_KEY.to_owned(), Arc::new(1u8));
    store_budget_summary(&mut wrong_type_ctx, s1);
    assert_eq!(read_budget_summary(&wrong_type_ctx), Some(s1));
    wrong_type_ctx
        .get_mut_attributes()
        .insert(ATTR_HEADER_GUARD_REJECT_MAP_KEY.to_owned(), Arc::new(1u8));
    assert!(take_guard_reject(&mut wrong_type_ctx).is_none());
    stash_guard_reject(&mut wrong_type_ctx, HeaderSizeGuardViolation::UriTooLong);
    let shared_rej: ArcAnySendSync = Arc::clone(
        wrong_type_ctx
            .get_attributes()
            .get(ATTR_HEADER_GUARD_REJECT_MAP_KEY)
            .unwrap(),
    );
    assert!(take_guard_reject(&mut wrong_type_ctx).is_none());
    drop(shared_rej);
    assert_eq!(
        take_guard_reject(&mut wrong_type_ctx),
        Some(HeaderSizeGuardViolation::UriTooLong)
    );

    let disabled_diag_engine: HeaderSizeGuardEngine =
        HeaderSizeGuardEngine::compile(HeaderSizeGuardConfig::default()).unwrap();
    assert!(!disabled_diag_engine.process_response_sync(&mut ctx));

    let diag_engine: HeaderSizeGuardEngine = HeaderSizeGuardEngine::compile(
        HeaderSizeGuardConfig::default().with_emit_diagnostic_headers(true),
    )
    .unwrap();
    let mut empty_ctx: Context = Context::default();
    assert!(!diag_engine.process_response_sync(&mut empty_ctx));

    assert!(diag_engine.process_response_sync(&mut ctx));
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_X_HEADER_BUDGET_USED)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("40")
    );
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_X_HEADER_GUARD_ACTION)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("allow")
    );

    store_budget_summary(&mut ctx, s2);
    assert!(diag_engine.process_response_sync(&mut ctx));
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_X_HEADER_BUDGET_USED)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("99")
    );

    let mut resp_empty_deque: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_empty_deque
        .get_mut_headers()
        .insert(HEADER_X_HEADER_BUDGET_USED.to_owned(), VecDeque::new());
    upsert_diagnostic_headers_fast(&mut resp_empty_deque, "77", ACTION_LABEL_ALLOW);
    assert_eq!(
        resp_empty_deque
            .get_headers()
            .get(HEADER_X_HEADER_BUDGET_USED)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("77")
    );

    let mut resp_large: Response = Response::default();
    for i in 0..20usize {
        resp_large.set_header(format!("x-extra-{i}"), "1");
    }
    upsert_diagnostic_headers_fast(&mut resp_large, "88", ACTION_LABEL_ALLOW);
    assert_eq!(
        resp_large
            .get_headers()
            .get(HEADER_X_HEADER_BUDGET_USED)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("88")
    );
}

#[tokio::test]
async fn test_frozen_wire_h2_head_and_global_hooks() {
    assert!(HeaderSizeGuardPlugin::get().is_none());
    assert!(HeaderSizeGuardPlugin::metrics().is_none());
    let (mut uninit_stream, _uninit_client): (Stream, TcpStream) = make_connected_pair().await;
    let mut uninit_ctx: Context = Context::default();
    assert_eq!(
        HeaderSizeGuardRequestHook::try_handle_sync(&mut uninit_stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let uninit_req_hook: HeaderSizeGuardRequestHook =
        HeaderSizeGuardRequestHook::new(&mut uninit_stream, &mut uninit_ctx).await;
    assert_eq!(
        uninit_req_hook
            .handle(&mut uninit_stream, &mut uninit_ctx)
            .await,
        Status::Continue
    );
    assert_eq!(
        HeaderSizeGuardResponseHook::try_handle_sync(&mut uninit_stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let uninit_resp_hook: HeaderSizeGuardResponseHook =
        HeaderSizeGuardResponseHook::new(&mut uninit_stream, &mut uninit_ctx).await;
    assert_eq!(
        uninit_resp_hook
            .handle(&mut uninit_stream, &mut uninit_ctx)
            .await,
        Status::Continue
    );

    let cfg: HeaderSizeGuardConfig = HeaderSizeGuardConfig::default()
        .with_max_header_count(2)
        .with_max_uri_bytes(32)
        .with_emit_diagnostic_headers(true)
        .with_path_rule(HeaderSizeGuardPathRule::new("/audit").with_monitor_only(true))
        .with_excluded_path("/healthz");
    let engine: HeaderSizeGuardEngine = HeaderSizeGuardPlugin::init(cfg.clone()).unwrap();
    assert!(matches!(
        HeaderSizeGuardPlugin::init(cfg),
        Err(HeaderSizeGuardError::AlreadyInitialized)
    ));
    assert!(HeaderSizeGuardPlugin::get().is_some());

    let (mut stream_ok, _client_ok): (Stream, TcpStream) = make_connected_pair().await;
    let mut ctx_ok: Context = Context::default();
    ctx_ok.get_mut_request().set_path("/ok".to_owned());
    add_req_header(ctx_ok.get_mut_request(), "host", "example.com");
    assert_eq!(
        HeaderSizeGuardRequestHook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert_eq!(
        HeaderSizeGuardPlugin::summary(&ctx_ok).map(|s: HeaderBudgetSummary| s.get_action()),
        Some(HeaderSizeGuardAction::Allowed)
    );
    assert_eq!(
        HeaderSizeGuardResponseHook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    let resp_hook: HeaderSizeGuardResponseHook =
        HeaderSizeGuardResponseHook::new(&mut stream_ok, &mut ctx_ok).await;
    assert_eq!(
        resp_hook.handle(&mut stream_ok, &mut ctx_ok).await,
        Status::Continue
    );

    let (mut stream_direct_ok, _client_direct_ok): (Stream, TcpStream) =
        make_connected_pair().await;
    let mut ctx_direct_ok: Context = Context::default();
    ctx_direct_ok.get_mut_request().set_path("/ok".to_owned());
    let req_hook_ok: HeaderSizeGuardRequestHook =
        HeaderSizeGuardRequestHook::new(&mut stream_direct_ok, &mut ctx_direct_ok).await;
    assert_eq!(
        req_hook_ok
            .handle(&mut stream_direct_ok, &mut ctx_direct_ok)
            .await,
        Status::Continue
    );

    let (mut stream_431, client_431): (Stream, TcpStream) = make_connected_pair().await;
    let mut ctx_431: Context = Context::default();
    ctx_431.get_mut_request().set_version(HttpVersion::Http1_1);
    ctx_431.get_mut_request().set_path("/api".to_owned());
    add_req_header(ctx_431.get_mut_request(), "a", "1");
    add_req_header(ctx_431.get_mut_request(), "b", "2");
    add_req_header(ctx_431.get_mut_request(), "c", "3");
    assert_eq!(
        HeaderSizeGuardRequestHook::try_handle_sync(&mut stream_431, &mut ctx_431),
        None
    );
    let hook_431: HeaderSizeGuardRequestHook =
        HeaderSizeGuardRequestHook::new(&mut stream_431, &mut ctx_431).await;
    assert_eq!(
        hook_431.handle(&mut stream_431, &mut ctx_431).await,
        Status::Reject
    );
    let wire_431: String = read_wire_response(client_431).await;
    assert!(wire_431.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"));
    assert!(wire_431.contains(DEFAULT_REJECT_431_BODY));

    let (mut stream_431_head, client_431_head): (Stream, TcpStream) = make_connected_pair().await;
    let mut ctx_431_head: Context = Context::default();
    ctx_431_head
        .get_mut_request()
        .set_version(HttpVersion::Http1_1);
    ctx_431_head.get_mut_request().set_method(Method::Head);
    ctx_431_head.get_mut_request().set_path("/api".to_owned());
    add_req_header(ctx_431_head.get_mut_request(), "a", "1");
    add_req_header(ctx_431_head.get_mut_request(), "b", "2");
    add_req_header(ctx_431_head.get_mut_request(), "c", "3");
    let hook_431_head: HeaderSizeGuardRequestHook =
        HeaderSizeGuardRequestHook::new(&mut stream_431_head, &mut ctx_431_head).await;
    assert_eq!(
        hook_431_head
            .handle(&mut stream_431_head, &mut ctx_431_head)
            .await,
        Status::Reject
    );
    let wire_431_h: String = read_wire_response(client_431_head).await;
    assert!(wire_431_h.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"));
    assert!(wire_431_h.ends_with("\r\n\r\n"));

    let (mut stream_414, client_414): (Stream, TcpStream) = make_connected_pair().await;
    let mut ctx_414: Context = Context::default();
    ctx_414.get_mut_request().set_version(HttpVersion::Http1_1);
    ctx_414
        .get_mut_request()
        .set_path("/this-path-exceeds-thirty-two-bytes-budget".to_owned());
    let hook_414: HeaderSizeGuardRequestHook =
        HeaderSizeGuardRequestHook::new(&mut stream_414, &mut ctx_414).await;
    assert_eq!(
        hook_414.handle(&mut stream_414, &mut ctx_414).await,
        Status::Reject
    );
    let wire_414: String = read_wire_response(client_414).await;
    assert!(wire_414.starts_with("HTTP/1.1 414 URI Too Long\r\n"));
    assert!(wire_414.contains(DEFAULT_REJECT_414_BODY));

    let (mut stream_414_head, client_414_head): (Stream, TcpStream) = make_connected_pair().await;
    let mut ctx_414_head: Context = Context::default();
    ctx_414_head
        .get_mut_request()
        .set_version(HttpVersion::Http1_1);
    ctx_414_head.get_mut_request().set_method(Method::Head);
    ctx_414_head
        .get_mut_request()
        .set_path("/this-path-exceeds-thirty-two-bytes-budget".to_owned());
    engine
        .send_rejection(
            &mut stream_414_head,
            &mut ctx_414_head,
            HeaderSizeGuardViolation::UriTooLong,
        )
        .await;
    let wire_414_h: String = read_wire_response(client_414_head).await;
    assert!(wire_414_h.starts_with("HTTP/1.1 414 URI Too Long\r\n"));
    assert!(wire_414_h.ends_with("\r\n\r\n"));

    let (mut stream_400, client_400): (Stream, TcpStream) = make_connected_pair().await;
    let mut ctx_400: Context = Context::default();
    ctx_400.get_mut_request().set_version(HttpVersion::Http1_1);
    ctx_400.get_mut_request().set_path("/bad\nctl".to_owned());
    let hook_400: HeaderSizeGuardRequestHook =
        HeaderSizeGuardRequestHook::new(&mut stream_400, &mut ctx_400).await;
    assert_eq!(
        hook_400.handle(&mut stream_400, &mut ctx_400).await,
        Status::Reject
    );
    let wire_400: String = read_wire_response(client_400).await;
    assert!(wire_400.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(wire_400.contains(DEFAULT_REJECT_400_BODY));

    let (mut stream_400_head, client_400_head): (Stream, TcpStream) = make_connected_pair().await;
    let mut ctx_400_head: Context = Context::default();
    ctx_400_head
        .get_mut_request()
        .set_version(HttpVersion::Http1_1);
    ctx_400_head.get_mut_request().set_method(Method::Head);
    engine
        .send_rejection(
            &mut stream_400_head,
            &mut ctx_400_head,
            HeaderSizeGuardViolation::ControlCharDetected,
        )
        .await;
    let wire_400_h: String = read_wire_response(client_400_head).await;
    assert!(wire_400_h.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(wire_400_h.ends_with("\r\n\r\n"));

    let (mut stream_h2, _client_h2): (Stream, TcpStream) = make_connected_pair().await;
    let mut ctx_h2: Context = Context::default();
    ctx_h2.get_mut_request().set_version(HttpVersion::Http2);
    ctx_h2.get_mut_request().set_path("/api".to_owned());
    engine
        .send_rejection(
            &mut stream_h2,
            &mut ctx_h2,
            HeaderSizeGuardViolation::HeaderCountExceeded,
        )
        .await;
    assert_eq!(ctx_h2.get_response().get_status_code(), 431);

    let (mut stream_h2_head, _client_h2_head): (Stream, TcpStream) = make_connected_pair().await;
    let mut ctx_h2_head: Context = Context::default();
    ctx_h2_head
        .get_mut_request()
        .set_version(HttpVersion::Http2);
    ctx_h2_head.get_mut_request().set_method(Method::Head);
    engine
        .send_rejection(
            &mut stream_h2_head,
            &mut ctx_h2_head,
            HeaderSizeGuardViolation::UriTooLong,
        )
        .await;
    assert_eq!(ctx_h2_head.get_response().get_status_code(), 414);

    let (mut stream_h1_hdrs, _client_h1_hdrs): (Stream, TcpStream) = make_connected_pair().await;
    let mut ctx_h1_hdrs: Context = Context::default();
    ctx_h1_hdrs
        .get_mut_request()
        .set_version(HttpVersion::Http1_1);
    ctx_h1_hdrs.get_mut_response().set_header("x-pre", "1");
    engine
        .send_rejection(
            &mut stream_h1_hdrs,
            &mut ctx_h1_hdrs,
            HeaderSizeGuardViolation::ControlCharDetected,
        )
        .await;
    assert_eq!(ctx_h1_hdrs.get_response().get_status_code(), 400);

    let mut ctx_audit: Context = Context::default();
    ctx_audit
        .get_mut_request()
        .set_path("/audit/very-long-uri-over-thirty-two-bytes".to_owned());
    assert_eq!(
        engine.process_request_sync(&mut ctx_audit),
        Some(Status::Continue)
    );

    let mut ctx_bypass: Context = Context::default();
    ctx_bypass.get_mut_request().set_path("/healthz".to_owned());
    assert_eq!(
        engine.process_request_sync(&mut ctx_bypass),
        Some(Status::Continue)
    );

    let snap: HeaderSizeGuardMetricsSnapshot = HeaderSizeGuardPlugin::metrics().unwrap();
    assert!(snap.get_total_requests() >= 7);
    assert!(snap.get_allowed_total() >= 2);
    assert!(snap.get_monitored_total() >= 1);
    assert!(snap.get_rejected_431_total() >= 2);
    assert!(snap.get_rejected_414_total() >= 1);
    assert!(snap.get_rejected_400_total() >= 1);
    assert!(snap.get_bypassed_total() >= 1);
    assert!(snap.get_diagnostic_headers_emitted() >= 2);

    let mut resp_other: Response = Response::default();
    resp_other.set_header("x-unrelated", "1");
    upsert_diagnostic_headers_fast(&mut resp_other, "12", ACTION_LABEL_ALLOW);
    assert_eq!(
        resp_other
            .get_headers()
            .get(HEADER_X_HEADER_BUDGET_USED)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("12")
    );
    upsert_diagnostic_headers_fast(&mut resp_other, "34", ACTION_LABEL_MONITOR);
    assert_eq!(
        resp_other
            .get_headers()
            .get(HEADER_X_HEADER_GUARD_ACTION)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some(ACTION_LABEL_MONITOR)
    );
    let mut resp_action_only: Response = Response::default();
    resp_action_only.set_header(HEADER_X_HEADER_GUARD_ACTION, ACTION_LABEL_ALLOW);
    upsert_diagnostic_headers_fast(&mut resp_action_only, "56", ACTION_LABEL_REJECT);
    assert_eq!(
        resp_action_only
            .get_headers()
            .get(HEADER_X_HEADER_BUDGET_USED)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("56")
    );

    let small_excl_eng: HeaderSizeGuardEngine = HeaderSizeGuardEngine::compile(
        HeaderSizeGuardConfig::default().with_excluded_path("/healthz"),
    )
    .unwrap();
    assert!(!small_excl_eng.is_path_excluded("/headers"));
    let mut big_excl_cfg: HeaderSizeGuardConfig = HeaderSizeGuardConfig::default();
    for i in 0..10usize {
        big_excl_cfg = big_excl_cfg.with_excluded_path(format!("/path_{i:02}"));
    }
    let big_excl_eng: HeaderSizeGuardEngine = HeaderSizeGuardEngine::compile(big_excl_cfg).unwrap();
    assert!(!big_excl_eng.is_path_excluded("/path_99"));
}
