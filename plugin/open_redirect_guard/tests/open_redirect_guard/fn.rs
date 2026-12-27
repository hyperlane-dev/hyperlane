use super::*;

fn set_req_hdr(req: &mut Request, name: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::new();
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(name.to_owned(), vals);
}

fn set_req_query(req: &mut Request, key: &str, value: &str) {
    req.get_mut_querys()
        .entry(key.to_owned())
        .or_default()
        .push_back(value.to_owned());
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let (client_res, server_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.expect("connect");
    let (server, _): (TcpStream, SocketAddr) = server_res.expect("accept");
    let stream: Stream = Stream::new(server, RequestConfig::default(), false);
    (stream, client)
}

#[test]
fn test_presets_builders_and_validation_errors() {
    let default_cfg: OpenRedirectGuardConfig = OpenRedirectGuardConfig::default();
    assert!(default_cfg.get_enabled());
    assert_eq!(default_cfg.get_mode(), OpenRedirectGuardMode::Block);
    assert_eq!(default_cfg.get_reject_status_code(), 400);

    let strict_cfg: OpenRedirectGuardConfig =
        OpenRedirectGuardConfig::from_preset(OpenRedirectGuardPreset::StrictSameOrigin);
    assert!(strict_cfg.get_require_https_for_absolute());
    assert!(strict_cfg.get_inspect_referer_header());
    assert_eq!(strict_cfg.get_reject_status_code(), 403);
    assert!(strict_cfg.get_emit_diagnostic_header());

    let sso_cfg: OpenRedirectGuardConfig =
        OpenRedirectGuardConfig::from_preset(OpenRedirectGuardPreset::MultiDomainSso);
    assert_eq!(sso_cfg.get_mode(), OpenRedirectGuardMode::SanitizeFallback);
    assert!(sso_cfg.get_require_https_for_absolute());

    let audit_cfg: OpenRedirectGuardConfig =
        OpenRedirectGuardConfig::from_preset(OpenRedirectGuardPreset::AuditOnly);
    assert_eq!(audit_cfg.get_mode(), OpenRedirectGuardMode::MonitorOnly);
    assert!(audit_cfg.get_emit_diagnostic_header());

    let disabled_cfg: OpenRedirectGuardConfig =
        OpenRedirectGuardConfig::from_preset(OpenRedirectGuardPreset::Disabled);
    assert!(!disabled_cfg.get_enabled());

    let rule: OpenRedirectGuardPathRule = OpenRedirectGuardPathRule::new("/auth/callback/")
        .with_mode(OpenRedirectGuardMode::SanitizeFallback)
        .with_allow_same_origin(true)
        .with_allow_relative_paths(true)
        .with_require_https_for_absolute(true)
        .with_inspect_request_queries(true)
        .with_inspect_response_location(true)
        .with_fallback_path("/home");
    let disabled_rule: OpenRedirectGuardPathRule = OpenRedirectGuardPathRule::disabled("/public");
    assert!(!disabled_rule.get_enabled());

    let built_cfg: OpenRedirectGuardConfig = OpenRedirectGuardConfig::default()
        .with_enabled(true)
        .with_mode(OpenRedirectGuardMode::Block)
        .with_allow_same_origin(true)
        .with_allow_relative_paths(true)
        .with_require_https_for_absolute(false)
        .with_inspect_request_queries(true)
        .with_inspect_response_location(true)
        .with_inspect_referer_header(true)
        .with_query_params(["next", "next", "redirect"])
        .with_query_param("goto")
        .with_inspect_header("X-Redirect-Target")
        .with_inspect_header("referer")
        .with_allowed_host("app.example.com")
        .with_allowed_host("app.example.com")
        .with_allowed_host("*.trusted.example.com")
        .with_allowed_host("*.trusted.example.com")
        .with_fallback_path("/safe")
        .with_reject_status_code(403)
        .with_emit_diagnostic_header(true)
        .with_path_rule(rule)
        .with_path_rule(disabled_rule)
        .with_excluded_path("/healthz")
        .with_excluded_path("/healthz")
        .with_excluded_prefix("/static")
        .with_excluded_prefix("/static");
    let engine: OpenRedirectGuardEngine =
        OpenRedirectGuardEngine::compile(built_cfg).expect("compile");
    let dbg_str: String = format!("{engine:?}");
    assert!(dbg_str.contains("OpenRedirectGuardEngine"));
    assert!(dbg_str.contains("allowed_host_count: 2"));

    let e_path: OpenRedirectGuardError = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_excluded_path("no-slash"),
    )
    .expect_err("invalid path");
    assert!(e_path.to_string().contains("no-slash"));

    let e_path_ctl: OpenRedirectGuardError = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_excluded_prefix("/bad\npath"),
    )
    .expect_err("ctl path");
    assert!(matches!(e_path_ctl, OpenRedirectGuardError::InvalidPath(_)));

    let e_rule_path: OpenRedirectGuardError = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_path_rule(OpenRedirectGuardPathRule::new("bad")),
    )
    .expect_err("bad rule prefix");
    assert!(matches!(
        e_rule_path,
        OpenRedirectGuardError::InvalidPath(_)
    ));

    let e_host: OpenRedirectGuardError = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_allowed_host("*.bad host"),
    )
    .expect_err("invalid host");
    assert!(e_host.to_string().contains("bad host"));

    let e_host_dot: OpenRedirectGuardError = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_allowed_host("..example.com"),
    )
    .expect_err("leading dot host");
    assert!(matches!(e_host_dot, OpenRedirectGuardError::InvalidHost(_)));

    let e_param: OpenRedirectGuardError = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_query_params(["bad param"]),
    )
    .expect_err("invalid param");
    assert!(e_param.to_string().contains("bad param"));

    let e_hdr: OpenRedirectGuardError = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_inspect_header("bad header"),
    )
    .expect_err("invalid header");
    assert!(e_hdr.to_string().contains("bad header"));

    let e_hdr_empty: OpenRedirectGuardError = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_inspect_header("   "),
    )
    .expect_err("empty header");
    assert!(matches!(
        e_hdr_empty,
        OpenRedirectGuardError::InvalidHeaderName(_)
    ));

    let e_fb_rel: OpenRedirectGuardError = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_fallback_path(concat!("//", "evil.com")),
    )
    .expect_err("protocol-relative fallback");
    assert!(e_fb_rel.to_string().contains("evil.com"));

    let e_fb_bs: OpenRedirectGuardError = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_fallback_path("/safe\\evil"),
    )
    .expect_err("backslash fallback");
    assert!(matches!(
        e_fb_bs,
        OpenRedirectGuardError::InvalidFallbackPath(_)
    ));

    let e_fb_rule: OpenRedirectGuardError = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default()
            .with_path_rule(OpenRedirectGuardPathRule::new("/sso").with_fallback_path("noslash")),
    )
    .expect_err("rule fallback");
    assert!(matches!(
        e_fb_rule,
        OpenRedirectGuardError::InvalidFallbackPath(_)
    ));

    let e_init: OpenRedirectGuardError = OpenRedirectGuardError::AlreadyInitialized;
    assert!(e_init.to_string().contains("already initialized"));
}

#[test]
fn test_simd_flags_percent_decode_and_all_violations() {
    let clean_long: &str = "/dashboard/account/settings/profile/overview";
    assert_eq!(scan_target_flags_simd(clean_long.as_bytes()), 0);
    assert_eq!(
        scan_target_flags_simd(b"0123456789abcdef\n0123456789abcdef") & FLAG_CTL_OR_SPACE,
        FLAG_CTL_OR_SPACE
    );
    assert_eq!(
        scan_target_flags_simd(b"0123456789abcdef\x7f0123456789abcdef") & FLAG_CTL_OR_SPACE,
        FLAG_CTL_OR_SPACE
    );
    assert_eq!(
        scan_target_flags_simd(b"0123456789abcdef%2f0123456789abcdef") & FLAG_PERCENT,
        FLAG_PERCENT
    );
    assert_eq!(
        scan_target_flags_simd(b"0123456789abcdef\\0123456789abcdef") & FLAG_BACKSLASH,
        FLAG_BACKSLASH
    );
    assert_eq!(
        scan_target_flags_simd(b"0123456789abcdef:0123456789abcdef") & FLAG_COLON,
        FLAG_COLON
    );
    assert_eq!(
        scan_target_flags_simd(b"0123456789abcdef@0123456789abcdef") & FLAG_AT,
        FLAG_AT
    );
    assert_eq!(
        scan_target_flags_simd(b"a@b:c\\d%e\x09"),
        (FLAG_AT | FLAG_COLON) | (FLAG_BACKSLASH | FLAG_PERCENT) | FLAG_CTL_OR_SPACE
    );

    let cfg: OpenRedirectGuardConfig = OpenRedirectGuardConfig::default()
        .with_allowed_host("app.example.com")
        .with_allowed_host("*.trusted.example.com")
        .with_allowed_host("[::1]")
        .with_require_https_for_absolute(true);
    let engine: OpenRedirectGuardEngine = OpenRedirectGuardEngine::compile(cfg).expect("compile");

    assert_eq!(engine.validate_target("", None), Ok(()));
    assert_eq!(engine.validate_target("/", None), Ok(()));
    assert_eq!(engine.validate_target("/dashboard/home", None), Ok(()));
    assert_eq!(engine.validate_target("relative/page", None), Ok(()));
    assert_eq!(engine.validate_target("?tab=security", None), Ok(()));
    assert_eq!(engine.validate_target("#section", None), Ok(()));
    assert_eq!(
        engine.validate_target("/search?q=hello%20world&a=%40", None),
        Ok(())
    );
    assert_eq!(
        engine.validate_target("/search?bad=%zz&end=%", None),
        Ok(())
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "app.example.com/ok"), None),
        Ok(())
    );
    assert_eq!(
        engine.validate_target(concat!("HTTPS:", "//", "APP.EXAMPLE.COM.:443/ok"), None),
        Ok(())
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "sub.trusted.example.com/ok"), None),
        Ok(())
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "[::1]:8443/ok"), None),
        Ok(())
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "[::1]/ok"), None),
        Ok(())
    );
    assert_eq!(
        engine.validate_target(
            concat!("https:", "//", "same.org:443/welcome"),
            Some("same.org:443")
        ),
        Ok(())
    );

    assert_eq!(
        engine.validate_target("/ok\r\nSet-Cookie: a=1", None),
        Err(OpenRedirectViolation::ControlCharOrCrlf)
    );
    assert_eq!(
        engine.validate_target("/ok%0d%0aSet-Cookie:a=1", None),
        Err(OpenRedirectViolation::ControlCharOrCrlf)
    );
    assert_eq!(
        engine.validate_target("/ok%7f", None),
        Err(OpenRedirectViolation::ControlCharOrCrlf)
    );
    assert_eq!(
        engine.validate_target("/ok%250aHeader:x", None),
        Err(OpenRedirectViolation::ControlCharOrCrlf)
    );
    let huge_pct: String = format!("/{}%20", "a".repeat(1_050));
    assert_eq!(
        engine.validate_target(&huge_pct, None),
        Err(OpenRedirectViolation::ControlCharOrCrlf)
    );

    assert_eq!(
        engine.validate_target(concat!("//", "evil.com/phish"), None),
        Err(OpenRedirectViolation::ProtocolRelative)
    );
    assert_eq!(
        engine.validate_target("/\\evil.com", None),
        Err(OpenRedirectViolation::ProtocolRelative)
    );
    assert_eq!(
        engine.validate_target("\\/evil.com", None),
        Err(OpenRedirectViolation::ProtocolRelative)
    );
    assert_eq!(
        engine.validate_target("\\\\evil.com", None),
        Err(OpenRedirectViolation::ProtocolRelative)
    );
    assert_eq!(
        engine.validate_target("/%2f/evil.com", None),
        Err(OpenRedirectViolation::ProtocolRelative)
    );
    assert_eq!(
        engine.validate_target("%252f%252fevil.com", None),
        Err(OpenRedirectViolation::ProtocolRelative)
    );
    assert_eq!(
        engine.validate_target("https:evil.com", None),
        Err(OpenRedirectViolation::ProtocolRelative)
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "app.example.com\\evil.com"), None),
        Err(OpenRedirectViolation::ProtocolRelative)
    );

    assert_eq!(
        engine.validate_target("javascript:alert(1)", None),
        Err(OpenRedirectViolation::DangerousScheme)
    );
    assert_eq!(
        engine.validate_target("javascript%3aalert(1)", None),
        Err(OpenRedirectViolation::DangerousScheme)
    );
    assert_eq!(
        engine.validate_target("data:text/html,hi", None),
        Err(OpenRedirectViolation::DangerousScheme)
    );
    assert_eq!(
        engine.validate_target("vbscript:msgbox(1)", None),
        Err(OpenRedirectViolation::DangerousScheme)
    );
    assert_eq!(
        engine.validate_target("file:/etc/passwd", None),
        Err(OpenRedirectViolation::DangerousScheme)
    );
    assert_eq!(engine.validate_target("not_a_scheme:path", None), Ok(()));

    assert_eq!(
        engine.validate_target(concat!("https:", "//", "app.example.com@evil.com/x"), None),
        Err(OpenRedirectViolation::UserinfoSpoofing)
    );
    assert_eq!(
        engine.validate_target(
            concat!("https:", "//", "app.example.com%40evil.com/x"),
            None
        ),
        Err(OpenRedirectViolation::UserinfoSpoofing)
    );

    assert_eq!(
        engine.validate_target(concat!("http:", "//", "app.example.com/x"), None),
        Err(OpenRedirectViolation::InsecureScheme)
    );

    assert_eq!(
        engine.validate_target(
            concat!("https:", "//", "evil.com/x"),
            Some("app.example.com")
        ),
        Err(OpenRedirectViolation::UntrustedHost)
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "eviltrusted.example.com/x"), None),
        Err(OpenRedirectViolation::UntrustedHost)
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "trusted.example.com/x"), None),
        Err(OpenRedirectViolation::UntrustedHost)
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "/empty-host"), None),
        Err(OpenRedirectViolation::UntrustedHost)
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "app.example.com:abc/x"), None),
        Err(OpenRedirectViolation::UntrustedHost)
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "[::1]junk/x"), None),
        Err(OpenRedirectViolation::UntrustedHost)
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "[::1]:abc/x"), None),
        Err(OpenRedirectViolation::UntrustedHost)
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "[::1/x"), None),
        Err(OpenRedirectViolation::UntrustedHost)
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "bad$host.com/x"), None),
        Err(OpenRedirectViolation::UntrustedHost)
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", ".../x"), None),
        Err(OpenRedirectViolation::UntrustedHost)
    );

    let no_rel_engine: OpenRedirectGuardEngine = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default()
            .with_allow_relative_paths(false)
            .with_allow_same_origin(false)
            .with_allowed_host("only.example.com"),
    )
    .expect("compile");
    assert_eq!(
        no_rel_engine.validate_target("", None),
        Err(OpenRedirectViolation::RelativePathDisallowed)
    );
    assert_eq!(
        no_rel_engine.validate_target("/dash", None),
        Err(OpenRedirectViolation::RelativePathDisallowed)
    );
    assert_eq!(
        no_rel_engine.validate_target("dash/sub", None),
        Err(OpenRedirectViolation::RelativePathDisallowed)
    );
    assert_eq!(
        no_rel_engine.validate_target("?a=1", None),
        Err(OpenRedirectViolation::RelativePathDisallowed)
    );
    assert_eq!(
        no_rel_engine.validate_target(concat!("http:", "//", "only.example.com/ok"), None),
        Ok(())
    );
    assert_eq!(
        no_rel_engine.validate_target(concat!("https:", "//", "same.com/x"), Some("same.com")),
        Err(OpenRedirectViolation::UntrustedHost)
    );

    let no_hosts_engine: OpenRedirectGuardEngine = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_allow_same_origin(false),
    )
    .expect("compile");
    assert_eq!(
        no_hosts_engine.validate_target(concat!("https:", "//", "any.com/x"), None),
        Err(OpenRedirectViolation::UntrustedHost)
    );
}

#[test]
fn test_large_sets_root_exclusions_path_rules_and_helpers() {
    let mut cfg: OpenRedirectGuardConfig = OpenRedirectGuardConfig::default()
        .with_query_params(["p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "p10"]);
    for i in 0..10usize {
        cfg = cfg
            .with_allowed_host(format!("host{i}.example.com"))
            .with_excluded_path(format!("/excl{i}"));
    }
    cfg = cfg
        .with_excluded_prefix("/prefix")
        .with_path_rule(OpenRedirectGuardPathRule::new("/"))
        .with_path_rule(
            OpenRedirectGuardPathRule::new("/sso")
                .with_mode(OpenRedirectGuardMode::SanitizeFallback)
                .with_fallback_path("/sso/home"),
        );
    let engine: OpenRedirectGuardEngine = OpenRedirectGuardEngine::compile(cfg).expect("compile");
    let dbg_str: String = format!("{engine:?}");
    assert!(dbg_str.contains("allowed_host_count: 10"));
    assert!(engine.is_path_excluded("/excl5"));
    assert!(engine.is_path_excluded("/prefix"));
    assert!(engine.is_path_excluded("/prefix/sub"));
    assert!(!engine.is_path_excluded("/prefix2"));
    assert!(!engine.is_path_excluded("/other"));
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "host7.example.com/ok"), None),
        Ok(())
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "evil.com/bad"), None),
        Err(OpenRedirectViolation::UntrustedHost)
    );

    let mut req: Request = Request::default();
    req.set_path("/sso/login".to_owned());
    set_req_query(&mut req, "", "/ok");
    set_req_query(&mut req, "zzz", concat!("https:", "//", "evil.com"));
    set_req_query(&mut req, "p_unknown", concat!("https:", "//", "evil.com"));
    let long_key: String = format!("p{}", "x".repeat(140));
    set_req_query(&mut req, &long_key, concat!("https:", "//", "evil.com"));
    set_req_query(&mut req, "P9", concat!("https:", "//", "evil.com"));
    let sum: OpenRedirectGuardSummary = engine.evaluate_request(&req);
    assert_eq!(sum.get_outcome(), OpenRedirectOutcome::BlockedRequest);
    assert_eq!(
        sum.get_violation(),
        Some(OpenRedirectViolation::UntrustedHost)
    );
    assert_eq!(sum.get_checked_request_targets(), 1);

    let root_excl: OpenRedirectGuardEngine = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_excluded_path("/"),
    )
    .expect("compile");
    assert!(root_excl.is_path_excluded("/"));
    assert!(!root_excl.is_path_excluded("/other"));

    let root_pre: OpenRedirectGuardEngine = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_excluded_prefix("/"),
    )
    .expect("compile");
    assert!(root_pre.is_path_excluded("/anything"));

    let mut ctx: Context = Context::default();
    let req_mut: &mut Request = ctx.get_mut_request();
    for i in 0..24usize {
        set_req_hdr(req_mut, &format!("x-req-{i}"), &format!("val-{i}"));
    }
    assert_eq!(
        find_request_header_back(ctx.get_request().get_headers(), "x-req-5"),
        Some("val-5")
    );
    assert_eq!(
        find_request_header_back(ctx.get_request().get_headers(), "x-missing"),
        None
    );
    let resp_mut: &mut Response = ctx.get_mut_response();
    for i in 0..24usize {
        resp_mut.set_header(format!("x-resp-{i}"), format!("rval-{i}"));
    }
    assert_eq!(
        find_response_header_back(ctx.get_response().get_headers(), "x-resp-4"),
        Some("rval-4")
    );
    assert_eq!(
        find_response_header_back(ctx.get_response().get_headers(), "x-missing"),
        None
    );
    let mut small_resp: Response = Response::default();
    let _: Option<VecDeque<String>> = small_resp
        .get_mut_headers()
        .insert(LOCATION.to_owned(), VecDeque::new());
    upsert_response_header_fast(&mut small_resp, LOCATION, "/first");
    assert_eq!(
        find_response_header_back(small_resp.get_headers(), LOCATION),
        Some("/first")
    );
    upsert_response_header_fast(&mut small_resp, LOCATION, "/second");
    assert_eq!(
        find_response_header_back(small_resp.get_headers(), LOCATION),
        Some("/second")
    );

    for i in 0..24usize {
        ctx.set_attribute(format!("k{i}"), i);
    }
    store_guard_summary(&mut ctx, OpenRedirectGuardSummary::default());
    store_guard_summary(
        &mut ctx,
        OpenRedirectGuardSummary {
            outcome: OpenRedirectOutcome::Monitored,
            violation: Some(OpenRedirectViolation::ControlCharOrCrlf),
            checked_request_targets: 2,
            checked_response_location: true,
        },
    );
    assert_eq!(
        read_guard_summary(&ctx).map(|s: OpenRedirectGuardSummary| s.get_outcome()),
        Some(OpenRedirectOutcome::Monitored)
    );
    assert!(!take_guard_reject(&mut ctx));
    stash_guard_reject(&mut ctx);
    stash_guard_reject(&mut ctx);
    assert!(take_guard_reject(&mut ctx));
    assert!(!take_guard_reject(&mut ctx));

    let mut num_buf: MaybeUninit<[u8; USIZE_STACK_BUF_LEN]> = MaybeUninit::uninit();
    assert_eq!(format_usize_stack(0, &mut num_buf), "0");
    assert_eq!(format_usize_stack(42, &mut num_buf), "42");
    assert_eq!(format_usize_stack(12345, &mut num_buf), "12345");

    let mut diag_buf: MaybeUninit<[u8; DIAG_HEADER_STACK_CAP]> = MaybeUninit::uninit();
    assert_eq!(
        format_diagnostic_header_stack(OpenRedirectOutcome::Allowed, None, &mut diag_buf),
        "allow"
    );
    assert_eq!(
        format_diagnostic_header_stack(OpenRedirectOutcome::Bypassed, None, &mut diag_buf),
        "bypass"
    );
    assert_eq!(
        format_diagnostic_header_stack(
            OpenRedirectOutcome::BlockedRequest,
            Some(OpenRedirectViolation::ControlCharOrCrlf),
            &mut diag_buf
        ),
        "block-request; reason=ctl"
    );
    assert_eq!(
        format_diagnostic_header_stack(
            OpenRedirectOutcome::BlockedResponse,
            Some(OpenRedirectViolation::ProtocolRelative),
            &mut diag_buf
        ),
        "block-response; reason=protocol-relative"
    );
    assert_eq!(
        format_diagnostic_header_stack(
            OpenRedirectOutcome::SanitizedResponse,
            Some(OpenRedirectViolation::DangerousScheme),
            &mut diag_buf
        ),
        "sanitize; reason=dangerous-scheme"
    );
    assert_eq!(
        format_diagnostic_header_stack(
            OpenRedirectOutcome::Monitored,
            Some(OpenRedirectViolation::UserinfoSpoofing),
            &mut diag_buf
        ),
        "monitor; reason=userinfo"
    );
    assert_eq!(
        format_diagnostic_header_stack(
            OpenRedirectOutcome::Monitored,
            Some(OpenRedirectViolation::InsecureScheme),
            &mut diag_buf
        ),
        "monitor; reason=insecure-scheme"
    );
    assert_eq!(
        format_diagnostic_header_stack(
            OpenRedirectOutcome::Monitored,
            Some(OpenRedirectViolation::UntrustedHost),
            &mut diag_buf
        ),
        "monitor; reason=untrusted-host"
    );
    assert_eq!(
        format_diagnostic_header_stack(
            OpenRedirectOutcome::Monitored,
            Some(OpenRedirectViolation::RelativePathDisallowed),
            &mut diag_buf
        ),
        "monitor; reason=relative-disallowed"
    );

    let mut empty_attrs: HashMap<String, ArcAnySendSync> = HashMap::new();
    assert!(find_attr_ref(&empty_attrs, "missing").is_none());
    assert!(find_attr_mut(&mut empty_attrs, "missing").is_none());
    let _: Option<ArcAnySendSync> = empty_attrs.insert("other".to_owned(), Arc::new(1u8));
    assert!(find_attr_ref(&empty_attrs, "missing").is_none());
    assert!(find_attr_mut(&mut empty_attrs, "missing").is_none());
}

#[test]
fn test_request_and_response_modes_and_telemetry() {
    let block_engine: OpenRedirectGuardEngine = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default()
            .with_allowed_host("app.example.com")
            .with_inspect_referer_header(true)
            .with_inspect_header("x-redirect-target")
            .with_emit_diagnostic_header(true)
            .with_excluded_path("/healthz")
            .with_path_rule(OpenRedirectGuardPathRule::disabled("/bypass"))
            .with_path_rule(
                OpenRedirectGuardPathRule::new("/sso")
                    .with_mode(OpenRedirectGuardMode::SanitizeFallback)
                    .with_fallback_path("/sso/safe"),
            )
            .with_path_rule(
                OpenRedirectGuardPathRule::new("/audit")
                    .with_mode(OpenRedirectGuardMode::MonitorOnly),
            ),
    )
    .expect("compile");

    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/healthz".to_owned());
    assert_eq!(
        block_engine.process_request_sync(&mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        read_guard_summary(&ctx).map(|s: OpenRedirectGuardSummary| s.get_outcome()),
        Some(OpenRedirectOutcome::Bypassed)
    );
    assert!(block_engine.process_response_sync(&mut ctx));
    assert_eq!(
        find_response_header_back(
            ctx.get_response().get_headers(),
            HEADER_X_OPEN_REDIRECT_GUARD
        ),
        Some("bypass")
    );

    let mut bypass_ctx: Context = Context::default();
    bypass_ctx
        .get_mut_request()
        .set_path("/bypass/test".to_owned());
    assert_eq!(
        block_engine.process_request_sync(&mut bypass_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        read_guard_summary(&bypass_ctx).map(|s: OpenRedirectGuardSummary| s.get_outcome()),
        Some(OpenRedirectOutcome::Bypassed)
    );

    let mut safe_ctx: Context = Context::default();
    safe_ctx.get_mut_request().set_path("/login".to_owned());
    set_req_hdr(safe_ctx.get_mut_request(), HOST, "app.example.com");
    set_req_hdr(
        safe_ctx.get_mut_request(),
        REFERER,
        concat!("https:", "//", "app.example.com/start"),
    );
    set_req_query(safe_ctx.get_mut_request(), "next", "/dashboard");
    set_req_query(safe_ctx.get_mut_request(), "ignored", "evil");
    assert_eq!(
        block_engine.process_request_sync(&mut safe_ctx),
        Some(Status::Continue)
    );
    safe_ctx
        .get_mut_response()
        .set_status_code(302)
        .set_header(LOCATION, "/dashboard");
    assert!(block_engine.process_response_sync(&mut safe_ctx));
    assert_eq!(
        find_response_header_back(safe_ctx.get_response().get_headers(), LOCATION),
        Some("/dashboard")
    );
    assert_eq!(
        read_guard_summary(&safe_ctx)
            .map(|s: OpenRedirectGuardSummary| s.get_checked_response_location()),
        Some(true)
    );

    let mut bad_hdr_ctx: Context = Context::default();
    bad_hdr_ctx.get_mut_request().set_path("/login".to_owned());
    set_req_hdr(
        bad_hdr_ctx.get_mut_request(),
        "x-redirect-target",
        concat!("https:", "//", "evil.com/steal"),
    );
    assert_eq!(block_engine.process_request_sync(&mut bad_hdr_ctx), None);

    let mut block_resp_ctx: Context = Context::default();
    block_resp_ctx
        .get_mut_request()
        .set_path("/login".to_owned());
    block_resp_ctx
        .get_mut_response()
        .set_status_code(307)
        .set_header(LOCATION, concat!("https:", "//", "evil.com/out"));
    assert!(block_engine.process_response_sync(&mut block_resp_ctx));
    assert_eq!(block_resp_ctx.get_response().get_status_code(), 400);
    assert_eq!(
        find_response_header_back(block_resp_ctx.get_response().get_headers(), LOCATION),
        None
    );

    let mut sanitize_ctx: Context = Context::default();
    sanitize_ctx
        .get_mut_request()
        .set_path("/sso/cb".to_owned());
    sanitize_ctx
        .get_mut_response()
        .set_status_code(301)
        .set_header(LOCATION, concat!("//", "evil.com/phish"));
    assert!(block_engine.process_response_sync(&mut sanitize_ctx));
    assert_eq!(sanitize_ctx.get_response().get_status_code(), 301);
    assert_eq!(
        find_response_header_back(sanitize_ctx.get_response().get_headers(), LOCATION),
        Some("/sso/safe")
    );

    let mut monitor_ctx: Context = Context::default();
    monitor_ctx
        .get_mut_request()
        .set_path("/audit/go".to_owned());
    set_req_query(
        monitor_ctx.get_mut_request(),
        "redirect",
        concat!("https:", "//", "evil.com/a"),
    );
    assert_eq!(
        block_engine.process_request_sync(&mut monitor_ctx),
        Some(Status::Continue)
    );
    monitor_ctx
        .get_mut_response()
        .set_status_code(308)
        .set_header(LOCATION, concat!("https:", "//", "evil.com/b"));
    assert!(block_engine.process_response_sync(&mut monitor_ctx));
    assert_eq!(monitor_ctx.get_response().get_status_code(), 308);
    assert_eq!(
        find_response_header_back(monitor_ctx.get_response().get_headers(), LOCATION),
        Some(concat!("https:", "//", "evil.com/b"))
    );

    let mut no_loc_303: Context = Context::default();
    no_loc_303.get_mut_request().set_path("/login".to_owned());
    no_loc_303.get_mut_response().set_status_code(303);
    assert!(block_engine.process_response_sync(&mut no_loc_303));

    let quiet_engine: OpenRedirectGuardEngine =
        OpenRedirectGuardEngine::compile(OpenRedirectGuardConfig::default()).expect("compile");
    let mut ok_200: Context = Context::default();
    ok_200.get_mut_request().set_path("/home".to_owned());
    ok_200.get_mut_response().set_status_code(200);
    assert!(!quiet_engine.process_response_sync(&mut ok_200));

    let snap: OpenRedirectGuardMetricsSnapshot = block_engine.metrics();
    assert_eq!(snap.get_requests_checked(), 5);
    assert_eq!(snap.get_responses_checked(), 5);
    assert_eq!(snap.get_blocked_requests(), 1);
    assert_eq!(snap.get_blocked_responses(), 1);
    assert_eq!(snap.get_sanitized_responses(), 1);
    assert_eq!(snap.get_monitored_violations(), 2);
}

#[tokio::test]
async fn test_global_plugin_and_wire_hooks_end_to_end() {
    let (mut stream, _client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx: Context = Context::default();
    assert!(OpenRedirectGuardPlugin::get().is_none());
    assert!(OpenRedirectGuardPlugin::metrics().is_none());
    assert_eq!(
        OpenRedirectGuardRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let req_hook_uninit: OpenRedirectGuardRequestHook =
        OpenRedirectGuardRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    assert_eq!(
        OpenRedirectGuardResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let resp_hook_uninit: OpenRedirectGuardResponseHook =
        OpenRedirectGuardResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );

    let cfg: OpenRedirectGuardConfig =
        OpenRedirectGuardConfig::from_preset(OpenRedirectGuardPreset::StrictSameOrigin)
            .with_allowed_host("app.example.com");
    let _: OpenRedirectGuardEngine = OpenRedirectGuardPlugin::init(cfg.clone()).expect("init");
    assert_eq!(
        OpenRedirectGuardPlugin::init(cfg).unwrap_err(),
        OpenRedirectGuardError::AlreadyInitialized
    );
    assert!(OpenRedirectGuardPlugin::get().is_some());

    let mut ok_ctx: Context = Context::default();
    ok_ctx.get_mut_request().set_path("/login".to_owned());
    set_req_query(ok_ctx.get_mut_request(), "next", "/welcome");
    assert_eq!(
        OpenRedirectGuardRequestHook::try_handle_sync(&mut stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        OpenRedirectGuardPlugin::summary(&ok_ctx)
            .map(|s: OpenRedirectGuardSummary| s.get_outcome()),
        Some(OpenRedirectOutcome::Allowed)
    );
    let ok_hook: OpenRedirectGuardRequestHook =
        OpenRedirectGuardRequestHook::new(&mut stream, &mut ok_ctx).await;
    assert_eq!(
        ok_hook.handle(&mut stream, &mut ok_ctx).await,
        Status::Continue
    );

    let (mut s_h1, mut c_h1): (Stream, TcpStream) = make_stream_pair().await;
    let mut h1_ctx: Context = Context::default();
    h1_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Get)
        .set_path("/login".to_owned());
    set_req_query(
        h1_ctx.get_mut_request(),
        "next",
        concat!("https:", "//", "evil.com"),
    );
    assert_eq!(
        OpenRedirectGuardRequestHook::try_handle_sync(&mut s_h1, &mut h1_ctx),
        None
    );
    let h1_hook: OpenRedirectGuardRequestHook =
        OpenRedirectGuardRequestHook::new(&mut s_h1, &mut h1_ctx).await;
    assert_eq!(h1_hook.handle(&mut s_h1, &mut h1_ctx).await, Status::Reject);
    drop(s_h1);
    let mut buf_h1: Vec<u8> = Vec::new();
    let _: usize = c_h1.read_to_end(&mut buf_h1).await.expect("read h1");
    let text_h1: &str = from_utf8(&buf_h1).expect("utf8");
    assert!(text_h1.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(text_h1.contains(DEFAULT_REJECT_403_BODY));

    let (mut s_head, mut c_head): (Stream, TcpStream) = make_stream_pair().await;
    let mut head_ctx: Context = Context::default();
    head_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Head)
        .set_path("/login".to_owned());
    set_req_query(
        head_ctx.get_mut_request(),
        "next",
        concat!("//", "evil.com"),
    );
    let head_hook: OpenRedirectGuardRequestHook =
        OpenRedirectGuardRequestHook::new(&mut s_head, &mut head_ctx).await;
    assert_eq!(
        head_hook.handle(&mut s_head, &mut head_ctx).await,
        Status::Reject
    );
    drop(s_head);
    let mut buf_head: Vec<u8> = Vec::new();
    let _: usize = c_head.read_to_end(&mut buf_head).await.expect("read head");
    let text_head: &str = from_utf8(&buf_head).expect("utf8");
    assert!(text_head.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(!text_head.contains(DEFAULT_REJECT_403_BODY));

    let (mut s_h2, _c_h2): (Stream, TcpStream) = make_stream_pair().await;
    let mut h2_ctx: Context = Context::default();
    h2_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_method(Method::Get)
        .set_path("/login".to_owned());
    set_req_query(h2_ctx.get_mut_request(), "next", "javascript:alert(1)");
    let h2_hook: OpenRedirectGuardRequestHook =
        OpenRedirectGuardRequestHook::new(&mut s_h2, &mut h2_ctx).await;
    assert_eq!(h2_hook.handle(&mut s_h2, &mut h2_ctx).await, Status::Reject);
    assert_eq!(h2_ctx.get_response().get_status_code(), 403);

    let (mut s_h2_head, _c_h2_head): (Stream, TcpStream) = make_stream_pair().await;
    let mut h2_head_ctx: Context = Context::default();
    h2_head_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_method(Method::Head)
        .set_path("/login".to_owned());
    set_req_query(h2_head_ctx.get_mut_request(), "next", "javascript:alert(1)");
    let h2_head_hook: OpenRedirectGuardRequestHook =
        OpenRedirectGuardRequestHook::new(&mut s_h2_head, &mut h2_head_ctx).await;
    assert_eq!(
        h2_head_hook.handle(&mut s_h2_head, &mut h2_head_ctx).await,
        Status::Reject
    );
    assert_eq!(h2_head_ctx.get_response().get_status_code(), 403);

    let mut resp_ctx: Context = Context::default();
    resp_ctx.get_mut_request().set_path("/login".to_owned());
    resp_ctx
        .get_mut_response()
        .set_status_code(302)
        .set_header(LOCATION, concat!("https:", "//", "evil.com"));
    assert_eq!(
        OpenRedirectGuardResponseHook::try_handle_sync(&mut stream, &mut resp_ctx),
        Some(Status::Continue)
    );
    assert_eq!(resp_ctx.get_response().get_status_code(), 403);
    let resp_hook: OpenRedirectGuardResponseHook =
        OpenRedirectGuardResponseHook::new(&mut stream, &mut resp_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut resp_ctx).await,
        Status::Continue
    );
    assert!(OpenRedirectGuardPlugin::metrics().is_some());
}

#[tokio::test]
async fn test_wave15_full_branch_coverage_edges() {
    assert_eq!(scan_target_flags_simd(b"plain"), 0);
    assert_eq!(scan_target_flags_simd(b"short\x7f"), FLAG_CTL_OR_SPACE);
    assert_eq!(scan_target_flags_simd(b"user@host"), FLAG_AT);
    assert!(!has_percent_encoded_ctl(b"/%z0/%0z/%20"));
    assert!(!has_percent_encoded_ctl(b"/%"));

    let mut dec_buf: [u8; DECODE_STACK_CAP] = [0u8; DECODE_STACK_CAP];
    let (n_bad, ch_bad): (usize, bool) = percent_decode_pass(b"/%z0/%0z/%", &mut dec_buf);
    assert!(!ch_bad);
    assert_eq!(&dec_buf[..n_bad], b"/%z0/%0z/%");

    assert!(
        OpenRedirectGuardEngine::compile(
            OpenRedirectGuardConfig::default().with_excluded_path("   ")
        )
        .is_err()
    );
    let long_path: String = format!("/{}", "a".repeat(MAX_PATH_LEN + 2));
    assert!(
        OpenRedirectGuardEngine::compile(
            OpenRedirectGuardConfig::default().with_excluded_path(long_path.clone())
        )
        .is_err()
    );
    assert!(
        OpenRedirectGuardEngine::compile(
            OpenRedirectGuardConfig::default().with_fallback_path("   ")
        )
        .is_err()
    );
    assert!(
        OpenRedirectGuardEngine::compile(
            OpenRedirectGuardConfig::default().with_fallback_path(long_path)
        )
        .is_err()
    );
    assert!(
        OpenRedirectGuardEngine::compile(
            OpenRedirectGuardConfig::default().with_fallback_path("/\\evil")
        )
        .is_err()
    );
    assert!(
        OpenRedirectGuardEngine::compile(
            OpenRedirectGuardConfig::default().with_fallback_path("/bad\npath")
        )
        .is_err()
    );
    assert!(
        OpenRedirectGuardEngine::compile(
            OpenRedirectGuardConfig::default().with_allowed_host("   ")
        )
        .is_err()
    );
    let long_host: String = "a".repeat(MAX_HOST_LEN + 2);
    assert!(
        OpenRedirectGuardEngine::compile(
            OpenRedirectGuardConfig::default().with_allowed_host(long_host.clone())
        )
        .is_err()
    );
    assert!(
        OpenRedirectGuardEngine::compile(
            OpenRedirectGuardConfig::default().with_query_params(["   "])
        )
        .is_err()
    );
    let long_name: String = "a".repeat(MAX_NAME_LEN + 2);
    assert!(
        OpenRedirectGuardEngine::compile(
            OpenRedirectGuardConfig::default().with_query_params([long_name.clone()])
        )
        .is_err()
    );
    assert!(
        OpenRedirectGuardEngine::compile(
            OpenRedirectGuardConfig::default().with_inspect_header(long_name)
        )
        .is_err()
    );

    let engine: OpenRedirectGuardEngine = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default()
            .with_query_params(["next", "goto"])
            .with_inspect_header("x-redir-1")
            .with_inspect_header("x-redir-2")
            .with_allowed_host("app.example.com")
            .with_excluded_prefix("/abc")
            .with_path_rule(
                OpenRedirectGuardPathRule::new("/no-q")
                    .with_inspect_request_queries(false)
                    .with_inspect_response_location(false),
            ),
    )
    .expect("compile");

    assert!(!engine.is_path_excluded("/"));
    assert!(!engine.is_path_excluded("/ab"));
    assert!(!engine.is_path_excluded("/abx"));
    assert!(!engine.is_path_excluded("/axc"));
    assert!(!engine.is_path_excluded("/xbc"));
    assert!(engine.is_path_excluded("/abc/1"));

    assert_eq!(engine.validate_target("/%z0/%0z/%", None), Ok(()));
    assert_eq!(engine.validate_target("/?a=%20", None), Ok(()));
    assert_eq!(engine.validate_target("123/path", None), Ok(()));
    assert_eq!(engine.validate_target("dashboard", None), Ok(()));
    assert_eq!(
        engine.validate_target("http:", None),
        Err(OpenRedirectViolation::ProtocolRelative)
    );
    assert_eq!(
        engine.validate_target("http:/", None),
        Err(OpenRedirectViolation::ProtocolRelative)
    );
    assert_eq!(
        engine.validate_target("http:/x", None),
        Err(OpenRedirectViolation::ProtocolRelative)
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "[::1]:/x"), None),
        Err(OpenRedirectViolation::UntrustedHost)
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "app.example.com:/x"), None),
        Err(OpenRedirectViolation::UntrustedHost)
    );
    let huge_url: String = format!("{}{long_host}/x", concat!("https:", "/", "/"));
    assert_eq!(
        engine.validate_target(&huge_url, None),
        Err(OpenRedirectViolation::UntrustedHost)
    );
    assert_eq!(
        engine.validate_target(concat!("https:", "//", "evil.com/x"), Some("bad$host")),
        Err(OpenRedirectViolation::UntrustedHost)
    );

    let mut req_small_params: Request = Request::default();
    req_small_params.set_path("/login".to_owned());
    set_req_query(
        &mut req_small_params,
        "next_other",
        concat!("https:", "//", "evil.com"),
    );
    set_req_query(
        &mut req_small_params,
        "next",
        concat!("https:", "//", "evil.com/1"),
    );
    set_req_query(
        &mut req_small_params,
        "goto",
        concat!("https:", "//", "evil.com/2"),
    );
    let s1: OpenRedirectGuardSummary = engine.evaluate_request(&req_small_params);
    assert_eq!(s1.get_outcome(), OpenRedirectOutcome::BlockedRequest);
    assert_eq!(s1.get_checked_request_targets(), 2);

    let mut req_two_hdrs: Request = Request::default();
    req_two_hdrs.set_path("/login".to_owned());
    set_req_hdr(
        &mut req_two_hdrs,
        "x-redir-1",
        concat!("https:", "//", "evil.com/1"),
    );
    set_req_hdr(
        &mut req_two_hdrs,
        "x-redir-2",
        concat!("https:", "//", "evil.com/2"),
    );
    let s2: OpenRedirectGuardSummary = engine.evaluate_request(&req_two_hdrs);
    assert_eq!(s2.get_outcome(), OpenRedirectOutcome::BlockedRequest);
    assert_eq!(s2.get_checked_request_targets(), 2);

    let mut req_no_q: Request = Request::default();
    req_no_q.set_path("/no-q".to_owned());
    set_req_query(&mut req_no_q, "next", concat!("https:", "//", "evil.com"));
    assert_eq!(
        engine.evaluate_request(&req_no_q).get_outcome(),
        OpenRedirectOutcome::Allowed
    );

    let empty_param_engine: OpenRedirectGuardEngine = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_query_params(Vec::<String>::new()),
    )
    .expect("compile");
    assert_eq!(
        empty_param_engine
            .evaluate_request(&req_small_params)
            .get_outcome(),
        OpenRedirectOutcome::Allowed
    );

    let big_param_engine: OpenRedirectGuardEngine = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default()
            .with_query_params(["p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "p10"]),
    )
    .expect("compile");
    let mut req_exact_p5: Request = Request::default();
    req_exact_p5.set_path("/login".to_owned());
    set_req_query(&mut req_exact_p5, "p5", concat!("https:", "//", "evil.com"));
    assert_eq!(
        big_param_engine
            .evaluate_request(&req_exact_p5)
            .get_outcome(),
        OpenRedirectOutcome::BlockedRequest
    );

    let mut resp_excl_ctx: Context = Context::default();
    resp_excl_ctx
        .get_mut_request()
        .set_path("/abc/1".to_owned());
    resp_excl_ctx
        .get_mut_response()
        .set_status_code(302)
        .set_header(LOCATION, concat!("https:", "//", "evil.com"));
    assert!(!engine.process_response_sync(&mut resp_excl_ctx));

    let mut resp_no_loc_check: Context = Context::default();
    resp_no_loc_check
        .get_mut_request()
        .set_path("/no-q".to_owned());
    resp_no_loc_check
        .get_mut_response()
        .set_status_code(302)
        .set_header(LOCATION, concat!("https:", "//", "evil.com"));
    assert!(!engine.process_response_sync(&mut resp_no_loc_check));

    let disabled_engine: OpenRedirectGuardEngine = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::from_preset(OpenRedirectGuardPreset::Disabled),
    )
    .expect("compile");
    assert!(!disabled_engine.process_response_sync(&mut resp_no_loc_check));

    let mut large_resp: Response = Response::default();
    for i in 0..24usize {
        large_resp.set_header(format!("x-h-{i}"), format!("v-{i}"));
    }
    upsert_response_header_fast(&mut large_resp, LOCATION, "/safe");
    assert_eq!(
        find_response_header_back(large_resp.get_headers(), LOCATION),
        Some("/safe")
    );

    let mut shared_ctx: Context = Context::default();
    let shared_sum: ArcAnySendSync = Arc::new(OpenRedirectGuardSummary::default());
    let _hold_sum: ArcAnySendSync = Arc::clone(&shared_sum);
    let _: Option<ArcAnySendSync> = shared_ctx
        .get_mut_attributes()
        .insert(ATTR_OPEN_REDIRECT_SUMMARY_MAP_KEY.to_owned(), shared_sum);
    store_guard_summary(&mut shared_ctx, OpenRedirectGuardSummary::default());

    let mut wrong_ctx: Context = Context::default();
    let _: Option<ArcAnySendSync> = wrong_ctx
        .get_mut_attributes()
        .insert(ATTR_OPEN_REDIRECT_SUMMARY_MAP_KEY.to_owned(), Arc::new(1u8));
    store_guard_summary(&mut wrong_ctx, OpenRedirectGuardSummary::default());

    let shared_rej: ArcAnySendSync = Arc::new(OpenRedirectRejectPending { pending: true });
    let _hold_rej: ArcAnySendSync = Arc::clone(&shared_rej);
    let _: Option<ArcAnySendSync> = shared_ctx
        .get_mut_attributes()
        .insert(ATTR_OPEN_REDIRECT_REJECT_MAP_KEY.to_owned(), shared_rej);
    assert!(!take_guard_reject(&mut shared_ctx));
    stash_guard_reject(&mut shared_ctx);

    let _: Option<ArcAnySendSync> = wrong_ctx
        .get_mut_attributes()
        .insert(ATTR_OPEN_REDIRECT_REJECT_MAP_KEY.to_owned(), Arc::new(1u8));
    assert!(!take_guard_reject(&mut wrong_ctx));
    stash_guard_reject(&mut wrong_ctx);

    let (mut s_hdr, _c_hdr): (Stream, TcpStream) = make_stream_pair().await;
    let mut hdr_ctx: Context = Context::default();
    hdr_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Get)
        .set_path("/login".to_owned());
    hdr_ctx.get_mut_response().set_header("x-pre", "1");
    engine.send_rejection(&mut s_hdr, &mut hdr_ctx).await;
    assert_eq!(hdr_ctx.get_response().get_status_code(), 400);
    let mut small_resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    small_resp_hdrs.insert("x-length".to_owned(), VecDeque::from(["v".to_owned()]));
    assert_eq!(find_response_header_back(&small_resp_hdrs, LOCATION), None);
    let long_64: String = "a".repeat(64);
    let mut cfg_64: OpenRedirectGuardConfig = OpenRedirectGuardConfig::default();
    for i in 0..9usize {
        cfg_64 = cfg_64.with_query_param(format!("p{i}"));
    }
    cfg_64 = cfg_64.with_query_param(long_64);
    let eng_64: OpenRedirectGuardEngine = OpenRedirectGuardEngine::compile(cfg_64).unwrap();
    let long_65: String = format!("A{}", "a".repeat(199));
    let mut ctx_65: Context = Context::default();
    ctx_65
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/login".to_owned());
    let mut dq_65: VecDeque<String> = VecDeque::new();
    dq_65.push_back("https://evil.example".to_owned());
    let _: Option<VecDeque<String>> = ctx_65
        .get_mut_request()
        .get_mut_querys()
        .insert(long_65, dq_65);
    assert_eq!(
        eng_64.process_request_sync(&mut ctx_65),
        Some(Status::Continue)
    );
    let bypass_eng: OpenRedirectGuardEngine = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_excluded_path("/login"),
    )
    .unwrap();
    let mut ctx_byp: Context = Context::default();
    ctx_byp
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/login".to_owned());
    assert_eq!(
        bypass_eng.process_request_sync(&mut ctx_byp),
        Some(Status::Continue)
    );
    ctx_byp
        .get_mut_response()
        .set_status_code(302)
        .set_header(LOCATION, "https://evil.example");
    assert!(!bypass_eng.process_response_sync(&mut ctx_byp));
    let mut ctx_multi_q: Context = Context::default();
    ctx_multi_q
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/login".to_owned());
    let mut dq_none: VecDeque<String> = VecDeque::new();
    dq_none.push_back("/ok".to_owned());
    let _: Option<VecDeque<String>> = ctx_multi_q
        .get_mut_request()
        .get_mut_querys()
        .insert("none".to_owned(), dq_none);
    let mut dq_two: VecDeque<String> = VecDeque::new();
    dq_two.push_back("/a".to_owned());
    dq_two.push_back("/b".to_owned());
    let _: Option<VecDeque<String>> = ctx_multi_q
        .get_mut_request()
        .get_mut_querys()
        .insert("next".to_owned(), dq_two);
    let def_eng: OpenRedirectGuardEngine =
        OpenRedirectGuardEngine::compile(OpenRedirectGuardConfig::default()).unwrap();
    assert_eq!(
        def_eng.process_request_sync(&mut ctx_multi_q),
        Some(Status::Continue)
    );
    let small_q_eng: OpenRedirectGuardEngine = OpenRedirectGuardEngine::compile(
        OpenRedirectGuardConfig::default().with_query_params(["next"]),
    )
    .unwrap();
    let mut ctx_small_q_miss: Context = Context::default();
    ctx_small_q_miss
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/login".to_owned());
    let _: Option<VecDeque<String>> = ctx_small_q_miss
        .get_mut_request()
        .get_mut_querys()
        .insert("none".to_owned(), VecDeque::from(["/ok".to_owned()]));
    assert_eq!(
        small_q_eng.process_request_sync(&mut ctx_small_q_miss),
        Some(Status::Continue)
    );
}
