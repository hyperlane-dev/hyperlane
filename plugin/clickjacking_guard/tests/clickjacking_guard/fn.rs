use super::*;

fn set_req_header(req: &mut Request, name: &str, value: &str) {
    let mut q: VecDeque<String> = VecDeque::with_capacity(1);
    q.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(name.to_owned(), q);
}

fn make_ctx(path: &str, headers: &[(&str, &str)]) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_path(path.to_owned());
    req.set_method(Method::Get);
    req.set_version(HttpVersion::Http1_1);
    for &(k, v) in headers {
        set_req_header(req, k, v);
    }
    ctx
}

async fn make_tcp_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    (Stream::new(server, RequestConfig::default(), false), client)
}

#[test]
fn test_errors_presets_builders_and_debug() {
    let e_path: ClickjackingGuardError = ClickjackingGuardError::InvalidPath("bad".to_owned());
    let e_origin: ClickjackingGuardError = ClickjackingGuardError::InvalidOrigin("bad".to_owned());
    let e_group: ClickjackingGuardError =
        ClickjackingGuardError::InvalidReportGroup("bad".to_owned());
    let e_empty: ClickjackingGuardError = ClickjackingGuardError::EmptyAllowOrigins;
    let e_init: ClickjackingGuardError = ClickjackingGuardError::AlreadyInitialized;
    assert!(e_path.to_string().contains("bad"));
    assert!(e_origin.to_string().contains("bad"));
    assert!(e_group.to_string().contains("bad"));
    assert!(e_empty.to_string().contains("AllowOrigins"));
    assert!(e_init.to_string().contains("already initialized"));

    let p_strict: ClickjackingGuardConfig =
        ClickjackingGuardConfig::from_preset(ClickjackingGuardPreset::StrictDeny);
    assert_eq!(p_strict.get_policy(), &ClickjackingPolicy::Deny);
    assert!(p_strict.get_overwrite_existing());
    assert!(p_strict.get_emit_diagnostic_header());

    let p_default: ClickjackingGuardConfig = ClickjackingGuardConfig::default();
    assert_eq!(p_default.get_policy(), &ClickjackingPolicy::SameOrigin);
    assert!(!p_default.get_overwrite_existing());

    let partner_url: String = concat!("https:", "/", "/", "partner.example.com").to_owned();
    let p_partner: ClickjackingGuardConfig =
        ClickjackingGuardConfig::from_preset(ClickjackingGuardPreset::PartnerEmbed(vec![
            partner_url.clone(),
        ]));
    assert_eq!(
        p_partner.get_policy(),
        &ClickjackingPolicy::AllowOrigins(vec![partner_url.clone()])
    );
    assert!(p_partner.get_allow_self_with_origins());

    let p_audit: ClickjackingGuardConfig =
        ClickjackingGuardConfig::from_preset(ClickjackingGuardPreset::AuditReportOnly);
    assert_eq!(p_audit.get_policy(), &ClickjackingPolicy::ReportOnly);
    assert!(p_audit.get_monitor_only());
    assert!(p_audit.get_emit_diagnostic_header());

    let p_disabled: ClickjackingGuardConfig =
        ClickjackingGuardConfig::from_preset(ClickjackingGuardPreset::Disabled);
    assert!(!p_disabled.get_enabled());
    assert_eq!(p_disabled.get_policy(), &ClickjackingPolicy::Disabled);

    let rule: ClickjackingPathRule = ClickjackingPathRule::new("/embed")
        .with_enabled(true)
        .with_policy(ClickjackingPolicy::AllowOrigins(vec![partner_url.clone()]))
        .with_inspect_request_framing(true)
        .with_monitor_only(false)
        .with_html_only(true)
        .with_overwrite_existing(true)
        .with_report_to("csp-endpoint");
    assert_eq!(rule.get_prefix(), "/embed");
    assert!(rule.get_enabled());
    assert_eq!(rule.get_inspect_request_framing(), Some(true));
    assert_eq!(rule.get_monitor_only(), Some(false));
    assert_eq!(rule.get_html_only(), Some(true));
    assert_eq!(rule.get_overwrite_existing(), Some(true));
    assert_eq!(rule.get_report_to().as_deref(), Some("csp-endpoint"));

    let built: ClickjackingGuardConfig = ClickjackingGuardConfig::default()
        .with_enabled(true)
        .with_policy(ClickjackingPolicy::SameOrigin)
        .with_allow_self_with_origins(false)
        .with_emit_x_frame_options(true)
        .with_emit_csp_frame_ancestors(true)
        .with_emit_legacy_allow_from(true)
        .with_inspect_request_framing(true)
        .with_monitor_only(false)
        .with_overwrite_existing(false)
        .with_html_only(false)
        .with_report_to("default-group")
        .with_report_only_origin(partner_url)
        .with_emit_diagnostic_header(true)
        .with_path_rule(rule)
        .with_excluded_path("/healthz")
        .with_excluded_prefix("/static");
    let engine: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(built).unwrap();
    let dbg_str: String = format!("{engine:?}");
    assert!(dbg_str.contains("ClickjackingGuardEngine"));
}

#[test]
fn test_simd_helpers_parsers_html_filter_and_csp_merge() {
    assert!(!has_unsafe_ascii_simd(b"clean-short"));
    assert!(has_unsafe_ascii_simd(b"bad space"));
    assert!(has_unsafe_ascii_simd(b"bad\x7fdel"));
    assert!(!has_unsafe_ascii_simd(b"0123456789abcdef0123456789abcdef"));
    assert!(has_unsafe_ascii_simd(b"0123456789abcde 0123456789abcdef"));
    assert!(has_unsafe_ascii_simd(
        b"0123456789abcdef0123456789abc\x7fef"
    ));
    assert!(has_unsafe_ascii_simd(b"0123456789abcdef\n"));

    let mut ubuf: [MaybeUninit<u8>; USIZE_STACK_BUF_LEN] =
        [MaybeUninit::uninit(); USIZE_STACK_BUF_LEN];
    assert_eq!(format_usize_stack(0, &mut ubuf), b"0");
    assert_eq!(format_usize_stack(7, &mut ubuf), b"7");
    assert_eq!(format_usize_stack(42, &mut ubuf), b"42");
    assert_eq!(format_usize_stack(403, &mut ubuf), b"403");
    assert_eq!(format_usize_stack(12_345, &mut ubuf), b"12345");

    assert!(normalize_config_path("").is_err());
    assert!(normalize_config_path("no-slash").is_err());
    assert!(normalize_config_path("/bad path").is_err());
    let too_long_path: String = format!("/{}", "a".repeat(MAX_PATH_LEN));
    assert!(normalize_config_path(&too_long_path).is_err());
    assert_eq!(normalize_config_path("/").unwrap(), "/");
    assert_eq!(normalize_config_path(concat!("/", "/", "/")).unwrap(), "/");
    assert_eq!(normalize_config_path("/embed/").unwrap(), "/embed");

    assert!(matches_segment_prefix("/anything", "/"));
    assert!(!matches_segment_prefix("/em", "/embed"));
    assert!(!matches_segment_prefix("/embedx", "/embed"));
    assert!(matches_segment_prefix("/embed", "/embed"));
    assert!(matches_segment_prefix("/embed/v1", "/embed"));

    assert!(validate_report_group("").is_err());
    assert!(validate_report_group("bad group").is_err());
    assert!(validate_report_group(&"a".repeat(MAX_REPORT_GROUP_LEN + 1)).is_err());
    assert_eq!(
        validate_report_group(" csp-endpoint ").unwrap(),
        "csp-endpoint"
    );

    assert_eq!(split_authority_host_port(""), None);
    assert_eq!(split_authority_host_port("[]"), None);
    assert_eq!(split_authority_host_port("[::1"), None);
    assert_eq!(split_authority_host_port("[::1]junk"), None);
    assert_eq!(split_authority_host_port("[::1]:0"), None);
    assert_eq!(split_authority_host_port("[::1]:abc"), None);
    assert_eq!(split_authority_host_port("[::1]"), Some(("[::1]", None)));
    assert_eq!(
        split_authority_host_port("[::1]:8443"),
        Some(("[::1]", Some(8443)))
    );
    assert_eq!(split_authority_host_port(":80"), None);
    assert_eq!(split_authority_host_port("example.com:"), None);
    assert_eq!(split_authority_host_port("example.com:0"), None);
    assert_eq!(split_authority_host_port("example.com:bad"), None);
    assert_eq!(
        split_authority_host_port("example.com:8080"),
        Some(("example.com", Some(8080)))
    );
    assert_eq!(
        split_authority_host_port("example.com"),
        Some(("example.com", None))
    );

    assert!(normalize_allowed_origin("").is_err());
    assert!(normalize_allowed_origin("ftp:example.com").is_err());
    assert!(
        normalize_allowed_origin(&format!(
            "{}{}",
            SCHEME_HTTPS_PREFIX,
            "a".repeat(MAX_ORIGIN_LEN)
        ))
        .is_err()
    );
    assert!(normalize_allowed_origin(&format!("{SCHEME_HTTPS_PREFIX}a b.com")).is_err());
    assert!(normalize_allowed_origin(&format!("{SCHEME_HTTPS_PREFIX}a.com/path")).is_err());
    assert!(normalize_allowed_origin(&format!("{SCHEME_HTTPS_PREFIX}a.com?q=1")).is_err());
    assert!(normalize_allowed_origin(&format!("{SCHEME_HTTPS_PREFIX}a.com#h")).is_err());
    assert!(normalize_allowed_origin(&format!("{SCHEME_HTTPS_PREFIX}user@a.com")).is_err());
    assert!(normalize_allowed_origin(&format!("{SCHEME_HTTPS_PREFIX}a.com:0")).is_err());
    assert!(normalize_allowed_origin(&format!("{SCHEME_HTTPS_PREFIX}.a.com")).is_err());
    assert!(normalize_allowed_origin(&format!("{SCHEME_HTTPS_PREFIX}a.com.")).is_err());
    assert!(normalize_allowed_origin(&format!("{SCHEME_HTTPS_PREFIX}*.com")).is_err());
    assert!(normalize_allowed_origin(&format!("{SCHEME_HTTPS_PREFIX}bad_host.com")).is_err());

    let o_https: NormalizedOriginEntry =
        normalize_allowed_origin(&format!("{SCHEME_HTTPS_PREFIX}Partner.Example.com:443/"))
            .unwrap();
    assert!(o_https.0);
    assert_eq!(o_https.1.as_ref(), "partner.example.com");
    assert_eq!(o_https.2, None);
    assert!(!o_https.3);
    assert_eq!(
        o_https.4,
        format!("{SCHEME_HTTPS_PREFIX}partner.example.com")
    );

    let o_http_port: NormalizedOriginEntry =
        normalize_allowed_origin(&format!("{SCHEME_HTTP_PREFIX}*.Partner.Example.com:8080"))
            .unwrap();
    assert!(!o_http_port.0);
    assert_eq!(o_http_port.1.as_ref(), ".partner.example.com");
    assert_eq!(o_http_port.2, Some(8080));
    assert!(o_http_port.3);
    assert_eq!(
        o_http_port.4,
        format!("{SCHEME_HTTP_PREFIX}*.partner.example.com:8080")
    );
    let o_http_default: NormalizedOriginEntry =
        normalize_allowed_origin(&format!("{SCHEME_HTTP_PREFIX}legacy.example.com:80")).unwrap();
    assert_eq!(o_http_default.2, None);

    assert_eq!(parse_incoming_origin("null"), None);
    assert_eq!(
        parse_incoming_origin(&format!("{SCHEME_HTTPS_PREFIX}u@evil.com/x")),
        None
    );
    assert_eq!(
        parse_incoming_origin(&format!(
            "{SCHEME_HTTPS_PREFIX}app.example.com:443/page?a=1#b"
        )),
        Some((true, "app.example.com", None))
    );
    assert_eq!(
        parse_incoming_origin(&format!("{SCHEME_HTTP_PREFIX}app.example.com:8080/x")),
        Some((false, "app.example.com", Some(8080)))
    );
    assert_eq!(
        parse_incoming_origin(&format!("{SCHEME_HTTP_PREFIX}app.example.com:80/x")),
        Some((false, "app.example.com", None))
    );

    let exact_rule: CompiledOriginRule = CompiledOriginRule {
        is_https: true,
        host_pattern: Box::from("partner.example.com"),
        port: None,
        is_wildcard: false,
    };
    let wild_rule: CompiledOriginRule = CompiledOriginRule {
        is_https: true,
        host_pattern: Box::from(".partner.example.com"),
        port: None,
        is_wildcard: true,
    };
    assert!(origin_matches_rule(
        (true, "PARTNER.EXAMPLE.COM", None),
        &exact_rule
    ));
    assert!(!origin_matches_rule(
        (false, "partner.example.com", None),
        &exact_rule
    ));
    assert!(!origin_matches_rule(
        (true, "partner.example.com", Some(8443)),
        &exact_rule
    ));
    assert!(origin_matches_rule(
        (true, "sub.partner.example.com", None),
        &wild_rule
    ));
    assert!(!origin_matches_rule(
        (true, "partner.example.com", None),
        &wild_rule
    ));

    assert!(origin_matches_host(
        (true, "app.example.com", None),
        "APP.EXAMPLE.COM:443"
    ));
    assert!(origin_matches_host(
        (false, "app.example.com", None),
        "app.example.com:80"
    ));
    assert!(!origin_matches_host((true, "app.example.com", None), ""));
    assert!(!origin_matches_host(
        (true, "other.example.com", None),
        "app.example.com"
    ));

    assert!(is_frame_fetch_dest("iframe"));
    assert!(is_frame_fetch_dest("FRAME"));
    assert!(is_frame_fetch_dest("embed"));
    assert!(is_frame_fetch_dest("object"));
    assert!(!is_frame_fetch_dest("document"));
    assert!(!is_frame_fetch_dest("image"));
    assert!(!is_frame_fetch_dest("script"));

    assert!(is_html_content_type("text/html"));
    assert!(is_html_content_type("TEXT/HTML; charset=utf-8"));
    assert!(is_html_content_type("text/html "));
    assert!(is_html_content_type("text/html\t; charset=utf-8"));
    assert!(!is_html_content_type("text/htmlx"));
    assert!(is_html_content_type("application/xhtml+xml"));
    assert!(is_html_content_type("APPLICATION/XHTML+XML; charset=utf-8"));
    assert!(is_html_content_type("application/xhtml+xml "));
    assert!(is_html_content_type("application/xhtml+xml\t"));
    assert!(!is_html_content_type("application/xhtml+xmlx"));
    assert!(!is_html_content_type("application/json"));
    assert!(!is_html_content_type("text/csv"));

    assert_eq!(find_frame_ancestors_span("default-src 'self'"), None);
    assert_eq!(
        find_frame_ancestors_span("frame-ancestors-extra 'self'"),
        None
    );
    assert_eq!(
        find_frame_ancestors_span("default-src 'self'; FRAME-ANCESTORS 'none'; img-src *"),
        Some((20, 42))
    );
    assert_eq!(
        find_frame_ancestors_span("  frame-ancestors  "),
        Some((2, 17))
    );

    let mut csp_buf: [MaybeUninit<u8>; CSP_MERGE_STACK_CAP] =
        [MaybeUninit::uninit(); CSP_MERGE_STACK_CAP];
    assert_eq!(
        merge_csp_into_stack("", FRAME_ANCESTORS_SELF, None, &mut csp_buf),
        Some(FRAME_ANCESTORS_SELF)
    );
    assert_eq!(
        merge_csp_into_stack(
            "default-src 'self';",
            FRAME_ANCESTORS_SELF,
            None,
            &mut csp_buf
        ),
        Some("default-src 'self'; frame-ancestors 'self'")
    );
    assert_eq!(
        merge_csp_into_stack(
            "default-src 'self'",
            FRAME_ANCESTORS_SELF,
            None,
            &mut csp_buf
        ),
        Some("default-src 'self'; frame-ancestors 'self'")
    );
    assert_eq!(
        merge_csp_into_stack(
            "default-src 'self'; frame-ancestors 'none'; img-src *",
            FRAME_ANCESTORS_SELF,
            Some((20, 42)),
            &mut csp_buf,
        ),
        Some("default-src 'self'; frame-ancestors 'self'; img-src *")
    );
    let huge_csp: String = format!(
        "default-src {}; script-src 'self'",
        "a".repeat(CSP_MERGE_STACK_CAP)
    );
    assert_eq!(
        merge_csp_into_stack(&huge_csp, FRAME_ANCESTORS_NONE, None, &mut csp_buf),
        None
    );
    let huge_with_fa: String = format!(
        "default-src {}; frame-ancestors 'self'",
        "a".repeat(CSP_MERGE_STACK_CAP)
    );
    let huge_span: CspDirectiveSpan = find_frame_ancestors_span(&huge_with_fa).unwrap();
    assert_eq!(
        merge_csp_into_stack(
            &huge_with_fa,
            FRAME_ANCESTORS_NONE,
            Some(huge_span),
            &mut csp_buf
        ),
        None
    );
    assert!(merge_csp_heap_fallback("", FRAME_ANCESTORS_NONE, None) == FRAME_ANCESTORS_NONE);
    assert!(
        merge_csp_heap_fallback("default-src 'self';", FRAME_ANCESTORS_NONE, None)
            == "default-src 'self'; frame-ancestors 'none'"
    );
    assert!(
        merge_csp_heap_fallback("default-src 'self'", FRAME_ANCESTORS_NONE, None)
            == "default-src 'self'; frame-ancestors 'none'"
    );
    assert!(
        merge_csp_heap_fallback(&huge_with_fa, FRAME_ANCESTORS_NONE, Some(huge_span))
            .ends_with(FRAME_ANCESTORS_NONE)
    );

    let mut diag_buf: [MaybeUninit<u8>; DIAG_HEADER_STACK_CAP] =
        [MaybeUninit::uninit(); DIAG_HEADER_STACK_CAP];
    let outcomes: [(ClickjackingOutcome, Option<ClickjackingViolation>, &str); 7] = [
        (ClickjackingOutcome::Allowed, None, "allow"),
        (ClickjackingOutcome::HeadersApplied, None, "protected"),
        (ClickjackingOutcome::Bypassed, None, "bypass"),
        (
            ClickjackingOutcome::BlockedRequest,
            Some(ClickjackingViolation::FrameEmbeddingDenied),
            "block; reason=frame-denied",
        ),
        (
            ClickjackingOutcome::BlockedRequest,
            Some(ClickjackingViolation::CrossSiteFrameBlocked),
            "block; reason=cross-site-frame",
        ),
        (
            ClickjackingOutcome::Monitored,
            Some(ClickjackingViolation::UntrustedFrameOrigin),
            "monitor; reason=untrusted-origin",
        ),
        (ClickjackingOutcome::Monitored, None, "monitor"),
    ];
    for (outcome, violation, expected) in outcomes {
        let sum: ClickjackingGuardSummary = ClickjackingGuardSummary {
            outcome,
            violation,
            frame_request_detected: false,
            x_frame_options_applied: false,
            csp_applied: false,
        };
        assert_eq!(
            format_diagnostic_header_stack(&sum, &mut diag_buf),
            expected
        );
    }
}

#[test]
fn test_small_and_large_maps_and_keep_alive_slot_reuse() {
    let empty_req: Request = Request::default();
    let empty_scan: ScannedFrameHeaders<'_> = scan_frame_headers(empty_req.get_headers());
    assert!(empty_scan.sec_fetch_dest.is_none());

    let mut small_req: Request = Request::default();
    let _: Option<VecDeque<String>> = small_req
        .get_mut_headers()
        .insert("empty-hdr".to_owned(), VecDeque::new());
    set_req_header(&mut small_req, "x-unrelated", "1");
    set_req_header(&mut small_req, HOST, "app.example.com");
    set_req_header(
        &mut small_req,
        HEADER_ORIGIN,
        &format!("{SCHEME_HTTPS_PREFIX}app.example.com"),
    );
    set_req_header(
        &mut small_req,
        REFERER,
        &format!("{SCHEME_HTTPS_PREFIX}app.example.com/p"),
    );
    set_req_header(&mut small_req, HEADER_SEC_FETCH_DEST, "iframe");
    set_req_header(&mut small_req, HEADER_SEC_FETCH_SITE, "same-origin");
    let small_scan: ScannedFrameHeaders<'_> = scan_frame_headers(small_req.get_headers());
    assert_eq!(small_scan.host, Some("app.example.com"));
    assert_eq!(small_scan.sec_fetch_dest, Some("iframe"));
    assert_eq!(small_scan.sec_fetch_site, Some("same-origin"));
    assert!(small_scan.origin.is_some());
    assert!(small_scan.referer.is_some());

    let mut large_req: Request = Request::default();
    for i in 0..24usize {
        set_req_header(&mut large_req, &format!("x-pad-{i}"), "v");
    }
    set_req_header(&mut large_req, HEADER_SEC_FETCH_DEST, "frame");
    set_req_header(&mut large_req, HEADER_SEC_FETCH_SITE, "cross-site");
    let large_scan: ScannedFrameHeaders<'_> = scan_frame_headers(large_req.get_headers());
    assert_eq!(large_scan.sec_fetch_dest, Some("frame"));
    assert_eq!(large_scan.sec_fetch_site, Some("cross-site"));

    let mut resp_empty: Response = Response::default();
    assert_eq!(
        find_response_header_back(resp_empty.get_headers(), X_FRAME_OPTIONS),
        None
    );
    resp_empty.set_header("X-Custom", "1");
    assert_eq!(
        find_response_header_back(resp_empty.get_headers(), X_FRAME_OPTIONS),
        None
    );
    resp_empty.set_header(X_FRAME_OPTIONS, X_FRAME_OPTIONS_DENY);
    assert_eq!(
        find_response_header_back(resp_empty.get_headers(), X_FRAME_OPTIONS),
        Some(X_FRAME_OPTIONS_DENY)
    );
    for i in 0..24usize {
        resp_empty.set_header(format!("x-rpad-{i}"), "v");
    }
    assert_eq!(
        find_response_header_back(resp_empty.get_headers(), X_FRAME_OPTIONS),
        Some(X_FRAME_OPTIONS_DENY)
    );
    assert_eq!(
        find_response_header_back(resp_empty.get_headers(), CONTENT_SECURITY_POLICY),
        None
    );

    let mut ctx: Context = Context::default();
    assert_eq!(load_summary(&ctx), None);
    assert!(!take_reject_pending(&mut ctx));

    let s1: ClickjackingGuardSummary = ClickjackingGuardSummary {
        outcome: ClickjackingOutcome::Allowed,
        violation: None,
        frame_request_detected: false,
        x_frame_options_applied: false,
        csp_applied: false,
    };
    store_summary(&mut ctx, s1);
    assert_eq!(load_summary(&ctx), Some(s1));

    let s2: ClickjackingGuardSummary = ClickjackingGuardSummary {
        outcome: ClickjackingOutcome::HeadersApplied,
        violation: None,
        frame_request_detected: false,
        x_frame_options_applied: true,
        csp_applied: true,
    };
    store_summary(&mut ctx, s2);
    assert_eq!(load_summary(&ctx), Some(s2));

    let shared_summary: ArcAnySendSync = Arc::clone(
        ctx.get_attributes()
            .get(ATTR_CLICKJACKING_SUMMARY_MAP_KEY)
            .unwrap(),
    );
    store_summary(&mut ctx, s1);
    drop(shared_summary);
    assert_eq!(load_summary(&ctx), Some(s1));

    store_reject_pending(&mut ctx);
    assert!(take_reject_pending(&mut ctx));
    assert!(!take_reject_pending(&mut ctx));
    store_reject_pending(&mut ctx);
    let shared_rej: ArcAnySendSync = Arc::clone(
        ctx.get_attributes()
            .get(ATTR_CLICKJACKING_REJECT_MAP_KEY)
            .unwrap(),
    );
    store_reject_pending(&mut ctx);
    drop(shared_rej);
    let shared_rej2: ArcAnySendSync = Arc::clone(
        ctx.get_attributes()
            .get(ATTR_CLICKJACKING_REJECT_MAP_KEY)
            .unwrap(),
    );
    assert!(!take_reject_pending(&mut ctx));
    drop(shared_rej2);
    assert!(take_reject_pending(&mut ctx));

    for i in 0..24usize {
        let _: Option<ArcAnySendSync> = ctx
            .get_mut_attributes()
            .insert(format!("pad_{i}"), Arc::new(i));
    }
    store_summary(&mut ctx, s2);
    assert_eq!(load_summary(&ctx), Some(s2));
    store_reject_pending(&mut ctx);
    assert!(take_reject_pending(&mut ctx));
    assert!(find_attr_slot_mut(ctx.get_mut_attributes(), "missing").is_none());
    assert!(find_attr_ref(ctx.get_attributes(), "missing").is_none());
}

#[test]
fn test_engine_compile_errors_and_all_policies_request_and_response() {
    assert!(matches!(
        ClickjackingGuardEngine::compile(
            ClickjackingGuardConfig::default()
                .with_policy(ClickjackingPolicy::AllowOrigins(Vec::new()))
        ),
        Err(ClickjackingGuardError::EmptyAllowOrigins)
    ));
    assert!(matches!(
        ClickjackingGuardEngine::compile(
            ClickjackingGuardConfig::default().with_excluded_path("bad")
        ),
        Err(ClickjackingGuardError::InvalidPath(_))
    ));
    assert!(matches!(
        ClickjackingGuardEngine::compile(
            ClickjackingGuardConfig::default().with_excluded_prefix("bad")
        ),
        Err(ClickjackingGuardError::InvalidPath(_))
    ));
    assert!(matches!(
        ClickjackingGuardEngine::compile(
            ClickjackingGuardConfig::default().with_path_rule(ClickjackingPathRule::new("bad"))
        ),
        Err(ClickjackingGuardError::InvalidPath(_))
    ));
    assert!(matches!(
        ClickjackingGuardEngine::compile(
            ClickjackingGuardConfig::default().with_report_to("bad group")
        ),
        Err(ClickjackingGuardError::InvalidReportGroup(_))
    ));
    assert!(matches!(
        ClickjackingGuardEngine::compile(
            ClickjackingGuardConfig::default()
                .with_policy(ClickjackingPolicy::AllowOrigins(vec!["bad".to_owned()]))
        ),
        Err(ClickjackingGuardError::InvalidOrigin(_))
    ));
    assert!(matches!(
        ClickjackingGuardEngine::compile(
            ClickjackingGuardConfig::default()
                .with_policy(ClickjackingPolicy::ReportOnly)
                .with_report_only_origin("bad")
        ),
        Err(ClickjackingGuardError::InvalidOrigin(_))
    ));

    let partner_a: String = format!("{SCHEME_HTTPS_PREFIX}partner.example.com");
    let partner_wild: String = format!("{SCHEME_HTTPS_PREFIX}*.embed.example.org");
    let evil_origin: String = format!("{SCHEME_HTTPS_PREFIX}evil.example.net");
    let self_origin: String = format!("{SCHEME_HTTPS_PREFIX}app.example.com");

    let mut cfg: ClickjackingGuardConfig =
        ClickjackingGuardConfig::from_preset(ClickjackingGuardPreset::SameOriginDefault)
            .with_emit_diagnostic_header(true)
            .with_path_rule(
                ClickjackingPathRule::new("/admin").with_policy(ClickjackingPolicy::Deny),
            )
            .with_path_rule(
                ClickjackingPathRule::new("/admin/audit")
                    .with_policy(ClickjackingPolicy::Deny)
                    .with_monitor_only(true),
            )
            .with_path_rule(ClickjackingPathRule::new("/embed").with_policy(
                ClickjackingPolicy::AllowOrigins(vec![partner_a.clone(), partner_wild.clone()]),
            ))
            .with_path_rule(
                ClickjackingPathRule::new("/report")
                    .with_policy(ClickjackingPolicy::ReportOnly)
                    .with_report_to("frame-reports"),
            )
            .with_path_rule(ClickjackingPathRule::new("/off").with_enabled(false))
            .with_path_rule(
                ClickjackingPathRule::new("/no-req").with_inspect_request_framing(false),
            )
            .with_path_rule(ClickjackingPathRule::new("/html").with_html_only(true))
            .with_path_rule(ClickjackingPathRule::new("/force").with_overwrite_existing(true))
            .with_excluded_path("/healthz")
            .with_excluded_prefix("/static");
    for i in 0..10usize {
        cfg = cfg.with_excluded_path(format!("/excl-{i}"));
    }
    let engine: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(cfg).unwrap();

    let mut ctx_excl: Context = make_ctx("/healthz", &[(HEADER_SEC_FETCH_DEST, "iframe")]);
    assert!(engine.process_request_sync(&mut ctx_excl));
    let sum_excl: ClickjackingGuardSummary = engine.process_response_sync(&mut ctx_excl);
    assert_eq!(sum_excl.get_outcome(), ClickjackingOutcome::Bypassed);

    let mut ctx_excl_pref: Context = make_ctx("/static/app.js", &[]);
    assert!(engine.process_request_sync(&mut ctx_excl_pref));
    assert_eq!(
        engine
            .process_response_sync(&mut ctx_excl_pref)
            .get_outcome(),
        ClickjackingOutcome::Bypassed
    );

    let mut ctx_excl_miss_mask: Context = make_ctx("/z", &[]);
    assert!(engine.process_request_sync(&mut ctx_excl_miss_mask));

    let mut ctx_off: Context = make_ctx("/off/page", &[(HEADER_SEC_FETCH_DEST, "iframe")]);
    assert!(engine.process_request_sync(&mut ctx_off));
    assert_eq!(
        engine.process_response_sync(&mut ctx_off).get_outcome(),
        ClickjackingOutcome::Bypassed
    );

    let mut ctx_no_req: Context = make_ctx(
        "/no-req/page",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "cross-site"),
        ],
    );
    assert!(engine.process_request_sync(&mut ctx_no_req));
    let sum_no_req: ClickjackingGuardSummary = engine.process_response_sync(&mut ctx_no_req);
    assert!(sum_no_req.get_x_frame_options_applied());
    assert!(sum_no_req.get_csp_applied());

    let mut ctx_doc: Context = make_ctx("/home", &[(HEADER_SEC_FETCH_DEST, "document")]);
    assert!(engine.process_request_sync(&mut ctx_doc));
    let sum_doc: ClickjackingGuardSummary = engine.process_response_sync(&mut ctx_doc);
    assert_eq!(sum_doc.get_outcome(), ClickjackingOutcome::HeadersApplied);
    assert_eq!(
        find_response_header_back(ctx_doc.get_response().get_headers(), X_FRAME_OPTIONS),
        Some(X_FRAME_OPTIONS_SAMEORIGIN)
    );
    assert_eq!(
        find_response_header_back(
            ctx_doc.get_response().get_headers(),
            CONTENT_SECURITY_POLICY
        ),
        Some(FRAME_ANCESTORS_SELF)
    );
    assert_eq!(
        find_response_header_back(
            ctx_doc.get_response().get_headers(),
            HEADER_X_CLICKJACKING_GUARD
        ),
        Some("protected")
    );

    let mut ctx_admin_block: Context =
        make_ctx("/admin/users", &[(HEADER_SEC_FETCH_DEST, "iframe")]);
    assert!(!engine.process_request_sync(&mut ctx_admin_block));
    let sum_ab: ClickjackingGuardSummary =
        ClickjackingGuardPlugin::summary(&ctx_admin_block).unwrap();
    assert_eq!(sum_ab.get_outcome(), ClickjackingOutcome::BlockedRequest);
    assert_eq!(
        sum_ab.get_violation(),
        Some(ClickjackingViolation::FrameEmbeddingDenied)
    );
    assert!(sum_ab.get_frame_request_detected());

    let mut ctx_admin_mon: Context = make_ctx("/admin/audit", &[(HEADER_SEC_FETCH_DEST, "frame")]);
    assert!(engine.process_request_sync(&mut ctx_admin_mon));
    let sum_am: ClickjackingGuardSummary = engine.process_response_sync(&mut ctx_admin_mon);
    assert_eq!(sum_am.get_outcome(), ClickjackingOutcome::Monitored);
    assert_eq!(
        find_response_header_back(
            ctx_admin_mon.get_response().get_headers(),
            HEADER_X_CLICKJACKING_GUARD
        ),
        Some("monitor; reason=frame-denied")
    );

    let mut ctx_so_ok: Context = make_ctx(
        "/dashboard",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "same-origin"),
        ],
    );
    assert!(engine.process_request_sync(&mut ctx_so_ok));
    let mut ctx_so_none: Context = make_ctx(
        "/dashboard",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "none"),
        ],
    );
    assert!(engine.process_request_sync(&mut ctx_so_none));
    let mut ctx_so_cross: Context = make_ctx(
        "/dashboard",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "cross-site"),
        ],
    );
    assert!(!engine.process_request_sync(&mut ctx_so_cross));
    let mut ctx_so_samesite: Context = make_ctx(
        "/dashboard",
        &[
            (HEADER_SEC_FETCH_DEST, "embed"),
            (HEADER_SEC_FETCH_SITE, "same-site"),
        ],
    );
    assert!(!engine.process_request_sync(&mut ctx_so_samesite));
    let mut ctx_so_nosite_ok: Context = make_ctx(
        "/dashboard",
        &[
            (HEADER_SEC_FETCH_DEST, "object"),
            (HEADER_ORIGIN, &self_origin),
            (HOST, "app.example.com"),
        ],
    );
    assert!(engine.process_request_sync(&mut ctx_so_nosite_ok));
    let mut ctx_so_nosite_bad: Context = make_ctx(
        "/dashboard",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (REFERER, &evil_origin),
            (HOST, "app.example.com"),
        ],
    );
    assert!(!engine.process_request_sync(&mut ctx_so_nosite_bad));
    let mut ctx_so_nosite_nohost: Context = make_ctx(
        "/dashboard",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_ORIGIN, &self_origin),
        ],
    );
    assert!(!engine.process_request_sync(&mut ctx_so_nosite_nohost));
    let mut ctx_so_nosite_bad_origin: Context = make_ctx(
        "/dashboard",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_ORIGIN, "null"),
            (HOST, "app.example.com"),
        ],
    );
    assert!(!engine.process_request_sync(&mut ctx_so_nosite_bad_origin));
    let mut ctx_so_nosite_empty: Context = make_ctx(
        "/dashboard",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "other"),
        ],
    );
    assert!(engine.process_request_sync(&mut ctx_so_nosite_empty));

    let mut ctx_emb_self: Context = make_ctx(
        "/embed/widget",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "same-origin"),
        ],
    );
    assert!(engine.process_request_sync(&mut ctx_emb_self));
    let mut ctx_emb_partner: Context = make_ctx(
        "/embed/widget",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "cross-site"),
            (HEADER_ORIGIN, &partner_a),
        ],
    );
    assert!(engine.process_request_sync(&mut ctx_emb_partner));
    let mut ctx_emb_wild: Context = make_ctx(
        "/embed/widget",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "cross-site"),
            (
                REFERER,
                &format!("{SCHEME_HTTPS_PREFIX}shop.embed.example.org/checkout"),
            ),
        ],
    );
    assert!(engine.process_request_sync(&mut ctx_emb_wild));
    let mut ctx_emb_self_host: Context = make_ctx(
        "/embed/widget",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_ORIGIN, &self_origin),
            (HOST, "app.example.com"),
        ],
    );
    assert!(engine.process_request_sync(&mut ctx_emb_self_host));
    let mut ctx_emb_bad: Context = make_ctx(
        "/embed/widget",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "cross-site"),
            (HEADER_ORIGIN, &evil_origin),
        ],
    );
    assert!(!engine.process_request_sync(&mut ctx_emb_bad));
    let mut ctx_emb_null: Context = make_ctx(
        "/embed/widget",
        &[(HEADER_SEC_FETCH_DEST, "iframe"), (HEADER_ORIGIN, "null")],
    );
    assert!(!engine.process_request_sync(&mut ctx_emb_null));
    let mut ctx_emb_missing_cross: Context = make_ctx(
        "/embed/widget",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "cross-site"),
        ],
    );
    assert!(!engine.process_request_sync(&mut ctx_emb_missing_cross));
    let mut ctx_emb_missing_samesite: Context = make_ctx(
        "/embed/widget",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "same-site"),
        ],
    );
    assert!(!engine.process_request_sync(&mut ctx_emb_missing_samesite));
    let mut ctx_emb_missing_nosite: Context =
        make_ctx("/embed/widget", &[(HEADER_SEC_FETCH_DEST, "iframe")]);
    assert!(engine.process_request_sync(&mut ctx_emb_missing_nosite));
    let _: ClickjackingGuardSummary = engine.process_response_sync(&mut ctx_emb_partner);
    assert_eq!(
        find_response_header_back(
            ctx_emb_partner.get_response().get_headers(),
            X_FRAME_OPTIONS
        ),
        None
    );
    assert_eq!(
        find_response_header_back(
            ctx_emb_partner.get_response().get_headers(),
            CONTENT_SECURITY_POLICY
        ),
        Some(format!("frame-ancestors 'self' {partner_a} {partner_wild}").as_str())
    );

    let mut ctx_rep: Context = make_ctx(
        "/report/page",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "cross-site"),
            (HEADER_ORIGIN, &evil_origin),
        ],
    );
    assert!(engine.process_request_sync(&mut ctx_rep));
    let _: ClickjackingGuardSummary = engine.process_response_sync(&mut ctx_rep);
    assert_eq!(
        find_response_header_back(
            ctx_rep.get_response().get_headers(),
            HEADER_CONTENT_SECURITY_POLICY_REPORT_ONLY
        ),
        Some("frame-ancestors 'self'; report-to frame-reports")
    );
    let mut ctx_rep_merge: Context = make_ctx("/report/page", &[]);
    ctx_rep_merge.get_mut_response().set_header(
        HEADER_CONTENT_SECURITY_POLICY_REPORT_ONLY,
        "default-src 'self'",
    );
    let _: ClickjackingGuardSummary = engine.process_response_sync(&mut ctx_rep_merge);
    assert_eq!(
        find_response_header_back(
            ctx_rep_merge.get_response().get_headers(),
            HEADER_CONTENT_SECURITY_POLICY_REPORT_ONLY
        ),
        Some("default-src 'self'; frame-ancestors 'self'; report-to frame-reports")
    );
    let mut ctx_rep_has_rt: Context = make_ctx("/report/page", &[]);
    ctx_rep_has_rt.get_mut_response().set_header(
        HEADER_CONTENT_SECURITY_POLICY_REPORT_ONLY,
        "default-src 'self'; report-to existing",
    );
    let _: ClickjackingGuardSummary = engine.process_response_sync(&mut ctx_rep_has_rt);
    assert_eq!(
        find_response_header_back(
            ctx_rep_has_rt.get_response().get_headers(),
            HEADER_CONTENT_SECURITY_POLICY_REPORT_ONLY
        ),
        Some("default-src 'self'; report-to existing; frame-ancestors 'self'")
    );

    let mut ctx_html_skip: Context = make_ctx("/html/api", &[]);
    ctx_html_skip
        .get_mut_response()
        .set_header(CONTENT_TYPE, "application/json");
    assert_eq!(
        engine
            .process_response_sync(&mut ctx_html_skip)
            .get_outcome(),
        ClickjackingOutcome::Bypassed
    );
    let mut ctx_html_mon: Context = make_ctx(
        "/html/api",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "cross-site"),
        ],
    );
    store_summary(
        &mut ctx_html_mon,
        ClickjackingGuardSummary {
            outcome: ClickjackingOutcome::Monitored,
            violation: Some(ClickjackingViolation::CrossSiteFrameBlocked),
            frame_request_detected: true,
            x_frame_options_applied: false,
            csp_applied: false,
        },
    );
    ctx_html_mon
        .get_mut_response()
        .set_header(CONTENT_TYPE, "application/json");
    assert_eq!(
        engine
            .process_response_sync(&mut ctx_html_mon)
            .get_outcome(),
        ClickjackingOutcome::Monitored
    );
    let mut ctx_html_ok: Context = make_ctx("/html/page", &[]);
    ctx_html_ok
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/html; charset=utf-8");
    assert_eq!(
        engine.process_response_sync(&mut ctx_html_ok).get_outcome(),
        ClickjackingOutcome::HeadersApplied
    );

    let mut ctx_preserve: Context = make_ctx("/preserve", &[]);
    ctx_preserve
        .get_mut_response()
        .set_header(X_FRAME_OPTIONS, X_FRAME_OPTIONS_DENY)
        .set_header(
            CONTENT_SECURITY_POLICY,
            "default-src 'self'; frame-ancestors 'none'",
        );
    let sum_pres: ClickjackingGuardSummary = engine.process_response_sync(&mut ctx_preserve);
    assert!(!sum_pres.get_x_frame_options_applied());
    assert!(!sum_pres.get_csp_applied());
    assert_eq!(
        find_response_header_back(
            ctx_preserve.get_response().get_headers(),
            CONTENT_SECURITY_POLICY
        ),
        Some("default-src 'self'; frame-ancestors 'none'")
    );

    let mut ctx_force: Context = make_ctx("/force/page", &[]);
    ctx_force
        .get_mut_response()
        .set_header(X_FRAME_OPTIONS, X_FRAME_OPTIONS_DENY)
        .set_header(
            CONTENT_SECURITY_POLICY,
            "default-src 'self'; frame-ancestors 'none'",
        );
    let sum_force: ClickjackingGuardSummary = engine.process_response_sync(&mut ctx_force);
    assert!(sum_force.get_x_frame_options_applied());
    assert!(sum_force.get_csp_applied());
    assert_eq!(
        find_response_header_back(ctx_force.get_response().get_headers(), X_FRAME_OPTIONS),
        Some(X_FRAME_OPTIONS_SAMEORIGIN)
    );
    assert_eq!(
        find_response_header_back(
            ctx_force.get_response().get_headers(),
            CONTENT_SECURITY_POLICY
        ),
        Some("default-src 'self'; frame-ancestors 'self'")
    );

    let mut ctx_huge_csp: Context = make_ctx("/huge", &[]);
    let huge_existing: String = format!("default-src {}", "x".repeat(CSP_MERGE_STACK_CAP));
    ctx_huge_csp
        .get_mut_response()
        .set_header(CONTENT_SECURITY_POLICY, huge_existing);
    let _: ClickjackingGuardSummary = engine.process_response_sync(&mut ctx_huge_csp);
    assert!(
        find_response_header_back(
            ctx_huge_csp.get_response().get_headers(),
            CONTENT_SECURITY_POLICY
        )
        .unwrap()
        .ends_with(FRAME_ANCESTORS_SELF)
    );

    let legacy_engine: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::default()
            .with_policy(ClickjackingPolicy::AllowOrigins(vec![partner_a.clone()]))
            .with_allow_self_with_origins(false)
            .with_emit_legacy_allow_from(true),
    )
    .unwrap();
    let mut ctx_legacy: Context = make_ctx("/legacy", &[]);
    let _: ClickjackingGuardSummary = legacy_engine.process_response_sync(&mut ctx_legacy);
    assert_eq!(
        find_response_header_back(ctx_legacy.get_response().get_headers(), X_FRAME_OPTIONS),
        Some(format!("ALLOW-FROM {partner_a}").as_str())
    );
    assert_eq!(
        find_response_header_back(
            ctx_legacy.get_response().get_headers(),
            CONTENT_SECURITY_POLICY
        ),
        Some(format!("frame-ancestors {partner_a}").as_str())
    );

    let ro_none_engine: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::default()
            .with_policy(ClickjackingPolicy::ReportOnly)
            .with_allow_self_with_origins(false),
    )
    .unwrap();
    let mut ctx_ro_none: Context = make_ctx("/ro", &[(HEADER_SEC_FETCH_DEST, "iframe")]);
    assert!(ro_none_engine.process_request_sync(&mut ctx_ro_none));
    let sum_ro: ClickjackingGuardSummary = ro_none_engine.process_response_sync(&mut ctx_ro_none);
    assert_eq!(
        sum_ro.get_violation(),
        Some(ClickjackingViolation::FrameEmbeddingDenied)
    );
    assert_eq!(
        find_response_header_back(
            ctx_ro_none.get_response().get_headers(),
            HEADER_CONTENT_SECURITY_POLICY_REPORT_ONLY
        ),
        Some(FRAME_ANCESTORS_NONE)
    );

    let ro_origins_engine: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::default()
            .with_policy(ClickjackingPolicy::ReportOnly)
            .with_report_only_origin(partner_a.clone()),
    )
    .unwrap();
    let mut ctx_ro_orig: Context = make_ctx("/ro-orig", &[]);
    let _: ClickjackingGuardSummary = ro_origins_engine.process_response_sync(&mut ctx_ro_orig);
    assert_eq!(
        find_response_header_back(
            ctx_ro_orig.get_response().get_headers(),
            HEADER_CONTENT_SECURITY_POLICY_REPORT_ONLY
        ),
        Some(format!("frame-ancestors 'self' {partner_a}").as_str())
    );

    let disabled_engine: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::from_preset(ClickjackingGuardPreset::Disabled)
            .with_emit_x_frame_options(false)
            .with_emit_csp_frame_ancestors(false),
    )
    .unwrap();
    let mut ctx_dis: Context = make_ctx("/dis", &[]);
    assert!(disabled_engine.process_request_sync(&mut ctx_dis));
    assert_eq!(
        disabled_engine
            .process_response_sync(&mut ctx_dis)
            .get_outcome(),
        ClickjackingOutcome::Bypassed
    );
    let mut dummy_rule: CompiledClickjackingRule =
        CompiledClickjackingRule::compile(RuleCompileInput {
            prefix: Box::from(""),
            enabled: false,
            policy: &ClickjackingPolicy::Disabled,
            config: &ClickjackingGuardConfig::default(),
            inspect_request_framing: false,
            monitor_only: false,
            html_only: false,
            overwrite_existing: false,
            report_to: None,
        })
        .unwrap();
    dummy_rule.policy_kind = CompiledPolicyKind::Disabled;
    assert_eq!(
        dummy_rule.evaluate_frame_request(&ScannedFrameHeaders::default()),
        None
    );

    let root_rule_engine: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::default()
            .with_path_rule(ClickjackingPathRule::new("/").with_policy(ClickjackingPolicy::Deny))
            .with_excluded_path("/"),
    )
    .unwrap();
    let mut ctx_root: Context = make_ctx("/", &[]);
    assert!(root_rule_engine.process_request_sync(&mut ctx_root));
    let mut ctx_nonroot: Context = make_ctx("/other", &[(HEADER_SEC_FETCH_DEST, "iframe")]);
    assert!(!root_rule_engine.process_request_sync(&mut ctx_nonroot));

    let no_headers_engine: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::default()
            .with_emit_x_frame_options(false)
            .with_emit_csp_frame_ancestors(false),
    )
    .unwrap();
    let mut ctx_nh: Context = make_ctx("/nh", &[]);
    let sum_nh: ClickjackingGuardSummary = no_headers_engine.process_response_sync(&mut ctx_nh);
    assert!(!sum_nh.get_x_frame_options_applied());
    assert!(!sum_nh.get_csp_applied());

    let metrics: ClickjackingGuardMetricsSnapshot = engine.metrics();
    assert!(metrics.get_requests_checked() > 0);
    assert!(metrics.get_responses_checked() > 0);
    assert!(metrics.get_frame_requests_detected() > 0);
    assert!(metrics.get_blocked_requests() > 0);
    assert!(metrics.get_monitored_violations() > 0);
    assert!(metrics.get_headers_applied() > 0);
    assert!(metrics.get_csp_merged() > 0);
    assert!(metrics.get_bypassed() > 0);
}

#[tokio::test]
async fn test_global_plugin_hooks_and_wire_responses() {
    let (mut stream_uninit, _client_uninit): (Stream, TcpStream) = make_tcp_pair().await;
    let mut ctx_uninit: Context = make_ctx("/uninit", &[(HEADER_SEC_FETCH_DEST, "iframe")]);
    assert!(ClickjackingGuardPlugin::engine().is_none());
    assert!(ClickjackingGuardPlugin::metrics().is_none());
    assert_eq!(
        ClickjackingGuardRequestHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let hook_req_uninit: ClickjackingGuardRequestHook =
        ClickjackingGuardRequestHook::new(&mut stream_uninit, &mut ctx_uninit).await;
    assert_eq!(
        hook_req_uninit
            .handle(&mut stream_uninit, &mut ctx_uninit)
            .await,
        Status::Continue
    );
    assert_eq!(
        ClickjackingGuardResponseHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let hook_resp_uninit: ClickjackingGuardResponseHook =
        ClickjackingGuardResponseHook::new(&mut stream_uninit, &mut ctx_uninit).await;
    assert_eq!(
        hook_resp_uninit
            .handle(&mut stream_uninit, &mut ctx_uninit)
            .await,
        Status::Continue
    );

    let cfg: ClickjackingGuardConfig =
        ClickjackingGuardConfig::from_preset(ClickjackingGuardPreset::StrictDeny);
    let engine: ClickjackingGuardEngine = ClickjackingGuardPlugin::init(cfg.clone()).unwrap();
    assert!(matches!(
        ClickjackingGuardPlugin::init(cfg),
        Err(ClickjackingGuardError::AlreadyInitialized)
    ));
    assert!(ClickjackingGuardPlugin::engine().is_some());
    assert!(ClickjackingGuardPlugin::metrics().is_some());

    let (mut s_ok, _c_ok): (Stream, TcpStream) = make_tcp_pair().await;
    let mut ctx_ok: Context = make_ctx("/page", &[(HEADER_SEC_FETCH_DEST, "document")]);
    assert_eq!(
        ClickjackingGuardRequestHook::try_handle_sync(&mut s_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    let req_hook_ok: ClickjackingGuardRequestHook =
        ClickjackingGuardRequestHook::new(&mut s_ok, &mut ctx_ok).await;
    assert_eq!(
        req_hook_ok.handle(&mut s_ok, &mut ctx_ok).await,
        Status::Continue
    );
    assert_eq!(
        ClickjackingGuardResponseHook::try_handle_sync(&mut s_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    let resp_hook_ok: ClickjackingGuardResponseHook =
        ClickjackingGuardResponseHook::new(&mut s_ok, &mut ctx_ok).await;
    assert_eq!(
        resp_hook_ok.handle(&mut s_ok, &mut ctx_ok).await,
        Status::Continue
    );
    assert_eq!(
        find_response_header_back(ctx_ok.get_response().get_headers(), X_FRAME_OPTIONS),
        Some(X_FRAME_OPTIONS_DENY)
    );

    let (mut s_h1, mut c_h1): (Stream, TcpStream) = make_tcp_pair().await;
    let mut ctx_h1: Context = make_ctx("/secret", &[(HEADER_SEC_FETCH_DEST, "iframe")]);
    assert_eq!(
        ClickjackingGuardRequestHook::try_handle_sync(&mut s_h1, &mut ctx_h1),
        None
    );
    let req_hook_h1: ClickjackingGuardRequestHook =
        ClickjackingGuardRequestHook::new(&mut s_h1, &mut ctx_h1).await;
    assert_eq!(
        req_hook_h1.handle(&mut s_h1, &mut ctx_h1).await,
        Status::Reject
    );
    drop(s_h1);
    let mut wire_h1: Vec<u8> = Vec::new();
    let _: io::Result<usize> = c_h1.read_to_end(&mut wire_h1).await;
    let text_h1: &str = from_utf8(&wire_h1).unwrap();
    assert!(text_h1.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(text_h1.contains("X-Frame-Options: DENY"));
    assert!(text_h1.contains(FRAME_ANCESTORS_NONE));
    assert!(text_h1.contains(DEFAULT_REJECT_403_BODY));

    let (mut s_head, mut c_head): (Stream, TcpStream) = make_tcp_pair().await;
    let mut ctx_head: Context = make_ctx("/secret", &[(HEADER_SEC_FETCH_DEST, "iframe")]);
    ctx_head.get_mut_request().set_method(Method::Head);
    let req_hook_head: ClickjackingGuardRequestHook =
        ClickjackingGuardRequestHook::new(&mut s_head, &mut ctx_head).await;
    assert_eq!(
        req_hook_head.handle(&mut s_head, &mut ctx_head).await,
        Status::Reject
    );
    drop(s_head);
    let mut wire_head: Vec<u8> = Vec::new();
    let _: io::Result<usize> = c_head.read_to_end(&mut wire_head).await;
    let text_head: &str = from_utf8(&wire_head).unwrap();
    assert!(text_head.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(!text_head.contains(DEFAULT_REJECT_403_BODY));

    let (mut s_h2, _c_h2): (Stream, TcpStream) = make_tcp_pair().await;
    let mut ctx_h2: Context = make_ctx("/secret", &[(HEADER_SEC_FETCH_DEST, "iframe")]);
    ctx_h2.get_mut_request().set_version(HttpVersion::Http2);
    engine.send_reject_response(&mut s_h2, &mut ctx_h2).await;
    assert_eq!(ctx_h2.get_response().get_status_code(), STATUS_403_CODE);
    assert_eq!(
        find_response_header_back(ctx_h2.get_response().get_headers(), X_FRAME_OPTIONS),
        Some(X_FRAME_OPTIONS_DENY)
    );
}

#[test]
fn test_clickjacking_guard_branch_edge_cases() {
    assert!(matches_segment_prefix("/anything", "/"));
    let (pmask, proot, pmin): PrefixFilterMeta =
        build_prefix_filter_meta(&[Box::from("/"), Box::from("/embed")]);
    assert!(proot);
    assert_eq!(pmin, 1usize);
    assert!(mask256_contains(&pmask, b'e'));

    assert!(normalize_allowed_origin(&format!("{SCHEME_HTTPS_PREFIX}*.localhost")).is_err());
    assert!(normalize_allowed_origin(&format!("{SCHEME_HTTPS_PREFIX}*.")).is_err());
    assert!(normalize_allowed_origin(&format!("{SCHEME_HTTPS_PREFIX}*..example.com")).is_err());
    assert!(parse_incoming_origin(&format!("{SCHEME_HTTPS_PREFIX}user@example.com")).is_none());
    assert!(parse_incoming_origin(&format!("ftp:{SCHEME_HTTP_PREFIX}example.com")).is_none());
    assert_eq!(
        parse_incoming_origin(&format!("{SCHEME_HTTPS_PREFIX}example.com?q=1")),
        Some((true, "example.com", None))
    );
    assert_eq!(
        parse_incoming_origin(&format!("{SCHEME_HTTPS_PREFIX}example.com#frag")),
        Some((true, "example.com", None))
    );
    assert_eq!(
        parse_incoming_origin(&format!("{SCHEME_HTTPS_PREFIX}example.com:443")),
        Some((true, "example.com", None))
    );
    assert_eq!(
        parse_incoming_origin(&format!("{SCHEME_HTTPS_PREFIX}example.com:8443")),
        Some((true, "example.com", Some(8443)))
    );
    assert_eq!(
        parse_incoming_origin(&format!("{SCHEME_HTTP_PREFIX}example.com:80")),
        Some((false, "example.com", None))
    );
    assert_eq!(
        parse_incoming_origin(&format!("{SCHEME_HTTP_PREFIX}example.com:8080")),
        Some((false, "example.com", Some(8080)))
    );
    assert!(!origin_matches_host((true, "example.com", None), ":::bad"));
    assert!(origin_matches_host(
        (true, "example.com", None),
        "example.com:443"
    ));
    assert!(!origin_matches_host(
        (true, "example.com", Some(8443)),
        "example.com:443"
    ));
    assert!(origin_matches_host(
        (false, "example.com", None),
        "example.com:80"
    ));

    let mut large_req: Request = Request::default();
    for idx in 0..20usize {
        let _: Option<VecDeque<String>> = large_req
            .get_mut_headers()
            .insert(format!("x-h-{idx}"), VecDeque::from(["1".to_owned()]));
    }
    let _: Option<VecDeque<String>> = large_req.get_mut_headers().insert(
        HEADER_SEC_FETCH_DEST.to_owned(),
        VecDeque::from(["iframe".to_owned()]),
    );
    let _: Option<VecDeque<String>> = large_req.get_mut_headers().insert(
        HEADER_SEC_FETCH_SITE.to_owned(),
        VecDeque::from(["cross-site".to_owned()]),
    );
    let _: Option<VecDeque<String>> = large_req.get_mut_headers().insert(
        HEADER_ORIGIN.to_owned(),
        VecDeque::from([format!("{SCHEME_HTTPS_PREFIX}p.test")]),
    );
    let _: Option<VecDeque<String>> = large_req.get_mut_headers().insert(
        REFERER.to_owned(),
        VecDeque::from([format!("{SCHEME_HTTPS_PREFIX}r.test/a")]),
    );
    let _: Option<VecDeque<String>> = large_req
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["app.test".to_owned()]));
    let scanned_large: ScannedFrameHeaders<'_> = scan_frame_headers(large_req.get_headers());
    assert_eq!(scanned_large.sec_fetch_dest, Some("iframe"));
    assert_eq!(scanned_large.sec_fetch_site, Some("cross-site"));
    assert!(scanned_large.origin.is_some());
    assert!(scanned_large.referer.is_some());
    assert_eq!(scanned_large.host, Some("app.test"));

    let mut small_unknown_req: Request = Request::default();
    let _: Option<VecDeque<String>> = small_unknown_req.get_mut_headers().insert(
        "x-14-byte-hdr!".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    let _: Option<VecDeque<String>> = small_unknown_req
        .get_mut_headers()
        .insert("x-4b".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> = small_unknown_req
        .get_mut_headers()
        .insert("x-6byt".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> = small_unknown_req
        .get_mut_headers()
        .insert("x-7byte".to_owned(), VecDeque::from(["v".to_owned()]));
    let scanned_small: ScannedFrameHeaders<'_> =
        scan_frame_headers(small_unknown_req.get_headers());
    assert_eq!(scanned_small.host, None);

    assert!(is_html_content_type("text/html"));
    assert!(is_html_content_type("text/html; charset=utf-8"));
    assert!(is_html_content_type("text/html ; charset=utf-8"));
    assert!(is_html_content_type("text/html\t; charset=utf-8"));
    assert!(!is_html_content_type("text/htmlx"));
    assert!(!is_html_content_type("text/htmx"));
    assert!(is_html_content_type("application/xhtml+xml"));
    assert!(is_html_content_type("application/xhtml+xml; charset=utf-8"));
    assert!(is_html_content_type(
        "application/xhtml+xml ; charset=utf-8"
    ));
    assert!(is_html_content_type(
        "application/xhtml+xml\t; charset=utf-8"
    ));
    assert!(!is_html_content_type("application/xhtml+xmlx"));
    assert!(!is_html_content_type("application/xhtml+bad"));
    assert!(!is_html_content_type("application/json"));
    assert!(!is_html_content_type("text/plain; charset=utf-8"));
    assert!(!is_html_content_type("applicatXXX/xhtml+xml"));
    assert!(!is_html_content_type("short"));

    let empty_resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    assert_eq!(
        find_response_header_back(&empty_resp_hdrs, X_FRAME_OPTIONS),
        None
    );
    let mut small_resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> = small_resp_hdrs.insert(
        "x-other-15-byte".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    assert_eq!(
        find_response_header_back(&small_resp_hdrs, X_FRAME_OPTIONS),
        None
    );
    let mut large_resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    for idx in 0..20usize {
        let _: Option<VecDeque<String>> =
            large_resp_hdrs.insert(format!("x-r-{idx}"), VecDeque::from(["1".to_owned()]));
    }
    assert_eq!(
        find_response_header_back(&large_resp_hdrs, X_FRAME_OPTIONS),
        None
    );
    let _: Option<VecDeque<String>> = large_resp_hdrs.insert(
        X_FRAME_OPTIONS.to_owned(),
        VecDeque::from([X_FRAME_OPTIONS_DENY.to_owned()]),
    );
    assert_eq!(
        find_response_header_back(&large_resp_hdrs, X_FRAME_OPTIONS),
        Some(X_FRAME_OPTIONS_DENY)
    );

    assert_eq!(
        find_frame_ancestors_span("  frame-ancestors  "),
        Some((2, 17))
    );
    assert_eq!(
        find_frame_ancestors_span("   ; frame-ancestors 'self'"),
        Some((5, 27))
    );
    assert_eq!(find_frame_ancestors_span("frame-ancestors-x 'none'"), None);
    assert_eq!(
        find_frame_ancestors_span("default-src 'self' example.com;"),
        None
    );
    assert_eq!(
        find_frame_ancestors_span("default-src 'self';   frame-ancestors 'none'  "),
        Some((22, 44))
    );

    let mut small_attr_ctx: Context = Context::default();
    small_attr_ctx.set_attribute("unrelated", "1".to_owned());
    assert!(
        find_attr_ref(
            small_attr_ctx.get_attributes(),
            ATTR_CLICKJACKING_SUMMARY_MAP_KEY
        )
        .is_none()
    );
    let _: Option<ArcAnySendSync> = small_attr_ctx
        .get_mut_attributes()
        .insert(ATTR_CLICKJACKING_SUMMARY_MAP_KEY.to_owned(), Arc::new(1u8));
    store_summary(&mut small_attr_ctx, ClickjackingGuardSummary::default());
    let _: Option<ArcAnySendSync> = small_attr_ctx
        .get_mut_attributes()
        .insert(ATTR_CLICKJACKING_REJECT_MAP_KEY.to_owned(), Arc::new(1u8));
    assert!(!take_reject_pending(&mut small_attr_ctx));
    store_reject_pending(&mut small_attr_ctx);
    assert!(take_reject_pending(&mut small_attr_ctx));

    let mut large_ctx: Context = Context::default();
    for idx in 0..20usize {
        large_ctx.set_attribute(format!("k{idx}"), "v".to_owned());
    }
    assert!(
        find_attr_ref(
            large_ctx.get_attributes(),
            ATTR_CLICKJACKING_SUMMARY_MAP_KEY
        )
        .is_none()
    );
    let sample_sum: ClickjackingGuardSummary = ClickjackingGuardSummary::default();
    store_summary(&mut large_ctx, sample_sum);
    assert!(
        find_attr_ref(
            large_ctx.get_attributes(),
            ATTR_CLICKJACKING_SUMMARY_MAP_KEY
        )
        .is_some()
    );
    let shared_sum: ArcAnySendSync = Arc::clone(
        large_ctx
            .get_attributes()
            .get(ATTR_CLICKJACKING_SUMMARY_MAP_KEY)
            .unwrap(),
    );
    store_summary(&mut large_ctx, sample_sum);
    drop(shared_sum);

    store_reject_pending(&mut large_ctx);
    store_reject_pending(&mut large_ctx);
    let shared_rej: ArcAnySendSync = Arc::clone(
        large_ctx
            .get_attributes()
            .get(ATTR_CLICKJACKING_REJECT_MAP_KEY)
            .unwrap(),
    );
    assert!(!take_reject_pending(&mut large_ctx));
    store_reject_pending(&mut large_ctx);
    drop(shared_rej);
    assert!(take_reject_pending(&mut large_ctx));
    assert!(!take_reject_pending(&mut large_ctx));

    let p1: String = format!("{SCHEME_HTTPS_PREFIX}a.partner.test");
    let p2: String = format!("{SCHEME_HTTPS_PREFIX}b.partner.test");
    let multi_no_self: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::default()
            .with_policy(ClickjackingPolicy::AllowOrigins(vec![
                p1.clone(),
                p2.clone(),
            ]))
            .with_allow_self_with_origins(false),
    )
    .unwrap();
    let mut ctx_mns: Context = make_ctx(
        "/mns",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "same-origin"),
            (HEADER_ORIGIN, &p2),
        ],
    );
    assert!(multi_no_self.process_request_sync(&mut ctx_mns));
    let _: ClickjackingGuardSummary = multi_no_self.process_response_sync(&mut ctx_mns);
    assert_eq!(
        find_response_header_back(
            ctx_mns.get_response().get_headers(),
            CONTENT_SECURITY_POLICY
        ),
        Some(format!("frame-ancestors {p1} {p2}").as_str())
    );

    let allow_self_eng: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::default()
            .with_policy(ClickjackingPolicy::AllowOrigins(vec![p1.clone()]))
            .with_allow_self_with_origins(true)
            .with_path_rule(
                ClickjackingPathRule::new("/scoped").with_policy(ClickjackingPolicy::Deny),
            )
            .with_excluded_prefix("/static"),
    )
    .unwrap();
    let mut ctx_as_none: Context = make_ctx(
        "/",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "none"),
        ],
    );
    assert!(allow_self_eng.process_request_sync(&mut ctx_as_none));
    let mut ctx_as_other: Context = make_ctx(
        "/z",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "other"),
            (HEADER_ORIGIN, &p2),
            (HOST, "app.test"),
        ],
    );
    assert!(!allow_self_eng.process_request_sync(&mut ctx_as_other));
    let mut ctx_as_no_match_host: Context = make_ctx(
        "/other",
        &[(HEADER_SEC_FETCH_DEST, "iframe"), (HEADER_ORIGIN, &p1)],
    );
    assert!(allow_self_eng.process_request_sync(&mut ctx_as_no_match_host));
    let mut ctx_as_scoped_miss: Context = make_ctx("/sc", &[]);
    assert!(allow_self_eng.process_request_sync(&mut ctx_as_scoped_miss));

    let ro_multi_no_self: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::default()
            .with_policy(ClickjackingPolicy::ReportOnly)
            .with_allow_self_with_origins(false)
            .with_report_only_origin(p1.clone())
            .with_report_only_origin(p2.clone()),
    )
    .unwrap();
    let mut ctx_ro_mns: Context = make_ctx("/ro-mns", &[]);
    let _: ClickjackingGuardSummary = ro_multi_no_self.process_response_sync(&mut ctx_ro_mns);
    assert_eq!(
        find_response_header_back(
            ctx_ro_mns.get_response().get_headers(),
            HEADER_CONTENT_SECURITY_POLICY_REPORT_ONLY
        ),
        Some(format!("frame-ancestors {p1} {p2}").as_str())
    );

    let mut ctx_as_other_no_orig: Context = make_ctx(
        "/z",
        &[
            (HEADER_SEC_FETCH_DEST, "iframe"),
            (HEADER_SEC_FETCH_SITE, "other"),
        ],
    );
    assert!(allow_self_eng.process_request_sync(&mut ctx_as_other_no_orig));

    let root_excl_eng: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::default().with_excluded_prefix("/"),
    )
    .unwrap();
    let mut ctx_re: Context = make_ctx("/anything", &[]);
    assert!(root_excl_eng.process_request_sync(&mut ctx_re));
    assert_eq!(
        root_excl_eng
            .process_response_sync(&mut ctx_re)
            .get_outcome(),
        ClickjackingOutcome::Bypassed
    );
}

#[test]
fn test_clickjacking_guard_r80_coverage_edges() {
    let mut small_resp: Response = Response::default();
    let _: Option<VecDeque<String>> = small_resp
        .get_mut_headers()
        .insert(X_FRAME_OPTIONS.to_owned(), VecDeque::new());
    set_response_header_in_place(&mut small_resp, X_FRAME_OPTIONS, X_FRAME_OPTIONS_DENY);
    assert_eq!(
        find_response_header_back(small_resp.get_headers(), X_FRAME_OPTIONS),
        Some(X_FRAME_OPTIONS_DENY)
    );
    let mut large_resp: Response = Response::default();
    for i in 0..20usize {
        large_resp.set_header(format!("x-cj-{i}"), "v");
    }
    let scan_none: ScannedResponseHeaders<'_> =
        scan_response_headers_single_pass(large_resp.get_headers(), false, false, None);
    assert!(scan_none.content_type.is_none());
    assert!(!scan_none.has_xfo);
    assert!(scan_none.existing_csp.is_none());
    large_resp.set_header(CONTENT_TYPE, "text/html");
    large_resp.set_header(X_FRAME_OPTIONS, X_FRAME_OPTIONS_DENY);
    large_resp.set_header(CONTENT_SECURITY_POLICY, "default-src 'self'");
    let scan_all: ScannedResponseHeaders<'_> = scan_response_headers_single_pass(
        large_resp.get_headers(),
        true,
        true,
        Some(CONTENT_SECURITY_POLICY),
    );
    assert_eq!(scan_all.content_type, Some("text/html"));
    assert!(scan_all.has_xfo);
    assert_eq!(scan_all.existing_csp, Some("default-src 'self'"));
    set_response_header_in_place(&mut large_resp, X_FRAME_OPTIONS, X_FRAME_OPTIONS_DENY);
    set_response_header_in_place(&mut large_resp, X_FRAME_OPTIONS, X_FRAME_OPTIONS_SAMEORIGIN);
    let _: Option<VecDeque<String>> = large_resp
        .get_mut_headers()
        .insert(X_FRAME_OPTIONS.to_owned(), VecDeque::new());
    set_response_header_in_place(&mut large_resp, X_FRAME_OPTIONS, X_FRAME_OPTIONS_DENY);
    set_response_header_in_place(&mut large_resp, "x-fresh-large", "val");
    let mut compact_edge_resp: Response = Response::default();
    compact_edge_resp.set_header(CONTENT_TYPE, "text/html");
    compact_edge_resp.set_header("x-twelve-byt", "v");
    compact_edge_resp.set_header("x-fifteen-bytes", "v");
    compact_edge_resp.set_header("x-twenty-three-byte-hdr", "v");
    compact_edge_resp.set_header(CONTENT_SECURITY_POLICY, "default-src 'self'");
    let scan_no_ct_no_csp: ScannedResponseHeaders<'_> =
        scan_response_headers_single_pass(compact_edge_resp.get_headers(), false, true, None);
    assert!(scan_no_ct_no_csp.content_type.is_none());
    assert!(!scan_no_ct_no_csp.has_xfo);
    assert!(scan_no_ct_no_csp.existing_csp.is_none());
    let scan_with_csp: ScannedResponseHeaders<'_> = scan_response_headers_single_pass(
        compact_edge_resp.get_headers(),
        true,
        true,
        Some(CONTENT_SECURITY_POLICY),
    );
    assert_eq!(scan_with_csp.content_type, Some("text/html"));
    assert_eq!(scan_with_csp.existing_csp, Some("default-src 'self'"));

    let empty_hdrs: ResponseHeaders = ResponseHeaders::default();
    let empty_scan: ScannedResponseHeaders<'_> =
        scan_response_headers_single_pass(&empty_hdrs, true, true, None);
    assert!(empty_scan.content_type.is_none());
    let mut empty_xfo_sm: Response = Response::default();
    let _: Option<VecDeque<String>> = empty_xfo_sm.get_mut_headers().insert(
        X_FRAME_OPTIONS.to_owned(),
        VecDeque::from(["DENY".to_owned()]),
    );
    let scan_xfo_only: ScannedResponseHeaders<'_> =
        scan_response_headers_single_pass(empty_xfo_sm.get_headers(), false, true, None);
    assert!(scan_xfo_only.has_xfo);
    let mut empty_xfo_dq_sm: Response = Response::default();
    let _: Option<VecDeque<String>> = empty_xfo_dq_sm
        .get_mut_headers()
        .insert(X_FRAME_OPTIONS.to_owned(), VecDeque::new());
    let scan_xfo_empty: ScannedResponseHeaders<'_> =
        scan_response_headers_single_pass(empty_xfo_dq_sm.get_headers(), false, true, None);
    assert!(!scan_xfo_empty.has_xfo);
    let scan_no_xfo: ScannedResponseHeaders<'_> =
        scan_response_headers_single_pass(empty_xfo_dq_sm.get_headers(), false, false, None);
    assert!(!scan_no_xfo.has_xfo);
    let mut empty_resp_set: Response = Response::default();
    set_response_header_in_place(&mut empty_resp_set, X_FRAME_OPTIONS, X_FRAME_OPTIONS_DENY);
    set_response_header_in_place(&mut empty_resp_set, X_FRAME_OPTIONS, X_FRAME_OPTIONS_DENY);
    set_response_header_in_place(
        &mut empty_resp_set,
        X_FRAME_OPTIONS,
        X_FRAME_OPTIONS_SAMEORIGIN,
    );
    set_response_header_in_place(&mut empty_resp_set, "x-fresh-small", "val");

    let html_only_eng: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::from_preset(ClickjackingGuardPreset::StrictDeny)
            .with_html_only(true)
            .with_monitor_only(true),
    )
    .unwrap();
    let mut c_html_empty: Context = make_ctx("/p", &[(HEADER_SEC_FETCH_DEST, "iframe")]);
    assert!(html_only_eng.process_request_sync(&mut c_html_empty));
    let _: ClickjackingGuardSummary = html_only_eng.process_response_sync(&mut c_html_empty);
    let mut c_html_non_mon: Context = make_ctx("/p", &[]);
    let _: ClickjackingGuardSummary = html_only_eng.process_response_sync(&mut c_html_non_mon);

    let sm_eng: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::from_preset(ClickjackingGuardPreset::StrictDeny)
            .with_html_only(false)
            .with_overwrite_existing(true)
            .with_report_to("csp-ep")
            .with_emit_diagnostic_header(true),
    )
    .unwrap();
    let mut c_sm_xfo: Context = make_ctx("/p", &[]);
    c_sm_xfo
        .get_mut_response()
        .set_header(X_FRAME_OPTIONS, X_FRAME_OPTIONS_DENY)
        .set_header(CONTENT_SECURITY_POLICY, "");
    let _: ClickjackingGuardSummary = sm_eng.process_response_sync(&mut c_sm_xfo);
    let mut c_sm_xfo2: Context = make_ctx("/p", &[]);
    let _: Option<VecDeque<String>> = c_sm_xfo2
        .get_mut_response()
        .get_mut_headers()
        .insert(X_FRAME_OPTIONS.to_owned(), VecDeque::new());
    c_sm_xfo2
        .get_mut_response()
        .set_header(CONTENT_SECURITY_POLICY, "default-src 'self';");
    let _: ClickjackingGuardSummary = sm_eng.process_response_sync(&mut c_sm_xfo2);
    let mut c_sm_xfo3: Context = make_ctx("/p", &[]);
    c_sm_xfo3
        .get_mut_response()
        .set_header(X_FRAME_OPTIONS, X_FRAME_OPTIONS_SAMEORIGIN)
        .set_header(
            CONTENT_SECURITY_POLICY,
            "default-src 'self'; report-to existing; frame-ancestors 'self'",
        );
    let _: ClickjackingGuardSummary = sm_eng.process_response_sync(&mut c_sm_xfo3);
    let mut c_sm_big_csp: Context = make_ctx("/p", &[]);
    let huge_csp: String = format!(
        "default-src {}; frame-ancestors 'self'",
        "https://a.example.com ".repeat(60)
    );
    c_sm_big_csp
        .get_mut_response()
        .set_header(CONTENT_SECURITY_POLICY, huge_csp);
    let _: ClickjackingGuardSummary = sm_eng.process_response_sync(&mut c_sm_big_csp);
    let mut c_sm_ci: Context = make_ctx("/p", &[]);
    c_sm_ci
        .get_mut_response()
        .set_header("X-Frame-Options", X_FRAME_OPTIONS_SAMEORIGIN)
        .set_header("Content-Security-Policy", "default-src 'self'")
        .set_header("x-fifteen-bytes", "1")
        .set_header("x-twenty-three-byte-hdr", "1");
    let _: ClickjackingGuardSummary = sm_eng.process_response_sync(&mut c_sm_ci);
    let mut c_sm_no_csp_val: Context = make_ctx("/p", &[]);
    let _: Option<VecDeque<String>> = c_sm_no_csp_val
        .get_mut_response()
        .get_mut_headers()
        .insert(CONTENT_SECURITY_POLICY.to_owned(), VecDeque::new());
    let _: ClickjackingGuardSummary = sm_eng.process_response_sync(&mut c_sm_no_csp_val);

    let sm_no_ow_eng: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::from_preset(ClickjackingGuardPreset::StrictDeny)
            .with_html_only(false)
            .with_overwrite_existing(false)
            .with_monitor_only(true),
    )
    .unwrap();
    let mut c_sm_now: Context = make_ctx("/p", &[(HEADER_SEC_FETCH_DEST, "iframe")]);
    assert!(sm_no_ow_eng.process_request_sync(&mut c_sm_now));
    c_sm_now
        .get_mut_response()
        .set_header(X_FRAME_OPTIONS, X_FRAME_OPTIONS_SAMEORIGIN)
        .set_header(CONTENT_SECURITY_POLICY, "frame-ancestors 'self'");
    let _: ClickjackingGuardSummary = sm_no_ow_eng.process_response_sync(&mut c_sm_now);
    let mut c_sm_now_mon_add: Context = make_ctx("/p", &[(HEADER_SEC_FETCH_DEST, "iframe")]);
    assert!(sm_no_ow_eng.process_request_sync(&mut c_sm_now_mon_add));
    c_sm_now_mon_add
        .get_mut_response()
        .set_header("x-seed", "1");
    let _: ClickjackingGuardSummary = sm_no_ow_eng.process_response_sync(&mut c_sm_now_mon_add);

    let mut c_lg_ow: Context = make_ctx("/p", &[]);
    c_lg_ow
        .get_mut_response()
        .set_header(X_FRAME_OPTIONS, X_FRAME_OPTIONS_SAMEORIGIN)
        .set_header(CONTENT_SECURITY_POLICY, "default-src 'self'");
    c_lg_ow.get_mut_response().get_mut_headers().reserve(32);
    let _: ClickjackingGuardSummary = sm_eng.process_response_sync(&mut c_lg_ow);
    let mut c_lg_huge: Context = make_ctx("/p", &[]);
    let huge_csp2: String = format!(
        "default-src {}; frame-ancestors 'self'",
        "https://b.example.com ".repeat(60)
    );
    c_lg_huge
        .get_mut_response()
        .set_header(CONTENT_SECURITY_POLICY, huge_csp2);
    c_lg_huge.get_mut_response().get_mut_headers().reserve(32);
    let _: ClickjackingGuardSummary = sm_eng.process_response_sync(&mut c_lg_huge);
    let mut c_lg_has_rt: Context = make_ctx("/p", &[]);
    c_lg_has_rt
        .get_mut_response()
        .set_header(CONTENT_SECURITY_POLICY, "default-src 'self'; report-to ep");
    c_lg_has_rt.get_mut_response().get_mut_headers().reserve(32);
    let _: ClickjackingGuardSummary = sm_eng.process_response_sync(&mut c_lg_has_rt);
    let mut c_lg_mon_add: Context = make_ctx("/p", &[(HEADER_SEC_FETCH_DEST, "iframe")]);
    assert!(sm_no_ow_eng.process_request_sync(&mut c_lg_mon_add));
    c_lg_mon_add.get_mut_response().set_header("x-seed", "1");
    c_lg_mon_add
        .get_mut_response()
        .get_mut_headers()
        .reserve(32);
    let _: ClickjackingGuardSummary = sm_no_ow_eng.process_response_sync(&mut c_lg_mon_add);
    let mut c_lg_no_rt_merge: Context = make_ctx("/p", &[]);
    c_lg_no_rt_merge
        .get_mut_response()
        .set_header(CONTENT_SECURITY_POLICY, "default-src 'self'");
    c_lg_no_rt_merge
        .get_mut_response()
        .get_mut_headers()
        .reserve(32);
    let _: ClickjackingGuardSummary = sm_no_ow_eng.process_response_sync(&mut c_lg_no_rt_merge);
    let csp_only_eng: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::default()
            .with_html_only(false)
            .with_emit_x_frame_options(false)
            .with_emit_csp_frame_ancestors(true),
    )
    .unwrap();
    let mut c_lg_csp_only: Context = make_ctx("/p", &[]);
    c_lg_csp_only.get_mut_response().set_header("x-seed", "1");
    c_lg_csp_only
        .get_mut_response()
        .get_mut_headers()
        .reserve(32);
    let _: ClickjackingGuardSummary = csp_only_eng.process_response_sync(&mut c_lg_csp_only);
    let mut c_sm_no_emit_hdrs: Context = make_ctx("/p", &[]);
    c_sm_no_emit_hdrs
        .get_mut_response()
        .set_header(X_FRAME_OPTIONS, X_FRAME_OPTIONS_DENY)
        .set_header(CONTENT_SECURITY_POLICY, "default-src 'self'");
    let no_emit_eng_pre: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::default()
            .with_html_only(false)
            .with_emit_x_frame_options(false)
            .with_emit_csp_frame_ancestors(false),
    )
    .unwrap();
    let _: ClickjackingGuardSummary = no_emit_eng_pre.process_response_sync(&mut c_sm_no_emit_hdrs);
    let mut c_lg_empty_add: Context = make_ctx("/p", &[]);
    c_lg_empty_add.get_mut_response().set_header("x-seed", "1");
    c_lg_empty_add
        .get_mut_response()
        .get_mut_headers()
        .reserve(32);
    let _: ClickjackingGuardSummary = sm_eng.process_response_sync(&mut c_lg_empty_add);
    let mut c_lg_now: Context = make_ctx("/p", &[(HEADER_SEC_FETCH_DEST, "iframe")]);
    assert!(sm_no_ow_eng.process_request_sync(&mut c_lg_now));
    c_lg_now
        .get_mut_response()
        .set_header(X_FRAME_OPTIONS, X_FRAME_OPTIONS_SAMEORIGIN)
        .set_header(CONTENT_SECURITY_POLICY, "frame-ancestors 'self'");
    c_lg_now.get_mut_response().get_mut_headers().reserve(32);
    let _: ClickjackingGuardSummary = sm_no_ow_eng.process_response_sync(&mut c_lg_now);
    let mut c_lg_no_emit: Context = make_ctx("/p", &[]);
    c_lg_no_emit.get_mut_response().set_header("x-seed", "1");
    c_lg_no_emit
        .get_mut_response()
        .get_mut_headers()
        .reserve(32);
    let no_emit_eng: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(
        ClickjackingGuardConfig::default()
            .with_html_only(false)
            .with_emit_x_frame_options(false)
            .with_emit_csp_frame_ancestors(false),
    )
    .unwrap();
    let _: ClickjackingGuardSummary = no_emit_eng.process_response_sync(&mut c_lg_no_emit);
    let mut c_sm_no_emit: Context = make_ctx("/p", &[]);
    c_sm_no_emit.get_mut_response().set_header("x-seed", "1");
    let _: ClickjackingGuardSummary = no_emit_eng.process_response_sync(&mut c_sm_no_emit);
}
