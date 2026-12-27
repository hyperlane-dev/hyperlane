use super::*;

fn set_req_hdr(req: &mut Request, name: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(name.to_owned(), dq);
}

fn make_ctx(path: &str) -> Context {
    let mut ctx: Context = Context::default();
    let _: &mut Request = ctx.get_mut_request().set_path(path.to_owned());
    let _: &mut Request = ctx.get_mut_request().set_version(HttpVersion::Http1_1);
    let _: &mut Request = ctx.get_mut_request().set_method(Method::Get);
    ctx
}

async fn make_connected_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

#[test]
fn test_error_display_and_presets() {
    let errors: Vec<BandwidthLimitError> = vec![
        BandwidthLimitError::InvalidRate,
        BandwidthLimitError::InvalidBurst,
        BandwidthLimitError::InvalidPathRule("bad".to_owned()),
        BandwidthLimitError::InvalidContentType("bad ct".to_owned()),
        BandwidthLimitError::InvalidHeaderName("bad hdr".to_owned()),
        BandwidthLimitError::InvalidRejectStatus(200),
        BandwidthLimitError::InvalidHeaderValue("bad\r\n".to_owned()),
        BandwidthLimitError::AlreadyInitialized,
    ];
    for err in errors {
        let msg: String = err.to_string();
        assert!(!msg.is_empty());
        let dyn_err: &dyn Error = &err;
        assert!(dyn_err.source().is_none());
    }

    let def_cfg: BandwidthLimitConfig = BandwidthLimitConfig::default();
    assert_eq!(
        def_cfg,
        BandwidthLimitConfig::from_preset(BandwidthLimitPreset::DefaultApi)
    );
    let media: BandwidthLimitConfig =
        BandwidthLimitConfig::from_preset(BandwidthLimitPreset::MediaCdn);
    assert_eq!(media.get_bytes_per_sec(), MEDIA_CDN_BYTES_PER_SEC);
    assert_eq!(media.get_action(), BandwidthAction::Throttle);
    let tenant: BandwidthLimitConfig =
        BandwidthLimitConfig::from_preset(BandwidthLimitPreset::StrictTenant);
    assert_eq!(tenant.get_reject_status(), STATUS_BANDWIDTH_LIMIT_EXCEEDED);
    assert_eq!(
        tenant.get_max_request_bytes(),
        Some(STRICT_TENANT_MAX_REQUEST_BYTES)
    );
    let dl: BandwidthLimitConfig =
        BandwidthLimitConfig::from_preset(BandwidthLimitPreset::DownloadCap);
    assert_eq!(dl.get_min_response_bytes(), DOWNLOAD_CAP_MIN_RESPONSE_BYTES);
    let audit: BandwidthLimitConfig =
        BandwidthLimitConfig::from_preset(BandwidthLimitPreset::MonitorAudit);
    assert!(audit.get_monitor_only());
    assert!(audit.get_emit_action_header());
    assert!(audit.get_excluded_content_types().is_empty());

    assert_eq!(
        BandwidthLimitDecision::AllowDisabled.action_label(false),
        ACTION_BYPASSED
    );
    assert_eq!(
        BandwidthLimitDecision::AllowBypassed.action_label(false),
        ACTION_BYPASSED
    );
    assert_eq!(
        BandwidthLimitDecision::AllowExcludedPath.action_label(false),
        ACTION_BYPASSED
    );
    assert_eq!(
        BandwidthLimitDecision::AllowExcludedMime.action_label(false),
        ACTION_BYPASSED
    );
    assert_eq!(
        BandwidthLimitDecision::AllowBelowMinBytes.action_label(false),
        ACTION_BYPASSED
    );
    assert_eq!(
        BandwidthLimitDecision::AllowWithinLimit.action_label(false),
        ACTION_ALLOWED
    );
    assert_eq!(
        BandwidthLimitDecision::ThrottlePaced.action_label(false),
        ACTION_THROTTLED
    );
    assert_eq!(
        BandwidthLimitDecision::ThrottlePaced.action_label(true),
        ACTION_MONITORED
    );
    assert_eq!(
        BandwidthLimitDecision::RejectRequestTooLarge.action_label(false),
        ACTION_REJECTED
    );
    assert_eq!(
        BandwidthLimitDecision::RejectRequestTooLarge.action_label(true),
        ACTION_MONITORED
    );
    assert_eq!(
        BandwidthLimitDecision::RejectRequestRateExceeded.action_label(false),
        ACTION_REJECTED
    );
    assert_eq!(
        BandwidthLimitDecision::RejectRequestRateExceeded.action_label(true),
        ACTION_MONITORED
    );
    assert_eq!(
        BandwidthLimitDecision::RejectResponseRateExceeded.action_label(false),
        ACTION_REJECTED
    );
    assert_eq!(
        BandwidthLimitDecision::RejectResponseRateExceeded.action_label(true),
        ACTION_MONITORED
    );
}

#[test]
fn test_compile_validation_errors() {
    let mut cfg: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg.set_bytes_per_sec(0);
    assert_eq!(
        BandwidthLimitEngine::compile(&cfg).err(),
        Some(BandwidthLimitError::InvalidRate)
    );

    let mut cfg: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg.set_burst_bytes(0);
    assert_eq!(
        BandwidthLimitEngine::compile(&cfg).err(),
        Some(BandwidthLimitError::InvalidBurst)
    );

    let mut cfg: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg.set_reject_status(399);
    assert_eq!(
        BandwidthLimitEngine::compile(&cfg).err(),
        Some(BandwidthLimitError::InvalidRejectStatus(399))
    );
    let _: &mut BandwidthLimitConfig = cfg.set_reject_status(600);
    assert_eq!(
        BandwidthLimitEngine::compile(&cfg).err(),
        Some(BandwidthLimitError::InvalidRejectStatus(600))
    );

    let mut cfg: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg.set_reject_content_type("   ".to_owned());
    assert!(matches!(
        BandwidthLimitEngine::compile(&cfg),
        Err(BandwidthLimitError::InvalidHeaderValue(_))
    ));
    let _: &mut BandwidthLimitConfig = cfg.set_reject_content_type("text/plain\r\n".to_owned());
    assert!(matches!(
        BandwidthLimitEngine::compile(&cfg),
        Err(BandwidthLimitError::InvalidHeaderValue(_))
    ));
    let _: &mut BandwidthLimitConfig = cfg.set_reject_content_type("text/plain\x7f".to_owned());
    assert!(matches!(
        BandwidthLimitEngine::compile(&cfg),
        Err(BandwidthLimitError::InvalidHeaderValue(_))
    ));

    let mut cfg: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig =
        cfg.set_client_key_source(ClientKeySource::Header("  ".to_owned()));
    assert!(matches!(
        BandwidthLimitEngine::compile(&cfg),
        Err(BandwidthLimitError::InvalidHeaderName(_))
    ));
    let _: &mut BandwidthLimitConfig =
        cfg.set_client_key_source(ClientKeySource::Header("x-bad header".to_owned()));
    assert!(matches!(
        BandwidthLimitEngine::compile(&cfg),
        Err(BandwidthLimitError::InvalidHeaderName(_))
    ));

    for bad_path in [
        "",
        "no-slash",
        "/bad?query",
        "/bad#frag",
        "/bad\x01",
        "/bad\x7f",
    ] {
        let mut c: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
        let _: &mut BandwidthLimitConfig = c.add_excluded_path(bad_path);
        assert!(matches!(
            BandwidthLimitEngine::compile(&c),
            Err(BandwidthLimitError::InvalidPathRule(_))
        ));
    }

    let mut cfg: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg.add_excluded_prefix("invalid");
    assert!(matches!(
        BandwidthLimitEngine::compile(&cfg),
        Err(BandwidthLimitError::InvalidPathRule(_))
    ));

    let mut cfg: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg.add_path_rule(BandwidthPathRule::new("/dl", 0, 1024));
    assert_eq!(
        BandwidthLimitEngine::compile(&cfg).err(),
        Some(BandwidthLimitError::InvalidRate)
    );

    let mut cfg: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg.add_path_rule(BandwidthPathRule::new("/dl", 1024, 0));
    assert_eq!(
        BandwidthLimitEngine::compile(&cfg).err(),
        Some(BandwidthLimitError::InvalidBurst)
    );

    let mut cfg: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg.add_path_rule(BandwidthPathRule::new("dl", 1024, 1024));
    assert!(matches!(
        BandwidthLimitEngine::compile(&cfg),
        Err(BandwidthLimitError::InvalidPathRule(_))
    ));

    for bad_ct in ["", "   ", "video/mp4 bad", "text/\x7f"] {
        let mut c1: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
        let _: &mut BandwidthLimitConfig = c1.add_target_content_type(bad_ct);
        assert!(matches!(
            BandwidthLimitEngine::compile(&c1),
            Err(BandwidthLimitError::InvalidContentType(_))
        ));
        let mut c2: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
        let _: &mut BandwidthLimitConfig = c2.add_excluded_content_type(bad_ct);
        assert!(matches!(
            BandwidthLimitEngine::compile(&c2),
            Err(BandwidthLimitError::InvalidContentType(_))
        ));
    }
}

#[test]
fn test_helpers_simd_decimal_and_parsers() {
    assert_eq!(compute_cost_ns(0, 1000), 0);
    assert!(compute_cost_ns(1, 10_000_000_000) >= 1);
    assert!(monotonic_now_ns() >= 1);

    assert!(!eq_ignore_ascii_case_fast(b"abc", b"ab"));
    assert!(eq_ignore_ascii_case_fast(b"Content-Type", b"content-type"));
    assert!(!eq_ignore_ascii_case_fast(b"Content-Type", b"content-typx"));
    assert!(eq_ignore_ascii_case_fast(
        b"Application/Octet-Stream",
        b"application/octet-stream"
    ));
    assert!(!eq_ignore_ascii_case_fast(
        b"Application/Octet-Stream",
        b"application/xctet-stream"
    ));
    assert!(!eq_ignore_ascii_case_fast(
        b"Application/Octet-Stream",
        b"application/octet-streaz"
    ));
    assert!(eq_ignore_ascii_case_fast(
        b"0123456789ABCDEF0123456789ABCDEF",
        b"0123456789abcdef0123456789abcdef"
    ));
    assert!(!starts_with_ignore_ascii_case_fast(
        b"app",
        b"application/json"
    ));
    assert!(starts_with_ignore_ascii_case_fast(
        b"APPLICATION/OCTET-STREAM; charset=binary",
        b"application/octet-stream"
    ));
    assert!(!starts_with_ignore_ascii_case_fast(
        b"APPLICATION/JSON",
        b"application/octet-stream"
    ));

    let mut buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    assert_eq!(format_u64_stack(0, &mut buf), "0");
    assert_eq!(format_u64_stack(9, &mut buf), "9");
    assert_eq!(format_u64_stack(10, &mut buf), "10");
    assert_eq!(format_u64_stack(99, &mut buf), "99");
    assert_eq!(format_u64_stack(100, &mut buf), "100");
    assert_eq!(format_u64_stack(1234, &mut buf), "1234");
    assert_eq!(format_u64_stack(12345, &mut buf), "12345");
    assert_eq!(format_u64_stack(u64::MAX, &mut buf), "18446744073709551615");

    assert_eq!(parse_ascii_u64(""), None);
    assert_eq!(parse_ascii_u64("   "), None);
    assert_eq!(parse_ascii_u64("12a3"), None);
    assert_eq!(parse_ascii_u64("99999999999999999999999999"), None);
    assert_eq!(parse_ascii_u64("18446744073709551616"), None);
    assert_eq!(parse_ascii_u64(" 4096 "), Some(4096));

    assert_eq!(normalize_request_path(""), "/");
    assert_eq!(normalize_request_path("/"), "/");
    assert_eq!(normalize_request_path("/api///"), "/api");
    assert_eq!(normalize_request_path("/api/v1/?a=1"), "/api/v1");
    assert_eq!(normalize_request_path("/api/v1/#sec"), "/api/v1");
    assert_eq!(normalize_request_path("?onlyquery"), "/");

    assert!(!matches_segment_prefix("/a", "/api"));
    assert!(!matches_segment_prefix("/apx", "/api"));
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(matches_segment_prefix("/api/v1", "/api"));
    assert!(!matches_segment_prefix("/api2", "/api"));

    assert_eq!(extract_xff_leftmost("  "), None);
    assert_eq!(extract_xff_leftmost(" , 10.0.0.1"), None);
    assert_eq!(
        extract_xff_leftmost("203.0.113.5, 10.0.0.1"),
        Some("203.0.113.5")
    );
    assert_eq!(extract_xff_leftmost("198.51.100.9"), Some("198.51.100.9"));

    let mut ip_buf: ClientKeyStackBuf = [const { MaybeUninit::uninit() }; CLIENT_KEY_STACK_CAP];
    let v4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080);
    assert_eq!(format_socket_ip_stack(v4, &mut ip_buf), "127.0.0.1");
    let v6: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080);
    assert_eq!(format_socket_ip_stack(v6, &mut ip_buf), "::1");

    assert_eq!(
        reject_reason_phrase(STATUS_TOO_MANY_REQUESTS),
        REASON_TOO_MANY_REQUESTS
    );
    assert_eq!(
        reject_reason_phrase(STATUS_BANDWIDTH_LIMIT_EXCEEDED),
        REASON_BANDWIDTH_LIMIT_EXCEEDED
    );
    assert_eq!(reject_reason_phrase(413), REASON_LIMIT_EXCEEDED);

    let wire_full: Box<[u8]> =
        build_reject_wire_frame(429, ("text/plain", "slow"), (3, 1000), (true, true, false));
    let wire_text: &str = from_utf8(&wire_full).unwrap();
    assert!(wire_text.starts_with("HTTP/1.1 429 Too Many Requests\r\n"));
    assert!(wire_text.contains("retry-after: 3\r\n"));
    assert!(wire_text.contains("x-bandwidth-limit: 1000\r\n"));
    assert!(wire_text.contains("x-bandwidth-remaining: 0\r\n"));
    assert!(wire_text.contains("x-bandwidth-action: rejected\r\n"));
    assert!(wire_text.ends_with("\r\n\r\nslow"));

    let wire_head_min: Box<[u8]> =
        build_reject_wire_frame(509, ("text/plain", "slow"), (0, 1000), (false, false, true));
    let wire_head_text: &str = from_utf8(&wire_head_min).unwrap();
    assert!(wire_head_text.contains("retry-after: 1\r\n"));
    assert!(!wire_head_text.contains("x-bandwidth-limit:"));
    assert!(!wire_head_text.contains("x-bandwidth-action:"));
    assert!(wire_head_text.ends_with("\r\n\r\n"));
}

#[test]
fn test_path_exclusions_and_rules_resolution() {
    let mut cfg_small: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let long_exact: String = format!("/{}", "a".repeat(70));
    let _: &mut BandwidthLimitConfig = cfg_small
        .add_excluded_path("/healthz/")
        .add_excluded_path(&long_exact)
        .add_excluded_prefix("/internal/")
        .add_excluded_prefix("/internal/deep");
    let eng_small: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_small).unwrap();

    let mut ctx: Context = make_ctx("/healthz");
    assert_eq!(
        eng_small
            .evaluate_request_at(&mut ctx, None, 10)
            .get_decision(),
        BandwidthLimitDecision::AllowExcludedPath
    );
    let mut ctx: Context = make_ctx(&long_exact);
    assert_eq!(
        eng_small
            .evaluate_request_at(&mut ctx, None, 10)
            .get_decision(),
        BandwidthLimitDecision::AllowExcludedPath
    );
    let mut ctx: Context = make_ctx("/internal/metrics");
    assert_eq!(
        eng_small
            .evaluate_request_at(&mut ctx, None, 10)
            .get_decision(),
        BandwidthLimitDecision::AllowExcludedPath
    );
    let mut ctx: Context = make_ctx("/internal2");
    assert_eq!(
        eng_small
            .evaluate_request_at(&mut ctx, None, 10)
            .get_decision(),
        BandwidthLimitDecision::AllowWithinLimit
    );
    let mut ctx: Context = make_ctx("/other");
    assert_eq!(
        eng_small
            .evaluate_request_at(&mut ctx, None, 10)
            .get_decision(),
        BandwidthLimitDecision::AllowWithinLimit
    );
    let mut ctx: Context = make_ctx("/");
    assert_eq!(
        eng_small
            .evaluate_request_at(&mut ctx, None, 10)
            .get_decision(),
        BandwidthLimitDecision::AllowWithinLimit
    );

    let mut cfg_large: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    for i in 0..20usize {
        let _: &mut BandwidthLimitConfig = cfg_large.add_excluded_path(format!("/ex/{i}"));
    }
    let eng_large: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_large).unwrap();
    let mut ctx: Context = make_ctx("/ex/15");
    assert_eq!(
        eng_large
            .evaluate_request_at(&mut ctx, None, 10)
            .get_decision(),
        BandwidthLimitDecision::AllowExcludedPath
    );
    let mut ctx: Context = make_ctx("/ex/99");
    assert_eq!(
        eng_large
            .evaluate_request_at(&mut ctx, None, 10)
            .get_decision(),
        BandwidthLimitDecision::AllowWithinLimit
    );

    let mut cfg_root_ex: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg_root_ex.add_excluded_prefix("/");
    let eng_root_ex: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_root_ex).unwrap();
    let mut ctx: Context = make_ctx("/anything");
    assert_eq!(
        eng_root_ex
            .evaluate_request_at(&mut ctx, None, 10)
            .get_decision(),
        BandwidthLimitDecision::AllowExcludedPath
    );

    let mut cfg_pfx_only: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg_pfx_only.add_excluded_prefix("/internal");
    let eng_pfx_only: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_pfx_only).unwrap();
    let long_other: String = format!("/{}", "b".repeat(70));
    let mut ctx_long_other: Context = make_ctx(&long_other);
    assert_eq!(
        eng_pfx_only
            .evaluate_request_at(&mut ctx_long_other, None, 10)
            .get_decision(),
        BandwidthLimitDecision::AllowWithinLimit
    );

    let mut cfg_rules: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let mut root_rule1: BandwidthPathRule = BandwidthPathRule::new("/", 500_000, 100_000);
    let _: &mut BandwidthPathRule = root_rule1
        .with_max_request_bytes(Some(2048))
        .with_action(Some(BandwidthAction::Throttle));
    let root_rule2: BandwidthPathRule = BandwidthPathRule::new("/", 400_000, 100_000);
    let dl_rule: BandwidthPathRule = BandwidthPathRule::new("/downloads", 200_000, 50_000);
    let dl_vip_rule: BandwidthPathRule = BandwidthPathRule::new("/downloads/vip", 800_000, 200_000);
    let _: &mut BandwidthLimitConfig = cfg_rules
        .add_path_rule(root_rule1)
        .add_path_rule(root_rule2)
        .add_path_rule(dl_rule)
        .add_path_rule(dl_vip_rule);
    let eng_rules: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_rules).unwrap();

    let mut ctx_vip: Context = make_ctx("/downloads/vip/file.bin");
    let s_vip: BandwidthLimitSummary = eng_rules.evaluate_request_at(&mut ctx_vip, None, 10);
    assert_eq!(s_vip.get_limit_bytes_per_sec(), 800_000);

    let mut ctx_dl: Context = make_ctx("/downloads/public.bin");
    let s_dl: BandwidthLimitSummary = eng_rules.evaluate_request_at(&mut ctx_dl, None, 10);
    assert_eq!(s_dl.get_limit_bytes_per_sec(), 200_000);

    let mut ctx_dl2: Context = make_ctx("/downloads2/other");
    let s_dl2: BandwidthLimitSummary = eng_rules.evaluate_request_at(&mut ctx_dl2, None, 10);
    assert_eq!(s_dl2.get_limit_bytes_per_sec(), 500_000);

    let mut ctx_miss: Context = make_ctx("/z/other");
    let s_miss: BandwidthLimitSummary = eng_rules.evaluate_request_at(&mut ctx_miss, None, 10);
    assert_eq!(s_miss.get_limit_bytes_per_sec(), 500_000);

    let mut ctx_root: Context = make_ctx("/");
    let s_root: BandwidthLimitSummary = eng_rules.evaluate_request_at(&mut ctx_root, None, 10);
    assert_eq!(s_root.get_limit_bytes_per_sec(), 500_000);

    let mut cfg_no_root: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig =
        cfg_no_root.add_path_rule(BandwidthPathRule::new("/media", 300_000, 60_000));
    let eng_no_root: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_no_root).unwrap();
    let mut ctx_other: Context = make_ctx("/other");
    let s_other: BandwidthLimitSummary = eng_no_root.evaluate_request_at(&mut ctx_other, None, 10);
    assert_eq!(s_other.get_limit_bytes_per_sec(), DEFAULT_API_BYTES_PER_SEC);
}

#[test]
fn test_client_key_sources_and_request_metering() {
    let peer: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), 4000);

    let mut cfg_global: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg_global
        .set_bytes_per_sec(1_000)
        .set_burst_bytes(1_000)
        .set_meter_request_body(true)
        .set_client_key_source(ClientKeySource::Global);
    let eng_global: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_global).unwrap();

    let mut ctx1: Context = make_ctx("/upload");
    let _: &mut Request = ctx1.get_mut_request().set_body(vec![b'x'; 600]);
    set_req_hdr(ctx1.get_mut_request(), "content-length", "100");
    let s1: BandwidthLimitSummary = eng_global.evaluate_request_at(&mut ctx1, Some(peer), 1_000);
    assert_eq!(s1.get_decision(), BandwidthLimitDecision::AllowWithinLimit);
    assert_eq!(s1.get_client_key(), GLOBAL_CLIENT_KEY);
    assert_eq!(s1.get_remaining_bytes(), 400);

    set_req_hdr(ctx1.get_mut_request(), "content-length", "not-a-number");
    let _: &mut Request = ctx1.get_mut_request().set_body(vec![b'x'; 100]);
    let s1_reuse: BandwidthLimitSummary =
        eng_global.evaluate_request_at(&mut ctx1, Some(peer), 1_000);
    assert_eq!(
        s1_reuse.get_decision(),
        BandwidthLimitDecision::AllowWithinLimit
    );

    let mut ctx2: Context = make_ctx("/upload");
    set_req_hdr(ctx2.get_mut_request(), "Content-Length", "600");
    let s2: BandwidthLimitSummary = eng_global.evaluate_request_at(&mut ctx2, Some(peer), 1_000);
    assert_eq!(
        s2.get_decision(),
        BandwidthLimitDecision::RejectRequestRateExceeded
    );
    assert!(s2.get_blocked());
    assert_eq!(s2.get_retry_after_secs(), 1);

    eng_global.reset_buckets();
    let mut ctx3: Context = make_ctx("/upload");
    let _: &mut Request = ctx3.get_mut_request().set_body(vec![b'x'; 600]);
    let s3: BandwidthLimitSummary = eng_global.evaluate_request_at(&mut ctx3, Some(peer), 1_000);
    assert_eq!(s3.get_decision(), BandwidthLimitDecision::AllowWithinLimit);

    let mut cfg_ip: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg_ip.set_client_key_source(ClientKeySource::RemoteIp);
    let eng_ip: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_ip).unwrap();
    let mut ctx_ip1: Context = make_ctx("/a");
    assert_eq!(
        eng_ip
            .evaluate_request_at(&mut ctx_ip1, Some(peer), 10)
            .get_client_key(),
        "10.1.2.3"
    );
    let mut ctx_ip2: Context = make_ctx("/a");
    assert_eq!(
        eng_ip
            .evaluate_request_at(&mut ctx_ip2, None, 10)
            .get_client_key(),
        UNKNOWN_CLIENT_KEY
    );

    let mut cfg_xff: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig =
        cfg_xff.set_client_key_source(ClientKeySource::XForwardedFor);
    let eng_xff: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_xff).unwrap();
    let mut ctx_xff1: Context = make_ctx("/a");
    set_req_hdr(
        ctx_xff1.get_mut_request(),
        "X-Forwarded-For",
        "198.51.100.7, 10.0.0.1",
    );
    assert_eq!(
        eng_xff
            .evaluate_request_at(&mut ctx_xff1, Some(peer), 10)
            .get_client_key(),
        "198.51.100.7"
    );
    let mut ctx_xff2: Context = make_ctx("/a");
    set_req_hdr(
        ctx_xff2.get_mut_request(),
        "x-forwarded-for",
        "  , 10.0.0.1",
    );
    assert_eq!(
        eng_xff
            .evaluate_request_at(&mut ctx_xff2, Some(peer), 10)
            .get_client_key(),
        "10.1.2.3"
    );
    let mut ctx_xff3: Context = make_ctx("/a");
    assert_eq!(
        eng_xff
            .evaluate_request_at(&mut ctx_xff3, None, 10)
            .get_client_key(),
        UNKNOWN_CLIENT_KEY
    );

    let mut cfg_hdr: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg_hdr.set_client_key_source(ClientKeySource::Header(
        "X-Custom-Enterprise-Tenant-Id".to_owned(),
    ));
    let eng_hdr: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_hdr).unwrap();
    let mut ctx_h1: Context = make_ctx("/a");
    set_req_hdr(
        ctx_h1.get_mut_request(),
        "X-Custom-Enterprise-Tenant-Id",
        " tenant-42 ",
    );
    assert_eq!(
        eng_hdr
            .evaluate_request_at(&mut ctx_h1, Some(peer), 10)
            .get_client_key(),
        "tenant-42"
    );
    let mut ctx_h2: Context = make_ctx("/a");
    set_req_hdr(
        ctx_h2.get_mut_request(),
        "x-custom-enterprise-tenant-id",
        "   ",
    );
    assert_eq!(
        eng_hdr
            .evaluate_request_at(&mut ctx_h2, Some(peer), 10)
            .get_client_key(),
        UNKNOWN_CLIENT_KEY
    );
    let mut ctx_h3: Context = make_ctx("/a");
    assert_eq!(
        eng_hdr
            .evaluate_request_at(&mut ctx_h3, Some(peer), 10)
            .get_client_key(),
        UNKNOWN_CLIENT_KEY
    );
}

#[test]
fn test_disabled_bypass_max_request_throttle_and_monitor() {
    let mut cfg_dis: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg_dis.set_enabled(false);
    let eng_dis: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_dis).unwrap();
    let mut ctx: Context = make_ctx("/x");
    assert_eq!(
        eng_dis.evaluate_request(&mut ctx, None).get_decision(),
        BandwidthLimitDecision::AllowDisabled
    );
    assert_eq!(
        eng_dis.evaluate_response(&mut ctx, None).get_decision(),
        BandwidthLimitDecision::AllowDisabled
    );
    assert_eq!(eng_dis.stats().get_allowed_disabled(), 1);

    let mut cfg: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg
        .set_bytes_per_sec(1_000)
        .set_burst_bytes(1_000)
        .set_max_request_bytes(Some(2_000))
        .set_meter_request_body(true)
        .set_action(BandwidthAction::Throttle)
        .set_max_throttle_delay_ms(500)
        .set_client_key_source(ClientKeySource::RemoteIp);
    let eng: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg).unwrap();

    let mut ctx_bp: Context = make_ctx("/bp");
    BandwidthLimitPlugin::bypass_request(&mut ctx_bp);
    assert_eq!(
        eng.evaluate_request_at(&mut ctx_bp, None, 100)
            .get_decision(),
        BandwidthLimitDecision::AllowBypassed
    );
    assert_eq!(
        eng.evaluate_response_at(&mut ctx_bp, None, 100)
            .get_decision(),
        BandwidthLimitDecision::AllowBypassed
    );

    let mut ctx_big: Context = make_ctx("/big");
    let _: &mut Request = ctx_big.get_mut_request().set_body(vec![0u8; 2_500]);
    let s_big: BandwidthLimitSummary = eng.evaluate_request_at(&mut ctx_big, None, 100);
    assert_eq!(
        s_big.get_decision(),
        BandwidthLimitDecision::RejectRequestTooLarge
    );
    assert!(s_big.get_blocked());

    let peer_a: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 1);
    let mut ctx_ok: Context = make_ctx("/t");
    let _: &mut Request = ctx_ok.get_mut_request().set_body(vec![0u8; 1_000]);
    assert_eq!(
        eng.evaluate_request_at(&mut ctx_ok, Some(peer_a), 1_000_000)
            .get_decision(),
        BandwidthLimitDecision::AllowWithinLimit
    );

    let mut ctx_thr: Context = make_ctx("/t");
    let _: &mut Request = ctx_thr.get_mut_request().set_body(vec![0u8; 200]);
    let s_thr: BandwidthLimitSummary =
        eng.evaluate_request_at(&mut ctx_thr, Some(peer_a), 1_000_000);
    assert_eq!(s_thr.get_decision(), BandwidthLimitDecision::ThrottlePaced);
    assert!(!s_thr.get_blocked());
    assert_eq!(s_thr.get_throttled_ms(), 200);

    let mut ctx_rej: Context = make_ctx("/t");
    let _: &mut Request = ctx_rej.get_mut_request().set_body(vec![0u8; 1_000]);
    let s_rej: BandwidthLimitSummary =
        eng.evaluate_request_at(&mut ctx_rej, Some(peer_a), 1_000_000);
    assert_eq!(
        s_rej.get_decision(),
        BandwidthLimitDecision::RejectRequestRateExceeded
    );
    assert!(s_rej.get_blocked());

    let peer_b: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 2);
    let mut ctx_b: Context = make_ctx("/t");
    let _: &mut Request = ctx_b.get_mut_request().set_body(vec![0u8; 500]);
    assert_eq!(
        eng.evaluate_request_at(&mut ctx_b, Some(peer_b), 1_000_000)
            .get_decision(),
        BandwidthLimitDecision::AllowWithinLimit
    );

    let mut cfg_mon: BandwidthLimitConfig = cfg.clone();
    let _: &mut BandwidthLimitConfig = cfg_mon.set_monitor_only(true);
    let eng_mon: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_mon).unwrap();

    let mut ctx_m_big: Context = make_ctx("/m");
    let _: &mut Request = ctx_m_big.get_mut_request().set_body(vec![0u8; 2_500]);
    let s_mb: BandwidthLimitSummary = eng_mon.evaluate_request_at(&mut ctx_m_big, Some(peer_a), 10);
    assert_eq!(
        s_mb.get_decision(),
        BandwidthLimitDecision::RejectRequestTooLarge
    );
    assert!(s_mb.get_monitor_only());
    assert!(!s_mb.get_blocked());

    let mut ctx_m_ok: Context = make_ctx("/m");
    let _: &mut Request = ctx_m_ok.get_mut_request().set_body(vec![0u8; 500]);
    let s_mok: BandwidthLimitSummary = eng_mon.evaluate_request_at(&mut ctx_m_ok, Some(peer_a), 10);
    assert_eq!(
        s_mok.get_decision(),
        BandwidthLimitDecision::AllowWithinLimit
    );

    let mut ctx_m_thr: Context = make_ctx("/m");
    let _: &mut Request = ctx_m_thr.get_mut_request().set_body(vec![0u8; 1_200]);
    let s_mthr: BandwidthLimitSummary =
        eng_mon.evaluate_request_at(&mut ctx_m_thr, Some(peer_a), 10);
    assert_eq!(s_mthr.get_decision(), BandwidthLimitDecision::ThrottlePaced);
    assert!(s_mthr.get_monitor_only());

    let mut ctx_m_rej: Context = make_ctx("/m");
    let _: &mut Request = ctx_m_rej.get_mut_request().set_body(vec![0u8; 1_600]);
    let s_mrej: BandwidthLimitSummary =
        eng_mon.evaluate_request_at(&mut ctx_m_rej, Some(peer_a), 10);
    assert_eq!(
        s_mrej.get_decision(),
        BandwidthLimitDecision::RejectRequestRateExceeded
    );
    assert!(s_mrej.get_monitor_only());
    assert!(!s_mrej.get_blocked());
    assert_eq!(eng_mon.stats().get_monitor_only_violations(), 3);
}

#[test]
fn test_response_shaping_mime_headers_and_monitor() {
    let mut cfg: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg
        .set_bytes_per_sec(1_000)
        .set_burst_bytes(1_000)
        .set_min_response_bytes(100)
        .set_action(BandwidthAction::Throttle)
        .set_max_throttle_delay_ms(500)
        .set_emit_headers(true)
        .set_emit_action_header(true)
        .set_client_key_source(ClientKeySource::Global)
        .add_excluded_path("/skip")
        .add_target_content_type("application/octet-stream")
        .add_target_content_type("video/")
        .add_excluded_content_type("application/json");
    let eng: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg).unwrap();

    let mut ctx_ex: Context = make_ctx("/skip");
    let _: &mut Response = ctx_ex.get_mut_response().set_body(vec![1u8; 500]);
    assert_eq!(
        eng.evaluate_response_at(&mut ctx_ex, None, 100)
            .get_decision(),
        BandwidthLimitDecision::AllowExcludedPath
    );
    assert_eq!(
        find_response_header(ctx_ex.get_response().get_headers(), RESP_HDR_ACTION_LOWER),
        Some(ACTION_BYPASSED)
    );

    let mut ctx_ex_pre: Context = make_ctx("/skip");
    let _: BandwidthLimitSummary = eng.evaluate_request_at(&mut ctx_ex_pre, None, 100);
    assert_eq!(
        eng.evaluate_response_at(&mut ctx_ex_pre, None, 100)
            .get_decision(),
        BandwidthLimitDecision::AllowExcludedPath
    );

    let mut ctx_json: Context = make_ctx("/dl");
    let _: &mut Response = ctx_json
        .get_mut_response()
        .set_header("Content-Type", "APPLICATION/JSON; charset=utf-8")
        .set_body(vec![1u8; 500]);
    assert_eq!(
        eng.evaluate_response_at(&mut ctx_json, None, 100)
            .get_decision(),
        BandwidthLimitDecision::AllowExcludedMime
    );

    let mut ctx_no_ct: Context = make_ctx("/dl");
    let _: &mut Response = ctx_no_ct.get_mut_response().set_body(vec![1u8; 500]);
    assert_eq!(
        eng.evaluate_response_at(&mut ctx_no_ct, None, 100)
            .get_decision(),
        BandwidthLimitDecision::AllowExcludedMime
    );

    let mut ctx_small: Context = make_ctx("/dl");
    let _: &mut Response = ctx_small
        .get_mut_response()
        .set_header(CONTENT_TYPE, "VIDEO/mp4")
        .set_body(vec![1u8; 50]);
    assert_eq!(
        eng.evaluate_response_at(&mut ctx_small, None, 100)
            .get_decision(),
        BandwidthLimitDecision::AllowBelowMinBytes
    );

    let mut ctx_zero: Context = make_ctx("/dl");
    let _: &mut Response = ctx_zero
        .get_mut_response()
        .set_header(CONTENT_TYPE, "video/mp4");
    assert_eq!(
        eng.evaluate_response_at(&mut ctx_zero, None, 100)
            .get_decision(),
        BandwidthLimitDecision::AllowBelowMinBytes
    );

    let mut ctx_ok: Context = make_ctx("/dl");
    let _: &mut Response = ctx_ok
        .get_mut_response()
        .set_header("Content-Type", "APPLICATION/OCTET-STREAM")
        .set_header("X-Bandwidth-Limit", "stale")
        .set_header(RESP_HDR_REMAINING_LOWER, "stale-lower")
        .set_body(vec![1u8; 200]);
    let mut cl_dq: VecDeque<String> = VecDeque::with_capacity(1);
    cl_dq.push_back("1000".to_owned());
    let _: Option<VecDeque<String>> = ctx_ok
        .get_mut_response()
        .get_mut_headers()
        .insert("Content-Length".to_owned(), cl_dq);
    let _: BandwidthLimitSummary = eng.evaluate_request_at(&mut ctx_ok, None, 1_000_000);
    let s_ok: BandwidthLimitSummary = eng.evaluate_response_at(&mut ctx_ok, None, 1_000_000);
    assert_eq!(
        s_ok.get_decision(),
        BandwidthLimitDecision::AllowWithinLimit
    );
    assert_eq!(s_ok.get_response_bytes(), 1_000);
    assert_eq!(
        find_response_header(ctx_ok.get_response().get_headers(), RESP_HDR_LIMIT_LOWER),
        Some("1000")
    );
    assert_eq!(
        find_response_header(ctx_ok.get_response().get_headers(), RESP_HDR_ACTION_LOWER),
        Some(ACTION_ALLOWED)
    );

    let mut ctx_small_cl: Context = make_ctx("/dl");
    let _: &mut Response = ctx_small_cl
        .get_mut_response()
        .set_header(CONTENT_TYPE, "video/mp4")
        .set_body(vec![1u8; 50]);
    let mut cl_bad_dq: VecDeque<String> = VecDeque::with_capacity(1);
    cl_bad_dq.push_back("bad".to_owned());
    let _: Option<VecDeque<String>> = ctx_small_cl
        .get_mut_response()
        .get_mut_headers()
        .insert(CONTENT_LENGTH.to_owned(), cl_bad_dq);
    assert_eq!(
        eng.evaluate_response_at(&mut ctx_small_cl, None, 1_000_000)
            .get_decision(),
        BandwidthLimitDecision::AllowBelowMinBytes
    );
    let mut cl_le_dq: VecDeque<String> = VecDeque::with_capacity(1);
    cl_le_dq.push_back("10".to_owned());
    let _: Option<VecDeque<String>> = ctx_small_cl
        .get_mut_response()
        .get_mut_headers()
        .insert(CONTENT_LENGTH.to_owned(), cl_le_dq);
    assert_eq!(
        eng.evaluate_response_at(&mut ctx_small_cl, None, 1_000_000)
            .get_decision(),
        BandwidthLimitDecision::AllowBelowMinBytes
    );

    let mut ctx_thr: Context = make_ctx("/dl");
    let _: &mut Response = ctx_thr
        .get_mut_response()
        .set_header(CONTENT_TYPE, "video/mp4")
        .set_body(vec![1u8; 200]);
    let s_thr: BandwidthLimitSummary = eng.evaluate_response_at(&mut ctx_thr, None, 1_000_000);
    assert_eq!(s_thr.get_decision(), BandwidthLimitDecision::ThrottlePaced);
    assert_eq!(s_thr.get_throttled_ms(), 200);

    let mut ctx_rej: Context = make_ctx("/dl");
    let _: &mut Response = ctx_rej
        .get_mut_response()
        .set_header(CONTENT_TYPE, "video/mp4")
        .set_body(vec![1u8; 2_000]);
    let s_rej: BandwidthLimitSummary = eng.evaluate_response_at(&mut ctx_rej, None, 1_000_000);
    assert_eq!(
        s_rej.get_decision(),
        BandwidthLimitDecision::RejectResponseRateExceeded
    );
    assert!(s_rej.get_blocked());
    assert_eq!(ctx_rej.get_response().get_status_code(), 429);
    assert_eq!(
        find_response_header(
            ctx_rej.get_response().get_headers(),
            RESP_HDR_RETRY_AFTER_LOWER
        ),
        Some("3")
    );

    let mut cfg_nometer: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg_nometer
        .set_bytes_per_sec(1_000)
        .set_burst_bytes(1_000)
        .set_meter_request_body(true)
        .set_meter_response_body(false)
        .set_emit_headers(false)
        .set_emit_action_header(false)
        .set_client_key_source(ClientKeySource::Global);
    let eng_nometer: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_nometer).unwrap();
    let mut ctx_nm: Context = make_ctx("/nm");
    let _: &mut Response = ctx_nm.get_mut_response().set_body(vec![1u8; 500]);
    let s_nm: BandwidthLimitSummary = eng_nometer.evaluate_response_at(&mut ctx_nm, None, 100);
    assert_eq!(s_nm.get_remaining_bytes(), 1_000);
    assert_eq!(
        find_response_header(ctx_nm.get_response().get_headers(), RESP_HDR_LIMIT_LOWER),
        None
    );
    let mut ctx_nm_ok: Context = make_ctx("/nm");
    let _: &mut Request = ctx_nm_ok.get_mut_request().set_body(vec![1u8; 400]);
    let _: BandwidthLimitSummary = eng_nometer.evaluate_request_at(&mut ctx_nm_ok, None, 100);
    let s_nm_ok: BandwidthLimitSummary =
        eng_nometer.evaluate_response_at(&mut ctx_nm_ok, None, 100);
    assert_eq!(s_nm_ok.get_remaining_bytes(), 600);
    let mut ctx_nm_blk: Context = make_ctx("/nm");
    let _: &mut Request = ctx_nm_blk.get_mut_request().set_body(vec![1u8; 2_000]);
    let _: BandwidthLimitSummary = eng_nometer.evaluate_request_at(&mut ctx_nm_blk, None, 100);
    let s_nm_blk: BandwidthLimitSummary =
        eng_nometer.evaluate_response_at(&mut ctx_nm_blk, None, 100);
    assert_eq!(s_nm_blk.get_remaining_bytes(), 0);
    assert!(s_nm_blk.get_blocked());

    let mut cfg_excl_only: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg_excl_only
        .set_min_response_bytes(0)
        .set_bytes_per_sec(1_000)
        .set_burst_bytes(1_000)
        .set_action(BandwidthAction::Throttle)
        .set_max_throttle_delay_ms(500)
        .set_monitor_only(true)
        .set_client_key_source(ClientKeySource::Global);
    let eng_mon: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_excl_only).unwrap();
    let mut ctx_m_ok: Context = make_ctx("/m");
    let _: &mut Response = ctx_m_ok
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body(vec![1u8; 500]);
    assert_eq!(
        eng_mon
            .evaluate_response_at(&mut ctx_m_ok, None, 100)
            .get_decision(),
        BandwidthLimitDecision::AllowWithinLimit
    );
    let mut ctx_m_thr: Context = make_ctx("/m");
    let _: &mut Response = ctx_m_thr
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body(vec![1u8; 1_200]);
    let smt: BandwidthLimitSummary = eng_mon.evaluate_response_at(&mut ctx_m_thr, None, 100);
    assert_eq!(smt.get_decision(), BandwidthLimitDecision::ThrottlePaced);
    assert!(smt.get_monitor_only());
    let mut ctx_m_rej: Context = make_ctx("/m");
    let _: &mut Response = ctx_m_rej
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body(vec![1u8; 2_000]);
    let smr: BandwidthLimitSummary = eng_mon.evaluate_response_at(&mut ctx_m_rej, None, 100);
    assert_eq!(
        smr.get_decision(),
        BandwidthLimitDecision::RejectResponseRateExceeded
    );
    assert!(smr.get_monitor_only());
    assert!(!smr.get_blocked());

    let mut cfg_all_mime: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    cfg_all_mime.get_mut_excluded_content_types().clear();
    let _: &mut BandwidthLimitConfig = cfg_all_mime.set_min_response_bytes(0);
    let eng_all_mime: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_all_mime).unwrap();
    let mut ctx_any: Context = make_ctx("/any");
    let _: &mut Response = ctx_any.get_mut_response().set_body(vec![1u8; 10]);
    assert_eq!(
        eng_all_mime
            .evaluate_response_at(&mut ctx_any, None, 100)
            .get_decision(),
        BandwidthLimitDecision::AllowWithinLimit
    );

    let stats: BandwidthLimitStats = eng.stats();
    assert!(stats.get_total_responses() > 0);
    assert!(stats.get_headers_written() > 0);
    assert!(stats.get_rejected_response_rate() == 1);
    assert!(stats.get_throttled_count() == 1);
    assert!(stats.get_throttled_delay_ms_total() == 200);
    assert!(stats.get_allowed_excluded_mime() == 2);
    assert!(stats.get_allowed_below_min_bytes() == 4);
    assert!(stats.get_total_response_bytes() > 0);
}

#[test]
fn test_atomic_cas_contention_multi_thread() {
    let cell_allow: Arc<AtomicU64> = Arc::new(AtomicU64::new(0));
    let barrier_allow: Arc<Barrier> = Arc::new(Barrier::new(8));
    let mut handles: Vec<thread::JoinHandle<()>> = Vec::with_capacity(8);
    for _ in 0..8 {
        let cell: Arc<AtomicU64> = Arc::clone(&cell_allow);
        let barrier: Arc<Barrier> = Arc::clone(&barrier_allow);
        handles.push(thread::spawn(move || {
            let _: BarrierWaitResult = barrier.wait();
            for _ in 0..4_000 {
                let _: BucketConsumeResult = consume_bucket_atomic(
                    &cell,
                    1_000_000_000,
                    1,
                    (1_000_000_000, 1_000_000_000, 100_000_000),
                    (false, false),
                );
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let cell_thr: Arc<AtomicU64> = Arc::new(AtomicU64::new(10_000_000_000));
    let barrier_thr: Arc<Barrier> = Arc::new(Barrier::new(8));
    let mut thr_handles: Vec<thread::JoinHandle<()>> = Vec::with_capacity(8);
    for _ in 0..8 {
        let cell: Arc<AtomicU64> = Arc::clone(&cell_thr);
        let barrier: Arc<Barrier> = Arc::clone(&barrier_thr);
        thr_handles.push(thread::spawn(move || {
            let _: BarrierWaitResult = barrier.wait();
            for _ in 0..2_000 {
                let _: BucketConsumeResult = consume_bucket_atomic(
                    &cell,
                    10_000_000_000,
                    1,
                    (1_000_000_000, 1, 10_000_000_000),
                    (true, false),
                );
            }
        }));
    }
    for handle in thr_handles {
        handle.join().unwrap();
    }
}

#[tokio::test]
async fn test_wire_hooks_and_global_plugin_lifecycle() {
    assert!(BandwidthLimitPlugin::engine().is_none());
    assert!(BandwidthLimitPlugin::stats().is_none());

    let (mut s_uninit, _c_uninit): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_uninit: Context = make_ctx("/uninit");
    assert_eq!(
        BandwidthLimitRequestHook::try_handle_sync(&mut s_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let req_hook: BandwidthLimitRequestHook =
        BandwidthLimitRequestHook::new(&mut s_uninit, &mut ctx_uninit).await;
    assert_eq!(
        req_hook.handle(&mut s_uninit, &mut ctx_uninit).await,
        Status::Continue
    );
    assert_eq!(
        BandwidthLimitResponseHook::try_handle_sync(&mut s_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let resp_hook: BandwidthLimitResponseHook =
        BandwidthLimitResponseHook::new(&mut s_uninit, &mut ctx_uninit).await;
    assert_eq!(
        resp_hook.handle(&mut s_uninit, &mut ctx_uninit).await,
        Status::Continue
    );

    let mut cfg: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    cfg.get_mut_excluded_content_types().clear();
    let _: &mut BandwidthLimitConfig = cfg
        .set_bytes_per_sec(1_000_000)
        .set_burst_bytes(1_000)
        .set_min_response_bytes(0)
        .set_meter_request_body(true)
        .set_action(BandwidthAction::Throttle)
        .set_max_throttle_delay_ms(5)
        .set_emit_headers(true)
        .set_emit_action_header(true)
        .set_client_key_source(ClientKeySource::Global)
        .add_path_rule(BandwidthPathRule::new("/strict", 500, 100));

    let mut bad_init_cfg: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = bad_init_cfg.set_bytes_per_sec(0);
    assert_eq!(
        BandwidthLimitPlugin::init(bad_init_cfg).err(),
        Some(BandwidthLimitError::InvalidRate)
    );

    let engine: BandwidthLimitEngine = BandwidthLimitPlugin::init(cfg.clone()).unwrap();
    assert_eq!(
        BandwidthLimitPlugin::init(cfg).err(),
        Some(BandwidthLimitError::AlreadyInitialized)
    );
    assert!(BandwidthLimitPlugin::engine().is_some());
    assert!(BandwidthLimitPlugin::stats().is_some());

    let (mut s1, _c1): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_ok: Context = make_ctx("/ok");
    let _: &mut Request = ctx_ok.get_mut_request().set_body(vec![b'a'; 500]);
    assert_eq!(
        BandwidthLimitRequestHook::try_handle_sync(&mut s1, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert!(BandwidthLimitPlugin::summary(&ctx_ok).is_some());

    let mut ctx_ok_async: Context = make_ctx("/ok");
    let h_ok: BandwidthLimitRequestHook =
        BandwidthLimitRequestHook::new(&mut s1, &mut ctx_ok_async).await;
    assert_eq!(
        h_ok.handle(&mut s1, &mut ctx_ok_async).await,
        Status::Continue
    );

    engine.reset_buckets();
    let (mut s_thr, _c_thr): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_thr_seed: Context = make_ctx("/ok");
    let _: &mut Request = ctx_thr_seed.get_mut_request().set_body(vec![b'a'; 1_000]);
    assert_eq!(
        BandwidthLimitRequestHook::try_handle_sync(&mut s_thr, &mut ctx_thr_seed),
        Some(Status::Continue)
    );
    let mut ctx_thr: Context = make_ctx("/ok");
    let _: &mut Request = ctx_thr.get_mut_request().set_body(vec![b'a'; 1_000]);
    assert_eq!(
        BandwidthLimitRequestHook::try_handle_sync(&mut s_thr, &mut ctx_thr),
        None
    );
    let h_thr: BandwidthLimitRequestHook =
        BandwidthLimitRequestHook::new(&mut s_thr, &mut ctx_thr).await;
    assert_eq!(
        h_thr.handle(&mut s_thr, &mut ctx_thr).await,
        Status::Continue
    );

    engine.reset_buckets();
    let (mut s_rej1, mut c_rej1): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_rej1: Context = make_ctx("/ok");
    let _: &mut Request = ctx_rej1.get_mut_request().set_body(vec![b'a'; 100_000]);
    assert_eq!(
        BandwidthLimitRequestHook::try_handle_sync(&mut s_rej1, &mut ctx_rej1),
        None
    );
    let h_rej1: BandwidthLimitRequestHook =
        BandwidthLimitRequestHook::new(&mut s_rej1, &mut ctx_rej1).await;
    assert_eq!(
        h_rej1.handle(&mut s_rej1, &mut ctx_rej1).await,
        Status::Reject
    );
    drop(s_rej1);
    let mut buf1: Vec<u8> = Vec::new();
    let _: usize = c_rej1.read_to_end(&mut buf1).await.unwrap();
    let text1: String = String::from_utf8(buf1).unwrap();
    assert!(text1.starts_with("HTTP/1.1 429 Too Many Requests\r\n"));
    assert!(text1.contains("x-bandwidth-limit: 1000000\r\n"));
    assert!(text1.ends_with(DEFAULT_REJECT_BODY));

    engine.reset_buckets();
    let (mut s_head, mut c_head): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_head: Context = make_ctx("/ok");
    let _: &mut Request = ctx_head.get_mut_request().set_method(Method::Head);
    let _: &mut Request = ctx_head.get_mut_request().set_body(vec![b'a'; 100_000]);
    let h_head: BandwidthLimitRequestHook =
        BandwidthLimitRequestHook::new(&mut s_head, &mut ctx_head).await;
    assert_eq!(
        h_head.handle(&mut s_head, &mut ctx_head).await,
        Status::Reject
    );
    drop(s_head);
    let mut buf_head: Vec<u8> = Vec::new();
    let _: usize = c_head.read_to_end(&mut buf_head).await.unwrap();
    let text_head: String = String::from_utf8(buf_head).unwrap();
    assert!(text_head.starts_with("HTTP/1.1 429 Too Many Requests\r\n"));
    assert!(text_head.ends_with("\r\n\r\n"));

    engine.reset_buckets();
    let (mut s_dyn, mut c_dyn): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_dyn: Context = make_ctx("/strict/item");
    let _: &mut Request = ctx_dyn.get_mut_request().set_body(vec![b'a'; 200]);
    let h_dyn: BandwidthLimitRequestHook =
        BandwidthLimitRequestHook::new(&mut s_dyn, &mut ctx_dyn).await;
    assert_eq!(h_dyn.handle(&mut s_dyn, &mut ctx_dyn).await, Status::Reject);
    drop(s_dyn);
    let mut buf_dyn: Vec<u8> = Vec::new();
    let _: usize = c_dyn.read_to_end(&mut buf_dyn).await.unwrap();
    let text_dyn: String = String::from_utf8(buf_dyn).unwrap();
    assert!(text_dyn.contains("x-bandwidth-limit: 500\r\n"));

    engine.reset_buckets();
    let (mut s_dyn2, mut c_dyn2): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_dyn2: Context = make_ctx("/ok");
    let _: &mut Request = ctx_dyn2.get_mut_request().set_body(vec![b'a'; 2_500_000]);
    let h_dyn2: BandwidthLimitRequestHook =
        BandwidthLimitRequestHook::new(&mut s_dyn2, &mut ctx_dyn2).await;
    assert_eq!(
        h_dyn2.handle(&mut s_dyn2, &mut ctx_dyn2).await,
        Status::Reject
    );
    drop(s_dyn2);
    let mut buf_dyn2: Vec<u8> = Vec::new();
    let _: usize = c_dyn2.read_to_end(&mut buf_dyn2).await.unwrap();
    let text_dyn2: String = String::from_utf8(buf_dyn2).unwrap();
    assert!(text_dyn2.contains("retry-after: 3\r\n"));

    engine.reset_buckets();
    let (mut s_h2, _c_h2): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_h2: Context = make_ctx("/ok");
    let _: &mut Request = ctx_h2.get_mut_request().set_version(HttpVersion::Http2);
    let _: &mut Request = ctx_h2.get_mut_request().set_body(vec![b'a'; 100_000]);
    let h_h2: BandwidthLimitRequestHook =
        BandwidthLimitRequestHook::new(&mut s_h2, &mut ctx_h2).await;
    assert_eq!(h_h2.handle(&mut s_h2, &mut ctx_h2).await, Status::Reject);
    assert_eq!(ctx_h2.get_response().get_status_code(), 429);
    assert_eq!(
        find_response_header(ctx_h2.get_response().get_headers(), RESP_HDR_LIMIT_LOWER),
        Some("1000000")
    );
    assert_eq!(
        find_response_header(ctx_h2.get_response().get_headers(), RESP_HDR_ACTION_LOWER),
        Some(ACTION_REJECTED)
    );

    let mut cfg_nohdr: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg_nohdr
        .set_bytes_per_sec(1_000)
        .set_burst_bytes(100)
        .set_meter_request_body(true)
        .set_emit_headers(false)
        .set_emit_action_header(false)
        .set_client_key_source(ClientKeySource::Global);
    let eng_nohdr: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_nohdr).unwrap();
    let (mut s_h2b, _c_h2b): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_h2b: Context = make_ctx("/ok");
    let _: &mut Request = ctx_h2b.get_mut_request().set_version(HttpVersion::Http2);
    let _: &mut Request = ctx_h2b.get_mut_request().set_body(vec![b'a'; 5_000]);
    assert_eq!(
        eng_nohdr
            .process_request_async(&mut s_h2b, &mut ctx_h2b)
            .await,
        Status::Reject
    );
    assert_eq!(
        find_response_header(ctx_h2b.get_response().get_headers(), RESP_HDR_LIMIT_LOWER),
        None
    );

    engine.reset_buckets();
    let (mut s_r, _c_r): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_r1: Context = make_ctx("/ok");
    let _: &mut Response = ctx_r1.get_mut_response().set_body(vec![b'b'; 1_000]);
    assert_eq!(
        BandwidthLimitResponseHook::try_handle_sync(&mut s_r, &mut ctx_r1),
        Some(Status::Continue)
    );
    let mut ctx_r2: Context = make_ctx("/ok");
    let _: &mut Response = ctx_r2.get_mut_response().set_body(vec![b'b'; 1_000]);
    assert_eq!(
        BandwidthLimitResponseHook::try_handle_sync(&mut s_r, &mut ctx_r2),
        None
    );
    let rh2: BandwidthLimitResponseHook =
        BandwidthLimitResponseHook::new(&mut s_r, &mut ctx_r2).await;
    assert_eq!(rh2.handle(&mut s_r, &mut ctx_r2).await, Status::Continue);

    let mut ctx_r3: Context = make_ctx("/ok");
    let _: &mut Response = ctx_r3.get_mut_response().set_body(vec![b'b'; 10]);
    let rh3: BandwidthLimitResponseHook =
        BandwidthLimitResponseHook::new(&mut s_r, &mut ctx_r3).await;
    assert_eq!(rh3.handle(&mut s_r, &mut ctx_r3).await, Status::Continue);
}

#[tokio::test]
async fn test_bandwidth_limit_r88_u128_large_maps_slots_and_hooks() {
    assert!(compute_cost_ns(u64::MAX / 2, 1_000_000_000) > 0);
    assert!(remaining_bytes_from_ns(u64::MAX, 1_000_000_000) > 0);
    let mut req_h: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> =
        req_h.insert("X-Foo-Bar".to_owned(), VecDeque::from(["v1".to_owned()]));
    let _: Option<VecDeque<String>> =
        req_h.insert("x-other99".to_owned(), VecDeque::from(["v2".to_owned()]));
    assert_eq!(find_request_header(&req_h, "x-foo-bar"), Some("v1"));
    assert_eq!(find_request_header(&req_h, "x-missing"), None);
    let mut resp_h: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> = resp_h.insert(
        "Content-Type".to_owned(),
        VecDeque::from(["text/plain".to_owned()]),
    );
    let _: Option<VecDeque<String>> =
        resp_h.insert("x-twelvechar".to_owned(), VecDeque::from(["z".to_owned()]));
    assert_eq!(
        find_response_header(&resp_h, "content-type"),
        Some("text/plain")
    );
    assert_eq!(find_response_header(&resp_h, "x-notpresent"), None);
    set_response_header_case_insensitive(&mut resp_h, "content-type", "text/plain");
    let _: Option<VecDeque<String>> = resp_h.insert("x-empty-dq".to_owned(), VecDeque::new());
    set_response_header_case_insensitive(&mut resp_h, "x-empty-dq", "filled");
    assert_eq!(find_response_header(&resp_h, "x-empty-dq"), Some("filled"));
    let mut big_resp_h: ResponseHeaders = ResponseHeaders::default();
    for i in 0..20usize {
        let _: Option<VecDeque<String>> =
            big_resp_h.insert(format!("x-bh-{i}"), VecDeque::from(["v".to_owned()]));
    }
    let _: Option<VecDeque<String>> =
        big_resp_h.insert("X-Mixed".to_owned(), VecDeque::from(["m1".to_owned()]));
    set_response_header_case_insensitive(&mut big_resp_h, "x-bh-1", "updated");
    set_response_header_case_insensitive(&mut big_resp_h, "x-mixed", "m2");
    set_response_header_case_insensitive(&mut big_resp_h, "x-brand-new", "n1");
    assert_eq!(find_response_header(&big_resp_h, "x-mixed"), Some("m2"));
    assert_eq!(find_response_header(&big_resp_h, "x-brand-new"), Some("n1"));
    let mut ctx_attrs: Context = Context::default();
    assert!(find_attr_ref(ctx_attrs.get_attributes(), BANDWIDTH_SUMMARY_MAP_KEY).is_none());
    assert!(
        find_attr_slot_mut(ctx_attrs.get_mut_attributes(), BANDWIDTH_SUMMARY_MAP_KEY).is_none()
    );
    ctx_attrs.set_attribute("other", 1u8);
    assert!(find_attr_ref(ctx_attrs.get_attributes(), BANDWIDTH_SUMMARY_MAP_KEY).is_none());
    assert!(
        find_attr_slot_mut(ctx_attrs.get_mut_attributes(), BANDWIDTH_SUMMARY_MAP_KEY).is_none()
    );
    let mut big_ctx: Context = Context::default();
    for i in 0..20usize {
        big_ctx.set_attribute(format!("bk-{i}"), i);
    }
    assert!(find_attr_ref(big_ctx.get_attributes(), BANDWIDTH_SUMMARY_MAP_KEY).is_none());
    assert!(find_attr_slot_mut(big_ctx.get_mut_attributes(), BANDWIDTH_SUMMARY_MAP_KEY).is_none());
    set_summary_attr_reusing_slot(&mut big_ctx, BandwidthLimitSummary::default());
    let shared_sum: ArcAnySendSync = big_ctx
        .get_attributes()
        .get(BANDWIDTH_SUMMARY_MAP_KEY)
        .unwrap()
        .clone();
    set_summary_attr_reusing_slot(&mut big_ctx, BandwidthLimitSummary::default());
    drop(shared_sum);
    big_ctx
        .get_mut_attributes()
        .insert(BANDWIDTH_SUMMARY_MAP_KEY.to_owned(), Arc::new(9u8));
    set_summary_attr_reusing_slot(&mut big_ctx, BandwidthLimitSummary::default());
    set_pending_request_action(&mut big_ctx, PendingAsyncAction::Reject(1, 100));
    set_pending_request_action(&mut big_ctx, PendingAsyncAction::Reject(2, 200));
    let shared_act: ArcAnySendSync = big_ctx
        .get_attributes()
        .get(PENDING_REQ_MAP_KEY)
        .unwrap()
        .clone();
    assert!(take_pending_request_action(&mut big_ctx).is_some());
    set_pending_request_action(&mut big_ctx, PendingAsyncAction::Reject(3, 300));
    drop(shared_act);
    assert!(take_pending_request_action(&mut big_ctx).is_some());
    big_ctx
        .get_mut_attributes()
        .insert(PENDING_REQ_MAP_KEY.to_owned(), Arc::new(5u8));
    assert!(take_pending_request_action(&mut big_ctx).is_none());
    set_pending_request_action(&mut big_ctx, PendingAsyncAction::Reject(4, 400));
    assert!(take_pending_request_action(&mut big_ctx).is_some());
    let mut cfg_rule: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg_rule
        .set_bytes_per_sec(1_000)
        .set_burst_bytes(1_000)
        .set_min_response_bytes(10)
        .set_emit_headers(true)
        .set_meter_response_body(true)
        .set_client_key_source(ClientKeySource::RemoteIp)
        .add_excluded_content_type("text/event-stream")
        .add_path_rule(BandwidthPathRule::new("/custom", 500, 500));
    let eng_rule: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_rule).unwrap();
    let mut ctx_cr: Context = make_ctx("/custom");
    let _: &mut Response = ctx_cr
        .get_mut_response()
        .set_header(CONTENT_TYPE, "application/octet-stream")
        .set_body(vec![b'a'; 100]);
    let s_cr: BandwidthLimitSummary = eng_rule.evaluate_response_at(&mut ctx_cr, None, 100);
    assert_eq!(s_cr.get_limit_bytes_per_sec(), 500);
    let mut ctx_exmime: Context = make_ctx("/custom");
    let _: BandwidthLimitSummary = eng_rule.evaluate_request_at(&mut ctx_exmime, None, 100);
    let _: &mut Response = ctx_exmime
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/event-stream")
        .set_body(vec![b'a'; 100]);
    assert_eq!(
        eng_rule
            .evaluate_response_at(&mut ctx_exmime, None, 100)
            .get_decision(),
        BandwidthLimitDecision::AllowExcludedMime
    );
    let mut cfg_thr: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg_thr
        .set_bytes_per_sec(100)
        .set_burst_bytes(100)
        .set_min_response_bytes(10)
        .set_action(BandwidthAction::Throttle)
        .set_max_throttle_delay_ms(5_000)
        .set_client_key_source(ClientKeySource::RemoteIp);
    let eng_thr: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_thr).unwrap();
    let mut ctx_t: Context = make_ctx("/t");
    let _: BandwidthLimitSummary = eng_thr.evaluate_request_at(&mut ctx_t, None, 100);
    let _: &mut Response = ctx_t
        .get_mut_response()
        .set_header(CONTENT_TYPE, "application/octet-stream")
        .set_body(vec![b'a'; 200]);
    assert_eq!(
        eng_thr
            .evaluate_response_at(&mut ctx_t, None, 100)
            .get_decision(),
        BandwidthLimitDecision::ThrottlePaced
    );
    let mut cfg_rej: BandwidthLimitConfig = BandwidthLimitConfig::default_api();
    let _: &mut BandwidthLimitConfig = cfg_rej
        .set_bytes_per_sec(100)
        .set_burst_bytes(100)
        .set_min_response_bytes(10)
        .set_action(BandwidthAction::Reject)
        .set_client_key_source(ClientKeySource::RemoteIp);
    let eng_rej: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_rej).unwrap();
    let mut ctx_rj: Context = make_ctx("/r");
    let _: BandwidthLimitSummary = eng_rej.evaluate_request_at(&mut ctx_rj, None, 100);
    let _: &mut Response = ctx_rj
        .get_mut_response()
        .set_header(CONTENT_TYPE, "application/octet-stream")
        .set_body(vec![b'a'; 200]);
    assert_eq!(
        eng_rej
            .evaluate_response_at(&mut ctx_rj, None, 100)
            .get_decision(),
        BandwidthLimitDecision::RejectResponseRateExceeded
    );
    let mut cfg_mon_r: BandwidthLimitConfig = cfg_rej.clone();
    let _: &mut BandwidthLimitConfig = cfg_mon_r.set_monitor_only(true);
    let eng_mon_r: BandwidthLimitEngine = BandwidthLimitEngine::compile(&cfg_mon_r).unwrap();
    let mut ctx_mr: Context = make_ctx("/mr");
    let _: BandwidthLimitSummary = eng_mon_r.evaluate_request_at(&mut ctx_mr, None, 100);
    let _: &mut Response = ctx_mr
        .get_mut_response()
        .set_header(CONTENT_TYPE, "application/octet-stream")
        .set_body(vec![b'a'; 200]);
    assert!(
        eng_mon_r
            .evaluate_response_at(&mut ctx_mr, None, 100)
            .get_monitor_only()
    );
    let (mut st_ip, _cl_ip): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_ip: Context = make_ctx("/ip");
    assert_eq!(
        eng_rule.process_request_sync(&st_ip, &mut ctx_ip),
        Some(Status::Continue)
    );
    assert_eq!(
        eng_rule.process_response_sync(&st_ip, &mut ctx_ip),
        Some(Status::Continue)
    );
    let mut ctx_ip2: Context = make_ctx("/ip");
    assert_eq!(
        eng_rule.process_response_sync(&st_ip, &mut ctx_ip2),
        Some(Status::Continue)
    );
    let mut ctx_ip3: Context = make_ctx("/ip");
    assert_eq!(
        eng_rule
            .process_request_async(&mut st_ip, &mut ctx_ip3)
            .await,
        Status::Continue
    );
    assert_eq!(
        eng_rule.process_response_async(&st_ip, &mut ctx_ip3).await,
        Status::Continue
    );
}
