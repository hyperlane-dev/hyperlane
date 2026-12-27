use super::*;

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_sock, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let stream: Stream = Stream::new(server_sock, RequestConfig::default(), false);
    (stream, client)
}

fn make_ctx(path: &str) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    let _: &mut Request = req
        .set_method(Method::Get)
        .set_version(HttpVersion::Http1_1)
        .set_path(path.to_owned());
    ctx
}

fn add_req_header(ctx: &mut Context, name: &str, value: &str) {
    let headers: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
    let entry: &mut VecDeque<String> = headers
        .entry(name.to_owned())
        .or_insert_with(|| VecDeque::with_capacity(1));
    entry.push_back(value.to_owned());
}

#[test]
fn test_presets_builders_display_and_validation_errors() {
    let presets: [SlowlorisGuardPreset; 5] = [
        SlowlorisGuardPreset::StrictPublicEdge,
        SlowlorisGuardPreset::BalancedApi,
        SlowlorisGuardPreset::UploadFriendly,
        SlowlorisGuardPreset::AuditOnly,
        SlowlorisGuardPreset::Disabled,
    ];
    for preset in presets {
        let engine: SlowlorisGuardEngine = SlowlorisGuardEngine::from_preset(preset).unwrap();
        let snap: SlowlorisGuardMetricsSnapshot = engine.metrics();
        assert_eq!(snap.get_requests_allowed(), 0);
    }

    let cfg: SlowlorisGuardConfig = SlowlorisGuardConfig::default()
        .with_enabled(true)
        .with_monitor_only(false)
        .with_max_concurrent_per_ip(4)
        .with_max_header_count(10)
        .with_max_total_header_bytes(1024)
        .with_max_content_length_without_body(512)
        .with_min_body_throughput_bps(256)
        .with_strike_policy(2, 30)
        .with_strike_window_secs(60)
        .with_emit_diagnostic_header(true)
        .with_trusted_proxies(["10.0.0.0/8"])
        .with_trusted_proxy("127.0.0.1")
        .with_trusted_proxy("2001:db8::/32")
        .with_trusted_proxy("::1")
        .with_excluded_paths(["/healthz", "/healthz/"])
        .with_excluded_path("/readyz")
        .with_excluded_prefixes(["/internal", "/internal/"])
        .with_excluded_prefix("/static")
        .with_reject_responses("text/plain", b"timeout".to_vec(), b"too-many".to_vec());
    let _: SlowlorisGuardEngine = cfg.compile().unwrap();

    assert_eq!(SlowlorisViolation::None.to_string(), "none");
    assert_eq!(
        SlowlorisViolation::IpTemporarilyBanned.to_string(),
        "ip-banned"
    );
    assert_eq!(
        SlowlorisViolation::ConcurrentLimitExceeded.to_string(),
        "concurrent-limit"
    );
    assert_eq!(
        SlowlorisViolation::HeaderCountExceeded.to_string(),
        "header-count"
    );
    assert_eq!(
        SlowlorisViolation::HeaderBytesExceeded.to_string(),
        "header-bytes"
    );
    assert_eq!(
        SlowlorisViolation::SlowPostIncompleteBody.to_string(),
        "slow-post-incomplete"
    );
    assert_eq!(
        SlowlorisViolation::BodyThroughputTooLow.to_string(),
        "low-throughput"
    );

    assert_eq!(SlowlorisAction::Allowed.to_string(), "allowed");
    assert_eq!(SlowlorisAction::Exempt.to_string(), "exempt");
    assert_eq!(SlowlorisAction::Monitored.to_string(), "monitored");
    assert_eq!(SlowlorisAction::RejectedTimeout.to_string(), "rejected-408");
    assert_eq!(
        SlowlorisAction::RejectedTooManyRequests.to_string(),
        "rejected-429"
    );
    assert_eq!(SlowlorisAction::Disabled.to_string(), "disabled");

    let e_path: SlowlorisGuardError = SlowlorisGuardConfig::default()
        .with_excluded_path("no-slash")
        .compile()
        .err()
        .unwrap();
    assert!(e_path.to_string().contains("invalid slowloris guard path"));

    let e_path_ctl: SlowlorisGuardError = SlowlorisGuardConfig::default()
        .with_excluded_prefix("/bad\r\n")
        .compile()
        .err()
        .unwrap();
    assert!(matches!(e_path_ctl, SlowlorisGuardError::InvalidPath(_)));

    let e_empty_path: SlowlorisGuardError = SlowlorisGuardConfig::default()
        .with_excluded_path("")
        .compile()
        .err()
        .unwrap();
    assert!(matches!(e_empty_path, SlowlorisGuardError::InvalidPath(_)));

    let e_ct: SlowlorisGuardError = SlowlorisGuardConfig::default()
        .with_reject_responses("bad\r\nct", b"a".to_vec(), b"b".to_vec())
        .compile()
        .err()
        .unwrap();
    assert!(
        e_ct.to_string()
            .contains("invalid slowloris guard header value")
    );

    let e_ct_empty: SlowlorisGuardError = SlowlorisGuardConfig::default()
        .with_reject_responses("", b"a".to_vec(), b"b".to_vec())
        .compile()
        .err()
        .unwrap();
    assert!(matches!(
        e_ct_empty,
        SlowlorisGuardError::InvalidHeaderValue(_)
    ));

    let e_ban: SlowlorisGuardError = SlowlorisGuardConfig::default()
        .with_strike_policy(3, 0)
        .compile()
        .err()
        .unwrap();
    assert!(e_ban.to_string().contains("invalid slowloris guard limit"));

    let e_win: SlowlorisGuardError = SlowlorisGuardConfig::default()
        .with_strike_policy(3, 10)
        .with_strike_window_secs(0)
        .compile()
        .err()
        .unwrap();
    assert!(matches!(e_win, SlowlorisGuardError::InvalidLimit(_)));

    for bad_cidr in [
        "",
        "not-an-ip",
        "10.0.0.1/abc",
        "10.0.0.1/33",
        "2001:db8::/129",
        "bad/24",
    ] {
        let err: SlowlorisGuardError = SlowlorisGuardConfig::default()
            .with_trusted_proxy(bad_cidr)
            .compile()
            .err()
            .unwrap();
        assert!(
            err.to_string()
                .contains("invalid slowloris guard trusted cidr")
        );
    }

    assert!(
        SlowlorisGuardError::AlreadyInitialized
            .to_string()
            .contains("already initialized")
    );
}

#[test]
fn test_trusted_proxy_ip_resolution_and_parsers() {
    assert_eq!(ipv4_prefix_mask(0), 0);
    assert_eq!(ipv4_prefix_mask(32), u32::MAX);
    assert_eq!(ipv4_prefix_mask(24), 0xFFFF_FF00);
    assert_eq!(ipv6_prefix_mask(0), 0);
    assert_eq!(ipv6_prefix_mask(128), u128::MAX);
    assert_eq!(ipv6_prefix_mask(64), u128::MAX << 64);

    let mapped: IpAddr = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001));
    assert_eq!(
        canonicalize_ip(mapped),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    );
    let v6_pure: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    assert_eq!(canonicalize_ip(v6_pure), v6_pure);
    let _: u64 = hash_ip_key(v6_pure);

    assert_eq!(
        parse_forwarded_ip_bytes(b" \"198.51.100.7:8080\" "),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
    );
    assert_eq!(
        parse_forwarded_ip_bytes(b"0.10.20.255"),
        Some(IpAddr::V4(Ipv4Addr::new(0, 10, 20, 255)))
    );
    assert_eq!(parse_forwarded_ip_bytes(b""), None);
    assert_eq!(parse_forwarded_ip_bytes(b"\"\""), None);
    assert_eq!(parse_forwarded_ip_bytes(b"_hidden"), None);
    assert_eq!(parse_forwarded_ip_bytes(b"unknown"), None);
    assert_eq!(parse_forwarded_ip_bytes(b"01.2.3.4"), None);
    assert_eq!(parse_forwarded_ip_bytes(b"1.2.3.256"), None);
    assert_eq!(parse_forwarded_ip_bytes(b"1.2.3.4:"), None);
    assert_eq!(parse_forwarded_ip_bytes(b"1.2.3.4:99999"), None);
    assert_eq!(parse_forwarded_ip_bytes(b"1.2.3.4:abc"), None);
    assert_eq!(parse_forwarded_ip_bytes(b"1.2.3.4/24"), None);
    assert_eq!(parse_forwarded_ip_bytes(b"1.2.3"), None);
    assert_eq!(parse_forwarded_ip_bytes(b"1.2x.3.4"), None);
    assert_eq!(parse_forwarded_ip_bytes(b"1.2.3x.4"), None);
    assert_eq!(parse_forwarded_ip_bytes(b"1234.2.3.4"), None);
    assert_eq!(parse_forwarded_ip_bytes(b"1000.2.3.4"), None);
    assert_eq!(parse_forwarded_ip_bytes(b"99.x"), None);
    assert_eq!(
        parse_forwarded_ip_bytes(b"[2001:db8::1]:443"),
        Some(v6_pure)
    );
    assert_eq!(parse_forwarded_ip_bytes(b"[2001:db8::1"), None);
    assert_eq!(parse_forwarded_ip_bytes(b"2001:db8::1"), Some(v6_pure));
    assert_eq!(
        parse_forwarded_ip_bytes(b"[2001:db8::1]:443"),
        Some(v6_pure)
    );
    assert_eq!(parse_forwarded_ip_bytes(&[0xFF, 0xFE]), None);
    let mut zero_idx: usize = 0;
    assert_eq!(parse_ipv4_octet_fast(b"", &mut zero_idx), None);
    assert_eq!(parse_ipv4_octet_fast(b"a", &mut zero_idx), None);
    assert_eq!(parse_ipv4_octet_fast(b"12", &mut zero_idx), Some(12));
    let mut one_idx: usize = 0;
    assert_eq!(parse_ipv4_octet_fast(b"5", &mut one_idx), Some(5));
    let mut single_dot_idx: usize = 0;
    assert_eq!(parse_ipv4_octet_fast(b"5.", &mut single_dot_idx), Some(5));
    let mut two_dot_idx: usize = 0;
    assert_eq!(parse_ipv4_octet_fast(b"55.", &mut two_dot_idx), Some(55));
    let mut three_idx: usize = 0;
    assert_eq!(parse_ipv4_octet_fast(b"123", &mut three_idx), Some(123));

    assert_eq!(rfind_comma_simd(b"a,b"), Some(1));
    assert_eq!(rfind_comma_simd(b"no-comma"), None);
    assert_eq!(
        rfind_comma_simd(b"203.0.113.10, 10.0.0.1, 10.0.0.2"),
        Some(22)
    );
    assert_eq!(
        rfind_comma_simd(b"203.0.113.10,12345678901234567890"),
        Some(12)
    );
    assert_eq!(rfind_comma_simd(b"123456789012345678901234567890"), None);

    let engine: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_trusted_proxies(["10.0.0.0/8", "2001:db8::/32"])
        .compile()
        .unwrap();
    let empty_hdrs: RequestHeaders = RequestHeaders::default();
    assert_eq!(
        engine.resolve_client_ip(None, &empty_hdrs),
        FALLBACK_UNSPECIFIED_IP
    );
    let untrusted_peer: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
    let mut ctx: Context = make_ctx("/api");
    add_req_header(&mut ctx, "x-forwarded-for", "1.2.3.4");
    assert_eq!(
        engine.resolve_client_ip(Some(untrusted_peer), ctx.get_request().get_headers()),
        untrusted_peer
    );

    let trusted_peer: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let mut ctx_xff: Context = make_ctx("/api");
    add_req_header(
        &mut ctx_xff,
        "x-forwarded-for",
        "203.0.113.44, 10.1.2.3, 10.4.5.6",
    );
    assert_eq!(
        engine.resolve_client_ip(Some(trusted_peer), ctx_xff.get_request().get_headers()),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44))
    );

    let mut ctx_all_trusted: Context = make_ctx("/api");
    add_req_header(
        &mut ctx_all_trusted,
        "x-forwarded-for",
        "10.9.9.9, 10.8.8.8",
    );
    assert_eq!(
        engine.resolve_client_ip(
            Some(trusted_peer),
            ctx_all_trusted.get_request().get_headers()
        ),
        IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9))
    );

    let mut ctx_fwd: Context = make_ctx("/api");
    add_req_header(
        &mut ctx_fwd,
        "forwarded",
        "proto=https;for=203.0.113.55, for=10.1.1.1;by=10.2.2.2",
    );
    assert_eq!(
        engine.resolve_client_ip(Some(trusted_peer), ctx_fwd.get_request().get_headers()),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))
    );

    let mut ctx_fwd_all_trusted: Context = make_ctx("/api");
    add_req_header(
        &mut ctx_fwd_all_trusted,
        "forwarded",
        "proto=https, for=10.1.1.2",
    );
    assert_eq!(
        engine.resolve_client_ip(
            Some(trusted_peer),
            ctx_fwd_all_trusted.get_request().get_headers()
        ),
        IpAddr::V4(Ipv4Addr::new(10, 1, 1, 2))
    );

    let mut ctx_real: Context = make_ctx("/api");
    add_req_header(&mut ctx_real, "x-real-ip", "203.0.113.77");
    assert_eq!(
        engine.resolve_client_ip(Some(trusted_peer), ctx_real.get_request().get_headers()),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))
    );

    let mut ctx_bad: Context = make_ctx("/api");
    add_req_header(&mut ctx_bad, "x-forwarded-for", "unknown");
    add_req_header(&mut ctx_bad, "forwarded", "proto=http");
    add_req_header(&mut ctx_bad, "x-real-ip", "invalid");
    assert_eq!(
        engine.resolve_client_ip(Some(trusted_peer), ctx_bad.get_request().get_headers()),
        trusted_peer
    );
    assert_eq!(
        engine.resolve_client_ip(Some(v6_pure), &empty_hdrs),
        v6_pure
    );

    let mut big_headers: RequestHeaders = RequestHeaders::default();
    big_headers.reserve(32);
    for idx in 0..20usize {
        let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
        dq.push_back("v".to_owned());
        let _: Option<VecDeque<String>> = big_headers.insert(format!("x-h-{idx}"), dq);
    }
    let mut dq_real: VecDeque<String> = VecDeque::with_capacity(1);
    dq_real.push_back("203.0.113.88".to_owned());
    let _: Option<VecDeque<String>> = big_headers.insert("x-real-ip".to_owned(), dq_real);
    assert_eq!(
        engine.resolve_client_ip(Some(trusted_peer), &big_headers),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))
    );
}

#[test]
fn test_exclusions_disabled_headers_slow_post_and_throughput() {
    let disabled: SlowlorisGuardEngine =
        SlowlorisGuardEngine::from_preset(SlowlorisGuardPreset::Disabled).unwrap();
    let mut ctx_dis: Context = make_ctx("/api");
    assert_eq!(
        disabled.evaluate_request_sync(None, &mut ctx_dis),
        Some(Status::Continue)
    );
    assert_eq!(
        SlowlorisGuardPlugin::summary(&ctx_dis)
            .unwrap()
            .get_action(),
        SlowlorisAction::Disabled
    );
    disabled.apply_response_sync(&mut ctx_dis);

    let mut many_paths: Vec<String> = Vec::new();
    for i in 0..10usize {
        many_paths.push(format!("/exempt-{i}"));
    }
    let engine_many: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_excluded_paths(many_paths)
        .with_excluded_prefix("/internal")
        .with_emit_diagnostic_header(true)
        .compile()
        .unwrap();
    let mut ctx_ex_hash: Context = make_ctx("/exempt-3/");
    assert_eq!(
        engine_many.evaluate_request_sync(None, &mut ctx_ex_hash),
        Some(Status::Continue)
    );
    assert_eq!(
        SlowlorisGuardPlugin::summary(&ctx_ex_hash)
            .unwrap()
            .get_action(),
        SlowlorisAction::Exempt
    );
    engine_many.apply_response_sync(&mut ctx_ex_hash);
    assert_eq!(
        ctx_ex_hash
            .get_response()
            .get_headers()
            .get(HEADER_X_SLOWLORIS_ACTION)
            .and_then(VecDeque::back)
            .map(String::as_str),
        Some("exempt")
    );
    let mut ctx_ex_pfx: Context = make_ctx("/internal/status");
    assert_eq!(
        engine_many.evaluate_request_sync(None, &mut ctx_ex_pfx),
        Some(Status::Continue)
    );
    assert_eq!(
        SlowlorisGuardPlugin::summary(&ctx_ex_pfx)
            .unwrap()
            .get_action(),
        SlowlorisAction::Exempt
    );
    let mut ctx_non_ex_seg: Context = make_ctx("/internalized");
    assert_eq!(
        engine_many.evaluate_request_sync(None, &mut ctx_non_ex_seg),
        Some(Status::Continue)
    );
    assert_eq!(
        SlowlorisGuardPlugin::summary(&ctx_non_ex_seg)
            .unwrap()
            .get_action(),
        SlowlorisAction::Allowed
    );
    engine_many.apply_response_sync(&mut ctx_non_ex_seg);

    let root_engine: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_excluded_paths(["/"])
        .with_excluded_prefixes(["/"])
        .compile()
        .unwrap();
    let mut ctx_root: Context = make_ctx("/");
    assert_eq!(
        root_engine.evaluate_request_sync(None, &mut ctx_root),
        Some(Status::Continue)
    );
    assert_eq!(
        SlowlorisGuardPlugin::summary(&ctx_root)
            .unwrap()
            .get_action(),
        SlowlorisAction::Exempt
    );

    let root_pfx_only: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_excluded_paths(Vec::<String>::new())
        .with_excluded_prefixes(["/"])
        .compile()
        .unwrap();
    let mut ctx_root_sub: Context = make_ctx("/anything");
    assert_eq!(
        root_pfx_only.evaluate_request_sync(None, &mut ctx_root_sub),
        Some(Status::Continue)
    );

    let no_ex_engine: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_excluded_paths(Vec::<String>::new())
        .with_excluded_prefixes(Vec::<String>::new())
        .with_max_concurrent_per_ip(0)
        .with_max_header_count(2)
        .with_max_total_header_bytes(64)
        .with_max_content_length_without_body(100)
        .with_min_body_throughput_bps(1_000)
        .with_strike_policy(3, 60)
        .with_emit_diagnostic_header(true)
        .compile()
        .unwrap();
    let ip: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

    let mut ctx_root_no_ex: Context = make_ctx("/");
    assert_eq!(
        no_ex_engine.evaluate_request_sync(Some(ip), &mut ctx_root_no_ex),
        Some(Status::Continue)
    );
    no_ex_engine.apply_response_sync(&mut ctx_root_no_ex);

    let mut ctx_hc: Context = make_ctx("/upload");
    add_req_header(&mut ctx_hc, "x-a", "1");
    add_req_header(&mut ctx_hc, "x-b", "2");
    add_req_header(&mut ctx_hc, "x-c", "3");
    assert!(
        no_ex_engine
            .evaluate_request_sync(Some(ip), &mut ctx_hc)
            .is_none()
    );
    assert_eq!(
        SlowlorisGuardPlugin::summary(&ctx_hc)
            .unwrap()
            .get_violation(),
        SlowlorisViolation::HeaderCountExceeded
    );

    let mut ctx_hb: Context = make_ctx("/upload");
    add_req_header(&mut ctx_hb, "x-big", &"a".repeat(80));
    assert!(
        no_ex_engine
            .evaluate_request_sync(Some(ip), &mut ctx_hb)
            .is_none()
    );
    assert_eq!(
        SlowlorisGuardPlugin::summary(&ctx_hb)
            .unwrap()
            .get_violation(),
        SlowlorisViolation::HeaderBytesExceeded
    );

    let mut ctx_sp: Context = make_ctx("/upload");
    add_req_header(&mut ctx_sp, "content-length", "2000");
    assert!(
        no_ex_engine
            .evaluate_request_sync(Some(ip), &mut ctx_sp)
            .is_none()
    );
    assert_eq!(
        SlowlorisGuardPlugin::summary(&ctx_sp)
            .unwrap()
            .get_violation(),
        SlowlorisViolation::SlowPostIncompleteBody
    );
    assert!(no_ex_engine.is_ip_banned(ip));
    assert!(no_ex_engine.clear_ip_state(ip));
    assert!(!no_ex_engine.is_ip_banned(ip));
    assert!(!no_ex_engine.clear_ip_state(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))));
    assert!(!no_ex_engine.is_ip_banned(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))));

    let mut ctx_low: Context = make_ctx("/upload");
    add_req_header(&mut ctx_low, "content-length", "50");
    ctx_low.get_mut_request().set_body(vec![b'x'; 50]);
    assert!(
        no_ex_engine
            .evaluate_request_with_elapsed(Some(ip), &mut ctx_low, 5_000)
            .is_none()
    );
    assert_eq!(
        SlowlorisGuardPlugin::summary(&ctx_low)
            .unwrap()
            .get_violation(),
        SlowlorisViolation::BodyThroughputTooLow
    );

    let mut ctx_low_empty: Context = make_ctx("/upload");
    add_req_header(&mut ctx_low_empty, "content-length", "50");
    assert!(
        no_ex_engine
            .evaluate_request_with_elapsed(Some(ip), &mut ctx_low_empty, 5_000)
            .is_none()
    );
    assert_eq!(
        SlowlorisGuardPlugin::summary(&ctx_low_empty)
            .unwrap()
            .get_violation(),
        SlowlorisViolation::BodyThroughputTooLow
    );

    let mut ctx_fast_ok: Context = make_ctx("/upload");
    add_req_header(&mut ctx_fast_ok, "content-length", "50");
    ctx_fast_ok.get_mut_request().set_body(vec![b'x'; 50]);
    assert_eq!(
        no_ex_engine.evaluate_request_with_elapsed(Some(ip), &mut ctx_fast_ok, 10),
        Some(Status::Continue)
    );
    no_ex_engine.apply_response_sync(&mut ctx_fast_ok);

    assert_eq!(parse_content_length_bytes(b""), None);
    assert_eq!(parse_content_length_bytes(b"12a"), None);
    assert_eq!(
        parse_content_length_bytes(b"999999999999999999999999"),
        None
    );

    let snap: SlowlorisGuardMetricsSnapshot = no_ex_engine.metrics();
    assert_eq!(snap.get_header_violations(), 2);
    assert_eq!(snap.get_slow_post_violations(), 3);
    assert_eq!(snap.get_bans_triggered(), 1);
    no_ex_engine.reset_metrics();
    assert_eq!(no_ex_engine.metrics().get_header_violations(), 0);
}

#[test]
fn test_concurrency_strikes_bans_eviction_monitor_and_slot_edges() {
    let engine: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_excluded_paths(["/healthz"])
        .with_max_concurrent_per_ip(1)
        .with_strike_policy(2, 60)
        .with_strike_window_secs(1)
        .with_emit_diagnostic_header(true)
        .compile()
        .unwrap();
    let ip: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

    let mut ctx1: Context = make_ctx("/work");
    assert_eq!(
        engine.evaluate_request_sync(Some(ip), &mut ctx1),
        Some(Status::Continue)
    );
    let mut ctx2: Context = make_ctx("/work");
    assert!(engine.evaluate_request_sync(Some(ip), &mut ctx2).is_none());
    assert_eq!(
        SlowlorisGuardPlugin::summary(&ctx2)
            .unwrap()
            .get_violation(),
        SlowlorisViolation::ConcurrentLimitExceeded
    );
    let mut ctx3: Context = make_ctx("/work");
    assert!(engine.evaluate_request_sync(Some(ip), &mut ctx3).is_none());
    assert!(engine.is_ip_banned(ip));

    engine.apply_response_sync(&mut ctx1);
    let mut ctx4: Context = make_ctx("/work");
    assert!(engine.evaluate_request_sync(Some(ip), &mut ctx4).is_none());
    assert_eq!(
        SlowlorisGuardPlugin::summary(&ctx4)
            .unwrap()
            .get_violation(),
        SlowlorisViolation::IpTemporarilyBanned
    );

    let mut ctx_no_slot: Context = make_ctx("/none");
    engine.apply_response_sync(&mut ctx_no_slot);
    assert_eq!(take_staged_reject(&mut ctx_no_slot), StagedRejectKind::None);
    assert_eq!(SlowlorisGuardPlugin::summary(&ctx_no_slot), None);

    let monitor_engine: SlowlorisGuardEngine =
        SlowlorisGuardConfig::from_preset(SlowlorisGuardPreset::AuditOnly)
            .with_max_concurrent_per_ip(1)
            .with_max_header_count(1)
            .compile()
            .unwrap();
    let mut m_hc: Context = make_ctx("/m");
    add_req_header(&mut m_hc, "x-1", "1");
    add_req_header(&mut m_hc, "x-2", "2");
    assert_eq!(
        monitor_engine.evaluate_request_sync(Some(ip), &mut m_hc),
        Some(Status::Continue)
    );
    assert_eq!(
        SlowlorisGuardPlugin::summary(&m_hc).unwrap().get_action(),
        SlowlorisAction::Monitored
    );
    let mut m1: Context = make_ctx("/m");
    assert_eq!(
        monitor_engine.evaluate_request_sync(Some(ip), &mut m1),
        Some(Status::Continue)
    );
    let mut m2: Context = make_ctx("/m");
    assert_eq!(
        monitor_engine.evaluate_request_sync(Some(ip), &mut m2),
        Some(Status::Continue)
    );
    assert_eq!(
        SlowlorisGuardPlugin::summary(&m2).unwrap().get_action(),
        SlowlorisAction::Monitored
    );
    monitor_engine.apply_response_sync(&mut m1);
    assert_eq!(monitor_engine.metrics().get_requests_monitored(), 2);

    let evict_engine: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_max_concurrent_per_ip(1)
        .with_strike_policy(1, 60)
        .with_strike_window_secs(1)
        .compile()
        .unwrap();
    let shard0: &SlowlorisShard = &evict_engine.inner.shards[0];
    for (idx, slot) in shard0.slots.iter().enumerate() {
        slot.key
            .store(((idx as u64) + 10) * 64 + 1, Ordering::Release);
        slot.in_flight.store(0, Ordering::Release);
        slot.last_seen_ms.store((idx as u64) + 1, Ordering::Release);
        slot.ban_until_ms.store(0, Ordering::Release);
    }
    let claimed: Option<usize> = evict_engine.find_or_claim_slot(0, 999 * 64 + 1, 5000);
    assert_eq!(claimed, Some(0));
    assert!(
        evict_engine
            .claim_slot_cas(&shard0.slots[0], 0, 12345, 54321, 5000)
            .is_none()
    );

    let (_st, _bn): (u32, bool) = evict_engine.record_slot_strike(&shard0.slots[0], 99_999, true);
    evict_engine.release_slot(0, 0, 1);
    evict_engine.release_slot(0, 0, 999 * 64 + 1);

    for slot in shard0.slots.iter() {
        slot.in_flight.store(1, Ordering::Release);
    }
    assert_eq!(evict_engine.find_or_claim_slot(0, 888 * 64 + 1, 5000), None);
    let mut target_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    for octet in 1u8..=255u8 {
        let cand: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, octet));
        if (((hash_ip_key(cand) >> 1) as usize) & IP_SHARD_MASK) == 0 {
            target_ip = cand;
            break;
        }
    }
    let mut ctx_full_ok: Context = make_ctx("/full");
    assert_eq!(
        evict_engine.evaluate_request_sync(Some(target_ip), &mut ctx_full_ok),
        Some(Status::Continue)
    );
    let mut ctx_full_bad: Context = make_ctx("/full");
    add_req_header(&mut ctx_full_bad, "content-length", "999999");
    assert!(
        evict_engine
            .evaluate_request_sync(Some(target_ip), &mut ctx_full_bad)
            .is_none()
    );

    let mut ctx_shared: Context = make_ctx("/shared");
    for i in 0..20usize {
        let _: &mut Context = ctx_shared.set_attribute(format!("k{i}"), i);
    }
    let _: Option<Status> = evict_engine.evaluate_request_sync(None, &mut ctx_shared);
    let _: Option<SlowlorisGuardSummary> = SlowlorisGuardPlugin::summary(&ctx_shared);
    let cloned_slot: ArcAnySendSync =
        Arc::clone(ctx_shared.get_attributes().get(ATTR_SLOT_MAP_KEY).unwrap());
    let cloned_sum: ArcAnySendSync = Arc::clone(
        ctx_shared
            .get_attributes()
            .get(ATTR_SUMMARY_MAP_KEY)
            .unwrap(),
    );
    write_summary_reusing_slot(&mut ctx_shared, SlowlorisGuardSummary::default());
    assert_eq!(take_staged_reject(&mut ctx_shared), StagedRejectKind::None);
    let rej_slot: SlowlorisGuardSlot = SlowlorisGuardSlot {
        reject_kind: StagedRejectKind::Timeout408,
        permit_held: true,
        ..Default::default()
    };
    let _: Option<ArcAnySendSync> = ctx_shared
        .get_mut_attributes()
        .insert(ATTR_SLOT_MAP_KEY.to_owned(), Arc::new(rej_slot));
    let shared_rej: ArcAnySendSync =
        Arc::clone(ctx_shared.get_attributes().get(ATTR_SLOT_MAP_KEY).unwrap());
    assert_eq!(
        take_staged_reject(&mut ctx_shared),
        StagedRejectKind::Timeout408
    );
    let shared_permit: ArcAnySendSync =
        Arc::clone(ctx_shared.get_attributes().get(ATTR_SLOT_MAP_KEY).unwrap());
    let _: Option<SlowlorisGuardSlot> = take_response_guard_slot(&mut ctx_shared);
    write_guard_slot(&mut ctx_shared, SlowlorisGuardSlot::default());
    let _: Option<ArcAnySendSync> = ctx_shared
        .get_mut_attributes()
        .insert(ATTR_SLOT_MAP_KEY.to_owned(), Arc::new(42u32));
    assert_eq!(take_staged_reject(&mut ctx_shared), StagedRejectKind::None);
    assert!(take_response_guard_slot(&mut ctx_shared).is_none());
    drop((cloned_slot, cloned_sum, shared_rej, shared_permit));

    let mut resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    set_resp_header_in_place(&mut resp_hdrs, HEADER_X_SLOWLORIS_ACTION, "allowed");
    set_resp_header_in_place(&mut resp_hdrs, HEADER_X_SLOWLORIS_ACTION, "allowed");
    set_resp_header_in_place(&mut resp_hdrs, HEADER_X_SLOWLORIS_ACTION, "exempt");
    resp_hdrs
        .get_mut(HEADER_X_SLOWLORIS_ACTION)
        .unwrap()
        .clear();
    set_resp_header_in_place(&mut resp_hdrs, HEADER_X_SLOWLORIS_ACTION, "allowed");
    let mut big_resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    big_resp_hdrs.reserve(32);
    for i in 0..20usize {
        set_resp_header_in_place(&mut big_resp_hdrs, &format!("x-r-{i}"), "1");
    }
    set_resp_header_in_place(&mut big_resp_hdrs, HEADER_X_SLOWLORIS_ACTION, "allowed");
    set_resp_header_in_place(&mut big_resp_hdrs, HEADER_X_SLOWLORIS_ACTION, "exempt");

    let mut resp_slow_ctx: Context = make_ctx("/slow-resp");
    add_req_header(&mut resp_slow_ctx, "content-length", "10");
    let slow_resp_engine: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_min_body_throughput_bps(1_000_000_000)
        .with_strike_policy(1, 60)
        .compile()
        .unwrap();
    let _: Option<Status> = slow_resp_engine.evaluate_request_sync(Some(ip), &mut resp_slow_ctx);
    sleep(Duration::from_millis(5));
    slow_resp_engine.apply_response_sync(&mut resp_slow_ctx);
    assert!(slow_resp_engine.is_ip_banned(ip));

    assert_eq!(rfind_comma_simd(b"a,0123456789abcdef01"), Some(1));
    assert_eq!(rfind_comma_simd(b"0123456789abcdef0123"), None);

    assert_eq!(
        parse_ipv4_or_port_fast(b"1.2.3.4"),
        Some(Ipv4Addr::new(1, 2, 3, 4))
    );
    assert_eq!(parse_ipv4_or_port_fast(b"1a2.3.4"), None);
    assert_eq!(parse_ipv4_or_port_fast(b"1.2a3.4"), None);
    assert_eq!(parse_ipv4_or_port_fast(b"1.2.3a4"), None);
    assert_eq!(parse_ipv4_or_port_fast(b"1.2.3.4x"), None);
    assert_eq!(parse_ipv4_or_port_fast(b"1.2.3.4:"), None);
    assert_eq!(parse_ipv4_or_port_fast(b"1.2.3.4:99999"), None);
    assert_eq!(
        parse_ipv4_or_port_fast(b"1.2.3.0"),
        Some(Ipv4Addr::new(1, 2, 3, 0))
    );
    assert_eq!(parse_ipv4_or_port_fast(b"1.2.3.4:80a"), None);
    assert_eq!(parse_ipv4_or_port_fast(b"100.200"), None);
    assert_eq!(parse_ipv4_or_port_fast(b"100.2.3"), None);
    assert_eq!(parse_ipv4_or_port_fast(b"100.200.3."), None);
    let mut empty_oct_idx: usize = 0;
    assert_eq!(parse_ipv4_octet_fast(b"", &mut empty_oct_idx), None);
    assert_eq!(
        parse_forwarded_ip_bytes(b"\"198.51.100.7\""),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
    );
    assert_eq!(
        parse_forwarded_ip_bytes(b"198.51.100.7\""),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
    );
    assert!(path_matches_prefix("/any", "/"));
    assert!(!path_matches_prefix("/a", "/api"));
    assert!(!path_matches_prefix("/xyz", "/api"));
    assert!(!path_matches_prefix("/api2", "/api"));
    assert!(path_matches_prefix("/api", "/api"));
    assert!(path_matches_prefix("/api/v1", "/api"));

    let mut wrong_attr_ctx: Context = make_ctx("/wrong-attrs");
    wrong_attr_ctx
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(123u32));
    write_summary_reusing_slot(&mut wrong_attr_ctx, SlowlorisGuardSummary::default());
    write_summary_reusing_slot(&mut wrong_attr_ctx, SlowlorisGuardSummary::default());
    wrong_attr_ctx
        .get_mut_attributes()
        .insert(ATTR_SLOT_MAP_KEY.to_owned(), Arc::new(123u32));
    write_guard_slot(&mut wrong_attr_ctx, SlowlorisGuardSlot::default());
    let shared_slot_arc: ArcAnySendSync = Arc::clone(
        wrong_attr_ctx
            .get_attributes()
            .get(ATTR_SLOT_MAP_KEY)
            .unwrap(),
    );
    write_guard_slot(&mut wrong_attr_ctx, SlowlorisGuardSlot::default());
    drop(shared_slot_arc);

    let full_body_eng: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_max_content_length_without_body(10)
        .compile()
        .unwrap();
    let mut full_body_ctx: Context = make_ctx("/full-body");
    add_req_header(&mut full_body_ctx, "content-length", "20");
    full_body_ctx.get_mut_request().set_body(vec![b'x'; 20]);
    assert_eq!(
        full_body_eng.evaluate_request_sync(Some(ip), &mut full_body_ctx),
        Some(Status::Continue)
    );
    full_body_eng.apply_response_sync(&mut full_body_ctx);

    let mut no_win_cfg: SlowlorisGuardConfig = SlowlorisGuardConfig::default()
        .with_max_content_length_without_body(0)
        .with_min_body_throughput_bps(1000)
        .with_strike_policy(0, 0);
    no_win_cfg.set_strike_window_secs(0);
    let no_win_eng: SlowlorisGuardEngine = no_win_cfg.compile().unwrap();
    let _: (u32, bool) =
        no_win_eng.record_slot_strike(&no_win_eng.inner.shards[0].slots[0], 100, false);
    let mut empty_body_tp_ctx: Context = make_ctx("/empty-tp");
    add_req_header(&mut empty_body_tp_ctx, "content-length", "10");
    assert!(
        no_win_eng
            .evaluate_request_with_elapsed(Some(ip), &mut empty_body_tp_ctx, 5000)
            .is_none()
    );
    assert_eq!(
        parse_rfc7239_for_param(b"proto=https;fx=1;fo=1;forx=1;fxx=1;fox=1;for=198.51.100.8"),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8)))
    );
    assert_eq!(parse_rfc7239_for_param(b"proto=https;by=1.2.3.4"), None);

    assert!(!is_valid_header_value(""));
    assert!(!is_valid_header_value(
        &"v".repeat(MAX_HEADER_VALUE_LEN + 1)
    ));
    assert!(!is_valid_header_value("bad\r\n"));
    assert!(!is_valid_header_value("bad\x7f"));
    assert!(is_valid_header_value("ok\tval"));
    assert!(normalize_and_validate_path(&format!("/{}", "a".repeat(MAX_PATH_LEN))).is_err());
    assert!(normalize_and_validate_path("/bad path").is_err());
    assert!(normalize_and_validate_path("/bad\x7fpath").is_err());

    let (root_mask, has_root): PathMaskAndRoot = build_path_mask(&["/".into()]);
    assert!(has_root);
    assert!(excluded_mask_may_match("/anything", &root_mask, true));
    assert!(!excluded_mask_may_match("/", &[0u64; 4], false));
    assert!(!excluded_mask_may_match("/zzz", &[0u64; 4], false));

    let mut proxy_hdrs: RequestHeaders = RequestHeaders::default();
    proxy_hdrs.insert(HEADER_X_REAL_IP.to_owned(), VecDeque::new());
    let proxy_eng: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_trusted_proxies(["10.0.0.1"])
        .compile()
        .unwrap();
    let p_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(proxy_eng.resolve_client_ip(Some(p_ip), &proxy_hdrs), p_ip);

    let mut disabled_limits_cfg: SlowlorisGuardConfig = SlowlorisGuardConfig::default()
        .with_max_concurrent_per_ip(0)
        .with_max_header_count(0)
        .with_max_total_header_bytes(0)
        .with_max_content_length_without_body(0)
        .with_min_body_throughput_bps(0)
        .with_strike_policy(0, 0);
    disabled_limits_cfg.set_strike_window_secs(0);
    let disabled_limits_eng: SlowlorisGuardEngine = disabled_limits_cfg.compile().unwrap();
    let mut dl_ctx: Context = make_ctx("/dl");
    add_req_header(&mut dl_ctx, "content-length", "100");
    assert_eq!(
        disabled_limits_eng.evaluate_request_with_elapsed(Some(ip), &mut dl_ctx, 10),
        Some(Status::Continue)
    );
    disabled_limits_eng.apply_response_sync(&mut dl_ctx);

    let mut fast_resp_ctx: Context = make_ctx("/fast-resp");
    add_req_header(&mut fast_resp_ctx, "content-length", "100000");
    let tp_eng: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_max_content_length_without_body(0)
        .with_min_body_throughput_bps(100)
        .with_strike_policy(5, 60)
        .compile()
        .unwrap();
    let ip_fast: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90));
    let _: Option<Status> = tp_eng.evaluate_request_sync(Some(ip_fast), &mut fast_resp_ctx);
    sleep(Duration::from_millis(2));
    tp_eng.apply_response_sync(&mut fast_resp_ctx);
    assert!(!tp_eng.is_ip_banned(ip_fast));

    let mut no_ban_slow_ctx: Context = make_ctx("/slow-no-ban");
    add_req_header(&mut no_ban_slow_ctx, "content-length", "1");
    let _: Option<Status> = tp_eng.evaluate_request_sync(Some(ip_fast), &mut no_ban_slow_ctx);
    sleep(Duration::from_millis(20));
    tp_eng.apply_response_sync(&mut no_ban_slow_ctx);
    assert!(!tp_eng.is_ip_banned(ip_fast));

    let mut evicted_slow_ctx: Context = make_ctx("/slow-evicted");
    add_req_header(&mut evicted_slow_ctx, "content-length", "1");
    let ip_ev: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91));
    let _: Option<Status> = tp_eng.evaluate_request_sync(Some(ip_ev), &mut evicted_slow_ctx);
    let ev_key: u64 = hash_ip_key(ip_ev);
    let ev_shard: usize = ((ev_key >> 1) as usize) & IP_SHARD_MASK;
    for s in tp_eng.inner.shards[ev_shard].slots.iter() {
        if s.key.load(Ordering::Acquire) == ev_key {
            s.key.store(ev_key ^ 1, Ordering::Release);
        }
    }
    sleep(Duration::from_millis(20));
    tp_eng.apply_response_sync(&mut evicted_slow_ctx);

    let mut empty_slot_ctx: Context = make_ctx("/empty-shared");
    for i in 0..20usize {
        let _: &mut Context = empty_slot_ctx.set_attribute(format!("e{i}"), i);
    }
    assert!(read_summary_fast(&empty_slot_ctx).is_none());
    write_guard_slot(&mut empty_slot_ctx, SlowlorisGuardSlot::default());
    let hold: ArcAnySendSync = Arc::clone(
        empty_slot_ctx
            .get_attributes()
            .get(ATTR_SLOT_MAP_KEY)
            .unwrap(),
    );
    let _: Option<SlowlorisGuardSlot> = take_response_guard_slot(&mut empty_slot_ctx);
    drop(hold);

    let shard_ev: &SlowlorisShard = &tp_eng.inner.shards[1];
    for (idx, s) in shard_ev.slots.iter().enumerate() {
        s.key.store(((idx as u64) + 1) * 128 + 1, Ordering::Release);
        s.in_flight.store(0, Ordering::Release);
        s.ban_until_ms.store(0, Ordering::Release);
        s.last_seen_ms.store(100 - (idx as u64), Ordering::Release);
    }
    shard_ev.slots[0]
        .ban_until_ms
        .store(u64::MAX, Ordering::Release);
    assert_eq!(
        tp_eng.find_or_claim_slot(1, 7777, 50),
        Some(SHARD_SLOT_COUNT - 1)
    );
    let mut ctx_full_mon: Context = make_ctx("/full-mon");
    add_req_header(&mut ctx_full_mon, "content-length", "999999");
    assert_eq!(
        monitor_engine.evaluate_request_sync(Some(ip_ev), &mut ctx_full_mon),
        Some(Status::Continue)
    );
}

#[tokio::test]
async fn test_wire_408_429_h1_head_h2_and_global_hooks() {
    let (mut uninit_stream, _uninit_client): (Stream, TcpStream) = make_stream_pair().await;
    let mut uninit_ctx: Context = make_ctx("/uninit");
    assert!(SlowlorisGuardPlugin::get().is_none());
    assert!(SlowlorisGuardPlugin::metrics().is_none());
    assert_eq!(
        SlowlorisGuardRequestHook::try_handle_sync(&mut uninit_stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let uninit_req_hook: SlowlorisGuardRequestHook =
        SlowlorisGuardRequestHook::new(&mut uninit_stream, &mut uninit_ctx).await;
    assert_eq!(
        uninit_req_hook
            .handle(&mut uninit_stream, &mut uninit_ctx)
            .await,
        Status::Continue
    );
    let uninit_resp_hook: SlowlorisGuardResponseHook =
        SlowlorisGuardResponseHook::new(&mut uninit_stream, &mut uninit_ctx).await;
    assert_eq!(
        uninit_resp_hook
            .handle(&mut uninit_stream, &mut uninit_ctx)
            .await,
        Status::Continue
    );

    let cfg: SlowlorisGuardConfig = SlowlorisGuardConfig::default()
        .with_max_concurrent_per_ip(1)
        .with_max_header_count(2)
        .with_strike_policy(0, 0)
        .with_emit_diagnostic_header(true);
    let _: &'static SlowlorisGuardEngine = SlowlorisGuardPlugin::init(cfg).unwrap();
    assert_eq!(
        SlowlorisGuardPlugin::init_preset(SlowlorisGuardPreset::BalancedApi).err(),
        Some(SlowlorisGuardError::AlreadyInitialized)
    );
    assert!(SlowlorisGuardPlugin::metrics().is_some());

    let (mut s_ok, _c_ok): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_ok: Context = make_ctx("/ok");
    let req_hook_ok: SlowlorisGuardRequestHook =
        SlowlorisGuardRequestHook::new(&mut s_ok, &mut ctx_ok).await;
    assert_eq!(
        req_hook_ok.handle(&mut s_ok, &mut ctx_ok).await,
        Status::Continue
    );

    let (mut s_429, mut c_429): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_429: Context = make_ctx("/busy");
    assert_eq!(
        SlowlorisGuardRequestHook::try_handle_sync(&mut s_429, &mut ctx_429),
        None
    );
    let req_hook_429: SlowlorisGuardRequestHook =
        SlowlorisGuardRequestHook::new(&mut s_429, &mut ctx_429).await;
    assert_eq!(
        req_hook_429.handle(&mut s_429, &mut ctx_429).await,
        Status::Reject
    );
    let mut buf_429: [u8; 512] = [0u8; 512];
    let n_429: usize = timeout(Duration::from_secs(2), c_429.read(&mut buf_429))
        .await
        .unwrap()
        .unwrap();
    let text_429: &str = from_utf8(&buf_429[..n_429]).unwrap();
    assert!(text_429.starts_with("HTTP/1.1 429"));
    assert!(text_429.contains("connection:close"));
    assert!(text_429.contains("retry-after:1"));
    assert!(text_429.contains("x-slowloris-action:rejected-429"));

    let (mut s_429_head, mut c_429_head): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_429_head: Context = make_ctx("/busy");
    let _: &mut Request = ctx_429_head.get_mut_request().set_method(Method::Head);
    let req_hook_429_head: SlowlorisGuardRequestHook =
        SlowlorisGuardRequestHook::new(&mut s_429_head, &mut ctx_429_head).await;
    assert_eq!(
        req_hook_429_head
            .handle(&mut s_429_head, &mut ctx_429_head)
            .await,
        Status::Reject
    );
    let mut buf_429_h: [u8; 512] = [0u8; 512];
    let n_429_h: usize = timeout(Duration::from_secs(2), c_429_head.read(&mut buf_429_h))
        .await
        .unwrap()
        .unwrap();
    let text_429_h: &str = from_utf8(&buf_429_h[..n_429_h]).unwrap();
    assert!(text_429_h.ends_with("\r\n\r\n"));

    let (mut s_429_h2, _c_429_h2): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_429_h2: Context = make_ctx("/busy-h2");
    let _: &mut Request = ctx_429_h2.get_mut_request().set_version(HttpVersion::Http2);
    let req_hook_h2: SlowlorisGuardRequestHook =
        SlowlorisGuardRequestHook::new(&mut s_429_h2, &mut ctx_429_h2).await;
    assert_eq!(
        req_hook_h2.handle(&mut s_429_h2, &mut ctx_429_h2).await,
        Status::Reject
    );
    assert_eq!(
        ctx_429_h2.get_response().get_status_code(),
        HttpStatus::TooManyRequests.code()
    );

    let resp_hook_ok: SlowlorisGuardResponseHook =
        SlowlorisGuardResponseHook::new(&mut s_ok, &mut ctx_ok).await;
    assert_eq!(
        resp_hook_ok.handle(&mut s_ok, &mut ctx_ok).await,
        Status::Continue
    );

    let (mut s_408, mut c_408): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_408: Context = make_ctx("/slow");
    add_req_header(&mut ctx_408, "x-a", "1");
    add_req_header(&mut ctx_408, "x-b", "2");
    add_req_header(&mut ctx_408, "x-c", "3");
    let req_hook_408: SlowlorisGuardRequestHook =
        SlowlorisGuardRequestHook::new(&mut s_408, &mut ctx_408).await;
    assert_eq!(
        req_hook_408.handle(&mut s_408, &mut ctx_408).await,
        Status::Reject
    );
    let mut buf_408: [u8; 512] = [0u8; 512];
    let n_408: usize = timeout(Duration::from_secs(2), c_408.read(&mut buf_408))
        .await
        .unwrap()
        .unwrap();
    let text_408: &str = from_utf8(&buf_408[..n_408]).unwrap();
    assert!(text_408.starts_with("HTTP/1.1 408"));
    assert!(text_408.contains("connection:close"));
    assert!(text_408.contains("x-slowloris-action:rejected-408"));

    let (mut s_408_head, mut c_408_head): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_408_head: Context = make_ctx("/slow");
    let _: &mut Request = ctx_408_head.get_mut_request().set_method(Method::Head);
    add_req_header(&mut ctx_408_head, "x-a", "1");
    add_req_header(&mut ctx_408_head, "x-b", "2");
    add_req_header(&mut ctx_408_head, "x-c", "3");
    let req_hook_408_h: SlowlorisGuardRequestHook =
        SlowlorisGuardRequestHook::new(&mut s_408_head, &mut ctx_408_head).await;
    assert_eq!(
        req_hook_408_h
            .handle(&mut s_408_head, &mut ctx_408_head)
            .await,
        Status::Reject
    );
    let mut buf_408_h: [u8; 512] = [0u8; 512];
    let n_408_h: usize = timeout(Duration::from_secs(2), c_408_head.read(&mut buf_408_h))
        .await
        .unwrap()
        .unwrap();
    let text_408_h: &str = from_utf8(&buf_408_h[..n_408_h]).unwrap();
    assert!(text_408_h.ends_with("\r\n\r\n"));

    let (mut s_408_h2, _c_408_h2): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_408_h2: Context = make_ctx("/slow-h2");
    let _: &mut Request = ctx_408_h2.get_mut_request().set_version(HttpVersion::Http2);
    add_req_header(&mut ctx_408_h2, "x-a", "1");
    add_req_header(&mut ctx_408_h2, "x-b", "2");
    add_req_header(&mut ctx_408_h2, "x-c", "3");
    let req_hook_408_h2: SlowlorisGuardRequestHook =
        SlowlorisGuardRequestHook::new(&mut s_408_h2, &mut ctx_408_h2).await;
    assert_eq!(
        req_hook_408_h2.handle(&mut s_408_h2, &mut ctx_408_h2).await,
        Status::Reject
    );
    assert_eq!(
        ctx_408_h2.get_response().get_status_code(),
        HttpStatus::RequestTimeout.code()
    );

    let no_diag_engine: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_emit_diagnostic_header(false)
        .compile()
        .unwrap();
    let (mut s_nd, _c_nd): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_nd_h2: Context = make_ctx("/nd-h2");
    let _: &mut Request = ctx_nd_h2.get_mut_request().set_version(HttpVersion::Http2);
    no_diag_engine
        .send_reject(&mut s_nd, &mut ctx_nd_h2, StagedRejectKind::Timeout408)
        .await;
    no_diag_engine
        .send_reject(
            &mut s_nd,
            &mut ctx_nd_h2,
            StagedRejectKind::TooManyRequests429,
        )
        .await;

    assert_eq!(length_mask_bit(100), 1u64);
    let mut ctx_proxy_all: Context = make_ctx("/api");
    add_req_header(&mut ctx_proxy_all, "x-9-chars", "1");
    add_req_header(&mut ctx_proxy_all, "x-15-char-xxxxx", "1");
    add_req_header(&mut ctx_proxy_all, "x-14-char-xxxx", "1");
    add_req_header(&mut ctx_proxy_all, "Content-Length", "5");
    add_req_header(
        &mut ctx_proxy_all,
        "x-forwarded-for",
        "203.0.113.9, 10.0.0.1",
    );
    let tp_all: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_trusted_proxy("10.0.0.0/8")
        .with_excluded_paths([
            "/", "/a1", "/a2", "/a3", "/a4", "/a5", "/a6", "/a7", "/a8", "/a9",
        ])
        .with_excluded_prefixes(["/pub", "/longprefix"])
        .compile()
        .unwrap();
    assert!(tp_all.is_path_excluded("/"));
    assert!(tp_all.is_path_excluded("/a3"));
    assert!(!tp_all.is_path_excluded("/aZ"));
    assert!(!tp_all.is_path_excluded("/x"));
    assert!(!tp_all.is_path_excluded("/zzzz"));
    assert!(tp_all.is_path_excluded("/pub/x"));
    let p10: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    assert_eq!(
        tp_all.evaluate_request_sync(p10, &mut ctx_proxy_all),
        Some(Status::Continue)
    );
    tp_all.apply_response_sync(&mut ctx_proxy_all);

    let mut ctx_fwd: Context = make_ctx("/api");
    add_req_header(&mut ctx_fwd, "forwarded", "for=203.0.113.10");
    assert_eq!(
        tp_all.evaluate_request_sync(p10, &mut ctx_fwd),
        Some(Status::Continue)
    );
    tp_all.apply_response_sync(&mut ctx_fwd);

    let mut ctx_real: Context = make_ctx("/api");
    add_req_header(&mut ctx_real, "x-real-ip", "203.0.113.11");
    assert_eq!(
        tp_all.evaluate_request_sync(p10, &mut ctx_real),
        Some(Status::Continue)
    );
    tp_all.apply_response_sync(&mut ctx_real);

    let mut ctx_fallback: Context = make_ctx("/api");
    assert_eq!(
        tp_all.evaluate_request_sync(p10, &mut ctx_fallback),
        Some(Status::Continue)
    );
    tp_all.apply_response_sync(&mut ctx_fallback);

    let mut ctx_small_attr: Context = make_ctx("/api");
    let _: Option<ArcAnySendSync> = ctx_small_attr
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1usize));
    let _: Option<ArcAnySendSync> = ctx_small_attr
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(1usize));
    let _: Option<ArcAnySendSync> = ctx_small_attr
        .get_mut_attributes()
        .insert(ATTR_SLOT_MAP_KEY.to_owned(), Arc::new(1usize));
    write_summary_and_slot_reusing(
        &mut ctx_small_attr,
        SlowlorisGuardSummary::default(),
        SlowlorisGuardSlot::default(),
    );
    let s1: ArcAnySendSync = Arc::clone(
        ctx_small_attr
            .get_attributes()
            .get(ATTR_SUMMARY_MAP_KEY)
            .unwrap(),
    );
    let s2: ArcAnySendSync = Arc::clone(
        ctx_small_attr
            .get_attributes()
            .get(ATTR_SLOT_MAP_KEY)
            .unwrap(),
    );
    write_summary_and_slot_reusing(
        &mut ctx_small_attr,
        SlowlorisGuardSummary::default(),
        SlowlorisGuardSlot::default(),
    );
    drop(s1);
    drop(s2);
    write_summary_and_slot_reusing(
        &mut ctx_small_attr,
        SlowlorisGuardSummary::default(),
        SlowlorisGuardSlot::default(),
    );

    let small_ex_eng: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_excluded_paths(["/ping"])
        .compile()
        .unwrap();
    assert!(small_ex_eng.is_path_excluded("/ping"));
    assert!(!small_ex_eng.is_path_excluded("/pinx"));

    let mut rh_sl: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> =
        rh_sl.insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> = rh_sl.insert(
        "x-same-len-hdr-xx".to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    set_resp_header_in_place(&mut rh_sl, HEADER_X_SLOWLORIS_ACTION, "allowed");
    set_resp_header_in_place(&mut rh_sl, HEADER_X_SLOWLORIS_ACTION, "allowed");
    let shard0: &SlowlorisShard = &tp_all.inner.shards[0];
    let key0: u64 = 12345;
    let start0: usize = ((key0 >> 7) as usize) & SHARD_SLOT_MASK;
    shard0.slots[start0].key.store(99999, Ordering::Release);
    shard0.slots[(start0 + 1) & SHARD_SLOT_MASK]
        .key
        .store(key0, Ordering::Release);
    assert_eq!(
        tp_all.find_or_claim_slot(0, key0, 10),
        Some((start0 + 1) & SHARD_SLOT_MASK)
    );

    let mut ctx_nontrust: Context = make_ctx("/api");
    add_req_header(&mut ctx_nontrust, "x-14-char-xxxx", "1");
    add_req_header(&mut ctx_nontrust, "Content-Length", "5");
    let no_tp: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_excluded_prefixes(["/"])
        .compile()
        .unwrap();
    assert!(no_tp.is_path_excluded("/"));
    assert_eq!(
        no_tp.resolve_client_ip(
            Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
            ctx_nontrust.get_request().get_headers()
        ),
        IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))
    );
    assert_eq!(
        no_tp.evaluate_request_sync(
            Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
            &mut ctx_nontrust
        ),
        Some(Status::Continue)
    );

    let mut ctx_attr_edges: Context = make_ctx("/api");
    let _: Option<ArcAnySendSync> = ctx_attr_edges
        .get_mut_attributes()
        .insert("x".repeat(ATTR_SUMMARY_MAP_KEY.len()), Arc::new(1usize));
    let _: Option<ArcAnySendSync> = ctx_attr_edges
        .get_mut_attributes()
        .insert("y".repeat(ATTR_SLOT_MAP_KEY.len()), Arc::new(1usize));
    write_summary_and_slot_reusing(
        &mut ctx_attr_edges,
        SlowlorisGuardSummary::default(),
        SlowlorisGuardSlot::default(),
    );
    let mut ctx_sum_only: Context = make_ctx("/api");
    write_summary_reusing_slot(&mut ctx_sum_only, SlowlorisGuardSummary::default());
    write_summary_and_slot_reusing(
        &mut ctx_sum_only,
        SlowlorisGuardSummary::default(),
        SlowlorisGuardSlot::default(),
    );
    for trial in 0..8usize {
        let mut ctx_slot_only: Context = make_ctx("/api");
        let _: Option<ArcAnySendSync> = ctx_slot_only
            .get_mut_attributes()
            .insert("x".repeat(ATTR_SUMMARY_MAP_KEY.len()), Arc::new(1usize));
        let _: Option<ArcAnySendSync> = ctx_slot_only
            .get_mut_attributes()
            .insert("y".repeat(ATTR_SLOT_MAP_KEY.len()), Arc::new(1usize));
        for i in 0..3usize {
            let _: Option<ArcAnySendSync> = ctx_slot_only
                .get_mut_attributes()
                .insert(format!("z_pad_{trial}_{i}"), Arc::new(i));
        }
        write_guard_slot(&mut ctx_slot_only, SlowlorisGuardSlot::default());
        write_summary_and_slot_reusing(
            &mut ctx_slot_only,
            SlowlorisGuardSummary::default(),
            SlowlorisGuardSlot::default(),
        );
    }

    let zero_lim_eng: SlowlorisGuardEngine = SlowlorisGuardConfig::default()
        .with_max_concurrent_per_ip(0)
        .compile()
        .unwrap();
    let z_slot: &SlowlorisIpSlot = &zero_lim_eng.inner.shards[0].slots[0];
    let _: SlotAcquireResult = zero_lim_eng.try_acquire_slot(z_slot, 10, true);
    let _: SlotAcquireResult = zero_lim_eng.try_acquire_slot(z_slot, 10, true);
    let _: SlotAcquireResult = zero_lim_eng.try_acquire_slot(z_slot, 11, true);

    let shard2: &SlowlorisShard = &tp_all.inner.shards[2];
    let key2: u64 = 54321;
    let st2: usize = ((key2 >> 7) as usize) & SHARD_SLOT_MASK;
    shard2.slots[st2].key.store(0, Ordering::Release);
    shard2.slots[(st2 + 1) & SHARD_SLOT_MASK]
        .key
        .store(88888, Ordering::Release);
    shard2.slots[(st2 + 2) & SHARD_SLOT_MASK]
        .key
        .store(key2, Ordering::Release);
    assert_eq!(
        tp_all.find_or_claim_slot(2, key2, 10),
        Some((st2 + 2) & SHARD_SLOT_MASK)
    );
    let slot_ref: &SlowlorisIpSlot = &shard2.slots[(st2 + 2) & SHARD_SLOT_MASK];
    let _: SlotAcquireResult = tp_all.try_acquire_slot(slot_ref, 10, true);
    let _: SlotAcquireResult = tp_all.try_acquire_slot(slot_ref, 11, true);
    tp_all.release_slot(2, (st2 + 2) & SHARD_SLOT_MASK, key2);
    tp_all.release_slot(2, (st2 + 2) & SHARD_SLOT_MASK, key2);

    let mut ctx_bad_proxy: Context = make_ctx("/api");
    add_req_header(&mut ctx_bad_proxy, "x-forwarded-for", "not-an-ip");
    add_req_header(&mut ctx_bad_proxy, "forwarded", "broken");
    add_req_header(&mut ctx_bad_proxy, "x-real-ip", "not-an-ip");
    assert_eq!(
        tp_all.evaluate_request_sync(p10, &mut ctx_bad_proxy),
        Some(Status::Continue)
    );
    tp_all.apply_response_sync(&mut ctx_bad_proxy);
    let mut ctx_empty_real: Context = make_ctx("/api");
    ctx_empty_real
        .get_mut_request()
        .get_mut_headers()
        .insert("x-real-ip".to_owned(), VecDeque::new());
    assert_eq!(
        tp_all.evaluate_request_sync(p10, &mut ctx_empty_real),
        Some(Status::Continue)
    );
    tp_all.apply_response_sync(&mut ctx_empty_real);
}
