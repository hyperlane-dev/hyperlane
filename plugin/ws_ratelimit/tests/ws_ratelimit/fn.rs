use super::*;

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client_task: JoinHandle<TcpStream> =
        spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let client_tcp: TcpStream = client_task.await.unwrap();
    let stream: Stream = Stream::new(server_tcp, Default::default(), false);
    (stream, client_tcp)
}

fn add_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

fn make_ws_ctx(path: &str, extra_headers: &[(&str, &str)]) -> Context {
    let mut ctx: Context = Context::default();
    let mut req: Request = Request::default();
    let _: &mut Request = req.set_version(HttpVersion::Http1_1);
    let _: &mut Request = req.set_method(Method::Get);
    let _: &mut Request = req.set_path(path.to_owned());
    add_req_header(&mut req, UPGRADE, "websocket");
    add_req_header(&mut req, CONNECTION, "keep-alive, Upgrade");
    add_req_header(&mut req, SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==");
    add_req_header(&mut req, SEC_WEBSOCKET_VERSION, "13");
    for &(k, v) in extra_headers {
        add_req_header(&mut req, k, v);
    }
    let _: &mut Context = ctx.set_request(req);
    ctx
}

fn make_plain_ctx(path: &str) -> Context {
    let mut ctx: Context = Context::default();
    let mut req: Request = Request::default();
    let _: &mut Request = req.set_version(HttpVersion::Http1_1);
    let _: &mut Request = req.set_method(Method::Get);
    let _: &mut Request = req.set_path(path.to_owned());
    add_req_header(&mut req, "host", "example.com");
    let _: &mut Context = ctx.set_request(req);
    ctx
}

fn peer_v4(a: u8, b: u8, c: u8, d: u8) -> Option<SocketAddr> {
    Some(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
        44321,
    ))
}

fn peer_v6(ip: Ipv6Addr) -> Option<SocketAddr> {
    Some(SocketAddr::new(IpAddr::V6(ip), 44321))
}

#[test]
fn test_presets_builders_and_config_validation() {
    let presets: [WsRateLimitPreset; 5] = [
        WsRateLimitPreset::StrictChat,
        WsRateLimitPreset::RealtimeTrading,
        WsRateLimitPreset::PublicFanout,
        WsRateLimitPreset::MultiTenantWs,
        WsRateLimitPreset::MonitorAudit,
    ];
    for preset in presets {
        let cfg: WsRateLimitConfig = WsRateLimitConfig::from_preset(preset);
        let engine: WsRateLimitEngine = WsRateLimitEngine::compile(&cfg).unwrap();
        let dbg_str: String = format!("{engine:?}");
        assert!(dbg_str.contains("WsRateLimitEngine"));
    }
    let default_cfg: WsRateLimitConfig = WsRateLimitConfig::default();
    assert_eq!(default_cfg, WsRateLimitConfig::strict_chat());
    let mut bad_limit: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_limit.set_max_connections_per_key(0);
    assert_eq!(
        WsRateLimitEngine::compile(&bad_limit).unwrap_err(),
        WsRateLimitError::InvalidLimit
    );
    let mut bad_hs: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_hs.set_handshakes_per_sec(0);
    assert_eq!(
        WsRateLimitEngine::compile(&bad_hs).unwrap_err(),
        WsRateLimitError::InvalidLimit
    );
    let mut bad_hb: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_hb.set_handshake_burst(0);
    assert_eq!(
        WsRateLimitEngine::compile(&bad_hb).unwrap_err(),
        WsRateLimitError::InvalidLimit
    );
    let mut bad_mr: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_mr.set_messages_per_sec(0);
    assert_eq!(
        WsRateLimitEngine::compile(&bad_mr).unwrap_err(),
        WsRateLimitError::InvalidLimit
    );
    let mut bad_mb: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_mb.set_message_burst(0);
    assert_eq!(
        WsRateLimitEngine::compile(&bad_mb).unwrap_err(),
        WsRateLimitError::InvalidLimit
    );
    let mut bad_br: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_br.set_bytes_per_sec(0);
    assert_eq!(
        WsRateLimitEngine::compile(&bad_br).unwrap_err(),
        WsRateLimitError::InvalidLimit
    );
    let mut bad_bb: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_bb.set_byte_burst(0);
    assert_eq!(
        WsRateLimitEngine::compile(&bad_bb).unwrap_err(),
        WsRateLimitError::InvalidLimit
    );
    let mut bad_mf: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_mf.set_max_frame_bytes(0);
    assert_eq!(
        WsRateLimitEngine::compile(&bad_mf).unwrap_err(),
        WsRateLimitError::InvalidLimit
    );
    let mut bad_win_lo: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_win_lo.set_min_deflate_window_bits(7);
    assert_eq!(
        WsRateLimitEngine::compile(&bad_win_lo).unwrap_err(),
        WsRateLimitError::InvalidWindowBits
    );
    let mut bad_win_hi: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_win_hi.set_min_deflate_window_bits(16);
    assert_eq!(
        WsRateLimitEngine::compile(&bad_win_hi).unwrap_err(),
        WsRateLimitError::InvalidWindowBits
    );
    let mut bad_hdr: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_hdr.set_tenant_header("bad header".to_owned());
    assert!(matches!(
        WsRateLimitEngine::compile(&bad_hdr),
        Err(WsRateLimitError::InvalidHeaderName(_))
    ));
    let mut empty_hdr: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = empty_hdr.set_tenant_header("".to_owned());
    assert!(matches!(
        WsRateLimitEngine::compile(&empty_hdr),
        Err(WsRateLimitError::InvalidHeaderName(_))
    ));
    let mut bad_ct: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_ct.set_reject_content_type("text/plain\r\n".to_owned());
    assert!(matches!(
        WsRateLimitEngine::compile(&bad_ct),
        Err(WsRateLimitError::InvalidHeaderValue(_))
    ));
    let mut empty_ct: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = empty_ct.set_reject_content_type("   ".to_owned());
    assert!(matches!(
        WsRateLimitEngine::compile(&empty_ct),
        Err(WsRateLimitError::InvalidHeaderValue(_))
    ));
    let mut bad_cidr: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_cidr.add_trusted_proxy_cidr("not-an-ip/24");
    assert!(matches!(
        WsRateLimitEngine::compile(&bad_cidr),
        Err(WsRateLimitError::InvalidTrustedProxyCidr(_))
    ));
    let mut bad_cidr_v4: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_cidr_v4.add_trusted_proxy_cidr("10.0.0.1/33");
    assert!(matches!(
        WsRateLimitEngine::compile(&bad_cidr_v4),
        Err(WsRateLimitError::InvalidTrustedProxyCidr(_))
    ));
    let mut bad_cidr_v4_nan: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_cidr_v4_nan.add_trusted_proxy_cidr("10.0.0.1/abc");
    assert!(matches!(
        WsRateLimitEngine::compile(&bad_cidr_v4_nan),
        Err(WsRateLimitError::InvalidTrustedProxyCidr(_))
    ));
    let mut bad_cidr_v6: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_cidr_v6.add_trusted_proxy_cidr("fc00::/129");
    assert!(matches!(
        WsRateLimitEngine::compile(&bad_cidr_v6),
        Err(WsRateLimitError::InvalidTrustedProxyCidr(_))
    ));
    let mut bad_cidr_v6_nan: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_cidr_v6_nan.add_trusted_proxy_cidr("fc00::/xyz");
    assert!(matches!(
        WsRateLimitEngine::compile(&bad_cidr_v6_nan),
        Err(WsRateLimitError::InvalidTrustedProxyCidr(_))
    ));
    let mut bad_origin: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_origin.add_allowed_origin("");
    assert!(matches!(
        WsRateLimitEngine::compile(&bad_origin),
        Err(WsRateLimitError::InvalidOrigin(_))
    ));
    let mut bad_origin_ctl: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_origin_ctl.add_allowed_origin("https://bad origin.com");
    assert!(matches!(
        WsRateLimitEngine::compile(&bad_origin_ctl),
        Err(WsRateLimitError::InvalidOrigin(_))
    ));
    let mut bad_origin_wc: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_origin_wc.add_allowed_origin("*.");
    assert!(matches!(
        WsRateLimitEngine::compile(&bad_origin_wc),
        Err(WsRateLimitError::InvalidOrigin(_))
    ));
    let mut bad_path: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_path.add_excluded_path("no-slash");
    assert!(matches!(
        WsRateLimitEngine::compile(&bad_path),
        Err(WsRateLimitError::InvalidPathRule(_))
    ));
    let mut bad_path_ctl: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_path_ctl.add_excluded_path("/bad path");
    assert!(matches!(
        WsRateLimitEngine::compile(&bad_path_ctl),
        Err(WsRateLimitError::InvalidPathRule(_))
    ));
    let mut bad_pref: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_pref.add_excluded_prefix("missing");
    assert!(matches!(
        WsRateLimitEngine::compile(&bad_pref),
        Err(WsRateLimitError::InvalidPathRule(_))
    ));
    let mut bad_rule: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_rule.add_path_rule(WsPathRule::new("/ws", 0, 10, 10));
    assert_eq!(
        WsRateLimitEngine::compile(&bad_rule).unwrap_err(),
        WsRateLimitError::InvalidLimit
    );
    let mut bad_rule_path: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = bad_rule_path.add_path_rule(
        WsPathRule::new("bad", 4, 10, 10)
            .with_message_rate(10, 20)
            .with_bandwidth_rate(1024, 2048)
            .with_max_frame_bytes(512),
    );
    assert!(matches!(
        WsRateLimitEngine::compile(&bad_rule_path),
        Err(WsRateLimitError::InvalidPathRule(_))
    ));
    let all_errs: [WsRateLimitError; 8] = [
        WsRateLimitError::InvalidPathRule("/x".to_owned()),
        WsRateLimitError::InvalidHeaderName("h".to_owned()),
        WsRateLimitError::InvalidHeaderValue("v".to_owned()),
        WsRateLimitError::InvalidTrustedProxyCidr("c".to_owned()),
        WsRateLimitError::InvalidOrigin("o".to_owned()),
        WsRateLimitError::InvalidLimit,
        WsRateLimitError::InvalidWindowBits,
        WsRateLimitError::AlreadyInitialized,
    ];
    for err in all_errs {
        assert!(!err.to_string().is_empty());
    }
    let decisions: [WsRateLimitDecision; 11] = [
        WsRateLimitDecision::NotWebSocket,
        WsRateLimitDecision::AllowDisabled,
        WsRateLimitDecision::AllowExcluded,
        WsRateLimitDecision::AllowAdmitted,
        WsRateLimitDecision::MonitorObserved,
        WsRateLimitDecision::RejectBadUpgrade,
        WsRateLimitDecision::RejectCompressionBomb,
        WsRateLimitDecision::RejectOriginForbidden,
        WsRateLimitDecision::RejectHandshakeRateExceeded,
        WsRateLimitDecision::RejectConnectionLimitExceeded,
        WsRateLimitDecision::RejectGlobalConnectionLimitExceeded,
    ];
    for dec in decisions {
        assert!(!dec.action_label(false).is_empty());
        assert!(!dec.action_label(true).is_empty());
    }
}

#[test]
fn test_simd_swar_helpers_and_ip_formatting() {
    assert!(is_printable_ascii_simd(b"short"));
    assert!(!is_printable_ascii_simd(b"bad\x01short"));
    assert!(!is_printable_ascii_simd(b"bad\x7fshort"));
    assert!(is_printable_ascii_simd(
        b"0123456789abcdef0123456789abcdef_printable"
    ));
    assert!(!is_printable_ascii_simd(
        b"0123456789abcdef\x010123456789abcdef_loop_bad"
    ));
    assert!(!is_printable_ascii_simd(
        b"0123456789abcdef0123456789abcdef\x7f"
    ));
    assert!(eq_ignore_ascii_case_lower(b"WebSocket", b"websocket"));
    assert!(eq_ignore_ascii_case_lower(b"websocket", b"websocket"));
    assert!(!eq_ignore_ascii_case_lower(b"websockex", b"websocket"));
    assert!(!eq_ignore_ascii_case_lower(b"short", b"longer"));
    assert!(eq_ignore_ascii_case_lower(b"abc", b"abc"));
    assert!(!eq_ignore_ascii_case_lower(b"abx", b"abc"));
    assert!(eq_ignore_ascii_case_lower(
        b"PERMESSAGE-DEFLATE-EXT-0123456789ABCDEF",
        b"permessage-deflate-ext-0123456789abcdef"
    ));
    assert!(eq_ignore_ascii_case_lower(
        b"permessage-deflate-ext-0123456789abcdef",
        b"permessage-deflate-ext-0123456789abcdef"
    ));
    assert!(!eq_ignore_ascii_case_lower(
        b"PERMESSAGE-DEFLAXE-EXT-0123456789ABCDEF",
        b"permessage-deflate-ext-0123456789abcdef"
    ));
    assert!(!eq_ignore_ascii_case_lower(
        b"0123456789abcdef0123456789abcdeX",
        b"0123456789abcdef0123456789abcdef"
    ));
    assert!(!eq_ignore_ascii_case_lower(
        b"permessage-deflate-ext-0123456789abcde!",
        b"permessage-deflate-ext-0123456789abcdef"
    ));
    assert!(is_valid_ws_key("dGhlIHNhbXBsZSBub25jZQ=="));
    assert!(!is_valid_ws_key("short"));
    assert!(!is_valid_ws_key("dGhlIHNhbXBsZSBub25jZQ=x"));
    assert!(!is_valid_ws_key("dGhlIHNhbXBsZSBub25!ZQ=="));
    assert!(is_safe_ws_extensions(
        "permessage-deflate; server_max_window_bits=\"12\"; client_max_window_bits=10; client_no_context_takeover",
        false,
        256,
        4,
        9
    ));
    assert!(is_safe_ws_extensions("x-custom, , ", false, 256, 4, 9));
    assert!(!is_safe_ws_extensions(
        "permessage-deflate",
        true,
        256,
        4,
        9
    ));
    assert!(!is_safe_ws_extensions(
        "permessage-deflate, permessage-deflate",
        false,
        256,
        4,
        9
    ));
    assert!(!is_safe_ws_extensions(
        "permessage-deflate; server_max_window_bits=8",
        false,
        256,
        4,
        9
    ));
    assert!(!is_safe_ws_extensions(
        "permessage-deflate; client_max_window_bits=16",
        false,
        256,
        4,
        9
    ));
    assert!(!is_safe_ws_extensions(
        "permessage-deflate; server_max_window_bits=bad",
        false,
        256,
        4,
        9
    ));
    assert!(!is_safe_ws_extensions("permessage-deflate", false, 5, 4, 9));
    assert!(!is_safe_ws_extensions("a, b, c", false, 256, 2, 9));
    assert!(!is_safe_ws_extensions("bad\x01ext", false, 256, 4, 9));
    let mut kbuf: KeyStackBuf = [const { MaybeUninit::uninit() }; KEY_STACK_CAP];
    assert_eq!(
        format_ip_stack(IpAddr::V4(Ipv4Addr::new(5, 42, 192, 255)), &mut kbuf),
        "5.42.192.255"
    );
    assert_eq!(
        format_ip_stack(IpAddr::V6(Ipv6Addr::LOCALHOST), &mut kbuf),
        "::1"
    );
    assert_eq!(parse_ascii_u64(b""), None);
    assert_eq!(parse_ascii_u64(b"12a"), None);
    assert_eq!(parse_ascii_u64(b"999999999999999999999999999999"), None);
    assert_eq!(parse_ascii_u64(b"42"), Some(42));
    assert_eq!(compute_cost_ns(0, 10), 0);
    assert!(compute_cost_ns(U64_MAX_DIV_NANOS + 100, 10) > 0);
    assert!(remaining_units_from_ns(u64::MAX, 1_000_000_000) > 0);
    assert_eq!(normalize_request_path(""), "/");
    assert_eq!(normalize_request_path("///"), "/");
    assert_eq!(normalize_request_path("/ws/chat/?room=1"), "/ws/chat");
    assert_eq!(normalize_request_path("/ws/chat"), "/ws/chat");
    assert_eq!(normalize_config_path("///").unwrap(), "/");
    assert!(matches_segment_prefix("/any", "/"));
    assert!(!matches_segment_prefix("/ws", "/ws/chat"));
    assert!(!matches_segment_prefix("/ws_extra", "/ws"));
    assert!(matches_segment_prefix("/ws/chat", "/ws"));
    assert_eq!(
        extract_origin_host("https://sub.example.com:8443/path"),
        "sub.example.com"
    );
    assert_eq!(extract_origin_host("http://[::1]:8080/x"), "::1");
    assert_eq!(extract_origin_host("http://[::1"), "[::1");
    assert_eq!(
        extract_origin_host("plain.example.com"),
        "plain.example.com"
    );
    assert_eq!(first_subprotocol_token(None), "unknown");
    assert_eq!(first_subprotocol_token(Some("   , chat")), "unknown");
    assert_eq!(
        first_subprotocol_token(Some("graphql-ws, chat")),
        "graphql-ws"
    );
    assert_eq!(
        parse_proxy_ip_token("\"[::1]:443\""),
        Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
    );
    assert_eq!(
        parse_proxy_ip_token("203.0.113.5:12345"),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
    );
    assert_eq!(parse_proxy_ip_token("not-an-ip"), None);
}

#[test]
fn test_dir16_trusted_proxy_key_sources_and_origin_rules() {
    let mut cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = cfg.add_trusted_proxy_cidr("10.0.0.0/8");
    let _: &mut WsRateLimitConfig = cfg.add_trusted_proxy_cidr("127.0.0.1");
    let _: &mut WsRateLimitConfig = cfg.add_trusted_proxy_cidr("0.0.0.0/0");
    let _: &mut WsRateLimitConfig = cfg.add_trusted_proxy_cidr("fc00::/7");
    let _: &mut WsRateLimitConfig = cfg.add_trusted_proxy_cidr("::1");
    let _: &mut WsRateLimitConfig = cfg.add_trusted_proxy_cidr("::/0");
    let _: WsRateLimitEngine = WsRateLimitEngine::compile(&cfg).unwrap();

    let mut strict_proxy: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = strict_proxy.add_trusted_proxy_cidr("10.0.0.0/8");
    let _: &mut WsRateLimitConfig = strict_proxy.add_trusted_proxy_cidr("fc00::/7");
    let _: &mut WsRateLimitConfig = strict_proxy.add_allowed_origin("https://app.example.com");
    let _: &mut WsRateLimitConfig = strict_proxy.add_allowed_origin("*.trusted.io");
    let engine: WsRateLimitEngine = WsRateLimitEngine::compile(&strict_proxy).unwrap();

    let mut ctx_xff: Context = make_ws_ctx(
        "/ws/chat",
        &[
            (ORIGIN, "https://app.example.com"),
            ("x-forwarded-for", "198.51.100.7, bad-hop, 10.1.2.3"),
        ],
    );
    let s_xff: WsRateLimitSummary =
        engine.evaluate_handshake_at(&mut ctx_xff, peer_v4(10, 0, 0, 5), 1_000);
    assert_eq!(s_xff.get_decision(), WsRateLimitDecision::AllowAdmitted);
    assert_eq!(s_xff.get_client_key(), "198.51.100.7");

    let mut ctx_xff_all_trusted: Context = make_ws_ctx(
        "/ws/chat",
        &[
            (ORIGIN, "https://sub.trusted.io:443"),
            ("x-forwarded-for", "10.9.9.9, 10.1.2.3"),
        ],
    );
    let s_all: WsRateLimitSummary =
        engine.evaluate_handshake_at(&mut ctx_xff_all_trusted, peer_v4(10, 0, 0, 5), 2_000);
    assert_eq!(s_all.get_client_key(), "10.9.9.9");

    let mut ctx_fwd: Context = make_ws_ctx(
        "/ws/chat",
        &[
            (ORIGIN, "https://app.example.com"),
            (
                "forwarded",
                "for=\"[2001:db8::9]:8443\";proto=https, for=10.0.0.9",
            ),
        ],
    );
    let s_fwd: WsRateLimitSummary = engine.evaluate_handshake_at(
        &mut ctx_fwd,
        peer_v6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
        3_000,
    );
    assert_eq!(s_fwd.get_client_key(), "2001:db8::9");

    let mut ctx_fwd_trusted: Context = make_ws_ctx(
        "/ws/chat",
        &[
            (ORIGIN, "https://app.example.com"),
            ("forwarded", "for=10.5.5.5"),
        ],
    );
    let s_fwd_t: WsRateLimitSummary =
        engine.evaluate_handshake_at(&mut ctx_fwd_trusted, peer_v4(10, 0, 0, 5), 4_000);
    assert_eq!(s_fwd_t.get_client_key(), "10.5.5.5");

    let mut ctx_real: Context = make_ws_ctx(
        "/ws/chat",
        &[
            (ORIGIN, "https://app.example.com"),
            ("x-real-ip", "203.0.113.88"),
        ],
    );
    let s_real: WsRateLimitSummary =
        engine.evaluate_handshake_at(&mut ctx_real, peer_v4(10, 0, 0, 5), 5_000);
    assert_eq!(s_real.get_client_key(), "203.0.113.88");

    let mut ctx_fallback: Context = make_ws_ctx("/ws/chat", &[(ORIGIN, "https://app.example.com")]);
    let s_fb: WsRateLimitSummary =
        engine.evaluate_handshake_at(&mut ctx_fallback, peer_v4(10, 0, 0, 5), 6_000);
    assert_eq!(s_fb.get_client_key(), "10.0.0.5");

    let mut ctx_spoof: Context = make_ws_ctx(
        "/ws/chat",
        &[
            (ORIGIN, "https://app.example.com"),
            ("x-forwarded-for", "1.2.3.4"),
        ],
    );
    let s_spoof: WsRateLimitSummary =
        engine.evaluate_handshake_at(&mut ctx_spoof, peer_v4(198, 51, 100, 99), 7_000);
    assert_eq!(s_spoof.get_client_key(), "198.51.100.99");

    let mut ctx_no_peer: Context = make_ws_ctx("/ws/chat", &[(ORIGIN, "https://app.example.com")]);
    let s_np: WsRateLimitSummary = engine.evaluate_handshake_at(&mut ctx_no_peer, None, 8_000);
    assert_eq!(s_np.get_client_key(), "unknown");

    let mut ctx_bad_origin: Context = make_ws_ctx("/ws/chat", &[(ORIGIN, "https://evil.org")]);
    let s_bo: WsRateLimitSummary =
        engine.evaluate_handshake_at(&mut ctx_bad_origin, peer_v4(198, 51, 100, 1), 9_000);
    assert_eq!(
        s_bo.get_decision(),
        WsRateLimitDecision::RejectOriginForbidden
    );
    assert!(s_bo.get_blocked());

    let mut ctx_missing_origin: Context = make_ws_ctx("/ws/chat", &[]);
    let s_mo: WsRateLimitSummary =
        engine.evaluate_handshake_at(&mut ctx_missing_origin, peer_v4(198, 51, 100, 2), 10_000);
    assert_eq!(
        s_mo.get_decision(),
        WsRateLimitDecision::RejectOriginForbidden
    );

    let mut ctx_empty_origin: Context = make_ws_ctx("/ws/chat", &[(ORIGIN, "   ")]);
    let s_eo: WsRateLimitSummary =
        engine.evaluate_handshake_at(&mut ctx_empty_origin, peer_v4(198, 51, 100, 3), 11_000);
    assert_eq!(
        s_eo.get_decision(),
        WsRateLimitDecision::RejectOriginForbidden
    );

    let mut opt_origin: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = opt_origin.add_allowed_origin("https://app.example.com");
    let _: &mut WsRateLimitConfig = opt_origin.set_require_origin_header(false);
    let opt_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&opt_origin).unwrap();
    let mut ctx_no_orig_ok: Context = make_ws_ctx("/ws/chat", &[]);
    assert_eq!(
        opt_eng
            .evaluate_handshake(&mut ctx_no_orig_ok, peer_v4(198, 51, 100, 4))
            .get_decision(),
        WsRateLimitDecision::AllowAdmitted
    );

    let mut tenant_cfg: WsRateLimitConfig = WsRateLimitConfig::multi_tenant_ws();
    let _: &mut WsRateLimitConfig = tenant_cfg.set_key_source(WsKeySource::TenantHeader);
    let tenant_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&tenant_cfg).unwrap();
    let mut ctx_t1: Context = make_ws_ctx("/ws", &[("x-tenant-id", "acme")]);
    assert_eq!(
        tenant_eng
            .evaluate_handshake_at(&mut ctx_t1, None, 1_000)
            .get_client_key(),
        "acme"
    );
    let mut ctx_t_empty: Context = make_ws_ctx("/ws", &[("x-tenant-id", "   ")]);
    assert_eq!(
        tenant_eng
            .evaluate_handshake_at(&mut ctx_t_empty, None, 2_000)
            .get_client_key(),
        "unknown"
    );
    let mut ctx_t_none: Context = make_ws_ctx("/ws", &[]);
    assert_eq!(
        tenant_eng
            .evaluate_handshake_at(&mut ctx_t_none, None, 3_000)
            .get_client_key(),
        "unknown"
    );

    let mut proto_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = proto_cfg.set_key_source(WsKeySource::Subprotocol);
    let proto_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&proto_cfg).unwrap();
    let mut ctx_p: Context = make_ws_ctx("/ws", &[(SEC_WEBSOCKET_PROTOCOL, "v2.chat, v1")]);
    assert_eq!(
        proto_eng
            .evaluate_handshake_at(&mut ctx_p, None, 1_000)
            .get_client_key(),
        "v2.chat"
    );

    let mut ip_proto_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = ip_proto_cfg.set_key_source(WsKeySource::IpAndSubprotocol);
    let ip_proto_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&ip_proto_cfg).unwrap();
    let mut ctx_ip_p: Context = make_ws_ctx("/ws", &[(SEC_WEBSOCKET_PROTOCOL, "orders")]);
    assert_eq!(
        ip_proto_eng
            .evaluate_handshake_at(&mut ctx_ip_p, peer_v4(192, 0, 2, 10), 1_000)
            .get_client_key(),
        "192.0.2.10:orders"
    );
    let mut ctx_ip_p_none: Context = make_ws_ctx("/ws", &[]);
    assert_eq!(
        ip_proto_eng
            .evaluate_handshake_at(&mut ctx_ip_p_none, None, 2_000)
            .get_client_key(),
        "unknown:unknown"
    );

    let mut global_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = global_cfg.set_key_source(WsKeySource::Global);
    let global_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&global_cfg).unwrap();
    let mut ctx_g: Context = make_ws_ctx("/ws", &[]);
    assert_eq!(
        global_eng
            .evaluate_handshake_at(&mut ctx_g, peer_v4(192, 0, 2, 11), 1_000)
            .get_client_key(),
        "global"
    );
}

#[test]
fn test_quotas_raii_guards_frames_exclusions_and_monitor_mode() {
    let mut cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = cfg.set_max_connections_per_key(2);
    let _: &mut WsRateLimitConfig = cfg.set_max_total_connections(3);
    let _: &mut WsRateLimitConfig = cfg.set_handshakes_per_sec(1);
    let _: &mut WsRateLimitConfig = cfg.set_handshake_burst(2);
    let _: &mut WsRateLimitConfig = cfg.set_messages_per_sec(1);
    let _: &mut WsRateLimitConfig = cfg.set_message_burst(2);
    let _: &mut WsRateLimitConfig = cfg.set_bytes_per_sec(100);
    let _: &mut WsRateLimitConfig = cfg.set_byte_burst(200);
    let _: &mut WsRateLimitConfig = cfg.set_max_frame_bytes(150);
    let _: &mut WsRateLimitConfig = cfg.add_excluded_path("/ws/health");
    let _: &mut WsRateLimitConfig = cfg.add_excluded_prefix("/ws/internal");
    let _: &mut WsRateLimitConfig = cfg.add_path_rule(
        WsPathRule::new("/ws/vip", 1, 10, 10)
            .with_message_rate(100, 200)
            .with_bandwidth_rate(10_000, 20_000)
            .with_max_frame_bytes(4_096),
    );
    let _: &mut WsRateLimitConfig = cfg.add_path_rule(WsPathRule::new("/", 2, 1, 2));
    let engine: WsRateLimitEngine = WsRateLimitEngine::compile(&cfg).unwrap();

    let mut plain_ctx: Context = make_plain_ctx("/api/v1");
    assert_eq!(
        engine
            .evaluate_handshake_at(&mut plain_ctx, peer_v4(198, 51, 100, 1), 1_000)
            .get_decision(),
        WsRateLimitDecision::NotWebSocket
    );
    engine.apply_response(&mut plain_ctx);
    assert!(plain_ctx.get_response().get_headers().is_empty());

    let mut non_ws_upgrade: Context = make_plain_ctx("/ws/chat");
    add_req_header(non_ws_upgrade.get_mut_request(), UPGRADE, "h2c");
    assert_eq!(
        engine
            .evaluate_handshake_at(&mut non_ws_upgrade, peer_v4(198, 51, 100, 1), 1_000)
            .get_decision(),
        WsRateLimitDecision::NotWebSocket
    );

    let mut excl_exact: Context = make_ws_ctx("/ws/health", &[]);
    assert_eq!(
        engine
            .evaluate_handshake_at(&mut excl_exact, peer_v4(198, 51, 100, 1), 1_000)
            .get_decision(),
        WsRateLimitDecision::AllowExcluded
    );
    let mut excl_pref: Context = make_ws_ctx("/ws/internal/live", &[]);
    assert_eq!(
        engine
            .evaluate_handshake_at(&mut excl_pref, peer_v4(198, 51, 100, 1), 1_000)
            .get_decision(),
        WsRateLimitDecision::AllowExcluded
    );

    let mut bad_no_conn: Context = make_plain_ctx("/ws/chat");
    add_req_header(bad_no_conn.get_mut_request(), UPGRADE, "websocket");
    assert_eq!(
        engine
            .evaluate_handshake_at(&mut bad_no_conn, peer_v4(198, 51, 100, 2), 1_000)
            .get_decision(),
        WsRateLimitDecision::RejectBadUpgrade
    );
    let mut bad_key: Context = make_plain_ctx("/ws/chat");
    add_req_header(bad_key.get_mut_request(), UPGRADE, "websocket");
    add_req_header(bad_key.get_mut_request(), CONNECTION, "Upgrade");
    add_req_header(bad_key.get_mut_request(), SEC_WEBSOCKET_KEY, "invalid");
    add_req_header(bad_key.get_mut_request(), SEC_WEBSOCKET_VERSION, "13");
    assert_eq!(
        engine
            .evaluate_handshake_at(&mut bad_key, peer_v4(198, 51, 100, 2), 1_000)
            .get_decision(),
        WsRateLimitDecision::RejectBadUpgrade
    );
    let mut bad_bomb: Context = make_ws_ctx(
        "/ws/chat",
        &[(
            SEC_WEBSOCKET_EXTENSIONS,
            "permessage-deflate, permessage-deflate",
        )],
    );
    assert_eq!(
        engine
            .evaluate_handshake_at(&mut bad_bomb, peer_v4(198, 51, 100, 2), 1_000)
            .get_decision(),
        WsRateLimitDecision::RejectCompressionBomb
    );

    let mut ctx1: Context = make_ws_ctx("/ws/vip/feed", &[]);
    let s1: WsRateLimitSummary =
        engine.evaluate_handshake_at(&mut ctx1, peer_v4(203, 0, 113, 1), 10_000_000_000);
    assert_eq!(s1.get_decision(), WsRateLimitDecision::AllowAdmitted);
    assert_eq!(s1.get_rule_index(), 1);
    assert_eq!(s1.get_active_connections(), 1);
    let g1: WsConnectionGuard = WsRateLimitPlugin::connection_guard(&ctx1).unwrap();
    assert!(!g1.is_released());
    assert_eq!(g1.key_hash(), s1.get_key_hash());
    assert_eq!(g1.rule_index(), 1);
    assert!(format!("{g1:?}").contains("WsConnectionGuardInner"));
    assert!(matches!(
        g1.check_frame(2048),
        WsFrameDecision::Allow { .. }
    ));
    assert!(matches!(
        WsRateLimitPlugin::check_frame(&ctx1, 100),
        Some(WsFrameDecision::Allow { .. })
    ));

    let mut ctx2: Context = make_ws_ctx("/ws/vip/feed", &[]);
    let s2: WsRateLimitSummary =
        engine.evaluate_handshake_at(&mut ctx2, peer_v4(203, 0, 113, 1), 10_000_000_000);
    assert_eq!(
        s2.get_decision(),
        WsRateLimitDecision::RejectConnectionLimitExceeded
    );

    let mut ctx_g2: Context = make_ws_ctx("/ws/vip/feed", &[]);
    assert_eq!(
        engine
            .evaluate_handshake_at(&mut ctx_g2, peer_v4(203, 0, 113, 2), 10_000_000_000)
            .get_decision(),
        WsRateLimitDecision::AllowAdmitted
    );
    let g2: WsConnectionGuard = WsRateLimitPlugin::take_connection_guard(&mut ctx_g2).unwrap();
    let mut ctx_g3: Context = make_ws_ctx("/ws/vip/feed", &[]);
    assert_eq!(
        engine
            .evaluate_handshake_at(&mut ctx_g3, peer_v4(203, 0, 113, 3), 10_000_000_000)
            .get_decision(),
        WsRateLimitDecision::AllowAdmitted
    );
    let g3: WsConnectionGuard = WsRateLimitPlugin::take_connection_guard(&mut ctx_g3).unwrap();
    let mut ctx_g4: Context = make_ws_ctx("/ws/vip/feed", &[]);
    assert_eq!(
        engine
            .evaluate_handshake_at(&mut ctx_g4, peer_v4(203, 0, 113, 4), 10_000_000_000)
            .get_decision(),
        WsRateLimitDecision::RejectGlobalConnectionLimitExceeded
    );
    g1.release();
    g1.release();
    assert!(g1.is_released());
    drop(g2);
    drop(g3);
    drop(ctx1);
    assert_eq!(engine.stats().get_active_total_connections(), 0);
    assert_eq!(engine.stats().get_connections_released(), 3);

    let mut cfg_plain: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = cfg_plain.set_max_connections_per_key(5);
    let _: &mut WsRateLimitConfig = cfg_plain.set_max_total_connections(0);
    let _: &mut WsRateLimitConfig = cfg_plain.set_handshakes_per_sec(1);
    let _: &mut WsRateLimitConfig = cfg_plain.set_handshake_burst(2);
    let _: &mut WsRateLimitConfig = cfg_plain.set_messages_per_sec(1);
    let _: &mut WsRateLimitConfig = cfg_plain.set_message_burst(2);
    let _: &mut WsRateLimitConfig = cfg_plain.set_bytes_per_sec(100);
    let _: &mut WsRateLimitConfig = cfg_plain.set_byte_burst(200);
    let _: &mut WsRateLimitConfig = cfg_plain.set_max_frame_bytes(150);
    let eng_plain: WsRateLimitEngine = WsRateLimitEngine::compile(&cfg_plain).unwrap();
    let mut r1: Context = make_ws_ctx("/ws/default", &[]);
    let sr1: WsRateLimitSummary =
        eng_plain.evaluate_handshake_at(&mut r1, peer_v4(198, 51, 100, 10), 20_000_000_000);
    assert_eq!(sr1.get_decision(), WsRateLimitDecision::AllowAdmitted);
    let _g_r1: WsConnectionGuard = WsRateLimitPlugin::take_connection_guard(&mut r1).unwrap();
    let sr2: WsRateLimitSummary =
        eng_plain.evaluate_handshake_at(&mut r1, peer_v4(198, 51, 100, 10), 20_000_000_000);
    assert_eq!(sr2.get_decision(), WsRateLimitDecision::AllowAdmitted);
    let sr3: WsRateLimitSummary =
        eng_plain.evaluate_handshake_at(&mut r1, peer_v4(198, 51, 100, 10), 20_000_000_000);
    assert_eq!(
        sr3.get_decision(),
        WsRateLimitDecision::RejectHandshakeRateExceeded
    );
    let kh: u64 = sr1.get_key_hash();
    assert!(matches!(
        eng_plain.check_frame_at(kh, 0, 200, 20_000_000_000),
        WsFrameDecision::RejectPayloadTooLarge { .. }
    ));
    assert!(matches!(
        eng_plain.check_frame_at(kh, 0, 120, 20_000_000_000),
        WsFrameDecision::Allow { .. }
    ));
    assert!(matches!(
        eng_plain.check_frame_at(kh, 0, 120, 20_000_000_000),
        WsFrameDecision::RejectBandwidthExceeded { .. }
    ));
    assert!(matches!(
        eng_plain.check_frame_at(kh, 0, 0, 20_000_000_000),
        WsFrameDecision::RejectMessageRateExceeded { .. }
    ));
    assert!(matches!(
        eng_plain.check_frame_at(kh, 0, 0, 25_000_000_000),
        WsFrameDecision::Allow { .. }
    ));
    assert!(matches!(
        eng_plain.check_frame(kh, 0, 10),
        WsFrameDecision::Allow { .. }
            | WsFrameDecision::RejectMessageRateExceeded { .. }
            | WsFrameDecision::RejectBandwidthExceeded { .. }
    ));
    eng_plain.reset_buckets();
    assert_eq!(eng_plain.stats().get_active_total_connections(), 0);

    let mut mon_cfg: WsRateLimitConfig = WsRateLimitConfig::monitor_audit();
    let _: &mut WsRateLimitConfig = mon_cfg.set_max_connections_per_key(1);
    let _: &mut WsRateLimitConfig = mon_cfg.set_max_total_connections(1);
    let _: &mut WsRateLimitConfig = mon_cfg.set_handshakes_per_sec(1);
    let _: &mut WsRateLimitConfig = mon_cfg.set_handshake_burst(1);
    let _: &mut WsRateLimitConfig = mon_cfg.set_messages_per_sec(1);
    let _: &mut WsRateLimitConfig = mon_cfg.set_message_burst(1);
    let _: &mut WsRateLimitConfig = mon_cfg.set_bytes_per_sec(10);
    let _: &mut WsRateLimitConfig = mon_cfg.set_byte_burst(10);
    let _: &mut WsRateLimitConfig = mon_cfg.set_max_frame_bytes(50);
    let _: &mut WsRateLimitConfig = mon_cfg.add_allowed_origin("https://allowed.example");
    let mon_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&mon_cfg).unwrap();
    let mut m_bad: Context = make_plain_ctx("/ws");
    add_req_header(m_bad.get_mut_request(), UPGRADE, "websocket");
    assert_eq!(
        mon_eng
            .evaluate_handshake_at(&mut m_bad, peer_v4(192, 0, 2, 1), 30_000_000_000)
            .get_decision(),
        WsRateLimitDecision::RejectBadUpgrade
    );
    let mut m_bomb: Context = make_ws_ctx(
        "/ws",
        &[
            (ORIGIN, "https://allowed.example"),
            (
                SEC_WEBSOCKET_EXTENSIONS,
                "permessage-deflate, permessage-deflate",
            ),
        ],
    );
    assert_eq!(
        mon_eng
            .evaluate_handshake_at(&mut m_bomb, peer_v4(192, 0, 2, 1), 30_000_000_000)
            .get_decision(),
        WsRateLimitDecision::RejectCompressionBomb
    );
    let mut m_orig: Context = make_ws_ctx("/ws", &[(ORIGIN, "https://nope.example")]);
    assert_eq!(
        mon_eng
            .evaluate_handshake_at(&mut m_orig, peer_v4(192, 0, 2, 1), 30_000_000_000)
            .get_decision(),
        WsRateLimitDecision::RejectOriginForbidden
    );
    let mut m_ok: Context = make_ws_ctx("/ws", &[(ORIGIN, "https://allowed.example")]);
    let sm_ok: WsRateLimitSummary =
        mon_eng.evaluate_handshake_at(&mut m_ok, peer_v4(192, 0, 2, 1), 30_000_000_000);
    assert_eq!(sm_ok.get_decision(), WsRateLimitDecision::MonitorObserved);
    let m_kh: u64 = sm_ok.get_key_hash();
    let (_, _, m_slot): (usize, usize, &WsKeySlot) =
        resolve_ws_key_slot(&mon_eng.inner.shards, m_kh);
    m_slot
        .handshake_tat_ns
        .store(35_000_000_000, Ordering::Release);
    assert_eq!(
        mon_eng
            .evaluate_handshake_at(&mut m_ok, peer_v4(192, 0, 2, 1), 30_000_000_000)
            .get_decision(),
        WsRateLimitDecision::RejectHandshakeRateExceeded
    );
    m_slot
        .handshake_tat_ns
        .store(30_000_000_000, Ordering::Release);
    m_slot.active_conns.store(1, Ordering::Release);
    assert_eq!(
        mon_eng
            .evaluate_handshake_at(&mut m_ok, peer_v4(192, 0, 2, 1), 30_000_000_000)
            .get_decision(),
        WsRateLimitDecision::RejectConnectionLimitExceeded
    );
    mon_eng
        .inner
        .total_active_conns
        .count
        .store(1, Ordering::Release);
    assert_eq!(
        mon_eng
            .evaluate_handshake_at(&mut m_ok, peer_v4(192, 0, 2, 1), 30_000_000_000)
            .get_decision(),
        WsRateLimitDecision::RejectGlobalConnectionLimitExceeded
    );
    assert!(matches!(
        mon_eng.check_frame_at(m_kh, 0, 100, 30_000_000_000),
        WsFrameDecision::Allow { .. }
    ));
    m_slot
        .message_tat_ns
        .store(35_000_000_000, Ordering::Release);
    assert!(matches!(
        mon_eng.check_frame_at(m_kh, 0, 5, 30_000_000_000),
        WsFrameDecision::Allow { .. }
    ));
    m_slot
        .message_tat_ns
        .store(30_000_000_000, Ordering::Release);
    m_slot.byte_tat_ns.store(35_000_000_000, Ordering::Release);
    assert!(matches!(
        mon_eng.check_frame_at(m_kh, 0, 5, 30_000_000_000),
        WsFrameDecision::Allow { .. }
    ));

    let mut dis_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = dis_cfg.set_enabled(false);
    let dis_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&dis_cfg).unwrap();
    let mut ctx_dis: Context = make_ws_ctx("/ws", &[]);
    assert_eq!(
        dis_eng
            .evaluate_handshake_at(&mut ctx_dis, None, 1_000)
            .get_decision(),
        WsRateLimitDecision::AllowDisabled
    );
    assert!(matches!(
        dis_eng.check_frame_at(1, 0, 999_999, 1_000),
        WsFrameDecision::Allow { .. }
    ));

    let mut big_excl: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    for i in 0..12usize {
        let _: &mut WsRateLimitConfig = big_excl.add_excluded_path(format!("/excluded/{i}"));
    }
    let _: &mut WsRateLimitConfig = big_excl.add_excluded_prefix("/");
    let big_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&big_excl).unwrap();
    assert!(big_eng.inner.is_path_excluded("/excluded/5"));
    assert!(big_eng.inner.is_path_excluded("/anything"));
}

#[test]
fn test_small_and_large_maps_deterministic_hit_and_miss() {
    let mut cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = cfg.set_key_source(WsKeySource::TenantHeader);
    let _: &mut WsRateLimitConfig = cfg.add_trusted_proxy_cidr("10.0.0.0/8");
    let engine: WsRateLimitEngine = WsRateLimitEngine::compile(&cfg).unwrap();

    let mut small_ctx: Context = make_ws_ctx("/ws/chat", &[("x-tenant-id", "t1")]);
    small_ctx.set_attribute("unrelated_a", 1u8);
    assert!(WsRateLimitPlugin::summary(&small_ctx).is_none());
    assert!(WsRateLimitPlugin::connection_guard(&small_ctx).is_none());
    assert!(WsRateLimitPlugin::take_connection_guard(&mut small_ctx).is_none());
    assert!(take_pending_reject(&small_ctx).is_none());
    WsRateLimitPlugin::bypass_request(&mut small_ctx);
    WsRateLimitPlugin::bypass_request(&mut small_ctx);
    assert_eq!(
        engine
            .evaluate_handshake_at(&mut small_ctx, None, 1_000)
            .get_decision(),
        WsRateLimitDecision::AllowExcluded
    );
    engine.apply_response(&mut small_ctx);
    assert_eq!(
        engine
            .evaluate_handshake_at(&mut small_ctx, None, 2_000)
            .get_decision(),
        WsRateLimitDecision::AllowAdmitted
    );
    let shared_summary: Arc<WsRateLimitSummary> =
        Arc::new(WsRateLimitPlugin::summary(&small_ctx).unwrap());
    let _: &Arc<WsRateLimitSummary> = &shared_summary;
    let _: Option<ArcAnySendSync> = small_ctx
        .get_mut_attributes()
        .insert(WS_SUMMARY_MAP_KEY.to_owned(), Arc::new(42u8));
    assert_eq!(
        engine
            .evaluate_handshake_at(&mut small_ctx, None, 3_000)
            .get_decision(),
        WsRateLimitDecision::AllowAdmitted
    );
    let mut resp_small: Response = Response::default();
    set_response_header_fast(resp_small.get_mut_headers(), "x-unrelated", "1");
    set_response_header_fast(resp_small.get_mut_headers(), "x-ws-ratelimit-limit", "10");
    set_response_header_fast(resp_small.get_mut_headers(), "x-ws-ratelimit-limit", "20");
    resp_small
        .get_mut_headers()
        .get_mut("x-ws-ratelimit-limit")
        .unwrap()
        .clear();
    set_response_header_fast(resp_small.get_mut_headers(), "x-ws-ratelimit-limit", "30");

    let mut large_ctx: Context = make_ws_ctx("/ws/chat", &[("x-tenant-id", "t2")]);
    for i in 0..24usize {
        add_req_header(large_ctx.get_mut_request(), &format!("x-extra-{i}"), "v");
        large_ctx.set_attribute(format!("attr_{i}"), i);
        set_response_header_fast(
            large_ctx.get_mut_response().get_mut_headers(),
            &format!("x-resp-{i}"),
            "v",
        );
    }
    assert!(find_attr_ref(large_ctx.get_attributes(), "missing_key").is_none());
    assert!(find_attr_slot_mut(large_ctx.get_mut_attributes(), "missing_key").is_none());
    let _: ScannedWsHeaders<'_> =
        scan_ws_headers(large_ctx.get_request().get_headers(), "x-tenant-id", true);
    assert!(
        find_request_header_large(large_ctx.get_request().get_headers(), "x-missing").is_none()
    );
    add_req_header(large_ctx.get_mut_request(), "X-Mixed-Case", "mv");
    assert_eq!(
        find_request_header_large(large_ctx.get_request().get_headers(), "x-mixed-case"),
        Some("mv")
    );
    let mut large_plain: Context = make_plain_ctx("/plain");
    for i in 0..24usize {
        add_req_header(large_plain.get_mut_request(), &format!("x-p-{i}"), "v");
    }
    let scanned_no_up: ScannedWsHeaders<'_> =
        scan_ws_headers(large_plain.get_request().get_headers(), "", false);
    assert!(scanned_no_up.upgrade.is_none());
    assert_eq!(
        engine
            .evaluate_handshake_at(&mut large_ctx, None, 1_000)
            .get_decision(),
        WsRateLimitDecision::AllowAdmitted
    );
    engine.apply_response(&mut large_ctx);
    engine.apply_response(&mut large_ctx);
    let empty_attrs: HashMap<String, ArcAnySendSync> = HashMap::new();
    assert!(find_attr_ref(&empty_attrs, "any").is_none());
    let mut empty_attrs_mut: HashMap<String, ArcAnySendSync> = HashMap::new();
    assert!(find_attr_slot_mut(&mut empty_attrs_mut, "any").is_none());
    let empty_ctx: Context = Context::default();
    assert!(WsRateLimitPlugin::take_connection_guard(&mut empty_ctx.clone()).is_none());
}

#[tokio::test]
async fn test_wire_rejections_h1_head_h2_and_hooks() {
    let (mut uninit_s, _uninit_c): (Stream, TcpStream) = make_stream_pair().await;
    let mut uninit_ctx: Context = make_ws_ctx("/ws/uninit", &[]);
    assert_eq!(
        WsRateLimitRequestHook::try_handle_sync(&mut uninit_s, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_hook_u: WsRateLimitRequestHook =
        WsRateLimitRequestHook::new(&mut uninit_s, &mut uninit_ctx).await;
    assert_eq!(
        req_hook_u.handle(&mut uninit_s, &mut uninit_ctx).await,
        Status::Continue
    );
    let resp_hook_u: WsRateLimitResponseHook =
        WsRateLimitResponseHook::new(&mut uninit_s, &mut uninit_ctx).await;
    assert_eq!(
        resp_hook_u.handle(&mut uninit_s, &mut uninit_ctx).await,
        Status::Continue
    );
    assert!(WsRateLimitPlugin::engine().is_none());
    assert!(WsRateLimitPlugin::stats().is_none());

    let mut wire_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = wire_cfg.set_max_connections_per_key(1);
    let _: &mut WsRateLimitConfig = wire_cfg.set_handshakes_per_sec(1);
    let _: &mut WsRateLimitConfig = wire_cfg.set_handshake_burst(1);
    let _: &mut WsRateLimitConfig = wire_cfg.add_allowed_origin("https://ok.example");
    let _: &mut WsRateLimitConfig = wire_cfg.add_path_rule(WsPathRule::new("/ws/custom", 1, 2, 1));
    let wire_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&wire_cfg).unwrap();

    for &(kind, retry, lim, is_head, is_h2, expected_code) in &[
        (PENDING_REJECT_RATE, 1u64, 1u64, false, false, "429"),
        (PENDING_REJECT_RATE, 1u64, 1u64, true, false, "429"),
        (PENDING_REJECT_RATE, 5u64, 2u64, false, false, "429"),
        (PENDING_REJECT_RATE, 5u64, 2u64, true, false, "429"),
        (PENDING_REJECT_CONN, 1u64, 1u64, false, false, "503"),
        (PENDING_REJECT_CONN, 1u64, 1u64, true, false, "503"),
        (PENDING_REJECT_ORIGIN, 0u64, 1u64, false, false, "403"),
        (PENDING_REJECT_ORIGIN, 0u64, 1u64, true, false, "403"),
        (PENDING_REJECT_BAD_UPGRADE, 0u64, 1u64, false, false, "400"),
        (PENDING_REJECT_BAD_UPGRADE, 0u64, 1u64, true, false, "400"),
        (PENDING_REJECT_RATE, 2u64, 1u64, false, true, "429"),
        (PENDING_REJECT_CONN, 2u64, 1u64, false, true, "503"),
        (PENDING_REJECT_ORIGIN, 0u64, 1u64, false, true, "403"),
        (PENDING_REJECT_BAD_UPGRADE, 0u64, 1u64, false, true, "400"),
    ] {
        let (mut srv, mut cli): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx: Context = make_ws_ctx("/ws/test", &[]);
        if is_head {
            let _: &mut Request = ctx.get_mut_request().set_method(Method::Head);
        }
        if is_h2 {
            let _: &mut Request = ctx.get_mut_request().set_version(HttpVersion::Http2);
        }
        wire_eng
            .send_reject(&mut srv, &mut ctx, (kind, retry, lim))
            .await;
        drop(srv);
        if !is_h2 {
            let mut raw: Vec<u8> = Vec::new();
            let _: usize = cli.read_to_end(&mut raw).await.unwrap();
            let text: String = String::from_utf8_lossy(&raw).into_owned();
            assert!(text.contains(expected_code));
        } else {
            assert_eq!(
                ctx.get_response().get_status_code().to_string(),
                expected_code
            );
        }
    }

    let mut no_hdr_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = no_hdr_cfg.set_emit_headers(false);
    let _: &mut WsRateLimitConfig = no_hdr_cfg.set_emit_action_header(false);
    let no_hdr_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&no_hdr_cfg).unwrap();
    let (mut nh_srv, _nh_cli): (Stream, TcpStream) = make_stream_pair().await;
    let mut nh_ctx: Context = make_ws_ctx("/ws/nh", &[]);
    no_hdr_eng
        .send_reject(&mut nh_srv, &mut nh_ctx, (PENDING_REJECT_RATE, 3, 99))
        .await;

    let mut plugin_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = plugin_cfg.set_max_connections_per_key(1);
    let _: &mut WsRateLimitConfig = plugin_cfg.set_handshakes_per_sec(100);
    let _: &mut WsRateLimitConfig = plugin_cfg.set_handshake_burst(100);
    let _: &mut WsRateLimitConfig = plugin_cfg.add_allowed_origin("https://app.example");
    let _installed: WsRateLimitEngine = WsRateLimitPlugin::init(plugin_cfg.clone()).unwrap();
    assert_eq!(
        WsRateLimitPlugin::init(plugin_cfg).unwrap_err(),
        WsRateLimitError::AlreadyInitialized
    );
    assert!(WsRateLimitPlugin::engine().is_some());
    assert!(WsRateLimitPlugin::stats().is_some());

    let (mut s_ok, _c_ok): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_ok: Context = make_ws_ctx("/ws/live", &[(ORIGIN, "https://app.example")]);
    assert_eq!(
        WsRateLimitRequestHook::try_handle_sync(&mut s_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert_eq!(
        WsRateLimitResponseHook::try_handle_sync(&mut s_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert!(
        ctx_ok
            .get_response()
            .get_headers()
            .contains_key(RESP_HDR_LIMIT_LOWER)
    );
    let _held: WsConnectionGuard = WsRateLimitPlugin::take_connection_guard(&mut ctx_ok).unwrap();

    let (mut s_rej, mut c_rej): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_rej: Context = make_ws_ctx("/ws/live", &[(ORIGIN, "https://app.example")]);
    assert_eq!(
        WsRateLimitRequestHook::try_handle_sync(&mut s_rej, &mut ctx_rej),
        None
    );
    stash_pending_reject(&mut ctx_rej, PENDING_REJECT_CONN, 1, 100);
    let hook_rej: WsRateLimitRequestHook =
        WsRateLimitRequestHook::new(&mut s_rej, &mut ctx_rej).await;
    assert_eq!(
        hook_rej.handle(&mut s_rej, &mut ctx_rej).await,
        Status::Reject
    );
    drop(s_rej);
    let mut rej_bytes: Vec<u8> = Vec::new();
    let _: usize = c_rej.read_to_end(&mut rej_bytes).await.unwrap();
    assert!(String::from_utf8_lossy(&rej_bytes).contains("503"));

    let (mut s_direct, _c_direct): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_direct: Context = make_plain_ctx("/api/ok");
    let hook_dir: WsRateLimitRequestHook =
        WsRateLimitRequestHook::new(&mut s_direct, &mut ctx_direct).await;
    assert_eq!(
        hook_dir.handle(&mut s_direct, &mut ctx_direct).await,
        Status::Continue
    );
    let mut ctx_direct_bad: Context = make_ws_ctx("/ws/live", &[(ORIGIN, "https://evil.example")]);
    let hook_dir_bad: WsRateLimitRequestHook =
        WsRateLimitRequestHook::new(&mut s_direct, &mut ctx_direct_bad).await;
    assert_eq!(
        hook_dir_bad
            .handle(&mut s_direct, &mut ctx_direct_bad)
            .await,
        Status::Reject
    );
    let resp_hook: WsRateLimitResponseHook =
        WsRateLimitResponseHook::new(&mut s_direct, &mut ctx_ok).await;
    assert_eq!(
        resp_hook.handle(&mut s_direct, &mut ctx_ok).await,
        Status::Continue
    );

    let mut global_sync_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = global_sync_cfg.set_key_source(WsKeySource::Global);
    let global_sync_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&global_sync_cfg).unwrap();
    let mut g_ctx: Context = make_ws_ctx("/ws/g", &[]);
    assert_eq!(
        global_sync_eng.process_request_sync(&s_ok, &mut g_ctx),
        Some(Status::Continue)
    );
    let mut g_ctx_async: Context = make_ws_ctx("/ws/g", &[]);
    assert_eq!(
        global_sync_eng
            .process_request_async(&mut s_ok, &mut g_ctx_async)
            .await,
        Status::Continue
    );
}

#[tokio::test]
async fn test_ws_ratelimit_r88_full_branch_and_contention_coverage() {
    assert_eq!(trim_ows(b"\t abc \t"), b"abc");
    assert!(!eq_ignore_ascii_case_lower(
        b"@@@@@@@@@@@@@@@@a",
        b"````````````````a"
    ));
    assert!(!is_valid_ws_key("dGhlIHNhbXBsZSBub25jZQ=X"));
    assert!(!is_valid_ws_key("dGhlIHNhbXBsZSBub25jZQXX"));
    assert!(is_safe_ws_extensions(
        "permessage-deflate; other_param=1; client_max_window_bits=12",
        false,
        0,
        0,
        9
    ));
    assert!(!is_safe_ws_extensions(
        "permessage-deflate; server_max_window_bits=8",
        false,
        0,
        0,
        9
    ));
    assert!(is_safe_ws_extensions(
        "permessage-deflate; client_max_window_bits=\"12\"",
        false,
        0,
        0,
        9
    ));
    assert!(!is_safe_ws_extensions(
        "permessage-deflate; client_max_window_bits=\"12",
        false,
        0,
        0,
        9
    ));
    assert!(!is_safe_ws_extensions(
        "permessage-deflate; server_max_window_bits=20",
        false,
        0,
        0,
        9
    ));
    assert!(!is_safe_ws_extensions(
        "permessage-deflate; server_max_window_bits=abc",
        false,
        0,
        0,
        9
    ));
    assert!(is_safe_ws_extensions("permessage-deflate", false, 64, 4, 9));
    let mut lax_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = lax_cfg
        .set_strict_upgrade_validation(false)
        .set_block_compression_extensions(false);
    let lax_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&lax_cfg).unwrap();
    let mut lax_ctx: Context = make_plain_ctx("/ws/lax");
    add_req_header(lax_ctx.get_mut_request(), UPGRADE, "websocket");
    add_req_header(lax_ctx.get_mut_request(), CONNECTION, "Upgrade");
    add_req_header(
        lax_ctx.get_mut_request(),
        SEC_WEBSOCKET_EXTENSIONS,
        "permessage-deflate",
    );
    assert_eq!(
        lax_eng
            .evaluate_handshake_at(&mut lax_ctx, peer_v4(198, 51, 100, 10), 1_000)
            .get_decision(),
        WsRateLimitDecision::AllowAdmitted
    );
    let strict_eng: WsRateLimitEngine =
        WsRateLimitEngine::compile(&WsRateLimitConfig::strict_chat()).unwrap();
    let mut bad_ver_ctx: Context = make_plain_ctx("/ws/strict");
    add_req_header(bad_ver_ctx.get_mut_request(), UPGRADE, "websocket");
    add_req_header(bad_ver_ctx.get_mut_request(), CONNECTION, "Upgrade");
    add_req_header(
        bad_ver_ctx.get_mut_request(),
        SEC_WEBSOCKET_KEY,
        "dGhlIHNhbXBsZSBub25jZQ==",
    );
    add_req_header(bad_ver_ctx.get_mut_request(), SEC_WEBSOCKET_VERSION, "12");
    assert_eq!(
        strict_eng
            .evaluate_handshake_at(&mut bad_ver_ctx, peer_v4(198, 51, 100, 11), 1_000)
            .get_decision(),
        WsRateLimitDecision::RejectBadUpgrade
    );
    let empty_hdrs: RequestHeaders = RequestHeaders::default();
    assert!(scan_ws_headers(&empty_hdrs, "", false).upgrade.is_none());
    let mut same_len_hdrs: RequestHeaders = RequestHeaders::default();
    for (k, v) in [
        ("x-len-7", "1"),
        ("x-len-10-a", "1"),
        ("x-len6", "1"),
        ("x-len-17-aaaaaaaa", "1"),
        ("x-len-21-aaaaaaaaaaaa", "1"),
        ("x-len-22-aaaaaaaaaaaaa", "1"),
        ("x-len-24-aaaaaaaaaaaaaaa", "1"),
        ("x-len-15-aaaaaa", "1"),
        ("x-len-9-a", "1"),
        ("x-ten-11-aa", "1"),
    ] {
        let _: Option<VecDeque<String>> =
            same_len_hdrs.insert(k.to_owned(), VecDeque::from([v.to_owned()]));
    }
    let scanned_miss: ScannedWsHeaders<'_> = scan_ws_headers(&same_len_hdrs, "x-tenant-id", true);
    assert!(scanned_miss.upgrade.is_none());
    let mut big_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        let _: Option<VecDeque<String>> =
            big_hdrs.insert(format!("x-b-{i}"), VecDeque::from(["v".to_owned()]));
    }
    let scanned_big_no_ten: ScannedWsHeaders<'_> = scan_ws_headers(&big_hdrs, "", false);
    assert!(scanned_big_no_ten.tenant.is_none());
    let _: Option<VecDeque<String>> =
        big_hdrs.insert(UPGRADE.to_owned(), VecDeque::from(["websocket".to_owned()]));
    let _: Option<VecDeque<String>> =
        big_hdrs.insert("x-tenant-id".to_owned(), VecDeque::from(["t1".to_owned()]));
    assert!(scan_ws_headers(&big_hdrs, "", false).tenant.is_none());
    assert_eq!(
        scan_ws_headers(&big_hdrs, "x-tenant-id", true).tenant,
        Some("t1")
    );
    assert!(parse_proxy_ip_token("a").is_none());
    assert!(parse_proxy_ip_token("\"1.2.3.4").is_none());
    assert!(parse_proxy_ip_token("[::1").is_none());
    assert!(parse_proxy_ip_token("not-ip:8080").is_none());
    let mut proxy_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = proxy_cfg.add_trusted_proxy_cidr("10.0.0.0/8");
    let proxy_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&proxy_cfg).unwrap();
    assert_eq!(
        peel_forwarded_right_to_left(
            "ab; foo=1.2.3.4; for=bad, for=10.0.0.2, for=10.0.0.1",
            &proxy_eng.inner.trusted_v4,
            &[],
        ),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
    );
    let bad_proxy_scan: ScannedWsHeaders<'_> = ScannedWsHeaders {
        xff: Some("garbage"),
        forwarded: Some("garbage"),
        x_real_ip: Some("garbage"),
        ..ScannedWsHeaders::default()
    };
    assert_eq!(
        resolve_client_ip(peer_v4(10, 0, 0, 5), &bad_proxy_scan, &proxy_eng.inner),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)))
    );
    assert!(normalize_config_path("").is_err());
    assert!(normalize_config_path("no-slash").is_err());
    assert!(normalize_config_path("/bad\x7f").is_err());
    assert!(validate_header_name(&"a".repeat(MAX_CONFIG_STR_LEN + 1)).is_err());
    assert!(compile_origin_rule(&"a".repeat(MAX_CONFIG_STR_LEN + 1)).is_err());
    assert!(compile_origin_rule("https://bad\x7f.com").is_err());
    assert_eq!(extract_origin_host("a"), "a");
    assert_eq!(extract_origin_host("ws://example.com/p"), "ws");
    assert_eq!(
        extract_origin_host("http://[2001:db8::1]:80"),
        "2001:db8::1"
    );
    assert_eq!(extract_origin_host("http://[2001:db8::1"), "[2001:db8::1");
    let wild_rules: [CompiledOriginRule; 1] = [compile_origin_rule("*.example.com").unwrap()];
    assert!(!is_origin_allowed(
        Some("https://other.invalid.org"),
        &wild_rules,
        true
    ));
    assert!(!is_origin_allowed(Some("https://a.b"), &wild_rules, true));
    assert_eq!(reason_phrase_for_status(418), "Error");
    let mut slot_ctx: Context = Context::default();
    put_summary_in_place(
        &mut slot_ctx,
        WsRateLimitDecision::AllowAdmitted,
        (1, 0, 10, 9),
        (1, 5, 0),
        (false, false, "k1"),
    );
    let shared_sum: ArcAnySendSync = slot_ctx
        .get_attributes()
        .get(WS_SUMMARY_MAP_KEY)
        .unwrap()
        .clone();
    put_summary_in_place(
        &mut slot_ctx,
        WsRateLimitDecision::AllowAdmitted,
        (1, 0, 10, 8),
        (1, 5, 0),
        (false, false, "k2"),
    );
    drop(shared_sum);
    slot_ctx
        .get_mut_attributes()
        .insert(WS_PENDING_REJECT_MAP_KEY.to_owned(), Arc::new(1u8));
    stash_pending_reject(&mut slot_ctx, PENDING_REJECT_RATE, 2, 10);
    assert!(take_pending_reject(&slot_ctx).is_some());
    assert!(take_pending_reject(&slot_ctx).is_none());
    WsRateLimitPlugin::bypass_request(&mut slot_ctx);
    WsRateLimitPlugin::bypass_request(&mut slot_ctx);
    strict_eng.apply_response(&mut slot_ctx);
    slot_ctx
        .get_mut_attributes()
        .insert(WS_BYPASS_MAP_KEY.to_owned(), Arc::new(1u8));
    strict_eng.apply_response(&mut slot_ctx);
    let mut empty_resp_ctx: Context = Context::default();
    strict_eng.apply_response(&mut empty_resp_ctx);
    WsRateLimitPlugin::bypass_request(&mut slot_ctx);
    assert!(WsRateLimitPlugin::take_connection_guard(&mut slot_ctx).is_none());
    slot_ctx
        .get_mut_attributes()
        .insert(WS_GUARD_MAP_KEY.to_owned(), Arc::new(1u8));
    assert!(WsRateLimitPlugin::take_connection_guard(&mut slot_ctx).is_none());
    let long_excl: String = format!("/{}", "x".repeat(66));
    let mut ex_set_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    for i in 0..10usize {
        let _: &mut WsRateLimitConfig = ex_set_cfg.add_excluded_path(format!("/ex-{i}"));
    }
    let _: &mut WsRateLimitConfig = ex_set_cfg
        .add_excluded_path(long_excl.as_str())
        .add_excluded_prefix("/admin");
    let ex_set_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&ex_set_cfg).unwrap();
    assert!(ex_set_eng.inner.is_path_excluded("/ex-5"));
    assert!(ex_set_eng.inner.is_path_excluded(long_excl.as_str()));
    assert!(!ex_set_eng.inner.is_path_excluded("/ex-miss"));
    assert!(!ex_set_eng.inner.is_path_excluded("/ex-x"));
    assert!(!ex_set_eng.inner.is_path_excluded("/"));
    assert!(!ex_set_eng.inner.is_path_excluded("/alpha"));
    assert!(!ex_set_eng.inner.is_path_excluded("/zzz"));
    let mut small_exact_only_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = small_exact_only_cfg.add_excluded_path("/ws/health");
    let small_exact_only_eng: WsRateLimitEngine =
        WsRateLimitEngine::compile(&small_exact_only_cfg).unwrap();
    assert!(!small_exact_only_eng.inner.is_path_excluded("/ws/other1"));
    let mut pref_only_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = pref_only_cfg.add_excluded_prefix("/admin");
    let pref_only_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&pref_only_cfg).unwrap();
    assert!(!pref_only_eng.inner.is_path_excluded(&"a".repeat(66)));
    let mut root_ex_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = root_ex_cfg.add_excluded_prefix("/");
    let root_ex_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&root_ex_cfg).unwrap();
    assert!(root_ex_eng.inner.is_path_excluded("/anything"));
    let mut rules_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = rules_cfg
        .add_path_rule(WsPathRule::new("/ws/vip", 7, 17, 17))
        .add_path_rule(WsPathRule::new("/", 3, 9, 9))
        .add_path_rule(WsPathRule::new("/", 4, 11, 11));
    let rules_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&rules_cfg).unwrap();
    assert_eq!(rules_eng.inner.resolve_policy("/").0, 2);
    assert_eq!(rules_eng.inner.resolve_policy("/ws/other").0, 2);
    assert_eq!(rules_eng.inner.resolve_policy("/other").0, 2);
    assert_eq!(
        rules_eng.inner.frame_policy_for_rule(999).0,
        rules_eng.inner.messages_per_sec
    );
    let mut no_root_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig =
        no_root_cfg.add_path_rule(WsPathRule::new("/ws/vip", 7, 17, 17));
    let no_root_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&no_root_cfg).unwrap();
    assert_eq!(no_root_eng.inner.resolve_policy("/ws/other").0, 0);
    assert_eq!(no_root_eng.inner.resolve_policy("/other").0, 0);
    let mut ctx_vip_resp: Context = make_ws_ctx("/ws/vip/room", &[]);
    let _: WsRateLimitSummary =
        no_root_eng.evaluate_handshake_at(&mut ctx_vip_resp, peer_v4(198, 51, 100, 30), 1_000);
    no_root_eng.apply_response(&mut ctx_vip_resp);
    let mut no_hdr_cfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
    let _: &mut WsRateLimitConfig = no_hdr_cfg
        .set_emit_headers(false)
        .set_emit_action_header(false);
    let no_hdr_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&no_hdr_cfg).unwrap();
    let mut ctx_nh: Context = make_ws_ctx("/ws/nh", &[]);
    let _: WsRateLimitSummary =
        no_hdr_eng.evaluate_handshake_at(&mut ctx_nh, peer_v4(198, 51, 100, 31), 1_000);
    no_hdr_eng.apply_response(&mut ctx_nh);
    let (mut s_nh, mut c_nh): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_dyn: Context = make_ws_ctx("/ws/nh", &[]);
    ctx_dyn.get_mut_request().set_version(HttpVersion::Http1_1);
    no_hdr_eng
        .send_reject(&mut s_nh, &mut ctx_dyn, (PENDING_REJECT_RATE, 5, 99))
        .await;
    no_hdr_eng
        .send_reject(&mut s_nh, &mut ctx_dyn, (PENDING_REJECT_RATE, 1, 99))
        .await;
    let mut ctx_h2_nh: Context = make_ws_ctx("/ws/nh", &[]);
    ctx_h2_nh.get_mut_request().set_version(HttpVersion::Http2);
    no_hdr_eng
        .send_reject(&mut s_nh, &mut ctx_h2_nh, (PENDING_REJECT_RATE, 2, 99))
        .await;
    drop(s_nh);
    let mut nh_buf: Vec<u8> = Vec::new();
    let _: usize = c_nh.read_to_end(&mut nh_buf).await.unwrap();
    assert!(!nh_buf.is_empty());
    let zero_rules: [WsPathRule; 8] = [
        WsPathRule::new("/a", 0, 1, 1),
        WsPathRule::new("/a", 1, 0, 1),
        WsPathRule::new("/a", 1, 1, 0),
        WsPathRule::new("/a", 1, 1, 1).with_message_rate(0, 1),
        WsPathRule::new("/a", 1, 1, 1).with_message_rate(1, 0),
        WsPathRule::new("/a", 1, 1, 1).with_bandwidth_rate(0, 1),
        WsPathRule::new("/a", 1, 1, 1).with_bandwidth_rate(1, 0),
        WsPathRule::new("/a", 1, 1, 1).with_max_frame_bytes(0),
    ];
    for zr in zero_rules {
        let mut zcfg: WsRateLimitConfig = WsRateLimitConfig::strict_chat();
        let _: &mut WsRateLimitConfig = zcfg.add_path_rule(zr);
        assert!(matches!(
            WsRateLimitEngine::compile(&zcfg),
            Err(WsRateLimitError::InvalidLimit)
        ));
    }
    let mut mon_unlim_cfg: WsRateLimitConfig = WsRateLimitConfig::monitor_audit();
    let _: &mut WsRateLimitConfig = mon_unlim_cfg.set_max_total_connections(0);
    let mon_unlim_eng: WsRateLimitEngine = WsRateLimitEngine::compile(&mon_unlim_cfg).unwrap();
    let mut ctx_mu: Context = make_ws_ctx("/ws/mu", &[]);
    assert_eq!(
        mon_unlim_eng
            .evaluate_handshake_at(&mut ctx_mu, peer_v4(198, 51, 100, 40), 1_000)
            .get_decision(),
        WsRateLimitDecision::MonitorObserved
    );
    let shared_tat: Arc<AtomicU64> = Arc::new(AtomicU64::new(0));
    let shared_cnt: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let mut ths: Vec<thread::JoinHandle<()>> = Vec::new();
    for _ in 0..4usize {
        let t: Arc<AtomicU64> = Arc::clone(&shared_tat);
        let c: Arc<AtomicUsize> = Arc::clone(&shared_cnt);
        ths.push(thread::spawn(move || {
            for i in 0..800u64 {
                let _: GcraOutcome =
                    consume_gcra_atomic(&t, 100_000_000 + i, 1, 1_000_000, 10_000_000_000, false);
                if try_cas_inc_bounded(&c, 1_000).is_some() {
                    cas_dec_saturating(&c);
                }
            }
        }));
    }
    for h in ths {
        h.join().unwrap();
    }
}
