use super::*;

fn make_ctx(method: Method, path: &str, version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    let _: &mut Context = ctx.set_attribute("unrelated.seed.guard", 42u64);
    let req: &mut Request = ctx.get_mut_request();
    let _: &mut Request = req
        .set_method(method)
        .set_path(path.to_owned())
        .set_version(version);
    ctx
}

fn add_req_header(ctx: &mut Context, name: &str, value: &str) {
    ctx.get_mut_request()
        .get_mut_headers()
        .entry(name.to_owned())
        .or_default()
        .push_back(value.to_owned());
}

fn add_resp_header(ctx: &mut Context, name: &str, value: &str) {
    let _: &mut Response = ctx.get_mut_response().set_header(name, value);
}

async fn run_wire_exchange<F, Fut>(handler: F) -> String
where
    F: FnOnce(Stream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server_task: JoinHandle<()> = spawn(async move {
        let (tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
        let stream: Stream = Stream::new(tcp, RequestConfig::default(), false);
        handler(stream).await;
    });
    let mut client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let mut buf: Vec<u8> = Vec::new();
    let _: usize = client.read_to_end(&mut buf).await.unwrap();
    server_task.await.unwrap();
    String::from_utf8(buf).unwrap()
}

#[test]
fn test_hmac_sha256_rfc4231_standard_vectors_and_hex_helpers() {
    let key1: [u8; 20] = [0x0bu8; 20];
    let tag1: [u8; 32] = OriginShieldEngine::compute_hmac_sha256(&key1, b"Hi There");
    assert_eq!(
        encode_hex_32(&tag1),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    let tag2: [u8; 32] =
        OriginShieldEngine::compute_hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        encode_hex_32(&tag2),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    let key6: [u8; 131] = [0xaau8; 131];
    let msg6: &[u8] = b"Test Using Larger Than Block-Size Key - Hash Key First";
    let tag6: [u8; 32] = OriginShieldEngine::compute_hmac_sha256(&key6, msg6);
    assert_eq!(
        encode_hex_32(&tag6),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
    let upper_hex: String = encode_hex_32(&tag1).to_ascii_uppercase();
    assert_eq!(decode_hex_32(&upper_hex), Some(tag1));
    assert_eq!(decode_hex_32("short"), None);
    let mut bad_hi: String = encode_hex_32(&tag1);
    bad_hi.replace_range(0..1, "z");
    assert_eq!(decode_hex_32(&bad_hi), None);
    let mut bad_lo: String = encode_hex_32(&tag1);
    bad_lo.replace_range(1..2, "g");
    assert_eq!(decode_hex_32(&bad_lo), None);
    assert!(constant_time_eq_bytes(b"secret-token", b"secret-token"));
    assert!(!constant_time_eq_bytes(b"secret-token", b"secret-tokeX"));
    assert!(!constant_time_eq_bytes(b"short", b"longer-token"));
    assert!(!constant_time_eq_bytes(b"longer-token", b"short"));
    assert!(parse_hmac_sig_header("t=1700000000,v2=ignored").is_none());
    assert!(parse_hmac_sig_header("v1=not-hex").is_none());
    assert!(parse_hmac_sig_header("t=not-a-num,v1=00").is_none());
    assert!(parse_hmac_sig_header(&format!("v1={}", encode_hex_32(&tag1))).is_none());
    let valid_hdr: String = format!("t=1700000000, v2=extra, v1={}", encode_hex_32(&tag1));
    assert_eq!(
        parse_hmac_sig_header(&valid_hdr),
        Some((1_700_000_000, tag1))
    );
}

#[test]
fn test_cidr_dir16_ipv4_and_ipv6_tables_and_validation_errors() {
    assert!(parse_cidr_entry("").is_err());
    assert!(parse_cidr_entry("not-an-ip/24").is_err());
    assert!(parse_cidr_entry("10.0.0.1/abc").is_err());
    assert!(parse_cidr_entry("10.0.0.1/33").is_err());
    assert!(parse_cidr_entry("2001:db8::/xyz").is_err());
    assert!(parse_cidr_entry("2001:db8::/129").is_err());
    assert_eq!(
        parse_cidr_entry("0.0.0.0/0").unwrap(),
        (Some((0, u32::MAX, 0)), None)
    );
    assert_eq!(
        parse_cidr_entry("::/0").unwrap(),
        (None, Some((0, u128::MAX)))
    );
    assert_eq!(
        parse_cidr_entry("192.0.2.5").unwrap(),
        (
            Some((
                u32::from(Ipv4Addr::new(192, 0, 2, 5)),
                u32::from(Ipv4Addr::new(192, 0, 2, 5)),
                32
            )),
            None
        )
    );
    assert_eq!(
        parse_cidr_entry("2001:db8::1").unwrap(),
        (
            None,
            Some((
                u128::from(Ipv6Addr::from_str("2001:db8::1").unwrap()),
                u128::from(Ipv6Addr::from_str("2001:db8::1").unwrap())
            ))
        )
    );
    let empty_v4: V4Dir16AllowTable = compile_v4_dir16_table(&[]);
    assert!(!lookup_v4_dir16(
        &empty_v4,
        u32::from(Ipv4Addr::new(1, 2, 3, 4))
    ));
    let v4_entries: Vec<(u32, u32, u8)> = vec![
        parse_cidr_entry("10.1.0.0/16").unwrap().0.unwrap(),
        parse_cidr_entry("10.1.2.0/24").unwrap().0.unwrap(),
        parse_cidr_entry("173.245.48.0/20").unwrap().0.unwrap(),
        parse_cidr_entry("173.245.50.0/24").unwrap().0.unwrap(),
        parse_cidr_entry("173.245.64.0/24").unwrap().0.unwrap(),
        parse_cidr_entry("173.245.65.0/24").unwrap().0.unwrap(),
        parse_cidr_entry("173.245.80.0/24").unwrap().0.unwrap(),
    ];
    let v4_table: V4Dir16AllowTable = compile_v4_dir16_table(&v4_entries);
    assert!(lookup_v4_dir16(
        &v4_table,
        u32::from(Ipv4Addr::new(10, 1, 99, 1))
    ));
    assert!(!lookup_v4_dir16(
        &v4_table,
        u32::from(Ipv4Addr::new(10, 2, 0, 1))
    ));
    assert!(!lookup_v4_dir16(
        &v4_table,
        u32::from(Ipv4Addr::new(173, 245, 1, 1))
    ));
    assert!(lookup_v4_dir16(
        &v4_table,
        u32::from(Ipv4Addr::new(173, 245, 48, 5))
    ));
    assert!(lookup_v4_dir16(
        &v4_table,
        u32::from(Ipv4Addr::new(173, 245, 65, 200))
    ));
    assert!(!lookup_v4_dir16(
        &v4_table,
        u32::from(Ipv4Addr::new(173, 245, 70, 1))
    ));
    assert!(lookup_v4_dir16(
        &v4_table,
        u32::from(Ipv4Addr::new(173, 245, 80, 10))
    ));
    let empty_v6: V6AllowTable = compile_v6_table(Vec::new());
    assert!(!lookup_v6(&empty_v6, u128::from(Ipv6Addr::LOCALHOST)));
    let v6_table: V6AllowTable = compile_v6_table(vec![
        parse_cidr_entry("2400:cb00::/32").unwrap().1.unwrap(),
        parse_cidr_entry("2400:cb00:1::/48").unwrap().1.unwrap(),
        parse_cidr_entry("2400:cb01::/32").unwrap().1.unwrap(),
        parse_cidr_entry("2606:4700::/32").unwrap().1.unwrap(),
    ]);
    assert!(!lookup_v6(
        &v6_table,
        u128::from(Ipv6Addr::from_str("2001:db8::1").unwrap())
    ));
    assert!(lookup_v6(
        &v6_table,
        u128::from(Ipv6Addr::from_str("2400:cb00::42").unwrap())
    ));
    assert!(lookup_v6(
        &v6_table,
        u128::from(Ipv6Addr::from_str("2400:cb01::99").unwrap())
    ));
    assert!(!lookup_v6(
        &v6_table,
        u128::from(Ipv6Addr::from_str("2400:cb02::1").unwrap())
    ));
    assert!(lookup_v6(
        &v6_table,
        u128::from(Ipv6Addr::from_str("2606:4700::1").unwrap())
    ));
    let mapped: IpAddr = IpAddr::V6(Ipv6Addr::from_str("::ffff:173.245.48.7").unwrap());
    assert_eq!(
        normalize_peer_ip(mapped),
        IpAddr::V4(Ipv4Addr::new(173, 245, 48, 7))
    );
    let native_v6: IpAddr = IpAddr::V6(Ipv6Addr::from_str("2606:4700::1").unwrap());
    assert_eq!(normalize_peer_ip(native_v6), native_v6);
}

#[test]
fn test_config_validation_errors_and_display_and_presets() {
    let mut bad_status: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig = bad_status.set_reject_status(200);
    let err_status: OriginShieldError = OriginShieldEngine::new(bad_status).err().unwrap();
    assert!(err_status.to_string().contains("200"));
    let mut bad_hdr: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig = bad_hdr.set_secret_header("bad header".to_owned());
    let err_hdr: OriginShieldError = OriginShieldEngine::new(bad_hdr).err().unwrap();
    assert!(err_hdr.to_string().contains("bad header"));
    let mut empty_hdr: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig = empty_hdr.set_signature_header("   ".to_owned());
    assert!(OriginShieldEngine::new(empty_hdr).is_err());
    let mut bad_ct_empty: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig = bad_ct_empty.set_reject_content_type(String::new());
    let err_ct: OriginShieldError = OriginShieldEngine::new(bad_ct_empty).err().unwrap();
    assert!(err_ct.to_string().contains("invalid header value"));
    let mut bad_ct_ctl: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig =
        bad_ct_ctl.set_reject_content_type("text/plain\r\n".to_owned());
    assert!(OriginShieldEngine::new(bad_ct_ctl).is_err());
    let mut bad_ct_del: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig =
        bad_ct_del.set_reject_content_type("text/plain\x7f".to_owned());
    assert!(OriginShieldEngine::new(bad_ct_del).is_err());
    let mut bad_strip_hdr: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig =
        bad_strip_hdr.set_strip_origin_server_headers(vec!["bad:hdr".to_owned()]);
    assert!(OriginShieldEngine::new(bad_strip_hdr).is_err());
    let mut empty_prim: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig = empty_prim.set_primary_secret(Some(String::new()));
    let err_empty: OriginShieldError = OriginShieldEngine::new(empty_prim).err().unwrap();
    assert!(err_empty.to_string().contains("empty"));
    let mut empty_sec: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig = empty_sec
        .set_primary_secret(Some("ok".to_owned()))
        .set_secondary_secret(Some(String::new()));
    assert_eq!(
        OriginShieldEngine::new(empty_sec).err().unwrap(),
        OriginShieldError::EmptySecret
    );
    let mut bad_cidr: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig = bad_cidr.set_trusted_cidrs(vec!["invalid".to_owned()]);
    let err_cidr: OriginShieldError = OriginShieldEngine::new(bad_cidr).err().unwrap();
    assert!(err_cidr.to_string().contains("invalid"));
    let mut bad_path: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig = bad_path
        .set_trusted_cidrs(vec!["10.0.0.0/8".to_owned()])
        .set_primary_secret(Some("sec".to_owned()))
        .set_route_rules(vec![OriginShieldRouteRule::exact(
            "no-slash",
            OriginShieldMode::Exempt,
        )]);
    let err_path: OriginShieldError = OriginShieldEngine::new(bad_path).err().unwrap();
    assert!(err_path.to_string().contains("no-slash"));
    let mut missing_sec: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig = missing_sec
        .set_mode(OriginShieldMode::Exempt)
        .set_route_rules(vec![OriginShieldRouteRule::prefix(
            "/api",
            OriginShieldMode::SecretOnly,
        )]);
    let err_ms: OriginShieldError = OriginShieldEngine::new(missing_sec).err().unwrap();
    assert!(err_ms.to_string().contains("secret"));
    let mut missing_cidr: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig = missing_cidr
        .set_mode(OriginShieldMode::Exempt)
        .set_route_rules(vec![OriginShieldRouteRule::exact(
            "/admin",
            OriginShieldMode::CidrOnly,
        )]);
    let err_mc: OriginShieldError = OriginShieldEngine::new(missing_cidr).err().unwrap();
    assert!(err_mc.to_string().contains("CIDR"));
    assert!(
        OriginShieldError::AlreadyInitialized
            .to_string()
            .contains("already initialized")
    );
    assert_eq!(normalize_route_path("/").unwrap(), "/");
    assert_eq!(normalize_route_path("///").unwrap(), "/");
    assert_eq!(normalize_route_path("/api/v1/").unwrap(), "/api/v1");
    assert!(normalize_route_path("   ").is_err());
    assert_eq!(reject_reason_phrase(STATUS_FORBIDDEN), "Forbidden");
    assert_eq!(reject_reason_phrase(STATUS_NOT_FOUND), "Not Found");
    assert_eq!(reject_reason_phrase(STATUS_NO_RESPONSE), "No Response");
    assert_eq!(reject_reason_phrase(502), "Origin Shield Blocked");
    let default_rule: OriginShieldRouteRule = OriginShieldRouteRule::default();
    assert_eq!(default_rule.get_path(), "/healthz");
    assert!(!default_rule.get_is_prefix());
    assert_eq!(default_rule.get_mode(), OriginShieldMode::Exempt);
    let presets: [OriginShieldPreset; 5] = [
        OriginShieldPreset::CloudflareStrictDualGate,
        OriginShieldPreset::AwsCloudfrontSecretRotation,
        OriginShieldPreset::FastlyEdgeCidrAndHmac,
        OriginShieldPreset::Stealth404OriginLock,
        OriginShieldPreset::MonitorAudit,
    ];
    for preset in presets {
        let engine: OriginShieldEngine = OriginShieldEngine::from_preset(preset);
        assert_eq!(engine.stats().get_total_requests(), 0);
    }
}

#[test]
fn test_verification_modes_rotation_hmac_routes_and_response_hygiene() {
    let mut cfg: OriginShieldConfig = OriginShieldConfig::default();
    let mut tag_rule: OriginShieldRouteRule =
        OriginShieldRouteRule::prefix("/tag", OriginShieldMode::CidrAndSecret);
    let _: &mut OriginShieldRouteRule = tag_rule
        .set_action(Some(OriginShieldAction::TagOnly))
        .set_strip_secret_header(Some(false));
    let mut exempt_no_strip: OriginShieldRouteRule =
        OriginShieldRouteRule::exact("/healthz", OriginShieldMode::Exempt);
    let _: &mut OriginShieldRouteRule = exempt_no_strip.set_strip_secret_header(Some(false));
    let _: &mut OriginShieldConfig = cfg
        .set_mode(OriginShieldMode::CidrAndSecret)
        .set_trusted_cidrs(vec![
            "173.245.48.0/20".to_owned(),
            "2400:cb00::/32".to_owned(),
        ])
        .set_allow_loopback(true)
        .set_primary_secret(Some("primary-secret-1".to_owned()))
        .set_secondary_secret(Some("secondary-secret-2".to_owned()))
        .set_strip_secret_header(true)
        .set_strip_origin_server_headers(vec!["Server".to_owned(), "X-Powered-By".to_owned()])
        .set_emit_shield_status_header(true)
        .set_route_rules(vec![
            exempt_no_strip,
            OriginShieldRouteRule::exact("/healthz-strip", OriginShieldMode::Exempt),
            OriginShieldRouteRule::prefix("/cidr-only", OriginShieldMode::CidrOnly),
            OriginShieldRouteRule::prefix("/secret-only", OriginShieldMode::SecretOnly),
            OriginShieldRouteRule::prefix("/either", OriginShieldMode::CidrOrSecret),
            tag_rule,
            OriginShieldRouteRule::prefix("/", OriginShieldMode::CidrAndSecret),
        ]);
    let engine: OriginShieldEngine = OriginShieldEngine::new(cfg).unwrap();
    let cf_v4: IpAddr = IpAddr::V4(Ipv4Addr::new(173, 245, 48, 10));
    let cf_v6: IpAddr = IpAddr::V6(Ipv6Addr::from_str("2400:cb00::1").unwrap());
    let untrusted: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
    let loopback: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let mut ctx: Context = make_ctx(Method::Get, "/api/orders", HttpVersion::Http1_1);
    add_req_header(&mut ctx, "X-Origin-Shield-Secret", "primary-secret-1");
    let s1: OriginShieldSummary = engine.evaluate_request(&mut ctx, Some(cf_v4));
    assert_eq!(s1.get_decision(), OriginShieldDecision::Verified);
    assert!(s1.get_cidr_matched());
    assert!(s1.get_secret_matched());
    assert!(!s1.get_used_secondary_secret());
    assert_eq!(s1.get_stripped_request_headers(), 1);
    assert!(
        ctx.get_request()
            .try_get_header(DEFAULT_SECRET_HEADER)
            .is_none()
    );
    add_resp_header(&mut ctx, "Server", "hyperlane-internal");
    add_resp_header(&mut ctx, "X-Keep", "yes");
    let r1: OriginShieldSummary = engine.evaluate_response(&mut ctx);
    assert_eq!(r1.get_stripped_response_headers(), 1);
    assert_eq!(
        ctx.get_response().get_header_front(HEADER_ORIGIN_SHIELD),
        SHIELD_STATUS_VERIFIED
    );
    assert!(ctx.get_response().try_get_header("Server").is_none());

    let mut ctx_sec: Context = make_ctx(Method::Get, "/api/orders", HttpVersion::Http1_1);
    add_req_header(&mut ctx_sec, DEFAULT_SECRET_HEADER, "secondary-secret-2");
    let s2: OriginShieldSummary = engine.evaluate_request(&mut ctx_sec, Some(cf_v6));
    assert_eq!(s2.get_decision(), OriginShieldDecision::Verified);
    assert!(s2.get_used_secondary_secret());

    let mut ctx_lb: Context = make_ctx(Method::Get, "/cidr-only/check", HttpVersion::Http1_1);
    let s_lb: OriginShieldSummary = engine.evaluate_request(&mut ctx_lb, Some(loopback));
    assert_eq!(s_lb.get_decision(), OriginShieldDecision::Verified);
    assert!(s_lb.get_cidr_matched());

    let mut ctx_so: Context = make_ctx(Method::Get, "/secret-only/hook", HttpVersion::Http1_1);
    add_req_header(&mut ctx_so, DEFAULT_SECRET_HEADER, "primary-secret-1");
    let s_so: OriginShieldSummary = engine.evaluate_request(&mut ctx_so, Some(untrusted));
    assert_eq!(s_so.get_decision(), OriginShieldDecision::Verified);

    let mut ctx_or: Context = make_ctx(Method::Get, "/either/item", HttpVersion::Http1_1);
    let s_or: OriginShieldSummary = engine.evaluate_request(&mut ctx_or, Some(cf_v4));
    assert_eq!(s_or.get_decision(), OriginShieldDecision::Verified);
    let mut ctx_or_fail: Context = make_ctx(Method::Get, "/either/item", HttpVersion::Http1_1);
    let s_or_fail: OriginShieldSummary = engine.evaluate_request(&mut ctx_or_fail, None);
    assert_eq!(s_or_fail.get_decision(), OriginShieldDecision::RejectedCidr);
    assert!(s_or_fail.get_blocked());

    let mut ctx_bad_sec: Context = make_ctx(Method::Get, "/api/orders", HttpVersion::Http1_1);
    add_req_header(&mut ctx_bad_sec, DEFAULT_SECRET_HEADER, "wrong");
    let s_bad_sec: OriginShieldSummary = engine.evaluate_request(&mut ctx_bad_sec, Some(cf_v4));
    assert_eq!(
        s_bad_sec.get_decision(),
        OriginShieldDecision::RejectedSecret
    );
    assert!(s_bad_sec.get_blocked());

    let mut ctx_tag: Context = make_ctx(Method::Get, "/tag/audit", HttpVersion::Http1_1);
    add_req_header(&mut ctx_tag, DEFAULT_SECRET_HEADER, "wrong");
    let s_tag: OriginShieldSummary = engine.evaluate_request(&mut ctx_tag, Some(untrusted));
    assert_eq!(s_tag.get_decision(), OriginShieldDecision::RejectedCidr);
    assert!(!s_tag.get_blocked());
    assert_eq!(s_tag.get_stripped_request_headers(), 0);
    assert!(
        ctx_tag
            .get_request()
            .try_get_header(DEFAULT_SECRET_HEADER)
            .is_some()
    );

    let mut ctx_ex1: Context = make_ctx(Method::Get, "/healthz", HttpVersion::Http1_1);
    add_req_header(&mut ctx_ex1, DEFAULT_SECRET_HEADER, "keep-me");
    let s_ex1: OriginShieldSummary = engine.evaluate_request(&mut ctx_ex1, Some(untrusted));
    assert_eq!(
        s_ex1.get_decision(),
        OriginShieldDecision::BypassExemptRoute
    );
    assert!(
        ctx_ex1
            .get_request()
            .try_get_header(DEFAULT_SECRET_HEADER)
            .is_some()
    );

    let mut ctx_ex2: Context = make_ctx(Method::Get, "/healthz-strip", HttpVersion::Http1_1);
    add_req_header(&mut ctx_ex2, DEFAULT_SECRET_HEADER, "strip-me");
    let s_ex2: OriginShieldSummary = engine.evaluate_request(&mut ctx_ex2, Some(untrusted));
    assert_eq!(
        s_ex2.get_decision(),
        OriginShieldDecision::BypassExemptRoute
    );
    assert_eq!(s_ex2.get_stripped_request_headers(), 1);

    let mut ctx_manual: Context = make_ctx(Method::Get, "/api/orders", HttpVersion::Http1_1);
    OriginShieldPlugin::bypass_request(&mut ctx_manual);
    OriginShieldPlugin::set_peer_ip(&mut ctx_manual, cf_v4);
    let s_man: OriginShieldSummary = engine.evaluate_request(&mut ctx_manual, Some(untrusted));
    assert_eq!(s_man.get_decision(), OriginShieldDecision::BypassManual);
    assert_eq!(s_man.get_peer_ip(), Some(cf_v4));
    assert_eq!(OriginShieldPlugin::summary(&ctx_manual), Some(s_man));

    let mut ctx_resp_only: Context = make_ctx(Method::Get, "/no-req", HttpVersion::Http1_1);
    let r_empty: OriginShieldSummary = engine.evaluate_response(&mut ctx_resp_only);
    assert_eq!(r_empty.get_stripped_response_headers(), 0);
    assert_eq!(
        ctx_resp_only
            .get_response()
            .get_header_front(HEADER_ORIGIN_SHIELD),
        SHIELD_STATUS_BYPASS
    );

    let stats: OriginShieldStats = engine.stats();
    assert!(stats.get_total_requests() >= 10);
    assert_eq!(stats.get_verified_primary_secret(), 2);
    assert_eq!(stats.get_verified_secondary_secret(), 1);
    assert_eq!(stats.get_verified_loopback(), 1);
    assert_eq!(stats.get_tagged_only_requests(), 1);
    assert_eq!(stats.get_bypass_exempt_route(), 2);
    assert_eq!(stats.get_bypass_manual(), 1);
    engine.reset_stats();
    assert_eq!(engine.stats().get_total_requests(), 0);
}

#[test]
fn test_hmac_mode_monitor_only_disabled_and_prefix_prefilter() {
    let mut cfg: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig = cfg
        .set_mode(OriginShieldMode::SecretOnly)
        .set_hmac_enabled(true)
        .set_clock_skew_secs(60)
        .set_primary_secret(Some("hmac-key-1".to_owned()))
        .set_secondary_secret(Some("hmac-key-2".to_owned()))
        .set_route_rules(vec![
            OriginShieldRouteRule::prefix("/v1", OriginShieldMode::SecretOnly),
            OriginShieldRouteRule::prefix("/v2", OriginShieldMode::SecretOnly),
        ]);
    let engine: OriginShieldEngine = OriginShieldEngine::new(cfg).unwrap();
    let now: u64 = 1_750_000_000;
    let sig_exact_prefix: String =
        OriginShieldEngine::sign_request_header(b"hmac-key-1", now, &Method::Get, "/v1");
    let mut ctx_exact_p: Context = make_ctx(Method::Get, "/v1", HttpVersion::Http1_1);
    add_req_header(
        &mut ctx_exact_p,
        DEFAULT_SIGNATURE_HEADER,
        &sig_exact_prefix,
    );
    assert_eq!(
        engine
            .evaluate_request_at(&mut ctx_exact_p, None, now)
            .get_decision(),
        OriginShieldDecision::Verified
    );
    let sig_primary: String =
        OriginShieldEngine::sign_request_header(b"hmac-key-1", now, &Method::Post, "/v1/pay");
    let mut ctx_ok: Context = make_ctx(Method::Post, "/v1/pay", HttpVersion::Http1_1);
    add_req_header(&mut ctx_ok, DEFAULT_SIGNATURE_HEADER, &sig_primary);
    let s_ok: OriginShieldSummary = engine.evaluate_request_at(&mut ctx_ok, None, now);
    assert_eq!(s_ok.get_decision(), OriginShieldDecision::Verified);
    assert!(s_ok.get_used_hmac());

    let sig_sec: String =
        OriginShieldEngine::sign_request_header(b"hmac-key-2", now - 30, &Method::Get, "/v10");
    let mut ctx_sec: Context = make_ctx(Method::Get, "/v10", HttpVersion::Http1_1);
    add_req_header(&mut ctx_sec, DEFAULT_SIGNATURE_HEADER, &sig_sec);
    let s_sec: OriginShieldSummary = engine.evaluate_request_at(&mut ctx_sec, None, now);
    assert_eq!(s_sec.get_decision(), OriginShieldDecision::Verified);

    let mut ctx_miss: Context = make_ctx(Method::Get, "/z", HttpVersion::Http1_1);
    add_req_header(&mut ctx_miss, "x-short", "1");
    add_req_header(&mut ctx_miss, "x-origin-shield-siX", "2");
    let s_miss: OriginShieldSummary = engine.evaluate_request_at(&mut ctx_miss, None, now);
    assert_eq!(
        s_miss.get_decision(),
        OriginShieldDecision::RejectedHmacInvalid
    );

    let mut ctx_root: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
    add_req_header(&mut ctx_root, DEFAULT_SIGNATURE_HEADER, "malformed");
    let s_bad_fmt: OriginShieldSummary = engine.evaluate_request_at(&mut ctx_root, None, now);
    assert_eq!(
        s_bad_fmt.get_decision(),
        OriginShieldDecision::RejectedHmacInvalid
    );

    let sig_old: String =
        OriginShieldEngine::sign_request_header(b"hmac-key-1", now - 120, &Method::Get, "/v1/a");
    let mut ctx_exp: Context = make_ctx(Method::Get, "/v1/a", HttpVersion::Http1_1);
    add_req_header(&mut ctx_exp, DEFAULT_SIGNATURE_HEADER, &sig_old);
    let s_exp: OriginShieldSummary = engine.evaluate_request_at(&mut ctx_exp, None, now);
    assert_eq!(
        s_exp.get_decision(),
        OriginShieldDecision::RejectedHmacExpired
    );

    let sig_wrong: String =
        OriginShieldEngine::sign_request_header(b"wrong-key", now, &Method::Get, "/v1/a");
    let mut ctx_wrong: Context = make_ctx(Method::Get, "/v1/a", HttpVersion::Http1_1);
    add_req_header(&mut ctx_wrong, DEFAULT_SIGNATURE_HEADER, &sig_wrong);
    let s_wrong: OriginShieldSummary = engine.evaluate_request_at(&mut ctx_wrong, None, now);
    assert_eq!(
        s_wrong.get_decision(),
        OriginShieldDecision::RejectedHmacInvalid
    );
    assert_eq!(engine.stats().get_verified_hmac(), 3);
    assert_eq!(engine.stats().get_rejected_hmac_expired(), 1);
    assert_eq!(engine.stats().get_rejected_hmac_invalid(), 3);

    let mut sec_only_v6_cfg: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig = sec_only_v6_cfg
        .set_mode(OriginShieldMode::CidrAndSecret)
        .set_allow_loopback(false)
        .set_trusted_cidrs(vec!["2606:4700::/32".to_owned()])
        .set_secondary_secret(Some("sec-only".to_owned()))
        .set_emit_shield_status_header(false);
    let sec_v6: OriginShieldEngine = OriginShieldEngine::new(sec_only_v6_cfg).unwrap();
    let mut ctx_v6: Context = make_ctx(Method::Get, "/v6-only", HttpVersion::Http1_1);
    add_req_header(&mut ctx_v6, DEFAULT_SECRET_HEADER, "sec-only");
    let s_v6: OriginShieldSummary = sec_v6.evaluate_request(
        &mut ctx_v6,
        Some(IpAddr::V6(Ipv6Addr::from_str("2606:4700::99").unwrap())),
    );
    assert_eq!(s_v6.get_decision(), OriginShieldDecision::Verified);
    let r_v6: OriginShieldSummary = sec_v6.evaluate_response(&mut ctx_v6);
    assert_eq!(r_v6.get_stripped_response_headers(), 0);
    assert!(
        ctx_v6
            .get_response()
            .try_get_header(HEADER_ORIGIN_SHIELD)
            .is_none()
    );

    let mut disabled_cfg: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig = disabled_cfg.set_enabled(false);
    let disabled: OriginShieldEngine = OriginShieldEngine::new(disabled_cfg).unwrap();
    let mut ctx_dis: Context = make_ctx(Method::Get, "/any", HttpVersion::Http1_1);
    let s_dis: OriginShieldSummary = disabled.evaluate_request(&mut ctx_dis, None);
    assert_eq!(s_dis.get_decision(), OriginShieldDecision::BypassDisabled);
    let r_dis: OriginShieldSummary = disabled.evaluate_response(&mut ctx_dis);
    assert_eq!(r_dis.get_decision(), OriginShieldDecision::BypassDisabled);
    assert_eq!(disabled.stats().get_bypass_disabled(), 1);

    let mon: OriginShieldEngine = OriginShieldEngine::from_preset(OriginShieldPreset::MonitorAudit);
    let mut ctx_mon: Context = make_ctx(Method::Get, "/direct", HttpVersion::Http1_1);
    let s_mon: OriginShieldSummary = mon.evaluate_request(&mut ctx_mon, None);
    assert_eq!(s_mon.get_decision(), OriginShieldDecision::MonitorViolation);
    assert!(!s_mon.get_blocked());
    assert!(s_mon.get_monitor_only());
    assert_eq!(mon.stats().get_monitor_only_violations(), 1);

    let mut no_prefix_cfg: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig = no_prefix_cfg
        .set_mode(OriginShieldMode::SecretOnly)
        .set_primary_secret(Some("k".to_owned()));
    let no_prefix: OriginShieldEngine = OriginShieldEngine::new(no_prefix_cfg).unwrap();
    let mut ctx_np: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1);
    add_req_header(&mut ctx_np, DEFAULT_SECRET_HEADER, "k");
    assert_eq!(
        no_prefix.evaluate_request(&mut ctx_np, None).get_decision(),
        OriginShieldDecision::Verified
    );
}

#[tokio::test]
async fn test_wire_blocking_h1_head_h2_h3_and_global_plugin_hooks() {
    assert_eq!(OriginShieldPlugin::stats().get_total_requests(), 0);
    assert!(OriginShieldPlugin::engine().is_none());
    let wire_uninit: String = run_wire_exchange(|mut stream: Stream| async move {
        let mut ctx: Context = make_ctx(Method::Get, "/uninit", HttpVersion::Http1_1);
        assert_eq!(
            OriginShieldRequestHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        let req_hook: OriginShieldRequestHook =
            OriginShieldRequestHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            req_hook.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        assert_eq!(
            OriginShieldResponseHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        let resp_hook: OriginShieldResponseHook =
            OriginShieldResponseHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
    })
    .await;
    assert!(wire_uninit.is_empty());

    let mut cfg: OriginShieldConfig = OriginShieldConfig::default();
    let _: &mut OriginShieldConfig = cfg
        .set_mode(OriginShieldMode::CidrAndSecret)
        .set_allow_loopback(true)
        .set_primary_secret(Some("edge-secret-live".to_owned()))
        .set_emit_shield_status_header(true)
        .set_strip_origin_server_headers(vec!["server".to_owned()]);
    let installed: OriginShieldEngine = OriginShieldPlugin::init(cfg.clone()).unwrap();
    assert!(OriginShieldPlugin::engine().is_some());
    assert_eq!(
        OriginShieldPlugin::init(cfg).err().unwrap(),
        OriginShieldError::AlreadyInitialized
    );
    assert_eq!(
        OriginShieldPlugin::init_preset(OriginShieldPreset::Stealth404OriginLock)
            .err()
            .unwrap(),
        OriginShieldError::AlreadyInitialized
    );

    let wire_h1_403: String = run_wire_exchange(|mut stream: Stream| async move {
        let mut ctx: Context = make_ctx(Method::Get, "/secret", HttpVersion::Http1_1);
        assert_eq!(
            OriginShieldRequestHook::try_handle_sync(&mut stream, &mut ctx),
            None
        );
        let hook: OriginShieldRequestHook =
            OriginShieldRequestHook::new(&mut stream, &mut ctx).await;
        assert_eq!(hook.handle(&mut stream, &mut ctx).await, Status::Reject);
    })
    .await;
    assert!(wire_h1_403.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(wire_h1_403.contains("x-origin-shield: rejected\r\n"));
    assert!(wire_h1_403.ends_with(DEFAULT_REJECT_BODY));

    let wire_h1_head: String = run_wire_exchange(|mut stream: Stream| async move {
        let mut ctx: Context = make_ctx(Method::Head, "/secret", HttpVersion::Http1_1);
        let hook: OriginShieldRequestHook =
            OriginShieldRequestHook::new(&mut stream, &mut ctx).await;
        assert_eq!(hook.handle(&mut stream, &mut ctx).await, Status::Reject);
    })
    .await;
    assert!(wire_h1_head.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(wire_h1_head.ends_with("\r\n\r\n"));

    let wire_h2_block: String = run_wire_exchange(|mut stream: Stream| async move {
        let mut ctx: Context = make_ctx(Method::Get, "/h2", HttpVersion::Http2);
        let hook: OriginShieldRequestHook =
            OriginShieldRequestHook::new(&mut stream, &mut ctx).await;
        assert_eq!(hook.handle(&mut stream, &mut ctx).await, Status::Reject);
    })
    .await;
    assert!(wire_h2_block.contains("403"));
    assert!(wire_h2_block.contains(DEFAULT_REJECT_BODY));

    let wire_h3_head_block: String = run_wire_exchange(|mut stream: Stream| async move {
        let mut ctx: Context = make_ctx(Method::Head, "/h3", HttpVersion::Http3);
        let hook: OriginShieldRequestHook =
            OriginShieldRequestHook::new(&mut stream, &mut ctx).await;
        assert_eq!(hook.handle(&mut stream, &mut ctx).await, Status::Reject);
    })
    .await;
    assert!(wire_h3_head_block.contains("403"));
    assert!(!wire_h3_head_block.contains(DEFAULT_REJECT_BODY));

    let wire_ok: String = run_wire_exchange(|mut stream: Stream| async move {
        let mut ctx: Context = make_ctx(Method::Get, "/ok", HttpVersion::Http1_1);
        add_req_header(&mut ctx, DEFAULT_SECRET_HEADER, "edge-secret-live");
        assert_eq!(
            OriginShieldRequestHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        let hook_async_ok: OriginShieldRequestHook =
            OriginShieldRequestHook::new(&mut stream, &mut ctx).await;
        add_req_header(&mut ctx, DEFAULT_SECRET_HEADER, "edge-secret-live");
        assert_eq!(
            hook_async_ok.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        add_resp_header(&mut ctx, "server", "origin-node-1");
        assert_eq!(
            OriginShieldResponseHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        let resp_hook: OriginShieldResponseHook =
            OriginShieldResponseHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        assert_eq!(
            ctx.get_response().get_header_front(HEADER_ORIGIN_SHIELD),
            SHIELD_STATUS_VERIFIED
        );
    })
    .await;
    assert!(wire_ok.is_empty());

    let stealth: OriginShieldEngine =
        OriginShieldEngine::from_preset(OriginShieldPreset::Stealth404OriginLock);
    let wire_h2_stealth: String = run_wire_exchange(move |mut stream: Stream| async move {
        let mut ctx: Context = make_ctx(Method::Get, "/hidden", HttpVersion::Http2);
        assert_eq!(
            stealth.process_request_async(&mut stream, &mut ctx).await,
            Status::Reject
        );
    })
    .await;
    assert!(wire_h2_stealth.contains("404"));
    assert!(!wire_h2_stealth.contains("X-Origin-Shield"));

    assert!(OriginShieldPlugin::stats().get_blocked_responses() >= 4);
    assert!(installed.stats().get_total_responses() >= 2);
}
