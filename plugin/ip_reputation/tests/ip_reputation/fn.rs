use super::*;

fn make_ctx(path: &str, method: Method) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_path(path.to_owned());
    req.set_method(method);
    req.set_version(HttpVersion::Http1_1);
    ctx
}

fn push_req_header(ctx: &mut Context, name: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::new();
    vals.push_back(value.to_owned());
    ctx.get_mut_request()
        .get_mut_headers()
        .insert(name.to_owned(), vals);
}

fn pad_request_headers(ctx: &mut Context, count: usize) {
    for i in 0..count {
        let mut vals: VecDeque<String> = VecDeque::new();
        vals.push_back("v".to_owned());
        ctx.get_mut_request()
            .get_mut_headers()
            .insert(format!("x-pad-hdr-{i}"), vals);
    }
}

fn pad_response_headers(ctx: &mut Context, count: usize) {
    for i in 0..count {
        ctx.get_mut_response()
            .set_header(format!("x-pad-resp-{i}"), "v");
    }
}

fn pad_context_attrs(ctx: &mut Context, count: usize) {
    for i in 0..count {
        ctx.set_attribute(format!("pad.attr.{i}"), i);
    }
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client_task: JoinHandle<TcpStream> =
        spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let client_tcp: TcpStream = client_task.await.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client_tcp,
    )
}

#[test]
fn test_presets_builders_and_errors() {
    let p1: IpReputationConfig =
        IpReputationConfig::from_preset(IpReputationPreset::StrictApiPerimeter);
    let p2: IpReputationConfig =
        IpReputationConfig::from_preset(IpReputationPreset::BlockTorAndBotnets);
    let p3: IpReputationConfig =
        IpReputationConfig::from_preset(IpReputationPreset::TagAnonymousProxies);
    let p4: IpReputationConfig =
        IpReputationConfig::from_preset(IpReputationPreset::HighSecurityCheckout);
    let p5: IpReputationConfig = IpReputationConfig::from_preset(IpReputationPreset::MonitorAudit);
    let def: IpReputationConfig = IpReputationConfig::default();
    assert_eq!(p1, def);
    assert_eq!(
        p2.get_block_score_threshold(),
        DEFAULT_BLOCK_SCORE_THRESHOLD
    );
    assert_eq!(p3.get_block_categories(), 0);
    assert_eq!(
        p4.get_challenge_status(),
        IpReputationChallengeStatus::Forbidden
    );
    assert!(p4.get_emit_action_header());
    assert!(p5.get_monitor_only());
    assert!(p5.get_emit_action_header());
    assert_eq!(IpReputationAction::Allow.as_action_str(), "allow");
    assert_eq!(IpReputationAction::TagOnly.as_action_str(), "tag");
    assert_eq!(IpReputationAction::Challenge.as_action_str(), "challenge");
    assert_eq!(IpReputationAction::Block.as_action_str(), "block");
    let built: IpReputationConfig = IpReputationConfig::default()
        .with_enabled(true)
        .with_threat_entry(IpReputationEntry::new("198.51.100.1", 90, CATEGORY_TOR))
        .with_threat_entries([IpReputationEntry::new("203.0.113.0/24", 55, CATEGORY_VPN)])
        .with_allowlist(["198.51.100.1/32"])
        .with_trusted_proxies(["10.0.0.0/8"])
        .with_max_trusted_hops(4)
        .with_trust_forwarded_header(false)
        .with_trust_x_real_ip(false)
        .with_score_thresholds(10, 40, 80)
        .with_category_actions(CATEGORY_DATACENTER, CATEGORY_VPN, CATEGORY_TOR)
        .with_challenge_response(IpReputationChallengeStatus::Forbidden, 120)
        .with_reject_payloads("text/plain", "chal", "blk")
        .with_excluded_paths(["/healthz"])
        .with_excluded_prefixes(["/public"])
        .with_emit_action_header(true)
        .with_monitor_only(false);
    assert_eq!(built.get_max_trusted_hops(), 4);
    assert!(!built.get_trust_forwarded_header());
    assert!(!built.get_trust_x_real_ip());
    assert_eq!(built.get_challenge_retry_after_secs(), 120);
    assert_eq!(built.get_reject_content_type(), "text/plain");
    assert_eq!(built.get_challenge_body(), "chal");
    assert_eq!(built.get_block_body(), "blk");
    assert!(IpReputationPlugin::compile(built).is_ok());
    let err_thresh1: IpReputationError = IpReputationPlugin::compile(
        IpReputationConfig::default().with_score_thresholds(60, 50, 80),
    )
    .unwrap_err();
    assert_eq!(err_thresh1, IpReputationError::InvalidThresholds);
    assert!(err_thresh1.to_string().contains("thresholds"));
    let err_thresh2: IpReputationError = IpReputationPlugin::compile(
        IpReputationConfig::default().with_score_thresholds(10, 90, 80),
    )
    .unwrap_err();
    assert_eq!(err_thresh2, IpReputationError::InvalidThresholds);
    let err_thresh3: IpReputationError = IpReputationPlugin::compile(
        IpReputationConfig::default().with_score_thresholds(10, 50, 101),
    )
    .unwrap_err();
    assert_eq!(err_thresh3, IpReputationError::InvalidThresholds);
    let err_score: IpReputationError = IpReputationPlugin::compile(
        IpReputationConfig::default().with_threat_entry(IpReputationEntry::new(
            "198.51.100.1",
            101,
            CATEGORY_TOR,
        )),
    )
    .unwrap_err();
    assert_eq!(err_score, IpReputationError::InvalidScore(101));
    assert!(err_score.to_string().contains("101"));
    let err_cidr: IpReputationError = IpReputationPlugin::compile(
        IpReputationConfig::default().with_threat_entry(IpReputationEntry::new(
            "not-an-ip/99",
            50,
            CATEGORY_PROXY,
        )),
    )
    .unwrap_err();
    assert!(matches!(err_cidr, IpReputationError::InvalidCidr(_)));
    assert!(err_cidr.to_string().contains("not-an-ip/99"));
    let err_cidr_v4_prefix: IpReputationError =
        IpReputationPlugin::compile(IpReputationConfig::default().with_allowlist(["10.0.0.1/33"]))
            .unwrap_err();
    assert!(matches!(
        err_cidr_v4_prefix,
        IpReputationError::InvalidCidr(_)
    ));
    let err_cidr_v6_prefix: IpReputationError = IpReputationPlugin::compile(
        IpReputationConfig::default().with_trusted_proxies(["2001:db8::/129"]),
    )
    .unwrap_err();
    assert!(matches!(
        err_cidr_v6_prefix,
        IpReputationError::InvalidCidr(_)
    ));
    let err_cidr_empty: IpReputationError =
        IpReputationPlugin::compile(IpReputationConfig::default().with_allowlist(["   "]))
            .unwrap_err();
    assert!(matches!(err_cidr_empty, IpReputationError::InvalidCidr(_)));
    let err_cidr_bad_prefix: IpReputationError =
        IpReputationPlugin::compile(IpReputationConfig::default().with_allowlist(["10.0.0.1/abc"]))
            .unwrap_err();
    assert!(matches!(
        err_cidr_bad_prefix,
        IpReputationError::InvalidCidr(_)
    ));
    let err_path_empty: IpReputationError =
        IpReputationPlugin::compile(IpReputationConfig::default().with_excluded_paths([""]))
            .unwrap_err();
    assert!(matches!(err_path_empty, IpReputationError::InvalidPath(_)));
    assert!(err_path_empty.to_string().contains("path"));
    let err_path_no_slash: IpReputationError =
        IpReputationPlugin::compile(IpReputationConfig::default().with_excluded_paths(["healthz"]))
            .unwrap_err();
    assert!(matches!(
        err_path_no_slash,
        IpReputationError::InvalidPath(_)
    ));
    let err_path_space: IpReputationError = IpReputationPlugin::compile(
        IpReputationConfig::default().with_excluded_prefixes(["/bad path"]),
    )
    .unwrap_err();
    assert!(matches!(err_path_space, IpReputationError::InvalidPath(_)));
    let err_path_ctl: IpReputationError = IpReputationPlugin::compile(
        IpReputationConfig::default().with_excluded_paths(["/bad\r\npath"]),
    )
    .unwrap_err();
    assert!(matches!(err_path_ctl, IpReputationError::InvalidPath(_)));
    let err_hdr_empty: IpReputationError = IpReputationPlugin::compile(
        IpReputationConfig::default().with_reject_payloads("   ", "a", "b"),
    )
    .unwrap_err();
    assert!(matches!(
        err_hdr_empty,
        IpReputationError::InvalidHeaderValue(_)
    ));
    assert!(err_hdr_empty.to_string().contains("header"));
    let err_hdr_ctl: IpReputationError = IpReputationPlugin::compile(
        IpReputationConfig::default().with_reject_payloads("text/plain\r\n", "a", "b"),
    )
    .unwrap_err();
    assert!(matches!(
        err_hdr_ctl,
        IpReputationError::InvalidHeaderValue(_)
    ));
    assert!(
        IpReputationError::AlreadyInitialized
            .to_string()
            .contains("already initialized")
    );
}

#[test]
fn test_simd_helpers_and_ip_parsers() {
    assert_eq!(find_byte_simd(b"abc,def", b','), Some(3));
    assert_eq!(find_byte_simd(b"abcdef", b','), None);
    assert_eq!(find_byte_simd(b"0123456789abcdef", b'f'), Some(15));
    assert_eq!(find_byte_simd(b"0123456789abcdef", b'z'), None);
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789,bcdef!", b','),
        Some(26)
    );
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef,", b','),
        Some(32)
    );
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdefX", b','),
        None
    );
    assert_eq!(find_byte_rev_simd(b"a,b,c", b','), Some(3));
    assert_eq!(find_byte_rev_simd(b"abcde", b','), None);
    assert_eq!(find_byte_rev_simd(b"0123456789abcdef", b'0'), Some(0));
    assert_eq!(find_byte_rev_simd(b"0123456789abcdef", b'z'), None);
    assert_eq!(
        find_byte_rev_simd(b",123456789abcdef0123456789abcdef!", b','),
        Some(0)
    );
    assert_eq!(
        find_byte_rev_simd(b"0123456789abcdef0123456789,bcdef!", b','),
        Some(26)
    );
    assert_eq!(
        find_byte_rev_simd(b"0123456789abcdef0123456789abcdef!", b','),
        None
    );
    assert!(!has_ctl_bytes(b"hello world!~"));
    assert!(has_ctl_bytes(b"hello\r\n"));
    assert!(has_ctl_bytes(b"hello\x7f"));
    assert!(!has_ctl_bytes(b"0123456789abcdef"));
    assert!(has_ctl_bytes(b"0123456789abcde\n"));
    assert!(has_ctl_bytes(b"0123456789abcdef0123456789abcdef\x7f"));
    assert!(!has_ctl_bytes(b"0123456789abcdef0123456789abcdef!"));
    assert!(has_ctl_bytes(b"0123456789abcdef\x010123456789abcdef!"));
    assert_eq!(parse_ipv4_fast("1.2.3.4"), Some(Ipv4Addr::new(1, 2, 3, 4)));
    assert_eq!(parse_ipv4_fast("0.0.0.0"), Some(Ipv4Addr::new(0, 0, 0, 0)));
    assert_eq!(
        parse_ipv4_fast("255.255.255.255"),
        Some(Ipv4Addr::new(255, 255, 255, 255))
    );
    assert_eq!(parse_ipv4_fast("1.2.3"), None);
    assert_eq!(parse_ipv4_fast("123.123.123.1234"), None);
    assert_eq!(parse_ipv4_fast("01.2.3.4"), None);
    assert_eq!(parse_ipv4_fast("256.2.3.4"), None);
    assert_eq!(parse_ipv4_fast("1.2.3.a"), None);
    assert_eq!(parse_ipv4_fast("1.2.3."), None);
    assert_eq!(parse_ipv4_fast("1.2.3.4.5"), None);
    assert_eq!(parse_ipv4_fast("1.2.3.4x"), None);
    assert_eq!(parse_ipv4_fast("1.2.3x4"), None);
    assert_eq!(parse_ipv4_fast("1.2..4"), None);
    assert_eq!(parse_ip_token("", true), None);
    assert_eq!(parse_ip_token("   ", false), None);
    assert_eq!(
        parse_ip_token("[2001:db8::1]:8443", true),
        Some(IpAddr::V6("2001:db8::1".parse().unwrap()))
    );
    assert_eq!(
        parse_ip_token("[2001:db8::1]", true),
        Some(IpAddr::V6("2001:db8::1".parse().unwrap()))
    );
    assert_eq!(parse_ip_token("[2001:db8::1]:8443", false), None);
    assert_eq!(parse_ip_token("[2001:db8::1", true), None);
    assert_eq!(parse_ip_token("[2001:db8::1]bad", true), None);
    assert_eq!(
        parse_ip_token("198.51.100.7:443", true),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
    );
    assert_eq!(parse_ip_token("198.51.100.7:notaport", true), None);
    assert_eq!(parse_ip_token("198.51.100.7:443", false), None);
    assert_eq!(
        parse_ip_token("\"::ffff:198.51.100.9\"", true),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)))
    );
    assert_eq!(
        parse_ip_token("2001:db8::2", false),
        Some(IpAddr::V6("2001:db8::2".parse().unwrap()))
    );
    assert_eq!(parse_ip_token("bad-host", true), None);
    let mut ubuf: [MaybeUninit<u8>; U64_STACK_CAP] =
        [const { MaybeUninit::uninit() }; U64_STACK_CAP];
    assert_eq!(format_u64_stack(0, &mut ubuf), "0");
    assert_eq!(format_u64_stack(7, &mut ubuf), "7");
    assert_eq!(format_u64_stack(42, &mut ubuf), "42");
    assert_eq!(format_u64_stack(100, &mut ubuf), "100");
    assert_eq!(
        format_u64_stack(u64::MAX, &mut ubuf),
        "18446744073709551615"
    );
    let mut cbuf: [MaybeUninit<u8>; CATEGORY_STACK_CAP] =
        [const { MaybeUninit::uninit() }; CATEGORY_STACK_CAP];
    assert_eq!(format_categories_stack(0, &mut cbuf), "none");
    assert_eq!(
        format_categories_stack(CATEGORY_TOR + CATEGORY_VPN + CATEGORY_ABUSE, &mut cbuf),
        "tor,vpn,abuse"
    );
    assert_eq!(normalize_request_path(""), "/");
    assert_eq!(normalize_request_path("/"), "/");
    assert_eq!(normalize_request_path("/api/v1/"), "/api/v1");
    assert_eq!(normalize_request_path("/api/v1?x=1"), "/api/v1");
    assert_eq!(normalize_request_path("/?x=1"), "/");
    assert_eq!(normalize_request_path("///"), "/");
    assert_eq!(normalize_request_path("/api/v1///?q=1"), "/api/v1");
}

#[test]
fn test_dir16_ipv4_threats_overlaps_and_allowlist() {
    let config: IpReputationConfig = IpReputationConfig::default()
        .with_threat_entries([
            IpReputationEntry::new("10.0.0.0/0", 5, CATEGORY_DATACENTER),
            IpReputationEntry::new("198.51.0.0/16", 35, CATEGORY_PROXY),
            IpReputationEntry::new("198.51.0.0/16", 55, CATEGORY_VPN),
            IpReputationEntry::new("198.51.100.0/24", 40, CATEGORY_SCANNER),
            IpReputationEntry::new("198.51.100.0/25", 90, CATEGORY_TOR),
            IpReputationEntry::new("198.51.100.128/25", 80, CATEGORY_BOTNET),
            IpReputationEntry::new("198.51.100.64/26", 70, CATEGORY_ABUSE),
            IpReputationEntry::new("203.0.113.10/32", 95, CATEGORY_TOR),
            IpReputationEntry::new("203.0.113.11/32", 95, CATEGORY_TOR),
            IpReputationEntry::new("203.0.113.12/32", 60, CATEGORY_PROXY),
            IpReputationEntry::new("203.0.113.20/32", 10, CATEGORY_TRUSTED_ALLOW),
        ])
        .with_allowlist([
            "198.51.100.5/32",
            "198.51.100.6/32",
            "198.51.100.5/32",
            "192.0.2.0/24",
            "192.0.0.0/16",
        ]);
    let plugin: IpReputationPlugin = IpReputationPlugin::compile(config).unwrap();
    let hit_slash0: IpReputationLookup = plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
    assert!(hit_slash0.get_matched());
    assert_eq!(hit_slash0.get_threat_score(), 5);
    assert_eq!(hit_slash0.get_category_flags(), CATEGORY_DATACENTER);
    let hit_16_fallback: IpReputationLookup =
        plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 200, 1)));
    assert_eq!(hit_16_fallback.get_threat_score(), 55);
    assert_eq!(
        hit_16_fallback.get_category_flags(),
        CATEGORY_DATACENTER + CATEGORY_PROXY + CATEGORY_VPN
    );
    let hit_sub_first: IpReputationLookup =
        plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
    assert_eq!(hit_sub_first.get_threat_score(), 90);
    assert_eq!(
        hit_sub_first.get_category_flags(),
        CATEGORY_DATACENTER + CATEGORY_PROXY + CATEGORY_VPN + CATEGORY_SCANNER + CATEGORY_TOR
    );
    let hit_sub_overlap: IpReputationLookup =
        plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 70)));
    assert_eq!(hit_sub_overlap.get_threat_score(), 90);
    assert_eq!(
        hit_sub_overlap.get_category_flags(),
        CATEGORY_DATACENTER
            + CATEGORY_PROXY
            + CATEGORY_VPN
            + CATEGORY_SCANNER
            + CATEGORY_TOR
            + CATEGORY_ABUSE
    );
    let hit_sub_second: IpReputationLookup =
        plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200)));
    assert_eq!(hit_sub_second.get_threat_score(), 80);
    assert_eq!(
        hit_sub_second.get_category_flags(),
        CATEGORY_DATACENTER + CATEGORY_PROXY + CATEGORY_VPN + CATEGORY_SCANNER + CATEGORY_BOTNET
    );
    let hit_adjacent_merge: IpReputationLookup =
        plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11)));
    assert_eq!(hit_adjacent_merge.get_threat_score(), 95);
    let hit_neighbor: IpReputationLookup =
        plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 12)));
    assert_eq!(hit_neighbor.get_threat_score(), 60);
    let hit_miss_in_bucket: IpReputationLookup =
        plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)));
    assert_eq!(hit_miss_in_bucket.get_threat_score(), 5);
    let allow_direct: IpReputationLookup =
        plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)));
    assert!(allow_direct.get_allowlisted());
    assert_eq!(allow_direct.get_threat_score(), 0);
    assert_eq!(allow_direct.get_category_flags(), CATEGORY_TRUSTED_ALLOW);
    let allow_mapped: IpReputationLookup =
        plugin.lookup_ip(IpAddr::V6("::ffff:198.51.100.6".parse().unwrap()));
    assert!(allow_mapped.get_allowlisted());
    let allow_flag: IpReputationLookup =
        plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20)));
    assert!(allow_flag.get_allowlisted());
    let allow_slash16: IpReputationLookup =
        plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 99, 1)));
    assert!(allow_slash16.get_allowlisted());
    let empty_plugin: IpReputationPlugin =
        IpReputationPlugin::compile(IpReputationConfig::default()).unwrap();
    let miss_empty: IpReputationLookup =
        empty_plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
    assert!(!miss_empty.get_matched());
    assert_eq!(miss_empty.get_threat_score(), 0);
    let sparse_v4: IpReputationPlugin = IpReputationPlugin::compile(
        IpReputationConfig::default()
            .with_threat_entry(IpReputationEntry::new("203.0.113.10/32", 80, CATEGORY_TOR))
            .with_threat_entry(IpReputationEntry::new(
                "255.255.255.255/32",
                99,
                CATEGORY_BOTNET,
            ))
            .with_allowlist(["198.51.100.10/32"]),
    )
    .unwrap();
    assert!(
        !sparse_v4
            .lookup_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
            .get_matched()
    );
    assert!(
        !sparse_v4
            .lookup_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 25)))
            .get_matched()
    );
    assert_eq!(
        sparse_v4
            .lookup_ip(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)))
            .get_threat_score(),
        99
    );
    assert!(
        !sparse_v4
            .lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)))
            .get_allowlisted()
    );
    assert!(
        !sparse_v4
            .lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)))
            .get_allowlisted()
    );
}

#[test]
fn test_ipv6_inline_and_radix_csr_threats_and_allowlist() {
    let inline_plugin: IpReputationPlugin = IpReputationPlugin::compile(
        IpReputationConfig::default()
            .with_threat_entries([
                IpReputationEntry::new("2001:db8:1::/48", 50, CATEGORY_VPN),
                IpReputationEntry::new("2001:db8:1::/64", 88, CATEGORY_TOR),
                IpReputationEntry::new(
                    "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
                    99,
                    CATEGORY_BOTNET,
                ),
            ])
            .with_allowlist(["2001:db8:1::1/128", "2001:db8:1::2/128"]),
    )
    .unwrap();
    assert!(
        !inline_plugin
            .lookup_ip(IpAddr::V6("2001:db7::1".parse().unwrap()))
            .get_matched()
    );
    assert!(
        inline_plugin
            .lookup_ip(IpAddr::V6("2001:db8:1::1".parse().unwrap()))
            .get_allowlisted()
    );
    assert!(
        !inline_plugin
            .lookup_ip(IpAddr::V6("2001:db8:1::3".parse().unwrap()))
            .get_allowlisted()
    );
    let v6_sub: IpReputationLookup =
        inline_plugin.lookup_ip(IpAddr::V6("2001:db8:1::3".parse().unwrap()));
    assert_eq!(v6_sub.get_threat_score(), 88);
    assert_eq!(v6_sub.get_category_flags(), CATEGORY_VPN | CATEGORY_TOR);
    let v6_parent: IpReputationLookup =
        inline_plugin.lookup_ip(IpAddr::V6("2001:db8:1:1::1".parse().unwrap()));
    assert_eq!(v6_parent.get_threat_score(), 50);
    assert_eq!(v6_parent.get_category_flags(), CATEGORY_VPN);
    assert!(
        !inline_plugin
            .lookup_ip(IpAddr::V6("2001:db8:2::1".parse().unwrap()))
            .get_matched()
    );
    assert_eq!(
        inline_plugin
            .lookup_ip(IpAddr::V6(
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()
            ))
            .get_threat_score(),
        99
    );
    let mut cfg: IpReputationConfig = IpReputationConfig::default();
    for i in 0u16..12u16 {
        cfg = cfg.with_threat_entry(IpReputationEntry::new(
            format!("2001:db8:{i:x}::/48"),
            40 + (i as u8),
            CATEGORY_PROXY,
        ));
    }
    cfg = cfg.with_threat_entry(IpReputationEntry::new("2400::/7", 75, CATEGORY_DATACENTER));
    let mut allow_v6: Vec<String> = Vec::new();
    for i in 0u16..10u16 {
        allow_v6.push(format!("2600:100:{i:x}::/48"));
    }
    allow_v6.push("2a00::/7".to_owned());
    allow_v6.push("::/0".to_owned());
    let mut allow_v6_no_all: Vec<String> = Vec::new();
    for i in 0u16..10u16 {
        allow_v6_no_all.push(format!("2600:100:{i:x}::/48"));
    }
    allow_v6_no_all.push("2a00::/7".to_owned());
    let radix_plugin: IpReputationPlugin =
        IpReputationPlugin::compile(cfg.clone().with_allowlist(allow_v6_no_all)).unwrap();
    let hit_radix: IpReputationLookup =
        radix_plugin.lookup_ip(IpAddr::V6("2001:db8:5::1".parse().unwrap()));
    assert_eq!(hit_radix.get_threat_score(), 45);
    assert!(
        !radix_plugin
            .lookup_ip(IpAddr::V6("2001:db8:ff::1".parse().unwrap()))
            .get_matched()
    );
    assert!(
        !radix_plugin
            .lookup_ip(IpAddr::V6("2000::1".parse().unwrap()))
            .get_matched()
    );
    let hit_multi8: IpReputationLookup =
        radix_plugin.lookup_ip(IpAddr::V6("2500::1".parse().unwrap()));
    assert_eq!(hit_multi8.get_threat_score(), 75);
    assert!(
        radix_plugin
            .lookup_ip(IpAddr::V6("2600:100:3::1".parse().unwrap()))
            .get_allowlisted()
    );
    assert!(
        !radix_plugin
            .lookup_ip(IpAddr::V6("2600:100:ff::1".parse().unwrap()))
            .get_allowlisted()
    );
    assert!(
        radix_plugin
            .lookup_ip(IpAddr::V6("2b00::1".parse().unwrap()))
            .get_allowlisted()
    );
    assert!(
        !radix_plugin
            .lookup_ip(IpAddr::V6("2c00::1".parse().unwrap()))
            .get_allowlisted()
    );
    let full_v6_plugin: IpReputationPlugin =
        IpReputationPlugin::compile(cfg.with_allowlist(allow_v6)).unwrap();
    assert!(
        full_v6_plugin
            .lookup_ip(IpAddr::V6("fe80::1".parse().unwrap()))
            .get_allowlisted()
    );
    let empty_v6: IpReputationPlugin =
        IpReputationPlugin::compile(IpReputationConfig::default()).unwrap();
    assert!(
        !empty_v6
            .lookup_ip(IpAddr::V6("2001:db8::1".parse().unwrap()))
            .get_matched()
    );
}

#[test]
fn test_proxy_peeling_and_path_exclusions() {
    let plugin: IpReputationPlugin = IpReputationPlugin::compile(
        IpReputationConfig::default()
            .with_trusted_proxies(["10.0.0.0/8", "172.16.0.0/12"])
            .with_max_trusted_hops(2)
            .with_threat_entries([
                IpReputationEntry::new("198.51.100.50/32", 90, CATEGORY_TOR),
                IpReputationEntry::new("198.51.100.51/32", 30, CATEGORY_DATACENTER),
                IpReputationEntry::new("203.0.113.77/32", 65, CATEGORY_VPN),
            ])
            .with_excluded_paths(["/healthz", "/metrics/"])
            .with_excluded_prefixes(["/static/", "/public"]),
    )
    .unwrap();
    let trusted_peer: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    let untrusted_peer: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)));
    let mut ctx_xff: Context = make_ctx("/api", Method::Get);
    push_req_header(
        &mut ctx_xff,
        "x-forwarded-for",
        "1.1.1.1, 198.51.100.50, 172.16.0.2",
    );
    assert!(
        plugin
            .evaluate_request_sync(trusted_peer, &mut ctx_xff)
            .is_none()
    );
    let sum_xff: IpReputationSummary = IpReputationPlugin::summary(&ctx_xff).unwrap();
    assert_eq!(
        sum_xff.get_client_ip(),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)))
    );
    assert!(sum_xff.get_via_proxy());
    assert_eq!(sum_xff.get_action(), IpReputationAction::Block);
    let mut ctx_hops: Context = make_ctx("/api", Method::Get);
    push_req_header(
        &mut ctx_hops,
        "x-forwarded-for",
        "198.51.100.50, 10.0.0.2, 10.0.0.3",
    );
    assert_eq!(
        plugin.evaluate_request_sync(trusted_peer, &mut ctx_hops),
        Some(Status::Continue)
    );
    assert_eq!(
        IpReputationPlugin::summary(&ctx_hops)
            .unwrap()
            .get_client_ip(),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
    );
    let mut ctx_xff_only_trusted: Context = make_ctx("/api", Method::Get);
    push_req_header(&mut ctx_xff_only_trusted, "x-forwarded-for", "10.0.0.2");
    assert_eq!(
        plugin.evaluate_request_sync(trusted_peer, &mut ctx_xff_only_trusted),
        Some(Status::Continue)
    );
    assert_eq!(
        IpReputationPlugin::summary(&ctx_xff_only_trusted)
            .unwrap()
            .get_client_ip(),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
    );
    let mut ctx_xff_bad: Context = make_ctx("/api", Method::Get);
    push_req_header(
        &mut ctx_xff_bad,
        "x-forwarded-for",
        "198.51.100.50, bad-token, ",
    );
    assert_eq!(
        plugin.evaluate_request_sync(trusted_peer, &mut ctx_xff_bad),
        Some(Status::Continue)
    );
    assert_eq!(
        IpReputationPlugin::summary(&ctx_xff_bad)
            .unwrap()
            .get_client_ip(),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
    );
    let mut ctx_fwd: Context = make_ctx("/api", Method::Get);
    pad_request_headers(&mut ctx_fwd, 20);
    push_req_header(
        &mut ctx_fwd,
        "forwarded",
        "proto=https;for=\"[2001:db8::9]:8443\", for=203.0.113.77;proto=https, for=10.0.0.5",
    );
    assert!(
        plugin
            .evaluate_request_sync(trusted_peer, &mut ctx_fwd)
            .is_none()
    );
    assert_eq!(
        IpReputationPlugin::summary(&ctx_fwd)
            .unwrap()
            .get_client_ip(),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)))
    );
    let mut ctx_fwd_bad: Context = make_ctx("/api", Method::Get);
    push_req_header(
        &mut ctx_fwd_bad,
        "forwarded",
        "proto=https, for=unknown, ; ",
    );
    assert_eq!(
        plugin.evaluate_request_sync(trusted_peer, &mut ctx_fwd_bad),
        Some(Status::Continue)
    );
    let mut ctx_fwd_only_trusted: Context = make_ctx("/api", Method::Get);
    push_req_header(&mut ctx_fwd_only_trusted, "forwarded", "for=10.0.0.4");
    assert_eq!(
        plugin.evaluate_request_sync(trusted_peer, &mut ctx_fwd_only_trusted),
        Some(Status::Continue)
    );
    let mut ctx_fwd_hops: Context = make_ctx("/api", Method::Get);
    push_req_header(
        &mut ctx_fwd_hops,
        "forwarded",
        "for=198.51.100.50, for=10.0.0.4, for=10.0.0.5",
    );
    assert_eq!(
        plugin.evaluate_request_sync(trusted_peer, &mut ctx_fwd_hops),
        Some(Status::Continue)
    );
    assert_eq!(
        IpReputationPlugin::summary(&ctx_fwd_hops)
            .unwrap()
            .get_client_ip(),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)))
    );
    let mut ctx_xri: Context = make_ctx("/api", Method::Get);
    push_req_header(&mut ctx_xri, "x-real-ip", "198.51.100.51");
    assert_eq!(
        plugin.evaluate_request_sync(trusted_peer, &mut ctx_xri),
        Some(Status::Continue)
    );
    let sum_xri: IpReputationSummary = IpReputationPlugin::summary(&ctx_xri).unwrap();
    assert_eq!(sum_xri.get_action(), IpReputationAction::TagOnly);
    assert!(sum_xri.get_via_proxy());
    assert_eq!(
        ctx_xri
            .get_request()
            .get_headers()
            .get(HEADER_X_IP_REPUTATION_SCORE)
            .unwrap()
            .front()
            .unwrap(),
        "30"
    );
    assert_eq!(
        ctx_xri
            .get_request()
            .get_headers()
            .get(HEADER_X_IP_REPUTATION_CATEGORIES)
            .unwrap()
            .front()
            .unwrap(),
        "datacenter"
    );
    let mut ctx_xri_bad: Context = make_ctx("/api", Method::Get);
    push_req_header(&mut ctx_xri_bad, "x-real-ip", "not-an-ip");
    assert_eq!(
        plugin.evaluate_request_sync(trusted_peer, &mut ctx_xri_bad),
        Some(Status::Continue)
    );
    assert!(
        !IpReputationPlugin::summary(&ctx_xri_bad)
            .unwrap()
            .get_via_proxy()
    );
    let mut ctx_untrusted: Context = make_ctx("/api", Method::Get);
    push_req_header(&mut ctx_untrusted, "x-forwarded-for", "8.8.8.8");
    assert!(
        plugin
            .evaluate_request_sync(untrusted_peer, &mut ctx_untrusted)
            .is_none()
    );
    assert!(
        !IpReputationPlugin::summary(&ctx_untrusted)
            .unwrap()
            .get_via_proxy()
    );
    let mut ctx_no_peer: Context = make_ctx("/api", Method::Get);
    assert_eq!(
        plugin.evaluate_request_sync(None, &mut ctx_no_peer),
        Some(Status::Continue)
    );
    assert_eq!(
        IpReputationPlugin::summary(&ctx_no_peer)
            .unwrap()
            .get_client_ip(),
        None
    );
    let mut ctx_excl_exact: Context = make_ctx("/healthz", Method::Get);
    assert_eq!(
        plugin.evaluate_request_sync(untrusted_peer, &mut ctx_excl_exact),
        Some(Status::Continue)
    );
    assert!(
        IpReputationPlugin::summary(&ctx_excl_exact)
            .unwrap()
            .get_bypassed()
    );
    let mut ctx_excl_pref: Context = make_ctx("/static/app.js", Method::Get);
    assert_eq!(
        plugin.evaluate_request_sync(untrusted_peer, &mut ctx_excl_pref),
        Some(Status::Continue)
    );
    assert!(
        IpReputationPlugin::summary(&ctx_excl_pref)
            .unwrap()
            .get_bypassed()
    );
    let mut ctx_pref_boundary: Context = make_ctx("/static2/app.js", Method::Get);
    assert!(
        plugin
            .evaluate_request_sync(untrusted_peer, &mut ctx_pref_boundary)
            .is_none()
    );
    let mut ctx_short_miss: Context = make_ctx("/a", Method::Get);
    assert!(
        plugin
            .evaluate_request_sync(untrusted_peer, &mut ctx_short_miss)
            .is_none()
    );
    let mut ctx_root_miss: Context = make_ctx("/", Method::Get);
    assert!(
        plugin
            .evaluate_request_sync(untrusted_peer, &mut ctx_root_miss)
            .is_none()
    );
    let no_fwd_plugin: IpReputationPlugin = IpReputationPlugin::compile(
        IpReputationConfig::default()
            .with_trusted_proxies(["10.0.0.0/8"])
            .with_trust_forwarded_header(false)
            .with_trust_x_real_ip(false)
            .with_threat_entry(IpReputationEntry::new("198.51.100.50/32", 90, CATEGORY_TOR)),
    )
    .unwrap();
    let mut ctx_nofwd: Context = make_ctx("/api", Method::Get);
    push_req_header(&mut ctx_nofwd, "forwarded", "for=198.51.100.50");
    push_req_header(&mut ctx_nofwd, "x-real-ip", "198.51.100.50");
    assert_eq!(
        no_fwd_plugin.evaluate_request_sync(trusted_peer, &mut ctx_nofwd),
        Some(Status::Continue)
    );
    let mut large_exact: Vec<String> = Vec::new();
    for i in 0..12 {
        large_exact.push(format!("/exempt-{i}"));
    }
    large_exact.push("/".to_owned());
    let large_excl_plugin: IpReputationPlugin = IpReputationPlugin::compile(
        IpReputationConfig::default()
            .with_threat_entry(IpReputationEntry::new("198.51.100.50/32", 90, CATEGORY_TOR))
            .with_excluded_paths(large_exact),
    )
    .unwrap();
    let mut ctx_r: Context = make_ctx("/", Method::Get);
    assert_eq!(
        large_excl_plugin.evaluate_request_sync(untrusted_peer, &mut ctx_r),
        Some(Status::Continue)
    );
    let mut ctx_h: Context = make_ctx("/exempt-7", Method::Get);
    assert_eq!(
        large_excl_plugin.evaluate_request_sync(untrusted_peer, &mut ctx_h),
        Some(Status::Continue)
    );
    let mut ctx_m: Context = make_ctx("/exempt-99", Method::Get);
    assert!(
        large_excl_plugin
            .evaluate_request_sync(untrusted_peer, &mut ctx_m)
            .is_none()
    );
    let root_pref_plugin: IpReputationPlugin = IpReputationPlugin::compile(
        IpReputationConfig::default()
            .with_threat_entry(IpReputationEntry::new("198.51.100.50/32", 90, CATEGORY_TOR))
            .with_excluded_prefixes(["/"]),
    )
    .unwrap();
    let mut ctx_rp: Context = make_ctx("/anything", Method::Get);
    assert_eq!(
        root_pref_plugin.evaluate_request_sync(untrusted_peer, &mut ctx_rp),
        Some(Status::Continue)
    );
    assert!(IpReputationPlugin::summary(&ctx_rp).unwrap().get_bypassed());
    let disabled_plugin: IpReputationPlugin = IpReputationPlugin::compile(
        IpReputationConfig::default()
            .with_enabled(false)
            .with_threat_entry(IpReputationEntry::new("198.51.100.50/32", 90, CATEGORY_TOR)),
    )
    .unwrap();
    let mut ctx_dis: Context = make_ctx("/api", Method::Get);
    assert_eq!(
        disabled_plugin.evaluate_request_sync(untrusted_peer, &mut ctx_dis),
        Some(Status::Continue)
    );
    assert!(
        IpReputationPlugin::summary(&ctx_dis)
            .unwrap()
            .get_bypassed()
    );
}

#[test]
fn test_actions_tagging_monitor_response_header_and_slot_reuse() {
    let plugin: IpReputationPlugin = IpReputationPlugin::compile(
        IpReputationConfig::default()
            .with_score_thresholds(20, 50, 80)
            .with_category_actions(CATEGORY_DATACENTER, CATEGORY_VPN, CATEGORY_TOR)
            .with_threat_entries([
                IpReputationEntry::new("198.51.100.1/32", 10, 0),
                IpReputationEntry::new("198.51.100.2/32", 25, 0),
                IpReputationEntry::new("198.51.100.3/32", 55, CATEGORY_PROXY),
                IpReputationEntry::new("198.51.100.4/32", 85, CATEGORY_ABUSE),
                IpReputationEntry::new("198.51.100.5/32", 0, CATEGORY_TOR),
                IpReputationEntry::new("198.51.100.6/32", 0, CATEGORY_VPN),
                IpReputationEntry::new("198.51.100.7/32", 0, CATEGORY_DATACENTER),
            ])
            .with_allowlist(["198.51.100.9/32"])
            .with_emit_action_header(true),
    )
    .unwrap();
    assert_eq!(plugin.decide_action(0, 0), IpReputationAction::Allow);
    assert_eq!(plugin.decide_action(10, 0), IpReputationAction::Allow);
    assert_eq!(plugin.decide_action(20, 0), IpReputationAction::TagOnly);
    assert_eq!(plugin.decide_action(50, 0), IpReputationAction::Challenge);
    assert_eq!(plugin.decide_action(80, 0), IpReputationAction::Block);
    assert_eq!(
        plugin.decide_action(0, CATEGORY_DATACENTER),
        IpReputationAction::TagOnly
    );
    assert_eq!(
        plugin.decide_action(0, CATEGORY_VPN),
        IpReputationAction::Challenge
    );
    assert_eq!(
        plugin.decide_action(0, CATEGORY_TOR),
        IpReputationAction::Block
    );
    let ip1: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
    let ip2: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)));
    let ip4: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)));
    let ip7: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
    let ip9: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)));
    let mut ctx: Context = make_ctx("/api", Method::Get);
    assert_eq!(plugin.apply_response_sync(&mut ctx), Status::Continue);
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_X_IP_REPUTATION_ACTION)
            .unwrap()
            .front()
            .unwrap(),
        "allow"
    );
    assert_eq!(
        plugin.evaluate_request_sync(ip1, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(plugin.apply_response_sync(&mut ctx), Status::Continue);
    assert_eq!(
        plugin.evaluate_request_sync(ip2, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ctx.get_request()
            .get_headers()
            .get(HEADER_X_IP_REPUTATION_CATEGORIES)
            .unwrap()
            .front()
            .unwrap(),
        "none"
    );
    assert_eq!(
        plugin.evaluate_request_sync(ip7, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ctx.get_request()
            .get_headers()
            .get(HEADER_X_IP_REPUTATION_CATEGORIES)
            .unwrap()
            .front()
            .unwrap(),
        "datacenter"
    );
    assert_eq!(plugin.apply_response_sync(&mut ctx), Status::Continue);
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_X_IP_REPUTATION_ACTION)
            .unwrap()
            .front()
            .unwrap(),
        "tag"
    );
    assert_eq!(
        plugin.evaluate_request_sync(ip9, &mut ctx),
        Some(Status::Continue)
    );
    assert!(IpReputationPlugin::summary(&ctx).unwrap().get_allowlisted());
    pad_request_headers(&mut ctx, 20);
    pad_response_headers(&mut ctx, 20);
    pad_context_attrs(&mut ctx, 20);
    assert_eq!(
        plugin.evaluate_request_sync(ip7, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        IpReputationPlugin::summary(&ctx).unwrap().get_action(),
        IpReputationAction::TagOnly
    );
    assert_eq!(plugin.apply_response_sync(&mut ctx), Status::Continue);
    let mut ctx_large_fresh: Context = make_ctx("/api", Method::Get);
    pad_request_headers(&mut ctx_large_fresh, 20);
    pad_response_headers(&mut ctx_large_fresh, 20);
    pad_context_attrs(&mut ctx_large_fresh, 20);
    assert_eq!(IpReputationPlugin::summary(&ctx_large_fresh), None);
    assert_eq!(
        plugin.evaluate_request_sync(ip7, &mut ctx_large_fresh),
        Some(Status::Continue)
    );
    assert_eq!(
        plugin.apply_response_sync(&mut ctx_large_fresh),
        Status::Continue
    );
    let mon_plugin: IpReputationPlugin = IpReputationPlugin::compile(
        IpReputationConfig::monitor_audit().with_threat_entry(IpReputationEntry::new(
            "198.51.100.4/32",
            95,
            CATEGORY_TOR,
        )),
    )
    .unwrap();
    let mut ctx_mon: Context = make_ctx("/api", Method::Get);
    assert_eq!(
        mon_plugin.evaluate_request_sync(ip4, &mut ctx_mon),
        Some(Status::Continue)
    );
    let sum_mon: IpReputationSummary = IpReputationPlugin::summary(&ctx_mon).unwrap();
    assert!(sum_mon.get_monitored());
    assert_eq!(sum_mon.diagnostic_label(), "monitor");
    assert_eq!(
        mon_plugin.apply_response_sync(&mut ctx_mon),
        Status::Continue
    );
    assert_eq!(
        ctx_mon
            .get_response()
            .get_headers()
            .get(HEADER_X_IP_REPUTATION_ACTION)
            .unwrap()
            .front()
            .unwrap(),
        "monitor"
    );
    assert_eq!(mon_plugin.stats().get_monitored(), 1);
    let quiet_plugin: IpReputationPlugin =
        IpReputationPlugin::compile(IpReputationConfig::default().with_emit_action_header(false))
            .unwrap();
    let mut ctx_q: Context = make_ctx("/api", Method::Get);
    assert_eq!(
        quiet_plugin.apply_response_sync(&mut ctx_q),
        Status::Continue
    );
    assert!(
        !ctx_q
            .get_response()
            .get_headers()
            .contains_key(HEADER_X_IP_REPUTATION_ACTION)
    );
    let snap: IpReputationStatsSnapshot = plugin.stats();
    assert!(snap.get_total_requests() >= 5);
    assert!(snap.get_tagged() >= 3);
    assert!(snap.get_allowlisted() >= 1);
    plugin.reset_stats();
    assert_eq!(plugin.stats().get_total_requests(), 0);
}

#[tokio::test]
async fn test_wire_emission_h1_head_and_h2_fallback() {
    let plugin_429: IpReputationPlugin = IpReputationPlugin::compile(
        IpReputationConfig::default()
            .with_emit_action_header(true)
            .with_challenge_response(IpReputationChallengeStatus::TooManyRequests, 45)
            .with_threat_entries([
                IpReputationEntry::new("198.51.100.10/32", 65, CATEGORY_VPN),
                IpReputationEntry::new("198.51.100.11/32", 95, CATEGORY_TOR),
            ]),
    )
    .unwrap();
    let plugin_403_chal: IpReputationPlugin = IpReputationPlugin::compile(
        IpReputationConfig::default()
            .with_emit_action_header(false)
            .with_challenge_response(IpReputationChallengeStatus::Forbidden, 30)
            .with_threat_entries([
                IpReputationEntry::new("198.51.100.10/32", 65, CATEGORY_VPN),
                IpReputationEntry::new("198.51.100.11/32", 95, CATEGORY_TOR),
            ]),
    )
    .unwrap();
    let ip_chal: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
    let ip_blk: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)));
    let (mut s1, mut c1): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_chal: Context = make_ctx("/api", Method::Get);
    assert!(
        plugin_429
            .evaluate_request_sync(ip_chal, &mut ctx_chal)
            .is_none()
    );
    let p1: PendingWireAction = take_pending_wire(&mut ctx_chal).unwrap();
    plugin_429
        .emit_pending_wire(&mut s1, &mut ctx_chal, p1)
        .await
        .unwrap();
    drop(s1);
    let mut buf1: Vec<u8> = Vec::new();
    c1.read_to_end(&mut buf1).await.unwrap();
    let wire1: String = String::from_utf8(buf1).unwrap();
    assert!(wire1.starts_with("HTTP/1.1 429 Too Many Requests\r\n"));
    assert!(wire1.contains("retry-after: 45\r\n"));
    assert!(wire1.contains("x-ip-reputation-action: challenge\r\n"));
    assert!(wire1.contains("ip_reputation_challenge"));
    let (mut s2, mut c2): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_chal_head: Context = make_ctx("/api", Method::Head);
    ctx_chal_head
        .get_mut_request()
        .set_version(HttpVersion::Http1_0);
    assert!(
        plugin_429
            .evaluate_request_sync(ip_chal, &mut ctx_chal_head)
            .is_none()
    );
    let p2: PendingWireAction = take_pending_wire(&mut ctx_chal_head).unwrap();
    plugin_429
        .emit_pending_wire(&mut s2, &mut ctx_chal_head, p2)
        .await
        .unwrap();
    drop(s2);
    let mut buf2: Vec<u8> = Vec::new();
    c2.read_to_end(&mut buf2).await.unwrap();
    let wire2: String = String::from_utf8(buf2).unwrap();
    assert!(wire2.ends_with("\r\n\r\n"));
    assert!(!wire2.contains("ip_reputation_challenge"));
    let (mut s3, mut c3): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_blk: Context = make_ctx("/api", Method::Get);
    assert!(
        plugin_429
            .evaluate_request_sync(ip_blk, &mut ctx_blk)
            .is_none()
    );
    let p3: PendingWireAction = take_pending_wire(&mut ctx_blk).unwrap();
    plugin_429
        .emit_pending_wire(&mut s3, &mut ctx_blk, p3)
        .await
        .unwrap();
    drop(s3);
    let mut buf3: Vec<u8> = Vec::new();
    c3.read_to_end(&mut buf3).await.unwrap();
    let wire3: String = String::from_utf8(buf3).unwrap();
    assert!(wire3.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(wire3.contains("x-ip-reputation-action: block\r\n"));
    assert!(wire3.contains("ip_reputation_blocked"));
    let (mut s4, mut c4): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_blk_head: Context = make_ctx("/api", Method::Head);
    assert!(
        plugin_429
            .evaluate_request_sync(ip_blk, &mut ctx_blk_head)
            .is_none()
    );
    let p4: PendingWireAction = take_pending_wire(&mut ctx_blk_head).unwrap();
    plugin_429
        .emit_pending_wire(&mut s4, &mut ctx_blk_head, p4)
        .await
        .unwrap();
    drop(s4);
    let mut buf4: Vec<u8> = Vec::new();
    c4.read_to_end(&mut buf4).await.unwrap();
    let wire4: String = String::from_utf8(buf4).unwrap();
    assert!(wire4.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(wire4.ends_with("\r\n\r\n"));
    let (mut s5, _c5): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_h2_c: Context = make_ctx("/api", Method::Get);
    ctx_h2_c.get_mut_request().set_version(HttpVersion::Http2);
    let _: Result<(), ResponseError> = plugin_429
        .emit_pending_wire(&mut s5, &mut ctx_h2_c, PendingWireAction::Challenge)
        .await;
    assert_eq!(ctx_h2_c.get_response().get_status_code(), 429);
    let mut ctx_h2_ch: Context = make_ctx("/api", Method::Head);
    ctx_h2_ch.get_mut_request().set_version(HttpVersion::Http2);
    let _: Result<(), ResponseError> = plugin_403_chal
        .emit_pending_wire(&mut s5, &mut ctx_h2_ch, PendingWireAction::Challenge)
        .await;
    assert_eq!(ctx_h2_ch.get_response().get_status_code(), 403);
    let mut ctx_h2_b: Context = make_ctx("/api", Method::Get);
    ctx_h2_b.get_mut_request().set_version(HttpVersion::Http2);
    let _: Result<(), ResponseError> = plugin_429
        .emit_pending_wire(&mut s5, &mut ctx_h2_b, PendingWireAction::Block)
        .await;
    assert_eq!(ctx_h2_b.get_response().get_status_code(), 403);
    let mut ctx_h2_bh: Context = make_ctx("/api", Method::Head);
    ctx_h2_bh.get_mut_request().set_version(HttpVersion::Http2);
    let _: Result<(), ResponseError> = plugin_403_chal
        .emit_pending_wire(&mut s5, &mut ctx_h2_bh, PendingWireAction::Block)
        .await;
    assert_eq!(ctx_h2_bh.get_response().get_status_code(), 403);
    let mut ctx_slot_large: Context = make_ctx("/api", Method::Get);
    pad_context_attrs(&mut ctx_slot_large, 20);
    assert_eq!(take_pending_wire(&mut ctx_slot_large), None);
    store_pending_wire(&mut ctx_slot_large, PendingWireAction::Block);
    assert_eq!(
        take_pending_wire(&mut ctx_slot_large),
        Some(PendingWireAction::Block)
    );
    store_pending_wire(&mut ctx_slot_large, PendingWireAction::Challenge);
    assert_eq!(
        take_pending_wire(&mut ctx_slot_large),
        Some(PendingWireAction::Challenge)
    );
    let mut ctx_slot_small: Context = make_ctx("/api", Method::Get);
    assert_eq!(take_pending_wire(&mut ctx_slot_small), None);
    store_pending_wire(&mut ctx_slot_small, PendingWireAction::Block);
    assert_eq!(
        take_pending_wire(&mut ctx_slot_small),
        Some(PendingWireAction::Block)
    );
    store_pending_wire(&mut ctx_slot_small, PendingWireAction::Challenge);
    assert_eq!(
        take_pending_wire(&mut ctx_slot_small),
        Some(PendingWireAction::Challenge)
    );

    let mut dense_threats: Vec<IpReputationEntry> = Vec::new();
    let mut dense_bools: Vec<String> = Vec::new();
    for i in 0u8..10u8 {
        let oct: u8 = i * 2 + 2;
        dense_threats.push(IpReputationEntry::new(
            format!("198.51.{oct}.0/24"),
            60,
            CATEGORY_PROXY,
        ));
        dense_bools.push(format!("198.52.{oct}.0/24"));
    }
    let dense_plugin: IpReputationPlugin = IpReputationPlugin::compile(
        IpReputationConfig::default()
            .with_threat_entries(dense_threats)
            .with_allowlist(dense_bools),
    )
    .unwrap();
    let dense_hit: IpReputationLookup =
        dense_plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 10, 5)));
    assert_eq!(dense_hit.get_threat_score(), 60);
    let dense_gap: IpReputationLookup =
        dense_plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 11, 5)));
    assert_eq!(dense_gap.get_threat_score(), 0);
    let dense_before: IpReputationLookup =
        dense_plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 0, 5)));
    assert_eq!(dense_before.get_threat_score(), 0);
    let dense_allow_hit: IpReputationLookup =
        dense_plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 52, 10, 5)));
    assert!(dense_allow_hit.get_allowlisted());
    let dense_allow_miss: IpReputationLookup =
        dense_plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 52, 11, 5)));
    assert!(!dense_allow_miss.get_allowlisted());
    let dense_allow_before: IpReputationLookup =
        dense_plugin.lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 52, 0, 5)));
    assert!(!dense_allow_before.get_allowlisted());

    let empty_excl: CompiledPathExclusions = compile_path_exclusions(&[], &[]).unwrap();
    assert!(!is_path_excluded(&empty_excl, "/api"));

    let mut hdrs_tag: RequestHeaders = RequestHeaders::default();
    set_reputation_tag_headers(&mut hdrs_tag, "10", "tor");
    assert_eq!(
        hdrs_tag
            .get(HEADER_X_IP_REPUTATION_SCORE)
            .and_then(VecDeque::front)
            .map(String::as_str),
        Some("10")
    );
    set_reputation_tag_headers(&mut hdrs_tag, "10", "proxy");
    assert_eq!(
        hdrs_tag
            .get(HEADER_X_IP_REPUTATION_CATEGORIES)
            .and_then(VecDeque::front)
            .map(String::as_str),
        Some("proxy")
    );
    let mut hdrs_only_score: RequestHeaders = RequestHeaders::default();
    hdrs_only_score.insert(HEADER_X_IP_REPUTATION_SCORE.to_owned(), VecDeque::new());
    set_reputation_tag_headers(&mut hdrs_only_score, "20", "vpn");
    assert_eq!(
        hdrs_only_score
            .get(HEADER_X_IP_REPUTATION_SCORE)
            .and_then(VecDeque::front)
            .map(String::as_str),
        Some("20")
    );
    let mut hdrs_only_cat: RequestHeaders = RequestHeaders::default();
    hdrs_only_cat.insert(
        HEADER_X_IP_REPUTATION_CATEGORIES.to_owned(),
        VecDeque::from(["bot".to_owned()]),
    );
    set_reputation_tag_headers(&mut hdrs_only_cat, "30", "bot");
    assert_eq!(
        hdrs_only_cat
            .get(HEADER_X_IP_REPUTATION_SCORE)
            .and_then(VecDeque::front)
            .map(String::as_str),
        Some("30")
    );
    let mut hdrs_unrelated: RequestHeaders = RequestHeaders::default();
    hdrs_unrelated.insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    set_reputation_tag_headers(&mut hdrs_unrelated, "40", "tor");
    assert_eq!(
        hdrs_unrelated
            .get(HEADER_X_IP_REPUTATION_SCORE)
            .and_then(VecDeque::front)
            .map(String::as_str),
        Some("40")
    );
    let mut hdrs_large_tag: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        hdrs_large_tag.insert(format!("x-t-{i}"), VecDeque::from(["1".to_owned()]));
    }
    set_reputation_tag_headers(&mut hdrs_large_tag, "50", "proxy");
    assert_eq!(
        hdrs_large_tag
            .get(HEADER_X_IP_REPUTATION_SCORE)
            .and_then(VecDeque::front)
            .map(String::as_str),
        Some("50")
    );
    let mut resp_in_place: Response = Response::default();
    resp_in_place
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    set_response_header_in_place(&mut resp_in_place, "x-empty", "v1");
    set_response_header_in_place(&mut resp_in_place, "x-empty", "v1");
    set_response_header_in_place(&mut resp_in_place, "x-empty", "v2");
    assert_eq!(
        resp_in_place.try_get_header_back("x-empty").as_deref(),
        Some("v2")
    );
    for i in 0..20usize {
        resp_in_place.set_header(format!("x-rp-{i}"), "1");
    }
    set_response_header_in_place(&mut resp_in_place, "x-empty", "v3");
    assert_eq!(
        resp_in_place.try_get_header_back("x-empty").as_deref(),
        Some("v3")
    );
    let mut small_req_hdrs: RequestHeaders = RequestHeaders::default();
    small_req_hdrs.insert("x-k".to_owned(), VecDeque::new());
    set_request_header_in_place(&mut small_req_hdrs, "x-k", "a");
    set_request_header_in_place(&mut small_req_hdrs, "x-k", "a");
    set_request_header_in_place(&mut small_req_hdrs, "x-k", "b");
    set_request_header_in_place(&mut small_req_hdrs, "x-new", "c");
    assert_eq!(
        small_req_hdrs
            .get("x-k")
            .and_then(VecDeque::front)
            .map(String::as_str),
        Some("b")
    );
}

#[tokio::test]
async fn test_global_hooks_and_lifecycle() {
    assert!(!IpReputationPlugin::is_initialized());
    assert!(IpReputationPlugin::get().is_none());
    assert!(IpReputationPlugin::global_stats().is_none());
    IpReputationPlugin::reset_global_stats();
    let (mut s_uninit, _c_uninit): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_u: Context = make_ctx("/api", Method::Get);
    assert_eq!(
        IpReputationRequestHook::try_handle_sync(&mut s_uninit, &mut ctx_u),
        Some(Status::Continue)
    );
    let req_h_u: IpReputationRequestHook =
        IpReputationRequestHook::new(&mut s_uninit, &mut ctx_u).await;
    assert_eq!(
        req_h_u.handle(&mut s_uninit, &mut ctx_u).await,
        Status::Continue
    );
    assert_eq!(
        IpReputationResponseHook::try_handle_sync(&mut s_uninit, &mut ctx_u),
        Some(Status::Continue)
    );
    let resp_h_u: IpReputationResponseHook =
        IpReputationResponseHook::new(&mut s_uninit, &mut ctx_u).await;
    assert_eq!(
        resp_h_u.handle(&mut s_uninit, &mut ctx_u).await,
        Status::Continue
    );
    let _global: IpReputationPlugin = IpReputationPlugin::init(
        IpReputationConfig::default()
            .with_emit_action_header(true)
            .with_trusted_proxies(["127.0.0.1/32"])
            .with_threat_entry(IpReputationEntry::new("198.51.100.99/32", 95, CATEGORY_TOR)),
    )
    .unwrap();
    assert!(IpReputationPlugin::is_initialized());
    assert!(IpReputationPlugin::get().is_some());
    assert_eq!(
        IpReputationPlugin::init_preset(IpReputationPreset::MonitorAudit).unwrap_err(),
        IpReputationError::AlreadyInitialized
    );
    let (mut s_ok, _c_ok): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_ok: Context = make_ctx("/api", Method::Get);
    assert_eq!(
        IpReputationRequestHook::try_handle_sync(&mut s_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    let req_h_ok: IpReputationRequestHook =
        IpReputationRequestHook::new(&mut s_ok, &mut ctx_ok).await;
    assert_eq!(
        req_h_ok.handle(&mut s_ok, &mut ctx_ok).await,
        Status::Continue
    );
    assert_eq!(
        IpReputationResponseHook::try_handle_sync(&mut s_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    let resp_h_ok: IpReputationResponseHook =
        IpReputationResponseHook::new(&mut s_ok, &mut ctx_ok).await;
    assert_eq!(
        resp_h_ok.handle(&mut s_ok, &mut ctx_ok).await,
        Status::Continue
    );
    let (mut s_blk, mut c_blk): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_b1: Context = make_ctx("/api", Method::Get);
    push_req_header(&mut ctx_b1, "x-forwarded-for", "198.51.100.99");
    assert_eq!(
        IpReputationRequestHook::try_handle_sync(&mut s_blk, &mut ctx_b1),
        None
    );
    let req_h_b1: IpReputationRequestHook =
        IpReputationRequestHook::new(&mut s_blk, &mut ctx_b1).await;
    assert_eq!(
        req_h_b1.handle(&mut s_blk, &mut ctx_b1).await,
        Status::Reject
    );
    drop(s_blk);
    let mut out1: Vec<u8> = Vec::new();
    c_blk.read_to_end(&mut out1).await.unwrap();
    assert!(
        String::from_utf8(out1)
            .unwrap()
            .starts_with("HTTP/1.1 403 Forbidden\r\n")
    );
    let (mut s_blk2, mut c_blk2): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_b2: Context = make_ctx("/api", Method::Get);
    push_req_header(&mut ctx_b2, "x-forwarded-for", "198.51.100.99");
    let req_h_b2: IpReputationRequestHook =
        IpReputationRequestHook::new(&mut s_blk2, &mut ctx_b2).await;
    assert_eq!(
        req_h_b2.handle(&mut s_blk2, &mut ctx_b2).await,
        Status::Reject
    );
    drop(s_blk2);
    let mut out2: Vec<u8> = Vec::new();
    c_blk2.read_to_end(&mut out2).await.unwrap();
    assert!(
        String::from_utf8(out2)
            .unwrap()
            .starts_with("HTTP/1.1 403 Forbidden\r\n")
    );
    assert!(IpReputationPlugin::global_stats().unwrap().get_blocked() >= 2);
    IpReputationPlugin::reset_global_stats();
    assert_eq!(
        IpReputationPlugin::global_stats()
            .unwrap()
            .get_total_requests(),
        0
    );
}

#[test]
fn test_ip_reputation_r80_full_branch_edges() {
    assert_eq!(parse_ipv4_fast("111.222."), None);
    assert_eq!(parse_ipv4_fast("111.12a.1.1"), None);
    assert_eq!(parse_ipv4_fast("111.222.255"), None);
    assert_eq!(parse_ipv4_fast("111.222a3.4"), None);
    assert_eq!(parse_ipv4_fast("11.22.33.44."), None);
    assert_eq!(parse_ip_token("\"198.51.100.1", true), None);
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/a", "/a"));
    assert!(!matches_segment_prefix("/a", "/ab"));
    let gap_and_v6_plugin: IpReputationPlugin = IpReputationPlugin::compile(
        IpReputationConfig::default()
            .with_threat_entries([
                IpReputationEntry::new("198.51.100.1/32", 80, CATEGORY_TOR),
                IpReputationEntry::new("198.51.100.10/32", 80, CATEGORY_TOR),
                IpReputationEntry::new("2001:db8:2::1", 70, CATEGORY_VPN),
                IpReputationEntry::new("2001:db8:2::2/128", 70, CATEGORY_VPN),
                IpReputationEntry::new("2001:db8:2::3/128", 70, CATEGORY_PROXY),
            ])
            .with_allowlist({
                let mut list: Vec<String> =
                    vec!["198.51.100.1/32".to_owned(), "198.51.100.20/32".to_owned()];
                for i in 0u16..10u16 {
                    list.push(format!("2600:100:{:x}::/48", i * 2));
                }
                list.push("2a00::/7".to_owned());
                list.push("2800::/16".to_owned());
                list
            })
            .with_trusted_proxies(["10.0.0.0/8"])
            .with_max_trusted_hops(0)
            .with_excluded_paths(["/a", "/a", "/ab"])
            .with_excluded_prefixes(["/a", "/a", "/ab"])
            .with_emit_action_header(true),
    )
    .unwrap();
    let mut ctx_exact_loop_miss: Context = make_ctx("/ac", Method::Get);
    assert_eq!(
        gap_and_v6_plugin.evaluate_request_sync(
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
            &mut ctx_exact_loop_miss
        ),
        None
    );
    assert!(
        !gap_and_v6_plugin
            .lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)))
            .get_matched()
    );
    assert_eq!(
        gap_and_v6_plugin
            .lookup_ip(IpAddr::V6("2001:db8:2::1".parse().unwrap()))
            .get_threat_score(),
        70
    );
    assert_eq!(
        gap_and_v6_plugin
            .lookup_ip(IpAddr::V6("2001:db8:2::2".parse().unwrap()))
            .get_threat_score(),
        70
    );
    assert!(
        gap_and_v6_plugin
            .lookup_ip(IpAddr::V6("2600:100:6::1".parse().unwrap()))
            .get_allowlisted()
    );
    assert!(
        !gap_and_v6_plugin
            .lookup_ip(IpAddr::V6("2600:100:7::1".parse().unwrap()))
            .get_allowlisted()
    );
    assert!(
        gap_and_v6_plugin
            .lookup_ip(IpAddr::V6("2b00::1".parse().unwrap()))
            .get_allowlisted()
    );
    assert!(
        !gap_and_v6_plugin
            .lookup_ip(IpAddr::V6("2c00::1".parse().unwrap()))
            .get_allowlisted()
    );
    let mut ctx_zero_hops: Context = make_ctx("/api", Method::Get);
    push_req_header(&mut ctx_zero_hops, "x-forwarded-for", "198.51.100.1");
    assert_eq!(
        gap_and_v6_plugin.evaluate_request_sync(
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            &mut ctx_zero_hops
        ),
        Some(Status::Continue)
    );
    let mut ctx_bypass_hdr: Context = make_ctx("/a", Method::Get);
    assert_eq!(
        gap_and_v6_plugin.evaluate_request_sync(
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            &mut ctx_bypass_hdr
        ),
        Some(Status::Continue)
    );
    assert_eq!(
        gap_and_v6_plugin.apply_response_sync(&mut ctx_bypass_hdr),
        Status::Continue
    );
    assert_eq!(
        ctx_bypass_hdr
            .get_response()
            .get_headers()
            .get(HEADER_X_IP_REPUTATION_ACTION)
            .unwrap()
            .front()
            .unwrap(),
        "bypass"
    );
    let mut ctx_pref_loop_miss: Context = make_ctx("/ac/test", Method::Get);
    assert!(
        gap_and_v6_plugin
            .evaluate_request_sync(
                Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
                &mut ctx_pref_loop_miss
            )
            .is_none()
    );
    assert_eq!(
        parse_forwarded_element_ip("for=\"198.51.100.1\";proto=https"),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
    );
    assert_eq!(parse_forwarded_element_ip("abc=198.51.100.1"), None);
    assert_eq!(parse_forwarded_element_ip("for=a"), None);
    assert_eq!(parse_forwarded_element_ip("for=\"198.51.100.1"), None);
    let mut sm_proxy_hdrs: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> = sm_proxy_hdrs.insert(
        "x-fifteen-bytes".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    let _: Option<VecDeque<String>> =
        sm_proxy_hdrs.insert("x-9-bytes".to_owned(), VecDeque::from(["v".to_owned()]));
    assert_eq!(
        scan_proxy_headers(&sm_proxy_hdrs, true, true),
        (None, None, None)
    );
    let mut big_req_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        let mut dq: VecDeque<String> = VecDeque::new();
        dq.push_back("v".to_owned());
        let _: Option<VecDeque<String>> = big_req_hdrs.insert(format!("x-bh-{i}"), dq);
    }
    let _: Option<VecDeque<String>> = big_req_hdrs.insert(
        HEADER_X_FORWARDED_FOR.to_owned(),
        VecDeque::from(["198.51.100.1".to_owned()]),
    );
    let _: Option<VecDeque<String>> = big_req_hdrs.insert(
        HEADER_X_REAL_IP.to_owned(),
        VecDeque::from(["198.51.100.2".to_owned()]),
    );
    let (xff_b, fwd_b, xri_b): ScannedProxyHeaders<'_> =
        scan_proxy_headers(&big_req_hdrs, true, true);
    assert_eq!(xff_b, Some("198.51.100.1"));
    assert_eq!(fwd_b, None);
    assert_eq!(xri_b, Some("198.51.100.2"));
    let (xff_b2, fwd_b2, xri_b2): ScannedProxyHeaders<'_> =
        scan_proxy_headers(&big_req_hdrs, false, false);
    assert_eq!(xff_b2, Some("198.51.100.1"));
    assert_eq!(fwd_b2, None);
    assert_eq!(xri_b2, None);
    let _: Option<VecDeque<String>> =
        big_req_hdrs.insert(HEADER_X_IP_REPUTATION_SCORE.to_owned(), VecDeque::new());
    set_request_header_in_place(&mut big_req_hdrs, HEADER_X_IP_REPUTATION_SCORE, "50");
    let mut sm_req_hdrs: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> =
        sm_req_hdrs.insert(HEADER_X_IP_REPUTATION_SCORE.to_owned(), VecDeque::new());
    set_request_header_in_place(&mut sm_req_hdrs, HEADER_X_IP_REPUTATION_SCORE, "50");
    let mut sm_resp: Response = Response::default();
    let _: Option<VecDeque<String>> = sm_resp
        .get_mut_headers()
        .insert(HEADER_X_IP_REPUTATION_ACTION.to_owned(), VecDeque::new());
    set_response_header_in_place(&mut sm_resp, HEADER_X_IP_REPUTATION_ACTION, "allow");
    let mut ctx_slot_edges: Context = make_ctx("/api", Method::Get);
    ctx_slot_edges.set_attribute("other", 1usize);
    assert_eq!(get_summary_slot(&ctx_slot_edges), None);
    let _: Option<ArcAnySendSync> = ctx_slot_edges
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(9u8));
    put_summary_slot(&mut ctx_slot_edges, IpReputationSummary::default());
    let shared_sum: ArcAnySendSync = Arc::clone(
        ctx_slot_edges
            .get_attributes()
            .get(ATTR_SUMMARY_MAP_KEY)
            .unwrap(),
    );
    put_summary_slot(&mut ctx_slot_edges, IpReputationSummary::default());
    drop(shared_sum);
    let _: Option<ArcAnySendSync> = ctx_slot_edges
        .get_mut_attributes()
        .insert(ATTR_PENDING_WIRE_MAP_KEY.to_owned(), Arc::new(9u8));
    store_pending_wire(&mut ctx_slot_edges, PendingWireAction::Block);
    let shared_pw: ArcAnySendSync = Arc::clone(
        ctx_slot_edges
            .get_attributes()
            .get(ATTR_PENDING_WIRE_MAP_KEY)
            .unwrap(),
    );
    assert_eq!(take_pending_wire(&mut ctx_slot_edges), None);
    store_pending_wire(&mut ctx_slot_edges, PendingWireAction::Challenge);
    drop(shared_pw);
    let _: Option<ArcAnySendSync> = ctx_slot_edges
        .get_mut_attributes()
        .insert(ATTR_PENDING_WIRE_MAP_KEY.to_owned(), Arc::new(9u8));
    assert_eq!(take_pending_wire(&mut ctx_slot_edges), None);
}
