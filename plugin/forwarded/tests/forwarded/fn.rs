use super::*;

fn make_ctx_with_headers(method: Method, path: &str, headers: &[(&str, &str)]) -> Context {
    let mut ctx: Context = Context::default();
    let _: &mut Request = ctx.get_mut_request().set_method(method);
    let _: &mut Request = ctx.get_mut_request().set_path(path.to_owned());
    let map: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
    for &(k, v) in headers {
        map.entry(k.to_owned()).or_default().push_back(v.to_owned());
    }
    ctx
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

#[test]
fn test_cidr_parsing_and_matching() {
    let c0: CidrRange = CidrRange::parse("0.0.0.0/0").unwrap();
    assert_eq!(c0.get_prefix_len(), 0);
    assert!(c0.contains(v4(203, 0, 113, 5)));
    let c_v4: CidrRange = CidrRange::parse("10.20.30.40/16").unwrap();
    assert_eq!(c_v4.get_network(), v4(10, 20, 0, 0));
    assert!(c_v4.contains(v4(10, 20, 255, 1)));
    assert!(!c_v4.contains(v4(10, 21, 0, 1)));
    let mapped: IpAddr = IpAddr::V6("::ffff:10.20.1.5".parse::<Ipv6Addr>().unwrap());
    assert!(c_v4.contains(mapped));
    let bare_v4: CidrRange = CidrRange::parse("127.0.0.1").unwrap();
    assert_eq!(bare_v4.get_prefix_len(), 32);
    assert!(bare_v4.contains(v4(127, 0, 0, 1)));
    assert!(!bare_v4.contains(v4(127, 0, 0, 2)));
    let c_v6_zero: CidrRange = CidrRange::parse("::/0").unwrap();
    assert!(c_v6_zero.contains(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap())));
    let c_v6: CidrRange = CidrRange::parse("2001:db8:abcd::1/32").unwrap();
    assert!(c_v6.contains(IpAddr::V6("2001:db8::99".parse::<Ipv6Addr>().unwrap())));
    assert!(!c_v6.contains(IpAddr::V6("2001:db9::1".parse::<Ipv6Addr>().unwrap())));
    assert!(!c_v6.contains(v4(10, 0, 0, 1)));
    let bare_v6: CidrRange = CidrRange::parse("::1").unwrap();
    assert_eq!(bare_v6.get_prefix_len(), 128);
    assert!(bare_v6.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(!bare_v4.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    let bare_mapped: CidrRange = CidrRange::parse("::ffff:192.168.1.1").unwrap();
    assert_eq!(bare_mapped.get_network(), v4(192, 168, 1, 1));
    assert_eq!(bare_mapped.get_prefix_len(), 32);
    let err_cidr: ForwardedError = CidrRange::parse("not-an-ip").unwrap_err();
    assert!(err_cidr.to_string().contains("invalid CIDR"));
    let err_cidr_slash: ForwardedError = CidrRange::parse("bad/24").unwrap_err();
    assert!(matches!(err_cidr_slash, ForwardedError::InvalidCidr(_)));
    let err_prefix_nan: ForwardedError = CidrRange::parse("10.0.0.0/abc").unwrap_err();
    assert!(err_prefix_nan.to_string().contains("prefix length"));
    let err_v4_overflow: ForwardedError = CidrRange::parse("10.0.0.0/33").unwrap_err();
    assert!(matches!(
        err_v4_overflow,
        ForwardedError::InvalidPrefixLength(_)
    ));
    let err_v6_overflow: ForwardedError = CidrRange::parse("::1/129").unwrap_err();
    assert!(matches!(
        err_v6_overflow,
        ForwardedError::InvalidPrefixLength(_)
    ));
    let err_hops: ForwardedError =
        ForwardedEngine::compile(ForwardedConfig::default().with_max_trusted_hops(0))
            .err()
            .unwrap();
    assert_eq!(err_hops, ForwardedError::InvalidMaxHops);
    assert!(err_hops.to_string().contains("max_trusted_hops"));
    assert!(
        ForwardedEngine::compile(
            ForwardedConfig::default()
                .with_trusted_preset(TrustedProxyPreset::CustomCidrs)
                .with_trusted_cidr("bad-cidr")
        )
        .is_err()
    );
}

#[test]
fn test_simd_scanners_and_rfc7239_parser() {
    let long_valid: &str = "for=192.0.2.60;proto=https;host=api.example.com:8443;by=203.0.113.43, for=\"[2001:db8:cafe::17]:4711\";proto=HTTP;host=\"[2001:db8::1]:443\";by=_secret";
    let elems: Vec<ForwardedElement> = ForwardedEngine::parse_rfc7239(long_valid).unwrap();
    assert_eq!(elems.len(), 2);
    assert_eq!(elems[0].get_for_ip(), Some(v4(192, 0, 2, 60)));
    assert_eq!(elems[0].try_get_proto().as_deref(), Some("https"));
    assert_eq!(
        elems[0].try_get_host().as_deref(),
        Some("api.example.com:8443")
    );
    assert_eq!(elems[0].try_get_by_node().as_deref(), Some("203.0.113.43"));
    assert_eq!(
        elems[1].get_for_ip(),
        Some(IpAddr::V6("2001:db8:cafe::17".parse::<Ipv6Addr>().unwrap()))
    );
    assert_eq!(elems[1].try_get_proto().as_deref(), Some("http"));
    assert_eq!(
        elems[1].try_get_host().as_deref(),
        Some("[2001:db8::1]:443")
    );
    assert_eq!(elems[1].try_get_by_node().as_deref(), Some("_secret"));
    let escaped: &str = " , ; for=\"198.51.100.1:8080\";proto=wss;host=\"[2001:db8::2]\";extra=ignored;for=\"\\\"198.51.100.2\\\"\" ";
    assert!(ForwardedEngine::parse_rfc7239(escaped).is_some());
    let tab_and_long_no_delim: &str = "for=198.51.100.7;\tproto=ws;host=sub-domain_1.example.com";
    let tab_elems: Vec<ForwardedElement> =
        ForwardedEngine::parse_rfc7239(tab_and_long_no_delim).unwrap();
    assert_eq!(tab_elems[0].try_get_proto().as_deref(), Some("ws"));
    assert_eq!(
        tab_elems[0].try_get_host().as_deref(),
        Some("sub-domain_1.example.com")
    );
    let custom_scheme: &str = "for=198.51.100.8;proto=grpc+tls-1.0;host=example.org";
    let custom_elems: Vec<ForwardedElement> =
        ForwardedEngine::parse_rfc7239(custom_scheme).unwrap();
    assert_eq!(
        custom_elems[0].try_get_proto().as_deref(),
        Some("grpc+tls-1.0")
    );
    let obf_and_unknown: &str = "for=_hidden;proto=1bad;host=bad/host, for=unknown;proto=bad!scheme;host=:8080, for=\"[2001:db8::1]:_obf1\"";
    let obf_elems: Vec<ForwardedElement> = ForwardedEngine::parse_rfc7239(obf_and_unknown).unwrap();
    assert_eq!(obf_elems.len(), 3);
    assert_eq!(obf_elems[0].get_for_ip(), None);
    assert_eq!(obf_elems[0].try_get_proto(), &None);
    assert_eq!(obf_elems[0].try_get_host(), &None);
    assert_eq!(obf_elems[1].get_for_ip(), None);
    assert_eq!(obf_elems[1].try_get_proto(), &None);
    assert_eq!(obf_elems[1].try_get_host(), &None);
    assert_eq!(
        obf_elems[2].get_for_ip(),
        Some(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()))
    );
    let bad_ports_and_hosts: &str = "for=\"\", for=notip:8080, for=\"[2001:db8::1]:_\", for=\"[2001:db8::1]:_a.b-c_1\", for=\"[2001:db8::1]:\", for=\"[2001:db8::1]:bad\", for=\"[2001:db8::1]tail\", for=\"[notv6]\", for=192.0.2.1:notport, for=192.0.2.1:_bad!, for=\"[2001:db8::1\", host=\"[2001:db8::1\", host=\"[notv6]\", host=\"[2001:db8::1]tail\", host=\"a:\", host=\"a:999999\", host=\"a:abc\", host=\"a:0\", host=\"a:70000\", host=\"\", proto=\"\", proto=\"aaaaaaaaaaaaaaaaaaaa\"";
    let parsed_bad_vals: Vec<ForwardedElement> =
        ForwardedEngine::parse_rfc7239(bad_ports_and_hosts).unwrap();
    assert_eq!(
        parsed_bad_vals[3].get_for_ip(),
        Some(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()))
    );
    for (idx, item) in parsed_bad_vals.iter().enumerate() {
        if idx != 3 {
            assert!(item.get_for_ip().is_none());
        }
        assert!(item.try_get_host().is_none());
        assert!(item.try_get_proto().is_none());
    }
    assert!(ForwardedEngine::parse_rfc7239("").is_none());
    assert!(ForwardedEngine::parse_rfc7239("   ,  ").is_none());
    assert!(ForwardedEngine::parse_rfc7239("for=1.2.3.4\r\nX-Injected: 1").is_none());
    assert!(ForwardedEngine::parse_rfc7239("for=1.2.3.4;host=aaaaaaaaaaaaaaaa\x7fbbb").is_none());
    assert!(ForwardedEngine::parse_rfc7239("for=1.2.3.4\x07").is_none());
    assert!(ForwardedEngine::parse_rfc7239("invalid_no_eq").is_none());
    assert!(ForwardedEngine::parse_rfc7239("key;for=1.2.3.4").is_none());
    assert!(ForwardedEngine::parse_rfc7239("key,for=1.2.3.4").is_none());
    assert!(ForwardedEngine::parse_rfc7239("=missing_key").is_none());
    assert!(ForwardedEngine::parse_rfc7239("for=\"unterminated").is_none());
    assert!(ForwardedEngine::parse_rfc7239("for=\"trailing_escape\\").is_none());
    assert!(ForwardedEngine::parse_rfc7239("for=unquoted\"quote").is_none());
    assert!(ForwardedEngine::parse_rfc7239("for=\"1.2.3.4\"garbage").is_none());
    assert!(ForwardedEngine::parse_rfc7239(" ; , for=1.2.3.4; , for=5.6.7.8;   ").is_some());
    assert!(ForwardedEngine::parse_rfc7239("for=").is_some());
    assert!(ForwardedEngine::parse_rfc7239("for=1.2.3.4;").is_some());
    assert!(
        ForwardedEngine::parse_rfc7239(
            "host=verylongsubdomainnamewithoutanydelimitersatall.example.com"
        )
        .is_some()
    );
    assert!(
        ForwardedEngine::parse_rfc7239(
            "host=verylongsubdomainnamewithoutanydelimiters\twith_tab_inside.example.com"
        )
        .is_some()
    );
    let long_host_over_limit: String = format!("host={}", "a".repeat(260));
    let long_host_elems: Vec<ForwardedElement> =
        ForwardedEngine::parse_rfc7239(&long_host_over_limit).unwrap();
    assert!(long_host_elems[0].try_get_host().is_none());
    assert!(has_invalid_header_ctl(b"0123456789abcdef\x01tail"));
    assert!(!has_invalid_header_ctl(b"0123456789abcdef\ttail"));
    assert!(has_invalid_header_ctl(b"short\x7f"));
    assert!(!has_invalid_header_ctl(b"0123456789abcdefclean"));
    assert_eq!(
        find_forwarded_delim(b"0123456789abcdef0123456789abcdef,tail"),
        Some(32)
    );
    assert_eq!(find_forwarded_delim(b"short;tail"), Some(5));
    assert_eq!(find_forwarded_delim(b"short\"tail"), Some(5));
    assert_eq!(find_forwarded_delim(b"short\rtail"), Some(5));
    assert_eq!(find_forwarded_delim(b"short\ntail"), Some(5));
    assert_eq!(find_forwarded_delim(b"0123456789abcdefclean"), None);
}

#[test]
fn test_right_to_left_anti_spoofing_and_modes() {
    let engine: ForwardedEngine = ForwardedEngine::compile(
        ForwardedConfig::default()
            .with_trusted_preset(TrustedProxyPreset::PrivateRfc1918)
            .with_trusted_cidr("100.64.0.0/10")
            .with_trusted_cidr("2001:db8:1::/48")
            .with_max_trusted_hops(3),
    )
    .unwrap();
    assert!(engine.is_trusted_proxy(v4(100, 64, 1, 1)));
    assert!(engine.is_trusted_proxy(v4(10, 0, 0, 1)));
    assert!(engine.is_trusted_proxy(v4(172, 16, 5, 1)));
    assert!(engine.is_trusted_proxy(v4(192, 168, 1, 1)));
    assert!(engine.is_trusted_proxy(IpAddr::V6("2001:db8:1::5".parse::<Ipv6Addr>().unwrap())));
    assert!(!engine.is_trusted_proxy(v4(203, 0, 113, 9)));
    assert!(!engine.is_trusted_proxy(IpAddr::V6("2001:db8:2::5".parse::<Ipv6Addr>().unwrap())));
    let mut spoof_ctx: Context = make_ctx_with_headers(
        Method::Get,
        "/api/data",
        &[
            ("forwarded", "for=1.2.3.4;proto=https;host=evil.example"),
            ("x-forwarded-for", "1.2.3.4"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "evil.example"),
            ("x-real-ip", "1.2.3.4"),
        ],
    );
    let spoof_info: ForwardedInfo = engine
        .process(Some(v4(198, 51, 100, 99)), &mut spoof_ctx)
        .unwrap();
    assert_eq!(spoof_info.get_client_ip(), Some(v4(198, 51, 100, 99)));
    assert_eq!(spoof_info.get_peer_ip(), Some(v4(198, 51, 100, 99)));
    assert_eq!(spoof_info.get_source(), ForwardedSource::DirectPeer);
    assert!(spoof_info.get_spoofed());
    assert_eq!(spoof_info.get_hop_count(), 0);
    assert_eq!(spoof_info.get_trusted_chain_len(), 0);
    assert!(
        spoof_ctx
            .get_request()
            .get_headers()
            .get("forwarded")
            .is_none()
    );
    assert!(
        spoof_ctx
            .get_request()
            .get_headers()
            .get("x-forwarded-for")
            .is_none()
    );
    assert!(
        spoof_ctx
            .get_request()
            .get_headers()
            .get("x-real-ip")
            .is_none()
    );
    assert_eq!(
        ForwardedPlugin::get_client_ip(&spoof_ctx).as_deref(),
        Some("198.51.100.99")
    );
    assert_eq!(ForwardedPlugin::get_client_proto(&spoof_ctx), None);
    assert_eq!(ForwardedPlugin::get_client_host(&spoof_ctx), None);
    assert_eq!(ForwardedPlugin::get_info(&spoof_ctx), Some(spoof_info));
    let mut none_peer_ctx: Context = make_ctx_with_headers(Method::Get, "/direct", &[]);
    let none_info: ForwardedInfo = engine.process(None, &mut none_peer_ctx).unwrap();
    assert_eq!(none_info.get_client_ip(), None);
    assert!(!none_info.get_spoofed());
    let resolved_none: ForwardedInfo =
        engine.resolve(None, none_peer_ctx.get_request().get_headers());
    assert_eq!(resolved_none.get_client_ip(), None);
    let resolved_untrusted: ForwardedInfo = engine.resolve(
        Some(v4(198, 51, 100, 77)),
        none_peer_ctx.get_request().get_headers(),
    );
    assert_eq!(
        resolved_untrusted.get_client_ip(),
        Some(v4(198, 51, 100, 77))
    );
    let monitor_engine: ForwardedEngine = ForwardedEngine::compile(
        ForwardedConfig::default()
            .with_mode(ForwardedMode::Monitor)
            .with_strip_spoofed_headers(false),
    )
    .unwrap();
    let mut monitor_ctx: Context =
        make_ctx_with_headers(Method::Get, "/mon", &[("x-forwarded-for", "1.2.3.4")]);
    let monitor_info: ForwardedInfo = monitor_engine
        .process(Some(v4(203, 0, 113, 1)), &mut monitor_ctx)
        .unwrap();
    assert!(monitor_info.get_spoofed());
    assert!(
        monitor_ctx
            .get_request()
            .get_headers()
            .get("x-forwarded-for")
            .is_some()
    );
    let enforce_no_strip: ForwardedEngine = ForwardedEngine::compile(
        ForwardedConfig::default()
            .with_mode(ForwardedMode::Enforce)
            .with_strip_spoofed_headers(false),
    )
    .unwrap();
    let mut no_strip_ctx: Context =
        make_ctx_with_headers(Method::Get, "/nostrip", &[("x-forwarded-for", "1.2.3.4")]);
    let _: ForwardedInfo = enforce_no_strip
        .process(Some(v4(203, 0, 113, 2)), &mut no_strip_ctx)
        .unwrap();
    assert!(
        no_strip_ctx
            .get_request()
            .get_headers()
            .get("x-forwarded-for")
            .is_some()
    );
    let mut empty_fwd_untrusted: Context = Context::default();
    empty_fwd_untrusted
        .get_mut_request()
        .get_mut_headers()
        .insert("forwarded".to_owned(), VecDeque::new());
    let empty_untrusted_info: ForwardedInfo = enforce_no_strip
        .process(Some(v4(203, 0, 113, 3)), &mut empty_fwd_untrusted)
        .unwrap();
    assert!(!empty_untrusted_info.get_spoofed());
    let mut rfc_ctx: Context = make_ctx_with_headers(
        Method::Get,
        "/api/v1",
        &[
            (
                "forwarded",
                "for=8.8.8.8;proto=http;host=spoof.invalid, for=203.0.113.50;proto=https;host=app.example.com",
            ),
            ("forwarded", "for=10.0.0.5;proto=https;host=app.example.com"),
        ],
    );
    let rfc_info: ForwardedInfo = engine.process(Some(v4(10, 0, 0, 2)), &mut rfc_ctx).unwrap();
    assert_eq!(rfc_info.get_client_ip(), Some(v4(203, 0, 113, 50)));
    assert_eq!(rfc_info.try_get_proto().as_deref(), Some("https"));
    assert_eq!(rfc_info.try_get_host().as_deref(), Some("app.example.com"));
    assert_eq!(rfc_info.get_source(), ForwardedSource::Rfc7239);
    assert_eq!(rfc_info.get_hop_count(), 2);
    assert_eq!(rfc_info.get_trusted_chain_len(), 2);
    assert!(!rfc_info.get_spoofed());
    assert_eq!(
        ForwardedPlugin::get_client_ip(&rfc_ctx).as_deref(),
        Some("203.0.113.50")
    );
    assert_eq!(
        ForwardedPlugin::get_client_proto(&rfc_ctx).as_deref(),
        Some("https")
    );
    assert_eq!(
        ForwardedPlugin::get_client_host(&rfc_ctx).as_deref(),
        Some("app.example.com")
    );
    let mut max_hop_ctx: Context = make_ctx_with_headers(
        Method::Get,
        "/hops",
        &[(
            "forwarded",
            "for=203.0.113.1, for=10.0.0.1, for=10.0.0.2, for=10.0.0.3",
        )],
    );
    let max_hop_info: ForwardedInfo = engine
        .process(Some(v4(10, 0, 0, 4)), &mut max_hop_ctx)
        .unwrap();
    assert_eq!(max_hop_info.get_hop_count(), 3);
    assert_eq!(max_hop_info.get_client_ip(), Some(v4(10, 0, 0, 1)));
    let mut obf_hop_ctx: Context = make_ctx_with_headers(
        Method::Get,
        "/obf",
        &[("forwarded", "for=_hidden;proto=https")],
    );
    let obf_info: ForwardedInfo = engine
        .process(Some(v4(10, 0, 0, 4)), &mut obf_hop_ctx)
        .unwrap();
    assert_eq!(obf_info.get_client_ip(), Some(v4(10, 0, 0, 4)));
    assert_eq!(obf_info.try_get_proto().as_deref(), Some("https"));
    let snap: ForwardedMetricsSnapshot = engine.snapshot();
    assert_eq!(snap.get_resolved_rfc7239(), 3);
    assert_eq!(snap.get_direct_untrusted_peer(), 2);
    assert_eq!(snap.get_spoofed_stripped(), 1);
}

#[test]
fn test_precedence_xff_xrealip_malformed_and_exclusions() {
    let xff_first: ForwardedEngine = ForwardedEngine::compile(
        ForwardedConfig::default()
            .with_precedence(ForwardedPrecedence::XForwardedFirst)
            .with_trusted_preset(TrustedProxyPreset::PrivateRfc1918)
            .with_max_trusted_hops(2),
    )
    .unwrap();
    let mut ctx_xff: Context = make_ctx_with_headers(
        Method::Get,
        "/xff",
        &[
            ("forwarded", "for=198.51.100.1;proto=http"),
            ("x-forwarded-for", "8.8.4.4, 203.0.113.20, , 10.0.0.8"),
            ("x-forwarded-proto", "http, https"),
            ("x-forwarded-host", "old.local, edge.example.com:443"),
        ],
    );
    let info_xff: ForwardedInfo = xff_first
        .process(Some(v4(10, 0, 0, 1)), &mut ctx_xff)
        .unwrap();
    assert_eq!(info_xff.get_client_ip(), Some(v4(203, 0, 113, 20)));
    assert_eq!(info_xff.try_get_proto().as_deref(), Some("https"));
    assert_eq!(
        info_xff.try_get_host().as_deref(),
        Some("edge.example.com:443")
    );
    assert_eq!(info_xff.get_source(), ForwardedSource::XForwardedFor);
    assert_eq!(info_xff.get_hop_count(), 2);
    let mut ctx_xff_cap: Context = make_ctx_with_headers(
        Method::Get,
        "/xff-cap",
        &[("x-forwarded-for", "10.0.0.1, 10.0.0.2, 10.0.0.3")],
    );
    let info_cap: ForwardedInfo = xff_first
        .process(Some(v4(10, 0, 0, 4)), &mut ctx_xff_cap)
        .unwrap();
    assert_eq!(info_cap.get_hop_count(), 2);
    assert_eq!(info_cap.get_client_ip(), Some(v4(10, 0, 0, 2)));
    let mut ctx_fallback_rfc: Context = make_ctx_with_headers(
        Method::Get,
        "/fb",
        &[("forwarded", "for=203.0.113.33;proto=https")],
    );
    let info_fb: ForwardedInfo = xff_first
        .process(Some(v4(10, 0, 0, 1)), &mut ctx_fallback_rfc)
        .unwrap();
    assert_eq!(info_fb.get_source(), ForwardedSource::Rfc7239);
    assert_eq!(info_fb.get_client_ip(), Some(v4(203, 0, 113, 33)));
    let mut ctx_real: Context = make_ctx_with_headers(
        Method::Get,
        "/real",
        &[
            ("x-real-ip", "203.0.113.77"),
            ("x-forwarded-proto", "https"),
        ],
    );
    let info_real: ForwardedInfo = xff_first
        .process(Some(v4(10, 0, 0, 1)), &mut ctx_real)
        .unwrap();
    assert_eq!(info_real.get_source(), ForwardedSource::XRealIp);
    assert_eq!(info_real.get_client_ip(), Some(v4(203, 0, 113, 77)));
    assert_eq!(info_real.get_trusted_chain_len(), 1);
    let mut ctx_real_trusted: Context =
        make_ctx_with_headers(Method::Get, "/real-tr", &[("x-real-ip", "10.0.0.9")]);
    let info_real_tr: ForwardedInfo = xff_first
        .process(Some(v4(10, 0, 0, 1)), &mut ctx_real_trusted)
        .unwrap();
    assert_eq!(info_real_tr.get_trusted_chain_len(), 2);
    let mut ctx_proto_only: Context = make_ctx_with_headers(
        Method::Get,
        "/proto-only",
        &[("x-forwarded-proto", "https")],
    );
    let info_proto_only: ForwardedInfo = xff_first
        .process(Some(v4(10, 0, 0, 1)), &mut ctx_proto_only)
        .unwrap();
    assert_eq!(info_proto_only.get_client_ip(), Some(v4(10, 0, 0, 1)));
    assert_eq!(info_proto_only.try_get_proto().as_deref(), Some("https"));
    let mut ctx_host_only: Context = make_ctx_with_headers(
        Method::Get,
        "/host-only",
        &[("x-forwarded-host", "only.example.com")],
    );
    let info_host_only: ForwardedInfo = xff_first
        .process(Some(v4(10, 0, 0, 1)), &mut ctx_host_only)
        .unwrap();
    assert_eq!(
        info_host_only.try_get_host().as_deref(),
        Some("only.example.com")
    );
    let rfc_only: ForwardedEngine = ForwardedEngine::compile(
        ForwardedConfig::default().with_precedence(ForwardedPrecedence::Rfc7239Only),
    )
    .unwrap();
    let mut ctx_rfc_only: Context = make_ctx_with_headers(
        Method::Get,
        "/rfc-only",
        &[("x-forwarded-for", "203.0.113.1")],
    );
    let info_rfc_only: ForwardedInfo = rfc_only
        .process(Some(v4(127, 0, 0, 1)), &mut ctx_rfc_only)
        .unwrap();
    assert_eq!(info_rfc_only.get_source(), ForwardedSource::DirectPeer);
    assert_eq!(info_rfc_only.get_trusted_chain_len(), 1);
    let res_direct: ForwardedInfo = rfc_only.resolve(
        Some(v4(127, 0, 0, 1)),
        ctx_rfc_only.get_request().get_headers(),
    );
    assert_eq!(res_direct.get_source(), ForwardedSource::DirectPeer);
    let xff_only: ForwardedEngine = ForwardedEngine::compile(
        ForwardedConfig::default()
            .with_precedence(ForwardedPrecedence::XForwardedOnly)
            .with_trust_x_real_ip(false),
    )
    .unwrap();
    let mut ctx_no_real: Context =
        make_ctx_with_headers(Method::Get, "/no-real", &[("x-real-ip", "203.0.113.1")]);
    let info_no_real: ForwardedInfo = xff_only
        .process(Some(v4(127, 0, 0, 1)), &mut ctx_no_real)
        .unwrap();
    assert_eq!(info_no_real.get_source(), ForwardedSource::DirectPeer);
    let mut ctx_malformed_rfc: Context =
        make_ctx_with_headers(Method::Get, "/bad-rfc", &[("forwarded", "broken_syntax")]);
    let _: ForwardedInfo = rfc_only
        .process(Some(v4(127, 0, 0, 1)), &mut ctx_malformed_rfc)
        .unwrap();
    assert_eq!(rfc_only.snapshot().get_malformed_ignored(), 1);
    let mut ctx_empty_fwd: Context = Context::default();
    ctx_empty_fwd
        .get_mut_request()
        .get_mut_headers()
        .insert("forwarded".to_owned(), VecDeque::new());
    let _: ForwardedInfo = rfc_only
        .process(Some(v4(127, 0, 0, 1)), &mut ctx_empty_fwd)
        .unwrap();
    let malformed_cases: [&[(&str, &str)]; 8] = [
        &[("x-forwarded-for", "1.2.3.4\r\nbad")],
        &[("x-forwarded-for", "not-an-ip")],
        &[("x-forwarded-for", " , , ")],
        &[("x-real-ip", "1.2.3.4\x07")],
        &[("x-real-ip", "_obf")],
        &[("x-real-ip", "")],
        &[("x-forwarded-proto", "https\r\nbad")],
        &[("x-forwarded-host", "evil.com\r\nbad")],
    ];
    for case in malformed_cases {
        let mut ctx_bad: Context = make_ctx_with_headers(Method::Get, "/bad", case);
        let _: ForwardedInfo = xff_first
            .process(Some(v4(10, 0, 0, 1)), &mut ctx_bad)
            .unwrap();
    }
    let mut ctx_empty_xff: Context = Context::default();
    ctx_empty_xff
        .get_mut_request()
        .get_mut_headers()
        .insert("x-forwarded-for".to_owned(), VecDeque::new());
    ctx_empty_xff
        .get_mut_request()
        .get_mut_headers()
        .insert("x-real-ip".to_owned(), VecDeque::new());
    let _: ForwardedInfo = xff_first
        .process(Some(v4(10, 0, 0, 1)), &mut ctx_empty_xff)
        .unwrap();
    let mut ctx_bad_proto_host: Context = make_ctx_with_headers(
        Method::Get,
        "/bad2",
        &[
            ("x-forwarded-proto", "1bad"),
            ("x-forwarded-host", "bad/host"),
        ],
    );
    let _: ForwardedInfo = xff_first
        .process(Some(v4(10, 0, 0, 1)), &mut ctx_bad_proto_host)
        .unwrap();
    assert!(xff_first.snapshot().get_malformed_ignored() >= 7);
    let excl_engine: ForwardedEngine = ForwardedEngine::compile(
        ForwardedConfig::default()
            .with_exclude_path("/healthz")
            .with_exclude_prefix("/internal/")
            .with_exclude_method(Method::Options)
            .with_exclude_method(Method::Head)
            .with_exclude_method(Method::Post)
            .with_exclude_method(Method::Put)
            .with_exclude_method(Method::Delete)
            .with_exclude_method(Method::Patch)
            .with_exclude_method(Method::Connect)
            .with_exclude_method(Method::Trace),
    )
    .unwrap();
    let mut ctx_h: Context = make_ctx_with_headers(Method::Get, "/healthz", &[]);
    assert!(
        excl_engine
            .process(Some(v4(127, 0, 0, 1)), &mut ctx_h)
            .is_none()
    );
    let mut ctx_p1: Context = make_ctx_with_headers(Method::Get, "/internal", &[]);
    assert!(
        excl_engine
            .process(Some(v4(127, 0, 0, 1)), &mut ctx_p1)
            .is_none()
    );
    let mut ctx_p2: Context = make_ctx_with_headers(Method::Get, "/internal/metrics", &[]);
    assert!(
        excl_engine
            .process(Some(v4(127, 0, 0, 1)), &mut ctx_p2)
            .is_none()
    );
    let mut ctx_p3: Context = make_ctx_with_headers(Method::Get, "/internalized", &[]);
    assert!(
        excl_engine
            .process(Some(v4(127, 0, 0, 1)), &mut ctx_p3)
            .is_some()
    );
    let mut ctx_opt: Context = make_ctx_with_headers(Method::Options, "/api", &[]);
    assert!(
        excl_engine
            .process(Some(v4(127, 0, 0, 1)), &mut ctx_opt)
            .is_none()
    );
    let mut ctx_unk: Context =
        make_ctx_with_headers(Method::Unknown("CUSTOM".to_owned()), "/api", &[]);
    assert!(
        excl_engine
            .process(Some(v4(127, 0, 0, 1)), &mut ctx_unk)
            .is_some()
    );
    assert_eq!(excl_engine.snapshot().get_skipped(), 4);
    let root_excl: ForwardedEngine =
        ForwardedEngine::compile(ForwardedConfig::default().with_exclude_prefix("/")).unwrap();
    let mut ctx_any: Context = make_ctx_with_headers(Method::Get, "/anything", &[]);
    assert!(
        root_excl
            .process(Some(v4(127, 0, 0, 1)), &mut ctx_any)
            .is_none()
    );
    let res_ok: ForwardedInfo =
        xff_first.resolve(Some(v4(10, 0, 0, 1)), ctx_xff.get_request().get_headers());
    assert_eq!(res_ok.get_client_ip(), Some(v4(203, 0, 113, 20)));
}

#[test]
fn test_global_plugin_and_server_hook_end_to_end() {
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let client_task: JoinHandle<TcpStream> =
            spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server_sock, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
        let _client_sock: TcpStream = client_task.await.unwrap();
        let mut stream: Stream = Stream::new(server_sock, RequestConfig::default(), false);
        let mut uninit_ctx: Context = make_ctx_with_headers(Method::Get, "/pre", &[]);
        assert_eq!(
            ForwardedRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            ForwardedPlugin::snapshot(),
            ForwardedMetricsSnapshot::default()
        );
        let _: &ForwardedEngine =
            ForwardedPlugin::init(ForwardedConfig::default().with_max_trusted_hops(0));
        let _: &ForwardedEngine = ForwardedPlugin::init(ForwardedConfig::default());
        assert!(ForwardedPlugin::get().is_some());
        let mut ctx: Context = make_ctx_with_headers(
            Method::Get,
            "/orders",
            &[(
                "forwarded",
                "for=203.0.113.88;proto=https;host=shop.example.com",
            )],
        );
        assert_eq!(
            ForwardedRequestHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            ForwardedPlugin::get_client_ip(&ctx).as_deref(),
            Some("203.0.113.88")
        );
        assert_eq!(
            ForwardedPlugin::get_client_proto(&ctx).as_deref(),
            Some("https")
        );
        assert_eq!(
            ForwardedPlugin::get_client_host(&ctx).as_deref(),
            Some("shop.example.com")
        );
        let mut ctx2: Context = make_ctx_with_headers(
            Method::Get,
            "/orders2",
            &[("x-forwarded-for", "198.51.100.44")],
        );
        let hook: ForwardedRequestHook = ForwardedRequestHook::new(&mut stream, &mut ctx2).await;
        assert_eq!(hook.handle(&mut stream, &mut ctx2).await, Status::Continue);
        assert_eq!(
            ForwardedPlugin::get_client_ip(&ctx2).as_deref(),
            Some("198.51.100.44")
        );
        let snap: ForwardedMetricsSnapshot = ForwardedPlugin::snapshot();
        assert!(snap.get_resolved_rfc7239() >= 1);
        assert!(snap.get_resolved_x_forwarded() >= 1);
        assert_eq!(
            normalize_forwarded_proto_cow("abcde").as_deref(),
            Some("abcde")
        );
        assert_eq!(
            normalize_forwarded_proto_cow("abcd").as_deref(),
            Some("abcd")
        );
        assert_eq!(normalize_forwarded_proto_cow("abc").as_deref(), Some("abc"));
        assert_eq!(normalize_forwarded_proto_cow("ab").as_deref(), Some("ab"));
        assert_eq!(parse_forwarded_for_ip("01.2.3.4"), None);
        assert_eq!(parse_forwarded_for_ip("300.1.2.3"), None);
        assert_eq!(parse_forwarded_for_ip("1..2.3"), None);
        assert_eq!(parse_forwarded_for_ip("1.2.3"), None);
        assert_eq!(parse_forwarded_for_ip("1.2.3.4x"), None);
        assert_eq!(parse_forwarded_for_ip("1.2.3.4:123456"), None);
        assert_eq!(parse_forwarded_for_ip("1.2.3.4:99999"), None);
        assert_eq!(parse_forwarded_for_ip("1.2.3.4:8080"), Some(v4(1, 2, 3, 4)));
        assert_eq!(parse_forwarded_for_ip("1.2x3.4"), None);
        assert!(parse_forwarded_for_ip("2001:db8::1").is_some());
        let mut v4_fmt_buf: [MaybeUninit<u8>; 16] = [const { MaybeUninit::uninit() }; 16];
        assert_eq!(
            format_ipv4_stack(Ipv4Addr::new(1, 23, 145, 9), &mut v4_fmt_buf),
            "1.23.145.9"
        );
        assert!(format_ipv6_cold(Ipv6Addr::LOCALHOST).contains("::1"));
        let spill_eng: ForwardedEngine = ForwardedEngine::compile(
            ForwardedConfig::default()
                .with_trusted_preset(TrustedProxyPreset::PrivateRfc1918)
                .with_max_trusted_hops(32),
        )
        .unwrap();
        let mut rfc_many: String = String::from("for=198.51.100.9;proto=https;host=\"a\\b.com\"");
        for i in 0..10 {
            rfc_many.push_str(&format!(", for=10.0.0.{};by=10.0.1.{}", i + 2, i + 2));
        }
        let mut rfc_hdrs: RequestHeaders = RequestHeaders::default();
        rfc_hdrs.insert(HEADER_FORWARDED.to_owned(), VecDeque::from([rfc_many]));
        let rfc_info: ForwardedInfo = spill_eng.resolve(Some(v4(10, 0, 0, 1)), &rfc_hdrs);
        assert_eq!(rfc_info.get_client_ip(), Some(v4(198, 51, 100, 9)));
        let mut xff_many: String = String::from("198.51.100.10");
        for i in 0..18 {
            xff_many.push_str(&format!(", 10.0.0.{}", i + 2));
        }
        let mut xff_hdrs: RequestHeaders = RequestHeaders::default();
        xff_hdrs.insert(
            HEADER_X_FORWARDED_FOR.to_owned(),
            VecDeque::from([xff_many]),
        );
        let xff_info: ForwardedInfo = spill_eng.resolve(Some(v4(10, 0, 0, 1)), &xff_hdrs);
        assert_eq!(xff_info.get_client_ip(), Some(v4(198, 51, 100, 10)));
        assert_eq!(find_forwarded_delim(b""), None);
        assert_eq!(find_forwarded_delim(b"ab,cd"), Some(2));
        assert_eq!(find_forwarded_delim(b"ab\rcd"), Some(2));
        assert_eq!(find_forwarded_delim(b"ab\ncd"), Some(2));
        assert!(!has_invalid_header_ctl(b"ok\tval"));
        assert!(has_invalid_header_ctl(b"bad\x01"));
        assert!(has_invalid_header_ctl(b"bad\x7f"));
        assert!(!has_invalid_header_ctl(b"0123456789abcdef\tgood-value"));
        assert!(has_invalid_header_ctl(b"0123456789\x01bcdef0123456789"));
        assert!(has_invalid_header_ctl(b"0123456789abcdef0123456789\x7f"));
        assert!(is_valid_forwarded_host("api.example.com:8080"));
        assert!(is_valid_forwarded_host("sub.domain.example.com"));
        assert!(!is_valid_forwarded_host("sub!valid.example.com"));
        assert!(!is_valid_forwarded_host("bad host.example.com"));

        assert!(!path_matches_prefix("/a", "/api/v1"));
        let empty_attr_ctx: Context = Context::default();
        assert!(ForwardedPlugin::get_client_ip(&empty_attr_ctx).is_none());
        let mut large_attr_ctx: Context = Context::default();
        for i in 0..20usize {
            large_attr_ctx.set_attribute(format!("pad_{i}"), i);
        }
        assert!(ForwardedPlugin::get_client_ip(&large_attr_ctx).is_none());

        let mut ka_ctx: Context = make_ctx_with_headers(
            Method::Get,
            "/ka",
            &[(
                "forwarded",
                "for=203.0.113.10;proto=https;host=a.example.com",
            )],
        );
        ka_ctx.set_attribute("unrelated_first", 1u8);
        let ka_eng: ForwardedEngine = ForwardedEngine::compile(ForwardedConfig::default()).unwrap();
        let _: Option<ForwardedInfo> = ka_eng.process(Some(v4(127, 0, 0, 1)), &mut ka_ctx);
        ka_ctx.set_attribute("extra_k", 1u8);
        let _: Option<ForwardedInfo> = ka_eng.process(Some(v4(127, 0, 0, 1)), &mut ka_ctx);
        let shared_ip: ArcAnySendSync =
            Arc::clone(ka_ctx.get_attributes().get(ATTR_MAP_KEY_CLIENT_IP).unwrap());
        let shared_info: ArcAnySendSync = Arc::clone(
            ka_ctx
                .get_attributes()
                .get(ATTR_MAP_KEY_FORWARDED_INFO)
                .unwrap(),
        );
        ka_ctx.get_mut_request().get_mut_headers().clear();
        ka_ctx.get_mut_request().get_mut_headers().insert(
            HEADER_FORWARDED.to_owned(),
            VecDeque::from(["for=\"[2001:db8::5]\"".to_owned()]),
        );
        let _: Option<ForwardedInfo> = ka_eng.process(Some(v4(127, 0, 0, 1)), &mut ka_ctx);
        drop(shared_ip);
        drop(shared_info);
        let _: Option<ForwardedInfo> = ka_eng.process(Some(v4(127, 0, 0, 1)), &mut ka_ctx);
        ka_ctx.get_mut_request().get_mut_headers().insert(
            HEADER_FORWARDED.to_owned(),
            VecDeque::from(["for=203.0.113.11;proto=http;host=b.example.com".to_owned()]),
        );
        let _: Option<ForwardedInfo> = ka_eng.process(Some(v4(127, 0, 0, 1)), &mut ka_ctx);
        ka_ctx.get_mut_request().get_mut_headers().clear();
        let _: Option<ForwardedInfo> = ka_eng.process(None, &mut ka_ctx);

        let mut large_ka: Context = make_ctx_with_headers(
            Method::Get,
            "/lka",
            &[(
                "forwarded",
                "for=203.0.113.12;proto=https;host=c.example.com",
            )],
        );
        for i in 0..20usize {
            large_ka.set_attribute(format!("lk_{i}"), i);
        }
        let _: Option<ForwardedInfo> = ka_eng.process(Some(v4(127, 0, 0, 1)), &mut large_ka);
        let _: Option<ForwardedInfo> = ka_eng.process(Some(v4(127, 0, 0, 1)), &mut large_ka);
        large_ka.get_mut_request().get_mut_headers().clear();
        let _: Option<ForwardedInfo> = ka_eng.process(None, &mut large_ka);

        let mut small_hdrs_mix: RequestHeaders = RequestHeaders::default();
        small_hdrs_mix.insert("x-len-nin".to_owned(), VecDeque::from(["1".to_owned()]));
        small_hdrs_mix.insert(
            "x-len-fifteen-1".to_owned(),
            VecDeque::from(["1".to_owned()]),
        );
        small_hdrs_mix.insert(
            "x-len-sixteen-12".to_owned(),
            VecDeque::from(["1".to_owned()]),
        );
        small_hdrs_mix.insert(
            "x-len-seventeen-1".to_owned(),
            VecDeque::from(["1".to_owned()]),
        );
        small_hdrs_mix.insert(
            "x-forwarded-port".to_owned(),
            VecDeque::from(["443".to_owned()]),
        );
        small_hdrs_mix.insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
        let extracted_small: ExtractedForwardHeaders<'_> = extract_forward_headers(&small_hdrs_mix);
        assert!(extracted_small.forwarded.is_none());
        let mask_small: u8 = spoofable_header_mask(&small_hdrs_mix);
        assert_ne!(mask_small, 0);
        strip_forwarding_headers_masked(&mut small_hdrs_mix, mask_small);
        assert!(!small_hdrs_mix.contains_key("x-forwarded-port"));

        let mut large_hdrs_mix: RequestHeaders = RequestHeaders::default();
        for i in 0..20usize {
            large_hdrs_mix.insert(format!("x-lh-{i}"), VecDeque::from(["1".to_owned()]));
        }
        large_hdrs_mix.insert(
            HEADER_FORWARDED.to_owned(),
            VecDeque::from(["for=1.2.3.4".to_owned()]),
        );
        large_hdrs_mix.insert(HEADER_X_FORWARDED_FOR.to_owned(), VecDeque::new());
        large_hdrs_mix.insert(
            "x-forwarded-port".to_owned(),
            VecDeque::from(["443".to_owned()]),
        );
        let extracted_large: ExtractedForwardHeaders<'_> = extract_forward_headers(&large_hdrs_mix);
        assert!(extracted_large.forwarded.is_some());
        let mask_large: u8 = spoofable_header_mask(&large_hdrs_mix);
        assert_ne!(mask_large, 0);
        strip_forwarding_headers_masked(&mut large_hdrs_mix, mask_large);
        assert!(!large_hdrs_mix.contains_key(HEADER_FORWARDED));

        let mut extra_cidr_cfg: ForwardedConfig =
            ForwardedConfig::default().with_trusted_preset(TrustedProxyPreset::CustomCidrs);
        for octet in 1..=6u8 {
            extra_cidr_cfg = extra_cidr_cfg
                .with_trusted_cidr(format!("10.0.{octet}.0/24"))
                .with_trusted_cidr(format!("2001:db8:{octet}::/48"));
        }
        let extra_cidr_eng: ForwardedEngine = ForwardedEngine::compile(extra_cidr_cfg).unwrap();
        let mut extra_hdrs: RequestHeaders = RequestHeaders::default();
        extra_hdrs.insert(
            HEADER_X_FORWARDED_FOR.to_owned(),
            VecDeque::from(["203.0.113.7".to_owned()]),
        );
        assert_eq!(
            extra_cidr_eng
                .resolve(Some(v4(10, 0, 6, 1)), &extra_hdrs)
                .get_client_ip(),
            Some(v4(203, 0, 113, 7))
        );
        assert_eq!(
            extra_cidr_eng
                .resolve(Some(v4(10, 0, 99, 1)), &extra_hdrs)
                .get_client_ip(),
            Some(v4(10, 0, 99, 1))
        );
        let v6_hit: IpAddr = "2001:db8:6::1".parse().unwrap();
        let v6_miss: IpAddr = "2001:db8:99::1".parse().unwrap();
        assert_eq!(
            extra_cidr_eng
                .resolve(Some(v6_hit), &extra_hdrs)
                .get_client_ip(),
            Some(v4(203, 0, 113, 7))
        );
        assert_eq!(
            extra_cidr_eng
                .resolve(Some(v6_miss), &extra_hdrs)
                .get_client_ip(),
            Some(v6_miss)
        );

        let ex_root_eng: ForwardedEngine = ForwardedEngine::compile(
            ForwardedConfig::default()
                .with_exclude_path("/")
                .with_exclude_path("")
                .with_exclude_path("/healthz")
                .with_exclude_prefix("/api"),
        )
        .unwrap();
        for (p, expect_none) in [
            ("/", true),
            ("", false),
            ("x", false),
            ("/headers", false),
            ("/otherxx", false),
            ("/app", false),
        ] {
            let mut ec: Context = make_ctx_with_headers(Method::Get, p, &[]);
            assert_eq!(
                ex_root_eng
                    .process(Some(v4(127, 0, 0, 1)), &mut ec)
                    .is_none(),
                expect_none
            );
        }
        let ex_nonroot_eng: ForwardedEngine = ForwardedEngine::compile(
            ForwardedConfig::default()
                .with_exclude_path("/healthz")
                .with_exclude_prefix("/"),
        )
        .unwrap();
        let mut ec_nr: Context = make_ctx_with_headers(Method::Get, "/", &[]);
        assert!(
            ex_nonroot_eng
                .process(Some(v4(127, 0, 0, 1)), &mut ec_nr)
                .is_none()
        );
        let ex_only_path_eng: ForwardedEngine =
            ForwardedEngine::compile(ForwardedConfig::default().with_exclude_path("/healthz"))
                .unwrap();
        let mut ec_op1: Context = make_ctx_with_headers(Method::Get, "/", &[]);
        assert!(
            ex_only_path_eng
                .process(Some(v4(127, 0, 0, 1)), &mut ec_op1)
                .is_some()
        );
        let mut ec_op2: Context = make_ctx_with_headers(Method::Get, "/other", &[]);
        assert!(
            ex_only_path_eng
                .process(Some(v4(127, 0, 0, 1)), &mut ec_op2)
                .is_some()
        );

        let mut parsed_out: Vec<ForwardedElement> = Vec::new();
        assert!(parse_rfc7239_header_into(
            "for=1.2.3.4;foo=bar;by=10.0.0.1;host=bad!host;badkey=1",
            &mut parsed_out
        ));
        assert!(parse_rfc7239_header_into(
            "for=1.2.3.4;abc=1;abcd=2;abcde=3;ab=4",
            &mut parsed_out
        ));

        let ka_eng: ForwardedEngine = ForwardedEngine::compile(
            ForwardedConfig::default().with_trusted_preset(TrustedProxyPreset::PrivateRfc1918),
        )
        .unwrap();
        let mut ka_ctx: Context = make_ctx_with_headers(
            Method::Get,
            "/ka",
            &[(
                "forwarded",
                "for=203.0.113.10;proto=https;host=a.example.com",
            )],
        );
        let _: Option<ForwardedInfo> = ka_eng.process(Some(v4(10, 0, 0, 1)), &mut ka_ctx);
        assert_eq!(
            ForwardedPlugin::get_client_ip(&ka_ctx).as_deref(),
            Some("203.0.113.10")
        );
        let _: Option<ForwardedInfo> = ka_eng.process(Some(v4(10, 0, 0, 1)), &mut ka_ctx);
        ka_ctx.get_mut_request().get_mut_headers().clear();
        let cleared_info: ForwardedInfo = ka_eng.process(None, &mut ka_ctx).unwrap();
        assert_eq!(cleared_info.get_client_ip(), None);
        assert!(cleared_info.try_get_proto().is_none());
        assert!(cleared_info.try_get_host().is_none());

        assert_eq!(
            normalize_forwarded_proto_cow(" https ").as_deref(),
            Some("https")
        );
        assert_eq!(
            normalize_forwarded_proto_cow("https ").as_deref(),
            Some("https")
        );
        assert_eq!(
            normalize_forwarded_proto_cow("httpx").as_deref(),
            Some("httpx")
        );
        assert_eq!(normalize_forwarded_proto_cow("wxx").as_deref(), Some("wxx"));
        assert_eq!(normalize_forwarded_proto_cow("wsx").as_deref(), Some("wsx"));
        assert_eq!(normalize_forwarded_proto_cow("wx").as_deref(), Some("wx"));
        assert!(parse_forwarded_for_ip(" 1.2.3.4 ").is_some());
        assert!(parse_forwarded_for_ip("1.2.3.4 ").is_some());

        let mut parsed_sp: Vec<ForwardedElement> = Vec::new();
        assert!(parse_rfc7239_header_into(
            "for = 1.2.3.4 ; protx=http; bx=1; proto=https ",
            &mut parsed_sp
        ));

        let mut ka_diff_ctx: Context = make_ctx_with_headers(
            Method::Get,
            "/ka2",
            &[(
                "forwarded",
                "for=203.0.113.10;proto=http;host=a.example.com",
            )],
        );
        ka_diff_ctx
            .get_mut_attributes()
            .insert("z".repeat(21), Arc::new(1u8));
        ka_diff_ctx
            .get_mut_attributes()
            .insert("z".repeat(23), Arc::new(1u8));
        ka_diff_ctx
            .get_mut_attributes()
            .insert("z".repeat(24), Arc::new(1u8));
        ka_diff_ctx
            .get_mut_attributes()
            .insert("z".repeat(26), Arc::new(1u8));
        let _: Option<ForwardedInfo> = ka_eng.process(Some(v4(10, 0, 0, 1)), &mut ka_diff_ctx);
        ka_diff_ctx.get_mut_request().get_mut_headers().insert(
            "forwarded".to_owned(),
            VecDeque::from(["for=203.0.113.11;proto=https;host=b.example.com".to_owned()]),
        );
        let updated_info: ForwardedInfo = ka_eng
            .process(Some(v4(10, 0, 0, 1)), &mut ka_diff_ctx)
            .unwrap();
        assert_eq!(updated_info.try_get_proto().as_deref(), Some("https"));
        assert_eq!(
            updated_info.try_get_host().as_deref(),
            Some("b.example.com")
        );

        let mut host_sp_ctx: Context = make_ctx_with_headers(
            Method::Get,
            "/hsp",
            &[
                ("x-forwarded-for", "198.51.100.7"),
                ("x-forwarded-host", " host.example.com "),
            ],
        );
        let hsp_info: ForwardedInfo = ka_eng
            .process(Some(v4(10, 0, 0, 1)), &mut host_sp_ctx)
            .unwrap();
        assert_eq!(hsp_info.try_get_host().as_deref(), Some("host.example.com"));
        let mut host_tr_ctx: Context = make_ctx_with_headers(
            Method::Get,
            "/htr",
            &[
                ("x-forwarded-for", "198.51.100.7"),
                ("x-forwarded-host", "host.example.com "),
            ],
        );
        let htr_info: ForwardedInfo = ka_eng
            .process(Some(v4(10, 0, 0, 1)), &mut host_tr_ctx)
            .unwrap();
        assert_eq!(htr_info.try_get_host().as_deref(), Some("host.example.com"));
        let mut host_empty_ctx: Context = make_ctx_with_headers(
            Method::Get,
            "/hemp",
            &[
                ("x-forwarded-for", "198.51.100.7"),
                ("x-forwarded-host", ""),
            ],
        );
        let _: Option<ForwardedInfo> = ka_eng.process(Some(v4(10, 0, 0, 1)), &mut host_empty_ctx);
    });
}
