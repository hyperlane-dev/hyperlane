use super::*;

fn set_req_hdr(ctx: &mut Context, key: &str, val: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), dq);
}

fn set_resp_hdr(ctx: &mut Context, key: &str, val: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_response()
        .get_mut_headers()
        .insert(key.to_owned(), dq);
}

fn get_req_hdr(ctx: &Context, key: &str) -> Option<String> {
    ctx.get_request()
        .get_headers()
        .get(key)
        .and_then(|v: &VecDeque<String>| v.back().cloned())
}

fn get_resp_hdr(ctx: &Context, key: &str) -> Option<String> {
    ctx.get_response()
        .get_headers()
        .get(key)
        .and_then(|v: &VecDeque<String>| v.back().cloned())
}

async fn make_test_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

#[test]
fn test_geo_fence_enums_bitmap_and_primitives() {
    let continents: [(GeoContinent, &str, u8); 7] = [
        (GeoContinent::Af, "AF", CONTINENT_AF),
        (GeoContinent::An, "AN", CONTINENT_AN),
        (GeoContinent::As, "AS", CONTINENT_AS),
        (GeoContinent::Eu, "EU", CONTINENT_EU),
        (GeoContinent::Na, "NA", CONTINENT_NA),
        (GeoContinent::Oc, "OC", CONTINENT_OC),
        (GeoContinent::Sa, "SA", CONTINENT_SA),
    ];
    for (cont, code, bit) in continents {
        assert_eq!(cont.as_str(), code);
        assert_eq!(format!("{cont}"), code);
        assert_eq!(cont.bit(), bit);
        assert_eq!(GeoContinent::parse(code), Some(cont));
        assert_eq!(GeoContinent::parse(&code.to_ascii_lowercase()), Some(cont));
    }
    assert_eq!(GeoContinent::parse(" "), None);
    assert_eq!(GeoContinent::parse("ZZ"), None);
    assert_eq!(GeoContinent::parse("EUR"), None);
    assert_eq!(GeoContinent::parse(" \tEU\t "), Some(GeoContinent::Eu));

    let outcomes: [(GeoFenceOutcome, &str, bool); 7] = [
        (GeoFenceOutcome::Allowed, "allowed", false),
        (GeoFenceOutcome::Tagged, "tagged", false),
        (GeoFenceOutcome::Redirected, "redirected", true),
        (GeoFenceOutcome::Challenged, "challenged", true),
        (GeoFenceOutcome::Blocked, "blocked", true),
        (GeoFenceOutcome::Monitored, "monitored", false),
        (GeoFenceOutcome::Excluded, "excluded", false),
    ];
    for (outcome, label, rejected) in outcomes {
        assert_eq!(outcome.as_str(), label);
        assert_eq!(outcome.is_rejected(), rejected);
    }

    let mut bm: GeoCountryBitmap = GeoCountryBitmap::empty();
    assert!(bm.is_empty());
    assert_eq!(bm.count(), 0);
    assert!(!bm.insert_bytes(*b"1A"));
    assert!(!bm.insert_bytes(*b"A1"));
    assert!(!bm.contains_bytes(*b"1A"));
    assert!(!bm.contains_bytes(*b"A1"));
    assert!(bm.insert_bytes(*b"US"));
    assert!(bm.insert_bytes(*b"DE"));
    assert!(bm.insert_bytes(*b"ZZ"));
    assert!(bm.insert_bytes(*b"AA"));
    assert!(!bm.is_empty());
    assert_eq!(bm.count(), 4);
    assert!(bm.contains_bytes(*b"US"));
    assert!(bm.contains_bytes(*b"DE"));
    assert!(bm.contains_bytes(*b"ZZ"));
    assert!(bm.contains_bytes(*b"AA"));
    assert!(!bm.contains_bytes(*b"GB"));

    assert_eq!(parse_country_code_header("us"), Some(*b"US"));
    assert_eq!(parse_country_code_header(" \tde\t "), Some(*b"DE"));
    assert_eq!(parse_country_code_header("XX"), None);
    assert_eq!(parse_country_code_header("xx"), None);
    assert_eq!(parse_country_code_header("T1"), None);
    assert_eq!(parse_country_code_header("1A"), None);
    assert_eq!(parse_country_code_header("USA"), None);
    assert_eq!(parse_country_code_header(""), None);
    assert_eq!(parse_country_code_config("gb").unwrap(), *b"GB");
    assert!(parse_country_code_config("1A").is_err());
    assert!(parse_country_code_config("A1").is_err());
    assert!(parse_country_code_config("USA").is_err());

    assert_eq!(parse_asn_value("13335"), Some(13335));
    assert_eq!(parse_asn_value("AS13335"), Some(13335));
    assert_eq!(parse_asn_value("  as15169  "), Some(15169));
    assert_eq!(parse_asn_value("0"), None);
    assert_eq!(parse_asn_value("AS"), None);
    assert_eq!(parse_asn_value("AS12x4"), None);
    assert_eq!(parse_asn_value("99999999999999999999"), None);
    assert_eq!(parse_asn_value(""), None);

    assert_eq!(
        parse_region_value("  California-US-0123456789  "),
        Some("California-US-0123456789".to_owned())
    );
    assert_eq!(parse_region_value(""), None);
    assert_eq!(parse_region_value(&"A".repeat(MAX_REGION_LEN + 1)), None);
    assert_eq!(parse_region_value("bad\nregion"), None);
    assert_eq!(parse_region_value("0123456789abcdef\x01tail"), None);
    assert_eq!(
        parse_region_value("0123456789abcdef0123456789abcdef\x7f"),
        None
    );
}

#[test]
fn test_geo_fence_simd_asn_and_cidr_helpers() {
    assert!(is_printable_ascii_simd(b""));
    assert!(is_printable_ascii_simd(b"short"));
    assert!(!is_printable_ascii_simd(b"bad\x01x"));
    assert!(!is_printable_ascii_simd(b"bad\x7fx"));
    assert!(is_printable_ascii_simd(b"0123456789abcdef"));
    assert!(is_printable_ascii_simd(
        b"0123456789abcdef0123456789abcdef_long_ok"
    ));
    assert!(!is_printable_ascii_simd(
        b"01234567\x0189abcdef0123456789abcdef"
    ));
    assert!(!is_printable_ascii_simd(
        b"0123456789abcdef0123456789abcdef\x7f"
    ));

    assert!(is_vchar_ascii_simd(b""));
    assert!(is_vchar_ascii_simd(b"/short"));
    assert!(!is_vchar_ascii_simd(b"/bad space"));
    assert!(!is_vchar_ascii_simd(b"/bad\x7f"));
    assert!(is_vchar_ascii_simd(b"/0123456789abcdef"));
    assert!(is_vchar_ascii_simd(
        b"/0123456789abcdef/0123456789abcdef/long"
    ));
    assert!(!is_vchar_ascii_simd(b"/0123456 89abcdef/0123456789abcdef"));
    assert!(!is_vchar_ascii_simd(
        b"/0123456789abcdef/0123456789abcdef\x7f"
    ));

    assert!(!is_valid_header_name(""));
    assert!(!is_valid_header_name(&"a".repeat(MAX_CONFIG_STR_LEN + 1)));
    assert!(!is_valid_header_name("bad header"));
    assert!(is_valid_header_name("X-Custom-Geo"));

    assert!(!asn_slice_contains(&[], 100));
    let small: [u32; 3] = [10, 20, 30];
    assert!(asn_slice_contains(&small, 20));
    assert!(!asn_slice_contains(&small, 25));
    let medium: [u32; 9] = [10, 20, 30, 40, 50, 60, 70, 80, 90];
    assert!(asn_slice_contains(&medium, 10));
    assert!(asn_slice_contains(&medium, 60));
    assert!(asn_slice_contains(&medium, 90));
    assert!(!asn_slice_contains(&medium, 95));
    let large: Vec<u32> = (1..=32u32).collect();
    assert!(asn_slice_contains(&large, 17));
    assert!(!asn_slice_contains(&large, 99));

    let mut ubuf: UsizeStackBuf = [const { MaybeUninit::uninit() }; USIZE_STACK_CAP];
    assert_eq!(format_usize_stack(0, &mut ubuf), b"0");
    assert_eq!(format_usize_stack(9, &mut ubuf), b"9");
    assert_eq!(format_usize_stack(42, &mut ubuf), b"42");
    assert_eq!(format_usize_stack(12345, &mut ubuf), b"12345");

    assert_eq!(normalize_request_path("/"), "/");
    assert_eq!(normalize_request_path("///"), "/");
    assert_eq!(normalize_request_path("/eu/users/"), "/eu/users");
    assert_eq!(normalize_config_path("/").unwrap().as_ref(), "/");
    assert_eq!(normalize_config_path("///").unwrap().as_ref(), "/");
    assert_eq!(normalize_config_path("/api/").unwrap().as_ref(), "/api");
    assert!(normalize_config_path("").is_err());
    assert!(normalize_config_path("no-slash").is_err());
    assert!(normalize_config_path("/bad path").is_err());
    assert!(normalize_config_path(&format!("/{}", "a".repeat(MAX_CONFIG_STR_LEN))).is_err());
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/eu", "/eu"));
    assert!(matches_segment_prefix("/eu/data", "/eu"));
    assert!(!matches_segment_prefix("/europe", "/eu"));
    assert!(!matches_segment_prefix("/e", "/eu"));

    assert_eq!(
        ipv4_cidr_range(Ipv4Addr::new(10, 0, 0, 1), 0),
        (0, u32::MAX)
    );
    assert_eq!(ipv6_cidr_range(Ipv6Addr::LOCALHOST, 0), (0, u128::MAX));
    assert!(parse_cidr_range("not-an-ip").is_err());
    assert!(parse_cidr_range("10.0.0.1/33").is_err());
    assert!(parse_cidr_range("10.0.0.1/bad").is_err());
    assert!(parse_cidr_range("fc00::/129").is_err());
    assert!(parse_cidr_range("fc00::/bad").is_err());
    assert!(parse_cidr_range("127.0.0.1").is_ok());
    assert!(parse_cidr_range("::1").is_ok());

    let mut v4_ranges: Vec<(u32, u32)> = vec![(10, 20), (15, 25), (26, 30), (100, 110), (102, 105)];
    merge_u32_ranges(&mut v4_ranges);
    assert_eq!(v4_ranges, vec![(10, 30), (100, 110)]);
    let mut v6_ranges: Vec<(u128, u128)> =
        vec![(10, 20), (15, 25), (26, 30), (100, 110), (102, 105)];
    merge_u128_ranges(&mut v6_ranges);
    assert_eq!(v6_ranges, vec![(10, 30), (100, 110)]);
}

#[test]
fn test_geo_fence_trusted_proxy_gate() {
    let proxies: CompiledTrustedProxies = CompiledTrustedProxies::compile(&[
        "10.0.0.0/8".to_owned(),
        "192.168.1.0/24".to_owned(),
        "192.168.1.128/25".to_owned(),
        "192.168.2.10/32".to_owned(),
        "fc00::/7".to_owned(),
        "::1/128".to_owned(),
    ])
    .unwrap();
    assert!(!proxies.is_trusted(None));
    assert!(proxies.is_trusted(Some(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)))));
    assert!(proxies.is_trusted(Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)))));
    assert!(proxies.is_trusted(Some(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 10)))));
    assert!(!proxies.is_trusted(Some(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 11)))));
    assert!(!proxies.is_trusted(Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))));
    let mapped: Ipv6Addr = Ipv4Addr::new(10, 1, 2, 3).to_ipv6_mapped();
    assert!(proxies.is_trusted(Some(IpAddr::V6(mapped))));
    assert!(proxies.is_trusted(Some(IpAddr::V6(Ipv6Addr::LOCALHOST))));
    assert!(proxies.is_trusted(Some(IpAddr::V6(Ipv6Addr::from_str("fd12::1").unwrap()))));
    assert!(!proxies.is_trusted(Some(IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").unwrap()))));

    let v6_only: CompiledTrustedProxies =
        CompiledTrustedProxies::compile(&["fc00::/7".to_owned()]).unwrap();
    assert!(!v6_only.is_trusted(Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))));

    let v4_only: CompiledTrustedProxies =
        CompiledTrustedProxies::compile(&["10.0.0.0/8".to_owned()]).unwrap();
    assert!(!v4_only.is_trusted(Some(IpAddr::V6(Ipv6Addr::LOCALHOST))));
}

#[test]
fn test_geo_fence_validation_errors_and_display() {
    let errs: [GeoFenceError; 8] = [
        GeoFenceError::InvalidCountryCode("123".to_owned()),
        GeoFenceError::InvalidCidr("bad".to_owned()),
        GeoFenceError::InvalidHeader("bad hdr".to_owned()),
        GeoFenceError::InvalidPath("bad".to_owned()),
        GeoFenceError::InvalidRedirect("bad".to_owned()),
        GeoFenceError::InvalidStatusCode(500),
        GeoFenceError::InvalidPolicyName("".to_owned()),
        GeoFenceError::AlreadyInitialized,
    ];
    for err in errs {
        assert!(!format!("{err}").is_empty());
    }

    assert!(
        GeoFencePlugin::compile(
            GeoFenceConfig::default()
                .with_default_policy(GeoFencePolicy::default().with_policy_name(""))
        )
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(GeoFenceConfig::default().with_default_policy(
            GeoFencePolicy::default().with_policy_name("a".repeat(MAX_CONFIG_STR_LEN + 1))
        ))
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(
            GeoFenceConfig::default()
                .with_default_policy(GeoFencePolicy::default().with_policy_name("bad\nname"))
        )
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(
            GeoFenceConfig::default()
                .with_default_policy(GeoFencePolicy::allow_countries(["INVALID"]))
        )
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(
            GeoFenceConfig::default()
                .with_default_policy(GeoFencePolicy::default().with_challenge_countries(["123"]))
        )
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(
            GeoFenceConfig::default()
                .with_default_policy(GeoFencePolicy::default().with_block_status(200))
        )
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(GeoFenceConfig::default().with_default_policy(
            GeoFencePolicy::default().with_challenge_header(200, "x-ch", "v")
        ))
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(GeoFenceConfig::default().with_default_policy(
            GeoFencePolicy::default().with_challenge_header(403, "bad hdr", "v")
        ))
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(
            GeoFenceConfig::default().with_default_policy(
                GeoFencePolicy::default().with_challenge_header(403, "x-ch", "")
            )
        )
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(GeoFenceConfig::default().with_default_policy(
            GeoFencePolicy::default().with_challenge_header(
                403,
                "x-ch",
                "a".repeat(MAX_CONFIG_STR_LEN + 1)
            )
        ))
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(GeoFenceConfig::default().with_default_policy(
            GeoFencePolicy::default().with_challenge_header(403, "x-ch", "bad\nval")
        ))
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(
            GeoFenceConfig::default().with_default_policy(
                GeoFencePolicy::default().with_action(GeoFenceAction::Redirect)
            )
        )
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(GeoFenceConfig::default().with_default_policy(
            GeoFencePolicy::default().with_redirect("https://eu.example.com", 301)
        ))
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(
            GeoFenceConfig::default()
                .with_default_policy(GeoFencePolicy::default().with_redirect("", 302))
        )
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(GeoFenceConfig::default().with_default_policy(
            GeoFencePolicy::default().with_redirect("https://eu.example.com/bad url", 302)
        ))
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(GeoFenceConfig::default().with_default_policy(
            GeoFencePolicy::default().with_redirect("a".repeat(MAX_CONFIG_STR_LEN + 1), 302)
        ))
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(
            GeoFenceConfig::default().with_country_headers(Vec::<String>::new())
        )
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(GeoFenceConfig::default().with_country_headers(["bad hdr"]))
            .is_err()
    );
    let mut bad_region: GeoFenceConfig = GeoFenceConfig::default();
    bad_region.set_region_header("bad hdr".to_owned());
    assert!(GeoFencePlugin::compile(bad_region).is_err());
    let mut bad_cont: GeoFenceConfig = GeoFenceConfig::default();
    bad_cont.set_continent_header("bad hdr".to_owned());
    assert!(GeoFencePlugin::compile(bad_cont).is_err());
    let mut bad_asn: GeoFenceConfig = GeoFenceConfig::default();
    bad_asn.set_asn_header("bad hdr".to_owned());
    assert!(GeoFencePlugin::compile(bad_asn).is_err());
    assert!(
        GeoFencePlugin::compile(GeoFenceConfig::default().with_trusted_proxies(["not-cidr"]))
            .is_err()
    );
    assert!(
        GeoFencePlugin::compile(
            GeoFenceConfig::default().with_route_rule(GeoFenceRouteRule::new(
                "no-slash",
                GeoFencePolicy::default()
            ))
        )
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(
            GeoFenceConfig::default().with_route_rule(GeoFenceRouteRule::new(
                "/eu",
                GeoFencePolicy::default().with_block_status(500)
            ))
        )
        .is_err()
    );
    assert!(
        GeoFencePlugin::compile(GeoFenceConfig::default().with_excluded_path("no-slash")).is_err()
    );
    assert!(
        GeoFencePlugin::compile(GeoFenceConfig::default().with_excluded_prefix("no-slash"))
            .is_err()
    );
}

#[test]
fn test_geo_fence_presets_actions_and_route_rules() {
    let gdpr: GeoFencePlugin =
        GeoFencePlugin::compile(GeoFenceConfig::gdpr_eu_residency()).unwrap();
    assert!(format!("{gdpr:?}").contains("GeoFencePlugin"));
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/data".to_owned());
    set_req_hdr(&mut ctx, "cf-ipcountry", "DE");
    assert_eq!(gdpr.evaluate_request(&mut ctx, None), Status::Continue);
    let summary: GeoFenceSummary = GeoFencePlugin::summary(&ctx).unwrap();
    assert_eq!(summary.country_str(), Some("DE"));
    assert_eq!(summary.get_outcome(), GeoFenceOutcome::Allowed);

    let mut us_ctx: Context = Context::default();
    us_ctx.get_mut_request().set_path("/data".to_owned());
    set_req_hdr(&mut us_ctx, "cf-ipcountry", "US");
    assert_eq!(gdpr.evaluate_request(&mut us_ctx, None), Status::Reject);
    assert_eq!(us_ctx.get_response().get_status_code(), 451);

    let mut unk_ctx: Context = Context::default();
    unk_ctx.get_mut_request().set_path("/data".to_owned());
    assert_eq!(gdpr.evaluate_request(&mut unk_ctx, None), Status::Reject);
    assert_eq!(
        GeoFencePlugin::summary(&unk_ctx).unwrap().country_str(),
        None
    );

    let embargo: GeoFencePlugin =
        GeoFencePlugin::compile(GeoFenceConfig::us_sanctions_embargo()).unwrap();
    let mut emb_ctx: Context = Context::default();
    emb_ctx.get_mut_request().set_path("/api".to_owned());
    set_req_hdr(&mut emb_ctx, "cloudfront-viewer-country", "KP");
    assert_eq!(embargo.evaluate_request(&mut emb_ctx, None), Status::Reject);
    assert_eq!(emb_ctx.get_response().get_status_code(), 451);

    let mut ok_unk: Context = Context::default();
    ok_unk.get_mut_request().set_path("/api".to_owned());
    assert_eq!(
        embargo.evaluate_request(&mut ok_unk, None),
        Status::Continue
    );

    let domestic: GeoFencePlugin =
        GeoFencePlugin::compile(GeoFenceConfig::strict_domestic_api("US")).unwrap();
    let mut dom_ctx: Context = Context::default();
    dom_ctx.get_mut_request().set_path("/internal".to_owned());
    set_req_hdr(&mut dom_ctx, "x-country-code", "GB");
    assert_eq!(
        domestic.evaluate_request(&mut dom_ctx, None),
        Status::Reject
    );
    assert_eq!(dom_ctx.get_response().get_status_code(), 403);
    dom_ctx.get_mut_request().set_method(Method::Head);
    assert_eq!(
        domestic.evaluate_request(&mut dom_ctx, None),
        Status::Reject
    );
    assert!(dom_ctx.get_response().get_body().is_empty());

    let tagging: GeoFencePlugin =
        GeoFencePlugin::compile(GeoFenceConfig::cdn_edge_tagging()).unwrap();
    let mut tag_ctx: Context = Context::default();
    tag_ctx.get_mut_request().set_path("/edge".to_owned());
    set_req_hdr(&mut tag_ctx, "cf-ipcountry", "FR");
    set_req_hdr(&mut tag_ctx, "x-geo-continent", "EU");
    set_req_hdr(&mut tag_ctx, "x-geo-asn", "AS13335");
    set_req_hdr(&mut tag_ctx, "x-geo-region", "IDF");
    assert_eq!(
        tagging.evaluate_request(&mut tag_ctx, None),
        Status::Continue
    );
    assert_eq!(
        get_req_hdr(&tag_ctx, HEADER_X_GEO_FENCE_STATUS).as_deref(),
        Some("tagged")
    );
    assert_eq!(
        get_req_hdr(&tag_ctx, HEADER_X_GEO_COUNTRY).as_deref(),
        Some("FR")
    );
    assert_eq!(
        get_req_hdr(&tag_ctx, HEADER_X_GEO_CONTINENT).as_deref(),
        Some("EU")
    );
    assert_eq!(
        get_req_hdr(&tag_ctx, HEADER_X_GEO_POLICY).as_deref(),
        Some("cdn-edge-tagging")
    );
    assert!(tagging.apply_response(&mut tag_ctx));
    assert_eq!(
        get_resp_hdr(&tag_ctx, HEADER_X_GEO_FENCE_STATUS).as_deref(),
        Some("tagged")
    );
    assert_eq!(
        get_resp_hdr(&tag_ctx, HEADER_X_GEO_COUNTRY).as_deref(),
        Some("FR")
    );

    let mut tag_unk: Context = Context::default();
    tag_unk.get_mut_request().set_path("/edge".to_owned());
    assert_eq!(
        tagging.evaluate_request(&mut tag_unk, None),
        Status::Continue
    );
    assert_eq!(
        get_req_hdr(&tag_unk, HEADER_X_GEO_COUNTRY).as_deref(),
        Some("XX")
    );
    assert_eq!(
        get_req_hdr(&tag_unk, HEADER_X_GEO_CONTINENT).as_deref(),
        Some("XX")
    );

    let monitor: GeoFencePlugin = GeoFencePlugin::compile(GeoFenceConfig::monitor_audit()).unwrap();
    let mut mon_ctx: Context = Context::default();
    mon_ctx.get_mut_request().set_path("/checkout".to_owned());
    set_req_hdr(&mut mon_ctx, "cf-ipcountry", "IR");
    assert_eq!(
        monitor.evaluate_request(&mut mon_ctx, None),
        Status::Continue
    );
    assert_eq!(
        GeoFencePlugin::summary(&mon_ctx).unwrap().get_outcome(),
        GeoFenceOutcome::Monitored
    );
    assert_eq!(monitor.metrics().get_monitored(), 1);
    monitor.stats().reset();
    assert_eq!(monitor.metrics().get_monitored(), 0);
}

#[test]
fn test_geo_fence_redirect_challenge_route_overrides_exclusions_and_maps() {
    let redir_policy: GeoFencePolicy = GeoFencePolicy::allow_countries(["EU"])
        .with_continents(CONTINENT_EU)
        .with_asns([13335, 13335, 15169])
        .with_redirect("https://eu.example.com/landing", STATUS_TEMPORARY_REDIRECT)
        .with_policy_name("eu-redirect");
    let challenge_policy: GeoFencePolicy = GeoFencePolicy::default()
        .with_mode(GeoFenceMode::DenyList)
        .with_challenge_countries(["BR"])
        .with_challenge_asns([64512])
        .with_challenge_header(
            STATUS_UNAVAILABLE_FOR_LEGAL_REASONS,
            "X-Geo-Verify",
            "captcha",
        )
        .with_policy_name("admin-challenge");
    let cfg: GeoFenceConfig = GeoFenceConfig::default()
        .with_default_policy(
            GeoFencePolicy::default()
                .with_countries(["KP"])
                .with_redirect("https://blocked.example.com", STATUS_FOUND)
                .with_policy_name("root-policy"),
        )
        .with_trusted_proxies(["10.0.0.0/8"])
        .with_route_rule(GeoFenceRouteRule::new("/eu", redir_policy))
        .with_route_rule(GeoFenceRouteRule::new("/admin", challenge_policy))
        .with_route_rule(GeoFenceRouteRule::new(
            "/open",
            GeoFencePolicy::default()
                .with_action(GeoFenceAction::Allow)
                .with_policy_name("open"),
        ))
        .with_excluded_path("/")
        .with_excluded_path("/healthz")
        .with_excluded_path("/status")
        .with_excluded_path("/p3")
        .with_excluded_path("/p4")
        .with_excluded_path("/p5")
        .with_excluded_path("/p6")
        .with_excluded_path("/p7")
        .with_excluded_path("/p8")
        .with_excluded_path("/p9")
        .with_excluded_path(format!("/{}", "x".repeat(70)))
        .with_excluded_prefix("/public")
        .with_emit_response_headers(true);
    let plugin: GeoFencePlugin = GeoFencePlugin::compile(cfg).unwrap();
    let trusted_ip: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    let untrusted_ip: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));

    let mut excl_ctx: Context = Context::default();
    excl_ctx.get_mut_request().set_path("/".to_owned());
    assert_eq!(
        plugin.evaluate_request(&mut excl_ctx, untrusted_ip),
        Status::Continue
    );
    assert_eq!(
        GeoFencePlugin::summary(&excl_ctx).unwrap().get_outcome(),
        GeoFenceOutcome::Excluded
    );
    excl_ctx.get_mut_request().set_path("/healthz".to_owned());
    assert_eq!(
        plugin.evaluate_request(&mut excl_ctx, untrusted_ip),
        Status::Continue
    );
    excl_ctx
        .get_mut_request()
        .set_path(format!("/{}", "x".repeat(70)));
    assert_eq!(
        plugin.evaluate_request(&mut excl_ctx, untrusted_ip),
        Status::Continue
    );
    excl_ctx
        .get_mut_request()
        .set_path("/public/logo.png".to_owned());
    assert_eq!(
        plugin.evaluate_request(&mut excl_ctx, untrusted_ip),
        Status::Continue
    );
    excl_ctx.get_mut_request().set_path("/publicity".to_owned());
    assert_eq!(
        plugin.evaluate_request(&mut excl_ctx, untrusted_ip),
        Status::Continue
    );
    assert!(
        !GeoFencePlugin::summary(&excl_ctx)
            .unwrap()
            .get_trusted_proxy()
    );

    let mut eu_ctx: Context = Context::default();
    eu_ctx.get_mut_request().set_path("/eu/app".to_owned());
    set_req_hdr(&mut eu_ctx, "x-geo-continent", "EU");
    assert_eq!(
        plugin.evaluate_request(&mut eu_ctx, trusted_ip),
        Status::Continue
    );
    assert!(
        GeoFencePlugin::summary(&eu_ctx)
            .unwrap()
            .get_matched_route_rule()
    );

    let mut eu_asn_ctx: Context = Context::default();
    eu_asn_ctx.get_mut_request().set_path("/eu/app".to_owned());
    set_req_hdr(&mut eu_asn_ctx, "x-geo-asn", "15169");
    assert_eq!(
        plugin.evaluate_request(&mut eu_asn_ctx, trusted_ip),
        Status::Continue
    );

    let mut eu_redir: Context = Context::default();
    eu_redir.get_mut_request().set_path("/eu/app".to_owned());
    set_req_hdr(&mut eu_redir, "cf-ipcountry", "US");
    assert_eq!(
        plugin.evaluate_request(&mut eu_redir, trusted_ip),
        Status::Reject
    );
    assert_eq!(eu_redir.get_response().get_status_code(), 307);
    assert_eq!(
        get_resp_hdr(&eu_redir, LOCATION).as_deref(),
        Some("https://eu.example.com/landing")
    );
    eu_redir.get_mut_request().set_version(HttpVersion::Http2);
    assert_eq!(
        plugin.evaluate_request(&mut eu_redir, trusted_ip),
        Status::Reject
    );
    assert_eq!(eu_redir.get_response().get_status_code(), 307);

    let mut ch_ctx: Context = Context::default();
    ch_ctx.get_mut_request().set_path("/admin/panel".to_owned());
    set_req_hdr(&mut ch_ctx, "cf-ipcountry", "BR");
    assert_eq!(
        plugin.evaluate_request(&mut ch_ctx, trusted_ip),
        Status::Reject
    );
    assert_eq!(ch_ctx.get_response().get_status_code(), 451);
    assert_eq!(
        get_resp_hdr(&ch_ctx, "x-geo-verify").as_deref(),
        Some("captcha")
    );
    ch_ctx.get_mut_request().set_method(Method::Head);
    assert_eq!(
        plugin.evaluate_request(&mut ch_ctx, trusted_ip),
        Status::Reject
    );
    assert!(ch_ctx.get_response().get_body().is_empty());

    let mut ch_asn: Context = Context::default();
    ch_asn.get_mut_request().set_path("/admin/panel".to_owned());
    set_req_hdr(&mut ch_asn, "x-geo-asn", "AS64512");
    ch_asn.get_mut_request().set_version(HttpVersion::Http2);
    assert_eq!(
        plugin.evaluate_request(&mut ch_asn, trusted_ip),
        Status::Reject
    );
    assert_eq!(ch_asn.get_response().get_status_code(), 451);

    let ch_403_plugin: GeoFencePlugin = GeoFencePlugin::compile(
        GeoFenceConfig::default()
            .with_default_policy(GeoFencePolicy::default().with_challenge_countries(["BR"])),
    )
    .unwrap();
    let mut ch403_ctx: Context = Context::default();
    ch403_ctx.get_mut_request().set_path("/app".to_owned());
    set_req_hdr(&mut ch403_ctx, "cf-ipcountry", "BR");
    assert_eq!(
        ch_403_plugin.evaluate_request(&mut ch403_ctx, None),
        Status::Reject
    );
    assert_eq!(ch403_ctx.get_response().get_status_code(), 403);
    assert!(!ch403_ctx.get_response().get_body().is_empty());

    let root_excl: GeoFencePlugin =
        GeoFencePlugin::compile(GeoFenceConfig::default().with_excluded_prefix("/")).unwrap();
    let mut re_ctx: Context = Context::default();
    re_ctx.get_mut_request().set_path("/anything".to_owned());
    assert_eq!(
        root_excl.evaluate_request(&mut re_ctx, None),
        Status::Continue
    );

    let root_rule_plugin: GeoFencePlugin = GeoFencePlugin::compile(
        GeoFenceConfig::default()
            .with_excluded_path("/tiny")
            .with_route_rule(GeoFenceRouteRule::new(
                "/",
                GeoFencePolicy::default().with_policy_name("catch-all"),
            )),
    )
    .unwrap();
    let mut rr_ctx: Context = Context::default();
    rr_ctx.get_mut_request().set_path("/tiny".to_owned());
    assert_eq!(
        root_rule_plugin.evaluate_request(&mut rr_ctx, None),
        Status::Continue
    );
    rr_ctx.get_mut_request().set_path("/other".to_owned());
    assert_eq!(
        root_rule_plugin.evaluate_request(&mut rr_ctx, None),
        Status::Continue
    );
    assert_eq!(
        GeoFencePlugin::summary(&rr_ctx).unwrap().get_policy_name(),
        "catch-all"
    );
    let mut short_ctx: Context = Context::default();
    short_ctx.get_mut_request().set_path("/a".to_owned());
    assert_eq!(
        plugin.evaluate_request(&mut short_ctx, trusted_ip),
        Status::Continue
    );

    let mon_redir_ch: GeoFencePlugin = GeoFencePlugin::compile(
        GeoFenceConfig::default()
            .with_monitor_only(true)
            .with_default_policy(
                GeoFencePolicy::default()
                    .with_countries(["KP"])
                    .with_redirect("https://r.example.com", 302)
                    .with_challenge_countries(["BR"]),
            ),
    )
    .unwrap();
    let mut mr_ctx: Context = Context::default();
    mr_ctx.get_mut_request().set_path("/x".to_owned());
    set_req_hdr(&mut mr_ctx, "cf-ipcountry", "KP");
    assert_eq!(
        mon_redir_ch.evaluate_request(&mut mr_ctx, None),
        Status::Continue
    );
    set_req_hdr(&mut mr_ctx, "cf-ipcountry", "BR");
    assert_eq!(
        mon_redir_ch.evaluate_request(&mut mr_ctx, None),
        Status::Continue
    );

    let mut no_emit_ctx: Context = Context::default();
    assert!(!ch_403_plugin.apply_response(&mut no_emit_ctx));
    assert!(!plugin.apply_response(&mut no_emit_ctx));

    let mut ctx_small_reuse: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_small_reuse
        .get_mut_attributes()
        .insert("External(\"unrelated\")".to_owned(), Arc::new(1u8));
    assert!(GeoFencePlugin::summary(&ctx_small_reuse).is_none());
    ctx_small_reuse
        .get_mut_request()
        .set_path("/open".to_owned());
    set_req_hdr(&mut ctx_small_reuse, "x-country-code", "GB");
    set_req_hdr(&mut ctx_small_reuse, "cf-ipcountry", "US");
    let _: Option<VecDeque<String>> = ctx_small_reuse
        .get_mut_request()
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    assert_eq!(
        plugin.evaluate_request(&mut ctx_small_reuse, trusted_ip),
        Status::Continue
    );
    assert_eq!(
        GeoFencePlugin::summary(&ctx_small_reuse)
            .unwrap()
            .country_str(),
        Some("US")
    );
    let held_arc: ArcAnySendSync = ctx_small_reuse
        .get_attributes()
        .get(ATTR_MAP_KEY_SUMMARY)
        .cloned()
        .unwrap();
    assert_eq!(
        plugin.evaluate_request(&mut ctx_small_reuse, trusted_ip),
        Status::Continue
    );
    drop(held_arc);
    assert_eq!(
        plugin.evaluate_request(&mut ctx_small_reuse, trusted_ip),
        Status::Continue
    );

    let mut ctx_large: Context = Context::default();
    ctx_large.get_mut_attributes().reserve(32);
    ctx_large.get_mut_request().get_mut_headers().reserve(32);
    ctx_large.get_mut_response().get_mut_headers().reserve(32);
    ctx_large.get_mut_request().set_path("/open".to_owned());
    set_req_hdr(&mut ctx_large, "cf-ipcountry", "DE");
    set_req_hdr(&mut ctx_large, "x-geo-continent", "EU");
    set_req_hdr(&mut ctx_large, "x-geo-asn", "13335");
    set_req_hdr(&mut ctx_large, "x-geo-region", "BY");
    assert!(GeoFencePlugin::summary(&ctx_large).is_none());
    assert_eq!(
        plugin.evaluate_request(&mut ctx_large, trusted_ip),
        Status::Continue
    );
    assert_eq!(
        GeoFencePlugin::summary(&ctx_large).unwrap().country_str(),
        Some("DE")
    );
    assert_eq!(
        plugin.evaluate_request(&mut ctx_large, trusted_ip),
        Status::Continue
    );
    set_resp_hdr(&mut ctx_large, "x-unrelated", "1");
    set_resp_hdr(&mut ctx_large, HEADER_X_GEO_FENCE_STATUS, "old");
    let _: Option<VecDeque<String>> = ctx_large
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_X_GEO_COUNTRY.to_owned(), VecDeque::new());
    assert!(plugin.apply_response(&mut ctx_large));
    assert!(plugin.apply_response(&mut ctx_large));

    let mut ctx_small_resp: Context = Context::default();
    ctx_small_resp
        .get_mut_request()
        .set_path("/open".to_owned());
    set_req_hdr(&mut ctx_small_resp, "cf-ipcountry", "DE");
    assert_eq!(
        plugin.evaluate_request(&mut ctx_small_resp, trusted_ip),
        Status::Continue
    );
    set_resp_hdr(&mut ctx_small_resp, "x-unrelated", "1");
    set_resp_hdr(&mut ctx_small_resp, HEADER_X_GEO_FENCE_STATUS, "old");
    let _: Option<VecDeque<String>> = ctx_small_resp
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_X_GEO_COUNTRY.to_owned(), VecDeque::new());
    assert!(plugin.apply_response(&mut ctx_small_resp));
    assert!(plugin.apply_response(&mut ctx_small_resp));

    let mut req_hdrs_small: RequestHeaders = HashMap::default();
    upsert_request_header(&mut req_hdrs_small, "x-other", "v");
    upsert_request_header(&mut req_hdrs_small, "x-geo-country", "US");
    upsert_request_header(&mut req_hdrs_small, "x-geo-country", "US");
    upsert_request_header(&mut req_hdrs_small, "x-geo-country", "DE");
    let _: Option<VecDeque<String>> = req_hdrs_small.insert("x-empty".to_owned(), VecDeque::new());
    upsert_request_header(&mut req_hdrs_small, "x-empty", "filled");
    let mut req_hdrs_large: RequestHeaders = HashMap::default();
    req_hdrs_large.reserve(32);
    upsert_request_header(&mut req_hdrs_large, "x-geo-country", "US");
    upsert_request_header(&mut req_hdrs_large, "x-geo-country", "DE");
    assert_eq!(
        req_hdrs_large
            .get("x-geo-country")
            .unwrap()
            .front()
            .unwrap(),
        "DE"
    );

    let mut pw_ctx: Context = Context::default();
    assert!(take_pending_wire(&mut pw_ctx).is_none());
    let _: Option<ArcAnySendSync> = pw_ctx
        .get_mut_attributes()
        .insert("External(\"other\")".to_owned(), Arc::new(1u8));
    let wire_a: Arc<[u8]> = Arc::from(b"HTTP/1.1 451\r\n\r\n".as_slice());
    stash_pending_wire(&mut pw_ctx, Arc::clone(&wire_a));
    stash_pending_wire(&mut pw_ctx, Arc::clone(&wire_a));
    assert!(take_pending_wire(&mut pw_ctx).is_some());
    pw_ctx.get_mut_attributes().reserve(32);
    stash_pending_wire(&mut pw_ctx, Arc::clone(&wire_a));
    stash_pending_wire(&mut pw_ctx, Arc::clone(&wire_a));
    assert!(take_pending_wire(&mut pw_ctx).is_some());
}

#[tokio::test]
async fn test_geo_fence_hooks_and_h1_wire_frames() {
    let (mut stream_pre, _client_pre): (Stream, TcpStream) = make_test_stream().await;
    let mut pre_ctx: Context = Context::default();
    assert!(GeoFencePlugin::get().is_none());
    assert_eq!(
        GeoFenceRequestHook::try_handle_sync(&mut stream_pre, &mut pre_ctx),
        Some(Status::Continue)
    );
    let hook_uninit: GeoFenceRequestHook =
        GeoFenceRequestHook::new(&mut stream_pre, &mut pre_ctx).await;
    assert_eq!(
        hook_uninit.handle(&mut stream_pre, &mut pre_ctx).await,
        Status::Continue
    );
    assert_eq!(
        GeoFenceResponseHook::try_handle_sync(&mut stream_pre, &mut pre_ctx),
        Some(Status::Continue)
    );
    let resp_hook: GeoFenceResponseHook =
        GeoFenceResponseHook::new(&mut stream_pre, &mut pre_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream_pre, &mut pre_ctx).await,
        Status::Continue
    );

    let cfg: GeoFenceConfig = GeoFenceConfig::us_sanctions_embargo()
        .with_route_rule(GeoFenceRouteRule::new(
            "/redir",
            GeoFencePolicy::deny_countries(["KP"])
                .with_redirect("https://alt.example.com", STATUS_FOUND)
                .with_policy_name("redir"),
        ))
        .with_route_rule(GeoFenceRouteRule::new(
            "/chal",
            GeoFencePolicy::default()
                .with_challenge_countries(["BR"])
                .with_policy_name("chal"),
        ))
        .with_emit_response_headers(true);
    let installed: GeoFencePlugin = GeoFencePlugin::init(cfg.clone()).unwrap();
    assert!(GeoFencePlugin::get().is_some());
    assert!(GeoFencePlugin::init(cfg).is_err());

    let (mut s_allow, _c_allow): (Stream, TcpStream) = make_test_stream().await;
    let mut allow_ctx: Context = Context::default();
    allow_ctx.get_mut_request().set_path("/api".to_owned());
    set_req_hdr(&mut allow_ctx, "cf-ipcountry", "US");
    assert_eq!(
        GeoFenceRequestHook::try_handle_sync(&mut s_allow, &mut allow_ctx),
        Some(Status::Continue)
    );
    let rh: GeoFenceResponseHook = GeoFenceResponseHook::new(&mut s_allow, &mut allow_ctx).await;
    assert_eq!(
        rh.handle(&mut s_allow, &mut allow_ctx).await,
        Status::Continue
    );
    assert_eq!(
        get_resp_hdr(&allow_ctx, HEADER_X_GEO_COUNTRY).as_deref(),
        Some("US")
    );

    let (mut s_blk, mut c_blk): (Stream, TcpStream) = make_test_stream().await;
    let mut blk_ctx: Context = Context::default();
    blk_ctx.get_mut_request().set_path("/api".to_owned());
    set_req_hdr(&mut blk_ctx, "cf-ipcountry", "KP");
    assert_eq!(
        GeoFenceRequestHook::try_handle_sync(&mut s_blk, &mut blk_ctx),
        None
    );
    let blk_hook: GeoFenceRequestHook = GeoFenceRequestHook::new(&mut s_blk, &mut blk_ctx).await;
    assert_eq!(
        blk_hook.handle(&mut s_blk, &mut blk_ctx).await,
        Status::Reject
    );
    let mut buf: [u8; 512] = [0u8; 512];
    let n: usize = c_blk.read(&mut buf).await.unwrap();
    let wire_str: &str = from_utf8(&buf[..n]).unwrap();
    assert!(wire_str.starts_with("HTTP/1.1 451 Unavailable For Legal Reasons\r\n"));
    assert!(wire_str.contains("\"status\":451"));

    let (mut s_head, mut c_head): (Stream, TcpStream) = make_test_stream().await;
    let mut head_ctx: Context = Context::default();
    head_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/api".to_owned());
    set_req_hdr(&mut head_ctx, "cf-ipcountry", "KP");
    let head_hook: GeoFenceRequestHook = GeoFenceRequestHook::new(&mut s_head, &mut head_ctx).await;
    assert_eq!(
        head_hook.handle(&mut s_head, &mut head_ctx).await,
        Status::Reject
    );
    let n_head: usize = c_head.read(&mut buf).await.unwrap();
    let head_wire: &str = from_utf8(&buf[..n_head]).unwrap();
    assert!(head_wire.ends_with("\r\n\r\n"));

    let (mut s_redir, mut c_redir): (Stream, TcpStream) = make_test_stream().await;
    let mut redir_ctx: Context = Context::default();
    redir_ctx
        .get_mut_request()
        .set_path("/redir/page".to_owned());
    set_req_hdr(&mut redir_ctx, "cf-ipcountry", "KP");
    assert_eq!(
        GeoFenceRequestHook::try_handle_sync(&mut s_redir, &mut redir_ctx),
        None
    );
    let r_hook: GeoFenceRequestHook = GeoFenceRequestHook::new(&mut s_redir, &mut redir_ctx).await;
    assert_eq!(
        r_hook.handle(&mut s_redir, &mut redir_ctx).await,
        Status::Reject
    );
    let n_r: usize = c_redir.read(&mut buf).await.unwrap();
    assert!(
        from_utf8(&buf[..n_r])
            .unwrap()
            .contains("location: https://alt.example.com")
    );

    let (mut s_rh, _c_rh): (Stream, TcpStream) = make_test_stream().await;
    let mut rh_ctx: Context = Context::default();
    rh_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/redir/page".to_owned());
    set_req_hdr(&mut rh_ctx, "cf-ipcountry", "KP");
    assert_eq!(
        GeoFenceRequestHook::try_handle_sync(&mut s_rh, &mut rh_ctx),
        None
    );

    let (mut s_ch, mut c_ch): (Stream, TcpStream) = make_test_stream().await;
    let mut ch_ctx: Context = Context::default();
    ch_ctx.get_mut_request().set_path("/chal/login".to_owned());
    set_req_hdr(&mut ch_ctx, "cf-ipcountry", "BR");
    assert_eq!(
        GeoFenceRequestHook::try_handle_sync(&mut s_ch, &mut ch_ctx),
        None
    );
    let ch_hook: GeoFenceRequestHook = GeoFenceRequestHook::new(&mut s_ch, &mut ch_ctx).await;
    assert_eq!(ch_hook.handle(&mut s_ch, &mut ch_ctx).await, Status::Reject);
    let n_ch: usize = c_ch.read(&mut buf).await.unwrap();
    assert!(
        from_utf8(&buf[..n_ch])
            .unwrap()
            .contains("x-geo-challenge: verify-region")
    );

    let (mut s_chh, _c_chh): (Stream, TcpStream) = make_test_stream().await;
    let mut chh_ctx: Context = Context::default();
    chh_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/chal/login".to_owned());
    set_req_hdr(&mut chh_ctx, "cf-ipcountry", "BR");
    assert_eq!(
        GeoFenceRequestHook::try_handle_sync(&mut s_chh, &mut chh_ctx),
        None
    );

    let (mut s_h2, _c_h2): (Stream, TcpStream) = make_test_stream().await;
    let mut h2_ctx: Context = Context::default();
    h2_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_path("/api".to_owned());
    set_req_hdr(&mut h2_ctx, "cf-ipcountry", "KP");
    assert_eq!(
        GeoFenceRequestHook::try_handle_sync(&mut s_h2, &mut h2_ctx),
        Some(Status::Reject)
    );
    let direct_ok: GeoFenceRequestHook = GeoFenceRequestHook::new(&mut s_h2, &mut allow_ctx).await;
    assert_eq!(
        direct_ok.handle(&mut s_h2, &mut allow_ctx).await,
        Status::Continue
    );

    assert!(installed.metrics().get_requests_total() >= 7);
    assert_eq!(
        GeoFencePlugin::init(GeoFenceConfig::default()).err(),
        Some(GeoFenceError::AlreadyInitialized)
    );
}

#[test]
fn test_geo_fence_full_branch_edge_cases() {
    assert_eq!(parse_country_code_header("XY"), Some(*b"XY"));
    assert_eq!(parse_asn_value("AX123"), None);
    assert_eq!(parse_asn_value("999999999999999"), None);
    assert_eq!(parse_asn_value("4294967299"), None);

    let mut wrong_type_ctx: Context = Context::default();
    let _: Option<ArcAnySendSync> = wrong_type_ctx
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(42u32));
    stash_summary_in_place(&mut wrong_type_ctx, GeoFenceSummary::default());
    assert!(GeoFencePlugin::summary(&wrong_type_ctx).is_some());

    let mut compact_headers: RequestHeaders = RequestHeaders::default();
    let mut dq_us: VecDeque<String> = VecDeque::new();
    dq_us.push_back("US".to_owned());
    let mut dq_de: VecDeque<String> = VecDeque::new();
    dq_de.push_back("DE".to_owned());
    let mut dq_bad: VecDeque<String> = VecDeque::new();
    dq_bad.push_back("XX".to_owned());
    let _: Option<VecDeque<String>> = compact_headers.insert("cf-ipcountry".to_owned(), dq_us);
    let _: Option<VecDeque<String>> =
        compact_headers.insert("cloudfront-viewer-country".to_owned(), dq_de);
    let _: Option<VecDeque<String>> = compact_headers.insert("x-country-code".to_owned(), dq_bad);
    let chain: [Box<str>; 3] = [
        "cf-ipcountry".into(),
        "cloudfront-viewer-country".into(),
        "x-country-code".into(),
    ];
    let extracted: ExtractedGeoIdentity = extract_geo_identity(
        &compact_headers,
        &chain,
        HEADER_X_GEO_REGION,
        HEADER_X_GEO_CONTINENT,
        HEADER_X_GEO_ASN,
    );
    assert_eq!(extracted.0, Some(*b"US"));

    let mut large_headers: RequestHeaders = RequestHeaders::default();
    large_headers.reserve(32);
    let _: Option<VecDeque<String>> =
        large_headers.insert("cf-ipcountry".to_owned(), VecDeque::new());
    let mut bad_cc: VecDeque<String> = VecDeque::new();
    bad_cc.push_back("XX".to_owned());
    let _: Option<VecDeque<String>> =
        large_headers.insert("cloudfront-viewer-country".to_owned(), bad_cc);
    let _: Option<VecDeque<String>> =
        large_headers.insert(HEADER_X_GEO_CONTINENT.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> =
        large_headers.insert(HEADER_X_GEO_ASN.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> =
        large_headers.insert(HEADER_X_GEO_REGION.to_owned(), VecDeque::new());
    let empty_large: ExtractedGeoIdentity = extract_geo_identity(
        &large_headers,
        &chain,
        HEADER_X_GEO_REGION,
        HEADER_X_GEO_CONTINENT,
        HEADER_X_GEO_ASN,
    );
    assert_eq!(empty_large.0, None);
    assert_eq!(empty_large.1, None);
    assert_eq!(empty_large.2, None);
    assert_eq!(empty_large.3, None);

    let mut populated_large: RequestHeaders = RequestHeaders::default();
    populated_large.reserve(32);
    let mut ok_cc: VecDeque<String> = VecDeque::new();
    ok_cc.push_back("DE".to_owned());
    let mut ok_cont: VecDeque<String> = VecDeque::new();
    ok_cont.push_back("EU".to_owned());
    let mut ok_asn: VecDeque<String> = VecDeque::new();
    ok_asn.push_back("AS15169".to_owned());
    let mut ok_reg: VecDeque<String> = VecDeque::new();
    ok_reg.push_back("eu-central-1".to_owned());
    let _: Option<VecDeque<String>> = populated_large.insert("x-country-code".to_owned(), ok_cc);
    let _: Option<VecDeque<String>> =
        populated_large.insert(HEADER_X_GEO_CONTINENT.to_owned(), ok_cont);
    let _: Option<VecDeque<String>> = populated_large.insert(HEADER_X_GEO_ASN.to_owned(), ok_asn);
    let _: Option<VecDeque<String>> =
        populated_large.insert(HEADER_X_GEO_REGION.to_owned(), ok_reg);
    let got_large: ExtractedGeoIdentity = extract_geo_identity(
        &populated_large,
        &chain,
        HEADER_X_GEO_REGION,
        HEADER_X_GEO_CONTINENT,
        HEADER_X_GEO_ASN,
    );
    assert_eq!(got_large.0, Some(*b"DE"));
    assert_eq!(got_large.1, Some(GeoContinent::Eu));
    assert_eq!(got_large.2, Some(15169));
    assert_eq!(got_large.3.as_deref(), Some("eu-central-1"));

    let mut missing_large: RequestHeaders = RequestHeaders::default();
    missing_large.reserve(32);
    let mut dummy: VecDeque<String> = VecDeque::new();
    dummy.push_back("v".to_owned());
    let _: Option<VecDeque<String>> = missing_large.insert("x-other".to_owned(), dummy);
    let miss_large: ExtractedGeoIdentity = extract_geo_identity(
        &missing_large,
        &chain,
        HEADER_X_GEO_REGION,
        HEADER_X_GEO_CONTINENT,
        HEADER_X_GEO_ASN,
    );
    assert_eq!(miss_large.0, None);

    let single_sub_table: CompiledTrustedProxies =
        CompiledTrustedProxies::compile(&["10.21.64.0/18".to_owned()]).unwrap();
    assert!(!single_sub_table.is_trusted(Some(IpAddr::V4(Ipv4Addr::new(10, 21, 0, 1)))));
    let cidr_table: CompiledTrustedProxies = CompiledTrustedProxies::compile(&[
        "10.20.0.0/17".to_owned(),
        "10.21.64.0/18".to_owned(),
        "2001:db8::/32".to_owned(),
    ])
    .unwrap();
    assert!(cidr_table.is_trusted(Some(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1)))));
    assert!(!cidr_table.is_trusted(Some(IpAddr::V4(Ipv4Addr::new(10, 21, 0, 1)))));
    assert!(cidr_table.is_trusted(Some(IpAddr::V4(Ipv4Addr::new(10, 21, 64, 1)))));
    assert!(!cidr_table.is_trusted(Some(IpAddr::V4(Ipv4Addr::new(10, 21, 200, 1)))));
    assert!(!cidr_table.is_trusted(Some(IpAddr::V6("2001:db7::1".parse().unwrap()))));
    assert!(cidr_table.is_trusted(Some(IpAddr::V6("2001:db8::1".parse().unwrap()))));
    assert!(!cidr_table.is_trusted(Some(IpAddr::V6("2001:db9::1".parse().unwrap()))));

    let mut many_cfg: GeoFenceConfig = GeoFenceConfig::default()
        .with_excluded_prefix("/long-excl-prefix")
        .with_excluded_prefix("/mid-excl")
        .with_excluded_prefix("/zzz-longer-excl-prefix")
        .with_route_rule(GeoFenceRouteRule::new(
            "/long-route-prefix",
            GeoFencePolicy::default(),
        ))
        .with_route_rule(GeoFenceRouteRule::new(
            "/mid-route",
            GeoFencePolicy::default(),
        ))
        .with_route_rule(GeoFenceRouteRule::new(
            "/mid-rout2",
            GeoFencePolicy::default(),
        ));
    assert!(GeoFencePlugin::init(GeoFenceConfig::default().with_excluded_path("bad")).is_err());
    for idx in 0..10usize {
        many_cfg = many_cfg.with_excluded_path(format!("/ex-path-{idx}"));
    }
    let many_plugin: GeoFencePlugin = GeoFencePlugin::compile(many_cfg).unwrap();
    let mut c1: Context = Context::default();
    c1.get_mut_request().set_path("/ex-path-3".to_owned());
    assert_eq!(
        many_plugin.evaluate_request(&mut c1, None),
        Status::Continue
    );
    assert_eq!(
        GeoFencePlugin::summary(&c1).unwrap().get_outcome(),
        GeoFenceOutcome::Excluded
    );
    let mut c2: Context = Context::default();
    c2.get_mut_request().set_path("/ex-path-z".to_owned());
    assert_eq!(
        many_plugin.evaluate_request(&mut c2, None),
        Status::Continue
    );
    assert_eq!(
        GeoFencePlugin::summary(&c2).unwrap().get_outcome(),
        GeoFenceOutcome::Allowed
    );
    let mut c3: Context = Context::default();
    c3.get_mut_request().set_path("/a".to_owned());
    assert_eq!(
        many_plugin.evaluate_request(&mut c3, None),
        Status::Continue
    );

    let small_excl: GeoFencePlugin =
        GeoFencePlugin::compile(GeoFenceConfig::default().with_excluded_path("/exact1")).unwrap();
    let mut c4: Context = Context::default();
    c4.get_mut_request().set_path("/exact2".to_owned());
    assert_eq!(small_excl.evaluate_request(&mut c4, None), Status::Continue);
    assert_eq!(
        GeoFencePlugin::summary(&c4).unwrap().get_outcome(),
        GeoFenceOutcome::Allowed
    );
    assert!(!is_vchar_ascii_simd(b"abcdefgh "));
    assert!(!is_vchar_ascii_simd(b"abcdefgh\x7f"));
    let mut c_reg: Context = Context::default();
    c_reg.get_mut_request().set_path("/ok".to_owned());
    let _: Option<VecDeque<String>> = c_reg
        .get_mut_request()
        .get_mut_headers()
        .insert("cf-ipcountry".to_owned(), VecDeque::new());
    assert_eq!(
        small_excl.evaluate_request(&mut c_reg, None),
        Status::Continue
    );
    let _: Option<VecDeque<String>> = c_reg.get_mut_request().get_mut_headers().insert(
        "x-geo-region".to_owned(),
        VecDeque::from(["us-east-1".to_owned()]),
    );
    assert_eq!(
        small_excl.evaluate_request(&mut c_reg, None),
        Status::Continue
    );
    let _: Option<VecDeque<String>> = c_reg.get_mut_request().get_mut_headers().insert(
        "x-geo-region".to_owned(),
        VecDeque::from(["eu-west-1".to_owned()]),
    );
    assert_eq!(
        small_excl.evaluate_request(&mut c_reg, None),
        Status::Continue
    );
    assert_eq!(
        GeoFencePlugin::summary(&c_reg).unwrap().get_region(),
        "eu-west-1"
    );
    let _: Option<VecDeque<String>> = c_reg
        .get_mut_request()
        .get_mut_headers()
        .remove("x-geo-region");
    assert_eq!(
        small_excl.evaluate_request(&mut c_reg, None),
        Status::Continue
    );
    assert!(
        GeoFencePlugin::summary(&c_reg)
            .unwrap()
            .try_get_region()
            .is_none()
    );
}
