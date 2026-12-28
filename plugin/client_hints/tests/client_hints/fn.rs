use super::*;

async fn make_test_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

fn set_req_header(req: &mut Request, key: &str, val: &str) {
    let _: Option<VecDeque<String>> = req
        .get_mut_headers()
        .insert(key.to_owned(), VecDeque::from([val.to_owned()]));
}

fn resp_header(resp: &Response, key: &str) -> Option<String> {
    resp.get_headers()
        .get(key)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .cloned()
}

#[test]
fn test_client_hint_enum_and_display() {
    let all_known: [(&str, ClientHint, bool); 18] = [
        ("Sec-CH-UA", ClientHint::SecChUa, false),
        ("Sec-CH-UA-Mobile", ClientHint::SecChUaMobile, false),
        ("Sec-CH-UA-Platform", ClientHint::SecChUaPlatform, false),
        (
            "Sec-CH-UA-Platform-Version",
            ClientHint::SecChUaPlatformVersion,
            true,
        ),
        ("Sec-CH-UA-Arch", ClientHint::SecChUaArch, true),
        ("Sec-CH-UA-Bitness", ClientHint::SecChUaBitness, true),
        ("Sec-CH-UA-Model", ClientHint::SecChUaModel, true),
        (
            "Sec-CH-UA-Full-Version-List",
            ClientHint::SecChUaFullVersionList,
            true,
        ),
        (
            "Sec-CH-Prefers-Color-Scheme",
            ClientHint::SecChPrefersColorScheme,
            true,
        ),
        (
            "Sec-CH-Prefers-Reduced-Motion",
            ClientHint::SecChPrefersReducedMotion,
            true,
        ),
        ("DPR", ClientHint::Dpr, true),
        ("Width", ClientHint::Width, true),
        ("Viewport-Width", ClientHint::ViewportWidth, true),
        ("Device-Memory", ClientHint::DeviceMemory, true),
        ("Save-Data", ClientHint::SaveData, false),
        ("RTT", ClientHint::Rtt, true),
        ("Downlink", ClientHint::Downlink, true),
        ("ECT", ClientHint::Ect, true),
    ];
    for (name, expected, high_entropy) in all_known {
        assert_eq!(expected.as_header_name(), name);
        assert_eq!(expected.to_string(), name);
        assert_eq!(expected.is_high_entropy(), high_entropy);
        assert_eq!(
            ClientHint::parse_header_name(&name.to_ascii_lowercase()),
            Some(expected.clone())
        );
        assert_eq!(
            ClientHint::parse_header_name(&format!("  {name}  ")),
            Some(expected)
        );
    }
    let custom: ClientHint = ClientHint::parse_header_name("Sec-CH-Custom-Hint").unwrap();
    assert_eq!(custom, ClientHint::Custom(Arc::from("Sec-CH-Custom-Hint")));
    assert_eq!(custom.as_header_name(), "Sec-CH-Custom-Hint");
    assert_eq!(custom.to_string(), "Sec-CH-Custom-Hint");
    assert!(custom.is_high_entropy());
    assert_eq!(ClientHint::parse_header_name(""), None);
    assert_eq!(ClientHint::parse_header_name("Bad Hint"), None);
    assert_eq!(ClientHint::parse_header_name("Bad\r\nHint"), None);
}

#[test]
fn test_preference_and_error_enums() {
    assert_eq!(EffectiveConnectionType::Slow2G.as_str(), "slow-2g");
    assert_eq!(EffectiveConnectionType::TwoG.as_str(), "2g");
    assert_eq!(EffectiveConnectionType::ThreeG.as_str(), "3g");
    assert_eq!(EffectiveConnectionType::FourG.as_str(), "4g");
    assert_eq!(EffectiveConnectionType::Slow2G.to_string(), "slow-2g");
    assert_eq!(EffectiveConnectionType::TwoG.to_string(), "2g");
    assert_eq!(EffectiveConnectionType::ThreeG.to_string(), "3g");
    assert_eq!(EffectiveConnectionType::FourG.to_string(), "4g");
    assert_eq!(
        EffectiveConnectionType::parse("\"slow-2g\""),
        Some(EffectiveConnectionType::Slow2G)
    );
    assert_eq!(
        EffectiveConnectionType::parse("2G"),
        Some(EffectiveConnectionType::TwoG)
    );
    assert_eq!(
        EffectiveConnectionType::parse(" 3g "),
        Some(EffectiveConnectionType::ThreeG)
    );
    assert_eq!(
        EffectiveConnectionType::parse("4g"),
        Some(EffectiveConnectionType::FourG)
    );
    assert_eq!(EffectiveConnectionType::parse("5g"), None);
    assert_eq!(ColorSchemePreference::Light.to_string(), "light");
    assert_eq!(ColorSchemePreference::Dark.to_string(), "dark");
    assert_eq!(
        ColorSchemePreference::NoPreference.to_string(),
        "no-preference"
    );
    assert_eq!(ReducedMotionPreference::Reduce.to_string(), "reduce");
    assert_eq!(
        ReducedMotionPreference::NoPreference.to_string(),
        "no-preference"
    );
    assert!(
        ClientHintsError::InvalidHintName("bad space".to_owned())
            .to_string()
            .contains("bad space")
    );
    assert!(
        ClientHintsError::InvalidPathPrefix("no-slash".to_owned())
            .to_string()
            .contains("no-slash")
    );
    assert!(
        ClientHintsError::AlreadyInitialized
            .to_string()
            .contains("initialized")
    );
}

#[test]
fn test_simd_and_scalar_parsers() {
    assert_eq!(find_byte_simd(b"", b','), None);
    assert_eq!(find_byte_simd(b"abc,def", b','), Some(3));
    assert_eq!(find_byte_simd(b"abcdef", b','), None);
    assert_eq!(find_byte_simd(b"0123456789abcdef,trailing", b','), Some(16));
    assert_eq!(
        find_byte_simd(b"0123456789,abcdef0123456789", b','),
        Some(10)
    );
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef,end", b','),
        Some(32)
    );
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef", b','),
        None
    );
    assert_eq!(
        find_byte_simd(b"0123456789abcdef012345,tail", b','),
        Some(22)
    );
    assert_eq!(unquote_sf_string("\"macOS\""), "macOS");
    assert_eq!(unquote_sf_string("  \"Linux\"  "), "Linux");
    assert_eq!(unquote_sf_string("Windows"), "Windows");
    assert_eq!(unquote_sf_string("\""), "\"");
    assert_eq!(unquote_sf_string("\"unterminated"), "\"unterminated");
    assert_eq!(parse_sf_bool("?1"), Some(true));
    assert_eq!(parse_sf_bool("TRUE"), Some(true));
    assert_eq!(parse_sf_bool("?0"), Some(false));
    assert_eq!(parse_sf_bool("false"), Some(false));
    assert_eq!(parse_sf_bool("maybe"), None);
    assert_eq!(parse_u32_ascii(""), None);
    assert_eq!(parse_u32_ascii("0"), Some(0));
    assert_eq!(parse_u32_ascii(" 1920 "), Some(1920));
    assert_eq!(parse_u32_ascii("12x"), None);
    assert_eq!(parse_u32_ascii("999999999999"), None);
    assert_eq!(parse_u32_ascii("4294967296"), None);
    assert_eq!(parse_f32_ascii(""), None);
    assert_eq!(parse_f32_ascii("."), None);
    assert_eq!(parse_f32_ascii("1.2.3"), None);
    assert_eq!(parse_f32_ascii("2.5x"), None);
    assert_eq!(parse_f32_ascii("999999999999999999999"), None);
    assert_eq!(parse_f32_ascii("18446744073709551616"), None);
    assert_eq!(parse_f32_ascii("2"), Some(2.0));
    assert_eq!(parse_f32_ascii("2.5"), Some(2.5));
    assert_eq!(parse_f32_ascii("0.123456789"), Some(0.1234567));
    assert_eq!(
        parse_color_scheme("\"light\""),
        Some(ColorSchemePreference::Light)
    );
    assert_eq!(
        parse_color_scheme("DARK"),
        Some(ColorSchemePreference::Dark)
    );
    assert_eq!(
        parse_color_scheme("no-preference"),
        Some(ColorSchemePreference::NoPreference)
    );
    assert_eq!(parse_color_scheme("sepia"), None);
    assert_eq!(
        parse_reduced_motion("\"reduce\""),
        Some(ReducedMotionPreference::Reduce)
    );
    assert_eq!(
        parse_reduced_motion("no-preference"),
        Some(ReducedMotionPreference::NoPreference)
    );
    assert_eq!(parse_reduced_motion("fast"), None);
    let mut ubuf: MaybeUninit<[u8; U64_STACK_BUF_LEN]> = MaybeUninit::uninit();
    assert_eq!(format_u64_stack(0, &mut ubuf), "0");
    assert_eq!(format_u64_stack(7, &mut ubuf), "7");
    assert_eq!(format_u64_stack(42, &mut ubuf), "42");
    assert_eq!(format_u64_stack(86_400, &mut ubuf), "86400");
    assert_eq!(
        format_u64_stack(u64::MAX, &mut ubuf),
        "18446744073709551615"
    );
    assert_eq!(normalize_path_prefix("/").unwrap().as_ref(), "/");
    assert_eq!(normalize_path_prefix("///").unwrap().as_ref(), "/");
    assert_eq!(
        normalize_path_prefix("/images/").unwrap().as_ref(),
        "/images"
    );
    assert!(normalize_path_prefix("").is_err());
    assert!(normalize_path_prefix("images").is_err());
    assert!(normalize_path_prefix("/bad\npath").is_err());
    assert!(normalize_path_prefix("/bad\x7fpath").is_err());
    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/images", "/images"));
    assert!(path_matches_prefix("/images/hero.webp", "/images"));
    assert!(!path_matches_prefix("/images2/hero.webp", "/images"));
    assert!(!path_matches_prefix("/img", "/images"));
}

#[test]
fn test_https_detection_variants() {
    let mut req: Request = Request::default();
    assert!(!is_request_https(&req, true));
    assert!(!is_request_https(&req, false));
    req.set_version(HttpVersion::Http3);
    assert!(is_request_https(&req, false));
    req.set_version(HttpVersion::Http1_1);
    set_req_header(&mut req, "x-forwarded-proto", "http, https");
    assert!(!is_request_https(&req, true));
    set_req_header(&mut req, "x-forwarded-proto", "https, http");
    assert!(is_request_https(&req, true));
    assert!(!is_request_https(&req, false));
    req.get_mut_headers().clear();
    set_req_header(&mut req, "x-forwarded-proto", "HTTPS");
    assert!(is_request_https(&req, true));
    req.get_mut_headers().clear();
    set_req_header(&mut req, "x-url-scheme", "http");
    assert!(!is_request_https(&req, true));
    set_req_header(&mut req, "x-url-scheme", "https");
    assert!(is_request_https(&req, true));
    req.get_mut_headers().clear();
    set_req_header(&mut req, "front-end-https", "off");
    assert!(!is_request_https(&req, true));
    set_req_header(&mut req, "front-end-https", "on");
    assert!(is_request_https(&req, true));
    req.get_mut_headers().clear();
    set_req_header(&mut req, "forwarded", "for=192.0.2.1;proto=http");
    assert!(!is_request_https(&req, true));
    set_req_header(
        &mut req,
        "forwarded",
        "for=192.0.2.1;a=1;proto=\"https\", for=198.51.100.1;proto=http",
    );
    assert!(is_request_https(&req, true));
}

#[test]
fn test_vary_merging_dedup_wildcard_and_heap_overflow() {
    let mut resp: Response = Response::default();
    let tokens: [Box<str>; 2] = ["DPR".into(), "Viewport-Width".into()];
    assert!(merge_vary_tokens(&mut resp, "DPR, Viewport-Width", &tokens));
    assert_eq!(
        resp_header(&resp, VARY).as_deref(),
        Some("DPR, Viewport-Width")
    );
    assert!(!merge_vary_tokens(
        &mut resp,
        "DPR, Viewport-Width",
        &tokens
    ));
    resp.set_header(VARY, "*");
    assert!(!merge_vary_tokens(
        &mut resp,
        "DPR, Viewport-Width",
        &tokens
    ));
    resp.set_header(VARY, "   ");
    assert!(merge_vary_tokens(&mut resp, "DPR, Viewport-Width", &tokens));
    assert_eq!(
        resp_header(&resp, VARY).as_deref(),
        Some("DPR, Viewport-Width")
    );
    resp.get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    assert!(merge_vary_tokens(&mut resp, "DPR, Viewport-Width", &tokens));
    assert_eq!(
        resp_header(&resp, VARY).as_deref(),
        Some("DPR, Viewport-Width")
    );
    resp.set_header(VARY, "Accept-Encoding, dpr");
    assert!(merge_vary_tokens(&mut resp, "DPR, Viewport-Width", &tokens));
    assert_eq!(
        resp_header(&resp, VARY).as_deref(),
        Some("Accept-Encoding, dpr, Viewport-Width")
    );
    resp.set_header(VARY, "Accept-Encoding, *");
    assert!(!merge_vary_tokens(
        &mut resp,
        "DPR, Viewport-Width",
        &tokens
    ));
    let mut huge_tokens: Vec<Box<str>> = Vec::new();
    for idx in 0..40usize {
        huge_tokens.push(format!("X-Custom-Client-Hint-Token-{idx:02}").into_boxed_str());
    }
    resp.set_header(VARY, "Accept-Encoding");
    assert!(merge_vary_tokens(&mut resp, "unused", &huge_tokens));
    let merged: String = resp_header(&resp, VARY).unwrap();
    assert!(merged.starts_with("Accept-Encoding, X-Custom-Client-Hint-Token-00"));
    assert!(merged.ends_with("X-Custom-Client-Hint-Token-39"));
}

#[test]
fn test_presets_compile_errors_and_path_rules() {
    let presets: [ClientHintsPreset; 4] = [
        ClientHintsPreset::Standard,
        ClientHintsPreset::ResponsiveMedia,
        ClientHintsPreset::UserAgentHighEntropy,
        ClientHintsPreset::Minimal,
    ];
    for preset in presets {
        let cfg: ClientHintsConfig = ClientHintsConfig::from_preset(preset);
        let engine: ClientHintsEngine = ClientHintsEngine::compile(cfg).unwrap();
        let mut ctx: Context = Context::default();
        ctx.get_mut_request()
            .set_method(Method::Get)
            .set_version(HttpVersion::Http3)
            .set_path("/page".to_owned());
        engine.apply_response(&mut ctx);
        assert!(resp_header(ctx.get_response(), HEADER_ACCEPT_CH).is_some());
    }
    assert_eq!(ClientHintsConfig::default(), ClientHintsConfig::standard());
    let bad_hint_cfg: ClientHintsConfig =
        ClientHintsConfig::minimal().with_accept_ch([ClientHint::Custom(Arc::from("Bad Hint"))]);
    assert!(matches!(
        ClientHintsEngine::compile(bad_hint_cfg),
        Err(ClientHintsError::InvalidHintName(_))
    ));
    let bad_vary_cfg: ClientHintsConfig =
        ClientHintsConfig::minimal().with_vary_hints([ClientHint::Custom(Arc::from("Bad Vary"))]);
    assert!(matches!(
        ClientHintsEngine::compile(bad_vary_cfg),
        Err(ClientHintsError::InvalidHintName(_))
    ));
    let bad_rule_prefix: ClientHintsConfig =
        ClientHintsConfig::minimal().with_path_rule(ClientHintsPathRule::bypass("relative"));
    assert!(matches!(
        ClientHintsEngine::compile(bad_rule_prefix),
        Err(ClientHintsError::InvalidPathPrefix(_))
    ));
    let bad_rule_hint: ClientHintsConfig = ClientHintsConfig::minimal().with_path_rule(
        ClientHintsPathRule::new("/images", [ClientHint::Custom(Arc::from("Invalid Space"))]),
    );
    assert!(matches!(
        ClientHintsEngine::compile(bad_rule_hint),
        Err(ClientHintsError::InvalidHintName(_))
    ));
}

#[test]
fn test_request_parsing_and_snapshot_predicates() {
    let engine: ClientHintsEngine =
        ClientHintsEngine::compile(ClientHintsConfig::default()).unwrap();
    let empty_req: Request = Request::default();
    let empty_snap: ClientHintsSnapshot = engine.parse_request(&empty_req);
    assert!(empty_snap.is_empty());
    assert!(!empty_snap.is_low_end_or_constrained());
    let mut full_req: Request = Request::default();
    set_req_header(&mut full_req, "sec-ch-ua", "\"Chromium\";v=\"131\"");
    set_req_header(&mut full_req, "sec-ch-ua-mobile", "?1");
    set_req_header(&mut full_req, "sec-ch-ua-platform", "\"macOS\"");
    set_req_header(&mut full_req, "sec-ch-ua-platform-version", "\"15.2.0\"");
    set_req_header(&mut full_req, "sec-ch-ua-arch", "\"arm\"");
    set_req_header(&mut full_req, "sec-ch-ua-bitness", "\"64\"");
    set_req_header(&mut full_req, "sec-ch-ua-model", "\"MacBookPro\"");
    set_req_header(
        &mut full_req,
        "sec-ch-ua-full-version-list",
        "\"Chromium\";v=\"131.0.0.0\"",
    );
    set_req_header(&mut full_req, "sec-ch-prefers-color-scheme", "\"dark\"");
    set_req_header(&mut full_req, "sec-ch-prefers-reduced-motion", "reduce");
    set_req_header(&mut full_req, "dpr", "2.0");
    set_req_header(&mut full_req, "width", "1200");
    set_req_header(&mut full_req, "viewport-width", "1440");
    set_req_header(&mut full_req, "device-memory", "8");
    set_req_header(&mut full_req, "save-data", "on");
    set_req_header(&mut full_req, "rtt", "50");
    set_req_header(&mut full_req, "downlink", "10.5");
    set_req_header(&mut full_req, "ect", "4g");
    let snap: ClientHintsSnapshot = engine.parse_request(&full_req);
    assert_eq!(snap.get_hint_count(), 18);
    assert!(!snap.is_empty());
    assert_eq!(snap.get_ua().as_deref(), Some("\"Chromium\";v=\"131\""));
    assert_eq!(snap.get_mobile(), Some(true));
    assert_eq!(snap.get_platform().as_deref(), Some("macOS"));
    assert_eq!(snap.get_platform_version().as_deref(), Some("15.2.0"));
    assert_eq!(snap.get_arch().as_deref(), Some("arm"));
    assert_eq!(snap.get_bitness().as_deref(), Some("64"));
    assert_eq!(snap.get_model().as_deref(), Some("MacBookPro"));
    assert_eq!(
        snap.get_full_version_list().as_deref(),
        Some("\"Chromium\";v=\"131.0.0.0\"")
    );
    assert_eq!(
        snap.get_prefers_color_scheme(),
        Some(ColorSchemePreference::Dark)
    );
    assert_eq!(
        snap.get_prefers_reduced_motion(),
        Some(ReducedMotionPreference::Reduce)
    );
    assert_eq!(snap.get_dpr(), Some(2.0));
    assert_eq!(snap.get_width(), Some(1200));
    assert_eq!(snap.get_viewport_width(), Some(1440));
    assert_eq!(snap.get_device_memory_gb(), Some(8.0));
    assert!(snap.get_save_data());
    assert_eq!(snap.get_rtt_ms(), Some(50));
    assert_eq!(snap.get_downlink_mbps(), Some(10.5));
    assert_eq!(snap.get_ect(), Some(EffectiveConnectionType::FourG));
    assert!(snap.is_low_end_or_constrained());
    let mut low_mem: Request = Request::default();
    set_req_header(&mut low_mem, "device-memory", "1.0");
    assert!(engine.parse_request(&low_mem).is_low_end_or_constrained());
    let mut slow_ect: Request = Request::default();
    set_req_header(&mut slow_ect, "ect", "2g");
    assert!(engine.parse_request(&slow_ect).is_low_end_or_constrained());
    let mut high_rtt: Request = Request::default();
    set_req_header(&mut high_rtt, "rtt", "450");
    assert!(engine.parse_request(&high_rtt).is_low_end_or_constrained());
    let mut high_spec: Request = Request::default();
    set_req_header(&mut high_spec, "device-memory", "8");
    set_req_header(&mut high_spec, "ect", "4g");
    set_req_header(&mut high_spec, "rtt", "40");
    assert!(!engine.parse_request(&high_spec).is_low_end_or_constrained());
    let mut bad_req: Request = Request::default();
    set_req_header(&mut bad_req, "sec-ch-ua", "   ");
    set_req_header(&mut bad_req, "sec-ch-ua-mobile", "invalid");
    set_req_header(&mut bad_req, "sec-ch-ua-platform", "\"\"");
    set_req_header(&mut bad_req, "sec-ch-ua-platform-version", "\"\"");
    set_req_header(&mut bad_req, "sec-ch-ua-arch", "\"\"");
    set_req_header(&mut bad_req, "sec-ch-ua-bitness", "\"\"");
    set_req_header(&mut bad_req, "sec-ch-ua-model", "\"\"");
    set_req_header(&mut bad_req, "sec-ch-ua-full-version-list", "  ");
    set_req_header(&mut bad_req, "sec-ch-prefers-color-scheme", "blue");
    set_req_header(&mut bad_req, "sec-ch-prefers-reduced-motion", "fast");
    set_req_header(&mut bad_req, "dpr", "abc");
    set_req_header(&mut bad_req, "width", "-1");
    set_req_header(&mut bad_req, "viewport-width", "nan");
    set_req_header(&mut bad_req, "device-memory", "?");
    set_req_header(&mut bad_req, "save-data", "off");
    set_req_header(&mut bad_req, "rtt", "bad");
    set_req_header(&mut bad_req, "downlink", "bad");
    set_req_header(&mut bad_req, "ect", "unknown");
    assert!(engine.parse_request(&bad_req).is_empty());
}

#[test]
fn test_engine_apply_request_response_rules_and_metrics() {
    let config: ClientHintsConfig = ClientHintsConfig::minimal()
        .with_critical_ch([ClientHint::SecChPrefersColorScheme, ClientHint::Dpr])
        .with_lifetime_secs(Some(3600))
        .with_only_on_https(true)
        .with_trust_forwarded_proto(true)
        .with_skip_if_present(true)
        .with_merge_vary(true)
        .with_vary_hints([ClientHint::Dpr, ClientHint::SaveData])
        .with_path_rule(
            ClientHintsPathRule::new("/media", [ClientHint::Dpr, ClientHint::Width])
                .with_critical_ch([ClientHint::Dpr])
                .with_lifetime_secs(Some(600)),
        )
        .with_path_rule(ClientHintsPathRule::bypass("/media/raw"));
    let engine: ClientHintsEngine = ClientHintsPlugin::compile(config).unwrap();
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/home".to_owned());
    engine.apply_request(&mut ctx);
    assert!(ClientHintsPlugin::snapshot(&ctx).is_none());
    set_req_header(ctx.get_mut_request(), "x-unrelated", "1");
    engine.apply_request(&mut ctx);
    assert!(ClientHintsPlugin::snapshot(&ctx).is_none());
    set_req_header(ctx.get_mut_request(), "dpr", "2.0");
    engine.apply_request(&mut ctx);
    assert_eq!(
        ClientHintsPlugin::snapshot(&ctx).unwrap().get_dpr(),
        Some(2.0)
    );
    set_req_header(ctx.get_mut_request(), "save-data", "on");
    engine.apply_request(&mut ctx);
    assert!(ClientHintsPlugin::snapshot(&ctx).unwrap().get_save_data());
    let shared_slot: Arc<dyn Any + Send + Sync> =
        Arc::clone(ctx.get_attributes().get(ATTR_SNAPSHOT_MAP_KEY).unwrap());
    engine.apply_request(&mut ctx);
    drop(shared_slot);
    ctx.get_mut_attributes()
        .insert(ATTR_SNAPSHOT_MAP_KEY.to_owned(), Arc::new(123usize));
    engine.apply_request(&mut ctx);
    assert!(ClientHintsPlugin::snapshot(&ctx).is_some());
    engine.apply_response(&mut ctx);
    assert!(resp_header(ctx.get_response(), HEADER_ACCEPT_CH).is_none());
    set_req_header(ctx.get_mut_request(), "x-forwarded-proto", "https");
    engine.apply_response(&mut ctx);
    assert_eq!(
        resp_header(ctx.get_response(), HEADER_ACCEPT_CH).as_deref(),
        Some("Sec-CH-UA-Mobile, Sec-CH-Prefers-Color-Scheme, Save-Data, DPR")
    );
    assert_eq!(
        resp_header(ctx.get_response(), HEADER_CRITICAL_CH).as_deref(),
        Some("Sec-CH-Prefers-Color-Scheme, DPR")
    );
    assert_eq!(
        resp_header(ctx.get_response(), HEADER_ACCEPT_CH_LIFETIME).as_deref(),
        Some("3600")
    );
    assert_eq!(
        resp_header(ctx.get_response(), VARY).as_deref(),
        Some("DPR, Save-Data")
    );
    ctx.get_mut_response().set_header(HEADER_ACCEPT_CH, "Width");
    engine.apply_response(&mut ctx);
    assert_eq!(
        resp_header(ctx.get_response(), HEADER_ACCEPT_CH).as_deref(),
        Some("Width")
    );
    let mut media_ctx: Context = Context::default();
    media_ctx
        .get_mut_request()
        .set_path("/media/photo.avif".to_owned());
    set_req_header(media_ctx.get_mut_request(), "x-forwarded-proto", "https");
    engine.apply_response(&mut media_ctx);
    assert_eq!(
        resp_header(media_ctx.get_response(), HEADER_ACCEPT_CH).as_deref(),
        Some("DPR, Width")
    );
    assert_eq!(
        resp_header(media_ctx.get_response(), HEADER_CRITICAL_CH).as_deref(),
        Some("DPR")
    );
    assert_eq!(
        resp_header(media_ctx.get_response(), HEADER_ACCEPT_CH_LIFETIME).as_deref(),
        Some("600")
    );
    let mut raw_ctx: Context = Context::default();
    raw_ctx
        .get_mut_request()
        .set_path("/media/raw/file.bin".to_owned());
    set_req_header(raw_ctx.get_mut_request(), "x-forwarded-proto", "https");
    engine.apply_response(&mut raw_ctx);
    assert!(resp_header(raw_ctx.get_response(), HEADER_ACCEPT_CH).is_none());
    let snap_metrics: ClientHintsMetricsSnapshot = engine.metrics();
    assert_eq!(snap_metrics.get_total_requests(), 6);
    assert_eq!(snap_metrics.get_hints_parsed(), 4);
    assert_eq!(snap_metrics.get_save_data_requests(), 3);
    assert_eq!(snap_metrics.get_skipped_insecure(), 1);
    assert_eq!(snap_metrics.get_accept_ch_injected(), 2);
    assert_eq!(snap_metrics.get_critical_ch_injected(), 2);
    assert_eq!(snap_metrics.get_vary_merged(), 2);
    assert_eq!(snap_metrics.get_path_overridden(), 2);
    engine.reset_metrics();
    assert_eq!(engine.metrics(), ClientHintsMetricsSnapshot::default());
    let no_parse_cfg: ClientHintsConfig = ClientHintsConfig::minimal()
        .with_accept_ch([] as [ClientHint; 0])
        .with_merge_vary(true)
        .with_parse_request_hints(false)
        .with_skip_if_present(false);
    let no_parse_engine: ClientHintsEngine = ClientHintsEngine::compile(no_parse_cfg).unwrap();
    let mut np_ctx: Context = Context::default();
    set_req_header(np_ctx.get_mut_request(), "dpr", "3");
    no_parse_engine.apply_request(&mut np_ctx);
    assert!(ClientHintsPlugin::snapshot(&np_ctx).is_none());
    no_parse_engine.apply_response(&mut np_ctx);
    assert!(resp_header(np_ctx.get_response(), HEADER_ACCEPT_CH).is_none());
    let no_vary_engine: ClientHintsEngine =
        ClientHintsEngine::compile(ClientHintsConfig::minimal().with_merge_vary(false)).unwrap();
    let mut nv_ctx: Context = Context::default();
    no_vary_engine.apply_response(&mut nv_ctx);
    assert!(resp_header(nv_ctx.get_response(), VARY).is_none());
    let mut star_vary_ctx: Context = Context::default();
    star_vary_ctx.get_mut_response().set_header(VARY, "*");
    set_req_header(
        star_vary_ctx.get_mut_request(),
        "x-forwarded-proto",
        "https",
    );
    engine.apply_response(&mut star_vary_ctx);
    assert_eq!(
        resp_header(star_vary_ctx.get_response(), VARY).as_deref(),
        Some("*")
    );
}

#[tokio::test]
async fn test_plugin_singleton_and_hooks_sync_and_async() {
    let slot: OnceLock<ClientHintsEngine> = OnceLock::new();
    let _first: ClientHintsEngine =
        ClientHintsPlugin::init_in(&slot, ClientHintsConfig::minimal()).unwrap();
    assert_eq!(
        ClientHintsPlugin::init_in(&slot, ClientHintsConfig::minimal()).err(),
        Some(ClientHintsError::AlreadyInitialized)
    );
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx_uninit: Context = Context::default();
    set_req_header(ctx_uninit.get_mut_request(), "dpr", "2");
    assert_eq!(
        ClientHintsRequestHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert_eq!(
        ClientHintsResponseHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let req_hook_u: ClientHintsRequestHook =
        ClientHintsRequestHook::new(&mut stream, &mut ctx_uninit).await;
    assert_eq!(
        req_hook_u.handle(&mut stream, &mut ctx_uninit).await,
        Status::Continue
    );
    let resp_hook_u: ClientHintsResponseHook =
        ClientHintsResponseHook::new(&mut stream, &mut ctx_uninit).await;
    assert_eq!(
        resp_hook_u.handle(&mut stream, &mut ctx_uninit).await,
        Status::Continue
    );
    assert!(ClientHintsPlugin::get().is_none());
    assert!(ClientHintsPlugin::engine().is_none());
    assert!(ClientHintsPlugin::metrics().is_none());
    let _global: ClientHintsEngine =
        ClientHintsPlugin::init(ClientHintsConfig::standard()).unwrap();
    assert!(ClientHintsPlugin::get().is_some());
    assert!(ClientHintsPlugin::engine().is_some());
    let mut ctx_sync: Context = Context::default();
    set_req_header(ctx_sync.get_mut_request(), "dpr", "3");
    set_req_header(ctx_sync.get_mut_request(), "save-data", "on");
    assert_eq!(
        ClientHintsRequestHook::try_handle_sync(&mut stream, &mut ctx_sync),
        Some(Status::Continue)
    );
    assert_eq!(
        ClientHintsPlugin::snapshot(&ctx_sync).unwrap().get_dpr(),
        Some(3.0)
    );
    assert_eq!(
        ClientHintsResponseHook::try_handle_sync(&mut stream, &mut ctx_sync),
        Some(Status::Continue)
    );
    assert!(resp_header(ctx_sync.get_response(), HEADER_ACCEPT_CH).is_some());
    let mut ctx_async: Context = Context::default();
    set_req_header(ctx_async.get_mut_request(), "viewport-width", "1280");
    let req_hook: ClientHintsRequestHook =
        ClientHintsRequestHook::new(&mut stream, &mut ctx_async).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut ctx_async).await,
        Status::Continue
    );
    assert_eq!(
        ClientHintsPlugin::snapshot(&ctx_async)
            .unwrap()
            .get_viewport_width(),
        Some(1280)
    );
    let resp_hook: ClientHintsResponseHook =
        ClientHintsResponseHook::new(&mut stream, &mut ctx_async).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx_async).await,
        Status::Continue
    );
    assert!(resp_header(ctx_async.get_response(), HEADER_ACCEPT_CH).is_some());
    let m: ClientHintsMetricsSnapshot = ClientHintsPlugin::metrics().unwrap();
    assert_eq!(m.get_total_requests(), 2);
    assert_eq!(m.get_hints_parsed(), 2);
    assert_eq!(m.get_accept_ch_injected(), 2);
}

#[test]
fn test_client_hints_large_maps_and_non_empty_response_coverage() {
    let mut ctx: Context = Context::default();
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-req-{i}"), VecDeque::from(["v".to_owned()]));
        ctx.set_attribute(format!("attr-{i}"), i);
        ctx.get_mut_response()
            .set_header(format!("x-resp-{i}"), "v");
    }
    assert!(!is_request_https(ctx.get_request(), true));
    let _: Option<VecDeque<String>> = ctx.get_mut_request().get_mut_headers().insert(
        "x-forwarded-proto".to_owned(),
        VecDeque::from(["https".to_owned()]),
    );
    assert!(is_request_https(ctx.get_request(), true));
    assert!(get_snapshot_attr(&ctx).is_none());
    put_snapshot_attr(&mut ctx, ClientHintsSnapshot::default());
    put_snapshot_attr(&mut ctx, ClientHintsSnapshot::default());
    assert!(get_snapshot_attr(&ctx).is_some());

    assert!(merge_vary_tokens(
        ctx.get_mut_response(),
        "DPR",
        &[Box::from("DPR")]
    ));
    assert!(!merge_vary_tokens(
        ctx.get_mut_response(),
        "DPR",
        &[Box::from("DPR")]
    ));

    let full_engine: ClientHintsEngine = ClientHintsEngine::compile(
        ClientHintsConfig::default()
            .with_only_on_https(false)
            .with_critical_ch(vec![ClientHint::Dpr])
            .with_lifetime_secs(Some(3600))
            .with_merge_vary(true),
    )
    .unwrap();
    let mut non_empty_ctx: Context = Context::default();
    non_empty_ctx.get_mut_request().set_path("/page".to_owned());
    non_empty_ctx
        .get_mut_response()
        .set_header("content-type", "text/html");
    full_engine.apply_response(&mut non_empty_ctx);
    assert!(non_empty_ctx.get_response().has_header(HEADER_ACCEPT_CH));
    assert!(non_empty_ctx.get_response().has_header(HEADER_CRITICAL_CH));
    assert!(
        non_empty_ctx
            .get_response()
            .has_header(HEADER_ACCEPT_CH_LIFETIME)
    );
    assert!(non_empty_ctx.get_response().has_header(VARY));

    let mut already_vary_ctx: Context = Context::default();
    already_vary_ctx
        .get_mut_request()
        .set_path("/page".to_owned());
    already_vary_ctx.get_mut_response().set_header(VARY, "*");
    full_engine.apply_response(&mut already_vary_ctx);
    assert_eq!(
        already_vary_ctx
            .get_response()
            .try_get_header_back(VARY)
            .as_deref(),
        Some("*")
    );

    let no_vary_engine: ClientHintsEngine = ClientHintsEngine::compile(
        ClientHintsConfig::from_preset(ClientHintsPreset::Minimal)
            .with_only_on_https(false)
            .with_merge_vary(false)
            .with_accept_ch(Vec::new()),
    )
    .unwrap();
    let mut empty_policy_ctx: Context = Context::default();
    empty_policy_ctx
        .get_mut_request()
        .set_path("/empty".to_owned());
    no_vary_engine.apply_response(&mut empty_policy_ctx);
    assert!(!empty_policy_ctx.get_response().has_header(HEADER_ACCEPT_CH));
    empty_policy_ctx.get_mut_response().set_header("x-pre", "1");
    no_vary_engine.apply_response(&mut empty_policy_ctx);
    assert!(!empty_policy_ctx.get_response().has_header(HEADER_ACCEPT_CH));

    let mut small_missing: Context = Context::default();
    small_missing.set_attribute("other", 1u8);
    assert!(get_snapshot_attr(&small_missing).is_none());

    let overwrite_engine: ClientHintsEngine = ClientHintsEngine::compile(
        ClientHintsConfig::default()
            .with_only_on_https(false)
            .with_skip_if_present(false)
            .with_accept_ch(Vec::new())
            .with_merge_vary(true),
    )
    .unwrap();
    let mut overwrite_ctx: Context = Context::default();
    overwrite_ctx.get_mut_request().set_path("/ow".to_owned());
    overwrite_ctx.get_mut_response().set_header("x-pre", "1");
    overwrite_engine.apply_response(&mut overwrite_ctx);
    assert!(!overwrite_ctx.get_response().has_header(HEADER_ACCEPT_CH));
}

#[test]
fn client_hints_w15_simd_prefilter_and_large_map_edges() {
    assert!(is_valid_hint_token("Sec-CH-UA-Platform-V"));
    assert!(is_valid_hint_token("Sec-CH-UA-Platform-Version-012345678"));
    assert!(!is_valid_hint_token("Sec-CH-UA-Platfor m!"));
    assert!(!is_valid_hint_token("Sec-CH-UA-Platform! "));

    let mut req: Request = Request::default();
    let _: Option<VecDeque<String>> = req
        .get_mut_headers()
        .insert("x-empty-val".to_owned(), VecDeque::new());
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back("http".to_owned());
    let _: Option<VecDeque<String>> = req
        .get_mut_headers()
        .insert("x-seventeen-chars".to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = req
        .get_mut_headers()
        .insert("x-twelve-chr".to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = req
        .get_mut_headers()
        .insert("x-fifteen-chars".to_owned(), dq.clone());
    assert!(!is_request_https(&req, true));

    let mut empty_name_req: Request = Request::default();
    let _: Option<VecDeque<String>> = empty_name_req
        .get_mut_headers()
        .insert(String::new(), dq.clone());
    let _: Option<VecDeque<String>> = empty_name_req
        .get_mut_headers()
        .insert("sec-other-hint".to_owned(), dq);
    let parse_eng: ClientHintsEngine =
        ClientHintsEngine::compile(ClientHintsConfig::default()).unwrap();
    assert!(parse_eng.parse_request(&empty_name_req).is_empty());

    let mut big_resp: Response = Response::default();
    for i in 0..20usize {
        big_resp.set_header(format!("x-ch-{i}"), "v");
    }
    assert!(!response_contains_key_compact(
        big_resp.get_headers(),
        HEADER_ACCEPT_CH
    ));
    set_response_header_in_place(&mut big_resp, HEADER_ACCEPT_CH, "Sec-CH-UA");
    assert!(response_contains_key_compact(
        big_resp.get_headers(),
        HEADER_ACCEPT_CH
    ));
    set_response_header_in_place(&mut big_resp, HEADER_ACCEPT_CH, "Sec-CH-UA");
    set_response_header_in_place(&mut big_resp, HEADER_ACCEPT_CH, "Sec-CH-UA-Mobile");
    big_resp
        .get_mut_headers()
        .get_mut(HEADER_ACCEPT_CH)
        .unwrap()
        .clear();
    set_response_header_in_place(&mut big_resp, HEADER_ACCEPT_CH, "Sec-CH-UA");

    let root_eng: ClientHintsEngine = ClientHintsEngine::compile(
        ClientHintsConfig::from_preset(ClientHintsPreset::Minimal)
            .with_only_on_https(false)
            .with_path_rule(ClientHintsPathRule::new(
                "/assets/static",
                vec![ClientHint::SecChUa],
            ))
            .with_path_rule(ClientHintsPathRule::new("/api", vec![ClientHint::SecChUa]))
            .with_path_rule(ClientHintsPathRule::new("/", vec![ClientHint::SecChUa])),
    )
    .unwrap();
    let mut ctx_root: Context = Context::default();
    ctx_root.get_mut_request().set_path("/any".to_owned());
    root_eng.apply_response(&mut ctx_root);

    let non_root_eng: ClientHintsEngine = ClientHintsEngine::compile(
        ClientHintsConfig::from_preset(ClientHintsPreset::Minimal)
            .with_only_on_https(false)
            .with_path_rule(ClientHintsPathRule::new("/api", vec![ClientHint::SecChUa]))
            .with_path_rule(ClientHintsPathRule::new("/app", vec![ClientHint::SecChUa]))
            .with_path_rule(ClientHintsPathRule::new(
                "/assets/static",
                vec![ClientHint::SecChUa],
            )),
    )
    .unwrap();
    let mut ctx_short: Context = Context::default();
    ctx_short.get_mut_request().set_path("/".to_owned());
    non_root_eng.apply_response(&mut ctx_short);
    let mut ctx_miss: Context = Context::default();
    ctx_miss.get_mut_request().set_path("/zzz/item".to_owned());
    non_root_eng.apply_response(&mut ctx_miss);

    let mut small_r: Response = Response::default();
    small_r.set_header("x-other", "v");
    assert!(!response_contains_key_compact(
        small_r.get_headers(),
        HEADER_ACCEPT_CH
    ));
    set_response_header_in_place(&mut small_r, HEADER_ACCEPT_CH, "DPR");
    assert!(response_contains_key_compact(
        small_r.get_headers(),
        HEADER_ACCEPT_CH
    ));
    assert!(vary_contains_token_simd(b"*", b"DPR"));
    assert!(vary_contains_token_simd(b"Accept-Encoding, DPR", b"DPR"));
    assert!(!vary_contains_token_simd(b"Accept-Encoding, Host,", b"DPR"));

    let mut opt_s: Option<String> = None;
    assign_opt_str_reuse(&mut opt_s, "one");
    assign_opt_str_reuse(&mut opt_s, "one");
    assign_opt_str_reuse(&mut opt_s, "two");
    assert_eq!(opt_s.as_deref(), Some("two"));

    let mut dq_h: VecDeque<String> = VecDeque::new();
    write_deque_in_place(&mut dq_h, "v1");
    write_deque_in_place(&mut dq_h, "v1");
    write_deque_in_place(&mut dq_h, "v2");
    dq_h.push_back("extra".to_owned());
    write_deque_in_place(&mut dq_h, "v3");
    assert_eq!(dq_h.len(), 1);

    let tokens_64: Vec<Box<str>> = (0..64usize)
        .map(|i: usize| format!("X-Tok-{i}").into_boxed_str())
        .collect();
    let mut dq_v64: VecDeque<String> = VecDeque::new();
    dq_v64.push_back("Accept-Encoding".to_owned());
    assert!(merge_vary_values_single_pass(&mut dq_v64, "J", &tokens_64));
    assert!(!merge_vary_values_single_pass(&mut dq_v64, "J", &tokens_64));

    let tokens_65: Vec<Box<str>> = (0..65usize)
        .map(|i: usize| format!("X-Tok-{i}").into_boxed_str())
        .collect();
    let mut dq_v65: VecDeque<String> = VecDeque::new();
    dq_v65.push_back("X-Tok-0".to_owned());
    assert!(merge_vary_values_single_pass(&mut dq_v65, "J", &tokens_65));
    assert!(!merge_vary_values_single_pass(&mut dq_v65, "J", &tokens_65));

    let mut all_miss_req: Request = Request::default();
    let long_hdr: String = format!("s{}", "x".repeat(70));
    for (k, v) in [
        (long_hdr.as_str(), "v"),
        ("123", "v"),
        ("abc", "v"),
        ("e12", "v"),
        ("w1234", "v"),
        ("d1234567", "v"),
        ("s12345678", "v"),
        ("save-data", "off"),
        ("d123456789012", "v"),
        ("s12345678901234", "v"),
        ("s123456789012345", "v"),
        ("s1234567890123456", "v"),
        ("s12345678901234567", "v"),
        ("s1234567890123456789012345", "v"),
        ("s12345678901234567890123456", "v"),
        ("s123456789012345678901234567", "v"),
        ("s1234567890123456789012345678", "v"),
    ] {
        let mut dq_item: VecDeque<String> = VecDeque::new();
        dq_item.push_back(v.to_owned());
        let _: Option<VecDeque<String>> =
            all_miss_req.get_mut_headers().insert(k.to_owned(), dq_item);
    }
    assert!(parse_eng.parse_request(&all_miss_req).is_empty());

    let mut req_ctx_reuse: Context = Context::default();
    req_ctx_reuse.set_attribute("other", 1u8);
    let mut dq_sd: VecDeque<String> = VecDeque::new();
    dq_sd.push_back("on".to_owned());
    let _: Option<VecDeque<String>> = req_ctx_reuse
        .get_mut_request()
        .get_mut_headers()
        .insert(REQ_SAVE_DATA.to_owned(), dq_sd);
    parse_eng.apply_request(&mut req_ctx_reuse);
    parse_eng.apply_request(&mut req_ctx_reuse);
    req_ctx_reuse.get_mut_request().get_mut_headers().clear();
    let mut dq_non_hint: VecDeque<String> = VecDeque::new();
    dq_non_hint.push_back("off".to_owned());
    let _: Option<VecDeque<String>> = req_ctx_reuse
        .get_mut_request()
        .get_mut_headers()
        .insert(REQ_SAVE_DATA.to_owned(), dq_non_hint);
    parse_eng.apply_request(&mut req_ctx_reuse);
    let shared_snap: ArcAnySendSync = Arc::clone(
        req_ctx_reuse
            .get_attributes()
            .get(ATTR_SNAPSHOT_MAP_KEY)
            .unwrap(),
    );
    let mut dq_dpr: VecDeque<String> = VecDeque::new();
    dq_dpr.push_back("2.0".to_owned());
    let _: Option<VecDeque<String>> = req_ctx_reuse
        .get_mut_request()
        .get_mut_headers()
        .insert(REQ_DPR.to_owned(), dq_dpr.clone());
    parse_eng.apply_request(&mut req_ctx_reuse);
    let _keep_snap: ArcAnySendSync = shared_snap;

    let mut wrong_snap_ctx: Context = Context::default();
    let _: Option<ArcAnySendSync> = wrong_snap_ctx
        .get_mut_attributes()
        .insert(ATTR_SNAPSHOT_MAP_KEY.to_owned(), Arc::new(1u8));
    let _: Option<VecDeque<String>> = wrong_snap_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(REQ_DPR.to_owned(), dq_dpr.clone());
    parse_eng.apply_request(&mut wrong_snap_ctx);

    let mut empty_after_parse_ctx: Context = Context::default();
    let mut dq_sd_off: VecDeque<String> = VecDeque::new();
    dq_sd_off.push_back("off".to_owned());
    let _: Option<VecDeque<String>> = empty_after_parse_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(REQ_SAVE_DATA.to_owned(), dq_sd_off);
    parse_eng.apply_request(&mut empty_after_parse_ctx);
    let mut fresh_arc_ctx: Context = Context::default();
    fresh_arc_ctx.set_attribute("unrelated_ch_attr", 1u8);
    put_snapshot_attr_arc(&mut fresh_arc_ctx, Arc::new(ClientHintsSnapshot::default()));
    put_snapshot_attr_arc(&mut fresh_arc_ctx, Arc::new(ClientHintsSnapshot::default()));
    let mut fresh_lg_arc_ctx: Context = Context::default();
    fresh_lg_arc_ctx.get_mut_attributes().reserve(32);
    put_snapshot_attr_arc(
        &mut fresh_lg_arc_ctx,
        Arc::new(ClientHintsSnapshot::default()),
    );

    let mut large_attr_ch: Context = Context::default();
    large_attr_ch.get_mut_attributes().reserve(32);
    large_attr_ch.set_attribute("other", 1u8);
    let _: Option<VecDeque<String>> = large_attr_ch
        .get_mut_request()
        .get_mut_headers()
        .insert(REQ_DPR.to_owned(), dq_dpr.clone());
    parse_eng.apply_request(&mut large_attr_ch);
    parse_eng.apply_request(&mut large_attr_ch);

    let mut miss_req_ctx: Context = Context::default();
    let mut dq_x: VecDeque<String> = VecDeque::new();
    dq_x.push_back("1".to_owned());
    let _: Option<VecDeque<String>> = miss_req_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(long_hdr, dq_x.clone());
    let _: Option<VecDeque<String>> = miss_req_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert("123".to_owned(), dq_x.clone());
    let _: Option<VecDeque<String>> = miss_req_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert("abc".to_owned(), dq_x);
    parse_eng.apply_request(&mut miss_req_ctx);

    let full_ch_eng: ClientHintsEngine = ClientHintsEngine::compile(
        ClientHintsConfig::responsive_media()
            .with_only_on_https(false)
            .with_skip_if_present(false)
            .with_merge_vary(true)
            .with_critical_ch([ClientHint::Dpr])
            .with_lifetime_secs(Some(3600)),
    )
    .unwrap();
    let mut sm_resp_ctx: Context = Context::default();
    sm_resp_ctx
        .get_mut_response()
        .set_header("host", "example.com")
        .set_header("x-len9-xx", "v")
        .set_header("x-len11-xxx", "v")
        .set_header("x-len18-xxxxxxxxxx", "v")
        .set_header(VARY, "Accept-Encoding")
        .set_header(HEADER_ACCEPT_CH, "old")
        .set_header(HEADER_CRITICAL_CH, "old")
        .set_header(HEADER_ACCEPT_CH_LIFETIME, "10");
    full_ch_eng.apply_response(&mut sm_resp_ctx);

    let no_extras_ch: ClientHintsEngine = ClientHintsEngine::compile(
        ClientHintsConfig::default()
            .with_only_on_https(false)
            .with_skip_if_present(false)
            .with_merge_vary(false)
            .with_accept_ch([ClientHint::Dpr])
            .with_critical_ch([])
            .with_lifetime_secs(None),
    )
    .unwrap();
    let mut ne_resp_ctx: Context = Context::default();
    ne_resp_ctx
        .get_mut_response()
        .set_header(VARY, "Accept-Encoding")
        .set_header(HEADER_ACCEPT_CH, "old")
        .set_header(HEADER_CRITICAL_CH, "old")
        .set_header(HEADER_ACCEPT_CH_LIFETIME, "10");
    no_extras_ch.apply_response(&mut ne_resp_ctx);

    let mut lg_resp_ctx: Context = Context::default();
    lg_resp_ctx.get_mut_response().get_mut_headers().reserve(32);
    lg_resp_ctx
        .get_mut_response()
        .set_header(VARY, "Accept-Encoding");
    full_ch_eng.apply_response(&mut lg_resp_ctx);
    full_ch_eng.apply_response(&mut lg_resp_ctx);

    let skip_lg_eng: ClientHintsEngine = ClientHintsEngine::compile(
        ClientHintsConfig::default()
            .with_only_on_https(false)
            .with_skip_if_present(true)
            .with_merge_vary(false)
            .with_accept_ch([ClientHint::Dpr])
            .with_critical_ch([])
            .with_lifetime_secs(None),
    )
    .unwrap();
    let mut lg_skip_ctx: Context = Context::default();
    lg_skip_ctx.get_mut_response().get_mut_headers().reserve(32);
    lg_skip_ctx.get_mut_response().set_header("x-keep", "1");
    skip_lg_eng.apply_response(&mut lg_skip_ctx);
    skip_lg_eng.apply_response(&mut lg_skip_ctx);

    let no_vary_eng: ClientHintsEngine = ClientHintsEngine::compile(
        ClientHintsConfig::default()
            .with_only_on_https(false)
            .with_skip_if_present(false)
            .with_merge_vary(true)
            .with_accept_ch([ClientHint::Dpr])
            .with_vary_hints([]),
    )
    .unwrap();
    let mut nv_sm: Context = Context::default();
    nv_sm.get_mut_response().set_header(VARY, "Host");
    no_vary_eng.apply_response(&mut nv_sm);
    let mut nv_lg: Context = Context::default();
    nv_lg.get_mut_response().get_mut_headers().reserve(32);
    nv_lg.get_mut_response().set_header("x-keep", "1");
    no_vary_eng.apply_response(&mut nv_lg);

    let no_accept_eng: ClientHintsEngine = ClientHintsEngine::compile(
        ClientHintsConfig::default()
            .with_only_on_https(false)
            .with_skip_if_present(false)
            .with_merge_vary(true)
            .with_accept_ch([])
            .with_critical_ch([])
            .with_lifetime_secs(None)
            .with_vary_hints([ClientHint::Dpr]),
    )
    .unwrap();
    let mut na_sm: Context = Context::default();
    na_sm
        .get_mut_response()
        .set_header(HEADER_ACCEPT_CH, "old")
        .set_header(VARY, "Host");
    no_accept_eng.apply_response(&mut na_sm);
    let mut na_lg: Context = Context::default();
    na_lg.get_mut_response().get_mut_headers().reserve(32);
    na_lg.get_mut_response().set_header("x-keep", "1");
    no_accept_eng.apply_response(&mut na_lg);

    let all_empty_eng: ClientHintsEngine = ClientHintsEngine::compile(
        ClientHintsConfig::default()
            .with_only_on_https(false)
            .with_skip_if_present(false)
            .with_merge_vary(true)
            .with_accept_ch([])
            .with_critical_ch([])
            .with_lifetime_secs(None)
            .with_vary_hints([]),
    )
    .unwrap();
    let mut ae_sm: Context = Context::default();
    ae_sm.get_mut_response().set_header(VARY, "Host");
    all_empty_eng.apply_response(&mut ae_sm);
    let mut ae_lg: Context = Context::default();
    ae_lg.get_mut_response().get_mut_headers().reserve(32);
    ae_lg.get_mut_response().set_header("x-keep", "1");
    all_empty_eng.apply_response(&mut ae_lg);

    assert!(
        ClientHintsEngine::compile(
            ClientHintsConfig::default()
                .with_critical_ch([ClientHint::Custom(Arc::from("bad name"))])
        )
        .is_err()
    );

    assert!(
        ClientHintsPlugin::init(
            ClientHintsConfig::default()
                .with_path_rule(ClientHintsPathRule::new("bad", [ClientHint::Dpr]))
        )
        .is_err()
    );

    let tokens_65_short: Vec<Box<str>> = (0..65usize)
        .map(|i: usize| format!("H{i}").into_boxed_str())
        .collect();
    let mut existing_64: String = String::new();
    for i in 0..64usize {
        if i > 0 {
            existing_64.push_str(", ");
        }
        existing_64.push_str(&format!("H{i}"));
    }
    let mut dq_65_fit: VecDeque<String> = VecDeque::from([existing_64]);
    assert!(merge_vary_values_single_pass(
        &mut dq_65_fit,
        "J",
        &tokens_65_short
    ));

    let mut stack_hints: StackClientHints = new_stack_client_hints();
    let big_a: String = "a".repeat(80);
    let big_b: String = "b".repeat(80);
    let big_c: String = "c".repeat(20);
    stack_hints.ua = Some(push_stack_hint_str(&mut stack_hints, &big_a));
    stack_hints.platform = Some(push_stack_hint_str(&mut stack_hints, &big_b));
    stack_hints.arch = Some(push_stack_hint_str(&mut stack_hints, &big_c));
    stack_hints.hint_count = 3;
    let mut snap_out: ClientHintsSnapshot = ClientHintsSnapshot::default();
    copy_stack_into_snapshot(&mut snap_out, &stack_hints);
    assert_eq!(snap_out.get_ua().as_deref(), Some(big_a.as_str()));
    assert_eq!(snap_out.get_platform().as_deref(), Some(big_b.as_str()));
    assert_eq!(snap_out.get_arch().as_deref(), Some(big_c.as_str()));

    let mut ctx_empty_no_ins: Context = Context::default();
    store_stack_snapshot_in_place(&mut ctx_empty_no_ins, &stack_hints, false);
    let mut ctx_big_attrs: Context = Context::default();
    for i in 0..20usize {
        ctx_big_attrs.set_attribute(format!("k_{i}"), i);
    }
    store_stack_snapshot_in_place(&mut ctx_big_attrs, &stack_hints, false);
    store_stack_snapshot_in_place(&mut ctx_big_attrs, &stack_hints, true);
    store_stack_snapshot_in_place(&mut ctx_big_attrs, &stack_hints, true);
    let shared_snap: ArcAnySendSync = Arc::new(ClientHintsSnapshot::default());
    let _keep_shared: ArcAnySendSync = Arc::clone(&shared_snap);
    let mut ctx_shared: Context = Context::default();
    put_snapshot_attr_arc(&mut ctx_shared, shared_snap);
    store_stack_snapshot_in_place(&mut ctx_shared, &stack_hints, true);
    let mut ctx_wrong_ty: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_wrong_ty
        .get_mut_attributes()
        .insert(ATTR_SNAPSHOT_MAP_KEY.to_owned(), Arc::new(99u64));
    store_stack_snapshot_in_place(&mut ctx_wrong_ty, &stack_hints, true);

    let mut ctx_arc_lg: Context = Context::default();
    for i in 0..20usize {
        ctx_arc_lg.set_attribute(format!("a_{i}"), i);
    }
    let arc_a: ArcAnySendSync = Arc::new(ClientHintsSnapshot::default());
    let _arc_keep: ArcAnySendSync = Arc::clone(&arc_a);
    put_snapshot_attr_arc(&mut ctx_arc_lg, Arc::clone(&arc_a));
    put_snapshot_attr_arc(&mut ctx_arc_lg, Arc::clone(&arc_a));
    put_snapshot_attr(&mut ctx_arc_lg, ClientHintsSnapshot::default());
    put_snapshot_attr(&mut ctx_arc_lg, ClientHintsSnapshot::default());
    let mut ctx_attr_wrong: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_attr_wrong
        .get_mut_attributes()
        .insert(ATTR_SNAPSHOT_MAP_KEY.to_owned(), Arc::new(7u64));
    put_snapshot_attr(&mut ctx_attr_wrong, ClientHintsSnapshot::default());
}
