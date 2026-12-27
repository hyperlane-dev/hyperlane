use super::*;

fn make_request(method: Method, path: &str, headers: &[(&str, &str)]) -> Request {
    let mut request: Request = Request::default();
    let _: &mut Request = request
        .set_method(method)
        .set_version(HttpVersion::Http1_1)
        .set_path(path.to_owned());
    for &(name, value) in headers {
        let mut queue: VecDeque<String> = VecDeque::new();
        queue.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = request
            .get_mut_headers()
            .insert(name.to_ascii_lowercase(), queue);
    }
    request
}

async fn make_connected_stream_pair() -> (Stream, tokio::net::TcpStream) {
    let listener: tokio::net::TcpListener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr: SocketAddr = listener.local_addr().expect("local addr");
    let (client_res, accept_res): (
        io::Result<tokio::net::TcpStream>,
        io::Result<(tokio::net::TcpStream, SocketAddr)>,
    ) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
    let client: tokio::net::TcpStream = client_res.expect("client connect");
    let (server_tcp, _): (tokio::net::TcpStream, SocketAddr) = accept_res.expect("server accept");
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

#[test]
fn test_fetch_site_mode_dest_parsing_and_labels() {
    assert_eq!(FetchSite::parse("same-origin"), FetchSite::SameOrigin);
    assert_eq!(FetchSite::parse(" SAME-ORIGIN "), FetchSite::SameOrigin);
    assert_eq!(FetchSite::parse("Same-Site"), FetchSite::SameSite);
    assert_eq!(FetchSite::parse("cross-site"), FetchSite::CrossSite);
    assert_eq!(FetchSite::parse("NONE"), FetchSite::None);
    assert_eq!(FetchSite::parse("bogus"), FetchSite::Unknown);
    assert_eq!(FetchSite::parse("xxxx"), FetchSite::Unknown);
    assert_eq!(FetchSite::parse("xxxxxxxxx"), FetchSite::Unknown);
    assert_eq!(FetchSite::parse("xxxxxxxxxx"), FetchSite::Unknown);
    assert_eq!(FetchSite::parse("xxxxxxxxxxx"), FetchSite::Unknown);
    assert_eq!(FetchSite::SameOrigin.as_str(), "same-origin");
    assert_eq!(FetchSite::SameSite.as_str(), "same-site");
    assert_eq!(FetchSite::CrossSite.as_str(), "cross-site");
    assert_eq!(FetchSite::None.as_str(), "none");
    assert_eq!(FetchSite::Unknown.as_str(), "unknown");

    assert_eq!(FetchMode::parse("navigate"), FetchMode::Navigate);
    assert_eq!(FetchMode::parse("CORS"), FetchMode::Cors);
    assert_eq!(FetchMode::parse("No-Cors"), FetchMode::NoCors);
    assert_eq!(FetchMode::parse("same-origin"), FetchMode::SameOrigin);
    assert_eq!(FetchMode::parse("websocket"), FetchMode::Websocket);
    assert_eq!(FetchMode::parse("other"), FetchMode::Unknown);
    assert_eq!(FetchMode::parse("xxxx"), FetchMode::Unknown);
    assert_eq!(FetchMode::parse("xxxxxxx"), FetchMode::Unknown);
    assert_eq!(FetchMode::parse("xxxxxxxx"), FetchMode::Unknown);
    assert_eq!(FetchMode::parse("xxxxxxxxx"), FetchMode::Unknown);
    assert_eq!(FetchMode::parse("xxxxxxxxxxx"), FetchMode::Unknown);
    assert_eq!(FetchMode::Navigate.as_str(), "navigate");
    assert_eq!(FetchMode::Cors.as_str(), "cors");
    assert_eq!(FetchMode::NoCors.as_str(), "no-cors");
    assert_eq!(FetchMode::SameOrigin.as_str(), "same-origin");
    assert_eq!(FetchMode::Websocket.as_str(), "websocket");
    assert_eq!(FetchMode::Unknown.as_str(), "unknown");

    let dest_cases: [(&str, FetchDest, &str); 18] = [
        ("document", FetchDest::Document, "document"),
        ("object", FetchDest::Object, "object"),
        ("embed", FetchDest::Embed, "embed"),
        ("iframe", FetchDest::Iframe, "iframe"),
        ("script", FetchDest::Script, "script"),
        ("IMAGE", FetchDest::Image, "image"),
        ("style", FetchDest::Style, "style"),
        ("audio", FetchDest::Audio, "audio"),
        ("video", FetchDest::Video, "video"),
        ("font", FetchDest::Font, "font"),
        ("empty", FetchDest::Empty, "empty"),
        ("worker", FetchDest::Worker, "worker"),
        ("sharedworker", FetchDest::SharedWorker, "sharedworker"),
        ("ServiceWorker", FetchDest::ServiceWorker, "serviceworker"),
        ("manifest", FetchDest::Manifest, "manifest"),
        ("frame", FetchDest::Frame, "frame"),
        ("report", FetchDest::Report, "report"),
        ("unknown-dest", FetchDest::Unknown, "unknown"),
    ];
    for (raw, expected, label) in dest_cases {
        let parsed: FetchDest = FetchDest::parse(raw);
        assert_eq!(parsed, expected);
        assert_eq!(parsed.as_str(), label);
    }
    assert_eq!(FetchDest::parse("xxxx"), FetchDest::Unknown);
    assert_eq!(FetchDest::parse("xxxxx"), FetchDest::Unknown);
    assert_eq!(FetchDest::parse("xxxxxx"), FetchDest::Unknown);
    assert_eq!(FetchDest::parse("xxxxxxxx"), FetchDest::Unknown);
    assert_eq!(FetchDest::parse("xxxxxxxxxxxx"), FetchDest::Unknown);
    assert_eq!(FetchDest::parse("xxxxxxxxxxxxx"), FetchDest::Unknown);
}

#[test]
fn test_simd_helpers_short_and_long_paths() {
    assert_eq!(find_byte_simd(b"a,b", b','), Some(1));
    assert_eq!(find_byte_simd(b"abc", b','), None);
    assert_eq!(find_byte_simd(b"0123456789abcdef,tail", b','), Some(16));
    assert_eq!(
        find_byte_simd(b"0123456789abcde,0123456789abcdef", b','),
        Some(15)
    );
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef", b','),
        None
    );

    assert!(eq_sec_fetch_prefix_ci(b"Sec-Fetch-Site"));
    assert!(!eq_sec_fetch_prefix_ci(b"Xec-Fetch-Site"));
    assert!(eq_same_origin_11(b"Same-Origin"));
    assert!(!eq_same_origin_11(b"Same-OrigiX"));

    assert!(is_safe_ascii_bytes(
        b"/api/v1/public/webhooks/endpoint",
        false
    ));
    assert!(!is_safe_ascii_bytes(
        b"/api/v1/public/web\nhooks/endpoint",
        false
    ));
    assert!(!is_safe_ascii_bytes(
        b"/api/v1/public/webhooks/end\r",
        false
    ));
    assert!(!is_safe_ascii_bytes(
        b"/api/v1/public/webhooks/end\x7f",
        false
    ));
    assert!(is_safe_ascii_bytes(
        b"text/plain; charset=utf-8; extra=ok",
        true
    ));
    assert!(!is_safe_ascii_bytes(
        b"text/plain; charset=utf-8\x00; bad=1",
        true
    ));
    assert!(!is_safe_ascii_bytes(b"text/plain\n", true));
    assert!(!is_safe_ascii_bytes(b"bad\x7f", true));
}

#[test]
fn test_config_validation_and_error_display() {
    let bad_status: FetchMetadataError = FetchMetadataEngine::compile(
        FetchMetadataConfig::default().with_reject_response(200, "text/plain", "nope"),
    )
    .err()
    .expect("200 rejected");
    assert_eq!(bad_status, FetchMetadataError::InvalidRejectStatus(200));
    assert!(bad_status.to_string().contains("200"));

    let bad_status_hi: FetchMetadataError = FetchMetadataEngine::compile(
        FetchMetadataConfig::default().with_reject_response(600, "text/plain", "nope"),
    )
    .err()
    .expect("600 rejected");
    assert_eq!(bad_status_hi, FetchMetadataError::InvalidRejectStatus(600));

    let bad_ct_empty: FetchMetadataError = FetchMetadataEngine::compile(
        FetchMetadataConfig::default().with_reject_response(403, "   ", "nope"),
    )
    .err()
    .expect("empty ct rejected");
    assert!(matches!(
        bad_ct_empty,
        FetchMetadataError::InvalidHeaderValue(_)
    ));
    assert!(bad_ct_empty.to_string().contains("header value"));

    let bad_ct_ctl: FetchMetadataError = FetchMetadataEngine::compile(
        FetchMetadataConfig::default().with_reject_response(403, "text/plain\r\nX: 1", "nope"),
    )
    .err()
    .expect("ctl ct rejected");
    assert!(matches!(
        bad_ct_ctl,
        FetchMetadataError::InvalidHeaderValue(_)
    ));

    let bad_path_empty: FetchMetadataError = FetchMetadataEngine::compile(
        FetchMetadataConfig::default().with_exempt_path(FetchMetadataPathRule::exact("")),
    )
    .err()
    .expect("empty path rejected");
    assert!(matches!(
        bad_path_empty,
        FetchMetadataError::InvalidPathRule(_)
    ));
    assert!(bad_path_empty.to_string().contains("path rule"));

    let bad_path_no_slash: FetchMetadataError = FetchMetadataEngine::compile(
        FetchMetadataConfig::default().with_exempt_path(FetchMetadataPathRule::prefix("webhooks")),
    )
    .err()
    .expect("no leading slash rejected");
    assert!(matches!(
        bad_path_no_slash,
        FetchMetadataError::InvalidPathRule(_)
    ));

    let bad_path_ctl: FetchMetadataError = FetchMetadataEngine::compile(
        FetchMetadataConfig::default().with_exempt_path(FetchMetadataPathRule::exact("/bad path")),
    )
    .err()
    .expect("space in path rejected");
    assert!(matches!(
        bad_path_ctl,
        FetchMetadataError::InvalidPathRule(_)
    ));

    let empty_path_methods: FetchMetadataError = FetchMetadataEngine::compile(
        FetchMetadataConfig::default()
            .with_exempt_path(FetchMetadataPathRule::exact("/public").with_methods(0)),
    )
    .err()
    .expect("empty path method mask rejected");
    assert_eq!(empty_path_methods, FetchMetadataError::EmptyRuleFilter);
    assert!(empty_path_methods.to_string().contains("HTTP method"));

    let empty_custom_methods: FetchMetadataError = FetchMetadataEngine::compile(
        FetchMetadataConfig::default()
            .with_custom_allow_rule(FetchMetadataAllowRule::default().with_methods(0)),
    )
    .err()
    .expect("empty custom method mask rejected");
    assert_eq!(empty_custom_methods, FetchMetadataError::EmptyRuleFilter);

    assert!(
        FetchMetadataError::AlreadyInitialized
            .to_string()
            .contains("already initialized")
    );
}

#[test]
fn test_standard_navigation_policy_decisions_and_metrics() {
    let config: FetchMetadataConfig =
        FetchMetadataConfig::from_preset(FetchMetadataPreset::StandardNavigation)
            .with_exempt_path(
                FetchMetadataPathRule::exact("/oauth/callback/").with_methods(METHOD_BIT_GET),
            )
            .with_exempt_path(
                FetchMetadataPathRule::exact("/oauth/callback").with_methods(METHOD_BIT_POST),
            )
            .with_exempt_path(
                FetchMetadataPathRule::prefix("/webhooks/").with_methods(METHOD_BIT_POST),
            )
            .with_exempt_path(
                FetchMetadataPathRule::prefix("/webhooks/stripe").with_methods(METHOD_BIT_PUT),
            )
            .with_exempt_path(
                FetchMetadataPathRule::prefix("/webhooks/github").with_methods(METHOD_BIT_PUT),
            )
            .with_custom_allow_rule(
                FetchMetadataAllowRule::default()
                    .with_methods(METHOD_BIT_GET)
                    .with_mode(FetchMode::NoCors)
                    .with_dest(FetchDest::Image)
                    .with_require_user(true),
            )
            .with_custom_allow_rule(FetchMetadataAllowRule::default().with_methods(METHOD_BIT_PUT));
    let engine: FetchMetadataEngine = FetchMetadataEngine::compile(config).expect("compile");
    assert_eq!(engine.mode(), FetchMetadataMode::Enforce);
    assert_eq!(engine.preset(), FetchMetadataPreset::StandardNavigation);

    let (d1, h1): (FetchMetadataDecision, FetchMetadataHeaders) = engine.evaluate(&make_request(
        Method::Post,
        "/api/transfer",
        &[
            ("Sec-Fetch-Site", "same-origin"),
            ("Sec-Fetch-Mode", "cors"),
            ("Sec-Fetch-Dest", "empty"),
        ],
    ));
    assert_eq!(d1, FetchMetadataDecision::AllowSameOrigin);
    assert!(d1.is_allowed());
    assert!(!d1.is_blocked());
    assert_eq!(d1.as_str(), "allow_same_origin");
    assert_eq!(h1.get_site(), Some(FetchSite::SameOrigin));
    assert_eq!(h1.get_mode(), Some(FetchMode::Cors));
    assert_eq!(h1.get_dest(), Some(FetchDest::Empty));
    assert!(!h1.get_user_activated());

    let (d2, _): (FetchMetadataDecision, FetchMetadataHeaders) = engine.evaluate(&make_request(
        Method::Get,
        "/api/profile",
        &[("Sec-Fetch-Site", "same-site")],
    ));
    assert_eq!(d2, FetchMetadataDecision::AllowSameSite);
    assert_eq!(d2.as_str(), "allow_same_site");

    let (d3, _): (FetchMetadataDecision, FetchMetadataHeaders) = engine.evaluate(&make_request(
        Method::Get,
        "/dashboard",
        &[("Sec-Fetch-Site", "none")],
    ));
    assert_eq!(d3, FetchMetadataDecision::AllowDirectNavigation);
    assert_eq!(d3.as_str(), "allow_direct_navigation");

    let (d4, _): (FetchMetadataDecision, FetchMetadataHeaders) = engine.evaluate(&make_request(
        Method::Get,
        "/article",
        &[
            ("Sec-Fetch-Site", "cross-site"),
            ("Sec-Fetch-Mode", "navigate"),
            ("Sec-Fetch-Dest", "document"),
        ],
    ));
    assert_eq!(d4, FetchMetadataDecision::AllowNavigation);
    assert_eq!(d4.as_str(), "allow_navigation");

    let (d4_head, _): (FetchMetadataDecision, FetchMetadataHeaders) =
        engine.evaluate(&make_request(
            Method::Head,
            "/article",
            &[
                ("Sec-Fetch-Site", "cross-site"),
                ("Sec-Fetch-Mode", "navigate"),
                ("Sec-Fetch-Dest", "document"),
            ],
        ));
    assert_eq!(d4_head, FetchMetadataDecision::AllowNavigation);

    for forbidden_dest in ["object", "embed", "iframe", "frame"] {
        let (db, _): (FetchMetadataDecision, FetchMetadataHeaders) =
            engine.evaluate(&make_request(
                Method::Get,
                "/embed-target",
                &[
                    ("Sec-Fetch-Site", "cross-site"),
                    ("Sec-Fetch-Mode", "navigate"),
                    ("Sec-Fetch-Dest", forbidden_dest),
                ],
            ));
        assert_eq!(db, FetchMetadataDecision::BlockCrossSite);
        assert!(db.is_blocked());
        assert_eq!(db.as_str(), "block_cross_site");
    }

    let (d_post_nav, _): (FetchMetadataDecision, FetchMetadataHeaders) =
        engine.evaluate(&make_request(
            Method::Post,
            "/transfer",
            &[
                ("Sec-Fetch-Site", "cross-site"),
                ("Sec-Fetch-Mode", "navigate"),
                ("Sec-Fetch-Dest", "document"),
            ],
        ));
    assert_eq!(d_post_nav, FetchMetadataDecision::BlockCrossSite);

    let (d_preflight, _): (FetchMetadataDecision, FetchMetadataHeaders) =
        engine.evaluate(&make_request(
            Method::Options,
            "/api/data",
            &[
                ("Sec-Fetch-Site", "cross-site"),
                ("Origin", "https://partner.example"),
                ("Access-Control-Request-Method", "POST"),
            ],
        ));
    assert_eq!(d_preflight, FetchMetadataDecision::AllowCorsPreflight);
    assert_eq!(d_preflight.as_str(), "allow_cors_preflight");

    let (d_non_preflight_opts, _): (FetchMetadataDecision, FetchMetadataHeaders) =
        engine.evaluate(&make_request(
            Method::Options,
            "/api/data",
            &[
                ("Sec-Fetch-Site", "cross-site"),
                ("Origin", "https://partner.example"),
            ],
        ));
    assert_eq!(d_non_preflight_opts, FetchMetadataDecision::BlockCrossSite);

    let (d_non_preflight_no_origin, _): (FetchMetadataDecision, FetchMetadataHeaders) = engine
        .evaluate(&make_request(
            Method::Options,
            "/api/data",
            &[
                ("Sec-Fetch-Site", "cross-site"),
                ("Access-Control-Request-Method", "POST"),
            ],
        ));
    assert_eq!(
        d_non_preflight_no_origin,
        FetchMetadataDecision::BlockCrossSite
    );

    let (d_missing, _): (FetchMetadataDecision, FetchMetadataHeaders) =
        engine.evaluate(&make_request(Method::Get, "/api/health", &[]));
    assert_eq!(d_missing, FetchMetadataDecision::AllowMissingHeaders);
    assert_eq!(d_missing.as_str(), "allow_missing_headers");

    let (d_exempt_exact, _): (FetchMetadataDecision, FetchMetadataHeaders) =
        engine.evaluate(&make_request(
            Method::Get,
            "/oauth/callback",
            &[("Sec-Fetch-Site", "cross-site")],
        ));
    assert_eq!(d_exempt_exact, FetchMetadataDecision::AllowExemptPath);
    assert_eq!(d_exempt_exact.as_str(), "allow_exempt_path");

    let (d_exempt_exact_wrong_method, _): (FetchMetadataDecision, FetchMetadataHeaders) = engine
        .evaluate(&make_request(
            Method::Delete,
            "/oauth/callback",
            &[("Sec-Fetch-Site", "cross-site")],
        ));
    assert_eq!(
        d_exempt_exact_wrong_method,
        FetchMetadataDecision::BlockCrossSite
    );

    let (d_exempt_prefix, _): (FetchMetadataDecision, FetchMetadataHeaders) =
        engine.evaluate(&make_request(
            Method::Post,
            "/webhooks/github",
            &[("Sec-Fetch-Site", "cross-site")],
        ));
    assert_eq!(d_exempt_prefix, FetchMetadataDecision::AllowExemptPath);

    let (d_exempt_prefix_exact, _): (FetchMetadataDecision, FetchMetadataHeaders) = engine
        .evaluate(&make_request(
            Method::Post,
            "/webhooks",
            &[("Sec-Fetch-Site", "cross-site")],
        ));
    assert_eq!(
        d_exempt_prefix_exact,
        FetchMetadataDecision::AllowExemptPath
    );

    let (d_exempt_short_miss, _): (FetchMetadataDecision, FetchMetadataHeaders) = engine.evaluate(
        &make_request(Method::Post, "/w", &[("Sec-Fetch-Site", "cross-site")]),
    );
    assert_eq!(d_exempt_short_miss, FetchMetadataDecision::BlockCrossSite);

    let (d_put_custom, _): (FetchMetadataDecision, FetchMetadataHeaders) =
        engine.evaluate(&make_request(
            Method::Put,
            "/api/upload",
            &[("Sec-Fetch-Site", "cross-site")],
        ));
    assert_eq!(d_put_custom, FetchMetadataDecision::AllowCustomRule);

    let (d_exempt_prefix_boundary, _): (FetchMetadataDecision, FetchMetadataHeaders) = engine
        .evaluate(&make_request(
            Method::Post,
            "/webhooks-evil/hack",
            &[("Sec-Fetch-Site", "cross-site")],
        ));
    assert_eq!(
        d_exempt_prefix_boundary,
        FetchMetadataDecision::BlockCrossSite
    );

    let (d_custom_ok, h_custom): (FetchMetadataDecision, FetchMetadataHeaders) =
        engine.evaluate(&make_request(
            Method::Get,
            "/avatar.png",
            &[
                ("Sec-Fetch-Site", "cross-site"),
                ("Sec-Fetch-Mode", "no-cors"),
                ("Sec-Fetch-Dest", "image"),
                ("Sec-Fetch-User", "?1"),
            ],
        ));
    assert_eq!(d_custom_ok, FetchMetadataDecision::AllowCustomRule);
    assert_eq!(d_custom_ok.as_str(), "allow_custom_rule");
    assert!(h_custom.get_user_activated());

    let (d_custom_no_user, _): (FetchMetadataDecision, FetchMetadataHeaders) =
        engine.evaluate(&make_request(
            Method::Get,
            "/avatar.png",
            &[
                ("Sec-Fetch-Site", "cross-site"),
                ("Sec-Fetch-Mode", "no-cors"),
                ("Sec-Fetch-Dest", "image"),
            ],
        ));
    assert_eq!(d_custom_no_user, FetchMetadataDecision::BlockCrossSite);

    let (d_custom_wrong_dest, _): (FetchMetadataDecision, FetchMetadataHeaders) =
        engine.evaluate(&make_request(
            Method::Get,
            "/avatar.js",
            &[
                ("Sec-Fetch-Site", "cross-site"),
                ("Sec-Fetch-Mode", "no-cors"),
                ("Sec-Fetch-Dest", "script"),
                ("Sec-Fetch-User", "?1"),
            ],
        ));
    assert_eq!(d_custom_wrong_dest, FetchMetadataDecision::BlockCrossSite);

    let (d_custom_wrong_mode, _): (FetchMetadataDecision, FetchMetadataHeaders) =
        engine.evaluate(&make_request(
            Method::Get,
            "/avatar.png",
            &[
                ("Sec-Fetch-Site", "cross-site"),
                ("Sec-Fetch-Mode", "cors"),
                ("Sec-Fetch-Dest", "image"),
                ("Sec-Fetch-User", "?1"),
            ],
        ));
    assert_eq!(d_custom_wrong_mode, FetchMetadataDecision::BlockCrossSite);

    let (d_invalid_site, _): (FetchMetadataDecision, FetchMetadataHeaders) = engine.evaluate(
        &make_request(Method::Get, "/api/x", &[("Sec-Fetch-Site", "malformed")]),
    );
    assert_eq!(d_invalid_site, FetchMetadataDecision::BlockInvalidSite);
    assert_eq!(d_invalid_site.as_str(), "block_invalid_site");

    let snap: FetchMetadataMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_allowed_same_origin(), 1);
    assert_eq!(snap.get_allowed_same_site(), 1);
    assert_eq!(snap.get_allowed_direct(), 1);
    assert_eq!(snap.get_allowed_navigation(), 2);
    assert_eq!(snap.get_allowed_preflight(), 1);
    assert_eq!(snap.get_allowed_missing(), 1);
    assert_eq!(snap.get_allowed_exempt(), 3);
    assert_eq!(snap.get_allowed_custom(), 2);
    assert_eq!(snap.get_blocked_enforced(), 14);
    assert_eq!(snap.get_blocked_report_only(), 0);
    assert_eq!(snap.get_total_requests(), 26);
}

#[test]
fn test_strict_api_only_report_only_root_exempt_and_all_methods() {
    let strict_engine: FetchMetadataEngine = FetchMetadataEngine::compile(
        FetchMetadataConfig::from_preset(FetchMetadataPreset::Strict)
            .with_allow_missing_headers(false)
            .with_allow_cors_preflight(false)
            .with_allow_same_site(false)
            .with_allow_top_level_navigation(false)
            .with_inject_vary(false)
            .with_mode(FetchMetadataMode::ReportOnly),
    )
    .expect("compile strict");
    assert_eq!(strict_engine.mode(), FetchMetadataMode::ReportOnly);
    assert_eq!(strict_engine.preset(), FetchMetadataPreset::Strict);

    let (d_missing, _): (FetchMetadataDecision, FetchMetadataHeaders) =
        strict_engine.evaluate(&make_request(Method::Patch, "/api/item", &[]));
    assert_eq!(d_missing, FetchMetadataDecision::BlockMissingHeaders);
    assert_eq!(d_missing.as_str(), "block_missing_headers");

    let (d_same_site, _): (FetchMetadataDecision, FetchMetadataHeaders) =
        strict_engine.evaluate(&make_request(
            Method::Trace,
            "/api/item",
            &[("Sec-Fetch-Site", "same-site")],
        ));
    assert_eq!(d_same_site, FetchMetadataDecision::BlockCrossSite);

    let (d_connect, _): (FetchMetadataDecision, FetchMetadataHeaders) =
        strict_engine.evaluate(&make_request(
            Method::Connect,
            "/api/item",
            &[("Sec-Fetch-Site", "same-origin")],
        ));
    assert_eq!(d_connect, FetchMetadataDecision::AllowSameOrigin);

    let (d_custom_method, _): (FetchMetadataDecision, FetchMetadataHeaders) = strict_engine
        .evaluate(&make_request(
            Method::Unknown("PURGE".to_owned()),
            "/api/item",
            &[("Sec-Fetch-Site", "same-origin")],
        ));
    assert_eq!(d_custom_method, FetchMetadataDecision::AllowSameOrigin);

    let snap: FetchMetadataMetricsSnapshot = strict_engine.metrics();
    assert_eq!(snap.get_blocked_report_only(), 2);
    assert_eq!(snap.get_blocked_enforced(), 0);

    let api_engine: FetchMetadataEngine = FetchMetadataEngine::compile(
        FetchMetadataConfig::from_preset(FetchMetadataPreset::ApiOnly)
            .with_exempt_path(FetchMetadataPathRule::prefix("/")),
    )
    .expect("compile api");
    assert_eq!(api_engine.preset(), FetchMetadataPreset::ApiOnly);
    let (d_root_exempt, _): (FetchMetadataDecision, FetchMetadataHeaders) = api_engine.evaluate(
        &make_request(Method::Get, "/", &[("Sec-Fetch-Site", "cross-site")]),
    );
    assert_eq!(d_root_exempt, FetchMetadataDecision::AllowExemptPath);

    let headers_check: FetchMetadataHeaders = FetchMetadataHeaders::from_request(&make_request(
        Method::Get,
        "/x",
        &[("Sec-Fetch-Site", "none"), ("Sec-Fetch-User", "?1")],
    ));
    assert_eq!(headers_check.get_site(), Some(FetchSite::None));
    assert!(headers_check.get_user_activated());
}

#[test]
fn test_vary_header_injection_and_deduplicated_merging() {
    let mut r_empty: Response = Response::default();
    assert!(merge_fetch_metadata_vary(&mut r_empty));
    assert_eq!(
        r_empty.try_get_header_front(VARY).as_deref(),
        Some(DEFAULT_FETCH_METADATA_VARY)
    );
    assert!(!merge_fetch_metadata_vary(&mut r_empty));

    let mut r_partial: Response = Response::default();
    let _: &mut Response = r_partial.set_header(VARY, "Accept-Encoding, sec-fetch-site");
    assert!(merge_fetch_metadata_vary(&mut r_partial));
    assert_eq!(
        r_partial.try_get_header_front(VARY).as_deref(),
        Some("Accept-Encoding, sec-fetch-site, Sec-Fetch-Dest, Sec-Fetch-Mode")
    );

    let mut r_wildcard: Response = Response::default();
    let _: &mut Response = r_wildcard.set_header(VARY, " * ");
    assert!(!merge_fetch_metadata_vary(&mut r_wildcard));

    let mut r_wildcard_list: Response = Response::default();
    let _: &mut Response = r_wildcard_list.set_header(VARY, "Origin, *");
    assert!(!merge_fetch_metadata_vary(&mut r_wildcard_list));

    let mut r_blank: Response = Response::default();
    let _: &mut Response = r_blank.set_header(VARY, "   ");
    assert!(merge_fetch_metadata_vary(&mut r_blank));
    assert_eq!(
        r_blank.try_get_header_front(VARY).as_deref(),
        Some(DEFAULT_FETCH_METADATA_VARY)
    );

    let mut r_empty_queue: Response = Response::default();
    let _: Option<VecDeque<String>> = r_empty_queue
        .get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    assert!(merge_fetch_metadata_vary(&mut r_empty_queue));
    assert_eq!(
        r_empty_queue.try_get_header_front(VARY).as_deref(),
        Some(DEFAULT_FETCH_METADATA_VARY)
    );
}

#[tokio::test]
async fn test_hooks_uninitialized_initialized_h1_wire_and_h2_fallback() {
    assert!(!FetchMetadataPlugin::is_initialized());
    assert!(FetchMetadataPlugin::get().is_none());
    assert!(FetchMetadataPlugin::metrics().is_none());

    let (mut stream0, _client0): (Stream, tokio::net::TcpStream) =
        make_connected_stream_pair().await;
    let mut ctx0: Context = Context::default();
    assert_eq!(
        FetchMetadataRequestHook::try_handle_sync(&mut stream0, &mut ctx0),
        Some(Status::Continue)
    );
    let req_hook0: FetchMetadataRequestHook =
        FetchMetadataRequestHook::new(&mut stream0, &mut ctx0).await;
    assert_eq!(
        req_hook0.handle(&mut stream0, &mut ctx0).await,
        Status::Continue
    );
    assert_eq!(
        FetchMetadataResponseHook::try_handle_sync(&mut stream0, &mut ctx0),
        Some(Status::Continue)
    );
    let resp_hook0: FetchMetadataResponseHook =
        FetchMetadataResponseHook::new(&mut stream0, &mut ctx0).await;
    assert_eq!(
        resp_hook0.handle(&mut stream0, &mut ctx0).await,
        Status::Continue
    );
    assert!(FetchMetadataPlugin::decision(&ctx0).is_none());
    assert!(FetchMetadataPlugin::headers(&ctx0).is_none());

    let engine: FetchMetadataEngine =
        FetchMetadataPlugin::init(FetchMetadataConfig::default()).expect("init once");
    assert!(FetchMetadataPlugin::is_initialized());
    assert!(FetchMetadataPlugin::get().is_some());
    assert_eq!(
        FetchMetadataPlugin::init(FetchMetadataConfig::default()).err(),
        Some(FetchMetadataError::AlreadyInitialized)
    );

    let (mut stream_ok, _client_ok): (Stream, tokio::net::TcpStream) =
        make_connected_stream_pair().await;
    let mut ctx_ok: Context = Context::default();
    let _: &mut Context = ctx_ok.set_request(make_request(
        Method::Get,
        "/api/data",
        &[("Sec-Fetch-Site", "same-origin")],
    ));
    assert_eq!(
        FetchMetadataRequestHook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert_eq!(
        FetchMetadataPlugin::decision(&ctx_ok),
        Some(FetchMetadataDecision::AllowSameOrigin)
    );
    assert_eq!(
        FetchMetadataPlugin::headers(&ctx_ok).and_then(|h: FetchMetadataHeaders| h.get_site()),
        Some(FetchSite::SameOrigin)
    );
    let resp_hook_ok: FetchMetadataResponseHook =
        FetchMetadataResponseHook::new(&mut stream_ok, &mut ctx_ok).await;
    assert_eq!(
        resp_hook_ok.handle(&mut stream_ok, &mut ctx_ok).await,
        Status::Continue
    );
    assert_eq!(
        ctx_ok.get_response().try_get_header_front(VARY).as_deref(),
        Some(DEFAULT_FETCH_METADATA_VARY)
    );
    assert_eq!(
        FetchMetadataResponseHook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
        Some(Status::Continue)
    );

    let (mut stream_h1, mut client_h1): (Stream, tokio::net::TcpStream) =
        make_connected_stream_pair().await;
    let mut ctx_h1: Context = Context::default();
    let _: &mut Context = ctx_h1.set_request(make_request(
        Method::Post,
        "/api/transfer",
        &[("Sec-Fetch-Site", "cross-site"), ("Sec-Fetch-Mode", "cors")],
    ));
    assert_eq!(
        FetchMetadataRequestHook::try_handle_sync(&mut stream_h1, &mut ctx_h1),
        None
    );
    let hook_h1: FetchMetadataRequestHook =
        FetchMetadataRequestHook::new(&mut stream_h1, &mut ctx_h1).await;
    assert_eq!(
        hook_h1.handle(&mut stream_h1, &mut ctx_h1).await,
        Status::Reject
    );
    drop(stream_h1);
    let mut wire: Vec<u8> = Vec::new();
    let _: usize = tokio::io::AsyncReadExt::read_to_end(&mut client_h1, &mut wire)
        .await
        .expect("read h1 wire");
    let wire_text: &str = from_utf8(&wire).expect("utf8 wire");
    assert!(wire_text.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(wire_text.contains("Vary: Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site\r\n"));
    assert!(wire_text.ends_with(DEFAULT_FETCH_METADATA_REJECT_BODY));

    let (mut stream_direct_allow, _client_da): (Stream, tokio::net::TcpStream) =
        make_connected_stream_pair().await;
    let mut ctx_da: Context = Context::default();
    let _: &mut Context = ctx_da.set_request(make_request(
        Method::Get,
        "/direct",
        &[("Sec-Fetch-Site", "none")],
    ));
    let hook_da: FetchMetadataRequestHook =
        FetchMetadataRequestHook::new(&mut stream_direct_allow, &mut ctx_da).await;
    assert_eq!(
        hook_da.handle(&mut stream_direct_allow, &mut ctx_da).await,
        Status::Continue
    );

    let (mut stream_h2, _client_h2): (Stream, tokio::net::TcpStream) =
        make_connected_stream_pair().await;
    let mut req_h2: Request = make_request(
        Method::Post,
        "/api/transfer",
        &[("Sec-Fetch-Site", "cross-site")],
    );
    let _: &mut Request = req_h2.set_version(HttpVersion::Http2);
    let mut ctx_h2: Context = Context::default();
    let _: &mut Context = ctx_h2.set_request(req_h2);
    let hook_h2: FetchMetadataRequestHook =
        FetchMetadataRequestHook::new(&mut stream_h2, &mut ctx_h2).await;
    assert_eq!(
        hook_h2.handle(&mut stream_h2, &mut ctx_h2).await,
        Status::Reject
    );
    assert_eq!(ctx_h2.get_response().get_status_code(), 403);
    assert_eq!(
        ctx_h2
            .get_response()
            .try_get_header_front(CONTENT_TYPE)
            .as_deref(),
        Some(DEFAULT_FETCH_METADATA_REJECT_CONTENT_TYPE)
    );
    assert_eq!(
        ctx_h2.get_response().try_get_header_front(VARY).as_deref(),
        Some(DEFAULT_FETCH_METADATA_VARY)
    );

    let no_vary_engine: FetchMetadataEngine =
        FetchMetadataEngine::compile(FetchMetadataConfig::default().with_inject_vary(false))
            .expect("compile no vary");
    let (mut stream_nv, _client_nv): (Stream, tokio::net::TcpStream) =
        make_connected_stream_pair().await;
    let mut ctx_nv: Context = Context::default();
    let mut req_nv: Request = make_request(
        Method::Head,
        "/api/transfer",
        &[("Sec-Fetch-Site", "cross-site")],
    );
    let _: &mut Request = req_nv.set_version(HttpVersion::Http1_1);
    let _: &mut Context = ctx_nv.set_request(req_nv);
    assert_eq!(
        no_vary_engine
            .process_request_async(&mut stream_nv, &mut ctx_nv)
            .await,
        Status::Reject
    );
    let mut ctx_nv_h2: Context = Context::default();
    let mut req_nv_h2: Request = make_request(
        Method::Post,
        "/api/transfer",
        &[("Sec-Fetch-Site", "cross-site")],
    );
    let _: &mut Request = req_nv_h2.set_version(HttpVersion::Http2);
    let _: &mut Context = ctx_nv_h2.set_request(req_nv_h2);
    assert_eq!(
        no_vary_engine
            .process_request_async(&mut stream_nv, &mut ctx_nv_h2)
            .await,
        Status::Reject
    );
    assert!(
        ctx_nv_h2
            .get_response()
            .try_get_header_front(VARY)
            .is_none()
    );
    assert_eq!(
        no_vary_engine.process_response_sync(&mut ctx_nv),
        Status::Continue
    );

    let report_engine: FetchMetadataEngine = FetchMetadataEngine::compile(
        FetchMetadataConfig::default().with_mode(FetchMetadataMode::ReportOnly),
    )
    .expect("compile report");
    let mut ctx_ro: Context = Context::default();
    let _: &mut Context = ctx_ro.set_request(make_request(
        Method::Post,
        "/api/transfer",
        &[("Sec-Fetch-Site", "cross-site")],
    ));
    assert_eq!(
        report_engine.process_request_sync(&mut ctx_ro),
        Some(Status::Continue)
    );
    assert_eq!(
        report_engine
            .process_request_async(&mut stream_nv, &mut ctx_ro)
            .await,
        Status::Continue
    );

    let snap: FetchMetadataMetricsSnapshot = FetchMetadataPlugin::metrics().expect("metrics");
    assert_eq!(snap.get_vary_injected(), 1);
    assert_eq!(
        snap.get_total_requests(),
        engine.metrics().get_total_requests()
    );
}

#[test]
fn test_fetch_metadata_large_exempt_maps_and_slot_reuse_edges() {
    let mut req: Request = make_request(
        Method::Get,
        "/p",
        &[("sec-fetch-xxxx", "noop"), ("x-fourteen-hdr", "noop")],
    );
    let _: Option<VecDeque<String>> = req
        .get_mut_headers()
        .insert("sec-fetch-site".to_owned(), VecDeque::new());
    let parsed: FetchMetadataHeaders = extract_fetch_metadata_headers(&req);
    assert!(parsed.get_site().is_none());

    let mut cfg: FetchMetadataConfig = FetchMetadataConfig::default();
    for i in 0..10usize {
        cfg = cfg.with_exempt_path(
            FetchMetadataPathRule::exact(format!("/public-{i}")).with_methods(METHOD_BIT_GET),
        );
    }
    let big_eng: FetchMetadataEngine = FetchMetadataEngine::compile(cfg).unwrap();
    let req_ok: Request = make_request(
        Method::Get,
        "/public-4",
        &[("Sec-Fetch-Site", "cross-site")],
    );
    assert_eq!(
        big_eng.evaluate(&req_ok).0,
        FetchMetadataDecision::AllowExemptPath
    );
    let req_bad_m: Request = make_request(
        Method::Post,
        "/public-4",
        &[("Sec-Fetch-Site", "cross-site")],
    );
    assert_eq!(
        big_eng.evaluate(&req_bad_m).0,
        FetchMetadataDecision::BlockCrossSite
    );
    let req_miss: Request =
        make_request(Method::Get, "/private", &[("Sec-Fetch-Site", "cross-site")]);
    assert_eq!(
        big_eng.evaluate(&req_miss).0,
        FetchMetadataDecision::BlockCrossSite
    );

    let mut ctx: Context = Context::default();
    assert!(find_attr_ref(ctx.get_attributes(), ATTR_DECISION_MAP_KEY).is_none());
    ctx.set_attribute("p0", 1u8);
    assert!(find_attr_ref(ctx.get_attributes(), ATTR_DECISION_MAP_KEY).is_none());
    put_fetch_metadata_attrs(
        &mut ctx,
        FetchMetadataDecision::AllowSameOrigin,
        FetchMetadataHeaders::default(),
    );
    let shared: ArcAnySendSync =
        Arc::clone(ctx.get_attributes().get(ATTR_DECISION_MAP_KEY).unwrap());
    put_fetch_metadata_attrs(
        &mut ctx,
        FetchMetadataDecision::AllowSameSite,
        FetchMetadataHeaders::default(),
    );
    drop(shared);
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_DECISION_MAP_KEY.to_owned(), Arc::new(7u8));
    put_fetch_metadata_attrs(
        &mut ctx,
        FetchMetadataDecision::AllowNavigation,
        FetchMetadataHeaders::default(),
    );
    for i in 1..20usize {
        ctx.set_attribute(format!("pad_{i}"), i);
    }
    assert!(find_attr_ref(ctx.get_attributes(), ATTR_DECISION_MAP_KEY).is_some());
    put_fetch_metadata_attrs(
        &mut ctx,
        FetchMetadataDecision::AllowSameOrigin,
        FetchMetadataHeaders::default(),
    );
    let mut big_miss: Context = Context::default();
    for i in 0..20usize {
        big_miss.set_attribute(format!("bm_{i}"), i);
    }
    assert!(find_attr_ref(big_miss.get_attributes(), ATTR_DECISION_MAP_KEY).is_none());
    put_fetch_metadata_attrs(
        &mut big_miss,
        FetchMetadataDecision::AllowSameOrigin,
        FetchMetadataHeaders::default(),
    );

    let mut dec_only: Context = Context::default();
    dec_only.get_mut_attributes().insert(
        ATTR_DECISION_MAP_KEY.to_owned(),
        Arc::new(FetchMetadataDecision::AllowSameOrigin),
    );
    put_fetch_metadata_attrs(
        &mut dec_only,
        FetchMetadataDecision::AllowSameSite,
        FetchMetadataHeaders::default(),
    );

    let mut hdr_only: Context = Context::default();
    hdr_only.get_mut_attributes().insert(
        ATTR_HEADERS_MAP_KEY.to_owned(),
        Arc::new(FetchMetadataHeaders::default()),
    );
    let hdr_shared: ArcAnySendSync =
        Arc::clone(hdr_only.get_attributes().get(ATTR_HEADERS_MAP_KEY).unwrap());
    put_fetch_metadata_attrs(
        &mut hdr_only,
        FetchMetadataDecision::AllowSameSite,
        FetchMetadataHeaders::default(),
    );
    drop(hdr_shared);
    let _: Option<ArcAnySendSync> = hdr_only
        .get_mut_attributes()
        .insert(ATTR_HEADERS_MAP_KEY.to_owned(), Arc::new(3u8));
    put_fetch_metadata_attrs(
        &mut hdr_only,
        FetchMetadataDecision::AllowSameOrigin,
        FetchMetadataHeaders::default(),
    );

    let mut rej_ctx: Context = Context::default();
    rej_ctx.set_attribute("other", 1u8);
    assert!(!take_reject_pending(&mut rej_ctx));
    store_reject_pending(&mut rej_ctx);
    let rej_shared_take: ArcAnySendSync =
        Arc::clone(rej_ctx.get_attributes().get(ATTR_REJECT_MAP_KEY).unwrap());
    assert!(!take_reject_pending(&mut rej_ctx));
    drop(rej_shared_take);
    assert!(take_reject_pending(&mut rej_ctx));
    assert!(!take_reject_pending(&mut rej_ctx));
    store_reject_pending(&mut rej_ctx);
    assert!(take_reject_pending(&mut rej_ctx));
    let rej_shared: ArcAnySendSync =
        Arc::clone(rej_ctx.get_attributes().get(ATTR_REJECT_MAP_KEY).unwrap());
    store_reject_pending(&mut rej_ctx);
    assert!(take_reject_pending(&mut rej_ctx));
    drop(rej_shared);
    let _: Option<ArcAnySendSync> = rej_ctx
        .get_mut_attributes()
        .insert(ATTR_REJECT_MAP_KEY.to_owned(), Arc::new(1u8));
    assert!(!take_reject_pending(&mut rej_ctx));
    store_reject_pending(&mut rej_ctx);
    assert!(take_reject_pending(&mut rej_ctx));
    let mut rej_big: Context = Context::default();
    for i in 0..20usize {
        rej_big.set_attribute(format!("rk_{i}"), i);
    }
    assert!(!take_reject_pending(&mut rej_big));
    store_reject_pending(&mut rej_big);
    assert!(take_reject_pending(&mut rej_big));

    let mut vary_big: Response = Response::default();
    for i in 0..20usize {
        vary_big.set_header(format!("x-v-{i}"), "1");
    }
    vary_big.set_header(VARY, "Origin, Sec-Fetch-User, X-Custom-Token");
    assert!(merge_fetch_metadata_vary(&mut vary_big));
    assert_eq!(
        scan_vary_fetch_metadata_mask(b"Sec-Fetch-User, X-Custom-Token"),
        0
    );

    let mut opt_req: Request = Request::default();
    opt_req.set_method(Method::Options);
    opt_req
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::from(["1".to_owned()]));
    opt_req.get_mut_headers().insert(
        REQ_HEADER_ORIGIN.to_owned(),
        VecDeque::from(["https://a.test".to_owned()]),
    );
    opt_req.get_mut_headers().insert(
        REQ_HEADER_ACRM.to_owned(),
        VecDeque::from(["   ".to_owned()]),
    );
    let (_, pre_false): (FetchMetadataHeaders, bool) =
        extract_fetch_metadata_and_preflight(&opt_req, true);
    assert!(!pre_false);
    let mut opt_req2: Request = Request::default();
    opt_req2.set_method(Method::Options);
    opt_req2
        .get_mut_headers()
        .insert(REQ_HEADER_ORIGIN.to_owned(), VecDeque::new());
    assert!(!extract_fetch_metadata_and_preflight(&opt_req2, true).1);

    assert!(!prefix_matches_segment("/a", "/abc"));
    assert!(!prefix_matches_segment("/xyz", "/abc"));
    assert_eq!(parse_fetch_dest_bytes(b"xyz"), FetchDest::Unknown);
    let mut non_opt_req: Request = Request::default();
    non_opt_req.set_method(Method::Get);
    non_opt_req.get_mut_headers().insert(
        "host".to_owned(),
        VecDeque::from(["example.com".to_owned()]),
    );
    assert!(
        extract_fetch_metadata_headers(&non_opt_req)
            .get_site()
            .is_none()
    );

    let slash_eng: FetchMetadataEngine = FetchMetadataEngine::compile(
        FetchMetadataConfig::from_preset(FetchMetadataPreset::Strict)
            .with_exempt_path(
                FetchMetadataPathRule::exact("/public/hook").with_methods(METHOD_BIT_GET),
            )
            .with_exempt_path(
                FetchMetadataPathRule::exact("/other_post").with_methods(METHOD_BIT_POST),
            ),
    )
    .unwrap();
    let mut req_slash: Request = Request::default();
    req_slash.set_method(Method::Get);
    req_slash.set_path("/public/hook/".to_owned());
    assert_eq!(
        slash_eng.evaluate(&req_slash).0,
        FetchMetadataDecision::AllowExemptPath
    );
    let mut req_wrong_method: Request = Request::default();
    req_wrong_method.set_method(Method::Post);
    req_wrong_method.set_path("/public/hook".to_owned());
    assert_ne!(
        slash_eng.evaluate(&req_wrong_method).0,
        FetchMetadataDecision::AllowExemptPath
    );
    let mut req_slashes: Request = Request::default();
    req_slashes.set_method(Method::Get);
    req_slashes.set_path("///".to_owned());
    assert_ne!(
        slash_eng.evaluate(&req_slashes).0,
        FetchMetadataDecision::AllowExemptPath
    );
    let mut req_same_len_miss: Request = Request::default();
    req_same_len_miss.set_method(Method::Get);
    req_same_len_miss.set_path("/public/miss".to_owned());
    assert_ne!(
        slash_eng.evaluate(&req_same_len_miss).0,
        FetchMetadataDecision::AllowExemptPath
    );
    let mut big_ex_cfg: FetchMetadataConfig =
        FetchMetadataConfig::from_preset(FetchMetadataPreset::Strict);
    for i in 0..10usize {
        big_ex_cfg = big_ex_cfg.with_exempt_path(
            FetchMetadataPathRule::exact(format!("/ex_{i:02}")).with_methods(METHOD_BIT_GET),
        );
    }
    big_ex_cfg = big_ex_cfg
        .with_exempt_path(FetchMetadataPathRule::exact("/ex_post").with_methods(METHOD_BIT_POST));
    let big_ex_eng: FetchMetadataEngine = FetchMetadataEngine::compile(big_ex_cfg).unwrap();
    let mut req_bx_miss: Request = Request::default();
    req_bx_miss.set_method(Method::Get);
    req_bx_miss.set_path("/ex_99".to_owned());
    assert_ne!(
        big_ex_eng.evaluate(&req_bx_miss).0,
        FetchMetadataDecision::AllowExemptPath
    );
    let mut req_bx_bad_m: Request = Request::default();
    req_bx_bad_m.set_method(Method::Post);
    req_bx_bad_m.set_path("/ex_00".to_owned());
    assert_ne!(
        big_ex_eng.evaluate(&req_bx_bad_m).0,
        FetchMetadataDecision::AllowExemptPath
    );

    assert_eq!(parse_fetch_dest_bytes(b"serviceworkex"), FetchDest::Unknown);
    assert_eq!(parse_fetch_dest_bytes(b"sharedworkex"), FetchDest::Unknown);
    assert_eq!(parse_fetch_dest_bytes(b"12345678"), FetchDest::Unknown);
    assert_eq!(parse_fetch_dest_bytes(b"123456"), FetchDest::Unknown);
    assert_eq!(parse_fetch_dest_bytes(b"12345"), FetchDest::Unknown);
    assert_eq!(parse_fetch_dest_bytes(b"1234"), FetchDest::Unknown);
    assert_eq!(parse_fetch_mode_bytes(b"123456789"), FetchMode::Unknown);
    assert_eq!(parse_fetch_mode_bytes(b"12345678"), FetchMode::Unknown);
    assert_eq!(parse_fetch_mode_bytes(b"1234567"), FetchMode::Unknown);
    assert_eq!(parse_fetch_mode_bytes(b"1234"), FetchMode::Unknown);
    assert_eq!(parse_fetch_site_bytes(b"1234567890"), FetchSite::Unknown);
    assert_eq!(parse_fetch_site_bytes(b"123456789"), FetchSite::Unknown);
    assert_eq!(parse_fetch_site_bytes(b"1234"), FetchSite::Unknown);
}
