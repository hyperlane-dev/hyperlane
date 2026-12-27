use super::*;

fn set_req_hdr(req: &mut Request, name: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(name.to_owned(), dq);
}

fn build_request(method: Method, path: &str, host: &str, headers: &[(&str, &str)]) -> Request {
    let mut req: Request = Request::default();
    let _: &mut Request = req
        .set_method(method)
        .set_path(path.to_owned())
        .set_host(host.to_owned())
        .set_version(HttpVersion::Http1_1);
    for &(name, value) in headers {
        set_req_hdr(&mut req, name, value);
    }
    req
}

async fn make_connected_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr: SocketAddr = listener.local_addr().expect("local addr");
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.expect("client connect");
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.expect("server accept");
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

#[test]
fn presets_and_error_display_and_helpers() {
    let strict: StrictOriginCheckConfig =
        StrictOriginCheckConfig::from_preset(StrictOriginCheckPreset::StrictSameOrigin);
    assert!(strict.get_enabled());
    assert!(!strict.get_allow_same_site());
    assert!(strict.get_require_origin_on_unsafe());
    assert!(!strict.get_allow_missing_when_non_browser());
    assert!(!strict.get_monitor_only());
    assert!(strict.get_inject_vary());
    assert_eq!(strict, StrictOriginCheckConfig::default());

    let same_site: StrictOriginCheckConfig =
        StrictOriginCheckConfig::from_preset(StrictOriginCheckPreset::SameSiteWithTrustedOrigins);
    assert!(same_site.get_allow_same_site());

    let browser_mut: StrictOriginCheckConfig =
        StrictOriginCheckConfig::from_preset(StrictOriginCheckPreset::BrowserMutationsOnly);
    assert!(browser_mut.get_allow_missing_when_non_browser());

    let audit: StrictOriginCheckConfig =
        StrictOriginCheckConfig::from_preset(StrictOriginCheckPreset::AuditOnly);
    assert!(audit.get_monitor_only());
    assert!(audit.get_emit_action_header());

    let disabled: StrictOriginCheckConfig =
        StrictOriginCheckConfig::from_preset(StrictOriginCheckPreset::Disabled);
    assert!(!disabled.get_enabled());
    assert!(!disabled.get_inject_vary());

    assert_eq!(OriginScheme::Http.as_str(), "http");
    assert_eq!(OriginScheme::Https.as_str(), "https");
    assert_eq!(OriginScheme::Http.default_port(), 80);
    assert_eq!(OriginScheme::Https.default_port(), 443);

    assert_eq!(FetchSiteToken::SameOrigin.as_str(), "same-origin");
    assert_eq!(FetchSiteToken::SameSite.as_str(), "same-site");
    assert_eq!(FetchSiteToken::CrossSite.as_str(), "cross-site");
    assert_eq!(FetchSiteToken::None.as_str(), "none");
    assert_eq!(FetchSiteToken::Unknown.as_str(), "unknown");

    let e1: StrictOriginCheckError = StrictOriginCheckError::InvalidTrustedOrigin("bad".to_owned());
    let e2: StrictOriginCheckError = StrictOriginCheckError::InvalidPathRule("no-slash".to_owned());
    let e3: StrictOriginCheckError = StrictOriginCheckError::InvalidRejectStatus(200);
    let e4: StrictOriginCheckError =
        StrictOriginCheckError::InvalidHeaderValue("a\r\nb".to_owned());
    let e5: StrictOriginCheckError = StrictOriginCheckError::EmptyMethodMask;
    let e6: StrictOriginCheckError = StrictOriginCheckError::AlreadyInitialized;
    assert!(e1.to_string().contains("bad"));
    assert!(e2.to_string().contains("no-slash"));
    assert!(e3.to_string().contains("200"));
    assert!(e4.to_string().contains("a\r\nb"));
    assert!(!e5.to_string().is_empty());
    assert!(!e6.to_string().is_empty());

    assert_eq!(
        StrictOriginCheckDecision::AllowDisabled.action_label(false),
        "allow-disabled"
    );
    assert_eq!(
        StrictOriginCheckDecision::AllowSafeMethod.action_label(false),
        "allow-safe-method"
    );
    assert_eq!(
        StrictOriginCheckDecision::AllowExcludedPath.action_label(false),
        "allow-excluded"
    );
    assert_eq!(
        StrictOriginCheckDecision::AllowBypassed.action_label(false),
        "allow-bypassed"
    );
    assert_eq!(
        StrictOriginCheckDecision::AllowSameOrigin.action_label(false),
        "allow-same-origin"
    );
    assert_eq!(
        StrictOriginCheckDecision::AllowTrustedOrigin.action_label(false),
        "allow-trusted-origin"
    );
    assert_eq!(
        StrictOriginCheckDecision::AllowSameSite.action_label(false),
        "allow-same-site"
    );
    assert_eq!(
        StrictOriginCheckDecision::AllowNonBrowser.action_label(false),
        "allow-non-browser"
    );
    assert_eq!(
        StrictOriginCheckDecision::AllowMissingOrigin.action_label(false),
        "allow-missing"
    );
    assert_eq!(
        StrictOriginCheckDecision::BlockNullOrigin.action_label(false),
        "blocked"
    );
    assert_eq!(
        StrictOriginCheckDecision::BlockNullOrigin.action_label(true),
        "monitor-violation"
    );
    assert!(StrictOriginCheckDecision::AllowSameOrigin.is_allowed());
    assert!(StrictOriginCheckDecision::AllowBypassed.is_allowed());
    assert!(StrictOriginCheckDecision::AllowDisabled.is_allowed());
    assert!(StrictOriginCheckDecision::AllowSafeMethod.is_allowed());
    assert!(StrictOriginCheckDecision::AllowExcludedPath.is_allowed());
    assert!(StrictOriginCheckDecision::AllowTrustedOrigin.is_allowed());
    assert!(StrictOriginCheckDecision::AllowSameSite.is_allowed());
    assert!(StrictOriginCheckDecision::AllowNonBrowser.is_allowed());
    assert!(StrictOriginCheckDecision::AllowMissingOrigin.is_allowed());
    assert!(!StrictOriginCheckDecision::BlockNullOrigin.is_allowed());
    assert!(!StrictOriginCheckDecision::BlockCrossSiteFetch.is_allowed());
    assert!(!StrictOriginCheckDecision::BlockUntrustedOrigin.is_allowed());
    assert!(!StrictOriginCheckDecision::BlockInvalidOrigin.is_allowed());
    assert!(!StrictOriginCheckDecision::BlockUntrustedReferer.is_allowed());
    assert!(!StrictOriginCheckDecision::BlockInvalidReferer.is_allowed());
    assert!(!StrictOriginCheckDecision::BlockMissingOrigin.is_allowed());
}

#[test]
fn compile_validation_errors_and_normalization() {
    let mut bad_methods: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig = bad_methods.set_checked_methods(0);
    assert_eq!(
        StrictOriginCheckEngine::compile(&bad_methods).err(),
        Some(StrictOriginCheckError::EmptyMethodMask)
    );

    let mut bad_status: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig = bad_status.set_reject_status(200);
    assert_eq!(
        StrictOriginCheckEngine::compile(&bad_status).err(),
        Some(StrictOriginCheckError::InvalidRejectStatus(200))
    );

    let mut bad_ct_empty: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig = bad_ct_empty.set_reject_content_type("   ".to_owned());
    assert!(matches!(
        StrictOriginCheckEngine::compile(&bad_ct_empty),
        Err(StrictOriginCheckError::InvalidHeaderValue(_))
    ));

    let mut bad_ct_ctrl: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig =
        bad_ct_ctrl.set_reject_content_type("text/plain\r\nX: 1".to_owned());
    assert!(matches!(
        StrictOriginCheckEngine::compile(&bad_ct_ctrl),
        Err(StrictOriginCheckError::InvalidHeaderValue(_))
    ));

    let bad_origins: [&str; 12] = [
        concat!("ftp:", "//", "example.com"),
        concat!("https:", "//"),
        concat!("https:", "//", "example.com/path"),
        concat!("https:", "//", "example.com:0"),
        concat!("https:", "//", "example.com:99999"),
        concat!("https:", "//", "example.com:abc"),
        concat!("https:", "//", "example.com:1:2"),
        concat!("https:", "//", ":8080"),
        concat!("https:", "//", "[::1"),
        concat!("https:", "//", "[]"),
        concat!("https:", "//", "[::1]x"),
        concat!("https:", "//", "*.localhost"),
    ];
    for raw in bad_origins {
        let mut cfg: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
        let _: &mut StrictOriginCheckConfig = cfg.add_trusted_origin(raw);
        assert!(
            StrictOriginCheckEngine::compile(&cfg).is_err(),
            "expected error for {raw}"
        );
    }

    let bad_wildcards: [&str; 3] = [
        concat!("https:", "//", "*.[2001:db8::1]"),
        concat!("https:", "//", "*..example.com"),
        concat!("https:", "//", "*.bad host.com"),
    ];
    for raw in bad_wildcards {
        let mut cfg: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
        let _: &mut StrictOriginCheckConfig = cfg.add_trusted_origin(raw);
        assert!(StrictOriginCheckEngine::compile(&cfg).is_err());
    }

    let huge_host: String = format!("{}{}.com", concat!("https:", "//"), "a".repeat(260));
    let mut cfg_huge: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig = cfg_huge.add_trusted_origin(&huge_host);
    assert!(StrictOriginCheckEngine::compile(&cfg_huge).is_err());

    let bad_paths: [&str; 5] = ["", "api/v1", "/bad path", "/api?x=1", "/api#frag"];
    for raw in bad_paths {
        let mut cfg_p: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
        let _: &mut StrictOriginCheckConfig = cfg_p.add_excluded_path(raw);
        assert!(StrictOriginCheckEngine::compile(&cfg_p).is_err());
        let mut cfg_pre: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
        let _: &mut StrictOriginCheckConfig = cfg_pre.add_excluded_prefix(raw);
        assert!(StrictOriginCheckEngine::compile(&cfg_pre).is_err());
    }

    assert_eq!(
        StrictOriginCheckPlugin::normalize_origin(concat!("HTTPS:", "//", "APP.EXAMPLE.COM:443")),
        Some(concat!("https:", "//", "app.example.com").to_owned())
    );
    assert_eq!(
        StrictOriginCheckPlugin::normalize_origin(concat!("http:", "//", "Example.COM:80")),
        Some(concat!("http:", "//", "example.com").to_owned())
    );
    assert_eq!(
        StrictOriginCheckPlugin::normalize_origin(concat!("http:", "//", "[::1]:8080")),
        Some(concat!("http:", "//", "[::1]:8080").to_owned())
    );
    assert_eq!(
        StrictOriginCheckPlugin::normalize_origin(concat!("https:", "//", "[2001:DB8::1]")),
        Some(concat!("https:", "//", "[2001:db8::1]").to_owned())
    );
    assert_eq!(
        StrictOriginCheckPlugin::normalize_origin(concat!("https:", "//", "a.com/x")),
        None
    );
    assert_eq!(
        StrictOriginCheckPlugin::extract_referer_origin(concat!(
            "https:",
            "//",
            "App.Example.COM:443/dashboard?tab=1#top"
        )),
        Some(concat!("https:", "//", "app.example.com").to_owned())
    );
    assert_eq!(
        StrictOriginCheckPlugin::extract_referer_origin("not-a-url"),
        None
    );
    assert_eq!(
        StrictOriginCheckPlugin::extract_referer_origin(concat!(
            "https:",
            "//",
            "user@example.com/a"
        )),
        None
    );
}

#[test]
fn core_origin_referer_fetch_site_and_proxy_decisions() {
    let mut cfg: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig = cfg
        .add_trusted_origin(concat!("https:", "//", "partner.example.org"))
        .add_trusted_origin(concat!("https:", "//", "partner.example.org:443"))
        .add_trusted_origin(concat!("https:", "//", "*.trusted-sub.example.net:8443"))
        .add_trusted_origin(concat!(
            "http:",
            "//",
            "very-long-trusted-origin-domain-name.example.com"
        ))
        .add_excluded_path("/webhooks/stripe/")
        .add_excluded_path("/webhooks/stripe")
        .add_excluded_prefix("/public/")
        .add_excluded_prefix("/public");
    let engine: StrictOriginCheckEngine = StrictOriginCheckEngine::compile(&cfg).unwrap();
    assert!(engine.is_enabled());
    assert!(!engine.is_monitor_only());

    let get_req: Request = build_request(Method::Get, "/api/items", "api.example.com", &[]);
    assert_eq!(
        engine.evaluate(&get_req).get_decision(),
        StrictOriginCheckDecision::AllowSafeMethod
    );

    let excl_exact: Request =
        build_request(Method::Post, "/webhooks/stripe/", "api.example.com", &[]);
    assert_eq!(
        engine.evaluate(&excl_exact).get_decision(),
        StrictOriginCheckDecision::AllowExcludedPath
    );

    let excl_prefix: Request = build_request(Method::Post, "/public/hook", "api.example.com", &[]);
    assert_eq!(
        engine.evaluate(&excl_prefix).get_decision(),
        StrictOriginCheckDecision::AllowExcludedPath
    );

    let not_excl_prefix: Request =
        build_request(Method::Post, "/publicity", "api.example.com", &[]);
    assert_eq!(
        engine.evaluate(&not_excl_prefix).get_decision(),
        StrictOriginCheckDecision::BlockMissingOrigin
    );

    let same_origin_req: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[
            ("Origin", concat!("https:", "//", "API.EXAMPLE.COM:443")),
            ("Sec-Fetch-Site", "same-origin"),
        ],
    );
    let s1: StrictOriginCheckSummary = engine.evaluate(&same_origin_req);
    assert_eq!(
        s1.get_decision(),
        StrictOriginCheckDecision::AllowSameOrigin
    );
    assert_eq!(
        s1.try_get_effective_origin().as_deref(),
        Some(concat!("https:", "//", "api.example.com"))
    );

    let same_origin_cross_fetch: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[
            ("Origin", concat!("https:", "//", "api.example.com")),
            ("Sec-Fetch-Site", "cross-site"),
        ],
    );
    assert_eq!(
        engine.evaluate(&same_origin_cross_fetch).get_decision(),
        StrictOriginCheckDecision::BlockCrossSiteFetch
    );

    let trusted_exact: Request = build_request(
        Method::Put,
        "/api/save",
        "api.example.com",
        &[
            ("Origin", concat!("HTTPS:", "//", "PARTNER.EXAMPLE.ORG")),
            ("Sec-Fetch-Site", "cross-site"),
        ],
    );
    assert_eq!(
        engine.evaluate(&trusted_exact).get_decision(),
        StrictOriginCheckDecision::AllowTrustedOrigin
    );

    let trusted_long: Request = build_request(
        Method::Patch,
        "/api/save",
        "api.example.com",
        &[(
            "Origin",
            concat!(
                "http:",
                "//",
                "VERY-LONG-TRUSTED-ORIGIN-DOMAIN-NAME.EXAMPLE.COM:80"
            ),
        )],
    );
    assert_eq!(
        engine.evaluate(&trusted_long).get_decision(),
        StrictOriginCheckDecision::AllowTrustedOrigin
    );

    let trusted_wild: Request = build_request(
        Method::Delete,
        "/api/save",
        "api.example.com",
        &[(
            "Origin",
            concat!("https:", "//", "a.b.TRUSTED-SUB.EXAMPLE.NET:8443"),
        )],
    );
    assert_eq!(
        engine.evaluate(&trusted_wild).get_decision(),
        StrictOriginCheckDecision::AllowTrustedOrigin
    );

    let untrusted_wild_apex: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[(
            "Origin",
            concat!("https:", "//", "trusted-sub.example.net:8443"),
        )],
    );
    assert_eq!(
        engine.evaluate(&untrusted_wild_apex).get_decision(),
        StrictOriginCheckDecision::BlockUntrustedOrigin
    );

    let untrusted_wild_port: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[(
            "Origin",
            concat!("https:", "//", "sub.trusted-sub.example.net:9443"),
        )],
    );
    assert_eq!(
        engine.evaluate(&untrusted_wild_port).get_decision(),
        StrictOriginCheckDecision::BlockUntrustedOrigin
    );

    let null_origin: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[("Origin", "null")],
    );
    assert_eq!(
        engine.evaluate(&null_origin).get_decision(),
        StrictOriginCheckDecision::BlockNullOrigin
    );

    let empty_origin: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[("Origin", "   ")],
    );
    assert_eq!(
        engine.evaluate(&empty_origin).get_decision(),
        StrictOriginCheckDecision::BlockNullOrigin
    );

    let invalid_origin: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[("Origin", "garbage")],
    );
    assert_eq!(
        engine.evaluate(&invalid_origin).get_decision(),
        StrictOriginCheckDecision::BlockInvalidOrigin
    );

    let ref_same: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[(
            "Referer",
            concat!("https:", "//", "api.example.com/form?id=1"),
        )],
    );
    let s_ref: StrictOriginCheckSummary = engine.evaluate(&ref_same);
    assert_eq!(
        s_ref.get_decision(),
        StrictOriginCheckDecision::AllowSameOrigin
    );
    assert!(s_ref.get_used_referer());

    let ref_trusted: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[
            ("Sec-Fetch-Site", "cross-site"),
            (
                "Referer",
                concat!("https:", "//", "partner.example.org/callback"),
            ),
        ],
    );
    assert_eq!(
        engine.evaluate(&ref_trusted).get_decision(),
        StrictOriginCheckDecision::AllowTrustedOrigin
    );

    let ref_untrusted: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[(
            "Referer",
            concat!("https:", "//", "evil.example.com/attack"),
        )],
    );
    assert_eq!(
        engine.evaluate(&ref_untrusted).get_decision(),
        StrictOriginCheckDecision::BlockUntrustedReferer
    );

    let ref_invalid: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[("Referer", "javascript:alert(1)")],
    );
    assert_eq!(
        engine.evaluate(&ref_invalid).get_decision(),
        StrictOriginCheckDecision::BlockInvalidReferer
    );

    let sfs_cross: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[("Sec-Fetch-Site", "cross-site")],
    );
    assert_eq!(
        engine.evaluate(&sfs_cross).get_decision(),
        StrictOriginCheckDecision::BlockCrossSiteFetch
    );

    let sfs_unknown: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[("Sec-Fetch-Site", "weird")],
    );
    assert_eq!(
        engine.evaluate(&sfs_unknown).get_decision(),
        StrictOriginCheckDecision::BlockCrossSiteFetch
    );

    let sfs_same_only: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[("Sec-Fetch-Site", "same-origin")],
    );
    assert_eq!(
        engine.evaluate(&sfs_same_only).get_decision(),
        StrictOriginCheckDecision::AllowSameOrigin
    );

    let sfs_same_with_bad_ref: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[
            ("Sec-Fetch-Site", "same-origin"),
            ("Referer", concat!("https:", "//", "evil.com/x")),
        ],
    );
    assert_eq!(
        engine.evaluate(&sfs_same_with_bad_ref).get_decision(),
        StrictOriginCheckDecision::BlockUntrustedReferer
    );

    let sfs_same_site_denied: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[("Sec-Fetch-Site", "same-site")],
    );
    assert_eq!(
        engine.evaluate(&sfs_same_site_denied).get_decision(),
        StrictOriginCheckDecision::BlockCrossSiteFetch
    );

    let sfs_same_site_with_ref: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[
            ("Sec-Fetch-Site", "same-site"),
            ("Referer", concat!("https:", "//", "partner.example.org/p")),
        ],
    );
    assert_eq!(
        engine.evaluate(&sfs_same_site_with_ref).get_decision(),
        StrictOriginCheckDecision::AllowTrustedOrigin
    );

    let sfs_none: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[("Sec-Fetch-Site", "none")],
    );
    assert_eq!(
        engine.evaluate(&sfs_none).get_decision(),
        StrictOriginCheckDecision::BlockMissingOrigin
    );

    let sfs_none_with_ref: Request = build_request(
        Method::Post,
        "/api/save",
        "api.example.com",
        &[
            ("Sec-Fetch-Site", "none"),
            ("Referer", concat!("https:", "//", "api.example.com/page")),
        ],
    );
    assert_eq!(
        engine.evaluate(&sfs_none_with_ref).get_decision(),
        StrictOriginCheckDecision::AllowSameOrigin
    );

    let snap: StrictOriginCheckMetricsSnapshot = engine.metrics();
    assert!(snap.get_total_requests() >= 20);
    assert!(snap.get_allowed_safe_method() >= 1);
    assert!(snap.get_allowed_excluded() >= 2);
    assert!(snap.get_allowed_same_origin() >= 3);
    assert!(snap.get_allowed_trusted_origin() >= 4);
    assert!(snap.get_blocked_null_origin() >= 2);
    assert!(snap.get_blocked_cross_site_fetch() >= 4);
    assert!(snap.get_blocked_untrusted_origin() >= 2);
    assert!(snap.get_blocked_invalid_origin() >= 1);
    assert!(snap.get_blocked_untrusted_referer() >= 2);
    assert!(snap.get_blocked_invalid_referer() >= 1);
    assert!(snap.get_blocked_missing_origin() >= 2);
    assert!(snap.get_blocked_enforced() >= 10);
}

#[test]
fn same_site_non_browser_proxy_large_tables_and_disabled() {
    let mut cfg_ss: StrictOriginCheckConfig =
        StrictOriginCheckConfig::from_preset(StrictOriginCheckPreset::SameSiteWithTrustedOrigins);
    let _: &mut StrictOriginCheckConfig = cfg_ss
        .set_trust_proxy_headers(true)
        .set_default_scheme(Some(OriginScheme::Https));
    let eng_ss: StrictOriginCheckEngine = StrictOriginCheckEngine::compile(&cfg_ss).unwrap();

    let req_ss_origin: Request = build_request(
        Method::Post,
        "/mutate",
        "api.example.com",
        &[
            ("Origin", concat!("https:", "//", "sub.example.com")),
            ("Sec-Fetch-Site", "same-site"),
        ],
    );
    assert_eq!(
        eng_ss.evaluate(&req_ss_origin).get_decision(),
        StrictOriginCheckDecision::AllowSameSite
    );

    let req_ss_only: Request = build_request(
        Method::Post,
        "/mutate",
        "api.example.com",
        &[("Sec-Fetch-Site", "same-site")],
    );
    assert_eq!(
        eng_ss.evaluate(&req_ss_only).get_decision(),
        StrictOriginCheckDecision::AllowSameSite
    );

    let req_proxy_ok: Request = build_request(
        Method::Post,
        "/mutate",
        "internal.local",
        &[
            ("X-Forwarded-Host", "app.public.com, proxy1.local"),
            ("X-Forwarded-Proto", "https, http"),
            ("Origin", concat!("https:", "//", "app.public.com")),
        ],
    );
    assert_eq!(
        eng_ss.evaluate(&req_proxy_ok).get_decision(),
        StrictOriginCheckDecision::AllowSameOrigin
    );

    let req_proxy_bad_proto: Request = build_request(
        Method::Post,
        "/mutate",
        "internal.local",
        &[
            ("X-Forwarded-Host", "app.public.com"),
            ("X-Forwarded-Proto", "ftp"),
            ("Origin", concat!("https:", "//", "app.public.com")),
        ],
    );
    assert_eq!(
        eng_ss.evaluate(&req_proxy_bad_proto).get_decision(),
        StrictOriginCheckDecision::BlockUntrustedOrigin
    );

    let req_scheme_mismatch: Request = build_request(
        Method::Post,
        "/mutate",
        "app.public.com",
        &[("Origin", concat!("http:", "//", "app.public.com"))],
    );
    assert_eq!(
        eng_ss.evaluate(&req_scheme_mismatch).get_decision(),
        StrictOriginCheckDecision::BlockUntrustedOrigin
    );

    let req_proxy_http: Request = build_request(
        Method::Post,
        "/mutate",
        "internal.local",
        &[
            ("X-Forwarded-Host", "app.public.com:80"),
            ("X-Forwarded-Proto", "http"),
            ("Origin", concat!("http:", "//", "app.public.com")),
        ],
    );
    assert_eq!(
        eng_ss.evaluate(&req_proxy_http).get_decision(),
        StrictOriginCheckDecision::AllowSameOrigin
    );

    let req_no_host: Request = build_request(
        Method::Post,
        "/mutate",
        "",
        &[("Origin", concat!("https:", "//", "app.public.com"))],
    );
    assert_eq!(
        eng_ss.evaluate(&req_no_host).get_decision(),
        StrictOriginCheckDecision::BlockUntrustedOrigin
    );

    let req_bad_host: Request = build_request(
        Method::Post,
        "/mutate",
        "bad host!!",
        &[("Origin", concat!("https:", "//", "app.public.com"))],
    );
    assert_eq!(
        eng_ss.evaluate(&req_bad_host).get_decision(),
        StrictOriginCheckDecision::BlockUntrustedOrigin
    );

    let cfg_nb: StrictOriginCheckConfig =
        StrictOriginCheckConfig::from_preset(StrictOriginCheckPreset::BrowserMutationsOnly);
    let eng_nb: StrictOriginCheckEngine = StrictOriginCheckEngine::compile(&cfg_nb).unwrap();
    let req_cli: Request = build_request(Method::Post, "/api/jobs", "api.example.com", &[]);
    assert_eq!(
        eng_nb.evaluate(&req_cli).get_decision(),
        StrictOriginCheckDecision::AllowNonBrowser
    );
    let req_cookie: Request = build_request(
        Method::Post,
        "/api/jobs",
        "api.example.com",
        &[("Cookie", "sid=abc")],
    );
    assert_eq!(
        eng_nb.evaluate(&req_cookie).get_decision(),
        StrictOriginCheckDecision::BlockMissingOrigin
    );

    let mut cfg_opt: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig = cfg_opt.set_require_origin_on_unsafe(false);
    let eng_opt: StrictOriginCheckEngine = StrictOriginCheckEngine::compile(&cfg_opt).unwrap();
    let req_missing: Request = build_request(Method::Post, "/api/open", "api.example.com", &[]);
    assert_eq!(
        eng_opt.evaluate(&req_missing).get_decision(),
        StrictOriginCheckDecision::AllowMissingOrigin
    );
    let req_sfs_none_opt: Request = build_request(
        Method::Post,
        "/api/open",
        "api.example.com",
        &[("Sec-Fetch-Site", "none")],
    );
    assert_eq!(
        eng_opt.evaluate(&req_sfs_none_opt).get_decision(),
        StrictOriginCheckDecision::AllowMissingOrigin
    );

    let mut cfg_large: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig = cfg_large.set_trust_proxy_headers(true);
    for idx in 0..20 {
        let origin: String = format!("{}t{idx}.example.com", concat!("https:", "//"));
        let path: String = format!("/excluded-{idx}");
        let _: &mut StrictOriginCheckConfig = cfg_large
            .add_trusted_origin(&origin)
            .add_excluded_path(&path);
    }
    let eng_large: StrictOriginCheckEngine = StrictOriginCheckEngine::compile(&cfg_large).unwrap();
    let mut req_many_hdrs: Request =
        build_request(Method::Post, "/api/check", "api.example.com", &[]);
    for idx in 0..18 {
        set_req_hdr(&mut req_many_hdrs, &format!("x-extra-{idx}"), "1");
    }
    set_req_hdr(
        &mut req_many_hdrs,
        "Origin",
        concat!("https:", "//", "t19.example.com"),
    );
    set_req_hdr(&mut req_many_hdrs, "X-Custom-Mixed", "v");
    assert_eq!(
        eng_large.evaluate(&req_many_hdrs).get_decision(),
        StrictOriginCheckDecision::AllowTrustedOrigin
    );
    let mut req_many_miss: Request =
        build_request(Method::Post, "/api/check", "api.example.com", &[]);
    for idx in 0..18 {
        set_req_hdr(&mut req_many_miss, &format!("x-extra-{idx}"), "1");
    }
    set_req_hdr(
        &mut req_many_miss,
        "origin",
        concat!("https:", "//", "nope.example.com"),
    );
    assert_eq!(
        eng_large.evaluate(&req_many_miss).get_decision(),
        StrictOriginCheckDecision::BlockUntrustedOrigin
    );
    let req_excl_large: Request =
        build_request(Method::Post, "/excluded-19", "api.example.com", &[]);
    assert_eq!(
        eng_large.evaluate(&req_excl_large).get_decision(),
        StrictOriginCheckDecision::AllowExcludedPath
    );

    let mut cfg_root_excl: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig = cfg_root_excl.add_excluded_prefix("/");
    let eng_root: StrictOriginCheckEngine =
        StrictOriginCheckEngine::compile(&cfg_root_excl).unwrap();
    let req_any: Request = build_request(Method::Post, "/anything", "api.example.com", &[]);
    assert_eq!(
        eng_root.evaluate(&req_any).get_decision(),
        StrictOriginCheckDecision::AllowExcludedPath
    );

    let mut cfg_root_path: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig = cfg_root_path.add_excluded_path("///");
    let eng_rp: StrictOriginCheckEngine = StrictOriginCheckEngine::compile(&cfg_root_path).unwrap();
    let req_root_empty: Request = build_request(Method::Post, "", "api.example.com", &[]);
    assert_eq!(
        eng_rp.evaluate(&req_root_empty).get_decision(),
        StrictOriginCheckDecision::AllowExcludedPath
    );
    let req_root_slash: Request = build_request(Method::Post, "/", "api.example.com", &[]);
    assert_eq!(
        eng_rp.evaluate(&req_root_slash).get_decision(),
        StrictOriginCheckDecision::AllowExcludedPath
    );
    let req_root_multi: Request = build_request(Method::Post, "///", "api.example.com", &[]);
    assert_eq!(
        eng_rp.evaluate(&req_root_multi).get_decision(),
        StrictOriginCheckDecision::AllowExcludedPath
    );

    let cfg_dis: StrictOriginCheckConfig =
        StrictOriginCheckConfig::from_preset(StrictOriginCheckPreset::Disabled);
    let eng_dis: StrictOriginCheckEngine = StrictOriginCheckEngine::compile(&cfg_dis).unwrap();
    assert!(!eng_dis.is_enabled());
    let req_dis: Request = build_request(Method::Post, "/api", "api.example.com", &[]);
    assert_eq!(
        eng_dis.evaluate(&req_dis).get_decision(),
        StrictOriginCheckDecision::AllowDisabled
    );
    assert_eq!(eng_dis.metrics().get_allowed_disabled(), 1);

    let all_methods: [Method; 10] = [
        Method::Get,
        Method::Post,
        Method::Put,
        Method::Delete,
        Method::Patch,
        Method::Head,
        Method::Options,
        Method::Trace,
        Method::Connect,
        Method::Unknown("CUSTOM".to_owned()),
    ];
    let mut cfg_all_m: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig = cfg_all_m.set_checked_methods(METHOD_BIT_ALL);
    let eng_all_m: StrictOriginCheckEngine = StrictOriginCheckEngine::compile(&cfg_all_m).unwrap();
    for m in all_methods {
        let req_m: Request = build_request(m, "/m", "api.example.com", &[]);
        assert_eq!(
            eng_all_m.evaluate(&req_m).get_decision(),
            StrictOriginCheckDecision::BlockMissingOrigin
        );
    }

    let mut req_empty_hdr_vec: Request = build_request(
        Method::Post,
        "/api",
        "api.example.com",
        &[("Host", "api.example.com")],
    );
    let _: Option<VecDeque<String>> = req_empty_hdr_vec
        .get_mut_headers()
        .insert("origin".to_owned(), VecDeque::new());
    assert_eq!(
        eng_all_m.evaluate(&req_empty_hdr_vec).get_decision(),
        StrictOriginCheckDecision::BlockMissingOrigin
    );
}

#[tokio::test]
async fn wire_rejection_vary_merging_monitor_bypass_and_hooks() {
    let mut cfg: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig = cfg.set_emit_action_header(true);
    let engine: StrictOriginCheckEngine = StrictOriginCheckEngine::compile(&cfg).unwrap();

    let (mut stream, mut client): (Stream, tokio::net::TcpStream) =
        make_connected_stream_pair().await;
    let mut ctx: Context = Context::default();
    let _: &mut Request = ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/submit".to_owned())
        .set_host("app.example.com".to_owned())
        .set_version(HttpVersion::Http1_1);
    set_req_hdr(
        ctx.get_mut_request(),
        "Origin",
        concat!("https:", "//", "evil.example.com"),
    );
    assert!(engine.process_request_sync(&mut ctx).is_none());
    let status: Status = engine.process_request_async(&mut stream, &mut ctx).await;
    assert!(status.is_reject());
    drop(stream);
    let mut buf: Vec<u8> = Vec::new();
    let _: io::Result<usize> = tokio::io::AsyncReadExt::read_to_end(&mut client, &mut buf).await;
    let wire_text: &str = from_utf8(&buf).unwrap();
    assert!(wire_text.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(wire_text.contains("Vary: Origin, Sec-Fetch-Site"));
    assert!(wire_text.contains("X-Origin-Check-Action: blocked"));
    assert!(wire_text.ends_with(DEFAULT_STRICT_ORIGIN_REJECT_BODY));

    let (mut stream_head, mut client_head): (Stream, tokio::net::TcpStream) =
        make_connected_stream_pair().await;
    let mut ctx_head: Context = Context::default();
    let mut cfg_head: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig = cfg_head.set_checked_methods(METHOD_BIT_ALL);
    let eng_head: StrictOriginCheckEngine = StrictOriginCheckEngine::compile(&cfg_head).unwrap();
    let _: &mut Request = ctx_head
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/submit".to_owned())
        .set_host("app.example.com".to_owned())
        .set_version(HttpVersion::Http1_1);
    set_req_hdr(ctx_head.get_mut_request(), "Origin", "null");
    let st_head: Status = eng_head
        .process_request_async(&mut stream_head, &mut ctx_head)
        .await;
    assert!(st_head.is_reject());
    drop(stream_head);
    let mut head_buf: Vec<u8> = Vec::new();
    let _: io::Result<usize> =
        tokio::io::AsyncReadExt::read_to_end(&mut client_head, &mut head_buf).await;
    let head_text: &str = from_utf8(&head_buf).unwrap();
    assert!(head_text.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(head_text.ends_with("\r\n\r\n"));

    let (mut stream_h2, mut client_h2): (Stream, tokio::net::TcpStream) =
        make_connected_stream_pair().await;
    let mut ctx_h2: Context = Context::default();
    let _: &mut Request = ctx_h2
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/submit".to_owned())
        .set_host("app.example.com".to_owned())
        .set_version(HttpVersion::Http2);
    set_req_hdr(ctx_h2.get_mut_request(), "Origin", "null");
    let st_h2: Status = engine
        .process_request_async(&mut stream_h2, &mut ctx_h2)
        .await;
    assert!(st_h2.is_reject());
    drop(stream_h2);
    let mut h2_buf: Vec<u8> = Vec::new();
    let _: io::Result<usize> =
        tokio::io::AsyncReadExt::read_to_end(&mut client_h2, &mut h2_buf).await;
    assert!(!h2_buf.is_empty());

    let (mut stream_ok, _client_ok): (Stream, tokio::net::TcpStream) =
        make_connected_stream_pair().await;
    let mut ctx_ok: Context = Context::default();
    let _: &mut Request = ctx_ok
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/submit".to_owned())
        .set_host("app.example.com".to_owned())
        .set_version(HttpVersion::Http1_1);
    set_req_hdr(
        ctx_ok.get_mut_request(),
        "Origin",
        concat!("https:", "//", "app.example.com"),
    );
    let st_ok: Status = engine
        .process_request_async(&mut stream_ok, &mut ctx_ok)
        .await;
    assert!(st_ok.is_continue());
    let _: Status = engine.process_response_sync(&mut ctx_ok);
    let summary_ok: StrictOriginCheckSummary = StrictOriginCheckPlugin::summary(&ctx_ok).unwrap();
    assert!(summary_ok.get_vary_injected());
    assert_eq!(
        ctx_ok
            .get_response()
            .try_get_header_back("x-origin-check-action")
            .as_deref(),
        Some("allow-same-origin")
    );

    let _: &mut Response = ctx_ok
        .get_mut_response()
        .set_header("X-Origin-Check-Action", "old");
    let _: Status = engine.process_response_sync(&mut ctx_ok);
    let mut multi_dq: VecDeque<String> = VecDeque::new();
    multi_dq.push_back("a".to_owned());
    multi_dq.push_back("b".to_owned());
    let _: Option<VecDeque<String>> = ctx_ok
        .get_mut_response()
        .get_mut_headers()
        .insert("x-origin-check-action".to_owned(), multi_dq);
    let _: Status = engine.process_response_sync(&mut ctx_ok);

    let mut ctx_vary: Context = Context::default();
    let _: &mut Response = ctx_vary.get_mut_response().set_header("X-Other", "1");
    let _: Status = engine.process_response_sync(&mut ctx_vary);
    assert_eq!(
        ctx_vary.get_response().try_get_header_back(VARY).as_deref(),
        Some(DEFAULT_STRICT_ORIGIN_VARY)
    );
    let _: Status = engine.process_response_sync(&mut ctx_vary);
    let _: &mut Response = ctx_vary.get_mut_response().set_header(VARY, "*");
    let _: Status = engine.process_response_sync(&mut ctx_vary);
    let _: &mut Response = ctx_vary.get_mut_response().set_header(VARY, "   ");
    let _: Status = engine.process_response_sync(&mut ctx_vary);
    let _: &mut Response = ctx_vary
        .get_mut_response()
        .set_header(VARY, "Accept-Encoding, Origin");
    let _: Status = engine.process_response_sync(&mut ctx_vary);
    assert_eq!(
        ctx_vary.get_response().try_get_header_back(VARY).as_deref(),
        Some("Accept-Encoding, Origin, Sec-Fetch-Site")
    );
    let _: Option<VecDeque<String>> = ctx_vary
        .get_mut_response()
        .get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    let _: Status = engine.process_response_sync(&mut ctx_vary);
    assert_eq!(
        ctx_vary.get_response().try_get_header_back(VARY).as_deref(),
        Some(DEFAULT_STRICT_ORIGIN_VARY)
    );

    let mut ctx_attrs: Context = Context::default();
    for idx in 0..6 {
        let _: Option<ArcAnySendSync> = ctx_attrs
            .get_mut_attributes()
            .insert(format!("k{idx}"), Arc::new(idx));
    }
    assert!(StrictOriginCheckPlugin::summary(&ctx_attrs).is_none());
    StrictOriginCheckPlugin::bypass_request(&mut ctx_attrs);
    let hold_arc: ArcAnySendSync = Arc::clone(
        ctx_attrs
            .get_attributes()
            .get("External(\"strict_origin_check_summary\")")
            .unwrap(),
    );
    StrictOriginCheckPlugin::bypass_request(&mut ctx_attrs);
    drop(hold_arc);
    assert!(engine.process_request_sync(&mut ctx_attrs).is_some());

    let cfg_audit: StrictOriginCheckConfig =
        StrictOriginCheckConfig::from_preset(StrictOriginCheckPreset::AuditOnly);
    let eng_audit: StrictOriginCheckEngine = StrictOriginCheckEngine::compile(&cfg_audit).unwrap();
    assert!(eng_audit.is_monitor_only());
    let mut ctx_audit: Context = Context::default();
    let _: &mut Request = ctx_audit
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/audit".to_owned())
        .set_host("app.example.com".to_owned());
    set_req_hdr(ctx_audit.get_mut_request(), "Origin", "null");
    assert!(eng_audit.process_request_sync(&mut ctx_audit).is_some());
    let _: Status = eng_audit.process_response_sync(&mut ctx_audit);
    assert_eq!(
        ctx_audit
            .get_response()
            .try_get_header_back("x-origin-check-action")
            .as_deref(),
        Some("monitor-violation")
    );
    assert_eq!(eng_audit.metrics().get_blocked_monitor_only(), 1);

    let cfg_dis: StrictOriginCheckConfig =
        StrictOriginCheckConfig::from_preset(StrictOriginCheckPreset::Disabled);
    let eng_dis: StrictOriginCheckEngine = StrictOriginCheckEngine::compile(&cfg_dis).unwrap();
    let mut ctx_dis: Context = Context::default();
    assert!(eng_dis.process_request_sync(&mut ctx_dis).is_some());
    assert!(eng_dis.process_response_sync(&mut ctx_dis).is_continue());

    let (mut s_hook, _c_hook): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_hook: Context = Context::default();
    assert!(StrictOriginCheckPlugin::engine().is_none());
    let req_hook_pre: StrictOriginCheckRequestHook =
        StrictOriginCheckRequestHook::new(&mut s_hook, &mut ctx_hook).await;
    assert!(
        StrictOriginCheckRequestHook::try_handle_sync(&mut s_hook, &mut ctx_hook)
            .unwrap()
            .is_continue()
    );
    assert!(
        req_hook_pre
            .handle(&mut s_hook, &mut ctx_hook)
            .await
            .is_continue()
    );
    let resp_hook_pre: StrictOriginCheckResponseHook =
        StrictOriginCheckResponseHook::new(&mut s_hook, &mut ctx_hook).await;
    assert!(
        StrictOriginCheckResponseHook::try_handle_sync(&mut s_hook, &mut ctx_hook)
            .unwrap()
            .is_continue()
    );
    assert!(
        resp_hook_pre
            .handle(&mut s_hook, &mut ctx_hook)
            .await
            .is_continue()
    );

    let mut bad_init: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig = bad_init.set_checked_methods(0);
    assert_eq!(
        StrictOriginCheckPlugin::init(bad_init).err(),
        Some(StrictOriginCheckError::EmptyMethodMask)
    );
    let installed: StrictOriginCheckEngine =
        StrictOriginCheckPlugin::init(StrictOriginCheckConfig::default()).unwrap();
    assert!(StrictOriginCheckPlugin::engine().is_some());
    assert_eq!(
        StrictOriginCheckPlugin::init(StrictOriginCheckConfig::default()).err(),
        Some(StrictOriginCheckError::AlreadyInitialized)
    );
    let _: &mut Request = ctx_hook
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/hook".to_owned())
        .set_host("app.example.com".to_owned())
        .set_version(HttpVersion::Http1_1);
    set_req_hdr(
        ctx_hook.get_mut_request(),
        "Origin",
        concat!("https:", "//", "app.example.com"),
    );
    assert!(
        StrictOriginCheckRequestHook::try_handle_sync(&mut s_hook, &mut ctx_hook)
            .unwrap()
            .is_continue()
    );
    let req_hook_post: StrictOriginCheckRequestHook =
        StrictOriginCheckRequestHook::new(&mut s_hook, &mut ctx_hook).await;
    assert!(
        req_hook_post
            .handle(&mut s_hook, &mut ctx_hook)
            .await
            .is_continue()
    );
    let resp_hook_post: StrictOriginCheckResponseHook =
        StrictOriginCheckResponseHook::new(&mut s_hook, &mut ctx_hook).await;
    assert!(
        StrictOriginCheckResponseHook::try_handle_sync(&mut s_hook, &mut ctx_hook)
            .unwrap()
            .is_continue()
    );
    assert!(
        resp_hook_post
            .handle(&mut s_hook, &mut ctx_hook)
            .await
            .is_continue()
    );
    assert!(installed.metrics().get_total_requests() >= 2);
}

#[test]
fn simd_long_strings_and_fallback_paths() {
    let long_a: &[u8] = b"0123456789abcdef_HEADER-NAME-LONG,tail";
    let long_b: &[u8] = b"0123456789ABCDEF_header-name-long,TAIL";
    let long_c: &[u8] = b"0123456789ABCDEF_header-name-diff,TAIL";
    assert_eq!(find_byte_simd(long_a, b','), Some(33));
    assert_eq!(find_byte_simd(long_a, b'Z'), None);
    assert_eq!(find_byte_simd(b"short,x", b','), Some(5));
    assert_eq!(find_byte_simd(b"short", b','), None);
    assert!(eq_ignore_ascii_case_simd(long_a, long_b));
    assert!(!eq_ignore_ascii_case_simd(long_a, long_c));
    assert!(!eq_ignore_ascii_case_simd(b"a", b"ab"));
    assert!(!eq_ignore_ascii_case_simd(b"abc", b"abd"));
    assert!(vary_contains_token_simd(
        b"Accept-Encoding, X-Long-Custom-Header-Name, Sec-Fetch-Site",
        b"sec-fetch-site"
    ));
    assert!(vary_contains_token_simd(b"Accept-Encoding, *", b"Origin"));
    assert!(!vary_contains_token_simd(b"Accept-Encoding", b"Origin"));
}

#[tokio::test]
async fn complete_branch_edge_cases() {
    assert_eq!(parse_fetch_site_token("xxxx"), FetchSiteToken::Unknown);
    assert_eq!(parse_fetch_site_token("xxxxxxxxx"), FetchSiteToken::Unknown);
    assert_eq!(
        parse_fetch_site_token("xxxxxxxxxx"),
        FetchSiteToken::Unknown
    );
    assert_eq!(
        parse_fetch_site_token("xxxxxxxxxxx"),
        FetchSiteToken::Unknown
    );

    assert_eq!(parse_scheme_token("htttp"), None);
    assert_eq!(parse_scheme_token("ftps"), None);

    assert_eq!(
        StrictOriginCheckPlugin::normalize_origin(concat!("https:", "//", "a.com:")),
        None
    );
    assert_eq!(
        StrictOriginCheckPlugin::normalize_origin(concat!("https:", "//", "a.com:123456")),
        None
    );
    assert_eq!(
        StrictOriginCheckPlugin::extract_referer_origin(concat!("https:", "//", "/path")),
        None
    );
    assert_eq!(
        StrictOriginCheckPlugin::normalize_origin(concat!("https:", "//", "[::1]:0")),
        None
    );
    assert_eq!(
        StrictOriginCheckPlugin::normalize_origin(concat!("https:", "//", ":8080")),
        None
    );
    assert_eq!(
        StrictOriginCheckPlugin::normalize_origin(concat!("https:", "//", "a.com:abc")),
        None
    );
    assert_eq!(
        StrictOriginCheckPlugin::extract_referer_origin(concat!("https:", "//", "a.com?x=1")),
        Some(concat!("https:", "//", "a.com").to_owned())
    );
    assert_eq!(
        StrictOriginCheckPlugin::extract_referer_origin(concat!("https:", "//", "a.com#frag")),
        Some(concat!("https:", "//", "a.com").to_owned())
    );
    assert_eq!(
        StrictOriginCheckPlugin::normalize_origin(concat!("https:", "//", "my_svc.example.com")),
        Some(concat!("https:", "//", "my_svc.example.com").to_owned())
    );

    let mut cfg_short_bad: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig =
        cfg_short_bad.set_trusted_origins(vec!["http".to_owned()]);
    assert!(StrictOriginCheckEngine::compile(&cfg_short_bad).is_err());

    let mut req_lin: Request = build_request(
        Method::Post,
        "/lin",
        "api.example.com",
        &[
            ("Date", "Mon"),
            ("Accept", "*/*"),
            ("Expires", "0"),
            ("Content-Length", "10"),
            ("Proxy-Connection", "keep-alive"),
            ("If-Modified-Since", "Tue"),
            ("X-Forwarded-Host", "proxy.example.com"),
            ("X-Forwarded-Proto", "https"),
        ],
    );
    let _: Option<VecDeque<String>> = req_lin
        .get_mut_headers()
        .insert("Origin".to_owned(), VecDeque::new());
    let ext_no_proxy: ExtractedOriginHeaders<'_> = extract_origin_headers(&req_lin, false);
    assert!(ext_no_proxy.origin.is_none());
    assert!(ext_no_proxy.forwarded_host.is_none());
    assert!(ext_no_proxy.forwarded_proto.is_none());
    let ext_with_proxy: ExtractedOriginHeaders<'_> = extract_origin_headers(&req_lin, true);
    assert_eq!(ext_with_proxy.forwarded_host, Some("proxy.example.com"));
    assert_eq!(ext_with_proxy.forwarded_proto, Some("https"));

    let mut req_big: Request = build_request(Method::Post, "/big", "api.example.com", &[]);
    for idx in 0..18 {
        let key: String = format!("X-Pad-{idx}");
        set_req_hdr(&mut req_big, &key, "v");
    }
    let _: Option<VecDeque<String>> = req_big
        .get_mut_headers()
        .insert("origin".to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = req_big
        .get_mut_headers()
        .insert("Referer".to_owned(), VecDeque::new());
    set_req_hdr(&mut req_big, "X-Forwarded-Host", "proxy.example.com");
    set_req_hdr(&mut req_big, "X-Forwarded-Proto", "https");
    let ext_big_no_proxy: ExtractedOriginHeaders<'_> = extract_origin_headers(&req_big, false);
    assert!(ext_big_no_proxy.origin.is_none());
    assert!(ext_big_no_proxy.referer.is_none());
    assert!(ext_big_no_proxy.forwarded_host.is_none());
    let ext_big_proxy: ExtractedOriginHeaders<'_> = extract_origin_headers(&req_big, true);
    assert_eq!(ext_big_proxy.forwarded_host, Some("proxy.example.com"));
    assert_eq!(ext_big_proxy.forwarded_proto, Some("https"));

    let mut cfg_http_wild: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig = cfg_http_wild
        .set_trusted_origins(vec![
            concat!("https:", "//", "app.example.com").to_owned(),
            concat!("http:", "//", "*.wild.example.com").to_owned(),
        ])
        .set_excluded_paths(vec!["/health".to_owned()])
        .set_excluded_prefixes(vec![
            "/pub".to_owned(),
            "/public".to_owned(),
            "/public".to_owned(),
            "/api".to_owned(),
        ])
        .set_allow_referer_fallback(false);
    let eng_http_wild: StrictOriginCheckEngine =
        StrictOriginCheckEngine::compile(&cfg_http_wild).unwrap();

    let same_len_miss_origin: Request = build_request(
        Method::Post,
        "/wealth",
        "api.example.com",
        &[("Origin", concat!("https:", "//", "bad.example.com"))],
    );
    assert_eq!(
        eng_http_wild.evaluate(&same_len_miss_origin).get_decision(),
        StrictOriginCheckDecision::BlockUntrustedOrigin
    );

    let wild_http_hit: Request = build_request(
        Method::Post,
        "/p",
        "api.example.com",
        &[("Origin", concat!("http:", "//", "sub.wild.example.com"))],
    );
    assert_eq!(
        eng_http_wild.evaluate(&wild_http_hit).get_decision(),
        StrictOriginCheckDecision::AllowTrustedOrigin
    );

    let wild_scheme_miss: Request = build_request(
        Method::Post,
        "/",
        "api.example.com",
        &[("Origin", concat!("https:", "//", "sub.wild.example.com"))],
    );
    assert_eq!(
        eng_http_wild.evaluate(&wild_scheme_miss).get_decision(),
        StrictOriginCheckDecision::BlockUntrustedOrigin
    );

    let wild_short_host: Request = build_request(
        Method::Post,
        "/zzz",
        "api.example.com",
        &[("Origin", concat!("http:", "//", "a.b"))],
    );
    assert_eq!(
        eng_http_wild.evaluate(&wild_short_host).get_decision(),
        StrictOriginCheckDecision::BlockUntrustedOrigin
    );

    let wild_tail_miss: Request = build_request(
        Method::Post,
        "/private",
        "api.example.com",
        &[(
            "Origin",
            concat!("http:", "//", "long.subdomain.other-org.net"),
        )],
    );
    assert_eq!(
        eng_http_wild.evaluate(&wild_tail_miss).get_decision(),
        StrictOriginCheckDecision::BlockUntrustedOrigin
    );
    let exact_prefix_hit: Request = build_request(Method::Post, "/public", "api.example.com", &[]);
    assert_eq!(
        eng_http_wild.evaluate(&exact_prefix_hit).get_decision(),
        StrictOriginCheckDecision::AllowExcludedPath
    );

    let huge_origin: String = format!(
        "{}{}.wild.example.com",
        concat!("http:", "//"),
        "a".repeat(260)
    );
    let req_huge_origin: Request = build_request(
        Method::Post,
        "/save",
        "api.example.com",
        &[("Origin", &huge_origin)],
    );
    assert_eq!(
        eng_http_wild.evaluate(&req_huge_origin).get_decision(),
        StrictOriginCheckDecision::AllowTrustedOrigin
    );

    let no_ref_cases: [(&str, Option<&str>, StrictOriginCheckDecision); 5] = [
        (
            "cross-site",
            Some(concat!("https:", "//", "app.example.com/x")),
            StrictOriginCheckDecision::BlockCrossSiteFetch,
        ),
        (
            "same-origin",
            Some(concat!("https:", "//", "evil.example.com/x")),
            StrictOriginCheckDecision::AllowSameOrigin,
        ),
        (
            "same-site",
            Some(concat!("https:", "//", "app.example.com/x")),
            StrictOriginCheckDecision::BlockCrossSiteFetch,
        ),
        (
            "none",
            Some(concat!("https:", "//", "app.example.com/x")),
            StrictOriginCheckDecision::BlockMissingOrigin,
        ),
        (
            "",
            Some(concat!("https:", "//", "app.example.com/x")),
            StrictOriginCheckDecision::BlockMissingOrigin,
        ),
    ];
    for (site, referer_opt, expected) in no_ref_cases {
        let mut hdrs: Vec<(&str, &str)> = Vec::new();
        if !site.is_empty() {
            hdrs.push(("Sec-Fetch-Site", site));
        }
        if let Some(r) = referer_opt {
            hdrs.push(("Referer", r));
        }
        let req: Request = build_request(Method::Post, "/save", "api.example.com", &hdrs);
        assert_eq!(eng_http_wild.evaluate(&req).get_decision(), expected);
    }

    let mut cfg_big_sets: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let big_trusted: Vec<String> = (10..28)
        .map(|i: usize| format!("{}t{i}.example.com", concat!("https:", "//")))
        .collect();
    let big_excluded: Vec<String> = (10..28).map(|i: usize| format!("/ex{i}")).collect();
    let _: &mut StrictOriginCheckConfig = cfg_big_sets
        .set_trusted_origins(big_trusted)
        .set_excluded_paths(big_excluded);
    let eng_big_sets: StrictOriginCheckEngine =
        StrictOriginCheckEngine::compile(&cfg_big_sets).unwrap();
    let req_big_set_hit: Request = build_request(
        Method::Post,
        "/ex10",
        "api.example.com",
        &[("Origin", concat!("https:", "//", "t10.example.com"))],
    );
    assert_eq!(
        eng_big_sets.evaluate(&req_big_set_hit).get_decision(),
        StrictOriginCheckDecision::AllowExcludedPath
    );
    let req_big_trusted_hit: Request = build_request(
        Method::Post,
        "/ex99",
        "api.example.com",
        &[("Origin", concat!("https:", "//", "t10.example.com"))],
    );
    assert_eq!(
        eng_big_sets.evaluate(&req_big_trusted_hit).get_decision(),
        StrictOriginCheckDecision::AllowTrustedOrigin
    );
    let req_big_set_miss: Request = build_request(
        Method::Post,
        "/ex99",
        "api.example.com",
        &[("Origin", concat!("https:", "//", "t99.example.com"))],
    );
    assert_eq!(
        eng_big_sets.evaluate(&req_big_set_miss).get_decision(),
        StrictOriginCheckDecision::BlockUntrustedOrigin
    );

    let req_cross_bad_ref: Request = build_request(
        Method::Post,
        "/save",
        "api.example.com",
        &[
            ("Sec-Fetch-Site", "cross-site"),
            ("Referer", "not-a-valid-referer"),
        ],
    );
    assert_eq!(
        eng_big_sets.evaluate(&req_cross_bad_ref).get_decision(),
        StrictOriginCheckDecision::BlockCrossSiteFetch
    );
    let req_cross_untrusted_ref: Request = build_request(
        Method::Post,
        "/save",
        "api.example.com",
        &[
            ("Sec-Fetch-Site", "cross-site"),
            ("Referer", concat!("https:", "//", "evil.example.org/p")),
        ],
    );
    assert_eq!(
        eng_big_sets
            .evaluate(&req_cross_untrusted_ref)
            .get_decision(),
        StrictOriginCheckDecision::BlockCrossSiteFetch
    );

    let mut ctx_small_attr: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_small_attr
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1_usize));
    assert!(StrictOriginCheckPlugin::summary(&ctx_small_attr).is_none());
    StrictOriginCheckPlugin::bypass_request(&mut ctx_small_attr);
    assert!(
        StrictOriginCheckPlugin::summary(&ctx_small_attr)
            .unwrap()
            .get_bypassed()
    );
    let mut ctx_wrong_type: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_wrong_type.get_mut_attributes().insert(
        "External(\"strict_origin_check_summary\")".to_owned(),
        Arc::new(99_usize),
    );
    StrictOriginCheckPlugin::bypass_request(&mut ctx_wrong_type);
    assert!(
        StrictOriginCheckPlugin::summary(&ctx_wrong_type)
            .unwrap()
            .get_bypassed()
    );

    let mut cfg_quiet: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let _: &mut StrictOriginCheckConfig = cfg_quiet
        .set_inject_vary(false)
        .set_emit_action_header(false);
    let eng_quiet: StrictOriginCheckEngine = StrictOriginCheckEngine::compile(&cfg_quiet).unwrap();
    let (mut s_h2q, _c_h2q): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_h2q: Context = Context::default();
    let _: &mut Request = ctx_h2q
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/h2q".to_owned())
        .set_host("api.example.com".to_owned())
        .set_version(HttpVersion::Http2);
    set_req_hdr(ctx_h2q.get_mut_request(), "Origin", "null");
    assert!(
        eng_quiet
            .process_request_async(&mut s_h2q, &mut ctx_h2q)
            .await
            .is_reject()
    );
    let _: Status = eng_quiet.process_response_sync(&mut ctx_h2q);
    assert!(ctx_h2q.get_response().try_get_header_back(VARY).is_none());

    let cfg_vary: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    let eng_vary: StrictOriginCheckEngine = StrictOriginCheckEngine::compile(&cfg_vary).unwrap();
    let mut ctx_vary: Context = Context::default();
    let _: &mut Request = ctx_vary
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/vary".to_owned())
        .set_host("api.example.com".to_owned());
    set_req_hdr(
        ctx_vary.get_mut_request(),
        "Origin",
        concat!("https:", "//", "api.example.com"),
    );
    let _: &mut Response = ctx_vary
        .get_mut_response()
        .set_header(VARY, "Origin, Sec-Fetch-Site");
    assert!(eng_vary.process_request_sync(&mut ctx_vary).is_some());
    let _: Status = eng_vary.process_response_sync(&mut ctx_vary);
    assert!(
        !StrictOriginCheckPlugin::summary(&ctx_vary)
            .unwrap()
            .get_vary_injected()
    );

    assert_eq!(vary_has_strict_tokens_single_pass(b"*"), (true, true));
    assert_eq!(
        vary_has_strict_tokens_single_pass(b"a, Accept, Content-Length"),
        (false, false)
    );
    assert_eq!(vary_has_strict_tokens_single_pass(b"Origin"), (true, false));
    assert_eq!(
        vary_has_strict_tokens_single_pass(b"Sec-Fetch-Site"),
        (false, true)
    );

    let mut resp_v1: Response = Response::default();
    let _ = resp_v1.set_header(VARY, "Origin");
    assert!(merge_strict_origin_vary(&mut resp_v1));
    let mut resp_v2: Response = Response::default();
    let _ = resp_v2.set_header(VARY, "Sec-Fetch-Site");
    assert!(merge_strict_origin_vary(&mut resp_v2));
    for i in 0..24 {
        let _ = resp_v2.set_header(format!("x-pad-{i}"), "1");
    }
    assert!(!merge_strict_origin_vary(&mut resp_v2));

    let mut resp_ci: Response = Response::default();
    set_response_header_case_insensitive(resp_ci.get_mut_headers(), "x-act", "a");
    let _ = resp_ci.set_header("x-alt", "1");
    set_response_header_case_insensitive(resp_ci.get_mut_headers(), "x-act", "a");
    set_response_header_case_insensitive(resp_ci.get_mut_headers(), "x-act", "b");
    resp_ci
        .get_mut_headers()
        .get_mut("x-act")
        .unwrap()
        .push_back("dup".to_owned());
    set_response_header_case_insensitive(resp_ci.get_mut_headers(), "x-act", "c");
    for i in 0..24 {
        let _ = resp_ci.set_header(format!("x-big-{i}"), "1");
    }
    set_response_header_case_insensitive(resp_ci.get_mut_headers(), "x-act", "c");
    set_response_header_case_insensitive(resp_ci.get_mut_headers(), "x-act", "d");
    resp_ci
        .get_mut_headers()
        .get_mut("x-act")
        .unwrap()
        .push_back("dup2".to_owned());
    set_response_header_case_insensitive(resp_ci.get_mut_headers(), "x-act", "e");
    set_response_header_case_insensitive(resp_ci.get_mut_headers(), "x-new-big", "f");

    let mut ctx_big_attr: Context = Context::default();
    for i in 0..24 {
        let _: Option<ArcAnySendSync> = ctx_big_attr
            .get_mut_attributes()
            .insert(format!("k-{i}"), Arc::new(i as usize));
    }
    assert!(find_summary_ref(&ctx_big_attr).is_none());
    assert!(inspect_and_mark_vary_in_place(&mut ctx_big_attr, true).is_none());
    set_summary_attr_reusing_slot(&mut ctx_big_attr, StrictOriginCheckSummary::default());
    let shared_s: ArcAnySendSync = Arc::clone(
        ctx_big_attr
            .get_attributes()
            .get(ATTR_SUMMARY_MAP_KEY)
            .unwrap(),
    );
    assert!(inspect_and_mark_vary_in_place(&mut ctx_big_attr, true).is_some());
    drop(shared_s);
    let _: Option<ArcAnySendSync> = ctx_big_attr
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(7usize));
    assert!(inspect_and_mark_vary_in_place(&mut ctx_big_attr, true).is_none());

    let mut cfg_ex_miss: StrictOriginCheckConfig = StrictOriginCheckConfig::default();
    cfg_ex_miss.set_excluded_paths(vec!["/health".to_owned()]);
    let eng_ex_miss: StrictOriginCheckEngine =
        StrictOriginCheckEngine::compile(&cfg_ex_miss).unwrap();
    let req_ex_miss: Request = build_request(Method::Post, "/healtx", "api.example.com", &[]);
    assert_eq!(
        eng_ex_miss.evaluate(&req_ex_miss).get_decision(),
        StrictOriginCheckDecision::BlockMissingOrigin
    );
}
