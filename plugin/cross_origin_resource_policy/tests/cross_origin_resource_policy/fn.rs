use super::*;

fn make_ctx(method: Method, path: &str, version: HttpVersion, hdrs: &[(&str, &str)]) -> Context {
    let mut ctx: Context = Context::default();
    let _: &mut Request = ctx
        .get_mut_request()
        .set_method(method)
        .set_path(path.to_owned())
        .set_version(version);
    for &(k, v) in hdrs {
        let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
        vals.push_back(v.to_owned());
        let _: Option<VecDeque<String>> = ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(k.to_owned(), vals);
    }
    ctx
}

async fn make_connected_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let client: TcpStream = TcpStream::connect(addr).await.expect("connect");
    let (server, _): (TcpStream, _) = listener.accept().await.expect("accept");
    (Stream::new(server, RequestConfig::default(), false), client)
}

#[test]
fn test_simd_swar_scanners_parsers_and_helpers() {
    assert_eq!(len_bit(0), 1);
    assert_eq!(len_bit(63), 1u64 << 63);
    assert_eq!(len_bit(64), 0);
    let mut m: [u64; 4] = [0u64; 4];
    mask256_set(&mut m, b'a');
    assert!(mask256_contains(&m, b'a'));
    assert!(!mask256_contains(&m, b'b'));

    assert!(!has_invalid_header_bytes_simd(b"abc"));
    assert!(has_invalid_header_bytes_simd(b"ab\n"));
    assert!(has_invalid_header_bytes_simd(b"ab\x7f"));
    assert!(!has_invalid_header_bytes_simd(b"12345678"));
    assert!(has_invalid_header_bytes_simd(b"1234\x01678"));
    assert!(!has_invalid_header_bytes_simd(b"1234567890ab"));
    assert!(has_invalid_header_bytes_simd(b"1234567890\x7fb"));
    assert!(has_invalid_header_bytes_simd(b"1234567890\x80b"));
    assert!(!has_invalid_header_bytes_simd(b"0123456789abcdef"));
    assert!(has_invalid_header_bytes_simd(b"0123456789abcde\x1f"));
    assert!(!has_invalid_header_bytes_simd(
        b"0123456789abcdef0123456789abcdef"
    ));
    assert!(has_invalid_header_bytes_simd(
        b"0123456789abcde\x000123456789abcdef"
    ));
    assert!(has_invalid_header_bytes_simd(
        b"0123456789abcdef0123456789abcde\x7f"
    ));

    assert!(!is_valid_host_or_origin_bytes_simd(b""));
    assert!(is_valid_host_or_origin_bytes_simd(b"api.example.com"));
    assert!(!is_valid_host_or_origin_bytes_simd(b"api example"));
    assert!(is_valid_host_or_origin_bytes_simd(
        b"https://api.example.com:8443"
    ));
    assert!(is_valid_host_or_origin_bytes_simd(
        b"https://sub.domain.example.com:443/path_0-9"
    ));
    assert!(!is_valid_host_or_origin_bytes_simd(
        b"https://bad{host}.example.com:443/path"
    ));
    assert!(!is_valid_host_or_origin_bytes_simd(
        b"https://sub.domain.example.com:443/bad space"
    ));
    assert!(!is_valid_host_or_origin_bytes_simd(
        b"https://sub.domain.example.com:443/bad\x80byte"
    ));
    for byte_val in 0..=255u8 {
        let mut buf32: [u8; 32] = [b'a'; 32];
        buf32[3] = byte_val;
        assert_eq!(
            is_valid_host_or_origin_bytes_simd(&buf32),
            HOST_BYTE_LUT[byte_val as usize]
        );
        let mut buf16: [u8; 16] = [b'a'; 16];
        buf16[15] = byte_val;
        assert_eq!(
            is_valid_host_or_origin_bytes_simd(&buf16),
            HOST_BYTE_LUT[byte_val as usize]
        );
        let single: [u8; 1] = [byte_val];
        assert_eq!(
            is_valid_host_or_origin_bytes_simd(&single),
            HOST_BYTE_LUT[byte_val as usize]
        );
    }

    assert!(!eq_ascii_icase_lower_simd(b"abc", b"abcd"));
    assert!(eq_ascii_icase_lower_simd(b"AbC", b"abc"));
    assert!(!eq_ascii_icase_lower_simd(b"AbD", b"abc"));
    assert!(eq_ascii_icase_lower_simd(b"sameSite", b"samesite"));
    assert!(eq_ascii_icase_lower_simd(b"samesite", b"samesite"));
    assert!(!eq_ascii_icase_lower_simd(b"sameXite", b"samesite"));
    assert!(!eq_ascii_icase_lower_simd(b"0123456`", b"0123456@"));
    assert!(eq_ascii_icase_lower_simd(b"Cross-Site", b"cross-site"));
    assert!(eq_ascii_icase_lower_simd(b"cross-site", b"cross-site"));
    assert!(!eq_ascii_icase_lower_simd(b"cross-sitX", b"cross-site"));
    assert!(!eq_ascii_icase_lower_simd(b"cross-sit`", b"cross-sit@"));
    assert!(eq_ascii_icase_lower_simd(
        b"HTTPS://API.EXAMPLE.COM:8443/SUB",
        b"https://api.example.com:8443/sub"
    ));
    assert!(!eq_ascii_icase_lower_simd(
        b"HTTPS://XPI.EXAMPLE.COM:8443/SUB",
        b"https://api.example.com:8443/sub"
    ));
    assert!(!eq_ascii_icase_lower_simd(
        b"HTTPS://API.EXAMPLE.COM:8443/SUX",
        b"https://api.example.com:8443/sub"
    ));

    assert_eq!(parse_sec_fetch_site(" none "), SecFetchSite::None);
    assert_eq!(parse_sec_fetch_site("SAME-SITE"), SecFetchSite::SameSite);
    assert_eq!(parse_sec_fetch_site("Cross-Site"), SecFetchSite::CrossSite);
    assert_eq!(
        parse_sec_fetch_site("same-origin"),
        SecFetchSite::SameOrigin
    );
    assert_eq!(parse_sec_fetch_site("invalid"), SecFetchSite::Invalid);
    assert_eq!(parse_sec_fetch_site("abcd"), SecFetchSite::Invalid);
    assert_eq!(parse_sec_fetch_site("123456789"), SecFetchSite::Invalid);
    assert_eq!(parse_sec_fetch_site("1234567890"), SecFetchSite::Invalid);
    assert_eq!(parse_sec_fetch_site("12345678901"), SecFetchSite::Invalid);

    assert_eq!(
        parse_origin_or_referer_authority("https://app.example.com", false),
        Some((true, "app.example.com"))
    );
    assert_eq!(
        parse_origin_or_referer_authority("http://app.example.com:8080", false),
        Some((false, "app.example.com:8080"))
    );
    assert_eq!(
        parse_origin_or_referer_authority("https://app.example.com/a/b", true),
        Some((true, "app.example.com"))
    );
    assert_eq!(
        parse_origin_or_referer_authority("https://app.example.com/a/b", false),
        None
    );
    assert_eq!(parse_origin_or_referer_authority("short", false), None);
    assert_eq!(
        parse_origin_or_referer_authority("ftp://example.com", false),
        None
    );
    assert_eq!(parse_origin_or_referer_authority("https://", false), None);
    assert_eq!(
        parse_origin_or_referer_authority("https://bad host.com", false),
        None
    );
    assert_eq!(
        parse_origin_or_referer_authority("https:///only-path", true),
        None
    );

    assert_eq!(strip_default_port("a.com:443", true), "a.com");
    assert_eq!(strip_default_port("a.com:80", false), "a.com");
    assert_eq!(strip_default_port("a.com:8443", true), "a.com:8443");
    assert_eq!(authority_host_only("[::1]:8080"), "[::1]");
    assert_eq!(authority_host_only("[::1"), "[::1");
    assert_eq!(authority_host_only("a.com:8080"), "a.com");
    assert_eq!(authority_host_only("a.com"), "a.com");

    assert_eq!(registrable_site(""), "");
    assert_eq!(registrable_site("[::1]"), "[::1]");
    assert_eq!(registrable_site("127.0.0.1"), "127.0.0.1");
    assert_eq!(registrable_site("localhost"), "localhost");
    assert_eq!(registrable_site("example.com"), "example.com");
    assert_eq!(registrable_site("a.b.example.com."), "example.com");
    assert_eq!(registrable_site("cdn.app.example.co.uk"), "example.co.uk");
    assert_eq!(registrable_site("example.co.uk"), "example.co.uk");

    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/api", "/api"));
    assert!(path_matches_prefix("/api/v1", "/api"));
    assert!(!path_matches_prefix("/apiv2", "/api"));
    assert!(!path_matches_prefix("/a", "/api"));
    assert_eq!(trim_trailing_slash("/"), "/");
    assert_eq!(trim_trailing_slash("///"), "/");
    assert_eq!(trim_trailing_slash("/api/"), "/api");
    assert_eq!(trim_trailing_slash("/api"), "/api");

    assert_eq!(inspect_vary_tokens("*"), (true, false, false));
    assert_eq!(
        inspect_vary_tokens("Accept-Encoding, Origin, Sec-Fetch-Site"),
        (false, true, true)
    );
    assert_eq!(
        inspect_vary_tokens("Accept-Encoding"),
        (false, false, false)
    );
}

#[test]
fn test_config_presets_validation_errors_and_display() {
    assert_eq!(CorpDirective::SameOrigin.to_string(), CORP_SAME_ORIGIN);
    assert_eq!(CorpDirective::SameSite.to_string(), CORP_SAME_SITE);
    assert_eq!(CorpDirective::CrossOrigin.to_string(), CORP_CROSS_ORIGIN);
    assert_eq!(CorpDirective::SameOrigin.wire_index(), 0);
    assert_eq!(CorpDirective::SameSite.wire_index(), 1);
    assert_eq!(CorpDirective::CrossOrigin.wire_index(), 2);

    for preset in [
        CorpPreset::StrictSameOrigin,
        CorpPreset::SameSiteAssets,
        CorpPreset::PublicCdnCrossOrigin,
        CorpPreset::ApiIsolated,
        CorpPreset::MonitorAudit,
    ] {
        let eng: CorpEngine = CorpEngine::from_preset(preset).expect("preset");
        assert_eq!(eng.metrics().get_total_requests(), 0);
    }

    assert!(
        !CorpError::InvalidPath("x".to_owned())
            .to_string()
            .is_empty()
    );
    assert!(
        !CorpError::InvalidOrigin("x".to_owned())
            .to_string()
            .is_empty()
    );
    assert!(
        !CorpError::InvalidSite("x".to_owned())
            .to_string()
            .is_empty()
    );
    assert!(
        !CorpError::InvalidToken("x".to_owned())
            .to_string()
            .is_empty()
    );
    assert!(!CorpError::InvalidRejectConfig.to_string().is_empty());
    assert!(!CorpError::AlreadyInitialized.to_string().is_empty());

    assert!(CorpEngine::compile(CorpConfig::default().with_excluded_path("no-slash")).is_err());
    assert!(CorpEngine::compile(CorpConfig::default().with_excluded_prefix("/bad\n")).is_err());
    assert!(
        CorpEngine::compile(
            CorpConfig::default()
                .with_path_rule(CorpPathRule::exact("", CorpDirective::SameOrigin))
        )
        .is_err()
    );
    assert!(CorpEngine::compile(CorpConfig::default().with_trusted_origin("ftp://a.com")).is_err());
    assert!(
        CorpEngine::compile(CorpConfig::default().with_trusted_origin("https://a.com/p")).is_err()
    );
    assert!(CorpEngine::compile(CorpConfig::default().with_trusted_origin("https://")).is_err());
    assert!(
        CorpEngine::compile(CorpConfig::default().with_trusted_origin("https://:443")).is_err()
    );
    assert!(CorpEngine::compile(CorpConfig::default().with_trusted_origin("")).is_err());
    assert!(CorpEngine::compile(CorpConfig::default().with_trusted_site("")).is_err());
    assert!(CorpEngine::compile(CorpConfig::default().with_trusted_site("a.com/b")).is_err());
    assert!(CorpEngine::compile(CorpConfig::default().with_trusted_site("a.com:80")).is_err());
    assert!(CorpEngine::compile(CorpConfig::default().with_blocked_fetch_mode("")).is_err());
    assert!(CorpEngine::compile(CorpConfig::default().with_blocked_fetch_dest("bad\n")).is_err());
    assert!(
        CorpEngine::compile(CorpConfig::default().with_rejection_bodies(
            "a".repeat(MAX_BODY_LEN + 1),
            "ok",
            DEFAULT_REJECT_CONTENT_TYPE
        ))
        .is_err()
    );
    assert!(
        CorpEngine::compile(CorpConfig::default().with_rejection_bodies(
            "ok",
            "b".repeat(MAX_BODY_LEN + 1),
            DEFAULT_REJECT_CONTENT_TYPE
        ))
        .is_err()
    );
    assert!(
        CorpEngine::compile(CorpConfig::default().with_rejection_bodies("ok", "ok", "")).is_err()
    );
    assert!(
        CorpEngine::compile(CorpConfig::default().with_rejection_bodies(
            "ok",
            "ok",
            "text/plain\r\n"
        ))
        .is_err()
    );

    assert_eq!(normalize_path("/").unwrap().as_ref(), "/");
    assert_eq!(normalize_path("///").unwrap().as_ref(), "/");
    assert_eq!(normalize_path("/api/").unwrap().as_ref(), "/api");
    assert_eq!(
        normalize_trusted_origin("HTTP://Partner.Example.COM:80/")
            .unwrap()
            .as_ref(),
        "http://partner.example.com"
    );
    assert_eq!(
        normalize_trusted_origin("https://partner.example.com:443")
            .unwrap()
            .as_ref(),
        "https://partner.example.com"
    );
}

#[test]
fn test_corp_policy_matrix_allowlists_path_rules_and_vary_merging() {
    let cfg: CorpConfig = CorpConfig::strict_same_origin()
        .with_path_rule(CorpPathRule::exact("/", CorpDirective::CrossOrigin))
        .with_path_rule(CorpPathRule::exact("/exact-site", CorpDirective::SameSite))
        .with_path_rule(CorpPathRule::prefix("/cdn", CorpDirective::CrossOrigin))
        .with_path_rule(CorpPathRule::prefix(
            "/cdn/secure",
            CorpDirective::SameOrigin,
        ))
        .with_excluded_path("/healthz")
        .with_excluded_prefix("/metrics")
        .with_trusted_origin("https://partner.example.com")
        .with_trusted_site(".trusted.org");
    let eng: CorpEngine = CorpEngine::compile(cfg).expect("compile");

    let mut ctx_root: Context = make_ctx(
        Method::Get,
        "/",
        HttpVersion::Http1_1,
        &[("sec-fetch-site", "cross-site")],
    );
    assert_eq!(
        eng.evaluate_request_sync(&mut ctx_root),
        Some(Status::Continue)
    );
    assert_eq!(
        CorpPlugin::summary(&ctx_root).unwrap().get_directive(),
        CorpDirective::CrossOrigin
    );
    assert!(
        CorpPlugin::summary(&ctx_root)
            .unwrap()
            .get_matched_override()
    );
    eng.apply_response(&mut ctx_root);
    assert_eq!(
        ctx_root
            .get_response()
            .try_get_header_front(CROSS_ORIGIN_RESOURCE_POLICY)
            .as_deref(),
        Some(CORP_CROSS_ORIGIN)
    );
    assert_eq!(
        ctx_root
            .get_response()
            .try_get_header_front(VARY)
            .as_deref(),
        Some(DEFAULT_VARY_VALUE)
    );

    let mut ctx_excl: Context = make_ctx(Method::Get, "/healthz", HttpVersion::Http1_1, &[]);
    assert_eq!(
        eng.evaluate_request_sync(&mut ctx_excl),
        Some(Status::Continue)
    );
    assert_eq!(
        CorpPlugin::summary(&ctx_excl).unwrap().get_decision(),
        CorpDecision::Bypassed
    );
    eng.apply_response(&mut ctx_excl);
    assert!(
        ctx_excl
            .get_response()
            .try_get_header_front(CROSS_ORIGIN_RESOURCE_POLICY)
            .is_none()
    );

    let mut ctx_excl_pfx: Context =
        make_ctx(Method::Get, "/metrics/prom", HttpVersion::Http1_1, &[]);
    assert_eq!(
        eng.evaluate_request_sync(&mut ctx_excl_pfx),
        Some(Status::Continue)
    );

    let mut ctx_no_sum_excl: Context = make_ctx(Method::Get, "/healthz", HttpVersion::Http1_1, &[]);
    eng.apply_response(&mut ctx_no_sum_excl);
    assert!(
        ctx_no_sum_excl
            .get_response()
            .try_get_header_front(CROSS_ORIGIN_RESOURCE_POLICY)
            .is_none()
    );
    let mut ctx_no_sum_ok: Context = make_ctx(Method::Get, "/cdn/a.js", HttpVersion::Http1_1, &[]);
    eng.apply_response(&mut ctx_no_sum_ok);
    assert_eq!(
        ctx_no_sum_ok
            .get_response()
            .try_get_header_front(CROSS_ORIGIN_RESOURCE_POLICY)
            .as_deref(),
        Some(CORP_CROSS_ORIGIN)
    );

    let mut ctx_nested: Context = make_ctx(
        Method::Get,
        "/cdn/secure/secret.js",
        HttpVersion::Http1_1,
        &[("sec-fetch-site", "same-site")],
    );
    assert_eq!(eng.evaluate_request_sync(&mut ctx_nested), None);
    assert_eq!(
        CorpPlugin::summary(&ctx_nested).unwrap().get_reason(),
        CorpViolationReason::SameSiteBlocked
    );

    let mut ctx_exact_site: Context = make_ctx(
        Method::Get,
        "/exact-site",
        HttpVersion::Http1_1,
        &[("sec-fetch-site", "same-site")],
    );
    assert_eq!(
        eng.evaluate_request_sync(&mut ctx_exact_site),
        Some(Status::Continue)
    );

    let mut ctx_trusted_orig: Context = make_ctx(
        Method::Get,
        "/private",
        HttpVersion::Http1_1,
        &[
            ("sec-fetch-site", "cross-site"),
            ("origin", "https://PARTNER.example.com:443"),
        ],
    );
    assert_eq!(
        eng.evaluate_request_sync(&mut ctx_trusted_orig),
        Some(Status::Continue)
    );
    assert_eq!(
        CorpPlugin::summary(&ctx_trusted_orig)
            .unwrap()
            .get_decision(),
        CorpDecision::AllowedTrusted
    );

    let mut ctx_trusted_site_exact: Context = make_ctx(
        Method::Get,
        "/private",
        HttpVersion::Http1_1,
        &[
            ("sec-fetch-site", "cross-site"),
            ("origin", "https://trusted.org"),
        ],
    );
    assert_eq!(
        eng.evaluate_request_sync(&mut ctx_trusted_site_exact),
        Some(Status::Continue)
    );

    let mut ctx_trusted_site_sub: Context = make_ctx(
        Method::Get,
        "/private",
        HttpVersion::Http1_1,
        &[
            ("sec-fetch-site", "cross-site"),
            ("referer", "https://sub.trusted.org/page"),
        ],
    );
    assert_eq!(
        eng.evaluate_request_sync(&mut ctx_trusted_site_sub),
        Some(Status::Continue)
    );

    let mut ctx_null: Context = make_ctx(
        Method::Get,
        "/private",
        HttpVersion::Http1_1,
        &[("origin", "null"), ("host", "app.example.com")],
    );
    assert_eq!(eng.evaluate_request_sync(&mut ctx_null), None);
    assert_eq!(
        CorpPlugin::summary(&ctx_null).unwrap().get_reason(),
        CorpViolationReason::NullOriginBlocked
    );

    let mut ctx_ref_same: Context = make_ctx(
        Method::Get,
        "/private",
        HttpVersion::Http1_1,
        &[
            ("referer", "https://app.example.com:443/index"),
            ("host", "app.example.com"),
        ],
    );
    assert_eq!(
        eng.evaluate_request_sync(&mut ctx_ref_same),
        Some(Status::Continue)
    );

    let mut ctx_ref_site: Context = make_ctx(
        Method::Get,
        "/exact-site",
        HttpVersion::Http1_1,
        &[
            ("referer", "https://sub.example.com/index"),
            ("host", "app.example.com"),
        ],
    );
    assert_eq!(
        eng.evaluate_request_sync(&mut ctx_ref_site),
        Some(Status::Continue)
    );

    let mut ctx_ref_cross: Context = make_ctx(
        Method::Get,
        "/private",
        HttpVersion::Http1_1,
        &[
            ("referer", "https://evil.test/index"),
            ("host", "app.example.com"),
        ],
    );
    assert_eq!(eng.evaluate_request_sync(&mut ctx_ref_cross), None);
    assert_eq!(
        CorpPlugin::summary(&ctx_ref_cross).unwrap().get_reason(),
        CorpViolationReason::CrossSiteBlocked
    );

    let mut ctx_no_headers: Context = make_ctx(Method::Get, "/private", HttpVersion::Http1_1, &[]);
    assert_eq!(
        eng.evaluate_request_sync(&mut ctx_no_headers),
        Some(Status::Continue)
    );

    let mut ctx_none_site: Context = make_ctx(
        Method::Get,
        "/private",
        HttpVersion::Http1_1,
        &[("sec-fetch-site", "none")],
    );
    assert_eq!(
        eng.evaluate_request_sync(&mut ctx_none_site),
        Some(Status::Continue)
    );
    let mut ctx_same_orig: Context = make_ctx(
        Method::Get,
        "/private",
        HttpVersion::Http1_1,
        &[("sec-fetch-site", "same-origin")],
    );
    assert_eq!(
        eng.evaluate_request_sync(&mut ctx_same_orig),
        Some(Status::Continue)
    );

    let mut ctx_bad_site: Context = make_ctx(
        Method::Get,
        "/private",
        HttpVersion::Http1_1,
        &[("sec-fetch-site", "bogus")],
    );
    assert_eq!(eng.evaluate_request_sync(&mut ctx_bad_site), None);
    assert_eq!(
        CorpPlugin::summary(&ctx_bad_site).unwrap().get_reason(),
        CorpViolationReason::MalformedHeader
    );
    let mut ctx_bad_host: Context = make_ctx(
        Method::Get,
        "/private",
        HttpVersion::Http1_1,
        &[("host", "bad host")],
    );
    assert_eq!(eng.evaluate_request_sync(&mut ctx_bad_host), None);
    let mut ctx_bad_origin: Context = make_ctx(
        Method::Get,
        "/private",
        HttpVersion::Http1_1,
        &[("origin", "not-a-url")],
    );
    assert_eq!(eng.evaluate_request_sync(&mut ctx_bad_origin), None);
    let mut ctx_bad_referer: Context = make_ctx(
        Method::Get,
        "/private",
        HttpVersion::Http1_1,
        &[("referer", "not-a-url")],
    );
    assert_eq!(eng.evaluate_request_sync(&mut ctx_bad_referer), None);

    assert!(eng.metrics().get_total_requests() > 0);
    eng.reset_metrics();
    assert_eq!(eng.metrics().get_total_requests(), 0);
}

#[test]
fn test_large_maps_modes_dests_disabled_monitor_and_slot_reuse() {
    let dis: CorpEngine =
        CorpEngine::compile(CorpConfig::default().with_enabled(false)).expect("dis");
    let mut dctx: Context = make_ctx(Method::Get, "/a", HttpVersion::Http1_1, &[]);
    assert_eq!(dis.evaluate_request_sync(&mut dctx), Some(Status::Continue));
    dis.apply_response(&mut dctx);
    assert!(
        dctx.get_response()
            .try_get_header_front(CROSS_ORIGIN_RESOURCE_POLICY)
            .is_none()
    );

    let mon: CorpEngine = CorpEngine::from_preset(CorpPreset::MonitorAudit).expect("mon");
    let mut mctx: Context = make_ctx(
        Method::Get,
        "/secret",
        HttpVersion::Http1_1,
        &[("sec-fetch-site", "cross-site")],
    );
    assert_eq!(mon.evaluate_request_sync(&mut mctx), Some(Status::Continue));
    assert_eq!(
        CorpPlugin::summary(&mctx).unwrap().get_decision(),
        CorpDecision::MonitorBlocked
    );
    assert_eq!(mon.metrics().get_monitor_violations(), 1);

    let no_cors_eng: CorpEngine = CorpEngine::compile(
        CorpConfig::strict_same_origin()
            .with_enforce_no_cors_only(true)
            .with_reject_malformed_headers(false)
            .with_manage_vary(false)
            .with_skip_if_present(false),
    )
    .expect("no_cors");
    let mut nc_cors: Context = make_ctx(
        Method::Get,
        "/a",
        HttpVersion::Http1_1,
        &[("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "cors")],
    );
    assert_eq!(
        no_cors_eng.evaluate_request_sync(&mut nc_cors),
        Some(Status::Continue)
    );
    no_cors_eng.apply_response(&mut nc_cors);
    assert!(nc_cors.get_response().try_get_header_front(VARY).is_none());
    let mut nc_bad: Context = make_ctx(
        Method::Get,
        "/a",
        HttpVersion::Http1_1,
        &[
            ("sec-fetch-site", "bogus"),
            ("sec-fetch-mode", "no-cors"),
            ("origin", "bad-origin"),
            ("host", "bad host"),
        ],
    );
    assert_eq!(no_cors_eng.evaluate_request_sync(&mut nc_bad), None);
    let mut nc_bad_ref: Context = make_ctx(
        Method::Get,
        "/a",
        HttpVersion::Http1_1,
        &[
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "no-cors"),
            ("referer", "bad-ref"),
        ],
    );
    assert_eq!(no_cors_eng.evaluate_request_sync(&mut nc_bad_ref), None);

    let api_eng: CorpEngine = CorpEngine::from_preset(CorpPreset::ApiIsolated).expect("api");
    let mut mode_blk: Context = make_ctx(
        Method::Get,
        "/api/v1",
        HttpVersion::Http1_1,
        &[
            ("sec-fetch-site", "same-site"),
            ("sec-fetch-mode", "no-cors"),
        ],
    );
    assert_eq!(api_eng.evaluate_request_sync(&mut mode_blk), None);
    assert_eq!(
        CorpPlugin::summary(&mode_blk).unwrap().get_reason(),
        CorpViolationReason::FetchConstraintBlocked
    );
    let mut dest_blk: Context = make_ctx(
        Method::Get,
        "/api/v1",
        HttpVersion::Http1_1,
        &[
            ("sec-fetch-site", "same-site"),
            ("sec-fetch-mode", "cors"),
            ("sec-fetch-dest", "script"),
        ],
    );
    assert_eq!(api_eng.evaluate_request_sync(&mut dest_blk), None);
    assert_eq!(
        CorpPlugin::summary(&dest_blk).unwrap().get_reason(),
        CorpViolationReason::FetchConstraintBlocked
    );

    let mut big_cfg: CorpConfig = CorpConfig::strict_same_origin()
        .with_path_rule(CorpPathRule::prefix("/", CorpDirective::SameSite))
        .with_excluded_path("/")
        .with_excluded_prefix("/skip-pfx")
        .with_trusted_site("bigsite.example");
    let long_origin: String = format!("https://{}.example.com", "a".repeat(250));
    let long_origin_240: String = format!("https://{}.example.com", "a".repeat(230));
    big_cfg = big_cfg.with_trusted_origin(long_origin_240.clone());
    assert!(CorpEngine::compile(CorpConfig::default().with_trusted_origin(long_origin)).is_err());
    for i in 0..10usize {
        big_cfg = big_cfg
            .with_path_rule(CorpPathRule::exact(
                format!("/ex-{i}"),
                CorpDirective::CrossOrigin,
            ))
            .with_excluded_path(format!("/skip-{i}"))
            .with_trusted_origin(format!("https://p{i}.partner.example"));
    }
    let big_eng: CorpEngine = CorpEngine::compile(big_cfg).expect("big");
    let mut big_ctx: Context = make_ctx(
        Method::Get,
        "/ex-5",
        HttpVersion::Http1_1,
        &[
            ("sec-fetch-site", "cross-site"),
            ("origin", "https://p5.partner.example"),
            ("referer", "https://p5.partner.example/x"),
            ("host", "api.example.com"),
            ("sec-fetch-mode", "cors"),
            ("sec-fetch-dest", "empty"),
        ],
    );
    for i in 0..20usize {
        let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
        vals.push_back("1".to_owned());
        let _: Option<VecDeque<String>> = big_ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-pad-{i}"), vals);
        let _: &mut Context = big_ctx.set_attribute(format!("pad-{i}"), i);
    }
    assert_eq!(
        big_eng.evaluate_request_sync(&mut big_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CorpPlugin::summary(&big_ctx).unwrap().get_directive(),
        CorpDirective::CrossOrigin
    );

    let mut big_excl: Context = make_ctx(Method::Get, "/skip-3", HttpVersion::Http1_1, &[]);
    assert_eq!(
        big_eng.evaluate_request_sync(&mut big_excl),
        Some(Status::Continue)
    );
    assert_eq!(
        CorpPlugin::summary(&big_excl).unwrap().get_decision(),
        CorpDecision::Bypassed
    );

    let mut big_miss: Context = make_ctx(
        Method::Get,
        "/other-route",
        HttpVersion::Http1_1,
        &[
            ("sec-fetch-site", "cross-site"),
            ("origin", "https://p4.partner.example"),
        ],
    );
    assert_eq!(
        big_eng.evaluate_request_sync(&mut big_miss),
        Some(Status::Continue)
    );
    assert_eq!(
        CorpPlugin::summary(&big_miss).unwrap().get_decision(),
        CorpDecision::AllowedTrusted
    );
    let mut big_long_orig: Context = make_ctx(
        Method::Get,
        "/other-route",
        HttpVersion::Http1_1,
        &[
            ("sec-fetch-site", "cross-site"),
            ("origin", &long_origin_240),
        ],
    );
    assert_eq!(
        big_eng.evaluate_request_sync(&mut big_long_orig),
        Some(Status::Continue)
    );
    let mut big_untrusted: Context = make_ctx(
        Method::Get,
        "/other-route",
        HttpVersion::Http1_1,
        &[
            ("sec-fetch-site", "cross-site"),
            ("origin", "https://untrusted.example"),
        ],
    );
    assert_eq!(big_eng.evaluate_request_sync(&mut big_untrusted), None);

    let mut big_root_excl_cfg: CorpConfig =
        CorpConfig::strict_same_origin().with_excluded_prefix("/");
    let big_root_excl: CorpEngine = CorpEngine::compile(big_root_excl_cfg.clone()).expect("root");
    let mut r_ctx: Context = make_ctx(Method::Get, "/z", HttpVersion::Http1_1, &[]);
    assert_eq!(
        big_root_excl.evaluate_request_sync(&mut r_ctx),
        Some(Status::Continue)
    );
    big_root_excl_cfg =
        CorpConfig::strict_same_origin().with_trusted_origin("https://long-small-only.example.com");
    let long_small_eng: CorpEngine =
        CorpEngine::compile(big_root_excl_cfg.with_trusted_origin(long_origin_240.clone()))
            .expect("ls");
    let mut ls_ctx: Context = make_ctx(
        Method::Get,
        "/x",
        HttpVersion::Http1_1,
        &[
            ("sec-fetch-site", "cross-site"),
            ("origin", &long_origin_240),
        ],
    );
    assert_eq!(
        long_small_eng.evaluate_request_sync(&mut ls_ctx),
        Some(Status::Continue)
    );
    let mut ls_miss: Context = make_ctx(
        Method::Get,
        "/x",
        HttpVersion::Http1_1,
        &[
            ("sec-fetch-site", "cross-site"),
            (
                "origin",
                &format!("https://{}.example.com", "b".repeat(230)),
            ),
        ],
    );
    assert_eq!(long_small_eng.evaluate_request_sync(&mut ls_miss), None);

    let mut slot_ctx: Context = Context::default();
    assert!(find_corp_summary_ref(&slot_ctx).is_none());
    assert_eq!(take_pending_wire(&mut slot_ctx), PendingWireKind::None);
    slot_ctx.set_attribute("other", 1u8);
    assert!(find_corp_summary_ref(&slot_ctx).is_none());
    assert_eq!(take_pending_wire(&mut slot_ctx), PendingWireKind::None);
    upsert_corp_summary(&mut slot_ctx, CorpSummary::default());
    upsert_corp_summary(&mut slot_ctx, CorpSummary::default());
    let held_s: ArcAnySendSync = Arc::clone(
        slot_ctx
            .get_attributes()
            .get(ATTR_CORP_SUMMARY_MAP_KEY)
            .unwrap(),
    );
    upsert_corp_summary(&mut slot_ctx, CorpSummary::default());
    drop(held_s);
    stash_pending_wire(&mut slot_ctx, PendingWireKind::Structured);
    stash_pending_wire(&mut slot_ctx, PendingWireKind::Structured);
    let held_p: ArcAnySendSync = Arc::clone(
        slot_ctx
            .get_attributes()
            .get(ATTR_CORP_PENDING_MAP_KEY)
            .unwrap(),
    );
    stash_pending_wire(&mut slot_ctx, PendingWireKind::Structured);
    drop(held_p);
    assert_eq!(
        take_pending_wire(&mut slot_ctx),
        PendingWireKind::Structured
    );
    assert_eq!(take_pending_wire(&mut slot_ctx), PendingWireKind::None);
    for i in 0..24usize {
        slot_ctx.set_attribute(format!("k-{i}"), i);
    }
    upsert_corp_summary(&mut slot_ctx, CorpSummary::default());
    stash_pending_wire(&mut slot_ctx, PendingWireKind::Structured);
    assert!(find_corp_summary_ref(&slot_ctx).is_some());
    assert_eq!(
        take_pending_wire(&mut slot_ctx),
        PendingWireKind::Structured
    );

    let mut resp: Response = Response::default();
    resp.set_header("x-other", "1");
    assert_eq!(
        stamp_corp_and_vary_headers(&mut resp, CorpDirective::SameOrigin, true, true),
        (true, true)
    );
    assert_eq!(
        stamp_corp_and_vary_headers(&mut resp, CorpDirective::SameOrigin, true, true),
        (false, false)
    );
    assert_eq!(
        stamp_corp_and_vary_headers(&mut resp, CorpDirective::SameSite, false, true),
        (true, false)
    );
    assert_eq!(
        stamp_corp_and_vary_headers(&mut resp, CorpDirective::SameSite, false, true),
        (true, false)
    );
    resp.get_mut_headers()
        .get_mut(CROSS_ORIGIN_RESOURCE_POLICY)
        .unwrap()
        .clear();
    resp.get_mut_headers().get_mut(VARY).unwrap().clear();
    assert_eq!(
        stamp_corp_and_vary_headers(&mut resp, CorpDirective::SameOrigin, true, true),
        (true, true)
    );
    resp.set_header(VARY, "   ");
    assert_eq!(
        stamp_corp_and_vary_headers(&mut resp, CorpDirective::SameOrigin, true, true),
        (false, true)
    );
    resp.set_header(VARY, "Accept-Encoding");
    assert_eq!(
        stamp_corp_and_vary_headers(&mut resp, CorpDirective::SameOrigin, true, true),
        (false, true)
    );
    resp.set_header(VARY, "Origin");
    assert_eq!(
        stamp_corp_and_vary_headers(&mut resp, CorpDirective::SameOrigin, true, true),
        (false, true)
    );
    resp.set_header(VARY, "*");
    assert_eq!(
        stamp_corp_and_vary_headers(&mut resp, CorpDirective::SameOrigin, true, true),
        (false, false)
    );
    for i in 0..24usize {
        resp.set_header(format!("x-h-{i}"), "v");
    }
    assert_eq!(
        stamp_corp_and_vary_headers(&mut resp, CorpDirective::CrossOrigin, false, true),
        (true, false)
    );
    assert_eq!(
        stamp_corp_and_vary_headers(&mut resp, CorpDirective::CrossOrigin, true, true),
        (false, false)
    );
    resp.get_mut_headers()
        .get_mut(CROSS_ORIGIN_RESOURCE_POLICY)
        .unwrap()
        .clear();
    assert_eq!(
        stamp_corp_and_vary_headers(&mut resp, CorpDirective::SameOrigin, true, true),
        (true, false)
    );
}

#[test]
fn test_global_plugin_hooks_frozen_h11_and_structured_h2_wires() {
    let rt: Runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let (mut stream, _peer): (Stream, TcpStream) = make_connected_stream().await;
        let mut ctx: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1, &[]);
        assert!(CorpPlugin::get().is_none());
        assert!(CorpPlugin::metrics().is_none());
        let req_pre: CrossOriginResourcePolicyRequestHook =
            CrossOriginResourcePolicyRequestHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            CrossOriginResourcePolicyRequestHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            req_pre.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        let resp_pre: CrossOriginResourcePolicyResponseHook =
            CrossOriginResourcePolicyResponseHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            CrossOriginResourcePolicyResponseHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            resp_pre.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );

        let engine: &'static CorpEngine =
            CorpPlugin::init(CorpConfig::strict_same_origin()).expect("init");
        assert!(CorpPlugin::get().is_some());
        assert!(CorpPlugin::metrics().is_some());
        assert_eq!(
            CorpPlugin::init(CorpConfig::strict_same_origin()).err(),
            Some(CorpError::AlreadyInitialized)
        );

        let req_post: CrossOriginResourcePolicyRequestHook =
            CrossOriginResourcePolicyRequestHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            CrossOriginResourcePolicyRequestHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            req_post.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        let resp_post: CrossOriginResourcePolicyResponseHook =
            CrossOriginResourcePolicyResponseHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            CrossOriginResourcePolicyResponseHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            resp_post.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );

        for (method, ver, hdrs, expected_prefix) in [
            (
                Method::Get,
                HttpVersion::Http1_1,
                [("sec-fetch-site", "cross-site")].as_slice(),
                "HTTP/1.1 403 Forbidden",
            ),
            (
                Method::Head,
                HttpVersion::Http1_1,
                [("sec-fetch-site", "cross-site")].as_slice(),
                "HTTP/1.1 403 Forbidden",
            ),
            (
                Method::Get,
                HttpVersion::Http1_1,
                [("sec-fetch-site", "malformed-token")].as_slice(),
                "HTTP/1.1 400 Bad Request",
            ),
            (
                Method::Head,
                HttpVersion::Http1_1,
                [("sec-fetch-site", "malformed-token")].as_slice(),
                "HTTP/1.1 400 Bad Request",
            ),
            (
                Method::Get,
                HttpVersion::Http2,
                [("sec-fetch-site", "cross-site")].as_slice(),
                "403",
            ),
            (
                Method::Head,
                HttpVersion::Http2,
                [("sec-fetch-site", "malformed-token")].as_slice(),
                "400",
            ),
        ] {
            let (mut s, mut client): (Stream, TcpStream) = make_connected_stream().await;
            let mut c: Context = make_ctx(method, "/secret", ver, hdrs);
            assert_eq!(
                CrossOriginResourcePolicyRequestHook::try_handle_sync(&mut s, &mut c),
                None
            );
            let h: CrossOriginResourcePolicyRequestHook =
                CrossOriginResourcePolicyRequestHook::new(&mut s, &mut c).await;
            assert_eq!(h.handle(&mut s, &mut c).await, Status::Reject);
            drop(s);
            let mut buf: Vec<u8> = Vec::new();
            let _: usize = client.read_to_end(&mut buf).await.unwrap_or(0);
            let text: String = String::from_utf8_lossy(&buf).into_owned();
            assert!(text.contains(expected_prefix));
        }

        let (mut s2, mut client2): (Stream, TcpStream) = make_connected_stream().await;
        let mut direct_rej: Context = make_ctx(
            Method::Get,
            "/secret",
            HttpVersion::Http1_1,
            &[("sec-fetch-site", "cross-site")],
        );
        assert_eq!(
            engine.handle_request_async(&mut s2, &mut direct_rej).await,
            Status::Reject
        );
        let _: bool = client2.shutdown().await.is_ok();
        drop(s2);

        let (mut s3, mut client3): (Stream, TcpStream) = make_connected_stream().await;
        let mut pre_hdr_rej: Context = make_ctx(
            Method::Get,
            "/secret",
            HttpVersion::Http1_1,
            &[("sec-fetch-site", "cross-site")],
        );
        pre_hdr_rej.get_mut_response().set_header("x-pre", "1");
        assert_eq!(
            CrossOriginResourcePolicyRequestHook::try_handle_sync(&mut s3, &mut pre_hdr_rej),
            None
        );
        let h3: CrossOriginResourcePolicyRequestHook =
            CrossOriginResourcePolicyRequestHook::new(&mut s3, &mut pre_hdr_rej).await;
        assert_eq!(h3.handle(&mut s3, &mut pre_hdr_rej).await, Status::Reject);
        drop(s3);
        let mut b3: Vec<u8> = Vec::new();
        let _: usize = client3.read_to_end(&mut b3).await.unwrap_or(0);
        assert!(String::from_utf8_lossy(&b3).contains("403"));

        let (mut s4, mut client4): (Stream, TcpStream) = make_connected_stream().await;
        let mut h2_mal_get: Context = make_ctx(
            Method::Get,
            "/secret",
            HttpVersion::Http2,
            &[("sec-fetch-site", "malformed-token")],
        );
        assert_eq!(
            CrossOriginResourcePolicyRequestHook::try_handle_sync(&mut s4, &mut h2_mal_get),
            None
        );
        let h4: CrossOriginResourcePolicyRequestHook =
            CrossOriginResourcePolicyRequestHook::new(&mut s4, &mut h2_mal_get).await;
        assert_eq!(h4.handle(&mut s4, &mut h2_mal_get).await, Status::Reject);
        drop(s4);
        let mut b4: Vec<u8> = Vec::new();
        let _: usize = client4.read_to_end(&mut b4).await.unwrap_or(0);
        assert!(String::from_utf8_lossy(&b4).contains("400"));

        assert!(normalize_trusted_origin(&format!("https://{}.com", "a".repeat(300))).is_err());
        assert!(normalize_trusted_origin("https://:443").is_err());
        assert!(normalize_trusted_site(&format!("{}.com", "a".repeat(300))).is_err());
        assert!(normalize_trusted_site("bad!site.com").is_err());
        assert!(normalize_fetch_token(&"a".repeat(65)).is_err());
        assert!(normalize_fetch_token("bad!tok").is_err());

        let mut hdr_small: RequestHeaders = RequestHeaders::default();
        for (k, v) in [
            ("x-ab", "1"),
            ("accept", "*/*"),
            ("x-abcde", "2"),
            ("sec-fetch-user", "?1"),
        ] {
            hdr_small.insert(k.to_owned(), VecDeque::from([v.to_owned()]));
        }
        let scanned_none: ScannedCorpHeaders<'_> = scan_corp_headers(&hdr_small);
        assert!(scanned_none.host.is_none());
        assert!(scanned_none.origin.is_none());
        assert!(scanned_none.referer.is_none());
        assert!(scanned_none.sec_fetch_site.is_none());

        assert_eq!(
            inspect_vary_tokens("accept, sec-fetch-user"),
            (false, false, false)
        );

        let mut bad_slot_ctx: Context = Context::default();
        bad_slot_ctx
            .get_mut_attributes()
            .insert(ATTR_CORP_SUMMARY_MAP_KEY.to_owned(), Arc::new(42u32));
        upsert_corp_summary(&mut bad_slot_ctx, CorpSummary::default());
        bad_slot_ctx
            .get_mut_attributes()
            .insert(ATTR_CORP_PENDING_MAP_KEY.to_owned(), Arc::new(42u32));
        assert_eq!(take_pending_wire(&mut bad_slot_ctx), PendingWireKind::None);
        stash_pending_wire(&mut bad_slot_ctx, PendingWireKind::Structured);
        let held_pending: ArcAnySendSync = Arc::clone(
            bad_slot_ctx
                .get_attributes()
                .get(ATTR_CORP_PENDING_MAP_KEY)
                .unwrap(),
        );
        assert_eq!(take_pending_wire(&mut bad_slot_ctx), PendingWireKind::None);
        drop(held_pending);

        let mut resp_order: Response = Response::default();
        resp_order.set_header(VARY, "Accept");
        resp_order.set_header(CROSS_ORIGIN_RESOURCE_POLICY, "same-origin");
        assert_eq!(
            stamp_corp_and_vary_headers(&mut resp_order, CorpDirective::SameOrigin, false, true),
            (true, true)
        );
        let mut resp_nomv: Response = Response::default();
        resp_nomv.set_header(CROSS_ORIGIN_RESOURCE_POLICY, "same-origin");
        assert_eq!(
            stamp_corp_and_vary_headers(&mut resp_nomv, CorpDirective::SameOrigin, false, false),
            (true, false)
        );
        let mut resp_big_empty: Response = Response::default();
        for i in 0..24usize {
            resp_big_empty.set_header(format!("x-pad-{i}"), "1");
        }
        assert_eq!(
            stamp_corp_and_vary_headers(
                &mut resp_big_empty,
                CorpDirective::SameOrigin,
                false,
                false
            ),
            (true, false)
        );
        assert_eq!(
            stamp_corp_and_vary_headers(
                &mut resp_big_empty,
                CorpDirective::SameOrigin,
                false,
                true
            ),
            (true, true)
        );
        assert_eq!(
            stamp_corp_and_vary_headers(&mut resp_big_empty, CorpDirective::SameSite, false, true),
            (true, false)
        );
        let mut resp_big_empty_val: Response = Response::default();
        for i in 0..24usize {
            resp_big_empty_val.set_header(format!("x-pad-{i}"), "1");
        }
        resp_big_empty_val.set_header(CROSS_ORIGIN_RESOURCE_POLICY, "same-origin");
        resp_big_empty_val
            .get_mut_headers()
            .get_mut(CROSS_ORIGIN_RESOURCE_POLICY)
            .unwrap()
            .clear();
        assert_eq!(
            stamp_corp_and_vary_headers(
                &mut resp_big_empty_val,
                CorpDirective::SameOrigin,
                false,
                true
            ),
            (true, true)
        );

        let long_path: String = format!("/{}", "p".repeat(70));
        let long_excl_path: String = format!("/{}", "e".repeat(70));
        let mut edge_cfg: CorpConfig = CorpConfig::strict_same_origin()
            .with_excluded_path(long_excl_path.clone())
            .with_excluded_path("/ex-a")
            .with_path_rule(CorpPathRule::exact("/", CorpDirective::CrossOrigin))
            .with_path_rule(CorpPathRule::exact(
                long_path.clone(),
                CorpDirective::SameSite,
            ))
            .with_path_rule(CorpPathRule::prefix("/pfx", CorpDirective::SameSite))
            .with_trusted_site("example.com")
            .with_blocked_fetch_mode("no-cors")
            .with_blocked_fetch_dest("script");
        let edge_eng: CorpEngine = CorpEngine::compile(edge_cfg.clone()).unwrap();
        assert!(edge_eng.inner.is_excluded(&long_excl_path));
        assert!(!edge_eng.inner.is_excluded("/ex-b"));
        assert!(!edge_eng.inner.is_excluded("/zz"));
        assert_eq!(
            edge_eng.inner.resolve_directive("/"),
            (CorpDirective::CrossOrigin, true)
        );
        assert_eq!(
            edge_eng.inner.resolve_directive(&long_path),
            (CorpDirective::SameSite, true)
        );
        assert_eq!(
            edge_eng.inner.resolve_directive("/pfx-miss"),
            (CorpDirective::SameOrigin, false)
        );
        assert!(!edge_eng.inner.is_trusted_origin_or_site(true, "."));
        assert!(
            !edge_eng
                .inner
                .is_trusted_origin_or_site(true, "notexample.com")
        );
        assert!(
            !edge_eng
                .inner
                .is_trusted_origin_or_site(true, "x.other.org")
        );

        let mut mode_ok: Context = make_ctx(
            Method::Get,
            "/other",
            HttpVersion::Http1_1,
            &[
                ("sec-fetch-site", "same-site"),
                ("sec-fetch-mode", "cors"),
                ("sec-fetch-dest", "image"),
            ],
        );
        assert_eq!(edge_eng.evaluate_request_sync(&mut mode_ok), None);
        let mut mode_absent: Context = make_ctx(
            Method::Get,
            "/other",
            HttpVersion::Http1_1,
            &[("sec-fetch-site", "same-site")],
        );
        assert_eq!(edge_eng.evaluate_request_sync(&mut mode_absent), None);

        for i in 0..10usize {
            edge_cfg = edge_cfg
                .with_excluded_path(format!("/ex-many-{i}"))
                .with_path_rule(CorpPathRule::exact(
                    format!("/rule-many-{i}"),
                    CorpDirective::SameSite,
                ));
        }
        let edge_big: CorpEngine = CorpEngine::compile(edge_cfg).unwrap();
        assert!(!edge_big.inner.is_excluded("/ex-many-z"));
        assert_eq!(
            edge_big.inner.resolve_directive("/rule-many-z"),
            (CorpDirective::SameOrigin, false)
        );
        assert!(normalize_trusted_origin("https://bad!host.com").is_err());
        let mut vary_site_only: Response = Response::default();
        vary_site_only.set_header(VARY, "Sec-Fetch-Site");
        assert_eq!(
            stamp_corp_and_vary_headers(
                &mut vary_site_only,
                CorpDirective::SameOrigin,
                false,
                true
            ),
            (true, true)
        );
        let mut same_len_resp: Response = Response::default();
        same_len_resp.set_header("x".repeat(CROSS_ORIGIN_RESOURCE_POLICY.len()), "1");
        same_len_resp.set_header("x-4b", "2");
        assert_eq!(
            stamp_corp_and_vary_headers(&mut same_len_resp, CorpDirective::SameOrigin, false, true),
            (true, true)
        );
        assert_eq!(
            edge_eng.inner.resolve_directive("/other-non-root"),
            (CorpDirective::SameOrigin, false)
        );
        let pfx_root_eng: CorpEngine = CorpEngine::compile(
            CorpConfig::strict_same_origin()
                .with_path_rule(CorpPathRule::prefix("/", CorpDirective::CrossOrigin)),
        )
        .unwrap();
        assert_eq!(
            pfx_root_eng.inner.resolve_directive("/"),
            (CorpDirective::CrossOrigin, true)
        );
        let non_root_pfx_eng: CorpEngine = CorpEngine::compile(
            CorpConfig::strict_same_origin()
                .with_path_rule(CorpPathRule::prefix("/api", CorpDirective::CrossOrigin)),
        )
        .unwrap();
        assert_eq!(
            non_root_pfx_eng.inner.resolve_directive("/"),
            (CorpDirective::SameOrigin, false)
        );
        assert!(
            !edge_eng
                .inner
                .is_trusted_origin_or_site(true, "zxample.com")
        );
        assert!(
            !edge_eng
                .inner
                .is_trusted_origin_or_site(true, "a.zxample.com")
        );
        let orig_260: String = format!("{}.example.com", "a".repeat(250));
        let mut many_orig_cfg: CorpConfig = CorpConfig::strict_same_origin();
        for i in 0..10usize {
            many_orig_cfg = many_orig_cfg.with_trusted_origin(format!("https://o{i}.test.com"));
        }
        let many_orig_eng: CorpEngine = CorpEngine::compile(many_orig_cfg).unwrap();
        assert!(
            !many_orig_eng
                .inner
                .is_trusted_origin_or_site(true, &orig_260)
        );
        assert!(
            !many_orig_eng
                .inner
                .is_trusted_origin_or_site(true, "o5.miss.com")
        );
        assert!(
            !many_orig_eng
                .inner
                .is_trusted_origin_or_site(false, "o5.test.com")
        );
    });
}
