use super::*;

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let connect_task: JoinHandle<TcpStream> =
        spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let client_tcp: TcpStream = connect_task.await.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client_tcp)
}

fn set_req_header(req: &mut Request, key: &str, val: &str) {
    let mut vals: VecDeque<String> = VecDeque::new();
    vals.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), vals);
}

fn set_req_query(req: &mut Request, key: &str, val: &str) {
    let mut vals: VecDeque<String> = VecDeque::new();
    vals.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_querys().insert(key.to_owned(), vals);
}

fn make_get_ctx(path: &str, accept_lang: Option<&str>) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    let _: &mut Request = req
        .set_method(Method::Get)
        .set_version(HttpVersion::Http1_1)
        .set_path(path.to_owned())
        .set_host("example.com".to_owned());
    if let Some(al) = accept_lang {
        set_req_header(req, "accept-language", al);
    }
    ctx
}

#[test]
fn simd_and_swar_scanners_full_coverage() {
    assert_eq!(find_either_byte_simd(b"abc", b',', b';'), None);
    assert_eq!(find_either_byte_simd(b"a,b;c", b',', b';'), Some(1));
    assert_eq!(find_either_byte_simd(b"a;b,c", b',', b';'), Some(1));
    let long_hit_first: Vec<u8> = b"0123456789abcdef,tail".to_vec();
    assert_eq!(find_either_byte_simd(&long_hit_first, b',', b';'), Some(16));
    let long_hit_inside: Vec<u8> = b"0123456789;bcdef0123456789".to_vec();
    assert_eq!(
        find_either_byte_simd(&long_hit_inside, b',', b';'),
        Some(10)
    );
    let long_miss: Vec<u8> = b"0123456789abcdef0123456789abcdef".to_vec();
    assert_eq!(find_either_byte_simd(&long_miss, b',', b';'), None);

    assert!(!contains_ctl_or_crlf_simd(b"/en/docs"));
    assert!(contains_ctl_or_crlf_simd(b"/en\r\n"));
    assert!(contains_ctl_or_crlf_simd(b"/en\x7f"));
    assert!(!contains_ctl_or_crlf_simd(
        b"/en/very-long-safe-path-without-any-control-bytes-123456"
    ));
    assert!(contains_ctl_or_crlf_simd(
        b"/en/very-long-path-with-crlf-in-first-chunk-\r\n-and-more"
    ));
    assert!(contains_ctl_or_crlf_simd(
        b"0123456789abcde\x7f0123456789abcdef"
    ));
    assert!(contains_ctl_or_crlf_simd(
        b"0123456789abcdef0123456789abcdef\n"
    ));

    assert!(!contains_ascii_ci_simd(b"short", b""));
    assert!(!contains_ascii_ci_simd(b"hi", b"googlebot"));
    assert!(contains_ascii_ci_simd(
        b"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        b"googlebot"
    ));
    assert!(!contains_ascii_ci_simd(
        b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Gecko/20100101 Firefox/130.0",
        b"googlebot"
    ));
    assert!(contains_ascii_ci_simd(b"g-go-Goo-GOOGLEBOT", b"googlebot"));
    assert!(!contains_ascii_ci_simd(b"gg", b"go"));
}

#[test]
fn bcp47_quality_and_negotiation_full_coverage() {
    let mut buf: [u8; MAX_BCP47_TAG_LEN] = [0u8; MAX_BCP47_TAG_LEN];
    assert_eq!(normalize_bcp47_tag("", &mut buf), None);
    assert_eq!(normalize_bcp47_tag("e", &mut buf), None);
    assert_eq!(
        normalize_bcp47_tag("a-very-very-long-tag-exceeding-thirty-two-bytes", &mut buf),
        None
    );
    assert_eq!(normalize_bcp47_tag("-en", &mut buf), None);
    assert_eq!(normalize_bcp47_tag("en-", &mut buf), None);
    assert_eq!(normalize_bcp47_tag("en--us", &mut buf), None);
    assert_eq!(normalize_bcp47_tag("12-us", &mut buf), None);
    assert_eq!(normalize_bcp47_tag("12", &mut buf), None);
    assert_eq!(normalize_bcp47_tag("e-us", &mut buf), None);
    assert_eq!(normalize_bcp47_tag("en-123456789", &mut buf), None);
    assert_eq!(normalize_bcp47_tag("en_US", &mut buf), None);
    assert_eq!(normalize_bcp47_tag("en", &mut buf), Some((2, 2, None)));
    assert_eq!(
        normalize_bcp47_tag("  zh-Hans-CN ", &mut buf),
        Some((10, 2, Some(7)))
    );
    assert_eq!(
        normalize_bcp47_tag("zh-Hans", &mut buf),
        Some((7, 2, Some(7)))
    );
    assert_eq!(normalize_bcp47_tag("es-419", &mut buf), Some((6, 2, None)));
    assert_eq!(
        normalize_bcp47_tag("zh-1234-CN", &mut buf),
        Some((10, 2, None))
    );
    assert_eq!(normalize_bcp47_tag("zh-1234", &mut buf), Some((7, 2, None)));
    assert_eq!(
        normalize_bcp47_tag("zh-Hans-US-extra", &mut buf),
        Some((16, 2, Some(7)))
    );
    assert_eq!(
        normalize_bcp47_tag("en-GB-extra", &mut buf),
        Some((11, 2, None))
    );

    assert_eq!(parse_quality_milli(""), None);
    assert_eq!(parse_quality_milli("1.0000"), None);
    assert_eq!(parse_quality_milli("1"), Some(1_000));
    assert_eq!(parse_quality_milli("1.0"), Some(1_000));
    assert_eq!(parse_quality_milli("1.00"), Some(1_000));
    assert_eq!(parse_quality_milli("1.000"), Some(1_000));
    assert_eq!(parse_quality_milli("1."), None);
    assert_eq!(parse_quality_milli("1x"), None);
    assert_eq!(parse_quality_milli("1.5"), None);
    assert_eq!(parse_quality_milli("0"), Some(0));
    assert_eq!(parse_quality_milli("0."), None);
    assert_eq!(parse_quality_milli("0x"), None);
    assert_eq!(parse_quality_milli("0.a"), None);
    assert_eq!(parse_quality_milli("0.8"), Some(800));
    assert_eq!(parse_quality_milli("0.75"), Some(750));
    assert_eq!(parse_quality_milli("0.125"), Some(125));
    assert_eq!(parse_quality_milli("2.0"), None);

    assert_eq!(
        parse_range_quality("; ; level=1; x=2; foo; Q=0.85"),
        Some(850)
    );
    assert_eq!(parse_range_quality("level=1"), Some(1_000));
    assert_eq!(parse_range_quality("q=bad"), None);

    let mut cfg: AcceptLanguageRedirectConfig = AcceptLanguageRedirectConfig::prefix_global_site();
    let _: &mut AcceptLanguageRedirectConfig = cfg.set_supported_locales(vec![
        "en".to_owned(),
        "zh-Hans".to_owned(),
        "zh-Hant-TW".to_owned(),
        "ja".to_owned(),
        "fr-CA".to_owned(),
    ]);
    let engine: AcceptLanguageRedirectEngine = AcceptLanguageRedirectEngine::new(cfg).unwrap();

    let (loc1, src1, q1): (String, AcceptLanguageMatchSource, u16) =
        engine.negotiate_header("de-DE;q=0.9, zh-Hans-CN;q=0.8, en-GB;q=0.8");
    assert_eq!(loc1, "zh-Hans");
    assert_eq!(
        src1,
        AcceptLanguageMatchSource::AcceptLanguageScriptFallback
    );
    assert_eq!(q1, 800);

    let (loc2, src2, q2): (String, AcceptLanguageMatchSource, u16) =
        engine.negotiate_header("zh-Hant-HK;q=0.7");
    assert_eq!(loc2, "zh-Hant-TW");
    assert_eq!(
        src2,
        AcceptLanguageMatchSource::AcceptLanguageScriptFallback
    );
    assert_eq!(q2, 700);

    let (loc3, src3, q3): (String, AcceptLanguageMatchSource, u16) =
        engine.negotiate_header("fr-FR;q=0.6, en-US;q=0.6");
    assert_eq!(loc3, "fr-CA");
    assert_eq!(
        src3,
        AcceptLanguageMatchSource::AcceptLanguagePrimaryFallback
    );
    assert_eq!(q3, 600);

    let (loc4, src4, q4): (String, AcceptLanguageMatchSource, u16) =
        engine.negotiate_header("ja;q=0.95, en;q=0.95");
    assert_eq!(loc4, "ja");
    assert_eq!(src4, AcceptLanguageMatchSource::AcceptLanguageExact);
    assert_eq!(q4, 950);

    let (loc5, src5, q5): (String, AcceptLanguageMatchSource, u16) =
        engine.negotiate_header(" , bad_tag;q=1, en;q=bad, *;q=0.2, *;q=0.5, *;q=0.1");
    assert_eq!(loc5, "en");
    assert_eq!(src5, AcceptLanguageMatchSource::AcceptLanguageWildcard);
    assert_eq!(q5, 500);

    let (loc6, src6, q6): (String, AcceptLanguageMatchSource, u16) =
        engine.negotiate_header("en;q=0, *;q=0.4");
    assert_eq!(loc6, "zh-Hans");
    assert_eq!(src6, AcceptLanguageMatchSource::AcceptLanguageWildcard);
    assert_eq!(q6, 400);

    let (loc7, src7, q7): (String, AcceptLanguageMatchSource, u16) =
        engine.negotiate_header("en;q=0, zh-Hans;q=0, zh-Hant-TW;q=0, ja;q=0, fr-CA;q=0, *;q=0.3");
    assert_eq!(loc7, "en");
    assert_eq!(src7, AcceptLanguageMatchSource::DefaultFallback);
    assert_eq!(q7, 0);

    let (loc8, src8, q8): (String, AcceptLanguageMatchSource, u16) =
        engine.negotiate_header("ko-KR, *;q=0");
    assert_eq!(loc8, "en");
    assert_eq!(src8, AcceptLanguageMatchSource::DefaultFallback);
    assert_eq!(q8, 0);

    let (loc9, src9, q9): (String, AcceptLanguageMatchSource, u16) =
        engine.negotiate_header("en-GB;q=0.5, ja;q=0.5");
    assert_eq!(loc9, "ja");
    assert_eq!(src9, AcceptLanguageMatchSource::AcceptLanguageExact);
    assert_eq!(q9, 500);

    let (loc10, src10, q10): (String, AcceptLanguageMatchSource, u16) =
        engine.negotiate_header("en-GB;q=0.5, ja;q=0.9");
    assert_eq!(loc10, "ja");
    assert_eq!(src10, AcceptLanguageMatchSource::AcceptLanguageExact);
    assert_eq!(q10, 900);

    let (loc11, src11, q11): (String, AcceptLanguageMatchSource, u16) =
        engine.negotiate_header("ja;q=0.5, en-GB;q=0.5");
    assert_eq!(loc11, "ja");
    assert_eq!(src11, AcceptLanguageMatchSource::AcceptLanguageExact);
    assert_eq!(q11, 500);
}

#[test]
fn config_validation_presets_and_helpers_full_coverage() {
    let mut cfg: AcceptLanguageRedirectConfig = AcceptLanguageRedirectConfig::default();
    let _: &mut AcceptLanguageRedirectConfig = cfg.set_supported_locales(Vec::new());
    let err1: AcceptLanguageRedirectError = AcceptLanguageRedirectEngine::new(cfg).err().unwrap();
    assert_eq!(err1, AcceptLanguageRedirectError::EmptySupportedLocales);
    assert!(!err1.to_string().is_empty());

    let mut cfg2: AcceptLanguageRedirectConfig = AcceptLanguageRedirectConfig::default();
    let _: &mut AcceptLanguageRedirectConfig =
        cfg2.set_supported_locales(vec!["bad_tag".to_owned()]);
    let err2: AcceptLanguageRedirectError = AcceptLanguageRedirectEngine::new(cfg2).err().unwrap();
    assert!(matches!(
        err2,
        AcceptLanguageRedirectError::InvalidLocaleTag(_)
    ));
    assert!(!err2.to_string().is_empty());

    let mut cfg3: AcceptLanguageRedirectConfig = AcceptLanguageRedirectConfig::default();
    let _: &mut AcceptLanguageRedirectConfig =
        cfg3.set_supported_locales(vec!["en".to_owned(), "EN".to_owned()]);
    let err3: AcceptLanguageRedirectError = AcceptLanguageRedirectEngine::new(cfg3).err().unwrap();
    assert!(matches!(
        err3,
        AcceptLanguageRedirectError::DuplicateLocaleTag(_)
    ));
    assert!(!err3.to_string().is_empty());

    let mut cfg4: AcceptLanguageRedirectConfig = AcceptLanguageRedirectConfig::default();
    let _: &mut AcceptLanguageRedirectConfig = cfg4.set_default_locale("1".to_owned());
    let err4: AcceptLanguageRedirectError = AcceptLanguageRedirectEngine::new(cfg4).err().unwrap();
    assert!(matches!(
        err4,
        AcceptLanguageRedirectError::InvalidLocaleTag(_)
    ));

    let mut cfg5: AcceptLanguageRedirectConfig = AcceptLanguageRedirectConfig::default();
    let _: &mut AcceptLanguageRedirectConfig = cfg5.set_default_locale("es".to_owned());
    let err5: AcceptLanguageRedirectError = AcceptLanguageRedirectEngine::new(cfg5).err().unwrap();
    assert!(matches!(
        err5,
        AcceptLanguageRedirectError::DefaultLocaleNotSupported(_)
    ));
    assert!(!err5.to_string().is_empty());

    let mut cfg6: AcceptLanguageRedirectConfig = AcceptLanguageRedirectConfig::default();
    let _: &mut AcceptLanguageRedirectConfig = cfg6
        .set_strategy(AcceptLanguageRoutingStrategy::Subdomain)
        .set_subdomain_base_domain("invalid".to_owned());
    let err6: AcceptLanguageRedirectError = AcceptLanguageRedirectEngine::new(cfg6).err().unwrap();
    assert!(matches!(
        err6,
        AcceptLanguageRedirectError::InvalidSubdomainBaseDomain(_)
    ));
    assert!(!err6.to_string().is_empty());

    let mut cfg7: AcceptLanguageRedirectConfig = AcceptLanguageRedirectConfig::default();
    let _: &mut AcceptLanguageRedirectConfig = cfg7.set_cookie_name("bad cookie".to_owned());
    let err7: AcceptLanguageRedirectError = AcceptLanguageRedirectEngine::new(cfg7).err().unwrap();
    assert!(matches!(
        err7,
        AcceptLanguageRedirectError::InvalidCookieName(_)
    ));
    assert!(!err7.to_string().is_empty());

    let mut cfg8: AcceptLanguageRedirectConfig = AcceptLanguageRedirectConfig::default();
    let _: &mut AcceptLanguageRedirectConfig = cfg8.set_query_param("bad=key".to_owned());
    let err8: AcceptLanguageRedirectError = AcceptLanguageRedirectEngine::new(cfg8).err().unwrap();
    assert!(matches!(
        err8,
        AcceptLanguageRedirectError::InvalidQueryParamName(_)
    ));
    assert!(!err8.to_string().is_empty());

    let mut cfg9: AcceptLanguageRedirectConfig = AcceptLanguageRedirectConfig::default();
    let _: &mut AcceptLanguageRedirectConfig = cfg9.set_excluded_paths(vec!["no-slash".to_owned()]);
    let err9: AcceptLanguageRedirectError = AcceptLanguageRedirectEngine::new(cfg9).err().unwrap();
    assert!(matches!(
        err9,
        AcceptLanguageRedirectError::InvalidExcludedPath(_)
    ));
    assert!(!err9.to_string().is_empty());

    assert!(
        !AcceptLanguageRedirectError::AlreadyInitialized
            .to_string()
            .is_empty()
    );

    for preset in [
        AcceptLanguageRedirectPreset::PrefixGlobalSite,
        AcceptLanguageRedirectPreset::CookieStickyStorefront,
        AcceptLanguageRedirectPreset::BotSafeSeo,
        AcceptLanguageRedirectPreset::HeaderOnlyApi,
        AcceptLanguageRedirectPreset::MonitorAudit,
    ] {
        let _eng: AcceptLanguageRedirectEngine =
            AcceptLanguageRedirectEngine::from_preset(preset).unwrap();
    }

    assert_eq!(
        extract_cookie_value(" ; badpair; hl_lang=fr; a=b", "hl_lang"),
        Some("fr")
    );
    assert_eq!(extract_cookie_value("a=1; b=2", "hl_lang"), None);
    assert_eq!(
        extract_query_param_value("&flag&lang=de&page=2", "lang"),
        Some("de")
    );
    assert_eq!(extract_query_param_value("flag&page=2", "lang"), None);
    assert_eq!(
        strip_query_param("&lang=de&page=2&flag&lang=fr", "lang"),
        "page=2&flag"
    );
    assert_eq!(strip_query_param("lang=de", "lang"), "");

    assert_eq!(
        AcceptLanguageRedirectStatus::MovedPermanently.status_code(),
        301
    );
    assert_eq!(AcceptLanguageRedirectStatus::Found.status_code(), 302);
    assert_eq!(
        AcceptLanguageRedirectStatus::TemporaryRedirect.status_code(),
        307
    );
    assert_eq!(
        AcceptLanguageRedirectStatus::PermanentRedirect.status_code(),
        308
    );

    assert!(!is_valid_token_name(""));
    assert!(is_valid_token_name("a_b-c.1"));
    assert!(!is_valid_token_name("bad!"));
    assert!(!is_valid_base_domain(""));
    assert!(!is_valid_base_domain(".example.com"));
    assert!(!is_valid_base_domain("example.com."));
    assert!(!is_valid_base_domain("nodot"));
    assert!(!is_valid_base_domain("bad host.com"));
    assert!(is_valid_base_domain("example.com"));

    let mut cfg_ck_p: AcceptLanguageRedirectConfig = AcceptLanguageRedirectConfig::default();
    let _: &mut AcceptLanguageRedirectConfig = cfg_ck_p
        .set_enable_cookie_override(false)
        .set_persist_cookie(true)
        .set_cookie_name("".to_owned());
    assert!(AcceptLanguageRedirectEngine::new(cfg_ck_p).is_err());

    let mut cfg_ep: AcceptLanguageRedirectConfig = AcceptLanguageRedirectConfig::default();
    let _: &mut AcceptLanguageRedirectConfig = cfg_ep.set_excluded_paths(vec!["".to_owned()]);
    assert!(AcceptLanguageRedirectEngine::new(cfg_ep).is_err());

    let mut cfg_ext: AcceptLanguageRedirectConfig = AcceptLanguageRedirectConfig::default();
    let _: &mut AcceptLanguageRedirectConfig = cfg_ext
        .set_excluded_paths(vec!["/".to_owned(), "/api/".to_owned()])
        .set_excluded_extensions(vec!["".to_owned(), "png".to_owned(), ".css".to_owned()])
        .set_bot_tokens(vec!["".to_owned(), "GoogleBot".to_owned()])
        .set_subdomain_scheme("".to_owned());
    let eng_ext: AcceptLanguageRedirectEngine = AcceptLanguageRedirectEngine::new(cfg_ext).unwrap();
    let mut ctx_root: Context = make_get_ctx("/", Some("ja"));
    assert_eq!(
        eng_ext.process_request_sync(&mut ctx_root),
        Some(Status::Continue)
    );
    assert_eq!(
        AcceptLanguageRedirectPlugin::summary(&ctx_root)
            .unwrap()
            .get_decision(),
        AcceptLanguageRedirectDecision::BypassExcludedPath
    );
    let mut ctx_rel: Context = make_get_ctx("relative", Some("ja"));
    assert_eq!(eng_ext.process_request_sync(&mut ctx_rel), None);
    let mut ctx_api_exact: Context = make_get_ctx("/api", Some("ja"));
    assert_eq!(
        eng_ext.process_request_sync(&mut ctx_api_exact),
        Some(Status::Continue)
    );
    let mut ctx_short_a: Context = make_get_ctx("/a", Some("ja"));
    assert_eq!(eng_ext.process_request_sync(&mut ctx_short_a), None);
    let mut ctx_short_ext: Context = make_get_ctx("/x.png", Some("ja"));
    assert_eq!(
        eng_ext.process_request_sync(&mut ctx_short_ext),
        Some(Status::Continue)
    );
    let mut ctx_tiny_g: Context = make_get_ctx("g", Some("ja"));
    assert_eq!(eng_ext.process_request_sync(&mut ctx_tiny_g), None);
    let mut ctx_empty_path: Context = make_get_ctx("", Some("ja"));
    assert_eq!(eng_ext.process_request_sync(&mut ctx_empty_path), None);
    assert_eq!(
        AcceptLanguageRedirectPlugin::summary(&ctx_empty_path)
            .unwrap()
            .try_get_redirect_location()
            .as_deref(),
        Some("/ja/")
    );
    let mut ctx_ext_hit: Context = make_get_ctx("/logo.PNG", Some("ja"));
    assert_eq!(
        eng_ext.process_request_sync(&mut ctx_ext_hit),
        Some(Status::Continue)
    );
    assert_eq!(
        AcceptLanguageRedirectPlugin::summary(&ctx_ext_hit)
            .unwrap()
            .get_decision(),
        AcceptLanguageRedirectDecision::BypassExcludedPath
    );
    let mut ctx_ext_miss: Context = make_get_ctx("/catalog.bin", Some("ja"));
    assert_eq!(eng_ext.process_request_sync(&mut ctx_ext_miss), None);

    let mut ctx_hdr: Context = Context::default();
    set_req_header(ctx_hdr.get_mut_request(), "x-short", "1");
    set_req_header(ctx_hdr.get_mut_request(), "x-fifteen-bytes", "2");
    set_req_header(ctx_hdr.get_mut_request(), "Accept-Language", "fr");
    assert_eq!(
        request_header_first(ctx_hdr.get_request(), HEADER_ACCEPT_LANGUAGE_LOWER),
        Some("fr")
    );
    assert_eq!(
        request_header_first(ctx_hdr.get_request(), "x-missing"),
        None
    );

    let mut ctx_empty_hdrs: Context = Context::default();
    let _: Option<VecDeque<String>> = ctx_empty_hdrs
        .get_mut_request()
        .get_mut_headers()
        .insert("accept-language".to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = ctx_empty_hdrs
        .get_mut_request()
        .get_mut_headers()
        .insert("Accept-Language".to_owned(), VecDeque::new());
    assert_eq!(
        request_header_first(ctx_empty_hdrs.get_request(), HEADER_ACCEPT_LANGUAGE_LOWER),
        None
    );

    let mut resp_vary: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_vary
        .get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    merge_vary_tokens(&mut resp_vary, &[VARY_TOKEN_ACCEPT_LANGUAGE]);
    assert_eq!(
        resp_vary.try_get_header_front(VARY).as_deref(),
        Some("Accept-Language")
    );
    let mut resp_vary_empty: Response = Response::default();
    let _: &mut Response = resp_vary_empty
        .set_header("X-Other", "1")
        .set_header(VARY, "");
    merge_vary_tokens(&mut resp_vary_empty, &[VARY_TOKEN_ACCEPT_LANGUAGE]);
    assert_eq!(
        resp_vary_empty.try_get_header_front(VARY).as_deref(),
        Some("Accept-Language")
    );

    let mut ctx_qmap: Context = Context::default();
    set_req_query(ctx_qmap.get_mut_request(), "lang", "de");
    set_req_query(ctx_qmap.get_mut_request(), "page", "2");
    ctx_qmap
        .get_mut_request()
        .get_mut_querys()
        .insert("flag".to_owned(), VecDeque::new());
    let q_str: Option<String> = extract_request_query_string(&ctx_qmap);
    assert_eq!(q_str.as_deref(), Some("flag&lang=de&page=2"));
}

#[tokio::test]
async fn request_response_redirect_wire_and_modes_full_coverage() {
    let eng_prefix: AcceptLanguageRedirectEngine = AcceptLanguageRedirectEngine::from_preset(
        AcceptLanguageRedirectPreset::CookieStickyStorefront,
    )
    .unwrap();

    let mut ctx1: Context = make_get_ctx("/docs", Some("de-DE, en;q=0.8"));
    set_req_query(ctx1.get_mut_request(), "page", "3");
    assert_eq!(eng_prefix.process_request_sync(&mut ctx1), None);
    let (mut stream1, mut client1): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        eng_prefix
            .process_request_async(&mut stream1, &mut ctx1)
            .await,
        Status::Reject
    );
    drop(stream1);
    let mut wire1: Vec<u8> = Vec::new();
    let _: usize = client1.read_to_end(&mut wire1).await.unwrap();
    let wire1_str: String = String::from_utf8(wire1).unwrap();
    assert!(wire1_str.starts_with("HTTP/1.1 302 Found\r\nLocation: /de/docs?page=3\r\n"));
    assert!(wire1_str.contains("Vary: Accept-Language, Cookie\r\n"));
    assert!(wire1_str.contains("Content-Language: de\r\n"));
    assert!(wire1_str.contains("X-Negotiated-Language: de\r\n"));
    assert!(
        wire1_str
            .contains("Set-Cookie: hl_lang=de; Path=/; Max-Age=31536000; SameSite=Lax; Secure\r\n")
    );
    assert!(wire1_str.contains("Connection: keep-alive\r\n\r\n"));

    let _resp_sum: AcceptLanguageRedirectSummary = eng_prefix.evaluate_response(&mut ctx1);

    let mut ctx_close: Context = make_get_ctx("/", Some("ja"));
    set_req_header(ctx_close.get_mut_request(), "connection", "close");
    let (mut stream_close, mut client_close): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        eng_prefix
            .process_request_async(&mut stream_close, &mut ctx_close)
            .await,
        Status::Reject
    );
    drop(stream_close);
    let mut wire_close: Vec<u8> = Vec::new();
    let _: usize = client_close.read_to_end(&mut wire_close).await.unwrap();
    let wire_close_str: String = String::from_utf8(wire_close).unwrap();
    assert!(wire_close_str.contains("Location: /ja/\r\n"));
    assert!(wire_close_str.contains("Connection: close\r\n\r\n"));

    let mut ctx_h2: Context = make_get_ctx("/pricing", Some("fr"));
    let _: &mut Request = ctx_h2.get_mut_request().set_version(HttpVersion::Http2);
    let (mut stream_h2, mut client_h2): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        eng_prefix
            .process_request_async(&mut stream_h2, &mut ctx_h2)
            .await,
        Status::Reject
    );
    drop(stream_h2);
    let mut wire_h2: Vec<u8> = Vec::new();
    let _: usize = client_h2.read_to_end(&mut wire_h2).await.unwrap();
    let wire_h2_str: String = String::from_utf8(wire_h2).unwrap();
    assert!(wire_h2_str.contains("302"));
    assert!(wire_h2_str.contains("Location:/fr/pricing"));

    let mut ctx_already: Context = make_get_ctx("/en/docs", Some("fr"));
    assert_eq!(
        eng_prefix.process_request_sync(&mut ctx_already),
        Some(Status::Continue)
    );
    assert_eq!(
        AcceptLanguageRedirectPlugin::summary(&ctx_already)
            .unwrap()
            .get_decision(),
        AcceptLanguageRedirectDecision::AlreadyLocalized
    );
    let _: &mut Response = ctx_already
        .get_mut_response()
        .set_header(VARY, "Accept-Encoding");
    let _sum_already: AcceptLanguageRedirectSummary =
        eng_prefix.evaluate_response(&mut ctx_already);
    assert_eq!(
        ctx_already
            .get_response()
            .try_get_header_front(VARY)
            .as_deref(),
        Some("Accept-Encoding, Accept-Language, Cookie")
    );
    let _: &mut Response = ctx_already
        .get_mut_response()
        .set_header(VARY, "Accept-Language, Cookie");
    let _sum_dedup: AcceptLanguageRedirectSummary = eng_prefix.evaluate_response(&mut ctx_already);
    let _: &mut Response = ctx_already.get_mut_response().set_header(VARY, "*");
    let _sum_star: AcceptLanguageRedirectSummary = eng_prefix.evaluate_response(&mut ctx_already);
    assert_eq!(
        ctx_already
            .get_response()
            .try_get_header_front(VARY)
            .as_deref(),
        Some("*")
    );

    let mut ctx_switch: Context = make_get_ctx("/en/docs", Some("fr"));
    set_req_query(ctx_switch.get_mut_request(), "lang", "ja");
    set_req_query(ctx_switch.get_mut_request(), "tab", "1");
    assert_eq!(eng_prefix.process_request_sync(&mut ctx_switch), None);
    assert_eq!(
        AcceptLanguageRedirectPlugin::summary(&ctx_switch)
            .unwrap()
            .try_get_redirect_location()
            .as_deref(),
        Some("/ja/docs?tab=1")
    );

    let mut ctx_switch_root: Context = make_get_ctx("/en", Some("fr"));
    set_req_query(ctx_switch_root.get_mut_request(), "lang", "de");
    assert_eq!(eng_prefix.process_request_sync(&mut ctx_switch_root), None);
    assert_eq!(
        AcceptLanguageRedirectPlugin::summary(&ctx_switch_root)
            .unwrap()
            .try_get_redirect_location()
            .as_deref(),
        Some("/de/")
    );

    let mut ctx_same_query: Context = make_get_ctx("/en/docs", Some("fr"));
    set_req_query(ctx_same_query.get_mut_request(), "lang", "en");
    assert_eq!(
        eng_prefix.process_request_sync(&mut ctx_same_query),
        Some(Status::Continue)
    );
    let _sum_cookie: AcceptLanguageRedirectSummary =
        eng_prefix.evaluate_response(&mut ctx_same_query);
    assert!(
        ctx_same_query
            .get_response()
            .try_get_header_front(HEADER_SET_COOKIE)
            .is_some()
    );

    let mut ctx_cookie: Context = make_get_ctx("/shop", Some("ja"));
    set_req_header(ctx_cookie.get_mut_request(), "cookie", "hl_lang=fr");
    assert_eq!(eng_prefix.process_request_sync(&mut ctx_cookie), None);
    let sum_ck: AcceptLanguageRedirectSummary =
        AcceptLanguageRedirectPlugin::summary(&ctx_cookie).unwrap();
    assert_eq!(sum_ck.get_match_source(), AcceptLanguageMatchSource::Cookie);
    assert_eq!(sum_ck.get_negotiated_locale().as_str(), "fr");
    assert!(!sum_ck.get_should_persist_cookie());

    assert_eq!(eng_prefix.process_request_sync(&mut ctx_cookie), None);

    let mut ctx_ck_miss: Context = make_get_ctx("/shop", Some("xx-YY"));
    set_req_header(ctx_ck_miss.get_mut_request(), "cookie", "other=1");
    assert_eq!(eng_prefix.process_request_sync(&mut ctx_ck_miss), None);
    let mut ctx_ck_bad: Context = make_get_ctx("/shop", Some("ja"));
    set_req_header(ctx_ck_bad.get_mut_request(), "cookie", "hl_lang=bad_tag");
    assert_eq!(eng_prefix.process_request_sync(&mut ctx_ck_bad), None);

    let mut ctx_post: Context = make_get_ctx("/shop", Some("ja"));
    let _: &mut Request = ctx_post.get_mut_request().set_method(Method::Post);
    assert_eq!(
        eng_prefix.process_request_sync(&mut ctx_post),
        Some(Status::Continue)
    );
    assert_eq!(
        AcceptLanguageRedirectPlugin::summary(&ctx_post)
            .unwrap()
            .get_decision(),
        AcceptLanguageRedirectDecision::BypassMethod
    );

    let mut ctx_head: Context = make_get_ctx("/shop", Some("ja"));
    let _: &mut Request = ctx_head.get_mut_request().set_method(Method::Head);
    assert_eq!(eng_prefix.process_request_sync(&mut ctx_head), None);

    let mut ctx_api: Context = make_get_ctx("/api/v1/users", Some("ja"));
    assert_eq!(
        eng_prefix.process_request_sync(&mut ctx_api),
        Some(Status::Continue)
    );
    let mut ctx_apiv2: Context = make_get_ctx("/apiv2/users", Some("ja"));
    assert_eq!(eng_prefix.process_request_sync(&mut ctx_apiv2), None);
    let mut ctx_en_word: Context = make_get_ctx("/english/home", Some("ja"));
    assert_eq!(eng_prefix.process_request_sync(&mut ctx_en_word), None);

    let mut ctx_manual: Context = make_get_ctx("/shop", Some("ja"));
    AcceptLanguageRedirectPlugin::bypass_request(&mut ctx_manual);
    assert_eq!(
        eng_prefix.process_request_sync(&mut ctx_manual),
        Some(Status::Continue)
    );
    let _sum_manual: AcceptLanguageRedirectSummary = eng_prefix.evaluate_response(&mut ctx_manual);

    let mut ctx_crlf: Context = make_get_ctx("/shop\r\nInjected: 1", Some("ja"));
    assert_eq!(
        eng_prefix.process_request_sync(&mut ctx_crlf),
        Some(Status::Continue)
    );
    assert_eq!(
        AcceptLanguageRedirectPlugin::summary(&ctx_crlf)
            .unwrap()
            .get_decision(),
        AcceptLanguageRedirectDecision::Passthrough
    );

    let mut ctx_no_sum: Context = make_get_ctx("/shop", None);
    let empty_sum: AcceptLanguageRedirectSummary = eng_prefix.evaluate_response(&mut ctx_no_sum);
    assert_eq!(
        empty_sum.get_decision(),
        AcceptLanguageRedirectDecision::Passthrough
    );

    let mut ctx_no_al: Context = make_get_ctx("/shop", None);
    assert_eq!(eng_prefix.process_request_sync(&mut ctx_no_al), None);
    assert_eq!(
        AcceptLanguageRedirectPlugin::summary(&ctx_no_al)
            .unwrap()
            .get_match_source(),
        AcceptLanguageMatchSource::DefaultFallback
    );

    let stats: AcceptLanguageRedirectStats = eng_prefix.stats();
    assert!(stats.get_total_requests() > 0);
    assert!(stats.get_redirects_issued() >= 3);
    assert!(stats.get_cookies_persisted() >= 3);
    eng_prefix.reset_stats();
    assert_eq!(eng_prefix.stats().get_total_requests(), 0);

    let eng_seo: AcceptLanguageRedirectEngine =
        AcceptLanguageRedirectEngine::from_preset(AcceptLanguageRedirectPreset::BotSafeSeo)
            .unwrap();
    let mut ctx_bot: Context = make_get_ctx("/docs", Some("ja"));
    set_req_header(
        ctx_bot.get_mut_request(),
        "user-agent",
        "Mozilla/5.0 (compatible; Googlebot/2.1)",
    );
    assert_eq!(
        eng_seo.process_request_sync(&mut ctx_bot),
        Some(Status::Continue)
    );
    assert_eq!(
        AcceptLanguageRedirectPlugin::summary(&ctx_bot)
            .unwrap()
            .get_decision(),
        AcceptLanguageRedirectDecision::BypassBotCrawler
    );
    let mut ctx_no_ua: Context = make_get_ctx("/docs", Some("ja"));
    assert_eq!(eng_seo.process_request_sync(&mut ctx_no_ua), None);
    let mut ctx_human_ua: Context = make_get_ctx("/docs", Some("ja"));
    set_req_header(ctx_human_ua.get_mut_request(), "user-agent", "Mozilla/5.0");
    assert_eq!(eng_seo.process_request_sync(&mut ctx_human_ua), None);

    let eng_api: AcceptLanguageRedirectEngine =
        AcceptLanguageRedirectEngine::from_preset(AcceptLanguageRedirectPreset::HeaderOnlyApi)
            .unwrap();
    let mut ctx_hdr_only: Context = make_get_ctx("/v1/items", Some("fr"));
    assert_eq!(
        eng_api.process_request_sync(&mut ctx_hdr_only),
        Some(Status::Continue)
    );
    let _sum_api: AcceptLanguageRedirectSummary = eng_api.evaluate_response(&mut ctx_hdr_only);
    assert_eq!(
        ctx_hdr_only
            .get_response()
            .try_get_header_front(VARY)
            .as_deref(),
        Some("Accept-Language")
    );
    assert_eq!(
        ctx_hdr_only
            .get_response()
            .try_get_header_front(HEADER_CONTENT_LANGUAGE)
            .as_deref(),
        Some("fr")
    );

    let eng_mon: AcceptLanguageRedirectEngine =
        AcceptLanguageRedirectEngine::from_preset(AcceptLanguageRedirectPreset::MonitorAudit)
            .unwrap();
    let mut ctx_mon: Context = make_get_ctx("/docs", Some("de"));
    set_req_query(ctx_mon.get_mut_request(), "lang", "fr");
    assert_eq!(
        eng_mon.process_request_sync(&mut ctx_mon),
        Some(Status::Continue)
    );
    let mut ctx_mon_hdr: Context = make_get_ctx("/docs", Some("de"));
    assert_eq!(
        eng_mon.process_request_sync(&mut ctx_mon_hdr),
        Some(Status::Continue)
    );
    let mut cfg_mon_nostrip: AcceptLanguageRedirectConfig =
        AcceptLanguageRedirectConfig::monitor_audit();
    let _: &mut AcceptLanguageRedirectConfig =
        cfg_mon_nostrip.set_strip_override_query_param(false);
    let eng_mon_nostrip: AcceptLanguageRedirectEngine =
        AcceptLanguageRedirectEngine::new(cfg_mon_nostrip).unwrap();
    let mut ctx_mon_ns: Context = make_get_ctx("/docs", Some("de"));
    set_req_query(ctx_mon_ns.get_mut_request(), "lang", "fr");
    assert_eq!(
        eng_mon_nostrip.process_request_sync(&mut ctx_mon_ns),
        Some(Status::Continue)
    );
    assert_eq!(
        AcceptLanguageRedirectPlugin::summary(&ctx_mon)
            .unwrap()
            .get_decision(),
        AcceptLanguageRedirectDecision::MonitorWouldRedirect
    );
    let _sum_mon: AcceptLanguageRedirectSummary = eng_mon.evaluate_response(&mut ctx_mon);

    let mut cfg_sub: AcceptLanguageRedirectConfig =
        AcceptLanguageRedirectConfig::prefix_global_site();
    let _: &mut AcceptLanguageRedirectConfig = cfg_sub
        .set_strategy(AcceptLanguageRoutingStrategy::Subdomain)
        .set_subdomain_base_domain("example.com".to_owned())
        .set_redirect_status(AcceptLanguageRedirectStatus::MovedPermanently)
        .set_enable_cookie_override(false)
        .set_enable_query_override(false)
        .set_cookie_secure(false)
        .set_strip_override_query_param(false)
        .set_emit_vary(false)
        .set_emit_content_language(false)
        .set_emit_diagnostic_header(false);
    let eng_sub: AcceptLanguageRedirectEngine = AcceptLanguageRedirectEngine::new(cfg_sub).unwrap();
    let mut ctx_sub_ok: Context = make_get_ctx("/docs", Some("ja"));
    let _: &mut Request = ctx_sub_ok
        .get_mut_request()
        .set_host("fr.example.com:8443".to_owned());
    assert_eq!(
        eng_sub.process_request_sync(&mut ctx_sub_ok),
        Some(Status::Continue)
    );
    assert_eq!(
        AcceptLanguageRedirectPlugin::summary(&ctx_sub_ok)
            .unwrap()
            .get_decision(),
        AcceptLanguageRedirectDecision::AlreadyLocalized
    );
    let mut ctx_sub_redir: Context = make_get_ctx("/docs", Some("ja"));
    let _: &mut Request = ctx_sub_redir
        .get_mut_request()
        .set_host("www.example.com".to_owned());
    set_req_query(ctx_sub_redir.get_mut_request(), "k", "v");
    let (mut stream_sub, mut client_sub): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        eng_sub
            .process_request_async(&mut stream_sub, &mut ctx_sub_redir)
            .await,
        Status::Reject
    );
    drop(stream_sub);
    let mut wire_sub: Vec<u8> = Vec::new();
    let _: usize = client_sub.read_to_end(&mut wire_sub).await.unwrap();
    let wire_sub_str: String = String::from_utf8(wire_sub).unwrap();
    assert!(wire_sub_str.starts_with(
        "HTTP/1.1 301 Moved Permanently\r\nLocation: https://ja.example.com/docs?k=v\r\n"
    ));

    let mut ctx_sub_other_host: Context = make_get_ctx("/docs", Some("ja"));
    let _: &mut Request = ctx_sub_other_host
        .get_mut_request()
        .set_host("en.other.org".to_owned());
    assert_eq!(eng_sub.process_request_sync(&mut ctx_sub_other_host), None);
    let mut ctx_sub_short_host: Context = make_get_ctx("/docs", Some("ja"));
    let _: &mut Request = ctx_sub_short_host
        .get_mut_request()
        .set_host("ex.co".to_owned());
    assert_eq!(eng_sub.process_request_sync(&mut ctx_sub_short_host), None);
    let mut ctx_sub_miss_mask: Context = make_get_ctx("/docs", Some("ja"));
    let _: &mut Request = ctx_sub_miss_mask
        .get_mut_request()
        .set_host("xx.example.com".to_owned());
    assert_eq!(eng_sub.process_request_sync(&mut ctx_sub_miss_mask), None);
    let mut ctx_sub_miss_slug: Context = make_get_ctx("/docs", Some("ja"));
    let _: &mut Request = ctx_sub_miss_slug
        .get_mut_request()
        .set_host("es.example.com".to_owned());
    assert_eq!(eng_sub.process_request_sync(&mut ctx_sub_miss_slug), None);
    let mut ctx_sub_nodot: Context = make_get_ctx("/docs", Some("ja"));
    let _: &mut Request = ctx_sub_nodot
        .get_mut_request()
        .set_host("xxexample.com".to_owned());
    assert_eq!(eng_sub.process_request_sync(&mut ctx_sub_nodot), None);
    let mut ctx_sub_wrongbase: Context = make_get_ctx("/docs", Some("ja"));
    let _: &mut Request = ctx_sub_wrongbase
        .get_mut_request()
        .set_host("xx.example.org".to_owned());
    assert_eq!(eng_sub.process_request_sync(&mut ctx_sub_wrongbase), None);
    let mut ctx_sub_h2_min: Context = make_get_ctx("/docs", Some("ja"));
    let _: &mut Request = ctx_sub_h2_min
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_host("www.example.com".to_owned());
    let (mut stream_sub_h2, _): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        eng_sub
            .process_request_async(&mut stream_sub_h2, &mut ctx_sub_h2_min)
            .await,
        Status::Reject
    );
    let mut ctx_sub_resp: Context = make_get_ctx("/docs", Some("ja"));
    let _: &mut Request = ctx_sub_resp
        .get_mut_request()
        .set_host("ja.example.com".to_owned());
    assert_eq!(
        eng_sub.process_request_sync(&mut ctx_sub_resp),
        Some(Status::Continue)
    );
    let _sum_sub_resp: AcceptLanguageRedirectSummary = eng_sub.evaluate_response(&mut ctx_sub_resp);

    let mut cfg_307: AcceptLanguageRedirectConfig =
        AcceptLanguageRedirectConfig::prefix_global_site();
    let _: &mut AcceptLanguageRedirectConfig = cfg_307
        .set_redirect_status(AcceptLanguageRedirectStatus::TemporaryRedirect)
        .set_enable_cookie_override(false)
        .set_preserve_query_string(false);
    let eng_307: AcceptLanguageRedirectEngine = AcceptLanguageRedirectEngine::new(cfg_307).unwrap();
    let mut ctx_307: Context = make_get_ctx("/items", Some("de"));
    let _: &mut Request = ctx_307.get_mut_request().set_version(HttpVersion::Http2);
    let (mut stream_307, mut _client_307): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        eng_307
            .process_request_async(&mut stream_307, &mut ctx_307)
            .await,
        Status::Reject
    );
    let mut ctx_307_h1: Context = make_get_ctx("/items", Some("de"));
    let (mut stream_307_h1, mut client_307_h1): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        eng_307
            .process_request_async(&mut stream_307_h1, &mut ctx_307_h1)
            .await,
        Status::Reject
    );
    drop(stream_307_h1);
    let mut w307: Vec<u8> = Vec::new();
    let _: usize = client_307_h1.read_to_end(&mut w307).await.unwrap();
    assert!(
        String::from_utf8(w307)
            .unwrap()
            .starts_with("HTTP/1.1 307 Temporary Redirect\r\n")
    );

    let mut cfg_308: AcceptLanguageRedirectConfig =
        AcceptLanguageRedirectConfig::prefix_global_site();
    let _: &mut AcceptLanguageRedirectConfig = cfg_308
        .set_redirect_status(AcceptLanguageRedirectStatus::PermanentRedirect)
        .set_persist_cookie(true)
        .set_cookie_secure(false);
    let eng_308: AcceptLanguageRedirectEngine = AcceptLanguageRedirectEngine::new(cfg_308).unwrap();
    let mut ctx_308: Context = make_get_ctx("/items", Some("fr"));
    let (mut stream_308, mut client_308): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        eng_308
            .process_request_async(&mut stream_308, &mut ctx_308)
            .await,
        Status::Reject
    );
    drop(stream_308);
    let mut w308: Vec<u8> = Vec::new();
    let _: usize = client_308.read_to_end(&mut w308).await.unwrap();
    let w308_s: String = String::from_utf8(w308).unwrap();
    assert!(w308_s.starts_with("HTTP/1.1 308 Permanent Redirect\r\n"));
    assert!(!w308_s.contains("; Secure"));

    let mut cfg_dis: AcceptLanguageRedirectConfig =
        AcceptLanguageRedirectConfig::prefix_global_site();
    let _: &mut AcceptLanguageRedirectConfig = cfg_dis.set_enabled(false);
    let eng_dis: AcceptLanguageRedirectEngine = AcceptLanguageRedirectEngine::new(cfg_dis).unwrap();
    let mut ctx_dis: Context = make_get_ctx("/docs", Some("de"));
    let (mut stream_dis, _): (Stream, TcpStream) = make_stream_pair().await;
    assert_eq!(
        eng_dis
            .process_request_async(&mut stream_dis, &mut ctx_dis)
            .await,
        Status::Continue
    );
    let _sum_dis: AcceptLanguageRedirectSummary = eng_dis.evaluate_response(&mut ctx_dis);

    assert!(AcceptLanguageRedirectPlugin::engine().is_none());
    assert_eq!(
        AcceptLanguageRedirectPlugin::stats().get_total_requests(),
        0
    );
    let (mut s_uninit, _): (Stream, TcpStream) = make_stream_pair().await;
    let mut c_uninit: Context = make_get_ctx("/docs", Some("de"));
    assert_eq!(
        AcceptLanguageRedirectRequestHook::try_handle_sync(&mut s_uninit, &mut c_uninit),
        Some(Status::Continue)
    );
    let req_hook_u: AcceptLanguageRedirectRequestHook =
        AcceptLanguageRedirectRequestHook::new(&mut s_uninit, &mut c_uninit).await;
    assert_eq!(
        req_hook_u.handle(&mut s_uninit, &mut c_uninit).await,
        Status::Continue
    );
    assert_eq!(
        AcceptLanguageRedirectResponseHook::try_handle_sync(&mut s_uninit, &mut c_uninit),
        Some(Status::Continue)
    );
    let resp_hook_u: AcceptLanguageRedirectResponseHook =
        AcceptLanguageRedirectResponseHook::new(&mut s_uninit, &mut c_uninit).await;
    assert_eq!(
        resp_hook_u.handle(&mut s_uninit, &mut c_uninit).await,
        Status::Continue
    );

    let mut bad_init: AcceptLanguageRedirectConfig = AcceptLanguageRedirectConfig::default();
    let _: &mut AcceptLanguageRedirectConfig = bad_init.set_supported_locales(Vec::new());
    assert!(AcceptLanguageRedirectPlugin::init(bad_init).is_err());

    let installed: AcceptLanguageRedirectEngine =
        AcceptLanguageRedirectPlugin::init_preset(AcceptLanguageRedirectPreset::PrefixGlobalSite)
            .unwrap();
    assert!(AcceptLanguageRedirectPlugin::engine().is_some());
    assert_eq!(
        AcceptLanguageRedirectPlugin::init(AcceptLanguageRedirectConfig::default()).err(),
        Some(AcceptLanguageRedirectError::AlreadyInitialized)
    );
    let (mut s_init, mut c_client): (Stream, TcpStream) = make_stream_pair().await;
    let mut c_init: Context = make_get_ctx("/about", Some("ja"));
    assert_eq!(
        AcceptLanguageRedirectRequestHook::try_handle_sync(&mut s_init, &mut c_init),
        None
    );
    let req_hook: AcceptLanguageRedirectRequestHook =
        AcceptLanguageRedirectRequestHook::new(&mut s_init, &mut c_init).await;
    assert_eq!(
        req_hook.handle(&mut s_init, &mut c_init).await,
        Status::Reject
    );
    drop(s_init);
    let mut w_init: Vec<u8> = Vec::new();
    let _: usize = c_client.read_to_end(&mut w_init).await.unwrap();
    assert!(
        String::from_utf8(w_init)
            .unwrap()
            .contains("Location: /ja/about\r\n")
    );

    let (mut s_resp, _): (Stream, TcpStream) = make_stream_pair().await;
    let mut c_resp: Context = make_get_ctx("/ja/about", Some("ja"));
    assert_eq!(
        AcceptLanguageRedirectRequestHook::try_handle_sync(&mut s_resp, &mut c_resp),
        Some(Status::Continue)
    );
    assert_eq!(
        AcceptLanguageRedirectResponseHook::try_handle_sync(&mut s_resp, &mut c_resp),
        Some(Status::Continue)
    );
    let resp_hook: AcceptLanguageRedirectResponseHook =
        AcceptLanguageRedirectResponseHook::new(&mut s_resp, &mut c_resp).await;
    assert_eq!(
        resp_hook.handle(&mut s_resp, &mut c_resp).await,
        Status::Continue
    );
    assert!(AcceptLanguageRedirectPlugin::stats().get_total_requests() >= 2);
    assert!(installed.stats().get_total_responses() >= 2);

    struct TargetEchoRoute;
    impl ServerHook for TargetEchoRoute {
        async fn new(_: &mut Stream, _: &mut Context) -> Self {
            Self
        }
        async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
            let body: String = extract_request_query_string(ctx).unwrap_or_default();
            let _: &mut Response = ctx.get_mut_response().set_status_code(200).set_body(body);
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            Status::Continue
        }
    }
    let probe: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port: u16 = probe.local_addr().unwrap().port();
    drop(probe);
    let mut srv: Server = Server::default();
    let mut scfg: ServerConfig = ServerConfig::default();
    let _: &mut ServerConfig = scfg.set_address(format!("127.0.0.1:{port}"));
    srv.server_config(scfg).route::<TargetEchoRoute>("/probe");
    let ctrl: ServerControlHook = srv.run().await.unwrap();
    for raw_req in [
        "GET /probe?lang=de&page=2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        "GET /probe? HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        "GET /probe HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    ] {
        let mut conn: TcpStream = TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .unwrap();
        conn.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp_bytes: Vec<u8> = Vec::new();
        let _: usize = conn.read_to_end(&mut resp_bytes).await.unwrap();
        assert!(!resp_bytes.is_empty());
    }
    ctrl.shutdown().await;
    ctrl.wait().await;
}
