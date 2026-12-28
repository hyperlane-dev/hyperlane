use super::*;

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

fn put_req_query(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_querys().insert(key.to_owned(), dq);
}

fn make_stream_pair(rt: &Runtime) -> (Stream, TcpStream) {
    rt.block_on(async {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr: SocketAddr = listener.local_addr().expect("addr");
        let client: TcpStream = TcpStream::connect(addr).await.expect("connect");
        let (server, _): (TcpStream, SocketAddr) = listener.accept().await.expect("accept");
        (Stream::new(server, RequestConfig::default(), false), client)
    })
}

#[test]
fn test_i18n_error_display_and_enum_labels() {
    let errors: Vec<I18nError> = vec![
        I18nError::EmptySupportedLocales,
        I18nError::InvalidLocaleTag("bad!".to_owned()),
        I18nError::DefaultLocaleNotSupported("fr".to_owned()),
        I18nError::InvalidHeaderName("bad hdr".to_owned()),
        I18nError::InvalidParamName("bad param".to_owned()),
        I18nError::InvalidPath("noslash".to_owned()),
        I18nError::DuplicateSource(LocaleSource::Query),
        I18nError::EmptySourceOrder,
        I18nError::InvalidMaxHeaderBytes,
        I18nError::InvalidMaxHeaderTokens,
        I18nError::AlreadyInitialized,
    ];
    for err in &errors {
        assert!(!err.to_string().is_empty());
    }
    assert_eq!(LocaleSource::Query.as_label(), "query");
    assert_eq!(LocaleSource::Cookie.as_label(), "cookie");
    assert_eq!(LocaleSource::Header.as_label(), "header");
    assert_eq!(LocaleSource::AcceptLanguage.as_label(), "accept-language");
    assert_eq!(LocaleSource::Default.as_label(), "default");
    assert_eq!(LocaleDirection::Ltr.as_label(), "ltr");
    assert_eq!(LocaleDirection::Rtl.as_label(), "rtl");
    assert_eq!(LocaleMatchKind::Exact.as_label(), "exact");
    assert_eq!(
        LocaleMatchKind::LanguageScript.as_label(),
        "language-script"
    );
    assert_eq!(
        LocaleMatchKind::LanguageRegion.as_label(),
        "language-region"
    );
    assert_eq!(LocaleMatchKind::BaseLanguage.as_label(), "base-language");
    assert_eq!(LocaleMatchKind::Fallback.as_label(), "fallback");
    assert_eq!(LocaleMatchKind::Exact.rank(), 4);
    assert_eq!(LocaleMatchKind::LanguageScript.rank(), 3);
    assert_eq!(LocaleMatchKind::LanguageRegion.rank(), 2);
    assert_eq!(LocaleMatchKind::BaseLanguage.rank(), 1);
    assert_eq!(LocaleMatchKind::Fallback.rank(), 0);
}

#[test]
fn test_i18n_simd_qvalue_bcp47_cookie_and_helpers() {
    assert_eq!(find_byte_simd(b"0123456789abcdef,tail", b','), Some(16));
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef", b','),
        None
    );
    assert_eq!(find_byte_simd(b"en-US,fr-FR", b','), Some(5));
    assert_eq!(find_byte_simd(b"short", b';'), None);
    assert_eq!(trim_ows(b" \t en-US \t "), b"en-US");
    assert_eq!(parse_qvalue(b""), None);
    assert_eq!(parse_qvalue(b"1"), Some(1000));
    assert_eq!(parse_qvalue(b"1.000"), Some(1000));
    assert_eq!(parse_qvalue(b"1.0000"), None);
    assert_eq!(parse_qvalue(b"1x"), None);
    assert_eq!(parse_qvalue(b"1.01"), None);
    assert_eq!(parse_qvalue(b"0"), Some(0));
    assert_eq!(parse_qvalue(b"0.85"), Some(850));
    assert_eq!(parse_qvalue(b"0.123"), Some(123));
    assert_eq!(parse_qvalue(b"0.1234"), None);
    assert_eq!(parse_qvalue(b"0x"), None);
    assert_eq!(parse_qvalue(b"0.1a"), None);
    assert_eq!(parse_qvalue(b"2.0"), None);
    assert_eq!(parse_weighted_language(b"en-US"), Ok((&b"en-US"[..], 1000)));
    assert_eq!(
        parse_weighted_language(b"zh-Hans-CN; foo=bar; Q=0.75; extra=1"),
        Ok((&b"zh-Hans-CN"[..], 750))
    );
    assert_eq!(
        parse_weighted_language(b"fr; level=1"),
        Ok((&b"fr"[..], 1000))
    );
    assert_eq!(
        parse_weighted_language(b"fr; noeq; x=1; q=0.5"),
        Ok((&b"fr"[..], 500))
    );
    assert_eq!(parse_weighted_language(b"fr; q=bad"), Err(()));
    assert_eq!(detect_locale_direction("ar", None), LocaleDirection::Rtl);
    assert_eq!(
        detect_locale_direction("en", Some("arab")),
        LocaleDirection::Rtl
    );
    assert_eq!(
        detect_locale_direction("en", Some("latn")),
        LocaleDirection::Ltr
    );
    let parsed_full: ParsedBcp47 = parse_bcp47_tag("zh_hans_cn_x_custom").expect("full bcp47");
    assert_eq!(parsed_full.canonical, "zh-Hans-CN-x-custom");
    assert_eq!(parsed_full.language, "zh");
    assert_eq!(parsed_full.script.as_deref(), Some("Hans"));
    assert_eq!(parsed_full.region.as_deref(), Some("CN"));
    assert_eq!(parsed_full.direction, LocaleDirection::Ltr);
    let parsed_num_reg: ParsedBcp47 = parse_bcp47_tag("es-419").expect("un m49");
    assert_eq!(parsed_num_reg.canonical, "es-419");
    assert_eq!(parsed_num_reg.region.as_deref(), Some("419"));
    let parsed_variant: ParsedBcp47 = parse_bcp47_tag("de-1996").expect("variant");
    assert_eq!(parsed_variant.canonical, "de-1996");
    assert_eq!(parsed_variant.script, None);
    assert_eq!(parsed_variant.region, None);
    assert!(parse_bcp47_tag("").is_err());
    assert!(parse_bcp47_tag(&"a".repeat(MAX_BCP47_TAG_BYTES + 1)).is_err());
    assert!(parse_bcp47_tag("en--US").is_err());
    assert!(parse_bcp47_tag("en-123456789").is_err());
    assert!(parse_bcp47_tag("en-U$").is_err());
    assert!(parse_bcp47_tag("e").is_err());
    assert!(parse_bcp47_tag("123").is_err());
    let mut stack: MaybeUninit<[u8; MAX_BCP47_TAG_BYTES]> = MaybeUninit::uninit();
    assert_eq!(normalize_tag_stack(b"", &mut stack), None);
    assert_eq!(
        normalize_tag_stack(&[b'a'; MAX_BCP47_TAG_BYTES + 1], &mut stack),
        None
    );
    assert_eq!(normalize_tag_stack(b"-en", &mut stack), None);
    assert_eq!(normalize_tag_stack(b"en-", &mut stack), None);
    assert_eq!(normalize_tag_stack(b"en--us", &mut stack), None);
    assert_eq!(normalize_tag_stack(b"en!us", &mut stack), None);
    assert_eq!(
        normalize_tag_stack(b"zh_Hans_CN", &mut stack),
        Some("zh-hans-cn")
    );
    assert_eq!(split_normalized_subtags("en"), ("en", None, None));
    assert_eq!(
        split_normalized_subtags("zh-hans-cn"),
        ("zh", Some("hans"), Some("cn"))
    );
    assert_eq!(
        split_normalized_subtags("es-latn-419"),
        ("es", Some("latn"), Some("419"))
    );
    assert_eq!(
        split_normalized_subtags("es-latn-1a"),
        ("es", Some("latn"), None)
    );
    assert_eq!(
        split_normalized_subtags("es-latn-12a"),
        ("es", Some("latn"), None)
    );
    assert_eq!(
        split_normalized_subtags("es-419"),
        ("es", None, Some("419"))
    );
    assert_eq!(split_normalized_subtags("en-us"), ("en", None, Some("us")));
    assert_eq!(split_normalized_subtags("en-1a"), ("en", None, None));
    assert_eq!(split_normalized_subtags("en-12a"), ("en", None, None));
    assert_eq!(split_normalized_subtags("de-1996"), ("de", None, None));
    assert_eq!(
        split_normalized_subtags("zh-hans-1996"),
        ("zh", Some("hans"), None)
    );
    assert!(normalize_route_path("").is_err());
    assert!(normalize_route_path("no-slash").is_err());
    assert!(normalize_route_path("/bad\x01").is_err());
    assert!(normalize_route_path("/bad\x7f").is_err());
    assert_eq!(normalize_route_path("///").expect("root"), "/");
    assert_eq!(normalize_route_path("/api/").expect("api"), "/api");
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(matches_segment_prefix("/api/v1", "/api"));
    assert!(!matches_segment_prefix("/apiv2", "/api"));
    assert!(!matches_segment_prefix("/other", "/api"));
    assert_eq!(method_to_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_to_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_to_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_to_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(method_to_bit(&Method::Connect), METHOD_BIT_CONNECT);
    assert_eq!(method_to_bit(&Method::Trace), METHOD_BIT_TRACE);
    assert_eq!(
        method_to_bit(&Method::Unknown("CUSTOM".to_owned())),
        METHOD_BIT_OTHER
    );
    assert_eq!(
        find_cookie_value(
            "theme=dark; xxxx=1; badcookie; lang = zh-Hans-CN ; other=1",
            "lang"
        ),
        Some("zh-Hans-CN")
    );
    assert_eq!(
        find_cookie_value("lang=\x01bad; lang=en\x7f; lang=fr-FR", "lang"),
        Some("fr-FR")
    );
    assert_eq!(find_cookie_value("lang=", "lang"), None);
    assert_eq!(find_cookie_value("a=1; b=2", "lang"), None);
    let mut resp: Response = Response::default();
    assert!(merge_vary_accept_language(&mut resp));
    assert_eq!(
        resp.try_get_header_back(VARY).as_deref(),
        Some("Accept-Language")
    );
    assert!(!merge_vary_accept_language(&mut resp));
    resp.set_header(VARY, "  ");
    assert!(merge_vary_accept_language(&mut resp));
    resp.set_header(VARY, "*");
    assert!(!merge_vary_accept_language(&mut resp));
    resp.set_header(VARY, "Accept-Encoding");
    assert!(merge_vary_accept_language(&mut resp));
    assert_eq!(
        resp.try_get_header_back(VARY).as_deref(),
        Some("Accept-Encoding, Accept-Language")
    );
    assert_eq!(format_template_args("plain text", &[]), "plain text");
    assert_eq!(
        format_template_args("plain text", &[("a", "1")]),
        "plain text"
    );
    assert_eq!(
        format_template_args("Hello {name}, {missing}, unclosed {x", &[("name", "Alice")]),
        "Hello Alice, {missing}, unclosed {x"
    );
    assert_eq!(
        format_template_args("Hi {name}!", &[("name", "Bob")]),
        "Hi Bob!"
    );
}

#[test]
fn test_i18n_config_validation_and_exclusions() {
    assert_eq!(
        I18nEngine::compile(I18nConfig::default().with_supported_locales(Vec::<String>::new()))
            .err(),
        Some(I18nError::EmptySupportedLocales)
    );
    assert_eq!(
        I18nEngine::compile(I18nConfig::default().with_source_order(Vec::new())).err(),
        Some(I18nError::EmptySourceOrder)
    );
    assert_eq!(
        I18nEngine::compile(I18nConfig::default().with_max_header_bytes(0)).err(),
        Some(I18nError::InvalidMaxHeaderBytes)
    );
    assert_eq!(
        I18nEngine::compile(I18nConfig::default().with_max_header_tokens(0)).err(),
        Some(I18nError::InvalidMaxHeaderTokens)
    );
    assert_eq!(
        I18nEngine::compile(
            I18nConfig::default().with_source_order([LocaleSource::Query, LocaleSource::Query])
        )
        .err(),
        Some(I18nError::DuplicateSource(LocaleSource::Query))
    );
    assert_eq!(
        I18nEngine::compile(I18nConfig::default().with_query_param("bad param")).err(),
        Some(I18nError::InvalidParamName("bad param".to_owned()))
    );
    assert_eq!(
        I18nEngine::compile(I18nConfig::default().with_cookie_name("")).err(),
        Some(I18nError::InvalidParamName(String::new()))
    );
    assert_eq!(
        I18nEngine::compile(I18nConfig::default().with_custom_header("bad header")).err(),
        Some(I18nError::InvalidHeaderName("bad header".to_owned()))
    );
    assert_eq!(
        I18nEngine::compile(I18nConfig::default().with_request_locale_header("")).err(),
        Some(I18nError::InvalidHeaderName(String::new()))
    );
    assert_eq!(
        I18nEngine::compile(I18nConfig::default().with_request_direction_header("x:bad")).err(),
        Some(I18nError::InvalidHeaderName("x:bad".to_owned()))
    );
    assert_eq!(
        I18nEngine::compile(I18nConfig::default().with_supported_locale("bad!")).err(),
        Some(I18nError::InvalidLocaleTag("bad!".to_owned()))
    );
    assert_eq!(
        I18nEngine::compile(I18nConfig::default().with_default_locale("bad!")).err(),
        Some(I18nError::InvalidLocaleTag("bad!".to_owned()))
    );
    assert_eq!(
        I18nEngine::compile(I18nConfig::default().with_default_locale("fr-FR")).err(),
        Some(I18nError::DefaultLocaleNotSupported("fr-FR".to_owned()))
    );
    assert_eq!(
        I18nEngine::compile(I18nConfig::default().with_excluded_path("noslash")).err(),
        Some(I18nError::InvalidPath("noslash".to_owned()))
    );
    assert_eq!(
        I18nEngine::compile(I18nConfig::default().with_excluded_prefix("noslash")).err(),
        Some(I18nError::InvalidPath("noslash".to_owned()))
    );
    let mut many_cfg: I18nConfig = I18nConfig::default()
        .with_supported_locales(["en-US", "en-us", "fr-FR"])
        .with_default_locale("en-US")
        .with_excluded_prefix("/internal")
        .with_excluded_method(Method::Options);
    for i in 0..10usize {
        many_cfg = many_cfg.with_excluded_path(format!("/skip-{i}"));
    }
    let engine_many: I18nEngine = I18nEngine::compile(many_cfg).expect("compile many");
    let mut req: Request = Request::default();
    req.set_method(Method::Options).set_path("/ok".to_owned());
    assert!(engine_many.resolve_request(&req).is_none());
    req.set_method(Method::Get).set_path("/skip-3".to_owned());
    assert!(engine_many.resolve_request(&req).is_none());
    req.set_method(Method::Get)
        .set_path("/internal/metrics".to_owned());
    assert!(engine_many.resolve_request(&req).is_none());
    req.set_method(Method::Get).set_path("/allowed".to_owned());
    assert!(engine_many.resolve_request(&req).is_some());
    let small_cfg: I18nConfig = I18nConfig::default().with_excluded_path("/healthz");
    let engine_small: I18nEngine = I18nEngine::compile(small_cfg).expect("compile small");
    req.set_path("/healthz".to_owned());
    assert!(engine_small.resolve_request(&req).is_none());
    req.set_path("/other".to_owned());
    assert!(engine_small.resolve_request(&req).is_some());
    let prefix_only_cfg: I18nConfig = I18nConfig::default().with_excluded_prefix("/admin");
    let engine_prefix: I18nEngine = I18nEngine::compile(prefix_only_cfg).expect("prefix only");
    req.set_path("/admin/panel".to_owned());
    assert!(engine_prefix.resolve_request(&req).is_none());
    req.set_path("/public".to_owned());
    assert!(engine_prefix.resolve_request(&req).is_some());
    let mut set_only_cfg: I18nConfig = I18nConfig::default();
    for i in 0..10usize {
        set_only_cfg = set_only_cfg.with_excluded_path(format!("/set-{i}"));
    }
    let engine_set_only: I18nEngine = I18nEngine::compile(set_only_cfg).expect("set only");
    req.set_path("/set-5".to_owned());
    assert!(engine_set_only.resolve_request(&req).is_none());
}

#[test]
fn test_i18n_negotiation_sources_tie_breaking_modes_and_telemetry() {
    let config: I18nConfig = I18nConfig::default()
        .with_supported_locales(["en-US", "en", "zh-Hans-CN", "zh-Hant-TW", "ar-SA", "fr-FR"])
        .with_default_locale("en-US")
        .with_max_header_bytes(128)
        .with_max_header_tokens(4)
        .with_excluded_path("/healthz");
    let engine: I18nEngine = I18nPlugin::compile(config).expect("compile");
    let exact: ResolvedLocale = engine
        .resolve_tag("zh_hans_cn", LocaleSource::Header)
        .expect("exact");
    assert_eq!(exact.get_tag(), "zh-Hans-CN");
    assert_eq!(exact.get_language(), "zh");
    assert_eq!(exact.try_get_script().as_deref(), Some("Hans"));
    assert_eq!(exact.try_get_region().as_deref(), Some("CN"));
    assert_eq!(exact.get_direction(), LocaleDirection::Ltr);
    assert_eq!(exact.get_match_kind(), LocaleMatchKind::Exact);
    let ls_match: ResolvedLocale = engine
        .resolve_tag("zh-Hans-SG", LocaleSource::Header)
        .expect("lang-script");
    assert_eq!(ls_match.get_tag(), "zh-Hans-CN");
    assert_eq!(ls_match.get_match_kind(), LocaleMatchKind::LanguageScript);
    let lr_match: ResolvedLocale = engine
        .resolve_tag("zh-Latn-TW", LocaleSource::Header)
        .expect("lang-region");
    assert_eq!(lr_match.get_tag(), "zh-Hant-TW");
    assert_eq!(lr_match.get_match_kind(), LocaleMatchKind::LanguageRegion);
    let base_exact: ResolvedLocale = engine
        .resolve_tag("en-GB", LocaleSource::Header)
        .expect("base exact");
    assert_eq!(base_exact.get_tag(), "en");
    assert_eq!(base_exact.get_match_kind(), LocaleMatchKind::BaseLanguage);
    let base_fallback: ResolvedLocale = engine
        .resolve_tag("fr-CA", LocaleSource::Header)
        .expect("base fallback");
    assert_eq!(base_fallback.get_tag(), "fr-FR");
    assert_eq!(
        base_fallback.get_match_kind(),
        LocaleMatchKind::BaseLanguage
    );
    assert!(engine.resolve_tag("de-DE", LocaleSource::Header).is_none());
    let al_best: ResolvedLocale = engine
        .resolve_accept_language("de-DE;q=0.9, fr-CA;q=0.8, ar-SA;q=0.8, zh-Hans-CN;q=0.0")
        .expect("accept-language");
    assert_eq!(al_best.get_tag(), "ar-SA");
    assert_eq!(al_best.get_direction(), LocaleDirection::Rtl);
    assert_eq!(al_best.get_quality(), 800);
    assert_eq!(al_best.get_match_kind(), LocaleMatchKind::Exact);
    let al_tie_idx: ResolvedLocale = engine
        .resolve_accept_language("fr-FR;q=0.7, en-US;q=0.7")
        .expect("tie idx");
    assert_eq!(al_tie_idx.get_tag(), "en-US");
    let al_higher_q: ResolvedLocale = engine
        .resolve_accept_language("en-US;q=0.5, fr-FR;q=0.9")
        .expect("higher q");
    assert_eq!(al_higher_q.get_tag(), "fr-FR");
    let al_lower_idx: ResolvedLocale = engine
        .resolve_accept_language("en-US;q=0.7, fr-FR;q=0.7, ar-SA;q=0.6")
        .expect("lower idx");
    assert_eq!(al_lower_idx.get_tag(), "en-US");
    let al_lower_rank: ResolvedLocale = engine
        .resolve_accept_language("ar-SA;q=0.8, fr-CA;q=0.8")
        .expect("lower rank");
    assert_eq!(al_lower_rank.get_tag(), "ar-SA");
    let mut ctx_fallthrough: Context = Context::default();
    ctx_fallthrough
        .get_mut_request()
        .set_path("/page".to_owned());
    let _: Option<VecDeque<String>> = ctx_fallthrough
        .get_mut_request()
        .get_mut_querys()
        .insert("lang".to_owned(), VecDeque::new());
    put_req_header(ctx_fallthrough.get_mut_request(), COOKIE, "other=1");
    put_req_header(ctx_fallthrough.get_mut_request(), "x-lang", "xx-YY");
    let res_ft1: ResolvedLocale = engine
        .resolve_request(ctx_fallthrough.get_request())
        .expect("fallthrough 1");
    assert_eq!(res_ft1.get_source(), LocaleSource::Default);
    put_req_query(ctx_fallthrough.get_mut_request(), "lang", "xx-YY");
    put_req_header(ctx_fallthrough.get_mut_request(), COOKIE, "lang=xx-YY");
    let res_ft2: ResolvedLocale = engine
        .resolve_request(ctx_fallthrough.get_request())
        .expect("fallthrough 2");
    assert_eq!(res_ft2.get_source(), LocaleSource::Default);
    let al_wild: ResolvedLocale = engine
        .resolve_accept_language("ja-JP;q=0.9, *;q=0.4")
        .expect("wildcard");
    assert_eq!(al_wild.get_tag(), "en-US");
    assert_eq!(al_wild.get_match_kind(), LocaleMatchKind::Fallback);
    assert_eq!(al_wild.get_quality(), 400);
    assert!(engine.resolve_accept_language("ja-JP;q=0.9").is_none());
    assert!(engine.resolve_accept_language(&"a".repeat(200)).is_none());
    let mut ctx_q: Context = Context::default();
    ctx_q.get_mut_request().set_path("/page".to_owned());
    put_req_query(ctx_q.get_mut_request(), "lang", "ar-SA");
    put_req_header(ctx_q.get_mut_request(), COOKIE, "lang=fr-FR");
    let res_q: ResolvedLocale = engine.apply_request(&mut ctx_q).expect("query");
    assert_eq!(res_q.get_source(), LocaleSource::Query);
    assert_eq!(res_q.get_tag(), "ar-SA");
    assert_eq!(
        ctx_q
            .get_request()
            .try_get_header_back("x-locale")
            .as_deref(),
        Some("ar-SA")
    );
    assert_eq!(
        ctx_q
            .get_request()
            .try_get_header_back("x-locale-direction")
            .as_deref(),
        Some("rtl")
    );
    assert!(engine.apply_response(&mut ctx_q));
    assert_eq!(
        ctx_q
            .get_response()
            .try_get_header_back(CONTENT_LANGUAGE)
            .as_deref(),
        Some("ar-SA")
    );
    assert_eq!(
        ctx_q.get_response().try_get_header_back(VARY).as_deref(),
        Some("Accept-Language")
    );
    assert!(!engine.apply_response(&mut ctx_q));
    let mut ctx_c: Context = Context::default();
    ctx_c.get_mut_request().set_path("/page".to_owned());
    put_req_header(ctx_c.get_mut_request(), COOKIE, "a=1; lang=fr-FR");
    let res_c: ResolvedLocale = engine.apply_request(&mut ctx_c).expect("cookie");
    assert_eq!(res_c.get_source(), LocaleSource::Cookie);
    assert_eq!(res_c.get_tag(), "fr-FR");
    let mut ctx_h: Context = Context::default();
    ctx_h.get_mut_request().set_path("/page".to_owned());
    put_req_header(ctx_h.get_mut_request(), "x-lang", "zh-Hans-CN");
    let res_h: ResolvedLocale = engine.apply_request(&mut ctx_h).expect("header");
    assert_eq!(res_h.get_source(), LocaleSource::Header);
    assert_eq!(res_h.get_tag(), "zh-Hans-CN");
    let mut ctx_al: Context = Context::default();
    ctx_al.get_mut_request().set_path("/page".to_owned());
    put_req_header(
        ctx_al.get_mut_request(),
        ACCEPT_LANGUAGE,
        "en-US;q=bad, , fr-FR;q=0.9",
    );
    let res_al: ResolvedLocale = engine.apply_request(&mut ctx_al).expect("al");
    assert_eq!(res_al.get_source(), LocaleSource::AcceptLanguage);
    assert_eq!(res_al.get_tag(), "fr-FR");
    let mut ctx_tok: Context = Context::default();
    ctx_tok.get_mut_request().set_path("/page".to_owned());
    put_req_header(
        ctx_tok.get_mut_request(),
        ACCEPT_LANGUAGE,
        "ja, ko, de, es, pt",
    );
    let res_def: ResolvedLocale = engine.apply_request(&mut ctx_tok).expect("default");
    assert_eq!(res_def.get_source(), LocaleSource::Default);
    assert_eq!(res_def.get_tag(), "en-US");
    let mut ctx_skip: Context = Context::default();
    ctx_skip.get_mut_request().set_path("/healthz".to_owned());
    assert!(engine.apply_request(&mut ctx_skip).is_none());
    assert!(!engine.apply_response(&mut ctx_skip));
    let snap: I18nMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_evaluated(), 6);
    assert_eq!(snap.get_resolved_query(), 1);
    assert_eq!(snap.get_resolved_cookie(), 1);
    assert_eq!(snap.get_resolved_header(), 1);
    assert_eq!(snap.get_resolved_accept_language(), 1);
    assert_eq!(snap.get_resolved_default(), 1);
    assert_eq!(snap.get_skipped(), 1);
    assert_eq!(snap.get_invalid_headers(), 2);
    assert_eq!(snap.get_response_headers_applied(), 1);
    let monitor_cfg: I18nConfig = I18nConfig::default()
        .with_mode(I18nMode::Monitor)
        .with_source_order([LocaleSource::Default])
        .with_propagate_request_headers(false)
        .with_set_content_language(false)
        .with_inject_vary(false);
    let monitor_engine: I18nEngine = I18nEngine::compile(monitor_cfg).expect("monitor");
    let mut ctx_mon: Context = Context::default();
    ctx_mon.get_mut_request().set_path("/page".to_owned());
    let mon_res: ResolvedLocale = monitor_engine.apply_request(&mut ctx_mon).expect("mon");
    assert_eq!(mon_res.get_source(), LocaleSource::Default);
    assert!(
        ctx_mon
            .get_request()
            .try_get_header_back("x-locale")
            .is_none()
    );
    assert!(!monitor_engine.apply_response(&mut ctx_mon));
    assert_eq!(I18nPlugin::locale(&ctx_mon), Some(mon_res));
    let enforce_no_prop: I18nEngine = I18nEngine::compile(
        I18nConfig::default()
            .with_propagate_request_headers(false)
            .with_set_content_language(false)
            .with_inject_vary(false),
    )
    .expect("no prop");
    let mut ctx_np: Context = Context::default();
    ctx_np.get_mut_request().set_path("/p".to_owned());
    assert!(enforce_no_prop.apply_request(&mut ctx_np).is_some());
    assert!(
        ctx_np
            .get_request()
            .try_get_header_back("x-locale")
            .is_none()
    );
    assert!(!enforce_no_prop.apply_response(&mut ctx_np));
    let vary_only: I18nEngine = I18nEngine::compile(
        I18nConfig::default()
            .with_set_content_language(false)
            .with_inject_vary(true),
    )
    .expect("vary only");
    assert!(vary_only.apply_response(&mut ctx_np));
    assert!(
        ctx_np
            .get_response()
            .try_get_header_back(CONTENT_LANGUAGE)
            .is_none()
    );
    let cl_only: I18nEngine = I18nEngine::compile(
        I18nConfig::default()
            .with_set_content_language(true)
            .with_inject_vary(false),
    )
    .expect("cl only");
    assert!(cl_only.apply_response(&mut ctx_np));
    assert_eq!(
        ctx_np
            .get_response()
            .try_get_header_back(CONTENT_LANGUAGE)
            .as_deref(),
        Some("en")
    );
}

#[test]
fn test_i18n_catalog_fallback_chain_and_formatting() {
    assert!(I18nCatalogBuilder::new("bad!").build().is_err());
    assert!(
        I18nCatalogBuilder::new("en-US")
            .insert("bad!", "k", "v")
            .build()
            .is_err()
    );
    let catalog_plain_def: I18nCatalog = I18nCatalogBuilder::new("en")
        .insert("en", "k", "v")
        .build()
        .expect("plain default");
    assert_eq!(catalog_plain_def.translate("en", "k"), Some("v"));
    let catalog_script_def: I18nCatalog = I18nCatalogBuilder::new("zh-Hans-CN")
        .insert("zh-Hans-CN", "k", "v")
        .build()
        .expect("script default");
    assert_eq!(catalog_script_def.translate("zh-Hans-CN", "k"), Some("v"));
    let catalog: I18nCatalog = I18nCatalogBuilder::new("en-US")
        .insert("en-US", "hello", "Hello {name}")
        .insert("en-US", "only_default", "Fallback")
        .insert_many("en", [("hello", "Hi {name}"), ("en_base", "English Base")])
        .insert("zh-Hans", "script_key", "Simplified Script")
        .insert("zh-CN", "region_key", "China Region")
        .insert("zh-Hans-CN", "hello", "Ni hao {name}")
        .insert("fr-FR", "hello", "Bonjour {name}")
        .insert("es-ES", "only_es", "Hola")
        .build()
        .expect("build catalog");
    assert_eq!(catalog.locale_count(), 7);
    assert_eq!(catalog.key_count("en-US"), 2);
    assert_eq!(catalog.key_count("unknown"), 0);
    assert_eq!(catalog.key_count("bad!"), 0);
    assert_eq!(
        catalog.translate("zh-Hans-CN", "hello"),
        Some("Ni hao {name}")
    );
    assert_eq!(
        catalog.translate("zh-Hans-CN", "script_key"),
        Some("Simplified Script")
    );
    assert_eq!(
        catalog.translate("zh-Hans-CN", "region_key"),
        Some("China Region")
    );
    assert_eq!(
        catalog.translate("zh-Hans-CN", "only_default"),
        Some("Fallback")
    );
    assert_eq!(
        catalog.translate("zh-Hans-SG", "script_key"),
        Some("Simplified Script")
    );
    assert_eq!(
        catalog.translate("zh-Latn-CN", "region_key"),
        Some("China Region")
    );
    assert_eq!(
        catalog.translate("zh-Arab-XY", "only_default"),
        Some("Fallback")
    );
    assert_eq!(
        catalog.translate("zh-Arab", "only_default"),
        Some("Fallback")
    );
    assert_eq!(
        catalog.translate("en-Latn", "en_base"),
        Some("English Base")
    );
    assert_eq!(catalog.translate("en-GB", "en_base"), Some("English Base"));
    assert_eq!(catalog.translate("fr-CA", "hello"), Some("Bonjour {name}"));
    assert_eq!(catalog.translate("ja-JP", "only_default"), Some("Fallback"));
    assert_eq!(catalog.translate("bad!", "only_default"), Some("Fallback"));
    assert_eq!(catalog.translate("en-US", "missing"), None);
    assert_eq!(
        catalog.translate_or("en-US", "missing", "default_text"),
        "default_text"
    );
    assert_eq!(
        catalog.format("zh-Hans-CN", "hello", &[("name", "Hyperlane")]),
        Some("Ni hao Hyperlane".to_owned())
    );
    assert_eq!(catalog.format("en-US", "missing", &[]), None);
    let engine: I18nEngine = I18nEngine::compile(
        I18nConfig::default()
            .with_supported_locales(["en-US", "zh-Hans-CN"])
            .with_default_locale("en-US"),
    )
    .expect("compile");
    let resolved: ResolvedLocale = engine
        .resolve_tag("zh-Hans-CN", LocaleSource::Query)
        .expect("resolved");
    assert_eq!(
        catalog.translate_for(&resolved, "hello"),
        Some("Ni hao {name}")
    );
}

#[test]
fn test_i18n_global_plugin_and_hooks_lifecycle() {
    let rt: Runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let (mut stream, _client): (Stream, TcpStream) = make_stream_pair(&rt);
    assert!(I18nPlugin::get().is_none());
    assert!(I18nPlugin::metrics().is_none());
    let mut ctx_uninit: Context = Context::default();
    ctx_uninit.get_mut_request().set_path("/items".to_owned());
    assert_eq!(
        I18nRequestHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert_eq!(
        I18nResponseHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    rt.block_on(async {
        let req_hook: I18nRequestHook = I18nRequestHook::new(&mut stream, &mut ctx_uninit).await;
        assert_eq!(
            req_hook.handle(&mut stream, &mut ctx_uninit).await,
            Status::Continue
        );
        let resp_hook: I18nResponseHook = I18nResponseHook::new(&mut stream, &mut ctx_uninit).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut ctx_uninit).await,
            Status::Continue
        );
    });
    let invalid_i18n_cfg: I18nConfig =
        I18nConfig::default().with_supported_locales(Vec::<String>::new());
    assert!(I18nPlugin::init(invalid_i18n_cfg).is_err());
    let installed: I18nEngine = I18nPlugin::init(
        I18nConfig::default()
            .with_supported_locales(["en-US", "fr-FR"])
            .with_default_locale("en-US"),
    )
    .expect("init global");
    assert_eq!(
        I18nPlugin::init(I18nConfig::default()).err(),
        Some(I18nError::AlreadyInitialized)
    );
    assert!(I18nPlugin::get().is_some());
    let mut ctx_sync: Context = Context::default();
    ctx_sync.get_mut_request().set_path("/items".to_owned());
    put_req_header(
        ctx_sync.get_mut_request(),
        ACCEPT_LANGUAGE,
        "fr-FR, en;q=0.5",
    );
    assert_eq!(
        I18nRequestHook::try_handle_sync(&mut stream, &mut ctx_sync),
        Some(Status::Continue)
    );
    assert_eq!(
        I18nPlugin::locale(&ctx_sync)
            .expect("locale")
            .get_tag()
            .as_str(),
        "fr-FR"
    );
    assert_eq!(
        I18nResponseHook::try_handle_sync(&mut stream, &mut ctx_sync),
        Some(Status::Continue)
    );
    assert_eq!(
        ctx_sync
            .get_response()
            .try_get_header_back(CONTENT_LANGUAGE)
            .as_deref(),
        Some("fr-FR")
    );
    let mut ctx_async: Context = Context::default();
    ctx_async.get_mut_request().set_path("/items".to_owned());
    rt.block_on(async {
        let req_hook: I18nRequestHook = I18nRequestHook::new(&mut stream, &mut ctx_async).await;
        assert_eq!(
            req_hook.handle(&mut stream, &mut ctx_async).await,
            Status::Continue
        );
        let resp_hook: I18nResponseHook = I18nResponseHook::new(&mut stream, &mut ctx_async).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut ctx_async).await,
            Status::Continue
        );
    });
    let snap: I18nMetricsSnapshot = I18nPlugin::metrics().expect("metrics");
    assert_eq!(snap.get_evaluated(), installed.metrics().get_evaluated());
    assert_eq!(snap.get_evaluated(), 2);
    assert_eq!(snap.get_response_headers_applied(), 2);

    let mut ctx_q_half: Context = Context::default();
    ctx_q_half.get_mut_request().set_path("/items".to_owned());
    put_req_header(ctx_q_half.get_mut_request(), ACCEPT_LANGUAGE, "fr-FR;q=0.5");
    assert_eq!(
        I18nRequestHook::try_handle_sync(&mut stream, &mut ctx_q_half),
        Some(Status::Continue)
    );
    assert_eq!(
        I18nPlugin::locale(&ctx_q_half)
            .expect("locale")
            .get_quality(),
        500
    );
}

#[test]
fn wave9_i18n_slot_reuse_and_long_vary() {
    let engine: I18nEngine = I18nEngine::compile(
        I18nConfig::default()
            .with_supported_locales(["en-US", "fr-FR"])
            .with_default_locale("en-US")
            .with_propagate_request_headers(true),
    )
    .expect("engine");
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/docs".to_owned());
    put_req_header(ctx.get_mut_request(), ACCEPT_LANGUAGE, "fr-FR");
    assert_eq!(
        engine
            .apply_request(&mut ctx)
            .expect("first")
            .get_tag()
            .as_str(),
        "fr-FR"
    );
    assert_eq!(
        engine
            .apply_request(&mut ctx)
            .expect("same")
            .get_tag()
            .as_str(),
        "fr-FR"
    );
    put_req_header(ctx.get_mut_request(), ACCEPT_LANGUAGE, "en-US");
    assert_eq!(
        engine
            .apply_request(&mut ctx)
            .expect("diff")
            .get_tag()
            .as_str(),
        "en-US"
    );
    let mut multi: VecDeque<String> = VecDeque::new();
    multi.push_back("a".to_owned());
    multi.push_back("b".to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(DEFAULT_REQUEST_LOCALE_HEADER.to_owned(), multi);
    assert_eq!(
        engine
            .apply_request(&mut ctx)
            .expect("multi")
            .get_tag()
            .as_str(),
        "en-US"
    );
    let long_vary: String = (0..20)
        .map(|i: usize| format!("X-Custom-Vary-Header-{i:02}"))
        .collect::<Vec<String>>()
        .join(", ");
    assert!(long_vary.len() > 256);
    ctx.get_mut_response().set_header(VARY, long_vary.as_str());
    assert!(engine.apply_response(&mut ctx));
    assert!(
        ctx.get_response()
            .try_get_header_back(VARY)
            .expect("vary")
            .ends_with(", Accept-Language")
    );

    let mut big_cat_builder: I18nCatalogBuilder = I18nCatalogBuilder::new("en-US");
    let many_locales: [&str; 18] = [
        "en-US", "fr-FR", "de-DE", "es-ES", "it-IT", "pt-BR", "nl-NL", "sv-SE", "da-DK", "fi-FI",
        "nb-NO", "pl-PL", "cs-CZ", "hu-HU", "ro-RO", "ja-JP", "ko-KR", "zh-CN",
    ];
    for loc in many_locales {
        big_cat_builder = big_cat_builder.insert(loc, "hi", loc);
    }
    let big_cat: I18nCatalog = big_cat_builder.build().expect("big catalog");
    assert_eq!(big_cat.translate("zh-CN", "hi"), Some("zh-CN"));

    let mut ctx_single_empty: Context = Context::default();
    ctx_single_empty
        .get_mut_request()
        .set_path("/docs".to_owned());
    put_req_header(ctx_single_empty.get_mut_request(), ACCEPT_LANGUAGE, "   ");
    assert_eq!(
        engine
            .apply_request(&mut ctx_single_empty)
            .unwrap()
            .get_tag(),
        "en-US"
    );
    let mut ctx_single_star: Context = Context::default();
    ctx_single_star
        .get_mut_request()
        .set_path("/docs".to_owned());
    put_req_header(ctx_single_star.get_mut_request(), ACCEPT_LANGUAGE, "*");
    assert_eq!(
        engine
            .apply_request(&mut ctx_single_star)
            .unwrap()
            .get_tag(),
        "en-US"
    );
    let mut ctx_single_miss: Context = Context::default();
    ctx_single_miss
        .get_mut_request()
        .set_path("/docs".to_owned());
    put_req_header(
        ctx_single_miss.get_mut_request(),
        ACCEPT_LANGUAGE,
        "zh-Hans-CN-x-custom-long",
    );
    assert_eq!(
        engine
            .apply_request(&mut ctx_single_miss)
            .unwrap()
            .get_tag(),
        "en-US"
    );
    let mut ctx_long_multi: Context = Context::default();
    ctx_long_multi
        .get_mut_request()
        .set_path("/docs".to_owned());
    put_req_header(
        ctx_long_multi.get_mut_request(),
        ACCEPT_LANGUAGE,
        "de-DE, fr-FR;q=0.9, en-US;q=0.8, ja-JP;q=0.5",
    );
    assert_eq!(
        engine.apply_request(&mut ctx_long_multi).unwrap().get_tag(),
        "fr-FR"
    );

    let large_engine: I18nEngine = I18nEngine::compile(
        I18nConfig::default()
            .with_supported_locales([
                "en-US",
                "fr-FR",
                "de-DE",
                "es-ES",
                "it-IT",
                "pt-BR",
                "nl-NL",
                "sv-SE",
                "da-DK",
                "fi-FI",
                "nb-NO",
                "pl-PL",
                "cs-CZ",
                "hu-HU",
                "ro-RO",
                "ja-JP",
                "ko-KR",
                "zh-Hans-CN",
            ])
            .with_default_locale("en-US"),
    )
    .expect("large engine");
    let mut ctx_large: Context = Context::default();
    ctx_large.get_mut_request().set_path("/docs".to_owned());
    put_req_header(ctx_large.get_mut_request(), ACCEPT_LANGUAGE, "zh-Hans-CN");
    assert_eq!(
        large_engine
            .apply_request(&mut ctx_large)
            .unwrap()
            .get_tag(),
        "zh-Hans-CN"
    );
    put_req_header(ctx_large.get_mut_request(), ACCEPT_LANGUAGE, "zh-Hans-TW");
    assert_eq!(
        large_engine
            .apply_request(&mut ctx_large)
            .unwrap()
            .get_tag(),
        "zh-Hans-CN"
    );
    put_req_header(ctx_large.get_mut_request(), ACCEPT_LANGUAGE, "pt-BR");
    assert_eq!(
        large_engine
            .apply_request(&mut ctx_large)
            .unwrap()
            .get_tag(),
        "pt-BR"
    );
    put_req_header(ctx_large.get_mut_request(), ACCEPT_LANGUAGE, "fr-CA");
    assert_eq!(
        large_engine
            .apply_request(&mut ctx_large)
            .unwrap()
            .get_tag(),
        "fr-FR"
    );
    put_req_header(ctx_large.get_mut_request(), ACCEPT_LANGUAGE, "xx-YY");
    assert_eq!(
        large_engine
            .apply_request(&mut ctx_large)
            .unwrap()
            .get_tag(),
        "en-US"
    );
    assert!(parse_bcp47_tag("abcdefghi-us").is_err());
    assert!(parse_bcp47_tag("en-").is_err());

    let mut many_ex_cfg: I18nConfig = I18nConfig::default()
        .with_supported_locales(["en-US", "fr-FR"])
        .with_default_locale("en-US")
        .with_excluded_path("/")
        .with_excluded_prefix("/admin");
    for i in 0..10usize {
        many_ex_cfg = many_ex_cfg.with_excluded_path(format!("/skip-{i:02}"));
    }
    let many_ex_eng: I18nEngine = I18nEngine::compile(many_ex_cfg).unwrap();
    assert!(many_ex_eng.inner.is_excluded("/", &Method::Get));
    assert!(!many_ex_eng.inner.is_excluded("x", &Method::Get));
    assert!(many_ex_eng.inner.is_excluded("/skip-03", &Method::Get));
    assert!(!many_ex_eng.inner.is_excluded("/skip-99", &Method::Get));
    assert!(!many_ex_eng.inner.is_excluded("/zzzzzzz", &Method::Get));
    assert!(many_ex_eng.inner.is_excluded("/admin/x", &Method::Get));
    assert!(!many_ex_eng.inner.is_excluded("/admin2", &Method::Get));
    assert!(!many_ex_eng.inner.is_excluded("/other", &Method::Get));
    let small_ex_eng: I18nEngine = I18nEngine::compile(
        I18nConfig::default()
            .with_supported_locales(["en-US", "fr-FR"])
            .with_default_locale("en-US")
            .with_excluded_path("/ab")
            .with_excluded_path("/skip1")
            .with_excluded_path("/abcdef")
            .with_excluded_prefix("/internal")
            .with_excluded_prefix("/ok")
            .with_excluded_prefix("/longer-prefix"),
    )
    .unwrap();
    assert!(small_ex_eng.inner.is_excluded("/skip1", &Method::Get));
    assert!(!small_ex_eng.inner.is_excluded("/skip2", &Method::Get));
    assert!(!small_ex_eng.inner.is_excluded("/abcd", &Method::Get));
    assert!(small_ex_eng.inner.is_excluded("/ok/1", &Method::Get));
    assert!(small_ex_eng.inner.match_tag_bytes(b"").is_none());
    assert!(
        small_ex_eng
            .inner
            .match_tag_bytes(&[b'a'; MAX_BCP47_TAG_BYTES + 1])
            .is_none()
    );
    let root_pfx_eng: I18nEngine = I18nEngine::compile(
        I18nConfig::default()
            .with_supported_locales(["en-US", "fr-FR"])
            .with_default_locale("en-US")
            .with_excluded_prefix("/"),
    )
    .unwrap();
    assert!(root_pfx_eng.inner.is_excluded("/anything", &Method::Get));
    let mut ctx_lower_tag: Context = Context::default();
    ctx_lower_tag.get_mut_request().set_path("/docs".to_owned());
    put_req_header(ctx_lower_tag.get_mut_request(), ACCEPT_LANGUAGE, "fr-fr");
    assert_eq!(
        engine.apply_request(&mut ctx_lower_tag).unwrap().get_tag(),
        "fr-FR"
    );

    let mut req_large: Request = Request::default();
    for i in 0..20usize {
        put_req_header(&mut req_large, &format!("x-h-{i}"), "v");
    }
    assert_eq!(
        last_header_value(req_large.get_headers(), "x-h-1"),
        Some("v")
    );
    assert_eq!(
        last_header_value(req_large.get_headers(), "x-missing"),
        None
    );
    set_request_header(&mut req_large, "x-h-1", "v2");
    set_request_header(&mut req_large, "x-new", "nv");
    assert_eq!(
        last_header_value(req_large.get_headers(), "x-h-1"),
        Some("v2")
    );
    assert_eq!(
        last_header_value(req_large.get_headers(), "x-new"),
        Some("nv")
    );

    let mut r_empty_none: Response = Response::default();
    assert!(!apply_i18n_response_headers(&mut r_empty_none, None, false));
    let mut r_empty_cl: Response = Response::default();
    assert!(apply_i18n_response_headers(
        &mut r_empty_cl,
        Some("en-US"),
        false
    ));
    let mut r_empty_v: Response = Response::default();
    assert!(apply_i18n_response_headers(&mut r_empty_v, None, true));

    let mut r_compact_both_present: Response = Response::default();
    r_compact_both_present
        .set_header(CONTENT_LANGUAGE, "fr-FR")
        .set_header(VARY, "Accept-Language");
    assert!(!apply_i18n_response_headers(
        &mut r_compact_both_present,
        Some("en-US"),
        true
    ));
    let mut r_compact_star: Response = Response::default();
    r_compact_star.set_header(VARY, "*");
    assert!(apply_i18n_response_headers(
        &mut r_compact_star,
        Some("en-US"),
        true
    ));
    let mut r_compact_ws: Response = Response::default();
    r_compact_ws.set_header(VARY, "   ");
    assert!(apply_i18n_response_headers(
        &mut r_compact_ws,
        Some("en-US"),
        true
    ));
    let mut r_compact_padded: Response = Response::default();
    r_compact_padded.get_mut_headers().insert(
        VARY.to_owned(),
        VecDeque::from(["Origin".to_owned(), "  Accept-Encoding  ".to_owned()]),
    );
    assert!(apply_i18n_response_headers(
        &mut r_compact_padded,
        None,
        true
    ));
    assert_eq!(
        r_compact_padded.try_get_header_back(VARY).as_deref(),
        Some("Accept-Encoding, Accept-Language")
    );
    let mut r_compact_empty_dq: Response = Response::default();
    r_compact_empty_dq
        .get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    assert!(apply_i18n_response_headers(
        &mut r_compact_empty_dq,
        None,
        true
    ));
    let mut r_compact_only_cl: Response = Response::default();
    r_compact_only_cl.set_header("x-a", "1");
    assert!(apply_i18n_response_headers(
        &mut r_compact_only_cl,
        Some("en-US"),
        false
    ));
    let mut r_compact_only_v: Response = Response::default();
    r_compact_only_v.set_header("x-a", "1");
    assert!(apply_i18n_response_headers(
        &mut r_compact_only_v,
        None,
        true
    ));
    let mut r_compact_both_new: Response = Response::default();
    r_compact_both_new.set_header("x-a", "1");
    assert!(apply_i18n_response_headers(
        &mut r_compact_both_new,
        Some("en-US"),
        true
    ));

    let mut r_large: Response = Response::default();
    for i in 0..20usize {
        r_large.set_header(format!("x-r-{i}"), "1");
    }
    assert!(apply_i18n_response_headers(
        &mut r_large,
        Some("en-US"),
        true
    ));
    assert!(!apply_i18n_response_headers(
        &mut r_large,
        Some("en-US"),
        true
    ));
    assert!(!apply_i18n_response_headers(
        &mut r_large,
        Some("en-US"),
        false
    ));
    let mut r_large_v: Response = Response::default();
    for i in 0..20usize {
        r_large_v.set_header(format!("x-r-{i}"), "1");
    }
    r_large_v.set_header(VARY, "Accept-Encoding");
    assert!(apply_i18n_response_headers(&mut r_large_v, None, true));
    let mut r_large_ws: Response = Response::default();
    for i in 0..20usize {
        r_large_ws.set_header(format!("x-rw-{i}"), "1");
    }
    r_large_ws.set_header(VARY, "   ");
    assert!(apply_i18n_response_headers(&mut r_large_ws, None, true));
    let mut r_large_long: Response = Response::default();
    for i in 0..20usize {
        r_large_long.set_header(format!("x-rl-{i}"), "1");
    }
    r_large_long.set_header(VARY, "X-".repeat(VARY_STACK_MERGE_CAP));
    assert!(apply_i18n_response_headers(&mut r_large_long, None, true));

    let mut ctx_attr_large: Context = Context::default();
    let mut tag_buf: [MaybeUninit<u8>; MAX_BCP47_TAG_BYTES] =
        [const { MaybeUninit::uninit() }; MAX_BCP47_TAG_BYTES];
    assert!(read_resolved_locale_tag_stack(&ctx_attr_large, &mut tag_buf).is_none());
    assert!(read_resolved_locale(&ctx_attr_large).is_none());
    ctx_attr_large.set_attribute("other", 1u8);
    assert!(read_resolved_locale_tag_stack(&ctx_attr_large, &mut tag_buf).is_none());
    assert!(read_resolved_locale(&ctx_attr_large).is_none());
    for i in 0..20usize {
        ctx_attr_large.set_attribute(format!("k-{i}"), i);
    }
    assert!(read_resolved_locale_tag_stack(&ctx_attr_large, &mut tag_buf).is_none());
    assert!(read_resolved_locale(&ctx_attr_large).is_none());
    let arc_loc: ArcAnySendSync = Arc::new(ResolvedLocale {
        tag: "en-US".to_owned(),
        language: "en".to_owned(),
        script: None,
        region: Some("US".to_owned()),
        direction: LocaleDirection::Ltr,
        source: LocaleSource::Default,
        match_kind: LocaleMatchKind::Fallback,
        quality: 1000,
    });
    store_resolved_locale_arc(&mut ctx_attr_large, Arc::clone(&arc_loc));
    store_resolved_locale_arc(&mut ctx_attr_large, Arc::clone(&arc_loc));
    assert_eq!(
        read_resolved_locale_tag_stack(&ctx_attr_large, &mut tag_buf),
        Some("en-US")
    );
    assert_eq!(
        read_resolved_locale(&ctx_attr_large).unwrap().get_tag(),
        "en-US"
    );
}
