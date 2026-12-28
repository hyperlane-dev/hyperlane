use super::*;

fn set_req_header(ctx: &mut Context, key: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::new();
    vals.push_back(value.to_owned());
    ctx.get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), vals);
}

fn make_ctx(method: Method, path: &str, version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(method)
        .set_path(path.to_owned())
        .set_version(version);
    ctx
}

async fn make_connected_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client_fut: JoinHandle<io::Result<TcpStream>> = spawn(TcpStream::connect(addr));
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let client_tcp: TcpStream = client_fut.await.unwrap().unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client_tcp)
}

#[test]
fn simd_delimiter_and_qvalue_parsing_full_coverage() {
    assert_eq!(find_byte_simd(b"short,tail", b','), Some(5));
    assert_eq!(find_byte_simd(b"no-comma-here", b','), None);
    let long_hit: &[u8] = b"0123456789abcdef,0123456789abcdef";
    assert_eq!(find_byte_simd(long_hit, b','), Some(16));
    let long_first_chunk: &[u8] = b"012345,789abcdef0123456789abcdef";
    assert_eq!(find_byte_simd(long_first_chunk, b','), Some(6));
    let long_tail_hit: &[u8] = b"0123456789abcdef0123456789abcdef,x";
    assert_eq!(find_byte_simd(long_tail_hit, b','), Some(32));
    let long_miss: &[u8] = b"0123456789abcdef0123456789abcdefxyz";
    assert_eq!(find_byte_simd(long_miss, b','), None);
    assert_eq!(trim_ows(b" \t abc \t "), b"abc");
    assert_eq!(trim_ows(b"   "), b"");
    assert_eq!(parse_qvalue(b"1"), Some(1000));
    assert_eq!(parse_qvalue(b"1."), Some(1000));
    assert_eq!(parse_qvalue(b"1.0"), Some(1000));
    assert_eq!(parse_qvalue(b"1.000"), Some(1000));
    assert_eq!(parse_qvalue(b"1.001"), None);
    assert_eq!(parse_qvalue(b"1.0000"), None);
    assert_eq!(parse_qvalue(b"1x"), None);
    assert_eq!(parse_qvalue(b"0"), Some(0));
    assert_eq!(parse_qvalue(b"0."), Some(0));
    assert_eq!(parse_qvalue(b"0.5"), Some(500));
    assert_eq!(parse_qvalue(b"0.75"), Some(750));
    assert_eq!(parse_qvalue(b"0.123"), Some(123));
    assert_eq!(parse_qvalue(b"0.1234"), None);
    assert_eq!(parse_qvalue(b"0.1a"), None);
    assert_eq!(parse_qvalue(b"0x"), None);
    assert_eq!(parse_qvalue(b"2"), None);
    assert_eq!(parse_qvalue(b""), None);
    assert_eq!(
        parse_weighted_token(b"application/json").unwrap(),
        (&b"application/json"[..], 1000)
    );
    assert_eq!(
        parse_weighted_token(b"application/json; charset=utf-8; Q=0.8; level=1").unwrap(),
        (&b"application/json"[..], 800)
    );
    assert_eq!(
        parse_weighted_token(b"text/html; level=2; flag").unwrap(),
        (&b"text/html"[..], 1000)
    );
    assert!(parse_weighted_token(b"text/html; q=bad").is_err());
    assert_eq!(method_to_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_to_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_to_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_to_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(method_to_bit(&Method::Trace), METHOD_BIT_OTHER);
}

#[test]
fn compilation_validation_and_error_display_full_coverage() {
    assert_eq!(NegotiationDimension::MediaType.to_string(), "media-type");
    assert_eq!(NegotiationDimension::Language.to_string(), "language");
    assert_eq!(NegotiationDimension::Encoding.to_string(), "encoding");
    assert_eq!(NegotiationDimension::Charset.to_string(), "charset");
    assert!(!NegotiationError::EmptyProfile.to_string().is_empty());
    assert!(
        !NegotiationError::InvalidPath("bad".to_owned())
            .to_string()
            .is_empty()
    );
    assert!(
        !NegotiationError::DuplicatePath("/a".to_owned())
            .to_string()
            .is_empty()
    );
    assert!(
        !NegotiationError::InvalidOffer {
            dimension: NegotiationDimension::MediaType,
            value: "bad".to_owned(),
        }
        .to_string()
        .is_empty()
    );
    assert!(!NegotiationError::TooManyOffers(33).to_string().is_empty());
    assert!(!NegotiationError::AlreadyInitialized.to_string().is_empty());
    let empty_cfg: ContentNegotiationConfig =
        ContentNegotiationConfig::default().with_exact_profile(NegotiationProfile::for_path("/a"));
    assert_eq!(
        ContentNegotiationEngine::compile(empty_cfg).err(),
        Some(NegotiationError::EmptyProfile)
    );
    let bad_path_cfg: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_exact_profile(
            NegotiationProfile::for_path("no-slash").with_media_types(["text/plain"]),
        );
    assert!(matches!(
        ContentNegotiationEngine::compile(bad_path_cfg),
        Err(NegotiationError::InvalidPath(_))
    ));
    let ctl_path_cfg: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_exact_profile(
            NegotiationProfile::for_path("/a\r\nb").with_media_types(["text/plain"]),
        );
    assert!(matches!(
        ContentNegotiationEngine::compile(ctl_path_cfg),
        Err(NegotiationError::InvalidPath(_))
    ));
    let del_path_cfg: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_prefix_profile(
            NegotiationProfile::for_path("/a\x7fb").with_media_types(["text/plain"]),
        );
    assert!(matches!(
        ContentNegotiationEngine::compile(del_path_cfg),
        Err(NegotiationError::InvalidPath(_))
    ));
    let dup_exact: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_exact_profile(NegotiationProfile::for_path("/api/").with_media_types(["text/plain"]))
        .with_exact_profile(NegotiationProfile::for_path("/api").with_media_types(["text/html"]));
    assert!(matches!(
        ContentNegotiationEngine::compile(dup_exact),
        Err(NegotiationError::DuplicatePath(_))
    ));
    let dup_prefix: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_prefix_profile(NegotiationProfile::for_path("/v1/").with_media_types(["text/plain"]))
        .with_prefix_profile(NegotiationProfile::for_path("/v1").with_media_types(["text/html"]));
    assert!(matches!(
        ContentNegotiationEngine::compile(dup_prefix),
        Err(NegotiationError::DuplicatePath(_))
    ));
    let too_many_offers: Vec<String> = (0..=MAX_OFFERS_PER_DIMENSION)
        .map(|i: usize| format!("text/t{i}"))
        .collect();
    let too_many_cfg: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_default_profile(NegotiationProfile::default().with_media_types(too_many_offers));
    assert!(matches!(
        ContentNegotiationEngine::compile(too_many_cfg),
        Err(NegotiationError::TooManyOffers(_))
    ));
    for bad_media in [
        "noslash",
        "*/json",
        "text/*",
        "bad type/json",
        "text/bad sub",
    ] {
        let cfg: ContentNegotiationConfig = ContentNegotiationConfig::default()
            .with_default_profile(NegotiationProfile::default().with_media_types([bad_media]));
        assert!(matches!(
            ContentNegotiationEngine::compile(cfg),
            Err(NegotiationError::InvalidOffer {
                dimension: NegotiationDimension::MediaType,
                ..
            })
        ));
    }
    let bad_lang: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_default_profile(NegotiationProfile::default().with_languages(["*"]));
    assert!(matches!(
        ContentNegotiationEngine::compile(bad_lang),
        Err(NegotiationError::InvalidOffer {
            dimension: NegotiationDimension::Language,
            ..
        })
    ));
    let bad_enc: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_default_profile(NegotiationProfile::default().with_encodings(["bad enc"]));
    assert!(matches!(
        ContentNegotiationEngine::compile(bad_enc),
        Err(NegotiationError::InvalidOffer {
            dimension: NegotiationDimension::Encoding,
            ..
        })
    ));
    let bad_cs: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_default_profile(NegotiationProfile::default().with_charsets([""]));
    assert!(matches!(
        ContentNegotiationEngine::compile(bad_cs),
        Err(NegotiationError::InvalidOffer {
            dimension: NegotiationDimension::Charset,
            ..
        })
    ));
    let bad_prefix_offer: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_prefix_profile(NegotiationProfile::for_path("/p").with_media_types(["bad"]));
    assert!(ContentNegotiationEngine::compile(bad_prefix_offer).is_err());
    let bad_exact_offer: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_exact_profile(NegotiationProfile::for_path("/e").with_media_types(["bad"]));
    assert!(ContentNegotiationEngine::compile(bad_exact_offer).is_err());
    let punct_offer: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_default_profile(
            NegotiationProfile::default().with_media_types(["application/vnd.api+json"]),
        );
    assert!(ContentNegotiationEngine::compile(punct_offer).is_ok());
}

#[test]
fn negotiation_all_dimensions_specificity_modes_and_vary_full_coverage() {
    let media_offers: Vec<CompiledMediaOffer> = vec![
        compile_media_offer("application/json").unwrap(),
        compile_media_offer("text/html").unwrap(),
        compile_media_offer("text/plain").unwrap(),
    ];
    assert_eq!(
        negotiate_media(None, &media_offers, 16, 256),
        Ok(Some((0, 1000)))
    );
    assert_eq!(
        negotiate_media(Some("  "), &media_offers, 16, 256),
        Ok(Some((0, 1000)))
    );
    assert_eq!(
        negotiate_media(
            Some("text/*;q=0.8, text/plain;q=0.8, */*;q=0.1"),
            &media_offers,
            16,
            256
        ),
        Ok(Some((2, 800)))
    );
    assert_eq!(
        negotiate_media(
            Some("text/*;q=0.9, application/json;q=0.5"),
            &media_offers,
            16,
            256
        ),
        Ok(Some((1, 900)))
    );
    assert_eq!(
        negotiate_media(Some("invalid-no-slash, , *"), &media_offers, 16, 256),
        Ok(Some((0, 1000)))
    );
    assert_eq!(
        negotiate_media(
            Some("text/html;q=0, text/html;q=0.4"),
            &media_offers,
            16,
            256
        ),
        Ok(Some((1, 400)))
    );
    assert_eq!(
        negotiate_media(Some("image/png"), &media_offers, 16, 256),
        Ok(None)
    );
    assert_eq!(
        negotiate_media(Some("application/json"), &media_offers, 16, 4),
        Err(())
    );
    assert_eq!(
        negotiate_media(Some("a/b, c/d, e/f"), &media_offers, 2, 256),
        Err(())
    );
    assert_eq!(
        negotiate_media(Some("application/json; q=invalid"), &media_offers, 16, 256),
        Err(())
    );
    let lang_offers: Vec<CompiledTokenOffer> = vec![
        compile_token_offer(NegotiationDimension::Language, "en").unwrap(),
        compile_token_offer(NegotiationDimension::Language, "en-US").unwrap(),
        compile_token_offer(NegotiationDimension::Language, "zh-Hans-CN").unwrap(),
    ];
    assert_eq!(
        negotiate_language(None, &lang_offers, 16, 256),
        Ok(Some((0, 1000)))
    );
    assert_eq!(
        negotiate_language(Some(""), &lang_offers, 16, 256),
        Ok(Some((0, 1000)))
    );
    assert_eq!(
        negotiate_language(Some("en-GB;q=0.9, zh-Hans;q=0.9"), &lang_offers, 16, 256),
        Ok(Some((2, 900)))
    );
    assert_eq!(
        negotiate_language(Some("en-US;q=0.8, en;q=0.8"), &lang_offers, 16, 256),
        Ok(Some((1, 800)))
    );
    assert_eq!(
        negotiate_language(Some("fr, , *;q=0.2"), &lang_offers, 16, 256),
        Ok(Some((0, 200)))
    );
    assert_eq!(
        negotiate_language(Some("en;q=0.1, en;q=0.5"), &lang_offers, 16, 256),
        Ok(Some((0, 500)))
    );
    assert_eq!(
        negotiate_language(Some("de-DE"), &lang_offers, 16, 256),
        Ok(None)
    );
    assert_eq!(
        negotiate_language(Some("en-US"), &lang_offers, 16, 2),
        Err(())
    );
    assert_eq!(
        negotiate_language(Some("en, fr, de"), &lang_offers, 2, 256),
        Err(())
    );
    assert_eq!(
        negotiate_language(Some("en;q=9"), &lang_offers, 16, 256),
        Err(())
    );
    let enc_offers: Vec<CompiledTokenOffer> = vec![
        compile_token_offer(NegotiationDimension::Encoding, "br").unwrap(),
        compile_token_offer(NegotiationDimension::Encoding, "gzip").unwrap(),
        compile_token_offer(NegotiationDimension::Encoding, "identity").unwrap(),
    ];
    let enc_no_id: Vec<CompiledTokenOffer> =
        vec![compile_token_offer(NegotiationDimension::Encoding, "br").unwrap()];
    assert_eq!(
        negotiate_token(None, &enc_offers, 16, 256, true),
        Ok(Some((2, 1000)))
    );
    assert_eq!(
        negotiate_token(None, &enc_no_id, 16, 256, true),
        Ok(Some((0, 1000)))
    );
    assert_eq!(
        negotiate_token(Some(""), &enc_offers, 16, 256, true),
        Ok(Some((2, 1000)))
    );
    assert_eq!(
        negotiate_token(Some(""), &enc_no_id, 16, 256, true),
        Ok(None)
    );
    assert_eq!(
        negotiate_token(Some("gzip;q=0.7, br;q=0.9"), &enc_offers, 16, 256, true),
        Ok(Some((0, 900)))
    );
    assert_eq!(
        negotiate_token(Some("deflate"), &enc_offers, 16, 256, true),
        Ok(Some((2, 1)))
    );
    assert_eq!(
        negotiate_token(Some("deflate, identity;q=0"), &enc_offers, 16, 256, true),
        Ok(None)
    );
    assert_eq!(
        negotiate_token(Some("deflate, *;q=0"), &enc_offers, 16, 256, true),
        Ok(None)
    );
    assert_eq!(
        negotiate_token(Some("*, , br;q=0.5, br;q=0.8"), &enc_offers, 16, 256, true),
        Ok(Some((1, 1000)))
    );
    assert_eq!(
        negotiate_token(Some("gzip"), &enc_offers, 16, 2, true),
        Err(())
    );
    assert_eq!(
        negotiate_token(Some("a, b, c"), &enc_offers, 2, 256, true),
        Err(())
    );
    assert_eq!(
        negotiate_token(Some("gzip;q=bad"), &enc_offers, 16, 256, true),
        Err(())
    );
    let cs_offers: Vec<CompiledTokenOffer> = vec![
        compile_token_offer(NegotiationDimension::Charset, "utf-8").unwrap(),
        compile_token_offer(NegotiationDimension::Charset, "iso-8859-1").unwrap(),
    ];
    assert_eq!(
        negotiate_token(None, &cs_offers, 16, 256, false),
        Ok(Some((0, 1000)))
    );
    assert_eq!(
        negotiate_token(Some(" "), &cs_offers, 16, 256, false),
        Ok(Some((0, 1000)))
    );
    assert_eq!(
        negotiate_token(
            Some("iso-8859-1;q=0.8, *;q=0.8"),
            &cs_offers,
            16,
            256,
            false
        ),
        Ok(Some((1, 800)))
    );
    let profile: NegotiationProfile = NegotiationProfile::for_path("/api/items")
        .with_media_types(["application/json", "text/plain"])
        .with_languages(["en-US", "zh-CN"])
        .with_encodings(["br", "gzip", "identity"])
        .with_charsets(["utf-8"])
        .with_allowed_methods(METHOD_BIT_GET | METHOD_BIT_HEAD)
        .with_inject_vary(true)
        .with_set_content_type(true)
        .with_set_content_language(true);
    let prefix_profile: NegotiationProfile = NegotiationProfile::for_path("/api")
        .with_media_types(["application/json"])
        .with_inject_vary(false);
    let root_prefix: NegotiationProfile = NegotiationProfile::for_path("/")
        .with_media_types(["text/html"])
        .with_inject_vary(true);
    let cfg: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_mode(NegotiationMode::Enforce)
        .with_exact_profile(profile.clone())
        .with_prefix_profile(prefix_profile)
        .with_prefix_profile(root_prefix)
        .with_default_profile(NegotiationProfile::default().with_media_types(["text/plain"]))
        .with_max_header_tokens(16)
        .with_max_header_bytes(1024)
        .with_reject_response("text/plain", "not acceptable");
    let engine: ContentNegotiationEngine = ContentNegotiationEngine::compile(cfg).unwrap();
    let mut ctx_ok: Context = make_ctx(Method::Get, "/api/items/", HttpVersion::Http1_1);
    set_req_header(&mut ctx_ok, ACCEPT, "text/plain;q=0.9");
    set_req_header(&mut ctx_ok, ACCEPT_LANGUAGE, "zh-CN");
    set_req_header(&mut ctx_ok, ACCEPT_ENCODING, "br");
    set_req_header(&mut ctx_ok, ACCEPT_CHARSET, "utf-8");
    assert_eq!(engine.evaluate_context(&mut ctx_ok), Ok(Status::Continue));
    let res: NegotiationResult = ContentNegotiationPlugin::get_result(&ctx_ok).unwrap();
    assert_eq!(res.try_get_media_type().as_deref(), Some("text/plain"));
    assert_eq!(res.get_media_quality(), 900);
    assert_eq!(res.try_get_language().as_deref(), Some("zh-CN"));
    assert_eq!(res.try_get_encoding().as_deref(), Some("br"));
    assert_eq!(res.try_get_charset().as_deref(), Some("utf-8"));
    assert!(!res.get_used_fallback());
    ctx_ok.get_mut_response().set_header(VARY, "Origin, Accept");
    engine.apply_response_headers(&mut ctx_ok);
    let vary_val: String = ctx_ok.get_response().try_get_header_back(VARY).unwrap();
    assert!(vary_val.contains("Origin"));
    assert!(vary_val.contains("Accept-Language"));
    assert_eq!(
        ctx_ok
            .get_response()
            .try_get_header_back(CONTENT_TYPE)
            .as_deref(),
        Some("text/plain")
    );
    assert_eq!(
        ctx_ok
            .get_response()
            .try_get_header_back(CONTENT_LANGUAGE)
            .as_deref(),
        Some("zh-CN")
    );
    let mut ctx_star_vary: Context = make_ctx(Method::Get, "/api/items", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_context(&mut ctx_star_vary),
        Ok(Status::Continue)
    );
    ctx_star_vary.get_mut_response().set_header(VARY, "*");
    ctx_star_vary
        .get_mut_response()
        .set_header(CONTENT_TYPE, "custom/type");
    ctx_star_vary
        .get_mut_response()
        .set_header(CONTENT_LANGUAGE, "fr");
    engine.apply_response_headers(&mut ctx_star_vary);
    assert_eq!(
        ctx_star_vary
            .get_response()
            .try_get_header_back(VARY)
            .as_deref(),
        Some("*")
    );
    let mut ctx_empty_vary: Context = make_ctx(Method::Get, "/api/items", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_context(&mut ctx_empty_vary),
        Ok(Status::Continue)
    );
    ctx_empty_vary.get_mut_response().set_header(VARY, "");
    engine.apply_response_headers(&mut ctx_empty_vary);
    assert!(
        ctx_empty_vary
            .get_response()
            .try_get_header_back(VARY)
            .unwrap()
            .starts_with("Accept")
    );
    let mut ctx_no_attr: Context = make_ctx(Method::Post, "/api/items", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_context(&mut ctx_no_attr),
        Ok(Status::Continue)
    );
    engine.apply_response_headers(&mut ctx_no_attr);
    let mut ctx_prefix_novary: Context = make_ctx(Method::Get, "/api/other", HttpVersion::Http2);
    assert_eq!(
        engine.evaluate_context(&mut ctx_prefix_novary),
        Ok(Status::Continue)
    );
    engine.apply_response_headers(&mut ctx_prefix_novary);
    let mut ctx_prefix_406_h2: Context = make_ctx(Method::Get, "/api/other", HttpVersion::Http2);
    set_req_header(&mut ctx_prefix_406_h2, ACCEPT, "image/png");
    assert_eq!(engine.evaluate_context(&mut ctx_prefix_406_h2), Err(None));
    assert_eq!(
        ctx_prefix_406_h2.get_response().get_status_code(),
        HttpStatus::NotAcceptable.code()
    );
    let mut ctx_406_h1: Context = make_ctx(Method::Get, "/api/items", HttpVersion::Http1_1);
    set_req_header(&mut ctx_406_h1, ACCEPT, "image/png");
    let wire_full: Vec<u8> = engine
        .evaluate_context(&mut ctx_406_h1)
        .unwrap_err()
        .unwrap();
    assert!(String::from_utf8_lossy(&wire_full).contains("406 Not Acceptable"));
    assert!(String::from_utf8_lossy(&wire_full).contains("not acceptable"));
    let mut ctx_406_head: Context = make_ctx(Method::Head, "/api/items", HttpVersion::Http1_0);
    set_req_header(&mut ctx_406_head, ACCEPT, "image/png");
    let wire_head: Vec<u8> = engine
        .evaluate_context(&mut ctx_406_head)
        .unwrap_err()
        .unwrap();
    assert!(String::from_utf8_lossy(&wire_head).ends_with("\r\n\r\n"));
    let mut ctx_406_h2: Context = make_ctx(Method::Get, "/api/items", HttpVersion::Http2);
    set_req_header(&mut ctx_406_h2, ACCEPT_LANGUAGE, "de");
    assert_eq!(engine.evaluate_context(&mut ctx_406_h2), Err(None));
    assert_eq!(ctx_406_h2.get_response().get_body(), b"not acceptable");
    let mut ctx_406_h3_head: Context = make_ctx(Method::Head, "/api/items", HttpVersion::Http3);
    set_req_header(&mut ctx_406_h3_head, ACCEPT_ENCODING, "identity;q=0");
    set_req_header(&mut ctx_406_h3_head, ACCEPT_CHARSET, "shift_jis");
    assert_eq!(engine.evaluate_context(&mut ctx_406_h3_head), Err(None));
    assert!(ctx_406_h3_head.get_response().get_body().is_empty());
    let mut ctx_invalid: Context = make_ctx(Method::Get, "/api/items", HttpVersion::Http2);
    set_req_header(&mut ctx_invalid, ACCEPT, "a/b;q=invalid");
    set_req_header(&mut ctx_invalid, ACCEPT_LANGUAGE, "en;q=invalid");
    set_req_header(&mut ctx_invalid, ACCEPT_ENCODING, "br;q=invalid");
    set_req_header(&mut ctx_invalid, ACCEPT_CHARSET, "utf-8;q=invalid");
    assert_eq!(engine.evaluate_context(&mut ctx_invalid), Err(None));
    let mut ctx_root: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
    assert_eq!(engine.evaluate_context(&mut ctx_root), Ok(Status::Continue));
    let mut ctx_unmatched_prefix: Context =
        make_ctx(Method::Get, "/unmatched", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_context(&mut ctx_unmatched_prefix),
        Ok(Status::Continue)
    );
    let snap: ContentNegotiationMetricsSnapshot = engine.metrics();
    assert!(snap.get_requests_total() >= 10);
    assert!(snap.get_matched_total() >= 4);
    assert!(snap.get_rejected_406_total() >= 5);
    assert!(snap.get_bypassed_total() >= 1);
    assert!(snap.get_invalid_header_total() >= 1);
    assert!(snap.get_vary_injected_total() >= 3);
    engine.reset_metrics();
    assert_eq!(engine.metrics().get_requests_total(), 0);
    let no_default_engine: ContentNegotiationEngine =
        ContentNegotiationEngine::compile(ContentNegotiationConfig::default().with_exact_profile(
            NegotiationProfile::for_path("/only").with_media_types(["text/plain"]),
        ))
        .unwrap();
    let mut ctx_bypass: Context = make_ctx(Method::Get, "/miss", HttpVersion::Http1_1);
    assert_eq!(
        no_default_engine.evaluate_context(&mut ctx_bypass),
        Ok(Status::Continue)
    );
    assert_eq!(no_default_engine.metrics().get_bypassed_total(), 1);
    let fallback_engine: ContentNegotiationEngine = ContentNegotiationEngine::compile(
        ContentNegotiationConfig::default()
            .with_mode(NegotiationMode::FallbackDefault)
            .with_default_profile(profile.clone()),
    )
    .unwrap();
    let mut ctx_fb: Context = make_ctx(Method::Get, "/fb", HttpVersion::Http1_1);
    set_req_header(&mut ctx_fb, ACCEPT, "image/png");
    set_req_header(&mut ctx_fb, ACCEPT_LANGUAGE, "de");
    set_req_header(&mut ctx_fb, ACCEPT_ENCODING, "identity;q=0");
    set_req_header(&mut ctx_fb, ACCEPT_CHARSET, "ebcdic");
    assert_eq!(
        fallback_engine.evaluate_context(&mut ctx_fb),
        Ok(Status::Continue)
    );
    let fb_res: NegotiationResult = ContentNegotiationPlugin::get_result(&ctx_fb).unwrap();
    assert!(fb_res.get_used_fallback());
    assert_eq!(
        fb_res.try_get_media_type().as_deref(),
        Some("application/json")
    );
    assert_eq!(fb_res.try_get_language().as_deref(), Some("en-US"));
    assert_eq!(fb_res.try_get_encoding().as_deref(), Some("br"));
    assert_eq!(fb_res.try_get_charset().as_deref(), Some("utf-8"));
    let mut ctx_fb_partial: Context = make_ctx(Method::Get, "/fb", HttpVersion::Http1_1);
    set_req_header(&mut ctx_fb_partial, ACCEPT, "text/plain");
    set_req_header(&mut ctx_fb_partial, ACCEPT_LANGUAGE, "zh-CN");
    set_req_header(&mut ctx_fb_partial, ACCEPT_ENCODING, "gzip");
    set_req_header(&mut ctx_fb_partial, ACCEPT_CHARSET, "ebcdic");
    assert_eq!(
        fallback_engine.evaluate_context(&mut ctx_fb_partial),
        Ok(Status::Continue)
    );
    let fb_partial_engine: ContentNegotiationEngine = ContentNegotiationEngine::compile(
        ContentNegotiationConfig::default()
            .with_mode(NegotiationMode::FallbackDefault)
            .with_default_profile(
                NegotiationProfile::default()
                    .with_media_types(["application/json"])
                    .with_set_content_type(true)
                    .with_set_content_language(true),
            ),
    )
    .unwrap();
    let mut ctx_fb_media_only: Context = make_ctx(Method::Get, "/m", HttpVersion::Http1_1);
    set_req_header(&mut ctx_fb_media_only, ACCEPT, "image/png");
    assert_eq!(
        fb_partial_engine.evaluate_context(&mut ctx_fb_media_only),
        Ok(Status::Continue)
    );
    fb_partial_engine.apply_response_headers(&mut ctx_fb_media_only);
    let monitor_engine: ContentNegotiationEngine = ContentNegotiationEngine::compile(
        ContentNegotiationConfig::default()
            .with_mode(NegotiationMode::Monitor)
            .with_default_profile(profile),
    )
    .unwrap();
    let mut ctx_mon: Context = make_ctx(Method::Get, "/mon", HttpVersion::Http1_1);
    set_req_header(&mut ctx_mon, ACCEPT, "image/png");
    assert_eq!(
        monitor_engine.evaluate_context(&mut ctx_mon),
        Ok(Status::Continue)
    );
    assert_eq!(monitor_engine.metrics().get_rejected_406_total(), 1);
}

#[test]
fn global_plugin_and_hooks_lifecycle_full_coverage() {
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        assert!(!ContentNegotiationPlugin::is_initialized());
        assert!(ContentNegotiationPlugin::engine().is_none());
        assert_eq!(ContentNegotiationPlugin::metrics().get_requests_total(), 0);
        ContentNegotiationPlugin::reset_metrics();
        let (mut stream, mut client): (Stream, TcpStream) = make_connected_stream().await;
        let mut ctx_uninit: Context = make_ctx(Method::Get, "/a", HttpVersion::Http1_1);
        assert_eq!(
            ContentNegotiationRequestHook::try_handle_sync(&mut stream, &mut ctx_uninit),
            Some(Status::Continue)
        );
        let req_uninit: ContentNegotiationRequestHook =
            ContentNegotiationRequestHook::new(&mut stream, &mut ctx_uninit).await;
        assert_eq!(
            req_uninit.handle(&mut stream, &mut ctx_uninit).await,
            Status::Continue
        );
        assert_eq!(
            ContentNegotiationResponseHook::try_handle_sync(&mut stream, &mut ctx_uninit),
            Some(Status::Continue)
        );
        let resp_uninit: ContentNegotiationResponseHook =
            ContentNegotiationResponseHook::new(&mut stream, &mut ctx_uninit).await;
        assert_eq!(
            resp_uninit.handle(&mut stream, &mut ctx_uninit).await,
            Status::Continue
        );
        let cfg: ContentNegotiationConfig = ContentNegotiationConfig::default()
            .with_mode(NegotiationMode::Enforce)
            .with_default_profile(
                NegotiationProfile::default()
                    .with_media_types(["application/json"])
                    .with_inject_vary(true)
                    .with_set_content_type(true),
            );
        ContentNegotiationPlugin::init(cfg.clone()).unwrap();
        assert!(ContentNegotiationPlugin::is_initialized());
        assert!(ContentNegotiationPlugin::engine().is_some());
        assert_eq!(
            ContentNegotiationPlugin::init(cfg),
            Err(NegotiationError::AlreadyInitialized)
        );
        let mut ctx_ok: Context = make_ctx(Method::Get, "/ok", HttpVersion::Http1_1);
        set_req_header(&mut ctx_ok, ACCEPT, "application/json");
        assert_eq!(
            ContentNegotiationRequestHook::try_handle_sync(&mut stream, &mut ctx_ok),
            Some(Status::Continue)
        );
        assert_eq!(
            ContentNegotiationResponseHook::try_handle_sync(&mut stream, &mut ctx_ok),
            Some(Status::Continue)
        );
        let resp_hook: ContentNegotiationResponseHook =
            ContentNegotiationResponseHook::new(&mut stream, &mut ctx_ok).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut ctx_ok).await,
            Status::Continue
        );
        let mut ctx_h2_406: Context = make_ctx(Method::Get, "/h2", HttpVersion::Http2);
        set_req_header(&mut ctx_h2_406, ACCEPT, "image/png");
        assert_eq!(
            ContentNegotiationRequestHook::try_handle_sync(&mut stream, &mut ctx_h2_406),
            Some(Status::Reject)
        );
        let mut ctx_h1_406: Context = make_ctx(Method::Get, "/h1", HttpVersion::Http1_1);
        set_req_header(&mut ctx_h1_406, ACCEPT, "image/png");
        assert_eq!(
            ContentNegotiationRequestHook::try_handle_sync(&mut stream, &mut ctx_h1_406),
            None
        );
        let req_hook: ContentNegotiationRequestHook =
            ContentNegotiationRequestHook::new(&mut stream, &mut ctx_h1_406).await;
        assert_eq!(
            req_hook.handle(&mut stream, &mut ctx_h1_406).await,
            Status::Reject
        );
        let mut buf: [u8; 256] = [0; 256];
        let n: usize = client.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 406 Not Acceptable"));
        let mut ctx_direct_ok: Context = make_ctx(Method::Get, "/ok2", HttpVersion::Http1_1);
        set_req_header(&mut ctx_direct_ok, ACCEPT, "application/json");
        let direct_ok: ContentNegotiationRequestHook =
            ContentNegotiationRequestHook::new(&mut stream, &mut ctx_direct_ok).await;
        assert_eq!(
            direct_ok.handle(&mut stream, &mut ctx_direct_ok).await,
            Status::Continue
        );
        let mut ctx_direct_406: Context = make_ctx(Method::Get, "/bad2", HttpVersion::Http1_1);
        set_req_header(&mut ctx_direct_406, ACCEPT, "image/png");
        let direct_406: ContentNegotiationRequestHook =
            ContentNegotiationRequestHook::new(&mut stream, &mut ctx_direct_406).await;
        drop(client);
        let _: Status = direct_406.handle(&mut stream, &mut ctx_direct_406).await;
        assert!(ContentNegotiationPlugin::metrics().get_requests_total() >= 4);
        ContentNegotiationPlugin::reset_metrics();
        assert_eq!(ContentNegotiationPlugin::metrics().get_requests_total(), 0);
    });
}

#[test]
fn remaining_negotiation_branches_100_percent_coverage() {
    assert_eq!(
        parse_weighted_token(b"application/json;v=1;Q=0.5"),
        Ok((&b"application/json"[..], 500))
    );
    let media_offers: Vec<CompiledMediaOffer> = vec![
        compile_media_offer("text/html").unwrap(),
        compile_media_offer("application/json").unwrap(),
    ];
    assert_eq!(
        negotiate_media(
            Some("text/html;q=0.3, text/html;q=0.7, text/html;q=0.4"),
            &media_offers,
            32,
            2048
        ),
        Ok(Some((0, 700)))
    );
    assert_eq!(
        negotiate_media(
            Some("text/html;q=0.9, application/json;q=0.3"),
            &media_offers,
            32,
            2048
        ),
        Ok(Some((0, 900)))
    );
    assert_eq!(
        negotiate_media(
            Some("text/html;q=0.8, application/json;q=0.8"),
            &media_offers,
            32,
            2048
        ),
        Ok(Some((0, 800)))
    );
    assert_eq!(
        negotiate_media(
            Some("text/*;q=0.8, application/json;q=0.8"),
            &media_offers,
            32,
            2048
        ),
        Ok(Some((1, 800)))
    );
    assert_eq!(
        negotiate_media(
            Some("application/json;q=0.8, text/*;q=0.8"),
            &media_offers,
            32,
            2048
        ),
        Ok(Some((1, 800)))
    );
    let lang_offers: Vec<CompiledTokenOffer> = vec![
        compile_token_offer(NegotiationDimension::Language, "en").unwrap(),
        compile_token_offer(NegotiationDimension::Language, "en-US").unwrap(),
    ];
    assert_eq!(
        negotiate_language(
            Some("en;q=0.2, en;q=0.9, en;q=0.5, en-US;q=0.4"),
            &lang_offers,
            32,
            2048
        ),
        Ok(Some((0, 900)))
    );
    assert_eq!(
        negotiate_language(Some("*;q=0.8, en-US;q=0.8"), &lang_offers, 32, 2048),
        Ok(Some((1, 800)))
    );
    assert_eq!(
        negotiate_language(Some("en-US;q=0.8, *;q=0.8"), &lang_offers, 32, 2048),
        Ok(Some((1, 800)))
    );
    assert_eq!(
        negotiate_language(Some("en-US;q=0.8, de;q=0.9"), &lang_offers, 32, 2048),
        Ok(Some((1, 800)))
    );
    let lang_equal_spec: Vec<CompiledTokenOffer> = vec![
        compile_token_offer(NegotiationDimension::Language, "en").unwrap(),
        compile_token_offer(NegotiationDimension::Language, "fr").unwrap(),
    ];
    assert_eq!(
        negotiate_language(Some("en;q=0.7, fr;q=0.7"), &lang_equal_spec, 32, 2048),
        Ok(Some((0, 700)))
    );
    assert_eq!(
        negotiate_language(Some("en;q=0.3, fr;q=0.9"), &lang_equal_spec, 32, 2048),
        Ok(Some((1, 900)))
    );
    let enc_offers: Vec<CompiledTokenOffer> = vec![
        compile_token_offer(NegotiationDimension::Encoding, "br").unwrap(),
        compile_token_offer(NegotiationDimension::Encoding, "gzip").unwrap(),
    ];
    assert_eq!(
        negotiate_token(
            Some("gzip;q=0.3, gzip;q=0.9, gzip;q=0.5"),
            &enc_offers,
            32,
            2048,
            true
        ),
        Ok(Some((1, 900)))
    );
    assert_eq!(
        negotiate_token(Some("*;q=0.6, gzip;q=0.6"), &enc_offers, 32, 2048, true),
        Ok(Some((1, 600)))
    );
    assert_eq!(
        negotiate_token(Some("deflate"), &enc_offers, 32, 2048, true),
        Ok(None)
    );
    let enc_with_id: Vec<CompiledTokenOffer> = vec![
        compile_token_offer(NegotiationDimension::Encoding, "br").unwrap(),
        compile_token_offer(NegotiationDimension::Encoding, "identity").unwrap(),
    ];
    assert_eq!(
        negotiate_token(Some("*;q=0, br;q=0"), &enc_with_id, 32, 2048, true),
        Ok(None)
    );
    assert_eq!(
        negotiate_token(Some("deflate, *;q=0.1"), &enc_with_id, 32, 2048, true),
        Ok(Some((0, 100)))
    );
    let no_vary_prof: NegotiationProfile = NegotiationProfile::for_path("/api/v1")
        .with_languages(["en-US"])
        .with_charsets(["utf-8"])
        .with_set_content_type(true)
        .with_inject_vary(false);
    let _: bool = no_vary_prof.get_inject_vary();
    let prof_v2: NegotiationProfile = NegotiationProfile::for_path("/api/v2")
        .with_media_types(["application/json"])
        .with_languages(["en-US"])
        .with_charsets(["utf-8"]);
    let cfg_enforce: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_mode(NegotiationMode::Enforce)
        .with_prefix_profile(no_vary_prof.clone())
        .with_prefix_profile(prof_v2.clone());
    let eng_enforce: ContentNegotiationEngine =
        ContentNegotiationEngine::compile(cfg_enforce).unwrap();
    let mut ctx_miss_prefix: Context = make_ctx(Method::Get, "/api/v3/item", HttpVersion::Http2);
    assert!(eng_enforce.evaluate_context(&mut ctx_miss_prefix).is_ok());
    let mut ctx_h2_novary: Context = make_ctx(Method::Get, "/api/v1/doc", HttpVersion::Http2);
    set_req_header(&mut ctx_h2_novary, ACCEPT_LANGUAGE, "ja");
    assert_eq!(eng_enforce.evaluate_context(&mut ctx_h2_novary), Err(None));
    assert!(
        ctx_h2_novary
            .get_response()
            .try_get_header_back(VARY)
            .is_none()
    );
    let cfg_fb: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_mode(NegotiationMode::FallbackDefault)
        .with_exact_profile(no_vary_prof)
        .with_exact_profile(prof_v2);
    let eng_fb: ContentNegotiationEngine = ContentNegotiationEngine::compile(cfg_fb).unwrap();
    let mut ctx_fb_partial: Context = make_ctx(Method::Get, "/api/v2", HttpVersion::Http1_1);
    set_req_header(&mut ctx_fb_partial, ACCEPT, "application/json");
    set_req_header(&mut ctx_fb_partial, ACCEPT_LANGUAGE, "ja");
    set_req_header(&mut ctx_fb_partial, ACCEPT_CHARSET, "utf-8");
    assert!(eng_fb.evaluate_context(&mut ctx_fb_partial).is_ok());
    let mut ctx_fb_lang_only: Context = make_ctx(Method::Get, "/api/v1", HttpVersion::Http1_1);
    set_req_header(&mut ctx_fb_lang_only, ACCEPT_LANGUAGE, "ja");
    assert!(eng_fb.evaluate_context(&mut ctx_fb_lang_only).is_ok());
    eng_fb.apply_response_headers(&mut ctx_fb_lang_only);
    let mut resp_vary: Response = Response::default();
    resp_vary.set_header(VARY, "Accept-Language, Accept-Encoding, Accept-Charset");
    merge_response_vary(
        &mut resp_vary,
        VARY_BIT_ACCEPT
            | VARY_BIT_ACCEPT_LANGUAGE
            | VARY_BIT_ACCEPT_ENCODING
            | VARY_BIT_ACCEPT_CHARSET,
        "Accept, Accept-Language, Accept-Encoding, Accept-Charset",
    );
    assert_eq!(
        resp_vary.try_get_header_back(VARY).as_deref(),
        Some("Accept-Language, Accept-Encoding, Accept-Charset, Accept")
    );
}

#[test]
fn wave9_fast_path_and_branch_coverage() {
    let invalid_cfg: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_default_profile(
            NegotiationProfile::for_path("/").with_media_types(Vec::<String>::new()),
        );
    assert!(ContentNegotiationPlugin::init(invalid_cfg).is_err());

    let engine: ContentNegotiationEngine = ContentNegotiationEngine::compile(
        ContentNegotiationConfig::default().with_default_profile(
            NegotiationProfile::for_path("/")
                .with_media_types(["application/json", "text/html"])
                .with_languages(["en-US", "en-GB"])
                .with_encodings(["gzip", "identity"])
                .with_charsets(["utf-8", "iso-8859-1"]),
        ),
    )
    .unwrap();

    let mut reuse_ctx: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    set_req_header(&mut reuse_ctx, ACCEPT, "*/*");
    set_req_header(&mut reuse_ctx, ACCEPT_LANGUAGE, "en");
    set_req_header(&mut reuse_ctx, ACCEPT_ENCODING, "*");
    set_req_header(&mut reuse_ctx, ACCEPT_CHARSET, "iso-8859-1");
    assert_eq!(
        engine.evaluate_context(&mut reuse_ctx),
        Ok(Status::Continue)
    );
    assert_eq!(
        ContentNegotiationPlugin::get_result(&reuse_ctx)
            .unwrap()
            .try_get_charset()
            .as_deref(),
        Some("iso-8859-1")
    );
    set_req_header(&mut reuse_ctx, ACCEPT_CHARSET, "utf-8;q=0.5");
    assert_eq!(
        engine.evaluate_context(&mut reuse_ctx),
        Ok(Status::Continue)
    );
    assert_eq!(
        ContentNegotiationPlugin::get_result(&reuse_ctx)
            .unwrap()
            .get_charset_quality(),
        500
    );

    let mut imp_id_ctx: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    set_req_header(&mut imp_id_ctx, ACCEPT, "application/json");
    set_req_header(&mut imp_id_ctx, ACCEPT_ENCODING, "br;q=0");
    assert_eq!(
        engine.evaluate_context(&mut imp_id_ctx),
        Ok(Status::Continue)
    );
    assert_eq!(
        ContentNegotiationPlugin::get_result(&imp_id_ctx)
            .unwrap()
            .try_get_encoding()
            .as_deref(),
        Some("identity")
    );

    let mut cs_fail_ctx: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    set_req_header(&mut cs_fail_ctx, ACCEPT, "application/json");
    set_req_header(&mut cs_fail_ctx, ACCEPT_CHARSET, "ascii, latin1");
    assert!(engine.evaluate_context(&mut cs_fail_ctx).is_err());

    let no_id_engine: ContentNegotiationEngine = ContentNegotiationEngine::compile(
        ContentNegotiationConfig::default().with_default_profile(
            NegotiationProfile::for_path("/")
                .with_media_types(["application/json"])
                .with_encodings(["gzip"]),
        ),
    )
    .unwrap();
    let mut no_id_ctx: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    set_req_header(&mut no_id_ctx, ACCEPT, "application/json");
    set_req_header(&mut no_id_ctx, ACCEPT_ENCODING, "br, deflate");
    assert!(no_id_engine.evaluate_context(&mut no_id_ctx).is_err());

    let monitor_engine: ContentNegotiationEngine = ContentNegotiationEngine::compile(
        ContentNegotiationConfig::default()
            .with_mode(NegotiationMode::Monitor)
            .with_default_profile(
                NegotiationProfile::for_path("/")
                    .with_media_types(["application/json"])
                    .with_languages(["en-US"]),
            ),
    )
    .unwrap();
    let mut mon_ctx: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    set_req_header(&mut mon_ctx, ACCEPT, "application/json");
    set_req_header(&mut mon_ctx, ACCEPT_LANGUAGE, "ja-JP");
    assert_eq!(
        monitor_engine.evaluate_context(&mut mon_ctx),
        Ok(Status::Continue)
    );
    let mon_res: NegotiationResult = ContentNegotiationPlugin::get_result(&mon_ctx).unwrap();
    assert_eq!(
        mon_res.try_get_media_type().as_deref(),
        Some("application/json")
    );
    assert!(mon_res.try_get_language().is_none());

    let mut wide_cfg: ContentNegotiationConfig = ContentNegotiationConfig::default();
    for i in 0..10usize {
        wide_cfg = wide_cfg.with_prefix_profile(
            NegotiationProfile::for_path(format!("/seg{i}")).with_media_types(["application/json"]),
        );
    }
    let wide_engine: ContentNegotiationEngine =
        ContentNegotiationEngine::compile(wide_cfg).unwrap();
    let mut wide_ctx: Context = make_ctx(Method::Get, "/seg9/item", HttpVersion::Http1_1);
    set_req_header(&mut wide_ctx, ACCEPT, "application/json");
    assert_eq!(
        wide_engine.evaluate_context(&mut wide_ctx),
        Ok(Status::Continue)
    );

    let single_lang_engine: ContentNegotiationEngine = ContentNegotiationEngine::compile(
        ContentNegotiationConfig::default().with_default_profile(
            NegotiationProfile::for_path("/").with_languages(["en-US", "fr-FR"]),
        ),
    )
    .unwrap();
    let mut sl_ctx: Context = make_ctx(Method::Get, "/lang", HttpVersion::Http1_1);
    set_req_header(&mut sl_ctx, ACCEPT_LANGUAGE, "fr-FR");
    assert_eq!(
        single_lang_engine.evaluate_context(&mut sl_ctx),
        Ok(Status::Continue)
    );
    assert_eq!(
        ContentNegotiationPlugin::get_result(&sl_ctx)
            .unwrap()
            .try_get_language()
            .as_deref(),
        Some("fr-FR")
    );
    let mut sl_q_ctx: Context = make_ctx(Method::Get, "/lang", HttpVersion::Http1_1);
    set_req_header(&mut sl_q_ctx, ACCEPT_LANGUAGE, "fr-FR;q=0.7");
    assert_eq!(
        single_lang_engine.evaluate_context(&mut sl_q_ctx),
        Ok(Status::Continue)
    );

    let single_enc_engine: ContentNegotiationEngine = ContentNegotiationEngine::compile(
        ContentNegotiationConfig::default()
            .with_default_profile(NegotiationProfile::for_path("/").with_encodings(["br", "gzip"])),
    )
    .unwrap();
    let mut se_ctx: Context = make_ctx(Method::Get, "/enc", HttpVersion::Http1_1);
    set_req_header(&mut se_ctx, ACCEPT_ENCODING, "gzip");
    assert_eq!(
        single_enc_engine.evaluate_context(&mut se_ctx),
        Ok(Status::Continue)
    );
    assert_eq!(
        ContentNegotiationPlugin::get_result(&se_ctx)
            .unwrap()
            .try_get_encoding()
            .as_deref(),
        Some("gzip")
    );

    let single_cs_engine: ContentNegotiationEngine = ContentNegotiationEngine::compile(
        ContentNegotiationConfig::default().with_default_profile(
            NegotiationProfile::for_path("/").with_charsets(["utf-8", "iso-8859-1"]),
        ),
    )
    .unwrap();
    let mut sc_ctx: Context = make_ctx(Method::Get, "/cs", HttpVersion::Http1_1);
    set_req_header(&mut sc_ctx, ACCEPT_CHARSET, "iso-8859-1");
    assert_eq!(
        single_cs_engine.evaluate_context(&mut sc_ctx),
        Ok(Status::Continue)
    );
    assert_eq!(
        ContentNegotiationPlugin::get_result(&sc_ctx)
            .unwrap()
            .try_get_charset()
            .as_deref(),
        Some("iso-8859-1")
    );

    let dual_me_engine: ContentNegotiationEngine = ContentNegotiationEngine::compile(
        ContentNegotiationConfig::default().with_default_profile(
            NegotiationProfile::for_path("/")
                .with_media_types(["application/json", "text/html"])
                .with_encodings(["br", "gzip"]),
        ),
    )
    .unwrap();
    let mut dual_ctx: Context = make_ctx(Method::Get, "/dual", HttpVersion::Http1_1);
    set_req_header(&mut dual_ctx, ACCEPT, "text/html");
    set_req_header(&mut dual_ctx, ACCEPT_ENCODING, "gzip");
    assert_eq!(
        dual_me_engine.evaluate_context(&mut dual_ctx),
        Ok(Status::Continue)
    );
    let dual_res: NegotiationResult = ContentNegotiationPlugin::get_result(&dual_ctx).unwrap();
    assert_eq!(dual_res.try_get_media_type().as_deref(), Some("text/html"));
    assert_eq!(dual_res.try_get_encoding().as_deref(), Some("gzip"));

    let mut dual_q_ctx: Context = make_ctx(Method::Get, "/dual", HttpVersion::Http1_1);
    set_req_header(&mut dual_q_ctx, ACCEPT, "text/html;q=0.8");
    set_req_header(&mut dual_q_ctx, ACCEPT_ENCODING, "gzip");
    assert_eq!(
        dual_me_engine.evaluate_context(&mut dual_q_ctx),
        Ok(Status::Continue)
    );

    let big_dual_engine: ContentNegotiationEngine = ContentNegotiationEngine::compile(
        ContentNegotiationConfig::default().with_default_profile(
            NegotiationProfile::for_path("/")
                .with_media_types([
                    "application/json",
                    "text/html",
                    "text/plain",
                    "application/xml",
                    "application/cbor",
                ])
                .with_encodings(["br", "gzip", "zstd", "deflate"]),
        ),
    )
    .unwrap();
    let mut big_dual_ctx: Context = make_ctx(Method::Get, "/dual", HttpVersion::Http1_1);
    set_req_header(&mut big_dual_ctx, ACCEPT, "application/cbor");
    set_req_header(&mut big_dual_ctx, ACCEPT_ENCODING, "deflate");
    assert_eq!(
        big_dual_engine.evaluate_context(&mut big_dual_ctx),
        Ok(Status::Continue)
    );
    let long_media_offers: Vec<CompiledMediaOffer> = vec![
        compile_media_offer("text/html").unwrap(),
        compile_media_offer("application/vnd.custom.very.long+json").unwrap(),
    ];
    assert_eq!(
        negotiate_media(
            Some("TEXT/HTML;q=0.5, application/vnd.custom.very.long+json"),
            &long_media_offers,
            32,
            2048
        ),
        Ok(Some((1, 1000)))
    );
    let upper_lang_offers: Vec<CompiledTokenOffer> = vec![
        compile_token_offer(NegotiationDimension::Language, "en-US").unwrap(),
        compile_token_offer(NegotiationDimension::Language, "fr-FR").unwrap(),
    ];
    assert_eq!(
        negotiate_language(Some("EN-US"), &upper_lang_offers, 32, 2048),
        Ok(Some((0, 1000)))
    );
    assert_eq!(
        negotiate_language(
            Some("FR-FR;q=0.9, EN-US;q=0.5"),
            &upper_lang_offers,
            32,
            2048
        ),
        Ok(Some((1, 900)))
    );
    let upper_enc_offers: Vec<CompiledTokenOffer> = vec![
        compile_token_offer(NegotiationDimension::Encoding, "br").unwrap(),
        compile_token_offer(NegotiationDimension::Encoding, "gzip").unwrap(),
    ];
    assert_eq!(
        negotiate_token(Some("GZIP"), &upper_enc_offers, 32, 2048, true),
        Ok(Some((1, 1000)))
    );
    assert_eq!(
        negotiate_token(
            Some("BR;q=0.5, GZIP;q=0.9"),
            &upper_enc_offers,
            32,
            2048,
            true
        ),
        Ok(Some((1, 900)))
    );
}

#[test]
fn test_content_negotiation_wave20_full_coverage() {
    assert_eq!(parse_qvalue(b"0x5"), None);
    assert_eq!(parse_qvalue(b"0.x"), None);
    assert_eq!(parse_qvalue(b"0x55"), None);
    assert_eq!(parse_qvalue(b"0.x5"), None);
    assert_eq!(parse_qvalue(b"0.5x"), None);
    assert_eq!(parse_qvalue(b"0x555"), None);
    assert_eq!(parse_qvalue(b"0.x55"), None);
    assert_eq!(parse_qvalue(b"0.5x5"), None);
    assert_eq!(parse_qvalue(b"0.55x"), None);
    assert_eq!(parse_qvalue(b"0.125"), Some(125));
    let mut big_req: Request = Request::default();
    for idx in 0usize..24usize {
        let _: Option<VecDeque<String>> = big_req
            .get_mut_headers()
            .insert(format!("x-extra-{idx}"), VecDeque::from(["v".to_owned()]));
    }
    let _: Option<VecDeque<String>> = big_req.get_mut_headers().insert(
        ACCEPT.to_owned(),
        VecDeque::from(["application/json".to_owned()]),
    );
    let _: Option<VecDeque<String>> = big_req.get_mut_headers().insert(
        ACCEPT_LANGUAGE.to_owned(),
        VecDeque::from(["en-US".to_owned()]),
    );
    let _: Option<VecDeque<String>> = big_req.get_mut_headers().insert(
        ACCEPT_ENCODING.to_owned(),
        VecDeque::from(["gzip".to_owned()]),
    );
    let _: Option<VecDeque<String>> = big_req.get_mut_headers().insert(
        ACCEPT_CHARSET.to_owned(),
        VecDeque::from(["utf-8".to_owned()]),
    );
    let all_mask: u8 = VARY_BIT_ACCEPT
        + VARY_BIT_ACCEPT_LANGUAGE
        + VARY_BIT_ACCEPT_ENCODING
        + VARY_BIT_ACCEPT_CHARSET;
    let scanned_all: ScannedNegHeaders<'_> = scan_neg_headers(&big_req, all_mask);
    assert_eq!(scanned_all.accept, Some("application/json"));
    assert_eq!(scanned_all.accept_language, Some("en-US"));
    assert_eq!(scanned_all.accept_encoding, Some("gzip"));
    assert_eq!(scanned_all.accept_charset, Some("utf-8"));
    let scanned_none: ScannedNegHeaders<'_> = scan_neg_headers(&big_req, 0);
    assert!(scanned_none.accept.is_none());
    let mut small_req: Request = Request::default();
    let _: Option<VecDeque<String>> = small_req
        .get_mut_headers()
        .insert(ACCEPT.to_owned(), VecDeque::from(["text/html".to_owned()]));
    let _: Option<VecDeque<String>> = small_req.get_mut_headers().insert(
        ACCEPT_CHARSET.to_owned(),
        VecDeque::from(["utf-8".to_owned()]),
    );
    let _: Option<VecDeque<String>> = small_req.get_mut_headers().insert(
        ACCEPT_LANGUAGE.to_owned(),
        VecDeque::from(["en".to_owned()]),
    );
    let _: Option<VecDeque<String>> = small_req.get_mut_headers().insert(
        ACCEPT_ENCODING.to_owned(),
        VecDeque::from(["br".to_owned()]),
    );
    let _: Option<VecDeque<String>> = small_req.get_mut_headers().insert(
        "x-15-chars-head".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    let _: Option<VecDeque<String>> = small_req.get_mut_headers().insert(
        "x-14-chars-hdr".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    let _: Option<VecDeque<String>> = small_req
        .get_mut_headers()
        .insert("x-6chr".to_owned(), VecDeque::from(["v".to_owned()]));
    let scanned_small_off: ScannedNegHeaders<'_> = scan_neg_headers(&small_req, 0);
    assert!(scanned_small_off.accept.is_none());
    let scanned_small_cs: ScannedNegHeaders<'_> = scan_neg_headers(
        &small_req,
        VARY_BIT_ACCEPT_CHARSET + VARY_BIT_ACCEPT_LANGUAGE,
    );
    assert!(scanned_small_cs.accept_charset.is_some());
    assert!(scanned_small_cs.accept_encoding.is_none());
    let scanned_small_ae: ScannedNegHeaders<'_> =
        scan_neg_headers(&small_req, VARY_BIT_ACCEPT + VARY_BIT_ACCEPT_ENCODING);
    assert!(scanned_small_ae.accept.is_some());
    assert!(scanned_small_ae.accept_encoding.is_some());
    let mut small_attrs: HashMap<String, ArcAnySendSync> = HashMap::new();
    let _: Option<ArcAnySendSync> = small_attrs.insert("other".to_owned(), Arc::new(1u8));
    assert!(find_attr_ref(&small_attrs, "miss").is_none());
    assert!(find_attr_slot_mut(&mut small_attrs, "miss").is_none());
    assert_eq!(trim_ows(b"abc "), b"abc");
    let multi_dim_eng: ContentNegotiationEngine = ContentNegotiationEngine::compile(
        ContentNegotiationConfig::default().with_default_profile(
            NegotiationProfile::for_path("/")
                .with_media_types(["application/json", "text/html"])
                .with_languages(["en-US", "fr-FR"])
                .with_encodings(["gzip", "br"])
                .with_charsets(["utf-8", "iso-8859-1"]),
        ),
    )
    .unwrap();
    let mut ctx_multi: Context = make_ctx(Method::Get, "/m", HttpVersion::Http1_1);
    set_req_header(&mut ctx_multi, ACCEPT, "text/html;q=0.8");
    set_req_header(&mut ctx_multi, ACCEPT_LANGUAGE, "fr-FR");
    set_req_header(&mut ctx_multi, ACCEPT_ENCODING, "br");
    set_req_header(&mut ctx_multi, ACCEPT_CHARSET, "iso-8859-1");
    assert_eq!(
        multi_dim_eng.evaluate_context(&mut ctx_multi),
        Ok(Status::Continue)
    );
    let shared_multi: ArcAnySendSync =
        find_attr_ref(ctx_multi.get_attributes(), NEGOTIATION_ATTR_MAP_KEY)
            .unwrap()
            .clone();
    assert_eq!(
        multi_dim_eng.evaluate_context(&mut ctx_multi),
        Ok(Status::Continue)
    );
    drop(shared_multi);
    let _: Option<ArcAnySendSync> = ctx_multi
        .get_mut_attributes()
        .insert(NEGOTIATION_ATTR_MAP_KEY.to_owned(), Arc::new(1u8));
    assert_eq!(
        multi_dim_eng.evaluate_context(&mut ctx_multi),
        Ok(Status::Continue)
    );
    let small_exact_eng: ContentNegotiationEngine = ContentNegotiationEngine::compile(
        ContentNegotiationConfig::default()
            .with_exact_profile(
                NegotiationProfile::for_path("/").with_media_types(["application/json"]),
            )
            .with_exact_profile(
                NegotiationProfile::for_path("/item").with_media_types(["application/json"]),
            ),
    )
    .unwrap();
    let mut ctx_star: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
    set_req_header(&mut ctx_star, ACCEPT, "*");
    assert_eq!(
        small_exact_eng.evaluate_context(&mut ctx_star),
        Ok(Status::Continue)
    );
    let mut ctx_small_miss: Context = make_ctx(Method::Get, "/ixxx", HttpVersion::Http1_1);
    assert_eq!(
        small_exact_eng.evaluate_context(&mut ctx_small_miss),
        Ok(Status::Continue)
    );
    let mut large_attrs: HashMap<String, ArcAnySendSync> = HashMap::with_capacity(32);
    let _: Option<ArcAnySendSync> = large_attrs.insert("k".to_owned(), Arc::new(1u8));
    assert!(find_attr_ref(&large_attrs, "k").is_some());
    assert!(find_attr_ref(&large_attrs, "miss").is_none());
    assert!(find_attr_slot_mut(&mut large_attrs, "k").is_some());
    assert!(find_attr_slot_mut(&mut large_attrs, "miss").is_none());
    let mut empty_attrs: HashMap<String, ArcAnySendSync> = HashMap::new();
    assert!(find_attr_ref(&empty_attrs, "k").is_none());
    assert!(find_attr_slot_mut(&mut empty_attrs, "k").is_none());
    let mut opt_s: Option<String> = Some("same".to_owned());
    assign_opt_str(&mut opt_s, Some("same"));
    assert_eq!(opt_s.as_deref(), Some("same"));
    assign_opt_str(&mut opt_s, Some("diff"));
    assert_eq!(opt_s.as_deref(), Some("diff"));
    assign_opt_str(&mut opt_s, None);
    assert!(opt_s.is_none());
    assign_opt_str(&mut opt_s, Some("fresh"));
    assert_eq!(opt_s.as_deref(), Some("fresh"));
    let mut large_exact_cfg: ContentNegotiationConfig = ContentNegotiationConfig::default();
    for idx in 0usize..10usize {
        large_exact_cfg = large_exact_cfg.with_exact_profile(
            NegotiationProfile::for_path(format!("/route-{idx}"))
                .with_media_types(["application/json", "text/html"]),
        );
    }
    large_exact_cfg = large_exact_cfg.with_exact_profile(
        NegotiationProfile::for_path("/").with_media_types(["application/json"]),
    );
    let large_exact_eng: ContentNegotiationEngine =
        ContentNegotiationEngine::compile(large_exact_cfg).unwrap();
    let mut ctx_r5: Context = make_ctx(Method::Get, "/route-5", HttpVersion::Http1_1);
    set_req_header(&mut ctx_r5, ACCEPT, "Application/JSON");
    assert_eq!(
        large_exact_eng.evaluate_context(&mut ctx_r5),
        Ok(Status::Continue)
    );
    let shared_res: ArcAnySendSync =
        find_attr_ref(ctx_r5.get_attributes(), NEGOTIATION_ATTR_MAP_KEY)
            .unwrap()
            .clone();
    assert_eq!(
        large_exact_eng.evaluate_context(&mut ctx_r5),
        Ok(Status::Continue)
    );
    drop(shared_res);
    let mut ctx_miss: Context = make_ctx(Method::Get, "/route-x", HttpVersion::Http1_1);
    assert_eq!(
        large_exact_eng.evaluate_context(&mut ctx_miss),
        Ok(Status::Continue)
    );
    let mut ctx_long_miss: Context =
        make_ctx(Method::Get, "/very-long-non-matching", HttpVersion::Http1_1);
    assert_eq!(
        large_exact_eng.evaluate_context(&mut ctx_long_miss),
        Ok(Status::Continue)
    );
    let mut ctx_mask_miss: Context = make_ctx(Method::Get, "/zoute-5", HttpVersion::Http1_1);
    assert_eq!(
        large_exact_eng.evaluate_context(&mut ctx_mask_miss),
        Ok(Status::Continue)
    );
    let mut ctx_wild_q: Context = make_ctx(Method::Get, "/route-5", HttpVersion::Http1_1);
    set_req_header(
        &mut ctx_wild_q,
        ACCEPT,
        "xxxx/html;q=0.4, text/xml;q=0.4, application/xml;q=0.3, */*;q=0.2, */*;q=0.8, */*;q=0.1, Text/HTML;q=0.5, text/html;q=0.9, text/*;q=0.2, App/json;q=0.3, Application/xml;q=0.3",
    );
    assert_eq!(
        large_exact_eng.evaluate_context(&mut ctx_wild_q),
        Ok(Status::Continue)
    );
    let mut ctx_slash: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
    set_req_header(
        &mut ctx_slash,
        ACCEPT,
        "text/plain;q=0.5, Application/JSON;q=0.9",
    );
    assert_eq!(
        large_exact_eng.evaluate_context(&mut ctx_slash),
        Ok(Status::Continue)
    );
    let mut ctx_wild: Context = make_ctx(Method::Get, "/route-5", HttpVersion::Http1_1);
    set_req_header(
        &mut ctx_wild,
        ACCEPT,
        "APPLICATION/*;q=0.4, application/json;q=0.9, application/json;q=0.2",
    );
    assert_eq!(
        large_exact_eng.evaluate_context(&mut ctx_wild),
        Ok(Status::Continue)
    );
    let mut ctx_same_len_no_slash: Context =
        make_ctx(Method::Get, "/route-5", HttpVersion::Http1_1);
    set_req_header(&mut ctx_same_len_no_slash, ACCEPT, "applicationXjson");
    assert!(
        large_exact_eng
            .evaluate_context(&mut ctx_same_len_no_slash)
            .is_err()
    );
    let mut ctx_diff_slash: Context = make_ctx(Method::Get, "/route-5", HttpVersion::Http1_1);
    set_req_header(&mut ctx_diff_slash, ACCEPT, "application/xmlx");
    assert!(
        large_exact_eng
            .evaluate_context(&mut ctx_diff_slash)
            .is_err()
    );

    let mut big_attr_ctx: Context = make_ctx(Method::Get, "/route-5", HttpVersion::Http1_1);
    for i in 0..20usize {
        big_attr_ctx.set_attribute(format!("k_{i}"), i);
    }
    assert!(find_attr_ref(big_attr_ctx.get_attributes(), NEGOTIATION_ATTR_MAP_KEY).is_none());
    let _: Option<ArcAnySendSync> = big_attr_ctx
        .get_mut_attributes()
        .insert(NEGOTIATION_ATTR_MAP_KEY.to_owned(), Arc::new(42u64));
    large_exact_eng.apply_response_headers(&mut big_attr_ctx);

    let long_profile: NegotiationProfile = NegotiationProfile::for_path("/")
        .with_media_types([
            "application/vnd.very.long.enterprise.media.type.one.alpha.beta.gamma.delta.epsilon.zeta.eta.theta+json",
        ])
        .with_languages([
            "en-US-x-very-long-private-use-language-tag-alpha-beta-gamma-delta-epsilon-zeta-eta-theta-iota-kappa-lambda-mu-nu-xi-omicron-pi-rho-sigma-tau",
        ])
        .with_set_content_type(true)
        .with_set_content_language(true);
    let long_eng: ContentNegotiationEngine = ContentNegotiationEngine::compile(
        ContentNegotiationConfig::default().with_default_profile(long_profile),
    )
    .unwrap();
    let mut c_long_res: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1);
    assert_eq!(
        long_eng.evaluate_context(&mut c_long_res),
        Ok(Status::Continue)
    );
    long_eng.apply_response_headers(&mut c_long_res);
    let mut c_long_res_ne: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1);
    assert_eq!(
        long_eng.evaluate_context(&mut c_long_res_ne),
        Ok(Status::Continue)
    );
    c_long_res_ne
        .get_mut_response()
        .set_header(VARY, "Origin")
        .set_header(CONTENT_TYPE, "text/plain")
        .set_header(CONTENT_LANGUAGE, "fr");
    long_eng.apply_response_headers(&mut c_long_res_ne);
    let mut c_long_res_lg: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1);
    assert_eq!(
        long_eng.evaluate_context(&mut c_long_res_lg),
        Ok(Status::Continue)
    );
    c_long_res_lg.get_mut_response().set_header("x-seed", "1");
    c_long_res_lg
        .get_mut_response()
        .get_mut_headers()
        .reserve(32);
    long_eng.apply_response_headers(&mut c_long_res_lg);
    long_eng.apply_response_headers(&mut c_long_res_lg);

    let no_vary_prof: NegotiationProfile = NegotiationProfile::for_path("/")
        .with_media_types(["application/json"])
        .with_inject_vary(false)
        .with_set_content_type(false)
        .with_set_content_language(false);
    let no_vary_eng: ContentNegotiationEngine = ContentNegotiationEngine::compile(
        ContentNegotiationConfig::default().with_default_profile(no_vary_prof),
    )
    .unwrap();
    let mut c_nv_empty: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1);
    assert_eq!(
        no_vary_eng.evaluate_context(&mut c_nv_empty),
        Ok(Status::Continue)
    );
    no_vary_eng.apply_response_headers(&mut c_nv_empty);
    let mut c_nv_ne: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1);
    assert_eq!(
        no_vary_eng.evaluate_context(&mut c_nv_ne),
        Ok(Status::Continue)
    );
    c_nv_ne
        .get_mut_response()
        .set_header(VARY, "Origin")
        .set_header(CONTENT_TYPE, "text/plain")
        .set_header(CONTENT_LANGUAGE, "en")
        .set_header("host", "example.com")
        .set_header("x-twelve-chr", "1")
        .set_header("x-sixteen-ch-hdr", "1");
    no_vary_eng.apply_response_headers(&mut c_nv_ne);
    let mut c_nv_seed: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1);
    assert_eq!(
        no_vary_eng.evaluate_context(&mut c_nv_seed),
        Ok(Status::Continue)
    );
    c_nv_seed.get_mut_response().set_header("x-seed", "1");
    no_vary_eng.apply_response_headers(&mut c_nv_seed);
    let mut c_long_ne_miss: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1);
    assert_eq!(
        long_eng.evaluate_context(&mut c_long_ne_miss),
        Ok(Status::Continue)
    );
    c_long_ne_miss.get_mut_response().set_header("x-seed", "1");
    long_eng.apply_response_headers(&mut c_long_ne_miss);
    let mut c_nv_lg: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1);
    assert_eq!(
        no_vary_eng.evaluate_context(&mut c_nv_lg),
        Ok(Status::Continue)
    );
    c_nv_lg.get_mut_response().set_header("x-seed", "1");
    c_nv_lg.get_mut_response().get_mut_headers().reserve(32);
    no_vary_eng.apply_response_headers(&mut c_nv_lg);

    let empty_offers: Vec<CompiledTokenOffer> = Vec::new();
    assert_eq!(
        negotiate_token_with_identity(Some("a, b"), &empty_offers, 32, 128, false, None),
        Ok(None)
    );
    let enc_offers: Vec<CompiledTokenOffer> = vec![
        compile_token_offer(NegotiationDimension::Encoding, "br").unwrap(),
        compile_token_offer(NegotiationDimension::Encoding, "gzip").unwrap(),
        compile_token_offer(NegotiationDimension::Encoding, "identity").unwrap(),
    ];
    assert_eq!(
        negotiate_token_with_identity(Some("deflate, gzip"), &enc_offers, 32, 128, true, Some(2)),
        Ok(Some((1, 1000)))
    );
    assert_eq!(
        negotiate_token_with_identity(Some("gzip, br"), &enc_offers, 32, 128, true, Some(2)),
        Ok(Some((0, 1000)))
    );
    assert_eq!(
        negotiate_token_with_identity(Some("gzip, BR"), &enc_offers, 32, 128, true, Some(2)),
        Ok(Some((0, 1000)))
    );
    assert_eq!(
        negotiate_token_with_identity(Some("deflate, *"), &enc_offers, 32, 128, true, Some(2)),
        Ok(Some((0, 1000)))
    );
    assert_eq!(
        negotiate_token_with_identity(Some("deflate, lz4"), &enc_offers, 32, 128, true, Some(2)),
        Ok(Some((2, 1)))
    );
    assert_eq!(
        negotiate_token_with_identity(Some("a, b, c"), &enc_offers, 2, 128, true, Some(2)),
        Err(())
    );
    assert_eq!(
        negotiate_token_with_identity(Some(", , br"), &enc_offers, 2, 128, true, Some(2)),
        Ok(Some((0, 1000)))
    );
    assert_eq!(
        negotiate_token_with_identity(Some("x, *"), &empty_offers, 32, 128, false, None),
        Ok(None)
    );
    assert_eq!(
        negotiate_token_with_identity(Some("deflate;q=0.5"), &enc_offers, 32, 128, true, Some(2)),
        Ok(Some((2, 1)))
    );
    assert_eq!(
        negotiate_media(Some("application/json"), &[], 32, 128),
        Ok(None)
    );
    assert_eq!(negotiate_language(Some("en-US"), &[], 32, 128), Ok(None));

    let mut resp_mv: Response = Response::default();
    merge_response_vary(&mut resp_mv, VARY_BIT_ACCEPT, "Accept");
    let mut resp_mv_miss: Response = Response::default();
    resp_mv_miss.set_header("x-seed", "1");
    merge_response_vary(&mut resp_mv_miss, VARY_BIT_ACCEPT, "Accept");
    let mut dq_mv_empty: VecDeque<String> = VecDeque::from(["".to_owned()]);
    merge_vary_deque_in_place(&mut dq_mv_empty, VARY_BIT_ACCEPT, "Accept");
    let mut dq_mv_pre_empty: VecDeque<String> = VecDeque::from(["Origin".to_owned()]);
    merge_vary_deque_in_place(&mut dq_mv_pre_empty, VARY_BIT_ACCEPT, "");
    let mut trie_nodes: Vec<PrefixTrieNode> = vec![PrefixTrieNode::default()];
    for i in 0..8usize {
        insert_prefix_trie(&mut trie_nodes, &format!("/s{i}"), i);
    }
    assert_eq!(lookup_prefix_trie(&trie_nodes, "/s3/sub"), Some(3));

    let mut ctx_slot: Context = Context::default();
    let arc1: ArcAnySendSync = Arc::new(1u8);
    let arc2: ArcAnySendSync = Arc::new(2u8);
    set_attr_reusing_slot_ref(&mut ctx_slot, NEGOTIATION_ATTR_MAP_KEY, &arc1);
    set_attr_reusing_slot_ref(&mut ctx_slot, NEGOTIATION_ATTR_MAP_KEY, &arc1);
    set_attr_reusing_slot_ref(&mut ctx_slot, NEGOTIATION_ATTR_MAP_KEY, &arc2);
    set_attr_reusing_slot(&mut ctx_slot, NEGOTIATION_ATTR_MAP_KEY, Arc::new(3u8));
    let lang_lower: Vec<CompiledTokenOffer> =
        vec![compile_token_offer(NegotiationDimension::Language, "en-us").unwrap()];
    assert_eq!(
        negotiate_language(Some("en-us"), &lang_lower, 32, 128),
        Ok(Some((0, 1000)))
    );
    assert_eq!(
        negotiate_token_with_identity(
            Some("a;q=1, b;q=1, c;q=1"),
            &enc_offers,
            2,
            128,
            true,
            Some(2)
        ),
        Err(())
    );
    assert_eq!(
        negotiate_token_with_identity(Some("identity;q=0"), &enc_offers, 32, 128, true, Some(2)),
        Ok(None)
    );
    assert_eq!(
        negotiate_token_with_identity(Some("deflate;q=0.5"), &enc_offers, 32, 128, true, None),
        Ok(None)
    );
    assert_eq!(
        negotiate_token_with_identity(Some("deflate;q=0.5"), &enc_offers, 32, 128, false, Some(2)),
        Ok(None)
    );
    let mut dq_mv_none: VecDeque<String> = VecDeque::new();
    merge_vary_deque_in_place(&mut dq_mv_none, VARY_BIT_ACCEPT, "Accept");
}
