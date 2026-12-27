use super::*;

fn test_runtime() -> Runtime {
    Builder::new_current_thread().enable_all().build().unwrap()
}

fn make_ctx(method: Method, path: &str, version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method);
    req.set_path(path.to_owned());
    req.set_version(version);
    ctx
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server, RequestConfig::default(), false);
    (stream, client)
}

#[test]
fn test_simd_validators_and_extension_scanner() {
    assert!(!has_unsafe_path_byte_simd(b"/docs"));
    assert!(has_unsafe_path_byte_simd(b"/doc\rs"));
    assert!(has_unsafe_path_byte_simd(b"/doc\ns"));
    assert!(has_unsafe_path_byte_simd(b"/doc\x00s"));
    assert!(has_unsafe_path_byte_simd(b"/doc\x7fs"));
    assert!(has_unsafe_path_byte_simd(b"/doc\\s"));
    assert!(!has_unsafe_path_byte_simd(
        b"/very/long/clean/seo/canonical/path/segment/without/bad/bytes"
    ));
    assert!(has_unsafe_path_byte_simd(
        b"/very/long/path/\r/with/ctl/in/first/chunk/segment"
    ));
    assert!(has_unsafe_path_byte_simd(
        b"/very/long/clean/prefix/before/bad/tail/byte\\end"
    ));
    assert!(has_unsafe_path_byte_simd(
        b"/very/long/clean/prefix/before/bad/tail/del\x7fend"
    ));
    assert!(!has_invalid_header_byte_simd(b"public\tmax-age=60"));
    assert!(has_invalid_header_byte_simd(b"bad\rval"));
    assert!(has_invalid_header_byte_simd(b"bad\x7fval"));
    assert!(!has_invalid_header_byte_simd(
        b"public, max-age=86400,\ts-maxage=3600, immutable"
    ));
    assert!(has_invalid_header_byte_simd(
        b"public, max-age=\r86400, s-maxage=3600, immutable"
    ));
    assert!(has_invalid_header_byte_simd(
        b"public, max-age=86400, s-maxage=3600, bad\x7fend"
    ));
    assert!(!has_file_extension(b"/"));
    assert!(!has_file_extension(b"/docs/"));
    assert!(!has_file_extension(b"/docs"));
    assert!(!has_file_extension(b"/v1.2/users"));
    assert!(!has_file_extension(b"/docs/."));
    assert!(!has_file_extension(b"/docs/.."));
    assert!(!has_file_extension(b"/docs/.env"));
    assert!(!has_file_extension(b"/docs/foo."));
    assert!(!has_file_extension(b"/docs/foo..js"));
    assert!(!has_file_extension(b"/docs/foo.a-b"));
    assert!(!has_file_extension(b"/docs/foo.12345678901234567"));
    assert!(!has_file_extension(b".js"));
    assert!(!has_file_extension(b"plain"));
    assert!(has_file_extension(b"/app.js"));
    assert!(has_file_extension(b"/assets/archive.tar.gz"));
    assert!(has_file_extension(b"/sitemap.xml"));
}

#[test]
fn test_path_and_config_validators_and_errors() {
    assert_eq!(method_to_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_to_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_to_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_to_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(method_to_bit(&Method::Trace), METHOD_BIT_OTHER);
    assert_eq!(normalize_rule_path("/").unwrap().as_ref(), "/");
    let tripleslash: String = [ROOT_PATH, ROOT_PATH, ROOT_PATH].concat();
    assert_eq!(normalize_rule_path(&tripleslash).unwrap().as_ref(), "/");
    assert_eq!(normalize_rule_path("/docs/").unwrap().as_ref(), "/docs");
    assert!(matches!(
        normalize_rule_path(""),
        Err(TrailingSlashError::InvalidPath(_))
    ));
    assert!(matches!(
        normalize_rule_path("docs"),
        Err(TrailingSlashError::InvalidPath(_))
    ));
    assert!(matches!(
        normalize_rule_path("/bad path"),
        Err(TrailingSlashError::InvalidPath(_))
    ));
    assert!(matches!(
        normalize_rule_path("/bad\\path"),
        Err(TrailingSlashError::InvalidPath(_))
    ));
    assert_eq!(normalize_lookup_path("/"), "/");
    assert_eq!(normalize_lookup_path(&tripleslash), "/");
    assert_eq!(normalize_lookup_path("/api/v1/"), "/api/v1");
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(matches_segment_prefix("/api/v1", "/api"));
    assert!(!matches_segment_prefix("/apiv1", "/api"));
    assert_eq!(
        validate_cache_control(" public, max-age=60 ")
            .unwrap()
            .as_ref(),
        "public, max-age=60"
    );
    assert!(matches!(
        validate_cache_control("   "),
        Err(TrailingSlashError::InvalidCacheControl(_))
    ));
    assert!(matches!(
        validate_cache_control(&"a".repeat(MAX_CACHE_CONTROL_LEN + 1)),
        Err(TrailingSlashError::InvalidCacheControl(_))
    ));
    assert!(matches!(
        validate_cache_control("bad\r\nheader"),
        Err(TrailingSlashError::InvalidCacheControl(_))
    ));
    let https_origin: String = [SCHEME_HTTPS_PREFIX, "example.com/"].concat();
    assert_eq!(
        validate_canonical_origin(&https_origin).unwrap().as_ref(),
        [SCHEME_HTTPS_PREFIX, "example.com"].concat()
    );
    let http_origin: String = [SCHEME_HTTP_PREFIX, "localhost:8080"].concat();
    assert_eq!(
        validate_canonical_origin(&http_origin).unwrap().as_ref(),
        http_origin
    );
    assert!(matches!(
        validate_canonical_origin("ftp:invalid"),
        Err(TrailingSlashError::InvalidCanonicalOrigin(_))
    ));
    assert!(matches!(
        validate_canonical_origin(SCHEME_HTTPS_PREFIX),
        Err(TrailingSlashError::InvalidCanonicalOrigin(_))
    ));
    let origin_with_path: String = [SCHEME_HTTPS_PREFIX, "example.com/sub"].concat();
    assert!(matches!(
        validate_canonical_origin(&origin_with_path),
        Err(TrailingSlashError::InvalidCanonicalOrigin(_))
    ));
    let origin_with_q: String = [SCHEME_HTTPS_PREFIX, "example.com?a=1"].concat();
    assert!(matches!(
        validate_canonical_origin(&origin_with_q),
        Err(TrailingSlashError::InvalidCanonicalOrigin(_))
    ));
    let origin_with_frag: String = [SCHEME_HTTPS_PREFIX, "example.com#x"].concat();
    assert!(matches!(
        validate_canonical_origin(&origin_with_frag),
        Err(TrailingSlashError::InvalidCanonicalOrigin(_))
    ));
    let origin_with_sp: String = [SCHEME_HTTPS_PREFIX, "example .com"].concat();
    assert!(matches!(
        validate_canonical_origin(&origin_with_sp),
        Err(TrailingSlashError::InvalidCanonicalOrigin(_))
    ));
    let origin_with_lt: String = [SCHEME_HTTPS_PREFIX, "example<.com"].concat();
    assert!(matches!(
        validate_canonical_origin(&origin_with_lt),
        Err(TrailingSlashError::InvalidCanonicalOrigin(_))
    ));
    let origin_with_gt: String = [SCHEME_HTTPS_PREFIX, "example>.com"].concat();
    assert!(matches!(
        validate_canonical_origin(&origin_with_gt),
        Err(TrailingSlashError::InvalidCanonicalOrigin(_))
    ));
    let origin_long: String = [SCHEME_HTTPS_PREFIX, &"a".repeat(MAX_CANONICAL_ORIGIN_LEN)].concat();
    assert!(matches!(
        validate_canonical_origin(&origin_long),
        Err(TrailingSlashError::InvalidCanonicalOrigin(_))
    ));
    let origin_ctl: String = [SCHEME_HTTPS_PREFIX, "example\r.com"].concat();
    assert!(matches!(
        validate_canonical_origin(&origin_ctl),
        Err(TrailingSlashError::InvalidCanonicalOrigin(_))
    ));
    let errors: [TrailingSlashError; 5] = [
        TrailingSlashError::InvalidPath("bad".to_owned()),
        TrailingSlashError::InvalidCacheControl("bad".to_owned()),
        TrailingSlashError::InvalidCanonicalOrigin("bad".to_owned()),
        TrailingSlashError::DuplicateRule("/dup".to_owned()),
        TrailingSlashError::AlreadyInitialized,
    ];
    for err in errors {
        assert!(!err.to_string().is_empty());
    }
}

#[test]
fn test_redirect_status_presets_and_path_canonicalization() {
    let statuses: [(TrailingSlashRedirectStatus, u16); 4] = [
        (TrailingSlashRedirectStatus::MovedPermanently, 301),
        (TrailingSlashRedirectStatus::Found, 302),
        (TrailingSlashRedirectStatus::TemporaryRedirect, 307),
        (TrailingSlashRedirectStatus::PermanentRedirect, 308),
    ];
    for (st, code) in statuses {
        assert_eq!(st.code(), code);
        assert!(!st.reason_phrase().is_empty());
        assert!(st.status_line().contains(&code.to_string()));
    }
    let strip_p: TrailingSlashPolicy = TrailingSlashPolicy::default();
    assert_eq!(strip_p.get_mode(), TrailingSlashMode::Strip);
    let append_p: TrailingSlashPolicy =
        TrailingSlashPolicy::from_preset(TrailingSlashPreset::SeoAppend301);
    assert_eq!(append_p.get_mode(), TrailingSlashMode::Append);
    let strict_p: TrailingSlashPolicy =
        TrailingSlashPolicy::from_preset(TrailingSlashPreset::StrictStrip308);
    assert_eq!(
        strict_p.get_status(),
        TrailingSlashRedirectStatus::PermanentRedirect
    );
    let dis_p: TrailingSlashPolicy =
        TrailingSlashPolicy::from_preset(TrailingSlashPreset::Disabled);
    assert_eq!(dis_p.get_mode(), TrailingSlashMode::Disabled);
    let custom_p: TrailingSlashPolicy = TrailingSlashPolicy::default()
        .with_mode(TrailingSlashMode::Append)
        .with_status(TrailingSlashRedirectStatus::Found)
        .with_enforced_methods(METHOD_BIT_GET)
        .with_skip_file_extensions(false)
        .with_preserve_query(false)
        .with_block_open_redirect(false)
        .with_emit_canonical_link(false)
        .with_emit_canonical_header(true)
        .with_cache_control(Some("no-store"));
    assert_eq!(custom_p.get_status(), TrailingSlashRedirectStatus::Found);
    assert!(custom_p.get_emit_canonical_header());
    assert!(matches!(
        evaluate_path_canonical("", TrailingSlashMode::Strip, true, true),
        PathEvalKind::Unsafe
    ));
    assert!(matches!(
        evaluate_path_canonical("docs", TrailingSlashMode::Strip, true, true),
        PathEvalKind::Unsafe
    ));
    assert!(matches!(
        evaluate_path_canonical("/bad\\path", TrailingSlashMode::Strip, true, true),
        PathEvalKind::Unsafe
    ));
    assert!(matches!(
        evaluate_path_canonical("/", TrailingSlashMode::Strip, true, true),
        PathEvalKind::Canonical
    ));
    assert!(matches!(
        evaluate_path_canonical("/", TrailingSlashMode::Append, true, true),
        PathEvalKind::Canonical
    ));
    let evil_smuggle: String = [ROOT_PATH, ROOT_PATH, "evil.com/"].concat();
    assert!(matches!(
        evaluate_path_canonical(&evil_smuggle, TrailingSlashMode::Strip, true, true),
        PathEvalKind::Unsafe
    ));
    let collapsed_strip: PathEvalKind<'_> =
        evaluate_path_canonical(&evil_smuggle, TrailingSlashMode::Strip, true, false);
    assert!(matches!(
        collapsed_strip,
        PathEvalKind::Redirect(ref c) if c.as_ref() == "/evil.com"
    ));
    let evil_no_trail: String = [ROOT_PATH, ROOT_PATH, "evil"].concat();
    assert!(matches!(
        evaluate_path_canonical(&evil_no_trail, TrailingSlashMode::Strip, true, false),
        PathEvalKind::Redirect(ref c) if c.as_ref() == "/evil"
    ));
    let evil_file: String = [ROOT_PATH, ROOT_PATH, "app.js"].concat();
    assert!(matches!(
        evaluate_path_canonical(&evil_file, TrailingSlashMode::Strip, true, false),
        PathEvalKind::Redirect(ref c) if c.as_ref() == "/app.js"
    ));
    let triple_slash: String = [ROOT_PATH, ROOT_PATH, ROOT_PATH].concat();
    assert!(matches!(
        evaluate_path_canonical(&triple_slash, TrailingSlashMode::Strip, true, false),
        PathEvalKind::Redirect(ref c) if c.as_ref() == "/"
    ));
    let evil_append_ok: String = [ROOT_PATH, ROOT_PATH, "docs/"].concat();
    assert!(matches!(
        evaluate_path_canonical(&evil_append_ok, TrailingSlashMode::Append, true, false),
        PathEvalKind::Redirect(ref c) if c.as_ref() == "/docs/"
    ));
    let multi_trail: String = ["/docs", ROOT_PATH, ROOT_PATH].concat();
    assert!(matches!(
        evaluate_path_canonical(&multi_trail, TrailingSlashMode::Append, true, true),
        PathEvalKind::Redirect(ref c) if c.as_ref() == "/docs/"
    ));
    assert!(matches!(
        evaluate_path_canonical("/docs/", TrailingSlashMode::Append, true, true),
        PathEvalKind::Canonical
    ));
    assert!(matches!(
        evaluate_path_canonical("/docs", TrailingSlashMode::Append, true, true),
        PathEvalKind::Redirect(ref c) if c.as_ref() == "/docs/"
    ));
    assert!(matches!(
        evaluate_path_canonical("/app.js", TrailingSlashMode::Append, true, true),
        PathEvalKind::SkippedExtension
    ));
    assert!(matches!(
        evaluate_path_canonical("/docs", TrailingSlashMode::Disabled, true, true),
        PathEvalKind::Canonical
    ));
}

#[test]
fn test_redirect_location_wire_and_headers() {
    let mut querys: RequestQuerys = HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    let mut v1: VecDeque<String> = VecDeque::new();
    v1.push_back("1".to_owned());
    let mut v2: VecDeque<String> = VecDeque::new();
    v2.push_back(String::new());
    querys.insert("a".to_owned(), v1);
    querys.insert("flag".to_owned(), v2);
    let loc: String = build_redirect_location("/docs", &querys, true).unwrap();
    assert!(loc.starts_with("/docs?"));
    assert!(loc.contains("a=1"));
    assert!(loc.contains("flag"));
    assert_eq!(
        build_redirect_location("/docs", &querys, false).unwrap(),
        "/docs"
    );
    let mut bad_key_q: RequestQuerys = HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    let mut bkv: VecDeque<String> = VecDeque::new();
    bkv.push_back("1".to_owned());
    bad_key_q.insert("bad\rkey".to_owned(), bkv);
    assert!(build_redirect_location("/docs", &bad_key_q, true).is_none());
    let mut bad_val_q: RequestQuerys = HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    let mut bvv: VecDeque<String> = VecDeque::new();
    bvv.push_back("bad\\val".to_owned());
    bad_val_q.insert("k".to_owned(), bvv);
    assert!(build_redirect_location("/docs", &bad_val_q, true).is_none());
    let pol: CompiledPolicy = compile_policy(
        &TrailingSlashPolicy::default()
            .with_emit_canonical_link(true)
            .with_emit_canonical_header(true),
        0,
        false,
    )
    .unwrap();
    let origin: String = [SCHEME_HTTPS_PREFIX, "example.com"].concat();
    let wire_small: Arc<[u8]> = build_redirect_wire_h1(&pol, Some(&origin), "/docs?a=1", "/docs");
    let wire_small_str: &str = from_utf8(wire_small.as_ref()).unwrap();
    assert!(wire_small_str.starts_with(WIRE_STATUS_301));
    assert!(wire_small_str.contains("location: /docs?a=1\r\n"));
    assert!(wire_small_str.contains("x-canonical-path: /docs\r\n"));
    assert!(wire_small_str.contains("rel=\"canonical\"\r\n"));
    let long_loc: String = format!("/{}", "a".repeat(REDIRECT_WIRE_STACK_CAP));
    let wire_big: Arc<[u8]> = build_redirect_wire_h1(&pol, Some(&origin), &long_loc, &long_loc);
    let wire_big_str: &str = from_utf8(wire_big.as_ref()).unwrap();
    assert!(wire_big_str.starts_with(WIRE_STATUS_301));
    assert!(wire_big_str.contains(&long_loc));
    let bare_pol: CompiledPolicy = compile_policy(
        &TrailingSlashPolicy::default()
            .with_emit_canonical_link(false)
            .with_emit_canonical_header(false)
            .with_cache_control::<&str>(None),
        0,
        false,
    )
    .unwrap();
    let wire_bare: Arc<[u8]> = build_redirect_wire_h1(&bare_pol, None, &long_loc, &long_loc);
    let wire_bare_str: &str = from_utf8(wire_bare.as_ref()).unwrap();
    assert!(!wire_bare_str.contains("cache-control:"));
    let mut hdrs: ResponseHeaders = HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    assert!(write_response_header(
        &mut hdrs,
        HEADER_X_CANONICAL_PATH,
        "/a",
        true
    ));
    assert!(!write_response_header(
        &mut hdrs,
        HEADER_X_CANONICAL_PATH,
        "/b",
        true
    ));
    assert!(write_response_header(
        &mut hdrs,
        HEADER_X_CANONICAL_PATH,
        "/b",
        false
    ));
    hdrs.get_mut(HEADER_X_CANONICAL_PATH).unwrap().clear();
    assert!(write_response_header(
        &mut hdrs,
        HEADER_X_CANONICAL_PATH,
        "/c",
        false
    ));
}

#[test]
fn test_engine_compile_rules_evaluation_and_response_headers() {
    assert!(matches!(
        TrailingSlashEngine::compile(
            TrailingSlashConfig::default()
                .with_rule(TrailingSlashPathRule::exact(
                    "/dup",
                    TrailingSlashPolicy::default()
                ))
                .with_rule(TrailingSlashPathRule::exact(
                    "/dup/",
                    TrailingSlashPolicy::default()
                ))
        ),
        Err(TrailingSlashError::DuplicateRule(_))
    ));
    assert!(matches!(
        TrailingSlashEngine::compile(
            TrailingSlashConfig::default()
                .with_rule(TrailingSlashPathRule::prefix(
                    "/api",
                    TrailingSlashPolicy::default()
                ))
                .with_rule(TrailingSlashPathRule::prefix(
                    "/api/",
                    TrailingSlashPolicy::default()
                ))
        ),
        Err(TrailingSlashError::DuplicateRule(_))
    ));
    let origin: String = [SCHEME_HTTPS_PREFIX, "example.com"].concat();
    let cfg: TrailingSlashConfig = TrailingSlashConfig::default()
        .with_canonical_origin(&origin)
        .with_skip_if_present(true)
        .with_default_policy(
            TrailingSlashPolicy::from_preset(TrailingSlashPreset::SeoStrip301)
                .with_emit_canonical_header(true),
        )
        .with_rule(TrailingSlashPathRule::exact(
            "/special",
            TrailingSlashPolicy::from_preset(TrailingSlashPreset::SeoAppend301)
                .with_status(TrailingSlashRedirectStatus::TemporaryRedirect),
        ))
        .with_rule(TrailingSlashPathRule::prefix(
            "/legacy",
            TrailingSlashPolicy::from_preset(TrailingSlashPreset::Disabled),
        ))
        .with_rule(TrailingSlashPathRule::prefix(
            "/legacy/v2",
            TrailingSlashPolicy::from_preset(TrailingSlashPreset::StrictStrip308)
                .with_emit_canonical_link(false)
                .with_emit_canonical_header(false),
        ));
    let engine: TrailingSlashEngine = TrailingSlashEngine::compile(cfg).unwrap();
    let mut ctx_root: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
    let dec_root: TrailingSlashDecision = engine.evaluate_request(&mut ctx_root);
    assert_eq!(
        dec_root.get_outcome(),
        TrailingSlashOutcome::PassedCanonical
    );
    assert_eq!(dec_root.get_canonical_path(), "/");
    assert_eq!(engine.apply_response_headers(&mut ctx_root), 2);
    assert_eq!(engine.apply_response_headers(&mut ctx_root), 0);
    ctx_root.get_mut_request().set_path("/docs".to_owned());
    let dec_docs: TrailingSlashDecision = engine.evaluate_request(&mut ctx_root);
    assert_eq!(
        dec_docs.get_outcome(),
        TrailingSlashOutcome::PassedCanonical
    );
    assert_eq!(dec_docs.get_canonical_path(), "/docs");
    assert!(!dec_docs.get_matched_override());
    let mut ctx_strip: Context = make_ctx(Method::Get, "/docs/", HttpVersion::Http1_1);
    let dec_strip: TrailingSlashDecision = engine.evaluate_request(&mut ctx_strip);
    assert_eq!(dec_strip.get_outcome(), TrailingSlashOutcome::Redirected);
    assert_eq!(dec_strip.get_redirect_status(), Some(301));
    assert_eq!(
        dec_strip.try_get_redirect_location().as_deref(),
        Some("/docs")
    );
    assert_eq!(engine.apply_response_headers(&mut ctx_strip), 0);
    let mut ctx_exact: Context = make_ctx(Method::Get, "/special", HttpVersion::Http1_1);
    let dec_exact: TrailingSlashDecision = engine.evaluate_request(&mut ctx_exact);
    assert_eq!(dec_exact.get_outcome(), TrailingSlashOutcome::Redirected);
    assert_eq!(dec_exact.get_redirect_status(), Some(307));
    assert!(dec_exact.get_matched_override());
    assert_eq!(
        dec_exact.try_get_redirect_location().as_deref(),
        Some("/special/")
    );
    let mut ctx_dis: Context = make_ctx(Method::Get, "/legacy/old/", HttpVersion::Http1_1);
    let dec_dis: TrailingSlashDecision = engine.evaluate_request(&mut ctx_dis);
    assert_eq!(dec_dis.get_outcome(), TrailingSlashOutcome::SkippedDisabled);
    assert!(dec_dis.get_matched_override());
    let mut ctx_v2: Context = make_ctx(Method::Post, "/legacy/v2/items", HttpVersion::Http1_1);
    let dec_v2: TrailingSlashDecision = engine.evaluate_request(&mut ctx_v2);
    assert_eq!(dec_v2.get_outcome(), TrailingSlashOutcome::PassedCanonical);
    assert_eq!(engine.apply_response_headers(&mut ctx_v2), 0);
    let mut ctx_method: Context = make_ctx(Method::Post, "/docs/", HttpVersion::Http1_1);
    let dec_method: TrailingSlashDecision = engine.evaluate_request(&mut ctx_method);
    assert_eq!(
        dec_method.get_outcome(),
        TrailingSlashOutcome::SkippedMethod
    );
    let mut ctx_ext: Context = make_ctx(Method::Get, "/app.js", HttpVersion::Http1_1);
    let dec_ext: TrailingSlashDecision = engine.evaluate_request(&mut ctx_ext);
    assert_eq!(
        dec_ext.get_outcome(),
        TrailingSlashOutcome::SkippedFileExtension
    );
    let evil: String = [ROOT_PATH, ROOT_PATH, "evil.com/"].concat();
    let mut ctx_unsafe: Context = make_ctx(Method::Get, &evil, HttpVersion::Http1_1);
    let dec_unsafe: TrailingSlashDecision = engine.evaluate_request(&mut ctx_unsafe);
    assert_eq!(
        dec_unsafe.get_outcome(),
        TrailingSlashOutcome::RejectedUnsafePath
    );
    let mut ctx_empty: Context = Context::default();
    assert_eq!(engine.apply_response_headers(&mut ctx_empty), 0);
    let snap: TrailingSlashMetricsSnapshot = engine.metrics();
    assert!(snap.get_requests_evaluated() >= 8);
    assert_eq!(snap.get_redirected_strip(), 1);
    assert_eq!(snap.get_redirected_append(), 1);
    assert_eq!(snap.get_rejected_unsafe(), 1);
    engine.reset_metrics();
    assert_eq!(engine.metrics().get_requests_evaluated(), 0);
}

#[test]
fn test_wire_streaming_h1_h2_head_and_global_plugin_hooks() {
    let rt: Runtime = test_runtime();
    rt.block_on(async {
        assert!(!TrailingSlashPlugin::is_initialized());
        assert!(TrailingSlashPlugin::engine().is_none());
        assert_eq!(TrailingSlashPlugin::metrics().get_requests_evaluated(), 0);
        TrailingSlashPlugin::reset_metrics();
        let (mut s0, _c0): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx0: Context = make_ctx(Method::Get, "/docs/", HttpVersion::Http1_1);
        assert_eq!(
            TrailingSlashRequestHook::try_handle_sync(&mut s0, &mut ctx0),
            Some(Status::Continue)
        );
        let h0: TrailingSlashRequestHook = TrailingSlashRequestHook::new(&mut s0, &mut ctx0).await;
        assert_eq!(h0.handle(&mut s0, &mut ctx0).await, Status::Continue);
        assert_eq!(
            TrailingSlashResponseHook::try_handle_sync(&mut s0, &mut ctx0),
            Some(Status::Continue)
        );
        let r0: TrailingSlashResponseHook =
            TrailingSlashResponseHook::new(&mut s0, &mut ctx0).await;
        assert_eq!(r0.handle(&mut s0, &mut ctx0).await, Status::Continue);
        let engine: TrailingSlashEngine = TrailingSlashPlugin::init(
            TrailingSlashConfig::from_preset(TrailingSlashPreset::SeoStrip301).with_default_policy(
                TrailingSlashPolicy::from_preset(TrailingSlashPreset::SeoStrip301)
                    .with_emit_canonical_header(true),
            ),
        )
        .unwrap();
        assert!(TrailingSlashPlugin::is_initialized());
        assert!(TrailingSlashPlugin::engine().is_some());
        assert!(matches!(
            TrailingSlashPlugin::init(TrailingSlashConfig::default()),
            Err(TrailingSlashError::AlreadyInitialized)
        ));
        let (mut s1, mut c1): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_h1: Context = make_ctx(Method::Get, "/guide/", HttpVersion::Http1_1);
        assert_eq!(
            TrailingSlashRequestHook::try_handle_sync(&mut s1, &mut ctx_h1),
            None
        );
        let h1: TrailingSlashRequestHook =
            TrailingSlashRequestHook::new(&mut s1, &mut ctx_h1).await;
        assert_eq!(h1.handle(&mut s1, &mut ctx_h1).await, Status::Reject);
        drop(s1);
        let mut buf1: Vec<u8> = Vec::new();
        let _: usize = c1.read_to_end(&mut buf1).await.unwrap();
        let raw1: String = String::from_utf8(buf1).unwrap();
        assert!(raw1.starts_with(WIRE_STATUS_301));
        assert!(raw1.contains("location: /guide\r\n"));
        let (mut s2, mut c2): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_h1_head: Context = make_ctx(Method::Head, "/bad\\x", HttpVersion::Http1_1);
        assert_eq!(
            engine.handle_request(&mut s2, &mut ctx_h1_head).await,
            Status::Reject
        );
        drop(s2);
        let mut buf2: Vec<u8> = Vec::new();
        let _: usize = c2.read_to_end(&mut buf2).await.unwrap();
        assert_eq!(buf2.as_slice(), WIRE_400_HEAD);
        let (mut s3, mut c3): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_h1_400: Context = make_ctx(Method::Get, "/bad\\x", HttpVersion::Http1_1);
        let h3: TrailingSlashRequestHook =
            TrailingSlashRequestHook::new(&mut s3, &mut ctx_h1_400).await;
        assert_eq!(h3.handle(&mut s3, &mut ctx_h1_400).await, Status::Reject);
        drop(s3);
        let mut buf3: Vec<u8> = Vec::new();
        let _: usize = c3.read_to_end(&mut buf3).await.unwrap();
        assert!(buf3.ends_with(REJECT_400_BODY));
        let (mut s4, _c4): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_h2_redir: Context = make_ctx(Method::Get, "/guide/", HttpVersion::Http2);
        assert_eq!(
            engine.handle_request(&mut s4, &mut ctx_h2_redir).await,
            Status::Reject
        );
        assert_eq!(ctx_h2_redir.get_response().get_status_code(), 301);
        let mut ctx_h2_head_400: Context = make_ctx(Method::Head, "/bad\\x", HttpVersion::Http2);
        assert_eq!(
            engine.handle_request(&mut s4, &mut ctx_h2_head_400).await,
            Status::Reject
        );
        assert_eq!(ctx_h2_head_400.get_response().get_status_code(), 400);
        let mut ctx_h2_get_400: Context = make_ctx(Method::Get, "/bad\\x", HttpVersion::Http2);
        assert_eq!(
            engine.handle_request(&mut s4, &mut ctx_h2_get_400).await,
            Status::Reject
        );
        assert_eq!(
            ctx_h2_get_400.get_response().get_body().as_slice(),
            REJECT_400_BODY
        );
        let mut ctx_bad_q: Context = make_ctx(Method::Get, "/guide/", HttpVersion::Http1_1);
        let mut qv: VecDeque<String> = VecDeque::new();
        qv.push_back("bad\rval".to_owned());
        ctx_bad_q
            .get_mut_request()
            .get_mut_querys()
            .insert("k".to_owned(), qv);
        assert_eq!(
            engine.handle_request(&mut s4, &mut ctx_bad_q).await,
            Status::Reject
        );
        let mut ctx_bad_q_h2: Context = make_ctx(Method::Head, "/guide/", HttpVersion::Http2);
        let mut qv2: VecDeque<String> = VecDeque::new();
        qv2.push_back("bad\rval".to_owned());
        ctx_bad_q_h2
            .get_mut_request()
            .get_mut_querys()
            .insert("k".to_owned(), qv2);
        assert_eq!(
            engine.handle_request(&mut s4, &mut ctx_bad_q_h2).await,
            Status::Reject
        );
        let mut ctx_pass: Context = make_ctx(Method::Get, "/docs", HttpVersion::Http1_1);
        assert_eq!(
            TrailingSlashRequestHook::try_handle_sync(&mut s4, &mut ctx_pass),
            Some(Status::Continue)
        );
        assert_eq!(
            TrailingSlashResponseHook::try_handle_sync(&mut s4, &mut ctx_pass),
            Some(Status::Continue)
        );
        let r_async: TrailingSlashResponseHook =
            TrailingSlashResponseHook::new(&mut s4, &mut ctx_pass).await;
        assert_eq!(
            r_async.handle(&mut s4, &mut ctx_pass).await,
            Status::Continue
        );
        assert_eq!(
            engine.handle_request(&mut s4, &mut ctx_pass).await,
            Status::Continue
        );
        assert!(TrailingSlashPlugin::metrics().get_requests_evaluated() > 0);
        TrailingSlashPlugin::reset_metrics();
        assert_eq!(TrailingSlashPlugin::metrics().get_requests_evaluated(), 0);
    });
}

#[test]
fn trailing_slash_full_branch_edge_cases() {
    assert!(!has_invalid_header_byte_simd(b"no\tstore"));
    assert!(has_invalid_header_byte_simd(b"no\x7fstore"));
    assert!(has_invalid_header_byte_simd(b"no\x01store"));
    assert!(validate_canonical_origin(SCHEME_HTTPS_PREFIX).is_err());
    assert!(validate_canonical_origin(&format!("{SCHEME_HTTPS_PREFIX}/")).is_err());
    let app_eval: PathEvalKind<'_> =
        evaluate_path_canonical("/app.js", TrailingSlashMode::Append, false, true);
    assert!(matches!(app_eval, PathEvalKind::Redirect(ref p) if p.as_ref() == "/app.js/"));
    let min_policy: TrailingSlashPolicy = TrailingSlashPolicy::default()
        .with_mode(TrailingSlashMode::Strip)
        .with_cache_control(Option::<String>::None)
        .with_emit_canonical_link(false)
        .with_emit_canonical_header(false);
    let min_engine: TrailingSlashEngine = TrailingSlashEngine::compile(
        TrailingSlashConfig::default().with_default_policy(min_policy),
    )
    .unwrap();
    let mut ctx_min_h1: Context = make_ctx(Method::Get, "/plain/", HttpVersion::Http1_1);
    let min_wire: Arc<[u8]> = min_engine
        .inner
        .evaluate_internal(&mut ctx_min_h1)
        .unwrap_err();
    let min_text: &str = from_utf8(&min_wire).unwrap();
    assert!(min_text.contains("location: /plain\r\n"));
    assert!(!min_text.contains("cache-control:"));
    assert!(!min_text.contains("link:"));
    assert!(!min_text.contains("x-canonical-path:"));
    let mut ctx_min_h2: Context = make_ctx(Method::Get, "/plain/", HttpVersion::Http2);
    assert_eq!(
        min_engine.inner.evaluate_internal(&mut ctx_min_h2).unwrap(),
        Status::Reject
    );
    assert_eq!(ctx_min_h2.get_response().get_status_code(), 301);
    let mut hdrs: ResponseHeaders = ResponseHeaders::default();
    hdrs.insert("x-empty".to_owned(), VecDeque::new());
    assert!(write_response_header(&mut hdrs, "x-empty", "v1", true));
    assert_eq!(
        hdrs.get("x-empty").unwrap().front().map(String::as_str),
        Some("v1")
    );
    let append_policy: TrailingSlashPolicy =
        TrailingSlashPolicy::default().with_mode(TrailingSlashMode::Append);
    let exact_only: TrailingSlashEngine =
        TrailingSlashEngine::compile(TrailingSlashConfig::default().with_rule(
            TrailingSlashPathRule::exact("/special", append_policy.clone()),
        ))
        .unwrap();
    assert_eq!(exact_only.inner.resolve_policy_idx("/special"), (1, true));
    assert_eq!(exact_only.inner.resolve_policy_idx("/other"), (0, false));
    let prefix_only: TrailingSlashEngine = TrailingSlashEngine::compile(
        TrailingSlashConfig::default()
            .with_rule(TrailingSlashPathRule::prefix("/docs", append_policy)),
    )
    .unwrap();
    assert_eq!(
        prefix_only.inner.resolve_policy_idx("/docs/intro"),
        (1, true)
    );
    assert_eq!(prefix_only.inner.resolve_policy_idx("/other"), (0, false));
    let mut ctx_head_bad_q: Context = make_ctx(Method::Head, "/guide/", HttpVersion::Http1_1);
    let mut q_bad: VecDeque<String> = VecDeque::new();
    q_bad.push_back("bad\rval".to_owned());
    ctx_head_bad_q
        .get_mut_request()
        .get_mut_querys()
        .insert("k".to_owned(), q_bad);
    let head_bad_wire: Arc<[u8]> = min_engine
        .inner
        .evaluate_internal(&mut ctx_head_bad_q)
        .unwrap_err();
    assert_eq!(head_bad_wire.as_ref(), WIRE_400_HEAD);
    let link_only: TrailingSlashEngine = TrailingSlashEngine::compile(
        TrailingSlashConfig::default().with_default_policy(
            TrailingSlashPolicy::default()
                .with_emit_canonical_link(true)
                .with_emit_canonical_header(false),
        ),
    )
    .unwrap();
    let mut ctx_link: Context = make_ctx(Method::Get, "/articles", HttpVersion::Http1_1);
    assert_eq!(
        link_only.inner.evaluate_internal(&mut ctx_link).unwrap(),
        Status::Continue
    );
    assert_eq!(link_only.apply_response_headers(&mut ctx_link), 1);
    let header_only: TrailingSlashEngine = TrailingSlashEngine::compile(
        TrailingSlashConfig::default().with_default_policy(
            TrailingSlashPolicy::default()
                .with_emit_canonical_link(false)
                .with_emit_canonical_header(true),
        ),
    )
    .unwrap();
    let mut ctx_hdr: Context = make_ctx(Method::Get, "/articles", HttpVersion::Http1_1);
    assert_eq!(
        header_only.inner.evaluate_internal(&mut ctx_hdr).unwrap(),
        Status::Continue
    );
    assert_eq!(header_only.apply_response_headers(&mut ctx_hdr), 1);
    assert_eq!(
        format_canonical_link(None, "/clean"),
        "</clean>; rel=\"canonical\""
    );
    assert_eq!(
        format_canonical_link(Some("https://ex.com"), "/clean"),
        "<https://ex.com/clean>; rel=\"canonical\""
    );
    assert!(matches_segment_prefix("/anything", "/"));
    let mut h_large: ResponseHeaders = HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    h_large.reserve(32);
    let long_path: String = format!("/{}", "a".repeat(520));
    assert!(write_canonical_link_header(
        &mut h_large,
        Some("https://ex.com"),
        &long_path,
        false
    ));
    assert!(write_canonical_link_header(
        &mut h_large,
        Some("https://ex.com"),
        "/short",
        false
    ));
    assert!(write_response_header(
        &mut h_large,
        HEADER_X_CANONICAL_PATH,
        "/same",
        false
    ));
    assert!(write_response_header(
        &mut h_large,
        HEADER_X_CANONICAL_PATH,
        "/same",
        false
    ));
    assert!(write_response_header(
        &mut h_large,
        HEADER_X_CANONICAL_PATH,
        "/diff",
        false
    ));
    h_large.get_mut(HEADER_X_CANONICAL_PATH).unwrap().clear();
    assert!(write_response_header(
        &mut h_large,
        HEADER_X_CANONICAL_PATH,
        "/refill",
        false
    ));
    let mut h_small: ResponseHeaders = HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    let _: Option<VecDeque<String>> =
        h_small.insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> =
        h_small.insert("xxxx".to_owned(), VecDeque::from(["1".to_owned()]));
    assert!(write_response_header(
        &mut h_small,
        HEADER_LINK,
        "</x>; rel=\"canonical\"",
        false
    ));
    assert!(write_response_header(
        &mut h_small,
        HEADER_LINK,
        "</x>; rel=\"canonical\"",
        false
    ));
    let mut ctx_attr: Context = make_ctx(Method::Get, "/a", HttpVersion::Http1_1);
    let _: Option<ArcAnySendSync> = ctx_attr
        .get_mut_attributes()
        .insert("unrelated".to_owned(), Arc::new(1u8));
    let _: Option<ArcAnySendSync> = ctx_attr
        .get_mut_attributes()
        .insert("missinX".to_owned(), Arc::new(1u8));
    let _: Option<ArcAnySendSync> = ctx_attr
        .get_mut_attributes()
        .insert("kX".to_owned(), Arc::new(1u8));
    assert!(find_attr_ref(ctx_attr.get_attributes(), "missing").is_none());
    let shared_arc: ArcAnySendSync = Arc::new(2u8);
    set_context_attr_reusing_slot(&mut ctx_attr, "k1", Arc::clone(&shared_arc));
    set_context_attr_reusing_slot(&mut ctx_attr, "k1", Arc::clone(&shared_arc));
    set_context_attr_reusing_slot(&mut ctx_attr, "k1", Arc::new(3u8));
    ctx_attr.get_mut_attributes().reserve(32);
    assert!(find_attr_ref(ctx_attr.get_attributes(), "k1").is_some());
    assert!(find_attr_ref(ctx_attr.get_attributes(), "nope").is_none());
    set_context_attr_reusing_slot(&mut ctx_attr, "k1", Arc::clone(&shared_arc));
    set_context_attr_reusing_slot(&mut ctx_attr, "k1", Arc::clone(&shared_arc));
    set_context_attr_reusing_slot(&mut ctx_attr, "k2", Arc::new(4u8));
    let no_hdr_eng: TrailingSlashEngine = TrailingSlashEngine::compile(
        TrailingSlashConfig::default().with_default_policy(
            TrailingSlashPolicy::default()
                .with_emit_canonical_link(false)
                .with_emit_canonical_header(false),
        ),
    )
    .unwrap();
    let mut ctx_no_hdr: Context = make_ctx(Method::Get, "/plain", HttpVersion::Http1_1);
    assert_eq!(
        no_hdr_eng.inner.evaluate_internal(&mut ctx_no_hdr).unwrap(),
        Status::Continue
    );
    assert_eq!(no_hdr_eng.apply_response_headers(&mut ctx_no_hdr), 0);
    let mut ctx_long_resp: Context = make_ctx(Method::Get, &long_path, HttpVersion::Http1_1);
    assert_eq!(
        link_only
            .inner
            .evaluate_internal(&mut ctx_long_resp)
            .unwrap(),
        Status::Continue
    );
    assert_eq!(link_only.apply_response_headers(&mut ctx_long_resp), 1);
    let root_rules_eng: TrailingSlashEngine = TrailingSlashEngine::compile(
        TrailingSlashConfig::default()
            .with_rule(TrailingSlashPathRule::exact(
                "/",
                TrailingSlashPolicy::default(),
            ))
            .with_rule(TrailingSlashPathRule::exact(
                "/ab",
                TrailingSlashPolicy::default(),
            ))
            .with_rule(TrailingSlashPathRule::exact(
                "/cd",
                TrailingSlashPolicy::default(),
            ))
            .with_rule(TrailingSlashPathRule::exact(
                "/abcdef",
                TrailingSlashPolicy::default(),
            ))
            .with_rule(TrailingSlashPathRule::prefix(
                "/",
                TrailingSlashPolicy::default(),
            ))
            .with_rule(TrailingSlashPathRule::prefix(
                "/api",
                TrailingSlashPolicy::default(),
            ))
            .with_rule(TrailingSlashPathRule::prefix(
                "/app",
                TrailingSlashPolicy::default(),
            ))
            .with_rule(TrailingSlashPathRule::prefix(
                "/api/v2/long",
                TrailingSlashPolicy::default(),
            )),
    )
    .unwrap();
    assert_eq!(root_rules_eng.inner.resolve_policy_idx("/"), (1, true));
    assert_eq!(root_rules_eng.inner.resolve_policy_idx("/ab"), (2, true));
    assert_eq!(root_rules_eng.inner.resolve_policy_idx("/cd"), (3, true));
    assert_eq!(root_rules_eng.inner.resolve_policy_idx("/ax"), (5, true));
    assert_eq!(
        root_rules_eng.inner.resolve_policy_idx("/abcdef"),
        (4, true)
    );
    assert_eq!(
        root_rules_eng
            .inner
            .resolve_policy_idx("/longer-than-any-exact-rule"),
        (5, true)
    );
    assert_eq!(root_rules_eng.inner.resolve_policy_idx("/zzzz"), (5, true));
}
