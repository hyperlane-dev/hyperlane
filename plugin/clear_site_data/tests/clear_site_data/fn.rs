use super::*;

fn set_req_header(req: &mut Request, key: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), vals);
}

fn set_req_query(req: &mut Request, key: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_querys().insert(key.to_owned(), vals);
}

fn make_https_context(method: Method, path: &str, status_code: usize) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    let _: &mut Request = req.set_method(method).set_path(path.to_owned());
    set_req_header(req, "x-forwarded-proto", "https");
    let _: &mut Response = ctx.get_mut_response().set_status_code(status_code);
    ctx
}

fn make_loopback_stream(rt: &Runtime) -> Stream {
    rt.block_on(async {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let client_task: JoinHandle<TcpStream> =
            spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server_sock, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
        let _client_sock: TcpStream = client_task.await.unwrap();
        Stream::new(server_sock, RequestConfig::default(), false)
    })
}

#[test]
fn directives_bitflags_presets_and_static_table_are_exact() {
    let empty: ClearSiteDataDirectives = ClearSiteDataDirectives::empty();
    assert!(empty.is_empty());
    assert!(!empty.is_wildcard());
    assert!(!empty.contains(ClearSiteDataDirective::Cache));
    assert_eq!(empty.as_static_header(), None);
    let all_variants: [(ClearSiteDataDirective, u8, &str); 6] = [
        (ClearSiteDataDirective::Cache, DIRECTIVE_BIT_CACHE, "cache"),
        (
            ClearSiteDataDirective::Cookies,
            DIRECTIVE_BIT_COOKIES,
            "cookies",
        ),
        (
            ClearSiteDataDirective::Storage,
            DIRECTIVE_BIT_STORAGE,
            "storage",
        ),
        (
            ClearSiteDataDirective::ExecutionContexts,
            DIRECTIVE_BIT_EXECUTION_CONTEXTS,
            "executionContexts",
        ),
        (
            ClearSiteDataDirective::ClientHints,
            DIRECTIVE_BIT_CLIENT_HINTS,
            "clientHints",
        ),
        (
            ClearSiteDataDirective::Wildcard,
            DIRECTIVE_BIT_WILDCARD,
            "*",
        ),
    ];
    for (variant, bit, token) in all_variants {
        assert_eq!(variant.bit(), bit);
        assert_eq!(variant.as_token(), token);
        let single: ClearSiteDataDirectives = variant.into_directives();
        assert_eq!(single, ClearSiteDataDirectives::single(variant));
        assert!(single.contains(variant));
    }
    for mask in 1u8..32u8 {
        let dir: ClearSiteDataDirectives = ClearSiteDataDirectives::from_bits(mask);
        let hdr: &str = dir.as_static_header().unwrap();
        assert!(!hdr.is_empty());
        assert_eq!(hdr.contains("\"cache\""), (mask & DIRECTIVE_BIT_CACHE) != 0);
        assert_eq!(
            hdr.contains("\"cookies\""),
            (mask & DIRECTIVE_BIT_COOKIES) != 0
        );
        assert_eq!(
            hdr.contains("\"storage\""),
            (mask & DIRECTIVE_BIT_STORAGE) != 0
        );
        assert_eq!(
            hdr.contains("\"executionContexts\""),
            (mask & DIRECTIVE_BIT_EXECUTION_CONTEXTS) != 0
        );
        assert_eq!(
            hdr.contains("\"clientHints\""),
            (mask & DIRECTIVE_BIT_CLIENT_HINTS) != 0
        );
    }
    let mut combined: ClearSiteDataDirectives =
        ClearSiteDataDirectives::cache_only().with(ClearSiteDataDirective::Cookies);
    combined |= ClearSiteDataDirectives::single(ClearSiteDataDirective::Storage);
    assert_eq!(combined, ClearSiteDataDirectives::logout());
    assert_eq!(combined.as_static_header(), Some(HEADER_VALUE_LOGOUT));
    let inter: ClearSiteDataDirectives = combined & ClearSiteDataDirectives::session_only();
    assert_eq!(inter, ClearSiteDataDirectives::session_only());
    assert_eq!(inter.as_static_header(), Some(HEADER_VALUE_SESSION_ONLY));
    let wild: ClearSiteDataDirectives =
        ClearSiteDataDirectives::cache_only() | ClearSiteDataDirectives::full_reset();
    assert!(wild.is_wildcard());
    assert!(wild.contains(ClearSiteDataDirective::ClientHints));
    assert_eq!(wild.as_static_header(), Some(HEADER_VALUE_WILDCARD));
    assert_eq!(
        ClearSiteDataPreset::Logout.as_static_header(),
        Some(HEADER_VALUE_LOGOUT)
    );
    assert_eq!(
        ClearSiteDataPreset::FullReset.as_static_header(),
        Some(HEADER_VALUE_WILDCARD)
    );
    assert_eq!(
        ClearSiteDataPreset::CacheOnly.as_static_header(),
        Some(HEADER_VALUE_CACHE_ONLY)
    );
    assert_eq!(
        ClearSiteDataPreset::SessionOnly.as_static_header(),
        Some(HEADER_VALUE_SESSION_ONLY)
    );
    assert_eq!(
        ClearSiteDataPreset::Custom(ClearSiteDataDirectives::single(
            ClearSiteDataDirective::ClientHints
        ))
        .as_static_header(),
        Some("\"clientHints\"")
    );
    assert_eq!(
        ClearSiteDataPreset::Custom(ClearSiteDataDirectives::empty()).as_static_header(),
        None
    );
}

#[test]
fn method_mask_covers_all_methods_and_combinators() {
    let empty: ClearSiteDataMethodMask = ClearSiteDataMethodMask::empty();
    assert!(empty.is_empty());
    assert!(!empty.matches(&Method::Get));
    let any: ClearSiteDataMethodMask = ClearSiteDataMethodMask::any();
    let methods: [Method; 10] = [
        Method::Get,
        Method::Post,
        Method::Put,
        Method::Delete,
        Method::Patch,
        Method::Head,
        Method::Options,
        Method::Trace,
        Method::Connect,
        Method::Unknown("PURGE".to_owned()),
    ];
    for method in &methods {
        assert!(any.matches(method));
        let single: ClearSiteDataMethodMask = ClearSiteDataMethodMask::single(method);
        assert!(single.matches(method));
    }
    let pd: ClearSiteDataMethodMask = ClearSiteDataMethodMask::post_or_delete();
    assert!(pd.matches(&Method::Post));
    assert!(pd.matches(&Method::Delete));
    assert!(!pd.matches(&Method::Get));
    let g_or_p: ClearSiteDataMethodMask =
        ClearSiteDataMethodMask::get() | ClearSiteDataMethodMask::post();
    assert!(g_or_p.matches(&Method::Get));
    assert!(g_or_p.matches(&Method::Post));
    assert!(!g_or_p.matches(&Method::Delete));
    let with_put: ClearSiteDataMethodMask =
        ClearSiteDataMethodMask::delete().with_method(&Method::Put);
    assert!(with_put.matches(&Method::Delete));
    assert!(with_put.matches(&Method::Put));
    assert!(!with_put.matches(&Method::Patch));
}

#[test]
fn simd_validators_and_raw_header_normalization_cover_short_and_long_inputs() {
    assert!(is_valid_directive_token(b"cache"));
    assert!(is_valid_directive_token(b"prefetchCache_v2-extended_token"));
    assert!(!is_valid_directive_token(b""));
    assert!(!is_valid_directive_token(&[b'a'; MAX_CUSTOM_TOKEN_LEN + 1]));
    assert!(!is_valid_directive_token(b"bad token"));
    assert!(!is_valid_directive_token(b"valid_prefix_123!bad"));
    assert!(!is_valid_directive_token(b"0123456789!bcdef"));
    assert!(!is_valid_directive_token(b"1234567890123456\r\n"));
    assert!(is_safe_ascii_bytes(b"short_ok", false));
    assert!(is_safe_ascii_bytes(
        b"0123456789abcdef_printable_long",
        false
    ));
    assert!(is_safe_ascii_bytes(
        b"0123456789abcdef with spaces ok!",
        true
    ));
    assert!(!is_safe_ascii_bytes(
        b"0123456789abcdef with spaces no!",
        false
    ));
    assert!(!is_safe_ascii_bytes(b"0123456789abcde\x00", true));
    assert!(!is_safe_ascii_bytes(b"0123456789abcde\x7f", true));
    assert!(!is_safe_ascii_bytes(b"bad\r\n", true));
    assert!(!is_safe_ascii_bytes(b"bad\x7f", true));
    assert_eq!(
        find_byte_simd(b"0123456789abcdef,tail", BYTE_COMMA),
        Some(16)
    );
    assert_eq!(find_byte_simd(b"0123456789abcdef012345", BYTE_COMMA), None);
    assert_eq!(find_byte_simd(b"a,b", BYTE_COMMA), Some(1));
    assert_eq!(find_byte_simd(b"abc", BYTE_COMMA), None);
    assert_eq!(
        validate_and_normalize_raw_header("\"cache\", \"cookies\", \"cache\"").unwrap(),
        ("\"cache\", \"cookies\"".to_owned(), false)
    );
    assert_eq!(
        validate_and_normalize_raw_header("\"cache\", \"*\"").unwrap(),
        ("\"*\"".to_owned(), true)
    );
    assert!(validate_and_normalize_raw_header("").is_err());
    assert!(validate_and_normalize_raw_header(&"a".repeat(MAX_RAW_HEADER_LEN + 1)).is_err());
    assert!(validate_and_normalize_raw_header("\"cache\"\r\nInjected: 1").is_err());
    assert!(validate_and_normalize_raw_header("cache").is_err());
    assert!(validate_and_normalize_raw_header("\"cache").is_err());
    assert!(validate_and_normalize_raw_header("\"\"").is_err());
    assert!(validate_and_normalize_raw_header("\"bad token\"").is_err());
    assert!(validate_and_normalize_raw_header("\"cache\", ").is_err());
    assert!(normalize_path_pattern("").is_err());
    assert!(!matches_segment_prefix("/a", "/a/b"));
    assert!(matches_segment_prefix("/a/b", "/a"));
}

#[test]
fn engine_compile_validation_and_error_display() {
    let err_empty_dir: ClearSiteDataError = ClearSiteDataEngine::compile(
        ClearSiteDataConfig::builder().with_rule(ClearSiteDataPathRule::exact(
            "/logout",
            ClearSiteDataMethodMask::post(),
            ClearSiteDataDirectives::empty(),
        )),
    )
    .err()
    .unwrap();
    assert_eq!(err_empty_dir, ClearSiteDataError::EmptyDirectives);
    assert!(err_empty_dir.to_string().contains("empty"));
    let err_empty_method: ClearSiteDataError = ClearSiteDataEngine::compile(
        ClearSiteDataConfig::builder().with_rule(ClearSiteDataPathRule::exact(
            "/logout",
            ClearSiteDataMethodMask::empty(),
            ClearSiteDataDirectives::logout(),
        )),
    )
    .err()
    .unwrap();
    assert_eq!(err_empty_method, ClearSiteDataError::EmptyMethodMask);
    assert!(err_empty_method.to_string().contains("method"));
    let err_bad_path: ClearSiteDataError = ClearSiteDataEngine::compile(
        ClearSiteDataConfig::builder().with_rule(ClearSiteDataPathRule::exact(
            "no-leading-slash",
            ClearSiteDataMethodMask::post(),
            ClearSiteDataDirectives::logout(),
        )),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_bad_path,
        ClearSiteDataError::InvalidPathRule(_)
    ));
    assert!(err_bad_path.to_string().contains("no-leading-slash"));
    assert!(
        ClearSiteDataEngine::compile(ClearSiteDataConfig::builder().with_exclude_path("bad"))
            .is_err()
    );
    assert!(
        ClearSiteDataEngine::compile(
            ClearSiteDataConfig::builder().with_exclude_prefix("/bad path")
        )
        .is_err()
    );
    let err_bad_custom: ClearSiteDataError = ClearSiteDataEngine::compile(
        ClearSiteDataConfig::builder().with_rule(
            ClearSiteDataPathRule::exact(
                "/custom",
                ClearSiteDataMethodMask::post(),
                ClearSiteDataDirectives::empty(),
            )
            .with_custom_token("bad token!"),
        ),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_bad_custom,
        ClearSiteDataError::InvalidDirective(_)
    ));
    assert!(err_bad_custom.to_string().contains("bad token!"));
    let err_bad_qparam: ClearSiteDataError = ClearSiteDataEngine::compile(
        ClearSiteDataConfig::builder().with_rule(
            ClearSiteDataPathRule::exact(
                "/logout",
                ClearSiteDataMethodMask::post(),
                ClearSiteDataDirectives::logout(),
            )
            .with_trigger_query("", None),
        ),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_bad_qparam,
        ClearSiteDataError::InvalidTrigger(_)
    ));
    assert!(err_bad_qparam.to_string().contains("trigger"));
    assert!(
        ClearSiteDataEngine::compile(
            ClearSiteDataConfig::builder().with_rule(
                ClearSiteDataPathRule::exact(
                    "/logout",
                    ClearSiteDataMethodMask::post(),
                    ClearSiteDataDirectives::logout(),
                )
                .with_trigger_query("bad param", None),
            ),
        )
        .is_err()
    );
    assert!(
        ClearSiteDataEngine::compile(
            ClearSiteDataConfig::builder().with_rule(
                ClearSiteDataPathRule::exact(
                    "/wild-bad",
                    ClearSiteDataMethodMask::post(),
                    ClearSiteDataDirectives::empty(),
                )
                .with_custom_token("*")
                .with_trigger_query("", None),
            ),
        )
        .is_err()
    );
    assert!(
        ClearSiteDataEngine::compile(
            ClearSiteDataConfig::builder().with_rule(
                ClearSiteDataPathRule::exact(
                    "/logout",
                    ClearSiteDataMethodMask::post(),
                    ClearSiteDataDirectives::logout(),
                )
                .with_trigger_query("mode", Some("bad\r\n".to_owned())),
            ),
        )
        .is_err()
    );
    assert!(
        ClearSiteDataEngine::compile(
            ClearSiteDataConfig::builder().with_rule(
                ClearSiteDataPathRule::exact(
                    "/logout",
                    ClearSiteDataMethodMask::post(),
                    ClearSiteDataDirectives::logout(),
                )
                .with_trigger_header("bad header!", None),
            ),
        )
        .is_err()
    );
    assert!(
        ClearSiteDataEngine::compile(
            ClearSiteDataConfig::builder().with_rule(
                ClearSiteDataPathRule::exact(
                    "/logout",
                    ClearSiteDataMethodMask::post(),
                    ClearSiteDataDirectives::logout(),
                )
                .with_trigger_header("x-revoke", Some("bad\n".to_owned())),
            ),
        )
        .is_err()
    );
    assert!(
        ClearSiteDataError::InvalidHeaderValue("x".to_owned())
            .to_string()
            .contains('x')
    );
    assert!(
        ClearSiteDataError::AlreadyInitialized
            .to_string()
            .contains("already initialized")
    );
}

#[test]
fn path_rules_exact_longest_prefix_methods_triggers_and_exclusions() {
    let config: ClearSiteDataConfig = ClearSiteDataConfig::builder()
        .with_logout_path("/auth/logout")
        .with_account_delete_path("/account")
        .with_rule(
            ClearSiteDataPathRule::exact(
                "/auth/logout",
                ClearSiteDataMethodMask::get(),
                ClearSiteDataDirectives::session_only(),
            )
            .with_trigger_query("confirm", Some("yes".to_owned())),
        )
        .with_rule(
            ClearSiteDataPathRule::prefix_preset(
                "/admin",
                ClearSiteDataMethodMask::post(),
                ClearSiteDataPreset::CacheOnly,
            )
            .with_custom_token("prefetchCache"),
        )
        .with_rule(
            ClearSiteDataPathRule::prefix(
                "/admin/security",
                ClearSiteDataMethodMask::post(),
                ClearSiteDataDirectives::empty(),
            )
            .with_custom_token("*"),
        )
        .with_rule(
            ClearSiteDataPathRule::prefix_preset(
                "/",
                ClearSiteDataMethodMask::post(),
                ClearSiteDataPreset::CacheOnly,
            )
            .with_trigger_header("X-Force-Clear", Some("true".to_owned())),
        )
        .with_rule(
            ClearSiteDataPathRule::exact(
                "/only-custom",
                ClearSiteDataMethodMask::post(),
                ClearSiteDataDirectives::empty(),
            )
            .with_custom_token("prerenderCache"),
        )
        .with_rule(
            ClearSiteDataPathRule::prefix(
                "/alpha",
                ClearSiteDataMethodMask::post(),
                ClearSiteDataDirectives::cache_only(),
            )
            .with_trigger_query("any_q", None),
        )
        .with_rule(
            ClearSiteDataPathRule::prefix(
                "/bravo",
                ClearSiteDataMethodMask::post(),
                ClearSiteDataDirectives::cache_only(),
            )
            .with_trigger_header("X-Any-H", None),
        )
        .with_exclude_path("/admin/health")
        .with_exclude_prefix("/admin/public");
    let engine: ClearSiteDataEngine = ClearSiteDataEngine::compile(config).unwrap();
    let mut ctx_logout: Context = make_https_context(Method::Post, "/auth/logout/", 204);
    assert_eq!(
        engine.process_request_sync(&mut ctx_logout),
        Status::Continue
    );
    assert_eq!(
        ClearSiteDataPlugin::matched_rule_header(&ctx_logout).as_deref(),
        Some(HEADER_VALUE_LOGOUT)
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_logout),
        Status::Continue
    );
    assert_eq!(
        ctx_logout
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some(HEADER_VALUE_LOGOUT)
    );
    let mut ctx_logout_get_no_q: Context = make_https_context(Method::Get, "/auth/logout", 200);
    assert_eq!(
        engine.process_request_sync(&mut ctx_logout_get_no_q),
        Status::Continue
    );
    assert!(ClearSiteDataPlugin::matched_rule_header(&ctx_logout_get_no_q).is_none());
    let mut ctx_logout_get_wrong_q: Context = make_https_context(Method::Get, "/auth/logout", 200);
    set_req_query(ctx_logout_get_wrong_q.get_mut_request(), "confirm", "no");
    assert_eq!(
        engine.process_request_sync(&mut ctx_logout_get_wrong_q),
        Status::Continue
    );
    assert!(ClearSiteDataPlugin::matched_rule_header(&ctx_logout_get_wrong_q).is_none());
    let mut ctx_logout_get_ok: Context = make_https_context(Method::Get, "/auth/logout", 302);
    set_req_query(ctx_logout_get_ok.get_mut_request(), "confirm", "yes");
    assert_eq!(
        engine.process_request_sync(&mut ctx_logout_get_ok),
        Status::Continue
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_logout_get_ok),
        Status::Continue
    );
    assert_eq!(
        ctx_logout_get_ok
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some(HEADER_VALUE_SESSION_ONLY)
    );
    let mut ctx_account: Context = make_https_context(Method::Delete, "/account", 200);
    assert_eq!(
        engine.process_request_sync(&mut ctx_account),
        Status::Continue
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_account),
        Status::Continue
    );
    assert_eq!(
        ctx_account
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some(HEADER_VALUE_WILDCARD)
    );
    let mut ctx_admin: Context = make_https_context(Method::Post, "/admin/users", 200);
    assert_eq!(
        engine.process_request_sync(&mut ctx_admin),
        Status::Continue
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_admin),
        Status::Continue
    );
    assert_eq!(
        ctx_admin
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some("\"cache\", \"prefetchCache\"")
    );
    let mut ctx_admin_sec: Context =
        make_https_context(Method::Post, "/admin/security/revoke", 200);
    assert_eq!(
        engine.process_request_sync(&mut ctx_admin_sec),
        Status::Continue
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_admin_sec),
        Status::Continue
    );
    assert_eq!(
        ctx_admin_sec
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some(HEADER_VALUE_WILDCARD)
    );
    let mut ctx_boundary: Context = make_https_context(Method::Post, "/administrator", 200);
    assert_eq!(
        engine.process_request_sync(&mut ctx_boundary),
        Status::Continue
    );
    assert!(ClearSiteDataPlugin::matched_rule_header(&ctx_boundary).is_none());
    let mut ctx_hdr_wrong: Context = make_https_context(Method::Post, "/", 200);
    set_req_header(ctx_hdr_wrong.get_mut_request(), "X-Force-Clear", "false");
    assert_eq!(
        engine.process_request_sync(&mut ctx_hdr_wrong),
        Status::Continue
    );
    assert!(ClearSiteDataPlugin::matched_rule_header(&ctx_hdr_wrong).is_none());
    let mut ctx_hdr_ok: Context = make_https_context(Method::Post, "/", 200);
    set_req_header(ctx_hdr_ok.get_mut_request(), "X-Force-Clear", " true ");
    assert_eq!(
        engine.process_request_sync(&mut ctx_hdr_ok),
        Status::Continue
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_hdr_ok),
        Status::Continue
    );
    assert_eq!(
        ctx_hdr_ok
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some(HEADER_VALUE_CACHE_ONLY)
    );
    let mut ctx_custom: Context = make_https_context(Method::Post, "/only-custom", 200);
    assert_eq!(
        engine.process_request_sync(&mut ctx_custom),
        Status::Continue
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_custom),
        Status::Continue
    );
    assert_eq!(
        ctx_custom
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some("\"prerenderCache\"")
    );
    let mut ctx_excl_exact: Context = make_https_context(Method::Post, "/admin/health", 200);
    assert_eq!(
        engine.process_request_sync(&mut ctx_excl_exact),
        Status::Continue
    );
    assert!(ClearSiteDataPlugin::matched_rule_header(&ctx_excl_exact).is_none());
    let mut ctx_excl_prefix: Context = make_https_context(Method::Post, "/admin/public/info", 200);
    assert_eq!(
        engine.process_request_sync(&mut ctx_excl_prefix),
        Status::Continue
    );
    assert!(ClearSiteDataPlugin::matched_rule_header(&ctx_excl_prefix).is_none());
    let mut ctx_alpha: Context = make_https_context(Method::Post, "/alpha/item", 200);
    set_req_query(ctx_alpha.get_mut_request(), "any_q", "anything");
    assert_eq!(
        engine.process_request_sync(&mut ctx_alpha),
        Status::Continue
    );
    assert_eq!(
        ClearSiteDataPlugin::matched_rule_header(&ctx_alpha).as_deref(),
        Some(HEADER_VALUE_CACHE_ONLY)
    );
    let mut ctx_bravo: Context = make_https_context(Method::Post, "/bravo/item", 200);
    set_req_header(ctx_bravo.get_mut_request(), "X-Any-H", "1");
    assert_eq!(
        engine.process_request_sync(&mut ctx_bravo),
        Status::Continue
    );
    assert_eq!(
        ClearSiteDataPlugin::matched_rule_header(&ctx_bravo).as_deref(),
        Some(HEADER_VALUE_CACHE_ONLY)
    );
    let mut ctx_bravo_miss: Context = make_https_context(Method::Post, "/bravo/item", 200);
    assert_eq!(
        engine.process_request_sync(&mut ctx_bravo_miss),
        Status::Continue
    );
    assert!(ClearSiteDataPlugin::matched_rule_header(&ctx_bravo_miss).is_none());
    let snap: ClearSiteDataMetricsSnapshot = engine.metrics_snapshot();
    assert_eq!(snap.get_total_requests(), 16);
    assert_eq!(snap.get_rule_matched(), 9);
    assert_eq!(snap.get_headers_injected(), 7);
    assert_eq!(snap.get_wildcard_emitted(), 2);
}

#[test]
fn guards_https_detection_status_skip_present_and_append_merge() {
    let config: ClearSiteDataConfig = ClearSiteDataConfig::builder()
        .with_logout_path("/logout")
        .with_rule(
            ClearSiteDataPathRule::exact(
                "/force",
                ClearSiteDataMethodMask::post(),
                ClearSiteDataDirectives::cache_only(),
            )
            .with_only_on_success(false)
            .with_only_on_https(false),
        )
        .with_only_on_success(true)
        .with_only_on_https(true)
        .with_trust_forwarded_proto(true)
        .with_allow_localhost_http(true)
        .with_header_mode(ClearSiteDataHeaderMode::Append);
    let engine: ClearSiteDataEngine = ClearSiteDataEngine::compile(config).unwrap();
    let mut ctx_fail_status: Context = make_https_context(Method::Post, "/logout", 401);
    assert_eq!(
        engine.process_request_sync(&mut ctx_fail_status),
        Status::Continue
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_fail_status),
        Status::Continue
    );
    assert!(
        ctx_fail_status
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .is_none()
    );
    let mut ctx_insecure: Context = Context::default();
    let _: &mut Request = ctx_insecure
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/logout".to_owned());
    set_req_header(ctx_insecure.get_mut_request(), "host", "example.com");
    let _: &mut Response = ctx_insecure.get_mut_response().set_status_code(200);
    assert_eq!(
        engine.process_request_sync(&mut ctx_insecure),
        Status::Continue
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_insecure),
        Status::Continue
    );
    assert!(
        ctx_insecure
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .is_none()
    );
    let mut ctx_no_headers: Context = Context::default();
    let _: &mut Request = ctx_no_headers
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/logout".to_owned());
    let _: &mut Response = ctx_no_headers.get_mut_response().set_status_code(200);
    assert_eq!(
        engine.process_request_sync(&mut ctx_no_headers),
        Status::Continue
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_no_headers),
        Status::Continue
    );
    assert!(
        ctx_no_headers
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .is_none()
    );
    let mut ctx_force: Context = Context::default();
    let _: &mut Request = ctx_force
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/force".to_owned());
    let _: &mut Response = ctx_force.get_mut_response().set_status_code(500);
    assert_eq!(
        engine.process_request_sync(&mut ctx_force),
        Status::Continue
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_force),
        Status::Continue
    );
    assert_eq!(
        ctx_force
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some(HEADER_VALUE_CACHE_ONLY)
    );
    let mut ctx_h3: Context = Context::default();
    let _: &mut Request = ctx_h3
        .get_mut_request()
        .set_version(HttpVersion::Http3)
        .set_method(Method::Post)
        .set_path("/logout".to_owned());
    assert!(is_request_secure_context(
        ctx_h3.get_request(),
        false,
        false
    ));
    let mut req_tls: Request = Request::default();
    set_req_header(&mut req_tls, "upgrade", "TLS/1.2");
    assert!(is_request_secure_context(&req_tls, false, false));
    let mut req_scheme: Request = Request::default();
    set_req_header(&mut req_scheme, "X-Url-Scheme", "https");
    assert!(is_request_secure_context(&req_scheme, true, false));
    assert!(!is_request_secure_context(&req_scheme, false, false));
    let mut req_scheme_http: Request = Request::default();
    set_req_header(&mut req_scheme_http, "X-Url-Scheme", "http");
    assert!(!is_request_secure_context(&req_scheme_http, true, true));
    let mut req_fe: Request = Request::default();
    set_req_header(&mut req_fe, "front-end-https", "on");
    assert!(is_request_secure_context(&req_fe, true, false));
    let mut req_fe_off: Request = Request::default();
    set_req_header(&mut req_fe_off, "front-end-https", "off");
    assert!(!is_request_secure_context(&req_fe_off, true, false));
    let mut req_xfp_multi: Request = Request::default();
    set_req_header(&mut req_xfp_multi, "x-forwarded-proto", "https, http");
    assert!(is_request_secure_context(&req_xfp_multi, true, false));
    let mut req_xfp_http: Request = Request::default();
    set_req_header(&mut req_xfp_http, "x-forwarded-proto", "http");
    assert!(!is_request_secure_context(&req_xfp_http, true, false));
    let mut req_fwd: Request = Request::default();
    set_req_header(
        &mut req_fwd,
        "forwarded",
        "for=192.0.2.1;proto=\"https\";host=example.com, for=10.0.0.1;proto=http",
    );
    assert!(is_request_secure_context(&req_fwd, true, false));
    let mut req_fwd_unq: Request = Request::default();
    set_req_header(&mut req_fwd_unq, "forwarded", "proto=https");
    assert!(is_request_secure_context(&req_fwd_unq, true, false));
    let mut req_fwd_badq: Request = Request::default();
    set_req_header(&mut req_fwd_badq, "forwarded", "proto=\"a;proto=x");
    assert!(!is_request_secure_context(&req_fwd_badq, true, false));
    let mut req_fwd_no_proto: Request = Request::default();
    set_req_header(
        &mut req_fwd_no_proto,
        "forwarded",
        "for=192.0.2.1;host=example.com",
    );
    assert!(!is_request_secure_context(&req_fwd_no_proto, true, false));
    let mut req_fwd_http: Request = Request::default();
    set_req_header(&mut req_fwd_http, "forwarded", "for=192.0.2.1;proto=http");
    assert!(!is_request_secure_context(&req_fwd_http, true, false));
    let mut req_same_len_hdr: Request = Request::default();
    set_req_header(&mut req_same_len_hdr, "x-other-hdrs", "val");
    assert!(request_header_back(req_same_len_hdr.get_headers(), "x-url-scheme").is_none());
    assert!(is_localhost_host("localhost:8080"));
    assert!(is_localhost_host("app.localhost:3000"));
    assert!(is_localhost_host("127.0.0.1:8080"));
    assert!(is_localhost_host("[::1]:8080"));
    assert!(is_localhost_host("::1"));
    assert!(!is_localhost_host(""));
    assert!(!is_localhost_host("[::1"));
    assert!(!is_localhost_host("a.b"));
    assert!(!is_localhost_host("example.com:443"));
    assert!(!is_localhost_host("sub.example.com:443"));
    let mut ctx_local: Context = Context::default();
    let _: &mut Request = ctx_local
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/logout".to_owned());
    set_req_header(ctx_local.get_mut_request(), "host", "127.0.0.1:8080");
    let _: &mut Response = ctx_local.get_mut_response().set_status_code(200);
    assert_eq!(
        engine.process_request_sync(&mut ctx_local),
        Status::Continue
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_local),
        Status::Continue
    );
    assert_eq!(
        ctx_local
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some(HEADER_VALUE_LOGOUT)
    );
    let mut ctx_append: Context = make_https_context(Method::Post, "/logout", 200);
    let _: &mut Response = ctx_append
        .get_mut_response()
        .set_header(HEADER_CLEAR_SITE_DATA, "\"clientHints\", \"cache\"");
    assert_eq!(
        engine.process_request_sync(&mut ctx_append),
        Status::Continue
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_append),
        Status::Continue
    );
    assert_eq!(
        ctx_append
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some("\"clientHints\", \"cache\", \"cookies\", \"storage\"")
    );
    let mut ctx_append_lower: Context = make_https_context(Method::Post, "/logout", 200);
    let _: &mut Response = ctx_append_lower
        .get_mut_response()
        .set_header("clear-site-data", "\"*\"");
    assert_eq!(
        engine.process_request_sync(&mut ctx_append_lower),
        Status::Continue
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_append_lower),
        Status::Continue
    );
    assert_eq!(
        ctx_append_lower
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some(HEADER_VALUE_WILDCARD)
    );
    let mut ctx_append_mixed: Context = make_https_context(Method::Post, "/logout", 200);
    let _: &mut Response = ctx_append_mixed
        .get_mut_response()
        .set_header("CLEAR-SITE-DATA", "\"executionContexts\"");
    assert_eq!(
        engine.process_request_sync(&mut ctx_append_mixed),
        Status::Continue
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_append_mixed),
        Status::Continue
    );
    assert_eq!(
        ctx_append_mixed
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some("\"executionContexts\", \"cache\", \"cookies\", \"storage\"")
    );
    let mut ctx_other_resp: Context = make_https_context(Method::Post, "/logout", 200);
    let _: &mut Response = ctx_other_resp
        .get_mut_response()
        .set_header("x-unrelated", "1")
        .set_header("x-same-len-15ch", "1");
    assert!(
        existing_clear_site_data_header_ref(ctx_other_resp.get_response().get_headers()).is_none()
    );
    let (merged_wild, is_w): (String, bool) =
        merge_clear_site_data_headers("\"cache\"", "\"cookies\", \"*\"");
    assert_eq!(merged_wild, HEADER_VALUE_WILDCARD);
    assert!(is_w);
    let (merged_wild_in, is_wi): (String, bool) =
        merge_clear_site_data_headers("\"cache\"", "\"*\"");
    assert_eq!(merged_wild_in, HEADER_VALUE_WILDCARD);
    assert!(is_wi);
    let (merged_empty_seg, is_es): (String, bool) =
        merge_clear_site_data_headers(", \"cache\"", "\"cookies\", ");
    assert_eq!(merged_empty_seg, "\"cache\", \"cookies\"");
    assert!(!is_es);
    let mut many_a: Vec<String> = Vec::new();
    let mut many_b: Vec<String> = Vec::new();
    for idx in 0..12usize {
        many_a.push(format!("\"token_alpha_{idx:02}_padding_ext\""));
        many_b.push(format!("\"token_beta_{idx:02}_padding_ext\""));
    }
    many_b.push("\"token_beta_11_padding_ext\"".to_owned());
    let joined_a: String = many_a.join(", ");
    let joined_b: String = many_b.join(", ");
    let (merged_big, is_big_w): (String, bool) =
        merge_clear_site_data_headers(joined_a.as_str(), joined_b.as_str());
    assert!(!is_big_w);
    assert!(merged_big.len() > STACK_MERGE_CAP);
    assert!(merged_big.contains("\"token_alpha_00_padding_ext\""));
    assert!(merged_big.contains("\"token_beta_11_padding_ext\""));
    let mut many_short_a: Vec<String> = Vec::new();
    let mut many_short_b: Vec<String> = Vec::new();
    for idx in 0..10usize {
        many_short_a.push(format!("\"a{idx}\""));
        many_short_b.push(format!("\"b{idx}\""));
    }
    let (merged_over_16, is_o16_w): (String, bool) =
        merge_clear_site_data_headers(&many_short_a.join(", "), &many_short_b.join(", "));
    assert!(!is_o16_w);
    assert!(merged_over_16.len() <= STACK_MERGE_CAP);
    assert!(merged_over_16.contains("\"b9\""));
    let skip_engine: ClearSiteDataEngine = ClearSiteDataEngine::compile(
        ClearSiteDataConfig::builder()
            .with_logout_path("/logout")
            .with_skip_if_present(true),
    )
    .unwrap();
    let mut ctx_skip: Context = make_https_context(Method::Post, "/logout", 200);
    let _: &mut Response = ctx_skip
        .get_mut_response()
        .set_header(HEADER_CLEAR_SITE_DATA, "\"cache\"");
    assert_eq!(
        skip_engine.process_request_sync(&mut ctx_skip),
        Status::Continue
    );
    assert_eq!(
        skip_engine.process_response_sync(&mut ctx_skip),
        Status::Continue
    );
    assert_eq!(
        ctx_skip
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some("\"cache\"")
    );
    assert_eq!(skip_engine.metrics_snapshot().get_skipped_present(), 1);
    let snap: ClearSiteDataMetricsSnapshot = engine.metrics_snapshot();
    assert_eq!(snap.get_skipped_status(), 1);
    assert_eq!(snap.get_skipped_insecure(), 2);
}

#[test]
fn dynamic_triggers_and_empty_rule_engine_fast_path() {
    let empty_engine: ClearSiteDataEngine =
        ClearSiteDataEngine::compile(ClearSiteDataConfig::builder()).unwrap();
    let mut ctx_plain: Context = make_https_context(Method::Get, "/items", 200);
    assert_eq!(
        empty_engine.process_request_sync(&mut ctx_plain),
        Status::Continue
    );
    assert_eq!(
        empty_engine.process_response_sync(&mut ctx_plain),
        Status::Continue
    );
    assert!(
        ctx_plain
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .is_none()
    );
    assert_eq!(
        ClearSiteDataPlugin::trigger_clear(&mut ctx_plain, ClearSiteDataDirectives::empty()),
        Err(ClearSiteDataError::EmptyDirectives)
    );
    assert!(
        ClearSiteDataPlugin::trigger_clear(&mut ctx_plain, ClearSiteDataDirectives::cache_only())
            .is_ok()
    );
    assert!(
        ClearSiteDataPlugin::trigger_preset(&mut ctx_plain, ClearSiteDataPreset::SessionOnly)
            .is_ok()
    );
    assert!(ClearSiteDataPlugin::trigger_raw(&mut ctx_plain, "\"prefetchCache\"").is_ok());
    assert_eq!(
        ClearSiteDataPlugin::pending_dynamic_header(&ctx_plain).as_deref(),
        Some("\"cache\", \"cookies\", \"storage\", \"prefetchCache\"")
    );
    assert_eq!(
        empty_engine.process_response_sync(&mut ctx_plain),
        Status::Continue
    );
    assert_eq!(
        ctx_plain
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some("\"cache\", \"cookies\", \"storage\", \"prefetchCache\"")
    );
    let mut ctx_clear_all: Context = make_https_context(Method::Post, "/panic-reset", 200);
    ClearSiteDataPlugin::clear_all(&mut ctx_clear_all);
    assert_eq!(
        empty_engine.process_response_sync(&mut ctx_clear_all),
        Status::Continue
    );
    assert_eq!(
        ctx_clear_all
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some(HEADER_VALUE_WILDCARD)
    );
    let rule_engine: ClearSiteDataEngine = ClearSiteDataEngine::compile(
        ClearSiteDataConfig::builder()
            .with_logout_path("/logout")
            .with_account_delete_path("/account"),
    )
    .unwrap();
    let mut ctx_wild_rule_plus_dyn: Context = make_https_context(Method::Delete, "/account", 200);
    assert_eq!(
        rule_engine.process_request_sync(&mut ctx_wild_rule_plus_dyn),
        Status::Continue
    );
    assert!(
        ClearSiteDataPlugin::trigger_clear(
            &mut ctx_wild_rule_plus_dyn,
            ClearSiteDataDirectives::cache_only()
        )
        .is_ok()
    );
    assert_eq!(
        rule_engine.process_response_sync(&mut ctx_wild_rule_plus_dyn),
        Status::Continue
    );
    assert_eq!(
        ctx_wild_rule_plus_dyn
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some(HEADER_VALUE_WILDCARD)
    );
    let mut ctx_both: Context = make_https_context(Method::Post, "/logout", 200);
    assert_eq!(
        rule_engine.process_request_sync(&mut ctx_both),
        Status::Continue
    );
    assert!(
        ClearSiteDataPlugin::trigger_clear(
            &mut ctx_both,
            ClearSiteDataDirectives::single(ClearSiteDataDirective::ClientHints)
        )
        .is_ok()
    );
    assert_eq!(
        rule_engine.process_response_sync(&mut ctx_both),
        Status::Continue
    );
    assert_eq!(
        ctx_both
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some("\"cache\", \"cookies\", \"storage\", \"clientHints\"")
    );
    let mut ctx_both_wild: Context = make_https_context(Method::Post, "/logout", 200);
    assert_eq!(
        rule_engine.process_request_sync(&mut ctx_both_wild),
        Status::Continue
    );
    ClearSiteDataPlugin::clear_all(&mut ctx_both_wild);
    assert_eq!(
        rule_engine.process_response_sync(&mut ctx_both_wild),
        Status::Continue
    );
    assert_eq!(
        ctx_both_wild
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some(HEADER_VALUE_WILDCARD)
    );
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(matches_segment_prefix("/api/v1", "/api"));
    let mut ctx_fwd_short: Context = Context::default();
    set_req_header(
        ctx_fwd_short.get_mut_request(),
        "Forwarded",
        "a=1; proto=https",
    );
    assert!(is_request_secure_context(
        ctx_fwd_short.get_request(),
        true,
        false
    ));
    let skip_engine: ClearSiteDataEngine = ClearSiteDataEngine::compile(
        ClearSiteDataConfig::builder()
            .with_logout_path("/logout")
            .with_skip_if_present(true),
    )
    .unwrap();
    let mut ctx_skip_miss: Context = make_https_context(Method::Post, "/logout", 200);
    assert_eq!(
        skip_engine.process_request_sync(&mut ctx_skip_miss),
        Status::Continue
    );
    assert_eq!(
        skip_engine.process_response_sync(&mut ctx_skip_miss),
        Status::Continue
    );
    assert_eq!(
        ctx_skip_miss
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some(HEADER_VALUE_LOGOUT)
    );
    assert_eq!(empty_engine.metrics_snapshot().get_dynamic_triggered(), 2);
    assert_eq!(empty_engine.metrics_snapshot().get_wildcard_emitted(), 1);
}

#[test]
fn plugin_global_init_hooks_and_async_fallback() {
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    let mut stream: Stream = make_loopback_stream(&rt);
    let mut ctx_uninit: Context = make_https_context(Method::Post, "/auth/logout", 200);
    assert_eq!(
        ClearSiteDataPlugin::metrics_snapshot().get_total_requests(),
        0
    );
    assert_eq!(
        ClearSiteDataRequestHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert_eq!(
        ClearSiteDataResponseHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert!(
        ctx_uninit
            .get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .is_none()
    );
    assert!(
        ClearSiteDataPlugin::init(
            ClearSiteDataConfig::builder()
                .with_logout_path("/auth/logout")
                .with_account_delete_path("/account")
        )
        .is_ok()
    );
    assert_eq!(
        ClearSiteDataPlugin::init(ClearSiteDataConfig::builder()),
        Err(ClearSiteDataError::AlreadyInitialized)
    );
    let mut ctx: Context = make_https_context(Method::Post, "/auth/logout", 200);
    rt.block_on(async {
        let req_hook: ClearSiteDataRequestHook =
            ClearSiteDataRequestHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            req_hook.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        let resp_hook: ClearSiteDataResponseHook =
            ClearSiteDataResponseHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
    });
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(HEADER_CLEAR_SITE_DATA)
            .as_deref(),
        Some(HEADER_VALUE_LOGOUT)
    );
    let snap: ClearSiteDataMetricsSnapshot = ClearSiteDataPlugin::metrics_snapshot();
    assert_eq!(snap.get_total_requests(), 1);
    assert_eq!(snap.get_rule_matched(), 1);
    assert_eq!(snap.get_headers_injected(), 1);
}

#[test]
fn clear_site_data_large_rules_maps_and_slot_edges() {
    let mut req_hdrs: RequestHeaders = RequestHeaders::default();
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back("1".to_owned());
    let _: Option<VecDeque<String>> = req_hdrs.insert("x-trigger".to_owned(), dq.clone());
    assert_eq!(request_header_back(&req_hdrs, "x-trigger"), Some("1"));

    let mut req_empty_val: Request = Request::default();
    let _: Option<VecDeque<String>> = req_empty_val
        .get_mut_headers()
        .insert("x-forwarded-proto".to_owned(), VecDeque::new());
    set_req_header(&mut req_empty_val, "x-url-scheme", "http");
    set_req_header(&mut req_empty_val, "front-end-https", "off");
    set_req_header(&mut req_empty_val, "forwarded", "proto=http");
    set_req_header(&mut req_empty_val, "host", "example.com");
    set_req_header(&mut req_empty_val, "x-non-host", "1");
    assert!(!is_request_secure_context(&req_empty_val, true, true));
    assert!(!is_request_secure_context(&req_empty_val, false, true));

    assert!(
        ClearSiteDataPlugin::init(ClearSiteDataConfig::builder().with_rule(
            ClearSiteDataPathRule::exact(
                "bad-no-slash",
                ClearSiteDataMethodMask::post(),
                ClearSiteDataDirectives::logout()
            )
        ))
        .is_err()
    );
    let mut ctx_bad_raw: Context = Context::default();
    assert!(ClearSiteDataPlugin::trigger_raw(&mut ctx_bad_raw, "bad\r\n").is_err());

    let pref_only_eng: ClearSiteDataEngine = ClearSiteDataEngine::compile(
        ClearSiteDataConfig::builder().with_rule(ClearSiteDataPathRule::prefix(
            "/admin",
            ClearSiteDataMethodMask::post(),
            ClearSiteDataDirectives::logout(),
        )),
    )
    .unwrap();
    let mut ctx_pref_only: Context = make_https_context(Method::Post, "/admin/reset", 200);
    assert_eq!(
        pref_only_eng.process_request_sync(&mut ctx_pref_only),
        Status::Continue
    );

    let mut ctx: Context = Context::default();
    assert_eq!(find_clear_attrs_pair(ctx.get_attributes()), (None, None));
    ctx.set_attribute("p0", 1u8);
    assert_eq!(find_clear_attrs_pair(ctx.get_attributes()), (None, None));
    let dec_arc: ArcAnySendSync = Arc::new(MatchedClearDecision {
        static_header: Some(HEADER_VALUE_LOGOUT),
        frozen_header: HEADER_VALUE_LOGOUT.into(),
        only_on_success: true,
        only_on_https: true,
        is_wildcard: false,
    });
    put_matched_decision_arc(&mut ctx, Arc::clone(&dec_arc));
    put_matched_decision_arc(&mut ctx, Arc::clone(&dec_arc));
    for i in 1..20usize {
        ctx.set_attribute(format!("pad_{i}"), i);
    }
    assert!(find_clear_attrs_pair(ctx.get_attributes()).0.is_some());
    put_matched_decision_arc(&mut ctx, Arc::clone(&dec_arc));
    let mut big_miss: Context = Context::default();
    for i in 0..20usize {
        big_miss.set_attribute(format!("bm_{i}"), i);
    }
    assert_eq!(
        find_clear_attrs_pair(big_miss.get_attributes()),
        (None, None)
    );
    put_matched_decision_arc(&mut big_miss, dec_arc);

    let mut resp: Response = Response::default();
    set_clear_site_data_header_in_place(&mut resp, HEADER_VALUE_LOGOUT);
    set_clear_site_data_header_in_place(&mut resp, HEADER_VALUE_LOGOUT);
    set_clear_site_data_header_in_place(&mut resp, HEADER_VALUE_WILDCARD);
    let _: Option<VecDeque<String>> = resp
        .get_mut_headers()
        .insert(HEADER_CLEAR_SITE_DATA.to_owned(), VecDeque::new());
    set_clear_site_data_header_in_place(&mut resp, HEADER_VALUE_LOGOUT);
    let mut resp2: Response = Response::default();
    let _: &mut Response = resp2.set_header("x-other", "1");
    set_clear_site_data_header_in_place(&mut resp2, HEADER_VALUE_LOGOUT);

    let mut cfg: ClearSiteDataConfig = ClearSiteDataConfig::builder();
    for i in 0..10usize {
        cfg = cfg.with_rule(ClearSiteDataPathRule::exact(
            format!("/logout-{i}"),
            ClearSiteDataMethodMask::post(),
            ClearSiteDataDirectives::logout(),
        ));
    }
    let big_eng: ClearSiteDataEngine = ClearSiteDataEngine::compile(cfg).unwrap();
    let mut ctx_hit: Context = make_https_context(Method::Post, "/logout-3", 200);
    assert_eq!(big_eng.process_request_sync(&mut ctx_hit), Status::Continue);
    assert_eq!(
        big_eng.process_response_sync(&mut ctx_hit),
        Status::Continue
    );
    let mut ctx_wrong_m: Context = make_https_context(Method::Get, "/logout-3", 200);
    assert_eq!(
        big_eng.process_request_sync(&mut ctx_wrong_m),
        Status::Continue
    );
    let mut ctx_miss: Context = make_https_context(Method::Post, "/unknown", 200);
    ctx_miss.set_attribute("unrelated", 1u8);
    assert_eq!(
        big_eng.process_request_sync(&mut ctx_miss),
        Status::Continue
    );
    assert_eq!(
        big_eng.process_response_sync(&mut ctx_miss),
        Status::Continue
    );
}

#[test]
fn clear_site_data_w15_simd_prefilter_and_large_map_edges() {
    assert!(is_valid_directive_token(b"a_b"));
    assert!(is_valid_directive_token(b"abcdefghijklmnopqrst"));
    assert!(is_valid_directive_token(
        b"abcdefghijklmnopqrstuvwxyz0123456789"
    ));
    assert!(!is_valid_directive_token(b"abcdefghijklmnopqr!t"));
    assert_eq!(
        request_header_back(&RequestHeaders::default(), HEADER_X_FORWARDED_PROTO),
        None
    );

    let (m2, min2, root2): SecondBytePrefixFilter = build_second_byte_prefix_filter(["/a", "/ab"]);
    assert_eq!(min2, 2);
    assert!(!root2);
    assert!(matches_second_byte_prefix_filter(&m2, min2, root2, "/a/1"));
    assert!(!matches_second_byte_prefix_filter(&m2, min2, root2, "/"));

    let mut big_req_hdrs: RequestHeaders = RequestHeaders::default();
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back("https".to_owned());
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = big_req_hdrs.insert(format!("x-req-{i}"), dq.clone());
    }
    let _: Option<VecDeque<String>> =
        big_req_hdrs.insert("x-forwarded-protz".to_owned(), dq.clone());
    assert_eq!(
        request_header_back(&big_req_hdrs, HEADER_X_FORWARDED_PROTO),
        None
    );
    let _: Option<VecDeque<String>> =
        big_req_hdrs.insert("X-Forwarded-Proto".to_owned(), dq.clone());
    assert_eq!(
        request_header_back(&big_req_hdrs, HEADER_X_FORWARDED_PROTO),
        Some("https")
    );
    let _: Option<VecDeque<String>> = big_req_hdrs.insert(HEADER_X_FORWARDED_PROTO.to_owned(), dq);
    assert_eq!(
        request_header_back(&big_req_hdrs, HEADER_X_FORWARDED_PROTO),
        Some("https")
    );

    let mut big_ctx: Context = make_https_context(Method::Post, "/x", 200);
    for i in 0..20usize {
        big_ctx.set_attribute(format!("attr-{i}"), i);
    }
    let slot_arc: ArcAnySendSync = Arc::new(MatchedClearDecision {
        frozen_header: Arc::from(HEADER_VALUE_LOGOUT),
        static_header: Some(HEADER_VALUE_LOGOUT),
        is_wildcard: false,
        only_on_success: true,
        only_on_https: false,
    });
    put_matched_decision_arc(&mut big_ctx, Arc::clone(&slot_arc));
    put_matched_decision_arc(&mut big_ctx, slot_arc);
    let _: Option<ArcAnySendSync> = big_ctx.get_mut_attributes().insert(
        ATTR_DYNAMIC_MAP_KEY.to_owned(),
        Arc::new(HEADER_VALUE_LOGOUT.to_owned()),
    );
    let (m_big, d_big): ClearAttrPair<'_> = find_clear_attrs_pair(big_ctx.get_attributes());
    assert!(m_big.is_some());
    assert!(d_big.is_some());

    let mut big_resp: Response = Response::default();
    for i in 0..20usize {
        let _: &mut Response = big_resp.set_header(format!("x-resp-{i}"), "v");
    }
    set_clear_site_data_header_in_place(&mut big_resp, HEADER_VALUE_LOGOUT);
    set_clear_site_data_header_in_place(&mut big_resp, HEADER_VALUE_LOGOUT);

    let pref_eng: ClearSiteDataEngine = ClearSiteDataEngine::compile(
        ClearSiteDataConfig::builder()
            .with_exclude_prefix("/health")
            .with_rule(ClearSiteDataPathRule::prefix(
                "/auth",
                ClearSiteDataMethodMask::post(),
                ClearSiteDataDirectives::logout(),
            )),
    )
    .unwrap();
    let mut ctx_miss_both: Context = make_https_context(Method::Post, "/zzz/item", 200);
    assert_eq!(
        pref_eng.process_request_sync(&mut ctx_miss_both),
        Status::Continue
    );
    let exact_excl_only_eng: ClearSiteDataEngine = ClearSiteDataEngine::compile(
        ClearSiteDataConfig::builder()
            .with_exclude_path("/skip-me")
            .with_rule(ClearSiteDataPathRule::prefix(
                "/auth",
                ClearSiteDataMethodMask::post(),
                ClearSiteDataDirectives::logout(),
            )),
    )
    .unwrap();
    let mut ctx_not_excl: Context = make_https_context(Method::Post, "/auth/logout", 200);
    assert_eq!(
        exact_excl_only_eng.process_request_sync(&mut ctx_not_excl),
        Status::Continue
    );
}

#[test]
fn test_clear_site_data_r80_coverage_edges() {
    let mut empty_ctx: Context = Context::default();
    let slot_a: ArcAnySendSync = Arc::new(1u8);
    let slot_b: ArcAnySendSync = Arc::new(2u8);
    put_matched_decision_arc(&mut empty_ctx, Arc::clone(&slot_a));
    put_matched_decision_ref(&mut empty_ctx, &slot_a);
    put_matched_decision_ref(&mut empty_ctx, &slot_b);
    for i in 0..20usize {
        empty_ctx.set_attribute(format!("csd-pad-{i}"), i);
    }
    put_matched_decision_ref(&mut empty_ctx, &slot_a);
    let mut cfg: ClearSiteDataConfig = ClearSiteDataConfig::builder()
        .with_exclude_path("/ex-long-path")
        .with_exclude_path("/ex-a")
        .with_exclude_path("/")
        .with_exclude_prefix("/ign-long")
        .with_exclude_prefix("/ig")
        .with_exclude_prefix("/")
        .with_rule(ClearSiteDataPathRule::exact(
            "/",
            ClearSiteDataMethodMask::post(),
            ClearSiteDataDirectives::logout(),
        ))
        .with_rule(ClearSiteDataPathRule::exact(
            "/logout-long",
            ClearSiteDataMethodMask::post(),
            ClearSiteDataDirectives::logout(),
        ))
        .with_rule(ClearSiteDataPathRule::exact(
            "/lo",
            ClearSiteDataMethodMask::post(),
            ClearSiteDataDirectives::logout(),
        ))
        .with_rule(ClearSiteDataPathRule::prefix(
            "/pref-long",
            ClearSiteDataMethodMask::post(),
            ClearSiteDataDirectives::logout(),
        ))
        .with_rule(ClearSiteDataPathRule::prefix(
            "/pr",
            ClearSiteDataMethodMask::post(),
            ClearSiteDataDirectives::logout(),
        ))
        .with_rule(ClearSiteDataPathRule::prefix(
            "/",
            ClearSiteDataMethodMask::post(),
            ClearSiteDataDirectives::logout(),
        ));
    let eng_root: ClearSiteDataEngine = ClearSiteDataEngine::compile(cfg).unwrap();
    let mut ctx_slashes: Context = make_https_context(Method::Post, "///", 200);
    assert_eq!(
        eng_root.process_request_sync(&mut ctx_slashes),
        Status::Continue
    );
    cfg = ClearSiteDataConfig::builder()
        .with_exclude_path("/ex-a")
        .with_exclude_path("/ex-long-path")
        .with_exclude_prefix("/ign-long");
    for i in 0..10usize {
        cfg = cfg.with_rule(ClearSiteDataPathRule::exact(
            format!("/r-{i}"),
            ClearSiteDataMethodMask::post(),
            ClearSiteDataDirectives::logout(),
        ));
    }
    cfg = cfg.with_rule(ClearSiteDataPathRule::exact(
        "/r-999999",
        ClearSiteDataMethodMask::delete(),
        ClearSiteDataDirectives::logout(),
    ));
    let eng: ClearSiteDataEngine = ClearSiteDataEngine::compile(cfg).unwrap();
    let mut ctx_excl_miss: Context = make_https_context(Method::Post, "/ex-b", 200);
    assert_eq!(
        eng.process_request_sync(&mut ctx_excl_miss),
        Status::Continue
    );
    let mut ctx_map_miss: Context = make_https_context(Method::Post, "/r-x", 200);
    assert_eq!(
        eng.process_request_sync(&mut ctx_map_miss),
        Status::Continue
    );
    let mut ctx_wrong_method: Context = make_https_context(Method::Delete, "/r-0", 200);
    assert_eq!(
        eng.process_request_sync(&mut ctx_wrong_method),
        Status::Continue
    );
    let mut req_hdrs_edge: Request = Request::default();
    let _: Option<VecDeque<String>> = req_hdrs_edge.get_mut_headers().insert(
        "x-seventeen-bytes".to_owned(),
        VecDeque::from(["https".to_owned()]),
    );
    let _: Option<VecDeque<String>> = req_hdrs_edge.get_mut_headers().insert(
        "x-twelve-byt".to_owned(),
        VecDeque::from(["https".to_owned()]),
    );
    let _: Option<VecDeque<String>> = req_hdrs_edge.get_mut_headers().insert(
        "x-fifteen-bytes".to_owned(),
        VecDeque::from(["on".to_owned()]),
    );
    let _: Option<VecDeque<String>> = req_hdrs_edge.get_mut_headers().insert(
        "x-9-bytes".to_owned(),
        VecDeque::from(["proto=https".to_owned()]),
    );
    let _: Option<VecDeque<String>> = req_hdrs_edge
        .get_mut_headers()
        .insert("x-4b".to_owned(), VecDeque::from(["localhost".to_owned()]));
    let _: Option<VecDeque<String>> = req_hdrs_edge
        .get_mut_headers()
        .insert(HEADER_X_URL_SCHEME.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = req_hdrs_edge
        .get_mut_headers()
        .insert(HEADER_FRONT_END_HTTPS.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = req_hdrs_edge
        .get_mut_headers()
        .insert(HEADER_FORWARDED.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = req_hdrs_edge
        .get_mut_headers()
        .insert(HEADER_HOST.to_owned(), VecDeque::new());
    assert!(!is_request_secure_context(&req_hdrs_edge, true, true));
    let mut req_no_lh: Request = Request::default();
    let _: Option<VecDeque<String>> = req_no_lh.get_mut_headers().insert(
        HEADER_HOST.to_owned(),
        VecDeque::from(["localhost".to_owned()]),
    );
    assert!(!is_request_secure_context(&req_no_lh, false, false));

    assert_eq!(
        existing_clear_site_data_header_ref(&ResponseHeaders::default()),
        None
    );
    let mut big_attr_ctx: Context = Context::default();
    for i in 0..20usize {
        big_attr_ctx.set_attribute(format!("k_{i}"), i);
    }
    assert_eq!(
        find_clear_attrs_pair(big_attr_ctx.get_attributes()),
        (None, None)
    );
    let mut long_rule: ClearSiteDataPathRule = ClearSiteDataPathRule::exact(
        "/custom-long",
        ClearSiteDataMethodMask::post(),
        ClearSiteDataDirectives::empty(),
    );
    for i in 0..8usize {
        long_rule = long_rule.with_custom_token(format!("customTokenName{i:02}LongVal"));
    }
    let short_rule: ClearSiteDataPathRule = ClearSiteDataPathRule::exact(
        "/custom-short",
        ClearSiteDataMethodMask::post(),
        ClearSiteDataDirectives::empty(),
    )
    .with_custom_token("customShortToken");
    let custom_cfg: ClearSiteDataConfig = ClearSiteDataConfig::builder()
        .with_header_mode(ClearSiteDataHeaderMode::Append)
        .with_only_on_https(false)
        .with_rule(long_rule)
        .with_rule(short_rule)
        .with_rule(ClearSiteDataPathRule::exact(
            "/wild",
            ClearSiteDataMethodMask::post(),
            ClearSiteDataDirectives::full_reset(),
        ));
    let custom_eng: ClearSiteDataEngine = ClearSiteDataEngine::compile(custom_cfg).unwrap();
    let mut c_long_empty: Context = make_https_context(Method::Post, "/custom-long", 200);
    assert_eq!(
        custom_eng.process_request_sync(&mut c_long_empty),
        Status::Continue
    );
    assert_eq!(
        custom_eng.process_response_sync(&mut c_long_empty),
        Status::Continue
    );
    let mut c_long_nonempty: Context = make_https_context(Method::Post, "/custom-long", 200);
    let _: &mut Response = c_long_nonempty
        .get_mut_response()
        .set_header("x-other", "1");
    assert_eq!(
        custom_eng.process_request_sync(&mut c_long_nonempty),
        Status::Continue
    );
    assert_eq!(
        custom_eng.process_response_sync(&mut c_long_nonempty),
        Status::Continue
    );
    let mut c_short_nonempty: Context = make_https_context(Method::Post, "/custom-short", 200);
    let _: &mut Response = c_short_nonempty
        .get_mut_response()
        .set_header("x-other", "1");
    assert_eq!(
        custom_eng.process_request_sync(&mut c_short_nonempty),
        Status::Continue
    );
    assert_eq!(
        custom_eng.process_response_sync(&mut c_short_nonempty),
        Status::Continue
    );
    let mut c_wild_nonempty: Context = make_https_context(Method::Post, "/wild", 200);
    let _: &mut Response = c_wild_nonempty
        .get_mut_response()
        .set_header("x-other", "1");
    assert_eq!(
        custom_eng.process_request_sync(&mut c_wild_nonempty),
        Status::Continue
    );
    assert_eq!(
        custom_eng.process_response_sync(&mut c_wild_nonempty),
        Status::Continue
    );
    let rep_cfg: ClearSiteDataConfig = ClearSiteDataConfig::builder()
        .with_header_mode(ClearSiteDataHeaderMode::Replace)
        .with_skip_if_present(false)
        .with_only_on_https(false)
        .with_rule(
            ClearSiteDataPathRule::exact(
                "/rep-short",
                ClearSiteDataMethodMask::post(),
                ClearSiteDataDirectives::empty(),
            )
            .with_custom_token("customShortToken"),
        )
        .with_rule(ClearSiteDataPathRule::exact(
            "/rep-static",
            ClearSiteDataMethodMask::post(),
            ClearSiteDataDirectives::logout(),
        ));
    let rep_eng: ClearSiteDataEngine = ClearSiteDataEngine::compile(rep_cfg).unwrap();
    let mut c_rep_short: Context = make_https_context(Method::Post, "/rep-short", 200);
    let _: &mut Response = c_rep_short.get_mut_response().set_header("x-other", "1");
    assert_eq!(
        rep_eng.process_request_sync(&mut c_rep_short),
        Status::Continue
    );
    assert_eq!(
        rep_eng.process_response_sync(&mut c_rep_short),
        Status::Continue
    );
    let mut c_rep_static: Context = make_https_context(Method::Post, "/rep-static", 200);
    let _: &mut Response = c_rep_static.get_mut_response().set_header("x-other", "1");
    assert_eq!(
        rep_eng.process_request_sync(&mut c_rep_static),
        Status::Continue
    );
    assert_eq!(
        rep_eng.process_response_sync(&mut c_rep_static),
        Status::Continue
    );
    let mut same_len_attr_ctx: Context = Context::default();
    let fake_key: String = "x".repeat(ATTR_DYNAMIC_MAP_KEY.len());
    let _: Option<ArcAnySendSync> = same_len_attr_ctx
        .get_mut_attributes()
        .insert(fake_key, Arc::new(1u8));
    assert_eq!(
        find_clear_attrs_pair(same_len_attr_ctx.get_attributes()),
        (None, None)
    );
    let mut c_append_existing: Context = make_https_context(Method::Post, "/custom-short", 200);
    let _: &mut Response = c_append_existing
        .get_mut_response()
        .set_header(HEADER_CLEAR_SITE_DATA, HEADER_VALUE_LOGOUT);
    assert_eq!(
        custom_eng.process_request_sync(&mut c_append_existing),
        Status::Continue
    );
    assert_eq!(
        custom_eng.process_response_sync(&mut c_append_existing),
        Status::Continue
    );
    let skip_eng: ClearSiteDataEngine = ClearSiteDataEngine::compile(
        ClearSiteDataConfig::builder()
            .with_skip_if_present(true)
            .with_only_on_https(false)
            .with_rule(ClearSiteDataPathRule::exact(
                "/skip-miss",
                ClearSiteDataMethodMask::post(),
                ClearSiteDataDirectives::logout(),
            )),
    )
    .unwrap();
    let mut c_skip_miss: Context = make_https_context(Method::Post, "/skip-miss", 200);
    let _: &mut Response = c_skip_miss.get_mut_response().set_header("x-other", "1");
    assert_eq!(
        skip_eng.process_request_sync(&mut c_skip_miss),
        Status::Continue
    );
    assert_eq!(
        skip_eng.process_response_sync(&mut c_skip_miss),
        Status::Continue
    );
}
