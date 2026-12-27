use super::*;

#[derive(Clone, Copy, Default)]
struct SwrTestRoute;

impl ServerHook for SwrTestRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let path: String = ctx.get_request().get_path().clone();
        if path == "/existing" {
            ctx.get_mut_response()
                .set_status_code(HttpStatus::Ok.code())
                .set_header(CONTENT_TYPE, "application/json")
                .set_header(HEADER_CACHE_CONTROL, "public, max-age=30")
                .set_body(b"{\"ok\":true}");
        } else {
            ctx.get_mut_response()
                .set_status_code(HttpStatus::Ok.code())
                .set_header(CONTENT_TYPE, "text/plain")
                .set_body(b"swr-ok");
        }
        Status::Continue
    }
}

#[derive(Clone, Copy, Default)]
struct SwrSendHook;

impl ServerHook for SwrSendHook {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Continue
    }
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

fn make_ctx(method: Method, path: &str, status: usize) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(method)
        .set_version(HttpVersion::Http1_1)
        .set_path(path.to_owned());
    ctx.get_mut_response().set_status_code(status);
    ctx
}

#[test]
fn test_directive_compiler_presets_and_validation_errors() {
    let default_spec: SwrDirectiveSpec = SwrDirectiveSpec::default();
    let default_cfg: StaleWhileRevalidateConfig = StaleWhileRevalidateConfig::default();
    assert_eq!(default_cfg.get_default_directives(), default_spec);

    let full_spec: SwrDirectiveSpec = SwrDirectiveSpec::empty()
        .with_visibility(SwrCacheVisibility::Private)
        .with_max_age_secs(Some(45))
        .with_s_maxage_secs(Some(90))
        .with_stale_while_revalidate_secs(Some(15))
        .with_stale_if_error_secs(Some(3600))
        .with_immutable(true)
        .with_must_revalidate(true)
        .with_no_transform(true);
    let eng_priv: StaleWhileRevalidateEngine = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_default_directives(full_spec),
    )
    .unwrap();
    assert_eq!(
        eng_priv.default_header_value(),
        "private, max-age=45, s-maxage=90, stale-while-revalidate=15, stale-if-error=3600, immutable, must-revalidate, no-transform"
    );

    let swr_only_spec: SwrDirectiveSpec = SwrDirectiveSpec::empty()
        .with_visibility(SwrCacheVisibility::None)
        .with_stale_while_revalidate_secs(Some(30));
    let eng_swr_only: StaleWhileRevalidateEngine = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_default_directives(swr_only_spec),
    )
    .unwrap();
    assert_eq!(
        eng_swr_only.default_header_value(),
        "stale-while-revalidate=30"
    );

    let sie_only_spec: SwrDirectiveSpec =
        SwrDirectiveSpec::empty().with_stale_if_error_secs(Some(7200));
    let eng_sie_only: StaleWhileRevalidateEngine = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_default_directives(sie_only_spec),
    )
    .unwrap();
    assert_eq!(eng_sie_only.default_header_value(), "stale-if-error=7200");

    let no_ext_spec: SwrDirectiveSpec = SwrDirectiveSpec::empty()
        .with_visibility(SwrCacheVisibility::Public)
        .with_max_age_secs(Some(60));
    let eng_no_ext: StaleWhileRevalidateEngine = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_default_directives(no_ext_spec),
    )
    .unwrap();
    assert_eq!(eng_no_ext.default_header_value(), "public, max-age=60");

    let static_eng: StaleWhileRevalidateEngine =
        StaleWhileRevalidateEngine::from_preset(SwrPreset::StaticAssets).unwrap();
    assert!(static_eng.is_enabled());
    let api_eng: StaleWhileRevalidateEngine =
        StaleWhileRevalidateEngine::from_preset(SwrPreset::ApiEdgeCache).unwrap();
    assert!(api_eng.default_header_value().contains("s-maxage=300"));
    let cdn_eng: StaleWhileRevalidateEngine =
        StaleWhileRevalidateEngine::from_preset(SwrPreset::CdnOriginShield).unwrap();
    assert!(cdn_eng.default_header_value().contains("s-maxage=3600"));
    let audit_eng: StaleWhileRevalidateEngine =
        StaleWhileRevalidateEngine::from_preset(SwrPreset::AuditOnly).unwrap();
    assert!(audit_eng.is_enabled());
    let disabled_eng: StaleWhileRevalidateEngine =
        StaleWhileRevalidateEngine::from_preset(SwrPreset::Disabled).unwrap();
    assert!(!disabled_eng.is_enabled());
    assert_eq!(disabled_eng.default_header_value(), "");

    let err_empty: SwrError = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_default_directives(SwrDirectiveSpec::empty()),
    )
    .err()
    .unwrap();
    assert_eq!(err_empty, SwrError::EmptyDirectives);
    assert!(err_empty.to_string().contains("Cache-Control"));

    let err_status_low: SwrError = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_status_codes([99]),
    )
    .err()
    .unwrap();
    assert_eq!(err_status_low, SwrError::InvalidStatusCode(99));
    assert!(err_status_low.to_string().contains("99"));

    let err_status_high: SwrError = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_status_codes([600]),
    )
    .err()
    .unwrap();
    assert_eq!(err_status_high, SwrError::InvalidStatusCode(600));

    let err_bad_path: SwrError = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_excluded_paths(["no-slash"]),
    )
    .err()
    .unwrap();
    assert!(matches!(err_bad_path, SwrError::InvalidPath(_)));
    assert!(err_bad_path.to_string().contains("no-slash"));

    let err_bad_pref: SwrError = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_excluded_prefixes(["/has space"]),
    )
    .err()
    .unwrap();
    assert!(matches!(err_bad_pref, SwrError::InvalidPath(_)));

    let err_bad_rule_path: SwrError = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_path_rule(SwrPathRule::exact(
            "bad",
            "/bad\x07path",
            default_spec,
        )),
    )
    .err()
    .unwrap();
    assert!(matches!(err_bad_rule_path, SwrError::InvalidPath(_)));

    let err_bad_rule_name: SwrError = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_path_rule(SwrPathRule::prefix(
            "bad name",
            "/api",
            default_spec,
        )),
    )
    .err()
    .unwrap();
    assert!(matches!(err_bad_rule_name, SwrError::InvalidRuleName(_)));
    assert!(err_bad_rule_name.to_string().contains("bad name"));

    let err_bad_ext_name: SwrError = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_extension_rule(SwrExtensionRule::new(
            "bad ext",
            "js",
            default_spec,
        )),
    )
    .err()
    .unwrap();
    assert!(matches!(err_bad_ext_name, SwrError::InvalidRuleName(_)));

    let err_bad_ext: SwrError = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_extension_rule(SwrExtensionRule::new(
            "ext-bad",
            "tar.gz",
            default_spec,
        )),
    )
    .err()
    .unwrap();
    assert!(matches!(err_bad_ext, SwrError::InvalidExtension(_)));
    assert!(err_bad_ext.to_string().contains("tar.gz"));

    let err_empty_ext: SwrError = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_extension_rule(SwrExtensionRule::new(
            "ext-empty",
            ".",
            default_spec,
        )),
    )
    .err()
    .unwrap();
    assert!(matches!(err_empty_ext, SwrError::InvalidExtension(_)));

    let err_dup_exact: SwrError = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default()
            .with_path_rule(SwrPathRule::exact("r1", "/v1/feed/", default_spec))
            .with_path_rule(SwrPathRule::exact("r2", "/v1/feed", default_spec)),
    )
    .err()
    .unwrap();
    assert!(matches!(err_dup_exact, SwrError::DuplicateRule(_)));
    assert!(err_dup_exact.to_string().contains("/v1/feed"));

    let err_dup_prefix: SwrError = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default()
            .with_path_rule(SwrPathRule::prefix("p1", "/api", default_spec))
            .with_path_rule(SwrPathRule::prefix("p2", "/api/", default_spec)),
    )
    .err()
    .unwrap();
    assert!(matches!(err_dup_prefix, SwrError::DuplicateRule(_)));

    let err_dup_ext: SwrError = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default()
            .with_extension_rule(SwrExtensionRule::new("e1", ".CSS", default_spec))
            .with_extension_rule(SwrExtensionRule::new("e2", "css", default_spec)),
    )
    .err()
    .unwrap();
    assert!(matches!(err_dup_ext, SwrError::DuplicateRule(_)));

    let err_rule_empty_dir: SwrError =
        StaleWhileRevalidateEngine::compile(StaleWhileRevalidateConfig::default().with_path_rule(
            SwrPathRule::exact("empty", "/empty", SwrDirectiveSpec::empty()),
        ))
        .err()
        .unwrap();
    assert_eq!(err_rule_empty_dir, SwrError::EmptyDirectives);

    let err_ext_empty_dir: SwrError = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_extension_rule(SwrExtensionRule::new(
            "empty-ext",
            "svg",
            SwrDirectiveSpec::empty(),
        )),
    )
    .err()
    .unwrap();
    assert_eq!(err_ext_empty_dir, SwrError::EmptyDirectives);

    assert!(
        SwrError::AlreadyInitialized
            .to_string()
            .contains("already initialized")
    );
}

#[test]
fn test_simd_helpers_and_edge_cases() {
    assert_eq!(find_byte_simd(b"abc,def", b','), Some(3));
    assert_eq!(find_byte_simd(b"0123456789abcdef,tail", b','), Some(16));
    assert_eq!(find_byte_simd(b"0123456789abcdef0123456789", b','), None);
    assert_eq!(find_byte_simd(b"short", b','), None);

    assert!(!is_valid_tchar_token(b""));
    assert!(is_valid_tchar_token(b"valid-token_1.2"));
    assert!(is_valid_tchar_token(b"valid-long-token-0123456789abcdef"));
    assert!(!is_valid_tchar_token(b"bad token 0123456789abcdef"));
    assert!(!is_valid_tchar_token(b"0123456789abcdef0123456789 bad"));
    assert!(!is_valid_tchar_token(b"bad\x01"));

    assert!(!has_ctl_bytes(b"short-clean"));
    assert!(has_ctl_bytes(b"short\x07bad"));
    assert!(has_ctl_bytes(b"short\x7fbad"));
    assert!(!has_ctl_bytes(b"0123456789abcdef0123456789"));
    assert!(has_ctl_bytes(b"01234567\n89abcdef0123456789"));
    assert!(has_ctl_bytes(b"0123456789abcdef0123456789\x7f"));
    assert!(!has_ctl_bytes(b"0123456789abcdef"));

    assert_eq!(normalize_path_pattern("/").unwrap().as_ref(), "/");
    assert_eq!(normalize_path_pattern("///").unwrap().as_ref(), "/");
    assert_eq!(normalize_request_path("/"), "/");
    assert_eq!(normalize_request_path("///"), "/");
    assert_eq!(normalize_request_path("/api/v1/"), "/api/v1");

    assert_eq!(extract_extension("/assets/app.JS"), Some("JS"));
    assert_eq!(extract_extension("/assets/noext"), None);
    assert_eq!(extract_extension("/assets/.hidden"), None);
    assert_eq!(extract_extension("/.dotroot"), None);
    assert_eq!(extract_extension("/assets/trailing."), None);
    assert_eq!(extract_extension("/dir.v1/item"), None);

    let mut num_buf: [MaybeUninit<u8>; U64_STACK_CAP] =
        [const { MaybeUninit::uninit() }; U64_STACK_CAP];
    assert_eq!(format_u64_stack(0, &mut num_buf), "0");
    assert_eq!(format_u64_stack(9, &mut num_buf), "9");
    assert_eq!(format_u64_stack(42, &mut num_buf), "42");
    assert_eq!(format_u64_stack(86_400, &mut num_buf), "86400");
    assert_eq!(
        format_u64_stack(u64::MAX, &mut num_buf),
        "18446744073709551615"
    );

    assert_eq!(method_to_bit(&Method::Get), SWR_METHOD_GET);
    assert_eq!(method_to_bit(&Method::Head), SWR_METHOD_HEAD);
    assert_eq!(method_to_bit(&Method::Options), SWR_METHOD_OPTIONS);
    assert_eq!(method_to_bit(&Method::Post), SWR_METHOD_POST);
    assert_eq!(method_to_bit(&Method::Put), SWR_METHOD_PUT);
    assert_eq!(method_to_bit(&Method::Patch), SWR_METHOD_PATCH);
    assert_eq!(method_to_bit(&Method::Delete), SWR_METHOD_DELETE);
    assert_eq!(method_to_bit(&Method::Trace), 0);

    let mask: [u64; STATUS_MASK_WORDS] = build_status_mask(&[200, 404]).unwrap();
    assert!(status_mask_contains(&mask, 200));
    assert!(!status_mask_contains(&mask, 500));
    assert!(!status_mask_contains(&mask, 99));
    assert!(!status_mask_contains(&mask, 600));

    let flags_all: CacheControlFlags = inspect_cache_control_simd(
        "  , PRIVATE, No-Store , no-cache , stale-while-revalidate=60 , stale-if-error = 300 ",
    );
    assert!(flags_all.has_private);
    assert!(flags_all.has_no_store);
    assert!(flags_all.has_no_cache);
    assert!(flags_all.has_swr);
    assert!(flags_all.has_sie);

    let flags_none: CacheControlFlags = inspect_cache_control_simd("public, max-age=120");
    assert!(!flags_none.has_no_store);
    assert!(!flags_none.has_swr);
    assert!(!flags_none.has_sie);

    let (pf_mask, pf_min, pf_root): PrefixFilterMeta = build_prefix_filter(&["/a", "/"]);
    assert!(pf_root);
    assert_eq!(pf_min, 2);
    assert!(matches_prefix_filter(&pf_mask, pf_min, false, "/a"));
    assert!(!matches_prefix_filter(&pf_mask, pf_min, false, "/"));
    assert!(matches_segment_prefix(b"/anything", b"/"));
    assert!(!matches_segment_prefix(b"/a", b"/api"));
    assert!(!matches_segment_prefix(b"/apiv2", b"/api"));
    assert!(!matches_segment_prefix(b"/apx", b"/api"));
    assert!(matches_segment_prefix(b"/api/v1", b"/api"));

    let mut merge_buf: [MaybeUninit<u8>; MERGE_STACK_CAP] =
        [const { MaybeUninit::uninit() }; MERGE_STACK_CAP];
    let merged_ok: Option<&str> = merge_cache_control_stack(
        "public, max-age=60",
        "stale-while-revalidate=120",
        &mut merge_buf,
    );
    assert_eq!(
        merged_ok,
        Some("public, max-age=60, stale-while-revalidate=120")
    );
    let huge: String = "a".repeat(MERGE_STACK_CAP);
    assert!(merge_cache_control_stack(&huge, "stale-if-error=60", &mut merge_buf).is_none());

    assert_eq!(SwrOutcome::StampedFull.as_action_str(), ACTION_STAMPED);
    assert_eq!(SwrOutcome::Merged.as_action_str(), ACTION_MERGED);
    assert_eq!(SwrOutcome::Overwritten.as_action_str(), ACTION_OVERWRITTEN);
    assert_eq!(SwrOutcome::Monitored.as_action_str(), ACTION_MONITORED);
    assert_eq!(
        SwrOutcome::SkippedMethod.as_action_str(),
        ACTION_SKIP_METHOD
    );
    assert_eq!(
        SwrOutcome::SkippedStatus.as_action_str(),
        ACTION_SKIP_STATUS
    );
    assert_eq!(
        SwrOutcome::SkippedSensitive.as_action_str(),
        ACTION_SKIP_SENSITIVE
    );
    assert_eq!(
        SwrOutcome::SkippedExisting.as_action_str(),
        ACTION_SKIP_EXISTING
    );
    assert_eq!(SwrOutcome::Bypassed.as_action_str(), ACTION_BYPASS);
}

#[test]
fn test_routing_policies_guards_audit_and_keep_alive_reuse() {
    let spec_api: SwrDirectiveSpec = SwrDirectiveSpec::empty()
        .with_visibility(SwrCacheVisibility::Public)
        .with_max_age_secs(Some(30))
        .with_stale_while_revalidate_secs(Some(90))
        .with_stale_if_error_secs(Some(600));
    let spec_exact: SwrDirectiveSpec = SwrDirectiveSpec::empty()
        .with_visibility(SwrCacheVisibility::Public)
        .with_max_age_secs(Some(10))
        .with_stale_while_revalidate_secs(Some(20));
    let spec_ext: SwrDirectiveSpec = SwrDirectiveSpec::empty()
        .with_visibility(SwrCacheVisibility::Public)
        .with_max_age_secs(Some(3600))
        .with_stale_while_revalidate_secs(Some(300))
        .with_stale_if_error_secs(Some(86_400))
        .with_immutable(true);

    let cfg: StaleWhileRevalidateConfig = StaleWhileRevalidateConfig::default()
        .with_enabled(true)
        .with_header_policy(SwrHeaderPolicy::Merge)
        .with_allowed_methods(SWR_SAFE_METHODS)
        .with_status_codes([200, 203, 204, 301, 404])
        .with_skip_on_set_cookie(true)
        .with_skip_on_authorization(true)
        .with_respect_no_store(true)
        .with_respect_no_cache(true)
        .with_respect_private(true)
        .with_audit_only(false)
        .with_emit_diagnostic_headers(true)
        .with_excluded_paths(["/healthz", "/healthz"])
        .with_excluded_prefixes(["/internal", "/internal/"])
        .with_path_rules([
            SwrPathRule::exact("feed-exact", "/api/feed", spec_exact)
                .with_header_policy(SwrHeaderPolicy::Overwrite),
            SwrPathRule::prefix("api-prefix", "/api", spec_api),
            SwrPathRule::bypass_prefix("auth-bypass", "/api/auth"),
            SwrPathRule::bypass_exact("login-bypass", "/login"),
        ])
        .with_extension_rules([SwrExtensionRule::new("asset-js", ".js", spec_ext)
            .with_header_policy(SwrHeaderPolicy::SkipIfPresent)]);

    let engine: StaleWhileRevalidateEngine = StaleWhileRevalidateEngine::compile(cfg).unwrap();

    let mut ctx_default: Context = make_ctx(Method::Get, "/home", 200);
    engine.handle_request(&mut ctx_default);
    assert_eq!(
        engine.handle_response(&mut ctx_default),
        SwrOutcome::StampedFull
    );
    assert_eq!(
        ctx_default
            .get_response()
            .try_get_header_front(HEADER_CACHE_CONTROL)
            .as_deref(),
        Some("public, max-age=60, s-maxage=300, stale-while-revalidate=120, stale-if-error=86400")
    );
    assert_eq!(
        ctx_default
            .get_response()
            .try_get_header_front(HEADER_X_SWR_RULE)
            .as_deref(),
        Some(DEFAULT_RULE_NAME)
    );
    assert_eq!(
        ctx_default
            .get_response()
            .try_get_header_front(HEADER_X_SWR_ACTION)
            .as_deref(),
        Some(ACTION_STAMPED)
    );
    let summary_def: StaleWhileRevalidateSummary =
        StaleWhileRevalidatePlugin::summary(&ctx_default).unwrap();
    assert_eq!(summary_def.get_outcome(), SwrOutcome::StampedFull);
    assert_eq!(summary_def.get_rule_name(), DEFAULT_RULE_NAME);
    assert!(summary_def.get_header_modified());
    assert!(!summary_def.get_had_authorization());
    assert!(!summary_def.get_had_set_cookie());

    ctx_default
        .get_mut_request()
        .set_path("/api/items".to_owned());
    ctx_default.get_mut_response().get_mut_headers().clear();
    ctx_default
        .get_mut_response()
        .set_header(HEADER_CACHE_CONTROL, "public, max-age=15");
    engine.handle_request(&mut ctx_default);
    assert_eq!(engine.handle_response(&mut ctx_default), SwrOutcome::Merged);
    assert_eq!(
        ctx_default
            .get_response()
            .try_get_header_front(HEADER_CACHE_CONTROL)
            .as_deref(),
        Some("public, max-age=15, stale-while-revalidate=90, stale-if-error=600")
    );
    assert_eq!(
        ctx_default
            .get_response()
            .try_get_header_front(HEADER_X_SWR_RULE)
            .as_deref(),
        Some("api-prefix")
    );

    let mut ctx_partial_swr: Context = make_ctx(Method::Get, "/api/partial", 200);
    ctx_partial_swr.get_mut_response().set_header(
        HEADER_CACHE_CONTROL,
        "public, max-age=10, stale-while-revalidate=5",
    );
    assert_eq!(
        engine.handle_response(&mut ctx_partial_swr),
        SwrOutcome::Merged
    );
    assert_eq!(
        ctx_partial_swr
            .get_response()
            .try_get_header_front(HEADER_CACHE_CONTROL)
            .as_deref(),
        Some("public, max-age=10, stale-while-revalidate=5, stale-if-error=600")
    );

    let mut ctx_partial_sie: Context = make_ctx(Method::Get, "/api/partial2", 200);
    ctx_partial_sie.get_mut_response().set_header(
        HEADER_CACHE_CONTROL,
        "public, max-age=10, stale-if-error=60",
    );
    assert_eq!(
        engine.handle_response(&mut ctx_partial_sie),
        SwrOutcome::Merged
    );
    assert_eq!(
        ctx_partial_sie
            .get_response()
            .try_get_header_front(HEADER_CACHE_CONTROL)
            .as_deref(),
        Some("public, max-age=10, stale-if-error=60, stale-while-revalidate=90")
    );

    let mut ctx_both_present: Context = make_ctx(Method::Get, "/api/already", 200);
    ctx_both_present.get_mut_response().set_header(
        HEADER_CACHE_CONTROL,
        "public, stale-while-revalidate=10, stale-if-error=20",
    );
    assert_eq!(
        engine.handle_response(&mut ctx_both_present),
        SwrOutcome::SkippedExisting
    );

    let mut ctx_long_merge: Context = make_ctx(Method::Get, "/api/longcc", 200);
    let long_cc: String = format!("public, max-age=60, x-pad={}", "z".repeat(MERGE_STACK_CAP));
    ctx_long_merge
        .get_mut_response()
        .set_header(HEADER_CACHE_CONTROL, long_cc.as_str());
    assert_eq!(
        engine.handle_response(&mut ctx_long_merge),
        SwrOutcome::Merged
    );
    assert!(
        ctx_long_merge
            .get_response()
            .try_get_header_front(HEADER_CACHE_CONTROL)
            .unwrap()
            .ends_with("stale-while-revalidate=90, stale-if-error=600")
    );

    let mut ctx_exact_ow: Context = make_ctx(Method::Get, "/api/feed", 200);
    ctx_exact_ow
        .get_mut_response()
        .set_header(HEADER_CACHE_CONTROL, "public, max-age=5");
    assert_eq!(
        engine.handle_response(&mut ctx_exact_ow),
        SwrOutcome::Overwritten
    );
    assert_eq!(
        ctx_exact_ow
            .get_response()
            .try_get_header_front(HEADER_CACHE_CONTROL)
            .as_deref(),
        Some("public, max-age=10, stale-while-revalidate=20")
    );

    let mut ctx_ext_skip: Context = make_ctx(Method::Get, "/static/bundle.JS", 200);
    ctx_ext_skip
        .get_mut_response()
        .set_header(HEADER_CACHE_CONTROL, "public, max-age=1");
    assert_eq!(
        engine.handle_response(&mut ctx_ext_skip),
        SwrOutcome::SkippedExisting
    );
    assert_eq!(
        ctx_ext_skip
            .get_response()
            .try_get_header_front(HEADER_X_SWR_RULE)
            .as_deref(),
        Some("asset-js")
    );

    let mut ctx_ext_miss: Context = make_ctx(Method::Get, "/static/bundle.css", 200);
    assert_eq!(
        engine.handle_response(&mut ctx_ext_miss),
        SwrOutcome::StampedFull
    );
    let mut ctx_ext_same_b0: Context = make_ctx(Method::Get, "/static/bundle.jpg", 200);
    assert_eq!(
        engine.handle_response(&mut ctx_ext_same_b0),
        SwrOutcome::StampedFull
    );
    let mut ctx_ext_too_long: Context = make_ctx(Method::Get, "/static/bundle.json", 200);
    assert_eq!(
        engine.handle_response(&mut ctx_ext_too_long),
        SwrOutcome::StampedFull
    );

    let mut ctx_excl_exact: Context = make_ctx(Method::Get, "/healthz", 200);
    assert_eq!(
        engine.handle_response(&mut ctx_excl_exact),
        SwrOutcome::Bypassed
    );

    let mut ctx_excl_pref: Context = make_ctx(Method::Get, "/internal/status", 200);
    assert_eq!(
        engine.handle_response(&mut ctx_excl_pref),
        SwrOutcome::Bypassed
    );

    let mut ctx_bypass_rule: Context = make_ctx(Method::Get, "/api/auth/token", 200);
    assert_eq!(
        engine.handle_response(&mut ctx_bypass_rule),
        SwrOutcome::Bypassed
    );

    let mut ctx_bypass_exact: Context = make_ctx(Method::Get, "/login", 200);
    assert_eq!(
        engine.handle_response(&mut ctx_bypass_exact),
        SwrOutcome::Bypassed
    );

    let mut ctx_method: Context = make_ctx(Method::Post, "/api/items", 200);
    assert_eq!(
        engine.handle_response(&mut ctx_method),
        SwrOutcome::SkippedMethod
    );

    let mut ctx_status: Context = make_ctx(Method::Get, "/api/items", 500);
    assert_eq!(
        engine.handle_response(&mut ctx_status),
        SwrOutcome::SkippedStatus
    );

    let mut ctx_auth: Context = make_ctx(Method::Get, "/api/items", 200);
    ctx_auth.get_mut_request().get_mut_headers().insert(
        "Authorization".to_owned(),
        VecDeque::from(["Bearer tok".to_owned()]),
    );
    engine.handle_request(&mut ctx_auth);
    assert_eq!(
        engine.handle_response(&mut ctx_auth),
        SwrOutcome::SkippedSensitive
    );
    assert!(
        StaleWhileRevalidatePlugin::summary(&ctx_auth)
            .unwrap()
            .get_had_authorization()
    );

    let mut ctx_sc: Context = make_ctx(Method::Get, "/api/items", 200);
    ctx_sc
        .get_mut_response()
        .set_header("Set-Cookie", "sid=abc; Path=/");
    assert_eq!(
        engine.handle_response(&mut ctx_sc),
        SwrOutcome::SkippedSensitive
    );
    assert!(
        StaleWhileRevalidatePlugin::summary(&ctx_sc)
            .unwrap()
            .get_had_set_cookie()
    );

    let mut ctx_ns: Context = make_ctx(Method::Get, "/api/items", 200);
    ctx_ns
        .get_mut_response()
        .set_header(HEADER_CACHE_CONTROL, "no-store");
    assert_eq!(
        engine.handle_response(&mut ctx_ns),
        SwrOutcome::SkippedSensitive
    );

    let mut ctx_nc: Context = make_ctx(Method::Get, "/api/items", 200);
    ctx_nc
        .get_mut_response()
        .set_header(HEADER_CACHE_CONTROL, "no-cache");
    assert_eq!(
        engine.handle_response(&mut ctx_nc),
        SwrOutcome::SkippedSensitive
    );

    let mut ctx_priv: Context = make_ctx(Method::Get, "/api/items", 200);
    ctx_priv
        .get_mut_response()
        .set_header(HEADER_CACHE_CONTROL, "private, max-age=10");
    assert_eq!(
        engine.handle_response(&mut ctx_priv),
        SwrOutcome::SkippedSensitive
    );

    let snap: SwrMetricsSnapshot = engine.metrics();
    assert!(snap.get_total_requests() >= 20);
    assert!(snap.get_stamped_full() >= 1);
    assert!(snap.get_merged() >= 4);
    assert_eq!(snap.get_overwritten(), 1);
    assert_eq!(snap.get_skipped_method(), 1);
    assert_eq!(snap.get_skipped_status(), 1);
    assert!(snap.get_skipped_sensitive() >= 5);
    assert!(snap.get_skipped_existing() >= 2);
    assert!(snap.get_bypassed() >= 4);

    let audit_engine: StaleWhileRevalidateEngine =
        StaleWhileRevalidateEngine::from_preset(SwrPreset::AuditOnly).unwrap();
    let mut ctx_audit_empty: Context = make_ctx(Method::Get, "/audit", 200);
    assert_eq!(
        audit_engine.handle_response(&mut ctx_audit_empty),
        SwrOutcome::Monitored
    );
    assert!(
        ctx_audit_empty
            .get_response()
            .try_get_header_front(HEADER_CACHE_CONTROL)
            .is_none()
    );
    let mut ctx_audit_merge: Context = make_ctx(Method::Get, "/audit", 200);
    ctx_audit_merge
        .get_mut_response()
        .set_header(HEADER_CACHE_CONTROL, "public, max-age=10");
    assert_eq!(
        audit_engine.handle_response(&mut ctx_audit_merge),
        SwrOutcome::Monitored
    );

    let audit_ow: StaleWhileRevalidateEngine = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default()
            .with_header_policy(SwrHeaderPolicy::Overwrite)
            .with_audit_only(true),
    )
    .unwrap();
    let mut ctx_audit_ow: Context = make_ctx(Method::Get, "/audit-ow", 200);
    ctx_audit_ow
        .get_mut_response()
        .set_header(HEADER_CACHE_CONTROL, "public, max-age=10");
    assert_eq!(
        audit_ow.handle_response(&mut ctx_audit_ow),
        SwrOutcome::Monitored
    );
    assert_eq!(audit_ow.metrics().get_monitored(), 1);

    let disabled_engine: StaleWhileRevalidateEngine =
        StaleWhileRevalidateEngine::from_preset(SwrPreset::Disabled).unwrap();
    let mut ctx_dis: Context = make_ctx(Method::Get, "/off", 200);
    disabled_engine.handle_request(&mut ctx_dis);
    assert_eq!(
        disabled_engine.handle_response(&mut ctx_dis),
        SwrOutcome::Bypassed
    );
    assert_eq!(disabled_engine.metrics().get_bypassed(), 1);
}

#[test]
fn test_large_maps_hash_tables_and_slot_edge_branches() {
    let spec: SwrDirectiveSpec = SwrDirectiveSpec::default();
    let mut exact_rules: Vec<SwrPathRule> = Vec::new();
    for i in 0..10usize {
        exact_rules.push(SwrPathRule::exact(
            format!("ex-{i}"),
            format!("/ex{i}"),
            spec,
        ));
    }
    let mut ext_rules: Vec<SwrExtensionRule> = Vec::new();
    for i in 0..10usize {
        ext_rules.push(SwrExtensionRule::new(
            format!("ext-{i}"),
            format!("x{i}"),
            spec,
        ));
    }
    let long_ext_name: String = "e".repeat(35);
    ext_rules.push(SwrExtensionRule::new(
        "ext-long",
        long_ext_name.as_str(),
        spec,
    ));

    let engine: StaleWhileRevalidateEngine = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default()
            .with_path_rules(exact_rules)
            .with_extension_rules(ext_rules)
            .with_emit_diagnostic_headers(true)
            .with_skip_on_set_cookie(false)
            .with_skip_on_authorization(false)
            .with_respect_no_store(false)
            .with_respect_no_cache(false)
            .with_respect_private(false),
    )
    .unwrap();

    let mut ctx_ex_hit: Context = make_ctx(Method::Get, "/ex5", 200);
    assert_eq!(
        engine.handle_response(&mut ctx_ex_hit),
        SwrOutcome::StampedFull
    );
    assert_eq!(
        ctx_ex_hit
            .get_response()
            .try_get_header_front(HEADER_X_SWR_RULE)
            .as_deref(),
        Some("ex-5")
    );
    let mut ctx_ex_miss: Context = make_ctx(Method::Get, "/ex99", 200);
    assert_eq!(
        engine.handle_response(&mut ctx_ex_miss),
        SwrOutcome::StampedFull
    );

    let mut ctx_ext_exact: Context = make_ctx(Method::Get, "/file.x3", 200);
    assert_eq!(
        engine.handle_response(&mut ctx_ext_exact),
        SwrOutcome::StampedFull
    );
    let mut ctx_ext_upper: Context = make_ctx(Method::Get, "/file.X4", 200);
    assert_eq!(
        engine.handle_response(&mut ctx_ext_upper),
        SwrOutcome::StampedFull
    );
    let mut ctx_ext_upper_miss: Context = make_ctx(Method::Get, "/file.XZ", 200);
    assert_eq!(
        engine.handle_response(&mut ctx_ext_upper_miss),
        SwrOutcome::StampedFull
    );
    let long_upper_path: String = format!("/file.{}", "E".repeat(35));
    let mut ctx_ext_long_hit: Context = make_ctx(Method::Get, &long_upper_path, 200);
    assert_eq!(
        engine.handle_response(&mut ctx_ext_long_hit),
        SwrOutcome::StampedFull
    );
    let long_miss_path: String = format!("/file.{}", "E".repeat(34));
    let mut ctx_ext_long_miss: Context = make_ctx(Method::Get, &long_miss_path, 200);
    assert_eq!(
        engine.handle_response(&mut ctx_ext_long_miss),
        SwrOutcome::StampedFull
    );

    let mut ctx_large: Context = make_ctx(Method::Get, "/big", 200);
    for i in 0..24usize {
        ctx_large
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-req-{i}"), VecDeque::from(["v".to_owned()]));
        ctx_large
            .get_mut_response()
            .set_header(format!("x-resp-{i}"), "v");
        ctx_large.set_attribute(format!("a-{i}"), i);
    }
    assert!(!has_authorization_header(
        ctx_large.get_request().get_headers()
    ));
    ctx_large.get_mut_request().get_mut_headers().insert(
        "Authorization".to_owned(),
        VecDeque::from(["Bearer x".to_owned()]),
    );
    assert!(has_authorization_header(
        ctx_large.get_request().get_headers()
    ));
    ctx_large
        .get_mut_request()
        .get_mut_headers()
        .remove("Authorization");
    ctx_large.get_mut_request().get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from(["Bearer y".to_owned()]),
    );
    assert!(has_authorization_header(
        ctx_large.get_request().get_headers()
    ));

    ctx_large
        .get_mut_response()
        .set_header("Cache-Control", "public, max-age=5");
    ctx_large.get_mut_response().set_header("Set-Cookie", "a=1");
    let (cc_ci, sc_ci): ResponseHeaderInspection<'_> =
        inspect_response_headers(ctx_large.get_response().get_headers());
    assert_eq!(cc_ci, Some("public, max-age=5"));
    assert!(sc_ci);
    stamp_response_header_in_place(
        ctx_large.get_mut_response(),
        HEADER_CACHE_CONTROL,
        "public, max-age=9",
    );
    stamp_response_header_in_place(
        ctx_large.get_mut_response(),
        HEADER_CACHE_CONTROL,
        "public, max-age=11",
    );
    stamp_response_header_in_place(
        ctx_large.get_mut_response(),
        HEADER_CACHE_CONTROL,
        "public, max-age=11",
    );

    let mut ctx_small_ci: Context = make_ctx(Method::Get, "/ci", 200);
    ctx_small_ci
        .get_mut_response()
        .set_header("Cache-Control", "public, max-age=1");
    stamp_response_header_in_place(
        ctx_small_ci.get_mut_response(),
        HEADER_CACHE_CONTROL,
        "public, max-age=2",
    );
    ctx_small_ci
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_CACHE_CONTROL.to_owned(), VecDeque::new());
    stamp_response_header_in_place(
        ctx_small_ci.get_mut_response(),
        HEADER_CACHE_CONTROL,
        "public, max-age=3",
    );
    stamp_response_header_in_place(
        ctx_small_ci.get_mut_response(),
        HEADER_CACHE_CONTROL,
        "public, max-age=3",
    );
    stamp_response_header_in_place(ctx_small_ci.get_mut_response(), "x-new-hdr", "v1");

    assert!(StaleWhileRevalidatePlugin::summary(&ctx_large).is_none());
    assert!(take_request_state(&mut ctx_large).is_none());
    put_request_state(
        &mut ctx_large,
        SwrRequestState {
            populated: true,
            has_authorization: false,
            method_allowed: true,
        },
    );
    let shared_req_slot: ArcAnySendSync = Arc::clone(
        ctx_large
            .get_attributes()
            .get(ATTR_REQUEST_STATE_MAP_KEY)
            .unwrap(),
    );
    assert!(take_request_state(&mut ctx_large).is_none());
    put_request_state(
        &mut ctx_large,
        SwrRequestState {
            populated: true,
            has_authorization: true,
            method_allowed: true,
        },
    );
    drop(shared_req_slot);
    assert!(take_request_state(&mut ctx_large).is_some());
    assert!(take_request_state(&mut ctx_large).is_none());

    put_summary_slot(
        &mut ctx_large,
        SwrOutcome::StampedFull,
        "r1",
        true,
        false,
        false,
    );
    assert_eq!(
        StaleWhileRevalidatePlugin::summary(&ctx_large)
            .unwrap()
            .get_rule_name(),
        "r1"
    );
    put_summary_slot(&mut ctx_large, SwrOutcome::Merged, "r1", true, false, false);
    let shared_sum_slot: ArcAnySendSync = Arc::clone(
        ctx_large
            .get_attributes()
            .get(ATTR_SUMMARY_MAP_KEY)
            .unwrap(),
    );
    put_summary_slot(
        &mut ctx_large,
        SwrOutcome::Bypassed,
        "r2",
        false,
        false,
        false,
    );
    drop(shared_sum_slot);
    assert_eq!(
        StaleWhileRevalidatePlugin::summary(&ctx_large)
            .unwrap()
            .get_rule_name(),
        "r2"
    );

    let mut ctx_empty: Context = Context::default();
    assert!(StaleWhileRevalidatePlugin::summary(&ctx_empty).is_none());
    assert!(take_request_state(&mut ctx_empty).is_none());
    ctx_empty.set_attribute("other", 1u8);
    assert!(StaleWhileRevalidatePlugin::summary(&ctx_empty).is_none());
    assert!(take_request_state(&mut ctx_empty).is_none());
    assert!(!has_authorization_header(
        ctx_empty.get_request().get_headers()
    ));
    ctx_empty
        .get_mut_request()
        .get_mut_headers()
        .insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    assert!(!has_authorization_header(
        ctx_empty.get_request().get_headers()
    ));

    assert_eq!(find_byte_simd(b"0123456789abcdef", b','), None);
    assert!(is_valid_tchar_token(b"0123456789abcdef"));
    assert!(!is_valid_tchar_token(b"0123456789abcdef01 3"));
    assert!(normalize_path_pattern("").is_err());
    assert!(normalize_extension("a b").is_err());
    assert_eq!(extract_extension(""), None);
    assert_eq!(extract_extension("/dir/.hidden"), None);
    assert_eq!(extract_extension(".hidden"), None);

    let flags_nonmatch: CacheControlFlags =
        inspect_cache_control_simd("x-eight8, x-fourteen-ch1, x-twenty-two-chars-022");
    assert!(!flags_nonmatch.has_no_store);
    assert!(!flags_nonmatch.has_no_cache);
    assert!(!flags_nonmatch.has_private);
    assert!(!flags_nonmatch.has_swr);
    assert!(!flags_nonmatch.has_sie);

    let mut req_13_small: Request = Request::default();
    let _: Option<VecDeque<String>> = req_13_small
        .get_mut_headers()
        .insert("x-thirteen-13".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(!has_authorization_header(req_13_small.get_headers()));
    let mut req_13_large: Request = Request::default();
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = req_13_large
            .get_mut_headers()
            .insert(format!("x-la-{i}"), VecDeque::from(["1".to_owned()]));
    }
    let _: Option<VecDeque<String>> = req_13_large
        .get_mut_headers()
        .insert("x-thirteen-13".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(!has_authorization_header(req_13_large.get_headers()));

    let mut resp_small_edge: Response = Response::default();
    resp_small_edge
        .set_header("x-thirteen-13", "1")
        .set_header("x-ten-byte", "1");
    let _: Option<VecDeque<String>> = resp_small_edge
        .get_mut_headers()
        .insert(SET_COOKIE.to_owned(), VecDeque::new());
    assert_eq!(
        inspect_response_headers(resp_small_edge.get_headers()),
        (None, false)
    );

    let mut resp_large_both: Response = Response::default();
    for i in 0..20usize {
        resp_large_both.set_header(format!("x-rb-{i}"), "1");
    }
    resp_large_both
        .set_header(HEADER_CACHE_CONTROL, "public, max-age=5")
        .set_header(SET_COOKIE, "sid=1");
    assert_eq!(
        inspect_response_headers(resp_large_both.get_headers()),
        (Some("public, max-age=5"), true)
    );

    let mut resp_large_cc_only: Response = Response::default();
    for i in 0..20usize {
        resp_large_cc_only.set_header(format!("x-rc-{i}"), "1");
    }
    resp_large_cc_only.set_header(HEADER_CACHE_CONTROL, "public, max-age=5");
    assert_eq!(
        inspect_response_headers(resp_large_cc_only.get_headers()),
        (Some("public, max-age=5"), false)
    );

    let mut resp_large_mixed: Response = Response::default();
    for i in 0..20usize {
        resp_large_mixed.set_header(format!("x-rm-{i}"), "1");
    }
    resp_large_mixed
        .set_header("x-thirteen-13", "1")
        .set_header("x-ten-byte", "1");
    let _: Option<VecDeque<String>> = resp_large_mixed
        .get_mut_headers()
        .insert("Set-Cookie".to_owned(), VecDeque::new());
    assert_eq!(
        inspect_response_headers(resp_large_mixed.get_headers()),
        (None, false)
    );

    let mut resp_small_ci_keep: Response = Response::default();
    resp_small_ci_keep
        .set_header("Cache-Control", "public")
        .set_header("x-thirteen-13", "keep")
        .set_header("x-short", "1");
    stamp_response_header_in_place(
        &mut resp_small_ci_keep,
        HEADER_CACHE_CONTROL,
        "public, max-age=9",
    );
    assert_eq!(
        resp_small_ci_keep
            .try_get_header_front("x-thirteen-13")
            .as_deref(),
        Some("keep")
    );
    let mut resp_large_empty_cc: Response = Response::default();
    for i in 0..20usize {
        resp_large_empty_cc.set_header(format!("x-le-{i}"), "1");
    }
    resp_large_empty_cc.set_header("x-thirteen-13", "keep");
    let _: Option<VecDeque<String>> = resp_large_empty_cc
        .get_mut_headers()
        .insert(HEADER_CACHE_CONTROL.to_owned(), VecDeque::new());
    stamp_response_header_in_place(
        &mut resp_large_empty_cc,
        HEADER_CACHE_CONTROL,
        "public, max-age=8",
    );
    assert_eq!(
        resp_large_empty_cc
            .try_get_header_front(HEADER_CACHE_CONTROL)
            .as_deref(),
        Some("public, max-age=8")
    );

    let mut ctx_wrong_types: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_wrong_types
        .get_mut_attributes()
        .insert(ATTR_REQUEST_STATE_MAP_KEY.to_owned(), Arc::new(1u8));
    assert!(take_request_state(&mut ctx_wrong_types).is_none());
    put_request_state(
        &mut ctx_wrong_types,
        SwrRequestState {
            populated: true,
            has_authorization: false,
            method_allowed: true,
        },
    );
    assert!(take_request_state(&mut ctx_wrong_types).is_some());
    let _: Option<ArcAnySendSync> = ctx_wrong_types
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(1u8));
    put_summary_slot(
        &mut ctx_wrong_types,
        SwrOutcome::StampedFull,
        "w",
        true,
        false,
        false,
    );
    assert_eq!(
        StaleWhileRevalidatePlugin::summary(&ctx_wrong_types)
            .unwrap()
            .get_rule_name(),
        "w"
    );

    let eng_root_excl: StaleWhileRevalidateEngine = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_excluded_prefixes(["/"]),
    )
    .unwrap();
    let mut ctx_re: Context = make_ctx(Method::Get, "/anything", 200);
    let _: SwrOutcome = eng_root_excl.handle_response(&mut ctx_re);
    assert_eq!(
        StaleWhileRevalidatePlugin::summary(&ctx_re)
            .unwrap()
            .get_outcome(),
        SwrOutcome::Bypassed
    );

    let eng_exact_excl: StaleWhileRevalidateEngine = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default()
            .with_excluded_paths(["/admin"])
            .with_path_rule(SwrPathRule::prefix(
                "p-api",
                "/api",
                SwrDirectiveSpec::default(),
            ))
            .with_path_rule(SwrPathRule::prefix(
                "p-app",
                "/app",
                SwrDirectiveSpec::default(),
            ))
            .with_extension_rule(SwrExtensionRule::new(
                "css-rule",
                "css",
                SwrDirectiveSpec::default(),
            ))
            .with_extension_rule(SwrExtensionRule::new(
                "js-rule",
                "js",
                SwrDirectiveSpec::default(),
            )),
    )
    .unwrap();
    for path in [
        "/ad-other",
        "/a.z",
        "/a.toolongext",
        "/a.zzz",
        "/a.cm",
        "/a.cxx",
    ] {
        let mut c: Context = make_ctx(Method::Get, path, 200);
        let _: SwrOutcome = eng_exact_excl.handle_response(&mut c);
        assert_eq!(
            StaleWhileRevalidatePlugin::summary(&c)
                .unwrap()
                .get_outcome(),
            SwrOutcome::StampedFull
        );
    }

    let mut many_ext_cfg: StaleWhileRevalidateConfig = StaleWhileRevalidateConfig::default();
    for i in 0..10usize {
        many_ext_cfg = many_ext_cfg.with_extension_rule(SwrExtensionRule::new(
            format!("ext-{i}"),
            format!("e{i}x"),
            SwrDirectiveSpec::default(),
        ));
    }
    many_ext_cfg = many_ext_cfg.with_extension_rule(SwrExtensionRule::new(
        "ext-long",
        "longextensionnameexceedingthirtytwochars",
        SwrDirectiveSpec::default(),
    ));
    let eng_many_ext: StaleWhileRevalidateEngine =
        StaleWhileRevalidateEngine::compile(many_ext_cfg).unwrap();
    let mut ctx_long_ext_miss: Context = make_ctx(
        Method::Get,
        "/file.LONGEXTENSIONNAMEEXCEEDINGTHIRTYTWOMISS",
        200,
    );
    let _: SwrOutcome = eng_many_ext.handle_response(&mut ctx_long_ext_miss);
    assert_eq!(
        StaleWhileRevalidatePlugin::summary(&ctx_long_ext_miss)
            .unwrap()
            .get_rule_name(),
        DEFAULT_RULE_NAME
    );

    let eng_permissive: StaleWhileRevalidateEngine = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default()
            .with_skip_on_authorization(false)
            .with_respect_no_store(false)
            .with_respect_no_cache(false)
            .with_respect_private(false),
    )
    .unwrap();
    let mut ctx_perm: Context = make_ctx(Method::Get, "/perm", 200);
    let _: Option<VecDeque<String>> = ctx_perm.get_mut_request().get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from(["Bearer tok".to_owned()]),
    );
    ctx_perm
        .get_mut_response()
        .set_header(HEADER_CACHE_CONTROL, "no-store, no-cache, private");
    eng_permissive.handle_request(&mut ctx_perm);
    let _: SwrOutcome = eng_permissive.handle_response(&mut ctx_perm);
    assert_eq!(
        StaleWhileRevalidatePlugin::summary(&ctx_perm)
            .unwrap()
            .get_outcome(),
        SwrOutcome::Merged
    );

    let eng_priv_merge: StaleWhileRevalidateEngine = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_default_directives(
            SwrDirectiveSpec::empty()
                .with_visibility(SwrCacheVisibility::Private)
                .with_stale_while_revalidate_secs(Some(30)),
        ),
    )
    .unwrap();
    let mut ctx_pm: Context = make_ctx(Method::Get, "/pm", 200);
    ctx_pm
        .get_mut_response()
        .set_header(HEADER_CACHE_CONTROL, "private, max-age=10");
    let _: SwrOutcome = eng_priv_merge.handle_response(&mut ctx_pm);
    assert_eq!(
        ctx_pm
            .get_response()
            .try_get_header_front(HEADER_CACHE_CONTROL)
            .as_deref(),
        Some("private, max-age=10, stale-while-revalidate=30")
    );

    let eng_sie_only: StaleWhileRevalidateEngine = StaleWhileRevalidateEngine::compile(
        StaleWhileRevalidateConfig::default().with_default_directives(
            SwrDirectiveSpec::empty()
                .with_visibility(SwrCacheVisibility::None)
                .with_stale_if_error_secs(Some(60)),
        ),
    )
    .unwrap();
    let mut ctx_sie: Context = make_ctx(Method::Get, "/sie", 200);
    ctx_sie
        .get_mut_response()
        .set_header(HEADER_CACHE_CONTROL, "public, max-age=10");
    let _: SwrOutcome = eng_sie_only.handle_response(&mut ctx_sie);
    assert_eq!(
        ctx_sie
            .get_response()
            .try_get_header_front(HEADER_CACHE_CONTROL)
            .as_deref(),
        Some("public, max-age=10, stale-if-error=60")
    );
}

#[test]
fn test_hooks_singleton_and_end_to_end_tcp_wire() {
    let rt: Runtime = Runtime::new().unwrap();
    rt.block_on(async {
        let (mut stream, _client): (Stream, TcpStream) = make_stream_pair().await;
        let mut uninit_ctx: Context = make_ctx(Method::Get, "/uninit", 200);
        assert!(StaleWhileRevalidatePlugin::get().is_none());
        assert!(StaleWhileRevalidatePlugin::metrics().is_none());
        assert_eq!(
            StaleWhileRevalidateRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            StaleWhileRevalidateResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            StaleWhileRevalidateRequestHook::new(&mut stream, &mut uninit_ctx)
                .await
                .handle(&mut stream, &mut uninit_ctx)
                .await,
            Status::Continue
        );
        assert_eq!(
            StaleWhileRevalidateResponseHook::new(&mut stream, &mut uninit_ctx)
                .await
                .handle(&mut stream, &mut uninit_ctx)
                .await,
            Status::Continue
        );

        let engine: &'static StaleWhileRevalidateEngine =
            StaleWhileRevalidatePlugin::init_preset(SwrPreset::ApiEdgeCache).unwrap();
        assert!(engine.is_enabled());
        assert_eq!(
            StaleWhileRevalidatePlugin::init_preset(SwrPreset::Disabled).err(),
            Some(SwrError::AlreadyInitialized)
        );
        assert!(StaleWhileRevalidatePlugin::get().is_some());
        assert!(StaleWhileRevalidatePlugin::metrics().is_some());

        let mut ctx_hook: Context = make_ctx(Method::Get, "/hook-direct", 200);
        assert_eq!(
            StaleWhileRevalidateRequestHook::new(&mut stream, &mut ctx_hook)
                .await
                .handle(&mut stream, &mut ctx_hook)
                .await,
            Status::Continue
        );
        assert_eq!(
            StaleWhileRevalidateResponseHook::new(&mut stream, &mut ctx_hook)
                .await
                .handle(&mut stream, &mut ctx_hook)
                .await,
            Status::Continue
        );
        assert!(
            ctx_hook
                .get_response()
                .try_get_header_front(HEADER_CACHE_CONTROL)
                .unwrap()
                .contains("stale-while-revalidate=120")
        );

        let probe: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port: u16 = probe.local_addr().unwrap().port();
        drop(probe);
        let mut server_cfg: ServerConfig = ServerConfig::default();
        server_cfg
            .set_address(format!("127.0.0.1:{port}"))
            .set_protocol(ServerProtocol::Http1);
        let mut server: Server = Server::from(server_cfg);
        server
            .request_middleware::<StaleWhileRevalidateRequestHook>()
            .route::<SwrTestRoute>("/fresh")
            .route::<SwrTestRoute>("/existing")
            .response_middleware::<StaleWhileRevalidateResponseHook>()
            .response_middleware::<SwrSendHook>();
        let control: ServerControlHook = server.run().await.unwrap();
        sleep(Duration::from_millis(30)).await;

        let mut conn1: TcpStream = TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .unwrap();
        conn1
            .write_all(b"GET /fresh HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw1: Vec<u8> = Vec::new();
        let _: usize = timeout(Duration::from_secs(3), conn1.read_to_end(&mut raw1))
            .await
            .unwrap()
            .unwrap();
        let text1: String = String::from_utf8_lossy(&raw1).into_owned();
        assert!(text1.contains("200 OK"), "wire1: {text1}");
        assert!(
            text1
                .to_ascii_lowercase()
                .contains("stale-while-revalidate=120"),
            "wire1: {text1}"
        );

        let mut conn2: TcpStream = TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .unwrap();
        conn2
            .write_all(b"GET /existing HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw2: Vec<u8> = Vec::new();
        let _: usize = timeout(Duration::from_secs(3), conn2.read_to_end(&mut raw2))
            .await
            .unwrap()
            .unwrap();
        let text2: String = String::from_utf8_lossy(&raw2).into_owned();
        assert!(text2.contains("200 OK"), "wire2: {text2}");
        assert!(
            text2
                .to_ascii_lowercase()
                .contains("public, max-age=30, stale-while-revalidate=120, stale-if-error=86400"),
            "wire2: {text2}"
        );

        control.shutdown().await;
        control.wait().await;
    });

    assert_eq!(length_mask_bit(100), 1u64);
    let mut r_swr: Response = Response::default();
    r_swr.set_header("x-13-char-xxx", "1");
    let _: Option<VecDeque<String>> = r_swr.get_mut_headers().insert(
        HEADER_CACHE_CONTROL.to_owned(),
        VecDeque::from(["old".to_owned(), "  public, max-age=10  ".to_owned()]),
    );
    append_cache_control_in_place(&mut r_swr, "stale-if-error=60");
    let mut r_swr_ci: Response = Response::default();
    let _ = r_swr_ci.set_header("x-other", "1");
    let _ = r_swr_ci.set_header("Cache-Control", "public, max-age=10");
    append_cache_control_in_place(&mut r_swr_ci, "stale-if-error=60");
    let mut r_swr_miss: Response = Response::default();
    let _ = r_swr_miss.set_header("x-13-char-xxx", "1");
    append_cache_control_in_place(&mut r_swr_miss, "stale-if-error=60");

    let mut r_big_swr: Response = Response::default();
    for i in 0..24 {
        let _ = r_big_swr.set_header(format!("x-pad-{i}"), "1");
    }
    let _ = r_big_swr.set_header(HEADER_CACHE_CONTROL, "public, max-age=5");
    append_cc_and_diagnostics_in_place(
        &mut r_big_swr,
        "stale-if-error=30",
        true,
        "merged",
        "default",
    );
    stamp_diagnostic_headers_in_place(&mut r_big_swr, "merged", "");

    let mut r_big_ci: Response = Response::default();
    for i in 0..24 {
        let _ = r_big_ci.set_header(format!("x-pad-{i}"), "1");
    }
    let _ = r_big_ci.set_header("x-13-char-xxx", "1");
    let _ = r_big_ci.set_header("Cache-Control", "public, max-age=5");
    append_cache_control_in_place(&mut r_big_ci, "stale-if-error=30");
    let mut r_big_none: Response = Response::default();
    for i in 0..24 {
        let _ = r_big_none.set_header(format!("x-pad-{i}"), "1");
    }
    append_cache_control_in_place(&mut r_big_none, "stale-if-error=30");

    let mut r_fused: Response = Response::default();
    let _ = r_fused.set_header("x-13-char-xxx", "1");
    let _ = r_fused.set_header("Cache-Control", "public, max-age=10");
    let _ = r_fused.set_header(HEADER_X_SWR_ACTION, "old");
    let _ = r_fused.set_header(HEADER_X_SWR_RULE, "old");
    append_cc_and_diagnostics_in_place(&mut r_fused, "stale-if-error=60", true, "merged", "r1");
    let mut r_fused2: Response = Response::default();
    let _ = r_fused2.set_header(HEADER_CACHE_CONTROL, "public, max-age=10");
    let _ = r_fused2.set_header(HEADER_X_SWR_ACTION, "merged");
    let _ = r_fused2.set_header(HEADER_X_SWR_RULE, "r1");
    append_cc_and_diagnostics_in_place(&mut r_fused2, "stale-if-error=60", true, "merged", "r1");
    let mut r_fused_empty: Response = Response::default();
    let _: Option<VecDeque<String>> = r_fused_empty
        .get_mut_headers()
        .insert(HEADER_X_SWR_ACTION.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = r_fused_empty
        .get_mut_headers()
        .insert(HEADER_X_SWR_RULE.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = r_fused_empty
        .get_mut_headers()
        .insert(HEADER_CACHE_CONTROL.to_owned(), VecDeque::new());
    append_cc_and_diagnostics_in_place(
        &mut r_fused_empty,
        "stale-if-error=60",
        true,
        "merged",
        "r1",
    );
    stamp_diagnostic_headers_in_place(&mut r_fused_empty, "merged", "r1");
    stamp_diagnostic_headers_in_place(&mut r_fused_empty, "other", "r2");

    let mut cfg_swr_ex: StaleWhileRevalidateConfig =
        StaleWhileRevalidateConfig::default().with_excluded_paths(["/admin"]);
    for i in 0..10 {
        cfg_swr_ex = cfg_swr_ex.with_path_rule(SwrPathRule::exact(
            format!("r{i}"),
            format!("/p{i:02}"),
            SwrDirectiveSpec::default(),
        ));
    }
    let eng_swr_ex: StaleWhileRevalidateEngine =
        StaleWhileRevalidateEngine::compile(cfg_swr_ex).unwrap();
    assert!(!eng_swr_ex.inner.is_excluded("/admix"));
    assert_eq!(eng_swr_ex.inner.resolve_policy_index("/p0Z"), 0);
    assert_eq!(eng_swr_ex.inner.resolve_policy_index("/z00"), 0);
    assert!(eng_swr_ex.inner.resolve_policy_index("/p03") > 0);

    let mut r_ci_empty: Response = Response::default();
    let _: Option<VecDeque<String>> = r_ci_empty
        .get_mut_headers()
        .insert("Cache-Control".to_owned(), VecDeque::new());
    append_cache_control_in_place(&mut r_ci_empty, "stale-if-error=60");
    append_cc_and_diagnostics_in_place(&mut r_ci_empty, "stale-if-error=60", true, "merged", "");
    for i in 0..24 {
        let _ = r_ci_empty.set_header(format!("x-pad-{i}"), "1");
    }
    let _ = r_ci_empty.set_header("x-13-char-xxx", "1");
    append_cache_control_in_place(&mut r_ci_empty, "stale-if-error=60");

    let mut r_fused_edge: Response = Response::default();
    let _ = r_fused_edge.set_header("x-swr-actioz", "1");
    let _ = r_fused_edge.set_header("x-swr-rulz", "1");
    let _ = r_fused_edge.set_header(HEADER_CACHE_CONTROL, "public, max-age=5");
    let _ = r_fused_edge.set_header(HEADER_X_SWR_ACTION, "old");
    append_cc_and_diagnostics_in_place(
        &mut r_fused_edge,
        "stale-if-error=60",
        true,
        "merged",
        "r1",
    );
    let mut r_fused_norule: Response = Response::default();
    let _ = r_fused_norule.set_header(HEADER_CACHE_CONTROL, "public, max-age=5");
    let _ = r_fused_norule.set_header(HEADER_X_SWR_RULE, "r1");
    append_cc_and_diagnostics_in_place(
        &mut r_fused_norule,
        "stale-if-error=60",
        true,
        "merged",
        "",
    );

    let mut r_diag_edge: Response = Response::default();
    let _ = r_diag_edge.set_header(HEADER_X_SWR_ACTION, "old");
    stamp_diagnostic_headers_in_place(&mut r_diag_edge, "merged", "r1");
    let mut r_diag_norule: Response = Response::default();
    let _ = r_diag_norule.set_header(HEADER_X_SWR_ACTION, "old");
    stamp_diagnostic_headers_in_place(&mut r_diag_norule, "merged", "");
    let mut r_act_miss: Response = Response::default();
    let _ = r_act_miss.set_header("x-swr-actioz", "1");
    let _ = r_act_miss.set_header("x-other", "1");
    append_cc_and_diagnostics_in_place(&mut r_act_miss, "stale-if-error=60", true, "merged", "r1");
    let mut r_diag_extra: Response = Response::default();
    let _ = r_diag_extra.set_header("x-a", "1");
    let _ = r_diag_extra.set_header("x-b", "2");
    let _ = r_diag_extra.set_header("x-c", "3");
    let _ = r_diag_extra.set_header("x-d", "4");
    let _ = r_diag_extra.set_header("x-e", "5");
    let _ = r_diag_extra.set_header("x-f", "6");
    let _ = r_diag_extra.set_header(HEADER_X_SWR_ACTION, "old");
    stamp_diagnostic_headers_in_place(&mut r_diag_extra, "merged", "r1");
}
