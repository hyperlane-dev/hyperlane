use super::*;

fn make_ctx(method: Method, version: HttpVersion, path: &str) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method);
    req.set_version(version);
    req.set_path(path.to_owned());
    ctx
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

#[test]
fn date_formatting_and_rfc_vectors() {
    assert_eq!(DeprecationEngine::format_deprecation_date(0).unwrap(), "@0");
    assert_eq!(DeprecationEngine::format_deprecation_date(5).unwrap(), "@5");
    assert_eq!(
        DeprecationEngine::format_deprecation_date(42).unwrap(),
        "@42"
    );
    assert_eq!(
        DeprecationEngine::format_deprecation_date(1_688_169_599).unwrap(),
        "@1688169599"
    );
    assert_eq!(
        DeprecationEngine::format_deprecation_date(-86_400).unwrap(),
        "@-86400"
    );
    assert_eq!(
        DeprecationEngine::format_sunset_date(0).unwrap(),
        "Thu, 01 Jan 1970 00:00:00 GMT"
    );
    assert_eq!(
        DeprecationEngine::format_sunset_date(784_111_777).unwrap(),
        "Sun, 06 Nov 1994 08:49:37 GMT"
    );
    assert_eq!(
        DeprecationEngine::format_sunset_date(1_794_395_471).unwrap(),
        "Wed, 11 Nov 2026 11:11:11 GMT"
    );
    assert_eq!(
        DeprecationEngine::format_sunset_date(1_709_164_800).unwrap(),
        "Thu, 29 Feb 2024 00:00:00 GMT"
    );
    assert_eq!(
        DeprecationEngine::format_sunset_date(MIN_UNIX_TIMESTAMP).unwrap(),
        "Mon, 01 Jan 0001 00:00:00 GMT"
    );
    assert_eq!(
        DeprecationEngine::format_sunset_date(MAX_UNIX_TIMESTAMP).unwrap(),
        "Fri, 31 Dec 9999 23:59:59 GMT"
    );
    assert_eq!(
        DeprecationEngine::format_deprecation_date(MIN_UNIX_TIMESTAMP - 1),
        Err(DeprecationError::InvalidTimestamp(MIN_UNIX_TIMESTAMP - 1))
    );
    assert_eq!(
        DeprecationEngine::format_sunset_date(MAX_UNIX_TIMESTAMP + 1),
        Err(DeprecationError::InvalidTimestamp(MAX_UNIX_TIMESTAMP + 1))
    );
}

#[test]
fn simd_ctl_and_link_validation_edge_cases() {
    assert!(!contains_ctl_bytes(b"/v1/items"));
    assert!(contains_ctl_bytes(b"/v1/\ritems"));
    assert!(contains_ctl_bytes(b"/v1/\x7fitems"));
    assert!(!contains_ctl_bytes(b"0123456789abcdef"));
    assert!(contains_ctl_bytes(b"0123456789abcde\n"));
    assert!(!contains_ctl_bytes(
        b"0123456789abcdef0123456789abcdef01234567"
    ));
    assert!(contains_ctl_bytes(
        b"01234\x006789abcdef0123456789abcdef01234567"
    ));
    assert!(contains_ctl_bytes(
        b"0123456789abcdef0123456789abcdef01234\x7f67"
    ));

    assert!(!is_valid_link_uri(""));
    assert!(is_valid_link_uri("/v2/users"));
    assert!(!is_valid_link_uri("/v2/us ers"));
    assert!(!is_valid_link_uri("/v2/<bad>"));
    assert!(!is_valid_link_uri("/v2/bad\"q"));
    assert!(!is_valid_link_uri("/v2/bad\\s"));
    assert!(!is_valid_link_uri("/v2/bad\x7f"));
    assert!(is_valid_link_uri("https://a.co/123"));
    assert!(!is_valid_link_uri("https://a.co/12 "));
    assert!(is_valid_link_uri(
        "https://docs.example.com/api/v1/deprecation-guide"
    ));
    assert!(!is_valid_link_uri(
        "https://docs.ex\r\nample.com/api/v1/deprecation-guide"
    ));
    assert!(!is_valid_link_uri(
        "https://docs.example.com/api/v1/deprecation-gui>de"
    ));
    assert!(!is_valid_link_uri(
        "https://docs.example.com/api/v1/deprecation-gui<de"
    ));
    assert!(!is_valid_link_uri(
        "https://docs.example.com/api/v1/deprecation-gui\"de"
    ));
    assert!(!is_valid_link_uri(
        "https://docs.example.com/api/v1/deprecation-gui\\de"
    ));
    assert!(!is_valid_link_uri(
        "https://docs.example.com/api/v1/deprecation-gui\x7fde"
    ));
}

#[test]
fn config_validation_and_error_display() {
    let errors: Vec<DeprecationError> = vec![
        DeprecationError::InvalidPath("bad".to_owned()),
        DeprecationError::InvalidTimestamp(i64::MAX),
        DeprecationError::InvalidLink("bad uri".to_owned()),
        DeprecationError::InvalidHeaderValue("text/plain\r\n".to_owned()),
        DeprecationError::EmptyRule,
        DeprecationError::SunsetBeforeDeprecation,
        DeprecationError::EnforceWithoutSunset,
        DeprecationError::DuplicateRule("/v1".to_owned()),
        DeprecationError::AlreadyInitialized,
    ];
    for err in &errors {
        assert!(!err.to_string().is_empty());
    }

    assert!(matches!(
        DeprecationEngine::compile(DeprecationConfig::default().with_gone_content_type("")),
        Err(DeprecationError::InvalidHeaderValue(_))
    ));
    assert!(matches!(
        DeprecationEngine::compile(
            DeprecationConfig::default().with_gone_content_type("text/plain\r\nX: 1")
        ),
        Err(DeprecationError::InvalidHeaderValue(_))
    ));
    assert!(matches!(
        DeprecationEngine::compile(
            DeprecationConfig::default().with_clock_override(MAX_UNIX_TIMESTAMP + 5)
        ),
        Err(DeprecationError::InvalidTimestamp(_))
    ));
    assert!(matches!(
        DeprecationEngine::compile(
            DeprecationConfig::default()
                .with_rule(DeprecationRule::exact("no-slash").with_deprecated_at(100))
        ),
        Err(DeprecationError::InvalidPath(_))
    ));
    assert!(matches!(
        DeprecationEngine::compile(
            DeprecationConfig::default()
                .with_rule(DeprecationRule::exact("/bad\npath").with_deprecated_at(100))
        ),
        Err(DeprecationError::InvalidPath(_))
    ));
    assert!(matches!(
        DeprecationEngine::compile(
            DeprecationConfig::default().with_rule(
                DeprecationRule::exact("/v1").with_deprecated_at(MIN_UNIX_TIMESTAMP - 1)
            )
        ),
        Err(DeprecationError::InvalidTimestamp(_))
    ));
    assert!(matches!(
        DeprecationEngine::compile(
            DeprecationConfig::default()
                .with_rule(DeprecationRule::exact("/v1").with_sunset_at(MAX_UNIX_TIMESTAMP + 1))
        ),
        Err(DeprecationError::InvalidTimestamp(_))
    ));
    assert!(matches!(
        DeprecationEngine::compile(
            DeprecationConfig::default().with_rule(
                DeprecationRule::exact("/v1")
                    .with_deprecated_at(2_000)
                    .with_sunset_at(1_000)
            )
        ),
        Err(DeprecationError::SunsetBeforeDeprecation)
    ));
    assert!(matches!(
        DeprecationEngine::compile(
            DeprecationConfig::default().with_rule(
                DeprecationRule::exact("/v1")
                    .with_deprecated_at(2_000)
                    .with_enforce_sunset(true)
            )
        ),
        Err(DeprecationError::EnforceWithoutSunset)
    ));
    assert!(matches!(
        DeprecationEngine::compile(
            DeprecationConfig::default()
                .with_rule(DeprecationRule::exact("/v1").with_deprecation_link("bad uri"))
        ),
        Err(DeprecationError::InvalidLink(_))
    ));
    assert!(matches!(
        DeprecationEngine::compile(
            DeprecationConfig::default()
                .with_rule(DeprecationRule::exact("/v1").with_sunset_link("bad uri"))
        ),
        Err(DeprecationError::InvalidLink(_))
    ));
    assert!(matches!(
        DeprecationEngine::compile(
            DeprecationConfig::default()
                .with_rule(DeprecationRule::exact("/v1").with_replacement_path("bad uri"))
        ),
        Err(DeprecationError::InvalidLink(_))
    ));
    assert!(matches!(
        DeprecationEngine::compile(
            DeprecationConfig::default().with_rule(DeprecationRule::exact("/v1"))
        ),
        Err(DeprecationError::EmptyRule)
    ));
    assert!(matches!(
        DeprecationEngine::compile(
            DeprecationConfig::default().with_rules([
                DeprecationRule::exact("/v1")
                    .with_methods(METHOD_BIT_GET)
                    .with_deprecated_at(100),
                DeprecationRule::exact("/v1/")
                    .with_methods(METHOD_BIT_GET | METHOD_BIT_POST)
                    .with_deprecated_at(200),
            ])
        ),
        Err(DeprecationError::DuplicateRule(_))
    ));
    assert!(matches!(
        DeprecationEngine::compile(DeprecationConfig::default().with_rules([
            DeprecationRule::prefix("/v1").with_deprecated_at(100),
            DeprecationRule::prefix("/v1/").with_deprecated_at(200),
        ])),
        Err(DeprecationError::DuplicateRule(_))
    ));
}

#[test]
fn matching_precedence_methods_and_response_injection() {
    let config: DeprecationConfig = DeprecationConfig::default()
        .with_clock_override(1_750_000_000)
        .with_rules([
            DeprecationRule::exact("/v1/users")
                .with_methods(METHOD_BIT_GET)
                .with_deprecated_at(1_700_000_000)
                .with_sunset_at(1_800_000_000)
                .with_deprecation_link("https://docs.example.com/dep/users")
                .with_sunset_link("https://docs.example.com/sun/users")
                .with_replacement_path("/v2/users"),
            DeprecationRule::exact("/v1/users")
                .with_methods(METHOD_BIT_POST)
                .with_deprecated_at(1_710_000_000),
            DeprecationRule::prefix("/v1/admin")
                .with_methods(
                    METHOD_BIT_DELETE
                        | METHOD_BIT_PUT
                        | METHOD_BIT_PATCH
                        | METHOD_BIT_OPTIONS
                        | METHOD_BIT_HEAD
                        | METHOD_BIT_OTHER,
                )
                .with_sunset_at(1_740_000_000),
            DeprecationRule::prefix("/v1")
                .with_methods(METHOD_BIT_GET)
                .with_deprecation_link("https://docs.example.com/v1"),
            DeprecationRule::prefix("/")
                .with_methods(METHOD_BIT_OPTIONS)
                .with_deprecated_at(1_700_000_001),
        ]);
    let engine: DeprecationEngine = DeprecationPlugin::compile(config).unwrap();

    let mut req_get: Request = Request::default();
    req_get.set_method(Method::Get);
    req_get.set_path("/v1/users/".to_owned());
    let matched: DeprecationMatch = engine.match_request(&req_get).unwrap();
    assert_eq!(matched.get_deprecated_at(), Some(1_700_000_000));
    assert_eq!(matched.get_sunset_at(), Some(1_800_000_000));
    assert_eq!(
        matched.try_get_deprecation_header().as_deref(),
        Some("@1700000000")
    );
    assert_eq!(
        matched.try_get_sunset_header().as_deref(),
        Some("Fri, 15 Jan 2027 08:00:00 GMT")
    );
    assert_eq!(
        matched.try_get_link_header().as_deref(),
        Some(
            "<https://docs.example.com/dep/users>; rel=\"deprecation\", <https://docs.example.com/sun/users>; rel=\"sunset\", </v2/users>; rel=\"successor-version\""
        )
    );
    assert_eq!(
        matched.try_get_replacement_path().as_deref(),
        Some("/v2/users")
    );
    assert!(!matched.get_is_sunset());
    assert!(!matched.get_enforce_sunset());

    let mut req_post: Request = Request::default();
    req_post.set_method(Method::Post);
    req_post.set_path("/v1/users".to_owned());
    let matched_post: DeprecationMatch = engine.match_request(&req_post).unwrap();
    assert_eq!(matched_post.get_deprecated_at(), Some(1_710_000_000));

    let mut req_prefix: Request = Request::default();
    req_prefix.set_method(Method::Get);
    req_prefix.set_path("/v1/items".to_owned());
    assert_eq!(
        engine
            .match_request(&req_prefix)
            .unwrap()
            .try_get_link_header()
            .as_deref(),
        Some("<https://docs.example.com/v1>; rel=\"deprecation\"")
    );

    let mut req_non_seg: Request = Request::default();
    req_non_seg.set_method(Method::Get);
    req_non_seg.set_path("/v10/items".to_owned());
    assert!(engine.match_request(&req_non_seg).is_none());

    let mut req_root: Request = Request::default();
    req_root.set_method(Method::Options);
    req_root.set_path("/".to_owned());
    assert!(engine.match_request(&req_root).is_some());

    let mut req_slashes: Request = Request::default();
    req_slashes.set_method(Method::Options);
    req_slashes.set_path("///".to_owned());
    assert!(engine.match_request(&req_slashes).is_some());

    for method in [
        Method::Delete,
        Method::Put,
        Method::Patch,
        Method::Head,
        Method::Connect,
    ] {
        let mut req_admin: Request = Request::default();
        req_admin.set_method(method);
        req_admin.set_path("/v1/admin/keys".to_owned());
        let admin_match: DeprecationMatch = engine.match_request(&req_admin).unwrap();
        assert!(admin_match.get_is_sunset());
    }

    let mut ctx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/v1/users");
    assert!(engine.apply_request(&mut ctx));
    assert!(DeprecationPlugin::get_match_with_engine(&ctx, &engine).is_some());
    assert!(engine.apply_response(&mut ctx));
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(HEADER_DEPRECATION)
            .as_deref(),
        Some("@1700000000")
    );
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(HEADER_SUNSET)
            .as_deref(),
        Some("Fri, 15 Jan 2027 08:00:00 GMT")
    );
    assert!(
        ctx.get_response()
            .try_get_header_back(HEADER_LINK)
            .is_some()
    );

    ctx.get_mut_request().set_path("/v1/users".to_owned());
    assert!(engine.apply_request(&mut ctx));
    ctx.get_mut_request().set_path("/healthz".to_owned());
    assert!(engine.apply_request(&mut ctx));
    assert!(DeprecationPlugin::get_match_with_engine(&ctx, &engine).is_none());
    assert!(!engine.apply_response(&mut ctx));

    let empty_ctx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/healthz");
    assert!(DeprecationPlugin::get_match_with_engine(&empty_ctx, &engine).is_none());
    let mut empty_ctx_mut: Context = empty_ctx;
    assert!(!engine.apply_response(&mut empty_ctx_mut));
    empty_ctx_mut.set_attribute("other_key", 1u8);
    assert!(!engine.apply_response(&mut empty_ctx_mut));

    let snap: DeprecationMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_requests_evaluated(), 3);
    assert_eq!(snap.get_rules_matched(), 2);
    assert_eq!(snap.get_deprecation_injected(), 1);
    assert_eq!(snap.get_sunset_injected(), 1);
    assert_eq!(snap.get_links_injected(), 1);
    engine.reset_metrics();
    assert_eq!(engine.metrics(), DeprecationMetricsSnapshot::default());
}

#[test]
fn link_merge_stack_heap_skip_and_dynamic_context_apis() {
    let config_preserve: DeprecationConfig = DeprecationConfig::default()
        .with_preserve_existing_link(true)
        .with_skip_if_present(true)
        .with_rule(
            DeprecationRule::exact("/legacy")
                .with_deprecated_at(1_700_000_000)
                .with_sunset_at(1_800_000_000)
                .with_deprecation_link("https://docs.example.com/legacy"),
        );
    let engine: DeprecationEngine = DeprecationEngine::compile(config_preserve).unwrap();

    let mut ctx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/legacy");
    assert!(engine.apply_request(&mut ctx));
    ctx.get_mut_response()
        .set_header(HEADER_LINK, "</app.css>; rel=\"preload\"");
    assert!(engine.apply_response(&mut ctx));
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(HEADER_LINK)
            .as_deref(),
        Some("</app.css>; rel=\"preload\", <https://docs.example.com/legacy>; rel=\"deprecation\"")
    );

    assert!(!engine.apply_response(&mut ctx));
    assert_eq!(engine.metrics().get_skipped_present(), 2);

    ctx.get_mut_response().get_mut_headers().clear();
    ctx.get_mut_response().set_header("Deprecation", "@999");
    ctx.get_mut_response().set_header(HEADER_LINK, "   ");
    assert!(engine.apply_response(&mut ctx));
    assert_eq!(
        ctx.get_response()
            .try_get_header_back("Deprecation")
            .as_deref(),
        Some("@999")
    );
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(HEADER_LINK)
            .as_deref(),
        Some("<https://docs.example.com/legacy>; rel=\"deprecation\"")
    );

    let big_existing: String = format!(
        "<https://cdn.example.com/{}>; rel=\"preload\"",
        "a".repeat(520)
    );
    ctx.get_mut_response().get_mut_headers().clear();
    ctx.get_mut_response()
        .set_header(HEADER_LINK, big_existing.as_str());
    assert!(engine.apply_response(&mut ctx));
    let merged_big: String = ctx.get_response().try_get_header_back(HEADER_LINK).unwrap();
    assert!(merged_big.starts_with(&big_existing));
    assert!(merged_big.ends_with("<https://docs.example.com/legacy>; rel=\"deprecation\""));

    let config_overwrite: DeprecationConfig = DeprecationConfig::default()
        .with_preserve_existing_link(false)
        .with_skip_if_present(false)
        .with_rule(
            DeprecationRule::exact("/replace")
                .with_deprecation_link("https://docs.example.com/replace"),
        );
    let overwrite_engine: DeprecationEngine = DeprecationEngine::compile(config_overwrite).unwrap();
    let mut ov_ctx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/replace");
    assert!(overwrite_engine.apply_request(&mut ov_ctx));
    ov_ctx
        .get_mut_response()
        .set_header(HEADER_LINK, "</old>; rel=\"preload\"");
    assert!(overwrite_engine.apply_response(&mut ov_ctx));
    assert_eq!(
        ov_ctx
            .get_response()
            .try_get_header_back(HEADER_LINK)
            .as_deref(),
        Some("<https://docs.example.com/replace>; rel=\"deprecation\"")
    );

    let mut dyn_ctx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/dynamic");
    assert!(DeprecationPlugin::mark_deprecated(&mut dyn_ctx, 1_700_000_000, None).is_ok());
    assert!(
        DeprecationPlugin::mark_deprecated(
            &mut dyn_ctx,
            1_700_000_000,
            Some("https://docs.example.com/d")
        )
        .is_ok()
    );
    assert!(DeprecationPlugin::mark_sunset(&mut dyn_ctx, 1_800_000_000, None).is_ok());
    assert!(
        DeprecationPlugin::mark_sunset(
            &mut dyn_ctx,
            1_800_000_000,
            Some("https://docs.example.com/s")
        )
        .is_ok()
    );
    assert!(matches!(
        DeprecationPlugin::mark_deprecated(&mut dyn_ctx, MAX_UNIX_TIMESTAMP + 1, None),
        Err(DeprecationError::InvalidTimestamp(_))
    ));
    assert!(matches!(
        DeprecationPlugin::mark_deprecated(&mut dyn_ctx, 1_700_000_000, Some("bad uri")),
        Err(DeprecationError::InvalidLink(_))
    ));
    assert!(matches!(
        DeprecationPlugin::mark_sunset(&mut dyn_ctx, MIN_UNIX_TIMESTAMP - 1, None),
        Err(DeprecationError::InvalidTimestamp(_))
    ));
    assert!(matches!(
        DeprecationPlugin::mark_sunset(&mut dyn_ctx, 1_800_000_000, Some("bad uri")),
        Err(DeprecationError::InvalidLink(_))
    ));
    assert!(engine.apply_response(&mut dyn_ctx));
    assert_eq!(
        dyn_ctx
            .get_response()
            .try_get_header_back(HEADER_DEPRECATION)
            .as_deref(),
        Some("@1700000000")
    );
    assert_eq!(
        dyn_ctx
            .get_response()
            .try_get_header_back(HEADER_SUNSET)
            .as_deref(),
        Some("Fri, 15 Jan 2027 08:00:00 GMT")
    );
    assert_eq!(
        dyn_ctx
            .get_response()
            .try_get_header_back(HEADER_LINK)
            .as_deref(),
        Some(
            "<https://docs.example.com/d>; rel=\"deprecation\", <https://docs.example.com/s>; rel=\"sunset\""
        )
    );
    assert_eq!(engine.metrics().get_dynamic_marked(), 1);
}

#[tokio::test]
async fn global_plugin_lifecycle_hooks_and_410_enforcement() {
    let (mut stream, mut client): (Stream, TcpStream) = make_stream_pair().await;

    assert!(!DeprecationPlugin::is_initialized());
    assert!(DeprecationPlugin::engine().is_none());
    assert!(DeprecationPlugin::metrics().is_none());

    let mut uninit_ctx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/v1/gone");
    assert!(DeprecationPlugin::get_match(&uninit_ctx).is_none());
    assert_eq!(
        DeprecationRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_hook_uninit: DeprecationRequestHook =
        DeprecationRequestHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        req_hook_uninit.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        DeprecationResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    DeprecationPlugin::mark_deprecated(
        &mut uninit_ctx,
        1_700_000_000,
        Some("https://docs.example.com/uninit"),
    )
    .unwrap();
    let resp_hook_uninit: DeprecationResponseHook =
        DeprecationResponseHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        resp_hook_uninit.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        uninit_ctx
            .get_response()
            .try_get_header_back(HEADER_DEPRECATION)
            .as_deref(),
        Some("@1700000000")
    );

    let mut uninit_wrong_ctx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/v1/wrong");
    uninit_wrong_ctx.set_attribute(ATTR_DEPRECATION_DYNAMIC, 1u8);
    assert_eq!(
        DeprecationResponseHook::try_handle_sync(&mut stream, &mut uninit_wrong_ctx),
        Some(Status::Continue)
    );
    let invalid_cfg: DeprecationConfig = DeprecationConfig::default().with_gone_content_type("");
    assert!(DeprecationPlugin::init(invalid_cfg).is_err());

    let cfg: DeprecationConfig = DeprecationConfig::default()
        .with_gone_body("{\"error\":\"retired\"}")
        .with_rules([
            DeprecationRule::exact("/v1/gone")
                .with_deprecated_at(1_000)
                .with_sunset_at(2_000)
                .with_deprecation_link("https://docs.example.com/gone")
                .with_enforce_sunset(true),
            DeprecationRule::exact("/v1/gone-min")
                .with_sunset_at(2_000)
                .with_enforce_sunset(true),
            DeprecationRule::prefix("/v1/soft")
                .with_deprecated_at(1_000)
                .with_sunset_at(4_000_000_000)
                .with_sunset_link("https://docs.example.com/soft")
                .with_enforce_sunset(true),
        ]);
    let engine: DeprecationEngine = DeprecationPlugin::init(cfg.clone()).unwrap();
    assert!(DeprecationPlugin::is_initialized());
    assert!(DeprecationPlugin::engine().is_some());
    assert!(matches!(
        DeprecationPlugin::init(cfg),
        Err(DeprecationError::AlreadyInitialized)
    ));

    let mut soft_ctx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/v1/soft/items");
    assert_eq!(
        DeprecationRequestHook::try_handle_sync(&mut stream, &mut soft_ctx),
        Some(Status::Continue)
    );
    let soft_match: DeprecationMatch = DeprecationPlugin::get_match(&soft_ctx).unwrap();
    assert!(!soft_match.get_is_sunset());
    let resp_hook: DeprecationResponseHook =
        DeprecationResponseHook::new(&mut stream, &mut soft_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut soft_ctx).await,
        Status::Continue
    );
    assert_eq!(
        soft_ctx
            .get_response()
            .try_get_header_back(HEADER_DEPRECATION)
            .as_deref(),
        Some("@1000")
    );

    let mut direct_ok_ctx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/v2/active");
    let direct_hook: DeprecationRequestHook =
        DeprecationRequestHook::new(&mut stream, &mut direct_ok_ctx).await;
    assert_eq!(
        direct_hook.handle(&mut stream, &mut direct_ok_ctx).await,
        Status::Continue
    );

    let mut gone_h1_ctx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/v1/gone");
    assert_eq!(
        DeprecationRequestHook::try_handle_sync(&mut stream, &mut gone_h1_ctx),
        None
    );
    let gone_hook: DeprecationRequestHook =
        DeprecationRequestHook::new(&mut stream, &mut gone_h1_ctx).await;
    assert_eq!(
        gone_hook.handle(&mut stream, &mut gone_h1_ctx).await,
        Status::Reject
    );
    let mut buf: [u8; 1024] = [0u8; 1024];
    let n: usize = client.read(&mut buf).await.unwrap();
    let wire_str: &str = from_utf8(&buf[..n]).unwrap();
    assert!(wire_str.starts_with("HTTP/1.1 410 Gone\r\n"));
    assert!(wire_str.contains("deprecation: @1000\r\n"));
    assert!(wire_str.contains("sunset: Thu, 01 Jan 1970 00:33:20 GMT\r\n"));
    assert!(wire_str.contains("link: <https://docs.example.com/gone>; rel=\"deprecation\"\r\n"));
    assert!(wire_str.ends_with("{\"error\":\"retired\"}"));

    let mut gone_head_ctx: Context = make_ctx(Method::Head, HttpVersion::Http1_1, "/v1/gone");
    let head_hook: DeprecationRequestHook =
        DeprecationRequestHook::new(&mut stream, &mut gone_head_ctx).await;
    assert_eq!(
        head_hook.handle(&mut stream, &mut gone_head_ctx).await,
        Status::Reject
    );
    let n_head: usize = client.read(&mut buf).await.unwrap();
    let head_str: &str = from_utf8(&buf[..n_head]).unwrap();
    assert!(head_str.starts_with("HTTP/1.1 410 Gone\r\n"));
    assert!(head_str.ends_with("\r\n\r\n"));

    let mut gone_h2_ctx: Context = make_ctx(Method::Get, HttpVersion::Http2, "/v1/gone");
    let h2_hook: DeprecationRequestHook =
        DeprecationRequestHook::new(&mut stream, &mut gone_h2_ctx).await;
    assert_eq!(
        h2_hook.handle(&mut stream, &mut gone_h2_ctx).await,
        Status::Reject
    );
    assert_eq!(
        gone_h2_ctx.get_response().get_status_code(),
        HttpStatus::Gone.code()
    );
    assert_eq!(
        gone_h2_ctx
            .get_response()
            .try_get_header_back(CONTENT_TYPE)
            .as_deref(),
        Some(DEFAULT_GONE_CONTENT_TYPE)
    );
    assert_eq!(
        gone_h2_ctx.get_response().get_body(),
        b"{\"error\":\"retired\"}"
    );

    let mut gone_h2_head_ctx: Context = make_ctx(Method::Head, HttpVersion::Http2, "/v1/gone-min");
    let h2_head_hook: DeprecationRequestHook =
        DeprecationRequestHook::new(&mut stream, &mut gone_h2_head_ctx).await;
    assert_eq!(
        h2_head_hook
            .handle(&mut stream, &mut gone_h2_head_ctx)
            .await,
        Status::Reject
    );
    assert_eq!(
        gone_h2_head_ctx.get_response().get_status_code(),
        HttpStatus::Gone.code()
    );
    assert!(gone_h2_head_ctx.get_response().get_body().is_empty());

    let metrics: DeprecationMetricsSnapshot = DeprecationPlugin::metrics().unwrap();
    assert_eq!(metrics.get_sunset_enforced_410(), 4);
    assert_eq!(metrics, engine.metrics());
}

#[test]
fn coverage_edge_branches_and_validation() {
    assert!(!is_valid_link_uri("/v2/bad>x"));
    assert!(matches_segment_prefix("/v1", "/v1"));

    let exact_only: DeprecationEngine = DeprecationEngine::compile(
        DeprecationConfig::default().with_rule(
            DeprecationRule::exact("/only-exact")
                .with_deprecated_at(1_000)
                .with_sunset_at(2_000)
                .with_enforce_sunset(false),
        ),
    )
    .unwrap();
    let mut exact_ctx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/only-exact");
    assert!(
        exact_only
            .evaluate_request_internal(&mut exact_ctx)
            .is_none()
    );
    assert!(exact_only.apply_response(&mut exact_ctx));
    assert_eq!(
        exact_ctx
            .get_response()
            .try_get_header_back(HEADER_DEPRECATION)
            .as_deref(),
        Some("@1000")
    );
    assert!(
        exact_ctx
            .get_response()
            .try_get_header_back(HEADER_SUNSET)
            .is_some()
    );
    assert!(
        exact_ctx
            .get_response()
            .try_get_header_back(HEADER_LINK)
            .is_none()
    );
    let mut miss_exact_ctx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/other");
    assert!(
        exact_only
            .evaluate_request_internal(&mut miss_exact_ctx)
            .is_none()
    );
    assert!(!exact_only.apply_response(&mut miss_exact_ctx));

    let prefix_only: DeprecationEngine =
        DeprecationEngine::compile(DeprecationConfig::default().with_rules([
            DeprecationRule::prefix("/v2").with_deprecated_at(2_000),
            DeprecationRule::prefix("/v1").with_deprecated_at(1_000),
        ]))
        .unwrap();
    let mut p_ctx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/v1");
    assert!(prefix_only.evaluate_request_internal(&mut p_ctx).is_none());
    assert!(prefix_only.apply_response(&mut p_ctx));
    assert_eq!(
        p_ctx
            .get_response()
            .try_get_header_back(HEADER_DEPRECATION)
            .as_deref(),
        Some("@1000")
    );
    let mut wrong_dyn_ctx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/v9");
    wrong_dyn_ctx.set_attribute(ATTR_DEPRECATION_DYNAMIC, 42u8);
    assert!(!prefix_only.apply_response(&mut wrong_dyn_ctx));
}

#[test]
fn usize_stack_formatting_boundaries() {
    let mut buf: [MaybeUninit<u8>; USIZE_STACK_CAP] =
        [const { MaybeUninit::uninit() }; USIZE_STACK_CAP];
    assert_eq!(format_usize_stack(0, &mut buf), b"0");
    assert_eq!(format_usize_stack(9, &mut buf), b"9");
    assert_eq!(format_usize_stack(10, &mut buf), b"10");
    assert_eq!(format_usize_stack(99, &mut buf), b"99");
    assert_eq!(format_usize_stack(100, &mut buf), b"100");
    assert_eq!(format_usize_stack(123_456, &mut buf), b"123456");
}

#[test]
fn deprecation_w15_prefilter_and_large_map_edges() {
    let mut big_ctx: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/v1");
    for i in 0..20usize {
        big_ctx.set_attribute(format!("dp-{i}"), i);
    }
    let (m0, d0): DeprecationAttrPair = find_deprecation_attrs_pair(big_ctx.get_attributes());
    assert!(m0.is_none());
    assert!(d0.is_none());
    set_context_attr_reusing_slot(
        &mut big_ctx,
        ATTR_MAP_KEY_MATCH,
        Arc::new(MatchedRuleSlot {
            rule_idx: 0,
            is_sunset: false,
        }),
    );
    set_context_attr_reusing_slot(
        &mut big_ctx,
        ATTR_MAP_KEY_MATCH,
        Arc::new(MatchedRuleSlot {
            rule_idx: 1,
            is_sunset: true,
        }),
    );
    let (m1, _): DeprecationAttrPair = find_deprecation_attrs_pair(big_ctx.get_attributes());
    assert!(m1.is_some());

    let mut sm_resp: Response = Response::default();
    sm_resp.set_header("x-eleven-ch", "1");
    sm_resp.set_header("Deprecation", "@1");
    assert!(!set_lifecycle_header_in_place(
        &mut sm_resp,
        HEADER_DEPRECATION,
        "@2",
        true
    ));
    assert!(set_lifecycle_header_in_place(
        &mut sm_resp,
        HEADER_DEPRECATION,
        "@2",
        false
    ));
    assert!(set_lifecycle_header_in_place(
        &mut sm_resp,
        HEADER_DEPRECATION,
        "@2",
        false
    ));
    sm_resp
        .get_mut_headers()
        .get_mut(HEADER_DEPRECATION)
        .unwrap()
        .clear();
    assert!(set_lifecycle_header_in_place(
        &mut sm_resp,
        HEADER_DEPRECATION,
        "@3",
        false
    ));

    let mut empty_link_resp: Response = Response::default();
    assert!(inject_or_merge_link(
        &mut empty_link_resp,
        "</v2>; rel=\"successor-version\"",
        true
    ));

    let mut big_resp: Response = Response::default();
    for i in 0..20usize {
        big_resp.set_header(format!("x-dp-{i}"), "v");
    }
    big_resp.set_header("x-sixc", "v");
    assert!(set_lifecycle_header_in_place(
        &mut big_resp,
        HEADER_SUNSET,
        "fresh",
        true
    ));
    let _: Option<VecDeque<String>> = big_resp.get_mut_headers().remove(HEADER_SUNSET);
    assert!(set_lifecycle_header_in_place(
        &mut big_resp,
        HEADER_DEPRECATION,
        "@1",
        false
    ));
    assert!(!set_lifecycle_header_in_place(
        &mut big_resp,
        HEADER_DEPRECATION,
        "@2",
        true
    ));
    assert!(set_lifecycle_header_in_place(
        &mut big_resp,
        HEADER_DEPRECATION,
        "@1",
        false
    ));
    assert!(set_lifecycle_header_in_place(
        &mut big_resp,
        HEADER_DEPRECATION,
        "@2",
        false
    ));
    big_resp
        .get_mut_headers()
        .get_mut(HEADER_DEPRECATION)
        .unwrap()
        .clear();
    assert!(set_lifecycle_header_in_place(
        &mut big_resp,
        HEADER_DEPRECATION,
        "@3",
        false
    ));
    big_resp.set_header("Sunset", "old");
    assert!(!set_lifecycle_header_in_place(
        &mut big_resp,
        HEADER_SUNSET,
        "new",
        true
    ));

    assert!(inject_or_merge_link(
        &mut big_resp,
        "</v2>; rel=\"successor-version\"",
        true
    ));
    assert!(!inject_or_merge_link(
        &mut big_resp,
        "</v2>; rel=\"successor-version\"",
        true
    ));
    big_resp.set_header(HEADER_LINK, "   ");
    assert!(inject_or_merge_link(
        &mut big_resp,
        "</v2>; rel=\"successor-version\"",
        true
    ));
    big_resp.set_header(HEADER_LINK, " </v1>; rel=\"alternate\" ");
    assert!(inject_or_merge_link(
        &mut big_resp,
        "</v2>; rel=\"successor-version\"",
        true
    ));
    big_resp
        .get_mut_headers()
        .get_mut(HEADER_LINK)
        .unwrap()
        .clear();
    assert!(inject_or_merge_link(
        &mut big_resp,
        "</v2>; rel=\"successor-version\"",
        true
    ));

    let small_exact_eng: DeprecationEngine = DeprecationEngine::compile(
        DeprecationConfig::default().with_rules([
            DeprecationRule::exact("/only-get")
                .with_methods(method_to_bit(&Method::Get))
                .with_deprecated_at(1_000),
            DeprecationRule::exact("/only-post")
                .with_methods(method_to_bit(&Method::Post))
                .with_deprecated_at(1_000),
        ]),
    )
    .unwrap();
    assert!(
        small_exact_eng
            .match_rule_idx("/only-get", &Method::Post)
            .is_none()
    );
    assert!(
        small_exact_eng
            .match_rule_idx("/only-get", &Method::Delete)
            .is_none()
    );

    let mut many_cfg: DeprecationConfig = DeprecationConfig::default().with_rule(
        DeprecationRule::exact("/post-only")
            .with_methods(method_to_bit(&Method::Post))
            .with_deprecated_at(1_000),
    );
    for i in 0..10usize {
        many_cfg = many_cfg.with_rule(
            DeprecationRule::exact(format!("/ex-{i}"))
                .with_methods(method_to_bit(&Method::Get))
                .with_deprecated_at(1_000),
        );
    }
    let many_eng: DeprecationEngine = DeprecationEngine::compile(many_cfg).unwrap();
    assert!(many_eng.match_rule_idx("/ex-4", &Method::Get).is_some());
    assert!(many_eng.match_rule_idx("/ex-4", &Method::Post).is_none());
    assert!(many_eng.match_rule_idx("/ex-z", &Method::Get).is_none());
    assert!(many_eng.match_rule_idx("/ex-none", &Method::Get).is_none());

    let root_pref_eng: DeprecationEngine =
        DeprecationEngine::compile(DeprecationConfig::default().with_rules([
            DeprecationRule::prefix("/").with_deprecated_at(1_000),
            DeprecationRule::prefix("/api").with_deprecated_at(2_000),
        ]))
        .unwrap();
    assert!(root_pref_eng.match_rule_idx("/any", &Method::Get).is_some());

    let non_root_pref_eng: DeprecationEngine =
        DeprecationEngine::compile(DeprecationConfig::default().with_rules([
            DeprecationRule::prefix("/api").with_deprecated_at(1_000),
            DeprecationRule::prefix("/assets/static").with_deprecated_at(2_000),
        ]))
        .unwrap();
    assert!(
        non_root_pref_eng
            .match_rule_idx("/", &Method::Get)
            .is_none()
    );
    assert!(
        non_root_pref_eng
            .match_rule_idx("/zzz/item", &Method::Get)
            .is_none()
    );

    let long_exact_path: String = format!("/{}", "p".repeat(70));
    let root_and_long_eng: DeprecationEngine = DeprecationEngine::compile(
        DeprecationConfig::default().with_rules([
            DeprecationRule::exact("/")
                .with_methods(method_to_bit(&Method::Get))
                .with_deprecated_at(1_000),
            DeprecationRule::exact("/post-extra")
                .with_methods(method_to_bit(&Method::Post))
                .with_deprecated_at(1_000),
            DeprecationRule::exact(long_exact_path.clone())
                .with_methods(method_to_bit(&Method::Get))
                .with_deprecated_at(1_000),
        ]),
    )
    .unwrap();
    assert!(
        root_and_long_eng
            .match_rule_idx("/", &Method::Get)
            .is_some()
    );
    assert!(
        root_and_long_eng
            .match_rule_idx("/", &Method::Post)
            .is_none()
    );
    assert!(
        root_and_long_eng
            .match_rule_idx(&long_exact_path, &Method::Get)
            .is_some()
    );

    let mut large_attr_ctx: Context = Context::default();
    large_attr_ctx.get_mut_attributes().reserve(32);
    large_attr_ctx.set_attribute("other", 1u8);
    let slot_a: ArcAnySendSync = Arc::new(1u32);
    let slot_b: ArcAnySendSync = Arc::new(2u32);
    set_context_attr_reusing_slot_ref(&mut large_attr_ctx, ATTR_MAP_KEY_MATCH, &slot_a);
    set_context_attr_reusing_slot_ref(&mut large_attr_ctx, ATTR_MAP_KEY_MATCH, &slot_a);
    set_context_attr_reusing_slot_ref(&mut large_attr_ctx, ATTR_MAP_KEY_MATCH, &slot_b);
    remove_context_attr_if_present(&mut large_attr_ctx, ATTR_MAP_KEY_MATCH);

    let mut small_attr_ctx: Context = Context::default();
    small_attr_ctx.set_attribute("other", 1u8);
    remove_context_attr_if_present(&mut small_attr_ctx, ATTR_MAP_KEY_MATCH);
    set_context_attr_reusing_slot_ref(&mut small_attr_ctx, ATTR_MAP_KEY_MATCH, &slot_a);
    set_context_attr_reusing_slot_ref(&mut small_attr_ctx, ATTR_MAP_KEY_MATCH, &slot_a);
    set_context_attr_reusing_slot_ref(&mut small_attr_ctx, ATTR_MAP_KEY_MATCH, &slot_b);
    remove_context_attr_if_present(&mut small_attr_ctx, ATTR_MAP_KEY_MATCH);

    let mut empty_resp: Response = Response::default();
    assert!(set_lifecycle_header_in_place(
        &mut empty_resp,
        HEADER_SUNSET,
        "Sun, 01 Jan 2030 00:00:00 GMT",
        false
    ));
    let mut small_resp: Response = Response::default();
    small_resp.set_header("x-other", "v");
    let mut dq_ci: VecDeque<String> = VecDeque::new();
    dq_ci.push_back("v".to_owned());
    let _: Option<VecDeque<String>> = small_resp
        .get_mut_headers()
        .insert("Sunset".to_owned(), dq_ci.clone());
    assert!(!set_lifecycle_header_in_place(
        &mut small_resp,
        HEADER_SUNSET,
        "new",
        true
    ));
    assert!(set_lifecycle_header_in_place(
        &mut small_resp,
        HEADER_SUNSET,
        "new",
        false
    ));
    assert!(set_lifecycle_header_in_place(
        &mut small_resp,
        HEADER_SUNSET,
        "new2",
        false
    ));
    assert!(!set_lifecycle_header_in_place(
        &mut small_resp,
        HEADER_SUNSET,
        "new3",
        true
    ));
    assert!(set_lifecycle_header_in_place(
        &mut small_resp,
        HEADER_DEPRECATION,
        "@1",
        true
    ));
    assert!(inject_or_merge_link(&mut small_resp, "<a1>", false));
    assert!(inject_or_merge_link(&mut small_resp, "<a2>", true));
    let mut small_link_trim: Response = Response::default();
    small_link_trim.set_header(HEADER_LINK, "<x>");
    assert!(inject_or_merge_link(&mut small_link_trim, "<y>", true));

    let mut dq_link: VecDeque<String> = VecDeque::new();
    assert!(merge_link_deque(&mut dq_link, "<a1>", false));
    assert!(merge_link_deque(&mut dq_link, "<a1>", false));
    assert!(merge_link_deque(&mut dq_link, "<a2>", false));
    dq_link.clear();
    assert!(merge_link_deque(&mut dq_link, "<a3>", true));
    dq_link[0] = String::new();
    assert!(merge_link_deque(&mut dq_link, "<a4>", true));
    dq_link[0] = "   ".to_owned();
    assert!(merge_link_deque(&mut dq_link, "<a5>", true));
    dq_link[0] = "  <a5>  ".to_owned();
    assert!(!merge_link_deque(&mut dq_link, "<a5>", true));
    dq_link[0] = "  <other>  ".to_owned();
    assert!(merge_link_deque(&mut dq_link, "<a6>", true));

    let mut app_small: Response = Response::default();
    app_small.set_header("host", "example.com");
    app_small.set_header("x-len6", "v");
    app_small.set_header("x-len11xxxx", "v");
    app_small.set_header(HEADER_LINK, "<x>");
    app_small.set_header(HEADER_SUNSET, "s1");
    app_small.set_header(HEADER_DEPRECATION, "@1");
    let _: LifecycleApplyResult =
        apply_lifecycle_headers(&mut app_small, None, None, None, true, false);
    let _: LifecycleApplyResult = apply_lifecycle_headers(
        &mut app_small,
        Some("@1"),
        Some("s1"),
        Some("<y>"),
        true,
        false,
    );
    let _: LifecycleApplyResult = apply_lifecycle_headers(
        &mut app_small,
        Some("@2"),
        Some("s2"),
        Some("<z>"),
        false,
        false,
    );
    let _: LifecycleApplyResult = apply_lifecycle_headers(
        &mut app_small,
        Some("@3"),
        Some("s3"),
        Some("<w>"),
        true,
        true,
    );
    let mut app_empty_deques: Response = Response::default();
    let _: Option<VecDeque<String>> = app_empty_deques
        .get_mut_headers()
        .insert(HEADER_SUNSET.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = app_empty_deques
        .get_mut_headers()
        .insert(HEADER_DEPRECATION.to_owned(), VecDeque::new());
    let _: LifecycleApplyResult = apply_lifecycle_headers(
        &mut app_empty_deques,
        Some("@1"),
        Some("s1"),
        None,
        true,
        false,
    );
    let mut app_ci: Response = Response::default();
    let _: Option<VecDeque<String>> = app_ci
        .get_mut_headers()
        .insert("Sunset".to_owned(), dq_ci.clone());
    let _: Option<VecDeque<String>> = app_ci
        .get_mut_headers()
        .insert("Deprecation".to_owned(), dq_ci);
    let _: LifecycleApplyResult =
        apply_lifecycle_headers(&mut app_ci, Some("@1"), Some("s1"), None, true, true);

    let mut app_large: Response = Response::default();
    app_large.get_mut_headers().reserve(32);
    app_large.set_header("x-k", "v");
    let _: LifecycleApplyResult =
        apply_lifecycle_headers(&mut app_large, None, None, None, true, false);
    let _: LifecycleApplyResult = apply_lifecycle_headers(
        &mut app_large,
        Some("@1"),
        Some("s1"),
        Some("<l1>"),
        true,
        false,
    );
    let _: LifecycleApplyResult = apply_lifecycle_headers(
        &mut app_large,
        Some("@2"),
        Some("s2"),
        Some("<l2>"),
        true,
        true,
    );

    assert_eq!(path_mix_bit(b"/a", 2), b'a' as usize);
    assert!(many_eng.match_rule_idx("/ex-x", &Method::Get).is_none());
    assert!(many_eng.match_rule_idx("/eZ-0", &Method::Get).is_none());

    let mut empty_dep_none: Response = Response::default();
    let _: LifecycleApplyResult =
        apply_lifecycle_headers(&mut empty_dep_none, None, Some("s"), None, true, false);
    let mut ci_noskip_small: Response = Response::default();
    ci_noskip_small.set_header("Deprecation", "@0");
    ci_noskip_small.set_header("Sunset", "s0");
    let _: LifecycleApplyResult = apply_lifecycle_headers(
        &mut ci_noskip_small,
        Some("@1"),
        Some("s1"),
        Some("</v2>; rel=\"successor-version\""),
        true,
        false,
    );

    let mut sm_no_match: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/v1");
    sm_no_match.set_attribute("other", 1u8);
    assert!(DeprecationPlugin::get_match_with_engine(&sm_no_match, &many_eng).is_none());
    assert!(DeprecationPlugin::get_match_with_engine(&big_ctx, &many_eng).is_some());
    let mut big_no_match: Context = make_ctx(Method::Get, HttpVersion::Http1_1, "/v1");
    for i in 0..20usize {
        big_no_match.set_attribute(format!("bnm-{i}"), i);
    }
    assert!(DeprecationPlugin::get_match_with_engine(&big_no_match, &many_eng).is_none());
}
