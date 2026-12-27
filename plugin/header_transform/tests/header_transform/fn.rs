use super::*;

fn make_ctx(method: Method, path: &str, status_code: usize) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_method(method);
    ctx.get_mut_request().set_path(path.to_owned());
    ctx.get_mut_response().set_status_code(status_code);
    ctx
}

fn put_req_header(ctx: &mut Context, key: &str, values: &[&str]) {
    let mut deque: VecDeque<String> = VecDeque::with_capacity(values.len());
    for value in values {
        deque.push_back((*value).to_owned());
    }
    ctx.get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), deque);
}

fn put_resp_header(ctx: &mut Context, key: &str, values: &[&str]) {
    let mut deque: VecDeque<String> = VecDeque::with_capacity(values.len());
    for value in values {
        deque.push_back((*value).to_owned());
    }
    ctx.get_mut_response()
        .get_mut_headers()
        .insert(key.to_owned(), deque);
}

async fn make_dummy_stream() -> Stream {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    drop(client);
    Stream::new(server_tcp, RequestConfig::default(), false)
}

#[test]
fn test_simd_validators_and_helpers() {
    assert!(!is_valid_header_name_simd(""));
    assert!(is_valid_header_name_simd("X-Custom-Header-Name-01_99"));
    assert!(is_valid_header_name_simd("x-short"));
    assert!(is_valid_header_name_simd("X-Special!#$%&'*+.^_`|~"));
    assert!(!is_valid_header_name_simd("Bad Header Name With Spaces"));
    assert!(!is_valid_header_name_simd("X-Bad\r\nHeader"));
    assert!(!is_valid_header_name_simd("X-Valid-Prefix-0123:Injected"));

    assert!(is_valid_header_value_simd(b""));
    assert!(is_valid_header_value_simd(
        b"application/json; charset=utf-8; boundary=0123456789abcdef"
    ));
    assert!(is_valid_header_value_simd(b"tab\tvalue\tokay-0123456789"));
    assert!(!is_valid_header_value_simd(
        b"0123456789abcdef\r\nInjected: 1"
    ));
    assert!(!is_valid_header_value_simd(b"bad\x00null"));
    assert!(!is_valid_header_value_simd(b"bad\x7fdel"));
    assert!(!is_valid_header_value_simd(b"0123456789abcde\x7f"));

    assert_eq!(method_to_bit(&Method::Get), METHOD_MASK_GET);
    assert_eq!(method_to_bit(&Method::Post), METHOD_MASK_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_MASK_PUT);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_MASK_DELETE);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_MASK_PATCH);
    assert_eq!(method_to_bit(&Method::Head), METHOD_MASK_HEAD);
    assert_eq!(method_to_bit(&Method::Options), METHOD_MASK_OPTIONS);
    assert_eq!(method_to_bit(&Method::Connect), METHOD_MASK_CONNECT);
    assert_eq!(method_to_bit(&Method::Trace), METHOD_MASK_TRACE);
    assert_eq!(
        method_to_bit(&Method::Unknown("PROPFIND".to_owned())),
        METHOD_MASK_OTHER
    );

    assert_eq!(status_to_class_bit(101), STATUS_CLASS_1XX);
    assert_eq!(status_to_class_bit(200), STATUS_CLASS_2XX);
    assert_eq!(status_to_class_bit(302), STATUS_CLASS_3XX);
    assert_eq!(status_to_class_bit(404), STATUS_CLASS_4XX);
    assert_eq!(status_to_class_bit(503), STATUS_CLASS_5XX);
    assert_eq!(status_to_class_bit(99), 0);
    assert_eq!(status_to_class_bit(600), 0);

    assert_eq!(normalize_route_path("/").unwrap(), "/");
    assert_eq!(normalize_route_path("///").unwrap(), "/");
    assert_eq!(normalize_route_path("/api/v1/").unwrap(), "/api/v1");
    assert!(normalize_route_path("api/no-slash").is_err());
    assert!(normalize_route_path("/bad path").is_err());
    assert!(normalize_route_path("/bad\npath").is_err());
    assert!(normalize_route_path("/bad\x7fpath").is_err());

    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/api", "/api"));
    assert!(path_matches_prefix("/api/v1", "/api"));
    assert!(!path_matches_prefix("/apiv2", "/api"));
    assert!(!path_matches_prefix("/other", "/api"));

    assert_eq!(
        redact_header_value("Bearer secret-1234", 4, '*', &None),
        "**************1234"
    );
    assert_eq!(
        redact_header_value("short", 8, '*', &None),
        DEFAULT_REDACT_REPLACEMENT
    );
    assert_eq!(
        redact_header_value("token", 0, '*', &None),
        DEFAULT_REDACT_REPLACEMENT
    );
    assert_eq!(
        redact_header_value("anything", 4, '*', &Some("MASKED".to_owned())),
        "MASKED"
    );
}

#[test]
fn test_compile_validation_and_error_display() {
    let empty_err: HeaderTransformError =
        HeaderTransformEngine::compile(HeaderTransformConfig::default())
            .err()
            .unwrap();
    assert_eq!(empty_err, HeaderTransformError::EmptyRules);
    assert!(empty_err.to_string().contains("at least one rule"));

    let bad_set_name: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().request_set("Bad Name", "ok"),
    )
    .err()
    .unwrap();
    assert!(matches!(
        bad_set_name,
        HeaderTransformError::InvalidHeaderName(_)
    ));
    assert!(bad_set_name.to_string().contains("Bad Name"));

    let bad_set_val: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().request_set("X-Good", "bad\r\nval"),
    )
    .err()
    .unwrap();
    assert!(matches!(
        bad_set_val,
        HeaderTransformError::InvalidHeaderValue(_)
    ));
    assert!(
        bad_set_val
            .to_string()
            .contains("invalid RFC 9110 header value")
    );

    let bad_add_name: HeaderTransformError =
        HeaderTransformEngine::compile(HeaderTransformConfig::default().request_add("", "val"))
            .err()
            .unwrap();
    assert!(matches!(
        bad_add_name,
        HeaderTransformError::InvalidHeaderName(_)
    ));

    let bad_add_val: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().request_add("X-Add", "bad\nval"),
    )
    .err()
    .unwrap();
    assert!(matches!(
        bad_add_val,
        HeaderTransformError::InvalidHeaderValue(_)
    ));

    let bad_if_missing_name: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().request_set_if_missing("Bad:Name", "ok"),
    )
    .err()
    .unwrap();
    assert!(matches!(
        bad_if_missing_name,
        HeaderTransformError::InvalidHeaderName(_)
    ));

    let bad_if_missing_val: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().request_set_if_missing("X-Ok", "bad\x00"),
    )
    .err()
    .unwrap();
    assert!(matches!(
        bad_if_missing_val,
        HeaderTransformError::InvalidHeaderValue(_)
    ));

    let bad_remove: HeaderTransformError =
        HeaderTransformEngine::compile(HeaderTransformConfig::default().request_remove("Bad Name"))
            .err()
            .unwrap();
    assert!(matches!(
        bad_remove,
        HeaderTransformError::InvalidHeaderName(_)
    ));

    let bad_prefix: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().request_remove_prefix("Bad Prefix"),
    )
    .err()
    .unwrap();
    assert!(matches!(
        bad_prefix,
        HeaderTransformError::InvalidHeaderPrefix(_)
    ));
    assert!(bad_prefix.to_string().contains("Bad Prefix"));

    let bad_rename_from: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().request_rename("Bad From", "X-To"),
    )
    .err()
    .unwrap();
    assert!(matches!(
        bad_rename_from,
        HeaderTransformError::InvalidHeaderName(_)
    ));

    let bad_rename_to: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().request_rename("X-From", "Bad To"),
    )
    .err()
    .unwrap();
    assert!(matches!(
        bad_rename_to,
        HeaderTransformError::InvalidHeaderName(_)
    ));

    let same_rename: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().request_rename("X-Same", "x-same"),
    )
    .err()
    .unwrap();
    assert_eq!(same_rename, HeaderTransformError::SameRenameTarget);
    assert!(same_rename.to_string().contains("match"));

    let bad_redact_name: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().request_redact("Bad Name", 4),
    )
    .err()
    .unwrap();
    assert!(matches!(
        bad_redact_name,
        HeaderTransformError::InvalidHeaderName(_)
    ));

    let bad_mask_char: HeaderTransformError =
        HeaderTransformEngine::compile(HeaderTransformConfig::default().with_rule(
            HeaderTransformRule::request(HeaderAction::Redact {
                name: "Authorization".to_owned(),
                preserve_last: 4,
                mask_char: '\n',
                replacement: None,
            }),
        ))
        .err()
        .unwrap();
    assert_eq!(bad_mask_char, HeaderTransformError::InvalidMaskChar);
    assert!(bad_mask_char.to_string().contains("mask character"));

    let bad_mask_del: HeaderTransformError =
        HeaderTransformEngine::compile(HeaderTransformConfig::default().with_rule(
            HeaderTransformRule::request(HeaderAction::Redact {
                name: "Authorization".to_owned(),
                preserve_last: 4,
                mask_char: '\x7f',
                replacement: None,
            }),
        ))
        .err()
        .unwrap();
    assert_eq!(bad_mask_del, HeaderTransformError::InvalidMaskChar);

    let bad_mask_non_ascii: HeaderTransformError =
        HeaderTransformEngine::compile(HeaderTransformConfig::default().with_rule(
            HeaderTransformRule::request(HeaderAction::Redact {
                name: "Authorization".to_owned(),
                preserve_last: 4,
                mask_char: '★',
                replacement: None,
            }),
        ))
        .err()
        .unwrap();
    assert_eq!(bad_mask_non_ascii, HeaderTransformError::InvalidMaskChar);

    let bad_redact_rep: HeaderTransformError =
        HeaderTransformEngine::compile(HeaderTransformConfig::default().with_rule(
            HeaderTransformRule::request(HeaderAction::Redact {
                name: "Authorization".to_owned(),
                preserve_last: 0,
                mask_char: '*',
                replacement: Some("bad\r\nrep".to_owned()),
            }),
        ))
        .err()
        .unwrap();
    assert!(matches!(
        bad_redact_rep,
        HeaderTransformError::InvalidHeaderValue(_)
    ));

    let bad_exempt_path: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default()
            .request_set("X-A", "1")
            .with_exempt_path("no-slash"),
    )
    .err()
    .unwrap();
    assert!(matches!(
        bad_exempt_path,
        HeaderTransformError::InvalidPath(_)
    ));
    assert!(bad_exempt_path.to_string().contains("no-slash"));

    let bad_exempt_prefix: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default()
            .request_set("X-A", "1")
            .with_exempt_prefix("no-slash"),
    )
    .err()
    .unwrap();
    assert!(matches!(
        bad_exempt_prefix,
        HeaderTransformError::InvalidPath(_)
    ));

    let bad_scope_prefix: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().with_rule(
            HeaderTransformRule::request(HeaderAction::Remove {
                name: "X-A".to_owned(),
            })
            .with_scope(HeaderRuleScope::default().with_path_prefix("no-slash")),
        ),
    )
    .err()
    .unwrap();
    assert!(matches!(
        bad_scope_prefix,
        HeaderTransformError::InvalidPath(_)
    ));

    let bad_scope_exclude: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().with_rule(
            HeaderTransformRule::request(HeaderAction::Remove {
                name: "X-A".to_owned(),
            })
            .with_scope(HeaderRuleScope::default().with_exclude_prefix("no-slash")),
        ),
    )
    .err()
    .unwrap();
    assert!(matches!(
        bad_scope_exclude,
        HeaderTransformError::InvalidPath(_)
    ));

    let bad_scope_exact: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().with_rule(
            HeaderTransformRule::request(HeaderAction::Remove {
                name: "X-A".to_owned(),
            })
            .with_scope(HeaderRuleScope::default().with_exact_path("no-slash")),
        ),
    )
    .err()
    .unwrap();
    assert!(matches!(
        bad_scope_exact,
        HeaderTransformError::InvalidPath(_)
    ));

    let bad_status: HeaderTransformError = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().with_rule(
            HeaderTransformRule::response(HeaderAction::Remove {
                name: "Server".to_owned(),
            })
            .with_scope(HeaderRuleScope::default().with_exact_status(99)),
        ),
    )
    .err()
    .unwrap();
    assert_eq!(bad_status, HeaderTransformError::InvalidStatusCode(99));
    assert!(bad_status.to_string().contains("99"));

    let already_init: HeaderTransformError = HeaderTransformError::AlreadyInitialized;
    assert!(already_init.to_string().contains("already initialized"));
}

#[test]
fn test_request_phase_all_actions() {
    let config: HeaderTransformConfig = HeaderTransformConfig::default()
        .request_set("X-Set-New", "v1")
        .request_set("X-Set-Existing", "replaced")
        .request_add("X-Add-New", "a1")
        .request_add("X-Add-Existing", "a2")
        .request_set_if_missing("X-Missing", "filled")
        .request_set_if_missing("X-Present", "ignored")
        .request_remove("X-Remove-Me")
        .request_remove("X-Remove-Absent")
        .request_remove_prefix("X-Internal-")
        .request_rename("X-Legacy-Id", "X-Request-Id")
        .request_rename("X-Absent-Src", "X-Unused-Dst")
        .request_redact("Authorization", 4)
        .request_redact("X-Absent-Secret", 4);
    let engine: HeaderTransformEngine = HeaderTransformEngine::compile(config).unwrap();
    assert_eq!(engine.mode(), HeaderTransformMode::Active);

    let mut ctx: Context = make_ctx(Method::Post, "/api/orders", 200);
    put_req_header(&mut ctx, "x-set-existing", &["old1", "old2"]);
    put_req_header(&mut ctx, "x-add-existing", &["a1"]);
    put_req_header(&mut ctx, "x-present", &["keep"]);
    put_req_header(&mut ctx, "x-remove-me", &["bye"]);
    put_req_header(&mut ctx, "x-internal-trace", &["t1"]);
    put_req_header(&mut ctx, "x-internal-node", &["n1"]);
    put_req_header(&mut ctx, "x-legacy-id", &["req-42"]);
    put_req_header(&mut ctx, "authorization", &["Bearer supersecret9999"]);

    let outcome: HeaderTransformOutcome = engine.apply_request(&mut ctx);
    assert!(outcome.get_transformed());
    assert!(!outcome.get_skipped());
    assert_eq!(outcome.get_headers_set(), 6);
    assert_eq!(outcome.get_headers_removed(), 4);
    assert_eq!(outcome.get_headers_redacted(), 1);

    let req: &Request = ctx.get_request();
    assert_eq!(req.try_get_header_front("x-set-new").as_deref(), Some("v1"));
    assert_eq!(
        req.try_get_header_front("x-set-existing").as_deref(),
        Some("replaced")
    );
    assert_eq!(req.get_header("x-set-existing").len(), 1);
    assert_eq!(req.try_get_header_front("x-add-new").as_deref(), Some("a1"));
    assert_eq!(
        req.get_header("x-add-existing"),
        VecDeque::from(["a1".to_owned(), "a2".to_owned()])
    );
    assert_eq!(
        req.try_get_header_front("x-missing").as_deref(),
        Some("filled")
    );
    assert_eq!(
        req.try_get_header_front("x-present").as_deref(),
        Some("keep")
    );
    assert!(!req.has_header("x-remove-me"));
    assert!(!req.has_header("x-internal-trace"));
    assert!(!req.has_header("x-internal-node"));
    assert!(!req.has_header("x-legacy-id"));
    assert_eq!(
        req.try_get_header_front("x-request-id").as_deref(),
        Some("req-42")
    );
    assert_eq!(
        req.try_get_header_front("authorization").as_deref(),
        Some("******************9999")
    );

    let resp_skip: HeaderTransformOutcome = engine.apply_response(&mut ctx);
    assert!(!resp_skip.get_transformed());
    assert!(resp_skip.get_skipped());

    let snap: HeaderTransformMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_req_transformed(), 1);
    assert_eq!(snap.get_resp_transformed(), 0);
    assert_eq!(snap.get_headers_set(), 6);
    assert_eq!(snap.get_headers_removed(), 4);
    assert_eq!(snap.get_headers_redacted(), 1);
    assert_eq!(snap.get_skipped(), 1);

    engine.reset_metrics();
    let cleared: HeaderTransformMetricsSnapshot = engine.metrics();
    assert_eq!(cleared, HeaderTransformMetricsSnapshot::default());
}

#[test]
fn test_response_phase_all_actions_and_case_insensitivity() {
    let config: HeaderTransformConfig = HeaderTransformConfig::default()
        .response_set("X-Service", "gateway")
        .response_set("Content-Security-Policy", "default-src 'self'")
        .response_add("Vary", "Accept-Encoding")
        .response_add("X-Trace", "hop-1")
        .response_set_if_missing("Cache-Control", "no-store")
        .response_set_if_missing("X-Keep", "fallback")
        .response_remove("Server")
        .response_remove_prefix("X-Internal-")
        .response_rename("X-Upstream-Id", "X-Backend-Id")
        .response_redact("X-Api-Key", 4);
    let engine: HeaderTransformEngine = HeaderTransformEngine::compile(config).unwrap();

    let mut ctx: Context = make_ctx(Method::Get, "/v1/data", 200);
    put_resp_header(&mut ctx, "x-service", &["old-svc"]);
    put_resp_header(&mut ctx, "CONTENT-SECURITY-POLICY", &["legacy"]);
    put_resp_header(&mut ctx, "vary", &["Origin"]);
    put_resp_header(&mut ctx, "X-Keep", &["existing"]);
    put_resp_header(&mut ctx, "server", &["internal-nginx"]);
    put_resp_header(&mut ctx, "X-INTERNAL-HOST", &["pod-1"]);
    put_resp_header(&mut ctx, "x-internal-ip", &["10.0.0.1"]);
    put_resp_header(&mut ctx, "x-upstream-id", &["up-77"]);
    put_resp_header(&mut ctx, "X-Backend-Id", &["old-back"]);
    put_resp_header(&mut ctx, "x-api-key", &["secret-key-8888", "tiny"]);

    let req_skip: HeaderTransformOutcome = engine.apply_request(&mut ctx);
    assert!(req_skip.get_skipped());

    let outcome: HeaderTransformOutcome = engine.apply_response(&mut ctx);
    assert!(outcome.get_transformed());
    assert!(!outcome.get_skipped());
    assert_eq!(outcome.get_headers_set(), 6);
    assert_eq!(outcome.get_headers_removed(), 4);
    assert_eq!(outcome.get_headers_redacted(), 2);

    let resp_headers: &ResponseHeaders = ctx.get_response().get_headers();
    assert_eq!(
        resp_headers.get("X-Service"),
        Some(&VecDeque::from(["gateway".to_owned()]))
    );
    assert!(!resp_headers.contains_key("x-service"));
    assert_eq!(
        resp_headers.get("Content-Security-Policy"),
        Some(&VecDeque::from(["default-src 'self'".to_owned()]))
    );
    assert!(!resp_headers.contains_key("CONTENT-SECURITY-POLICY"));
    assert_eq!(
        resp_headers.get("vary"),
        Some(&VecDeque::from([
            "Origin".to_owned(),
            "Accept-Encoding".to_owned()
        ]))
    );
    assert_eq!(
        resp_headers.get("X-Trace"),
        Some(&VecDeque::from(["hop-1".to_owned()]))
    );
    assert_eq!(
        resp_headers.get("Cache-Control"),
        Some(&VecDeque::from(["no-store".to_owned()]))
    );
    assert_eq!(
        resp_headers.get("X-Keep"),
        Some(&VecDeque::from(["existing".to_owned()]))
    );
    assert!(!resp_headers.contains_key("server"));
    assert!(!resp_headers.contains_key("X-INTERNAL-HOST"));
    assert!(!resp_headers.contains_key("x-internal-ip"));
    assert!(!resp_headers.contains_key("x-upstream-id"));
    assert_eq!(
        resp_headers.get("X-Backend-Id"),
        Some(&VecDeque::from(["up-77".to_owned()]))
    );
    assert_eq!(
        resp_headers.get("x-api-key"),
        Some(&VecDeque::from([
            "***********8888".to_owned(),
            DEFAULT_REDACT_REPLACEMENT.to_owned()
        ]))
    );

    let mut ctx_wire: Context = make_ctx(Method::Get, "/v1/data", 200);
    put_resp_header(&mut ctx_wire, "X-Service", &["old-wire"]);
    put_resp_header(&mut ctx_wire, "Vary", &["Accept-Language"]);
    put_resp_header(&mut ctx_wire, "X-UPSTREAM-ID", &["up-99"]);
    put_resp_header(&mut ctx_wire, "X-API-KEY", &["token-123456"]);
    let outcome2: HeaderTransformOutcome = engine.apply_response(&mut ctx_wire);
    assert!(outcome2.get_transformed());
    assert_eq!(
        ctx_wire.get_response().get_headers().get("X-Service"),
        Some(&VecDeque::from(["gateway".to_owned()]))
    );
    assert_eq!(
        ctx_wire.get_response().get_headers().get("Vary"),
        Some(&VecDeque::from([
            "Accept-Language".to_owned(),
            "Accept-Encoding".to_owned()
        ]))
    );
    assert_eq!(
        ctx_wire.get_response().get_headers().get("X-API-KEY"),
        Some(&VecDeque::from(["********3456".to_owned()]))
    );

    let snap: HeaderTransformMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_resp_transformed(), 2);
}

#[test]
fn test_monitor_mode_does_not_mutate_headers() {
    let config: HeaderTransformConfig = HeaderTransformConfig::default()
        .with_mode(HeaderTransformMode::Monitor)
        .request_set("X-Injected", "yes")
        .request_add("X-Added", "yes")
        .request_set_if_missing("X-Default", "yes")
        .request_remove("X-Drop")
        .request_remove_prefix("X-Int-")
        .request_rename("X-Old", "X-New")
        .request_redact("Authorization", 4)
        .response_remove("Server")
        .response_remove_prefix("X-Debug-")
        .response_redact("X-Secret", 4);
    let engine: HeaderTransformEngine = HeaderTransformEngine::compile(config).unwrap();
    assert_eq!(engine.mode(), HeaderTransformMode::Monitor);

    let mut ctx: Context = make_ctx(Method::Get, "/api/items", 200);
    put_req_header(&mut ctx, "x-drop", &["keep-in-monitor"]);
    put_req_header(&mut ctx, "x-int-a", &["keep"]);
    put_req_header(&mut ctx, "x-old", &["orig"]);
    put_req_header(&mut ctx, "authorization", &["Bearer rawtoken1234"]);
    put_resp_header(&mut ctx, "Server", &["raw-server"]);
    put_resp_header(&mut ctx, "X-Debug-Sql", &["select 1"]);
    put_resp_header(&mut ctx, "X-Secret", &["mysecret9999"]);

    let req_out: HeaderTransformOutcome = engine.apply_request(&mut ctx);
    assert!(req_out.get_transformed());
    assert_eq!(req_out.get_headers_set(), 4);
    assert_eq!(req_out.get_headers_removed(), 3);
    assert_eq!(req_out.get_headers_redacted(), 1);
    assert!(!ctx.get_request().has_header("x-injected"));
    assert!(ctx.get_request().has_header("x-drop"));
    assert!(ctx.get_request().has_header("x-int-a"));
    assert!(ctx.get_request().has_header("x-old"));
    assert_eq!(
        ctx.get_request()
            .try_get_header_front("authorization")
            .as_deref(),
        Some("Bearer rawtoken1234")
    );

    let resp_out: HeaderTransformOutcome = engine.apply_response(&mut ctx);
    assert!(resp_out.get_transformed());
    assert_eq!(resp_out.get_headers_removed(), 2);
    assert_eq!(resp_out.get_headers_redacted(), 1);
    assert!(ctx.get_response().get_headers().contains_key("Server"));
    assert!(ctx.get_response().get_headers().contains_key("X-Debug-Sql"));
    assert_eq!(
        ctx.get_response().get_headers().get("X-Secret"),
        Some(&VecDeque::from(["mysecret9999".to_owned()]))
    );
}

#[test]
fn test_scoping_exemptions_and_large_exact_sets() {
    let mut scope_many_exact: HeaderRuleScope = HeaderRuleScope::default()
        .with_methods_mask(METHOD_MASK_GET | METHOD_MASK_POST)
        .with_exclude_prefix("/api/internal");
    for idx in 0..10 {
        scope_many_exact = scope_many_exact.with_exact_path(format!("/exact/{idx}"));
    }

    let status_class_rule: HeaderTransformRule = HeaderTransformRule::response(HeaderAction::Set {
        name: "X-Err-Class".to_owned(),
        value: "5xx".to_owned(),
    })
    .with_scope(
        HeaderRuleScope::default()
            .with_path_prefix("/api")
            .with_status_class_mask(STATUS_CLASS_5XX),
    );

    let exact_status_rule: HeaderTransformRule = HeaderTransformRule::response(HeaderAction::Set {
        name: "X-Exact-Status".to_owned(),
        value: "matched".to_owned(),
    })
    .with_scope(
        HeaderRuleScope::default()
            .with_status_class_mask(0)
            .with_exact_status(401)
            .with_exact_status(403),
    );

    let exact_and_class_rule: HeaderTransformRule =
        HeaderTransformRule::response(HeaderAction::Set {
            name: "X-Combo".to_owned(),
            value: "yes".to_owned(),
        })
        .with_scope(
            HeaderRuleScope::default()
                .with_status_class_mask(STATUS_CLASS_2XX)
                .with_exact_status(418),
        );

    let small_exact_rule: HeaderTransformRule =
        HeaderTransformRule::request(HeaderAction::Redact {
            name: "X-Custom-Token".to_owned(),
            preserve_last: 0,
            mask_char: '*',
            replacement: Some("[MASKED]".to_owned()),
        })
        .with_scope(HeaderRuleScope::default().with_exact_path("/small/one"));

    let mut cfg: HeaderTransformConfig = HeaderTransformConfig::default()
        .with_rule(small_exact_rule)
        .with_rule(
            HeaderTransformRule::request(HeaderAction::Set {
                name: "X-Exact-Hit".to_owned(),
                value: "1".to_owned(),
            })
            .with_scope(scope_many_exact),
        )
        .with_rule(status_class_rule)
        .with_rule(exact_status_rule)
        .with_rule(exact_and_class_rule)
        .with_exempt_prefix("/health");
    for idx in 0..10 {
        cfg = cfg.with_exempt_path(format!("/skip/{idx}"));
    }

    let engine: HeaderTransformEngine = HeaderTransformEngine::compile(cfg).unwrap();

    let mut exempt_exact_ctx: Context = make_ctx(Method::Get, "/skip/5", 500);
    assert!(engine.apply_request(&mut exempt_exact_ctx).get_skipped());
    assert!(engine.apply_response(&mut exempt_exact_ctx).get_skipped());

    let mut exempt_prefix_ctx: Context = make_ctx(Method::Get, "/health/live", 500);
    assert!(engine.apply_request(&mut exempt_prefix_ctx).get_skipped());
    assert!(engine.apply_response(&mut exempt_prefix_ctx).get_skipped());

    let mut method_miss: Context = make_ctx(Method::Delete, "/exact/3", 200);
    assert!(engine.apply_request(&mut method_miss).get_skipped());

    let mut exact_hit: Context = make_ctx(Method::Get, "/exact/3", 200);
    assert!(engine.apply_request(&mut exact_hit).get_transformed());

    let mut small_hit: Context = make_ctx(Method::Get, "/small/one", 200);
    put_req_header(&mut small_hit, "x-custom-token", &["secret-val"]);
    assert!(engine.apply_request(&mut small_hit).get_transformed());
    assert_eq!(
        small_hit
            .get_request()
            .try_get_header_front("x-custom-token")
            .as_deref(),
        Some("[MASKED]")
    );

    let mut excluded_ctx: Context = make_ctx(Method::Get, "/api/internal/metrics", 200);
    assert!(engine.apply_request(&mut excluded_ctx).get_skipped());

    let mut api_503: Context = make_ctx(Method::Get, "/api/users", 503);
    assert!(engine.apply_response(&mut api_503).get_transformed());
    assert!(
        api_503
            .get_response()
            .get_headers()
            .contains_key("X-Err-Class")
    );
    assert!(
        !api_503
            .get_response()
            .get_headers()
            .contains_key("X-Exact-Status")
    );

    let mut api_200: Context = make_ctx(Method::Get, "/api/users", 200);
    assert!(engine.apply_response(&mut api_200).get_transformed());
    assert!(
        !api_200
            .get_response()
            .get_headers()
            .contains_key("X-Err-Class")
    );
    assert!(api_200.get_response().get_headers().contains_key("X-Combo"));

    let mut status_401: Context = make_ctx(Method::Get, "/other", 401);
    assert!(engine.apply_response(&mut status_401).get_transformed());
    assert!(
        status_401
            .get_response()
            .get_headers()
            .contains_key("X-Exact-Status")
    );

    let mut status_418: Context = make_ctx(Method::Get, "/other", 418);
    assert!(engine.apply_response(&mut status_418).get_transformed());
    assert!(
        status_418
            .get_response()
            .get_headers()
            .contains_key("X-Combo")
    );

    let mut status_404: Context = make_ctx(Method::Get, "/other", 404);
    assert!(engine.apply_response(&mut status_404).get_skipped());
}

#[test]
fn test_plugin_lifecycle_and_hooks() {
    let runtime: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let mut stream: Stream = make_dummy_stream().await;
        let mut uninit_ctx: Context = make_ctx(Method::Get, "/pre-init", 200);

        assert!(!HeaderTransformPlugin::is_initialized());
        assert!(HeaderTransformPlugin::engine().is_none());
        assert!(HeaderTransformPlugin::metrics().is_none());

        assert_eq!(
            RequestHeaderTransformHook::try_handle_sync(&mut stream, &mut uninit_ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            ResponseHeaderTransformHook::try_handle_sync(&mut stream, &mut uninit_ctx),
            Some(Status::Continue)
        );
        let req_hook_pre: RequestHeaderTransformHook =
            RequestHeaderTransformHook::new(&mut stream, &mut uninit_ctx).await;
        assert_eq!(
            req_hook_pre.handle(&mut stream, &mut uninit_ctx).await,
            Status::Continue
        );
        let resp_hook_pre: ResponseHeaderTransformHook =
            ResponseHeaderTransformHook::new(&mut stream, &mut uninit_ctx).await;
        assert_eq!(
            resp_hook_pre.handle(&mut stream, &mut uninit_ctx).await,
            Status::Continue
        );

        let config: HeaderTransformConfig = HeaderTransformConfig::default()
            .request_set("X-Edge-Normalized", "true")
            .response_set("X-Response-Transformed", "true")
            .with_exempt_path("/ready");
        let engine: HeaderTransformEngine = HeaderTransformPlugin::init(config.clone()).unwrap();
        assert!(HeaderTransformPlugin::is_initialized());
        assert!(HeaderTransformPlugin::engine().is_some());

        let second: Result<HeaderTransformEngine, HeaderTransformError> =
            HeaderTransformPlugin::init(config);
        assert_eq!(second.err(), Some(HeaderTransformError::AlreadyInitialized));

        let mut ctx: Context = make_ctx(Method::Get, "/app", 200);
        assert_eq!(
            RequestHeaderTransformHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            ctx.get_request()
                .try_get_header_front("x-edge-normalized")
                .as_deref(),
            Some("true")
        );
        assert_eq!(
            ResponseHeaderTransformHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            ctx.get_response()
                .get_headers()
                .get("X-Response-Transformed"),
            Some(&VecDeque::from(["true".to_owned()]))
        );

        let mut async_ctx: Context = make_ctx(Method::Get, "/async", 200);
        let req_hook: RequestHeaderTransformHook =
            RequestHeaderTransformHook::new(&mut stream, &mut async_ctx).await;
        assert_eq!(
            req_hook.handle(&mut stream, &mut async_ctx).await,
            Status::Continue
        );
        let resp_hook: ResponseHeaderTransformHook =
            ResponseHeaderTransformHook::new(&mut stream, &mut async_ctx).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut async_ctx).await,
            Status::Continue
        );

        let snap: HeaderTransformMetricsSnapshot = HeaderTransformPlugin::metrics().unwrap();
        assert_eq!(snap.get_req_transformed(), 2);
        assert_eq!(snap.get_resp_transformed(), 2);
        assert_eq!(engine.metrics().get_headers_set(), 4);
        let long_path: String = format!("/api/{}", "x".repeat(300));
        let mut long_ctx: Context = make_ctx(Method::Get, &long_path, 200);
        let long_req_out: HeaderTransformOutcome = engine.apply_request(&mut long_ctx);
        let long_resp_out: HeaderTransformOutcome = engine.apply_response(&mut long_ctx);
        assert!(long_req_out.get_transformed());
        assert!(long_resp_out.get_transformed());
    });
}

#[test]
fn test_simd_tail_and_large_header_map_actions() {
    assert!(is_valid_header_name_simd("X-Exactly-16-Chr"));
    assert!(is_valid_header_name_simd("X-Twenty-Byte-Header"));
    assert!(is_valid_header_name_simd(
        "X-ThirtyTwo-Byte-Header-Name-012"
    ));
    assert!(!is_valid_header_name_simd("X-Twenty-Byte-Heade "));
    assert!(is_valid_header_value_simd(b"0123456789abcdef"));
    assert!(is_valid_header_value_simd(b"0123456789abcdef0123"));
    assert!(is_valid_header_value_simd(
        b"0123456789abcdef0123456789abcdef"
    ));
    assert!(!is_valid_header_value_simd(b"0123456789abcdef012\r"));

    let cfg: HeaderTransformConfig = HeaderTransformConfig::default()
        .with_rule(HeaderTransformRule::request(HeaderAction::Set {
            name: "X-Target".to_owned(),
            value: "v2".to_owned(),
        }))
        .with_rule(HeaderTransformRule::request(HeaderAction::Add {
            name: "X-Add-Req".to_owned(),
            value: "a2".to_owned(),
        }))
        .with_rule(HeaderTransformRule::request(HeaderAction::SetIfMissing {
            name: "X-Miss-Req".to_owned(),
            value: "m1".to_owned(),
        }))
        .with_rule(HeaderTransformRule::response(HeaderAction::Set {
            name: "X-Resp-Set".to_owned(),
            value: "rs2".to_owned(),
        }))
        .with_rule(HeaderTransformRule::response(HeaderAction::Add {
            name: "X-Resp-Add".to_owned(),
            value: "ra2".to_owned(),
        }))
        .with_rule(HeaderTransformRule::response(HeaderAction::SetIfMissing {
            name: "X-Resp-Miss".to_owned(),
            value: "rm1".to_owned(),
        }));
    let engine: HeaderTransformEngine = HeaderTransformEngine::compile(cfg).unwrap();

    let mut ctx_large: Context = make_ctx(Method::Get, "/large", 200);
    for i in 0..8usize {
        put_req_header(&mut ctx_large, &format!("x-extra-{i}"), &["v"]);
        ctx_large
            .get_mut_response()
            .set_header(format!("X-Extra-{i}"), "v");
    }
    ctx_large
        .get_mut_request()
        .get_mut_headers()
        .insert("x-target".to_owned(), VecDeque::new());
    put_req_header(&mut ctx_large, "x-add-req", &["a1"]);
    put_req_header(&mut ctx_large, "x-miss-req", &["existing"]);
    ctx_large.get_mut_response().set_header("x-resp-add", "ra1");
    ctx_large
        .get_mut_response()
        .set_header("X-Resp-Miss", "existing");
    assert!(engine.apply_request(&mut ctx_large).get_transformed());
    assert!(engine.apply_response(&mut ctx_large).get_transformed());

    let mut ctx_large_miss: Context = make_ctx(Method::Get, "/large-miss", 200);
    for i in 0..8usize {
        put_req_header(&mut ctx_large_miss, &format!("x-other-{i}"), &["v"]);
        ctx_large_miss
            .get_mut_response()
            .set_header(format!("X-Other-{i}"), "v");
    }
    ctx_large_miss
        .get_mut_response()
        .set_header("x-RESP-add", "ra-ci");
    ctx_large_miss
        .get_mut_response()
        .set_header("x-RESP-miss", "rm-ci");
    assert!(engine.apply_request(&mut ctx_large_miss).get_transformed());
    assert!(engine.apply_response(&mut ctx_large_miss).get_transformed());

    let mut ctx_large_wire: Context = make_ctx(Method::Get, "/large-wire", 200);
    for i in 0..8usize {
        ctx_large_wire
            .get_mut_response()
            .set_header(format!("X-Other-{i}"), "v");
    }
    ctx_large_wire
        .get_mut_response()
        .set_header("X-Resp-Add", "ra-wire");
    ctx_large_wire
        .get_mut_response()
        .set_header("x-resp-miss", "rm-lower");
    assert!(engine.apply_response(&mut ctx_large_wire).get_transformed());

    let mut ctx_large_none: Context = make_ctx(Method::Get, "/large-none", 200);
    for i in 0..8usize {
        ctx_large_none
            .get_mut_response()
            .set_header(format!("X-Other-{i}"), "v");
    }
    assert!(engine.apply_response(&mut ctx_large_none).get_transformed());

    let mut ctx_small_empty_deq: Context = make_ctx(Method::Get, "/small-empty", 200);
    ctx_small_empty_deq
        .get_mut_request()
        .get_mut_headers()
        .insert("x-target".to_owned(), VecDeque::from(["v1".to_owned()]));
    assert!(
        engine
            .apply_request(&mut ctx_small_empty_deq)
            .get_transformed()
    );

    let mut ctx_empty_both: Context = make_ctx(Method::Get, "/empty-both", 200);
    assert!(engine.apply_request(&mut ctx_empty_both).get_transformed());
    assert!(engine.apply_response(&mut ctx_empty_both).get_transformed());

    let mut ctx_small_hits: Context = make_ctx(Method::Get, "/small-hits", 200);
    put_req_header(&mut ctx_small_hits, "x-add-req", &["a0"]);
    put_req_header(&mut ctx_small_hits, "x-miss-req", &["m0"]);
    ctx_small_hits
        .get_mut_response()
        .set_header("X-Resp-Add", "ra0");
    ctx_small_hits
        .get_mut_response()
        .set_header("X-Resp-Miss", "rm0");
    assert!(engine.apply_request(&mut ctx_small_hits).get_transformed());
    assert!(engine.apply_response(&mut ctx_small_hits).get_transformed());

    let mut ctx_small_resp_miss: Context = make_ctx(Method::Get, "/small-resp-miss", 200);
    put_req_header(&mut ctx_small_resp_miss, "x-unrelated", &["u"]);
    ctx_small_resp_miss
        .get_mut_response()
        .set_header("X-Unrelated", "u");
    assert!(
        engine
            .apply_request(&mut ctx_small_resp_miss)
            .get_transformed()
    );
    assert!(
        engine
            .apply_response(&mut ctx_small_resp_miss)
            .get_transformed()
    );

    let mut empty_map: RequestHeaders = RequestHeaders::default();
    assert!(!has_matching_header_key(
        &empty_map, "x-miss", "X-Miss", true
    ));
    assert!(find_matching_header_mut(&mut empty_map, "x-add", "X-Add", true).is_none());

    assert_eq!(redact_header_value("secret", 0, '*', &None), "[REDACTED]");
    assert_eq!(redact_header_value("ab", 4, '*', &None), "[REDACTED]");
    assert_eq!(redact_header_value("abcdef", 2, '*', &None), "****ef");
    assert_eq!(redact_header_value("秘密1234", 4, '*', &None), "**1234");
    assert_eq!(redact_header_value("秘密", 4, '*', &None), "[REDACTED]");

    let root_ht: HeaderTransformEngine = HeaderTransformEngine::compile(
        HeaderTransformConfig::default()
            .with_exempt_prefix("/")
            .with_rule(
                HeaderTransformRule::request(HeaderAction::Set {
                    name: "x-a".to_owned(),
                    value: "1".to_owned(),
                })
                .with_scope(HeaderRuleScope::default().with_path_prefix("/")),
            ),
    )
    .unwrap();
    let mut ctx_re: Context = Context::default();
    ctx_re.get_mut_request().set_path("/x".to_owned());
    assert!(root_ht.apply_request(&mut ctx_re).get_skipped());

    let scoped_ht: HeaderTransformEngine = HeaderTransformEngine::compile(
        HeaderTransformConfig::default()
            .with_exempt_path("/healthz")
            .with_rule(
                HeaderTransformRule::request(HeaderAction::Set {
                    name: "x-req".to_owned(),
                    value: "1".to_owned(),
                })
                .with_scope(
                    HeaderRuleScope::default()
                        .with_path_prefix("/api")
                        .with_exclude_prefix("/api/internal"),
                ),
            )
            .with_rule(
                HeaderTransformRule::response(HeaderAction::Set {
                    name: "X-Resp".to_owned(),
                    value: "1".to_owned(),
                })
                .with_scope(HeaderRuleScope::default().with_path_prefix("/api")),
            ),
    )
    .unwrap();
    let mut ctx_long_scoped: Context = Context::default();
    ctx_long_scoped
        .get_mut_request()
        .set_path(format!("/api/{}", "z".repeat(280)));
    ctx_long_scoped.get_mut_response().set_status_code(200);
    assert!(
        scoped_ht
            .apply_request(&mut ctx_long_scoped)
            .get_transformed()
    );
    assert!(
        scoped_ht
            .apply_response(&mut ctx_long_scoped)
            .get_transformed()
    );

    let mut ctx_root_miss: Context = Context::default();
    ctx_root_miss.get_mut_request().set_path("/".to_owned());
    ctx_root_miss.get_mut_response().set_status_code(200);
    assert!(scoped_ht.apply_request(&mut ctx_root_miss).get_skipped());
    ctx_root_miss.get_mut_request().set_path("/zzz".to_owned());
    assert!(scoped_ht.apply_request(&mut ctx_root_miss).get_skipped());

    let root_excl_scope: HeaderTransformEngine = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().with_rule(
            HeaderTransformRule::request(HeaderAction::Set {
                name: "x-a".to_owned(),
                value: "1".to_owned(),
            })
            .with_scope(HeaderRuleScope::default().with_exclude_prefix("/")),
        ),
    )
    .unwrap();
    let mut ctx_rx: Context = Context::default();
    ctx_rx.get_mut_request().set_path("/x".to_owned());
    assert!(root_excl_scope.apply_request(&mut ctx_rx).get_skipped());

    let mut small_map_same_len: RequestHeaders = RequestHeaders::default();
    small_map_same_len.insert("x-mis1".to_owned(), VecDeque::from(["1".to_owned()]));
    small_map_same_len.insert("x-ad1".to_owned(), VecDeque::from(["1".to_owned()]));
    assert!(!has_matching_header_key(
        &small_map_same_len,
        "x-miss",
        "X-Miss",
        true
    ));
    assert!(find_matching_header_mut(&mut small_map_same_len, "x-add", "X-Add", true).is_none());

    let excl_only_scope: HeaderTransformEngine = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().with_rule(
            HeaderTransformRule::request(HeaderAction::Set {
                name: "x-eo".to_owned(),
                value: "1".to_owned(),
            })
            .with_scope(HeaderRuleScope::default().with_exclude_prefix("/admin")),
        ),
    )
    .unwrap();
    let mut ctx_eo: Context = Context::default();
    ctx_eo.get_mut_request().set_path("/public".to_owned());
    assert!(excl_only_scope.apply_request(&mut ctx_eo).get_transformed());

    let root_inc_scope: HeaderTransformEngine = HeaderTransformEngine::compile(
        HeaderTransformConfig::default().with_rule(
            HeaderTransformRule::request(HeaderAction::Set {
                name: "x-a".to_owned(),
                value: "1".to_owned(),
            })
            .with_scope(HeaderRuleScope::default().with_path_prefix("/")),
        ),
    )
    .unwrap();
    assert!(root_inc_scope.apply_request(&mut ctx_rx).get_transformed());

    assert!(!status_bitset_contains(&[u64::MAX; 8], 99));
    assert!(!status_bitset_contains(&[u64::MAX; 8], 600));
    let mut red_zero: String = "secret".to_owned();
    redact_header_value_in_place(&mut red_zero, 0, '*', &None);
    assert_eq!(red_zero, DEFAULT_REDACT_REPLACEMENT);
    let mut red_utf8: String = "héllo1234".to_owned();
    redact_header_value_in_place(&mut red_utf8, 4, '*', &None);
    assert_eq!(red_utf8, "*****1234");

    let mut big_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        big_hdrs.insert(format!("x-pad-{i:02}"), VecDeque::from(["v".to_owned()]));
    }
    big_hdrs.insert("X-Wire-Only".to_owned(), VecDeque::from(["w".to_owned()]));
    big_hdrs.insert("X-Mixed-Case".to_owned(), VecDeque::from(["m".to_owned()]));
    assert!(has_matching_header_key(
        &big_hdrs, "x-pad-00", "X-Pad-00", true
    ));
    assert!(!has_matching_header_key(
        &big_hdrs, "x-nope", "X-Nope", true
    ));
    assert!(has_matching_header_key(
        &big_hdrs,
        "x-wire-only",
        "X-Wire-Only",
        false
    ));
    assert!(has_matching_header_key(
        &big_hdrs,
        "x-mixed-case",
        "X-Other-Case",
        false
    ));
    assert!(!has_matching_header_key(
        &big_hdrs, "x-absent", "X-Absent", false
    ));
    assert!(find_matching_header_mut(&mut big_hdrs, "x-pad-00", "X-Pad-00", true).is_some());
    assert!(find_matching_header_mut(&mut big_hdrs, "x-pad-00", "X-Pad-00", false).is_some());
    assert!(find_matching_header_mut(&mut big_hdrs, "x-wire-only", "X-Wire-Only", false).is_some());
    assert!(
        find_matching_header_mut(&mut big_hdrs, "x-mixed-case", "X-Other-Case", false).is_some()
    );
    assert!(find_matching_header_mut(&mut big_hdrs, "x-absent", "X-Absent", false).is_none());

    let mut resp_multi: RequestHeaders = RequestHeaders::default();
    resp_multi.insert(
        "X-Multi".to_owned(),
        VecDeque::from(["a".to_owned(), "b".to_owned()]),
    );
    resp_multi.insert("X-Empty".to_owned(), VecDeque::new());
    let set_multi: CompiledAction = CompiledAction::Set {
        lower_name: "x-multi".to_owned(),
        wire_name: "X-Multi".to_owned(),
        value: "c".to_owned(),
    };
    assert_eq!(
        apply_compiled_action(&mut resp_multi, &set_multi, false, true),
        (1, 0, 0)
    );
    let set_empty: CompiledAction = CompiledAction::Set {
        lower_name: "x-empty".to_owned(),
        wire_name: "X-Empty".to_owned(),
        value: "d".to_owned(),
    };
    assert_eq!(
        apply_compiled_action(&mut resp_multi, &set_empty, false, true),
        (1, 0, 0)
    );
    let mut req_empty_dq: RequestHeaders = RequestHeaders::default();
    req_empty_dq.insert("x-e".to_owned(), VecDeque::new());
    let set_req_e: CompiledAction = CompiledAction::Set {
        lower_name: "x-e".to_owned(),
        wire_name: "X-E".to_owned(),
        value: "1".to_owned(),
    };
    assert_eq!(
        apply_compiled_action(&mut req_empty_dq, &set_req_e, true, true),
        (1, 0, 0)
    );

    let mut empty_map: RequestHeaders = RequestHeaders::default();
    let rm_act: CompiledAction = CompiledAction::Remove {
        lower_name: "x-rm".to_owned(),
    };
    let rmp_act: CompiledAction = CompiledAction::RemovePrefix {
        lower_prefix: "x-".to_owned(),
    };
    let ren_act: CompiledAction = CompiledAction::Rename {
        from_lower: "x-from".to_owned(),
        to_lower: "x-to".to_owned(),
        to_wire: "X-To".to_owned(),
    };
    assert_eq!(
        apply_compiled_action(&mut empty_map, &rm_act, true, true),
        (0, 0, 0)
    );
    assert_eq!(
        apply_compiled_action(&mut empty_map, &rmp_act, true, true),
        (0, 0, 0)
    );
    assert_eq!(
        apply_compiled_action(&mut empty_map, &ren_act, true, true),
        (0, 0, 0)
    );
    let mut mon_map: RequestHeaders = RequestHeaders::default();
    mon_map.insert("x-rm".to_owned(), VecDeque::from(["1".to_owned()]));
    mon_map.insert("x-from".to_owned(), VecDeque::from(["1".to_owned()]));
    assert_eq!(
        apply_compiled_action(&mut mon_map, &rm_act, true, false),
        (0, 1, 0)
    );
    assert_eq!(
        apply_compiled_action(&mut mon_map, &ren_act, true, false),
        (1, 1, 0)
    );
    let mut mon_miss: RequestHeaders = RequestHeaders::default();
    mon_miss.insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    assert_eq!(
        apply_compiled_action(&mut mon_miss, &rm_act, true, false),
        (0, 0, 0)
    );
    assert_eq!(
        apply_compiled_action(&mut mon_miss, &ren_act, true, false),
        (0, 0, 0)
    );

    let method_scoped_eng: HeaderTransformEngine = HeaderTransformEngine::compile(
        HeaderTransformConfig::default()
            .with_rule(
                HeaderTransformRule::request(HeaderAction::Set {
                    name: "x-post".to_owned(),
                    value: "1".to_owned(),
                })
                .with_scope(HeaderRuleScope::default().with_methods_mask(METHOD_MASK_POST)),
            )
            .with_rule(
                HeaderTransformRule::response(HeaderAction::Set {
                    name: "x-ok".to_owned(),
                    value: "1".to_owned(),
                })
                .with_scope(
                    HeaderRuleScope::default()
                        .with_methods_mask(METHOD_MASK_POST)
                        .with_status_class_mask(0)
                        .with_exact_status(201),
                ),
            )
            .with_rule(
                HeaderTransformRule::response(HeaderAction::Set {
                    name: "x-get".to_owned(),
                    value: "1".to_owned(),
                })
                .with_scope(
                    HeaderRuleScope::default()
                        .with_methods_mask(METHOD_MASK_GET)
                        .with_status_class_mask(0)
                        .with_exact_status(200),
                ),
            ),
    )
    .unwrap();
    let mut ctx_m: Context = Context::default();
    ctx_m.get_mut_request().set_method(Method::Get);
    ctx_m.get_mut_request().set_path("/test".to_owned());
    ctx_m.get_mut_response().set_status_code(201);
    assert!(method_scoped_eng.apply_request(&mut ctx_m).get_skipped());
    assert!(method_scoped_eng.apply_response(&mut ctx_m).get_skipped());
    ctx_m.get_mut_response().set_status_code(200);
    assert!(
        method_scoped_eng
            .apply_response(&mut ctx_m)
            .get_transformed()
    );
    ctx_m.get_mut_request().set_method(Method::Delete);
    assert!(method_scoped_eng.apply_response(&mut ctx_m).get_skipped());

    let set_big: CompiledAction = CompiledAction::Set {
        lower_name: "x-pad-00".to_owned(),
        wire_name: "X-Pad-00".to_owned(),
        value: "updated".to_owned(),
    };
    assert_eq!(
        apply_compiled_action(&mut big_hdrs, &set_big, true, true),
        (1, 0, 0)
    );
    let ren_miss_resp: CompiledAction = CompiledAction::Rename {
        from_lower: "x-no-such".to_owned(),
        to_lower: "x-dst".to_owned(),
        to_wire: "X-Dst".to_owned(),
    };
    assert_eq!(
        apply_compiled_action(&mut big_hdrs, &ren_miss_resp, false, true),
        (0, 0, 0)
    );
    let ren_mon_resp: CompiledAction = CompiledAction::Rename {
        from_lower: "x-wire-only".to_owned(),
        to_lower: "x-dst".to_owned(),
        to_wire: "X-Dst".to_owned(),
    };
    assert_eq!(
        apply_compiled_action(&mut big_hdrs, &ren_mon_resp, false, false),
        (1, 1, 0)
    );
}
