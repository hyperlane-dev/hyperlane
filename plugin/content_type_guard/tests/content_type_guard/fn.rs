use super::*;

async fn make_test_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server, RequestConfig::default(), false);
    (stream, client)
}

fn make_ctx(method: Method, path: &str, content_type: Option<&str>) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_method(method);
    ctx.get_mut_request().set_path(path.to_owned());
    ctx.get_mut_request().set_version(HttpVersion::Http1_1);
    if let Some(ct) = content_type {
        let mut values: VecDeque<String> = VecDeque::with_capacity(1);
        values.push_back(ct.to_owned());
        let _: Option<VecDeque<String>> = ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(CONTENT_TYPE.to_owned(), values);
    }
    ctx
}

fn set_req_header(ctx: &mut Context, name: &str, value: &str) {
    let mut values: VecDeque<String> = VecDeque::with_capacity(1);
    values.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(name.to_owned(), values);
}

fn response_header_value(ctx: &Context, name: &str) -> Option<String> {
    ctx.get_response()
        .get_headers()
        .get(name)
        .and_then(|vals: &VecDeque<String>| vals.front())
        .cloned()
}

#[test]
fn test_enums_errors_and_presets() {
    assert!(!ContentTypeGuardOutcome::Allowed.is_rejected());
    assert!(!ContentTypeGuardOutcome::Bypassed.is_rejected());
    assert!(ContentTypeGuardOutcome::RejectedMissing.is_rejected());
    assert!(ContentTypeGuardOutcome::RejectedMalformed.is_rejected());
    assert!(ContentTypeGuardOutcome::RejectedUnsupportedMediaType.is_rejected());
    assert!(ContentTypeGuardOutcome::RejectedCharset.is_rejected());

    let e1: ContentTypeGuardError = ContentTypeGuardError::InvalidPath("bad".to_owned());
    assert!(e1.to_string().contains("bad"));
    let e2: ContentTypeGuardError = ContentTypeGuardError::InvalidMediaType("badmt".to_owned());
    assert!(e2.to_string().contains("badmt"));
    let e3: ContentTypeGuardError = ContentTypeGuardError::InvalidCharset("badcs".to_owned());
    assert!(e3.to_string().contains("badcs"));
    let e4: ContentTypeGuardError =
        ContentTypeGuardError::InvalidDefaultResponseContentType("badct".to_owned());
    assert!(e4.to_string().contains("badct"));
    let e5: ContentTypeGuardError = ContentTypeGuardError::DuplicateRule("/dup".to_owned());
    assert!(e5.to_string().contains("/dup"));
    let e6: ContentTypeGuardError = ContentTypeGuardError::AlreadyInitialized;
    assert!(e6.to_string().contains("already initialized"));

    let def_pol: ContentTypeGuardPolicy = ContentTypeGuardPolicy::default();
    assert_eq!(
        def_pol,
        ContentTypeGuardPolicy::from_preset(ContentTypeGuardPreset::JsonApiStrict)
    );
    assert_eq!(def_pol.get_enforced_methods(), METHOD_MASK_BODY_BEARING);
    assert!(!def_pol.get_allow_empty_body());
    assert!(def_pol.get_reject_malformed());
    assert!(def_pol.get_emit_accept_post());
    assert!(def_pol.get_emit_nosniff());

    let web_pol: ContentTypeGuardPolicy =
        ContentTypeGuardPolicy::from_preset(ContentTypeGuardPreset::WebFormAndJson);
    assert_eq!(web_pol.get_allowed_types().len(), 3);
    assert!(web_pol.get_allow_empty_body());

    let nosniff_pol: ContentTypeGuardPolicy =
        ContentTypeGuardPolicy::from_preset(ContentTypeGuardPreset::NoSniffOnly);
    assert_eq!(nosniff_pol.get_enforced_methods(), 0);
    assert!(nosniff_pol.get_emit_nosniff());

    let disabled_pol: ContentTypeGuardPolicy =
        ContentTypeGuardPolicy::from_preset(ContentTypeGuardPreset::Disabled);
    assert_eq!(disabled_pol.get_enforced_methods(), 0);
    assert!(!disabled_pol.get_emit_nosniff());

    let def_cfg: ContentTypeGuardConfig = ContentTypeGuardConfig::default();
    assert_eq!(
        def_cfg,
        ContentTypeGuardConfig::from_preset(ContentTypeGuardPreset::JsonApiStrict)
    );
    assert!(def_cfg.get_skip_if_present());
}

#[test]
fn test_parse_content_type_simd_and_quoted_params() {
    let basic: ParsedMediaType =
        ContentTypeGuardEngine::parse_content_type("  Application/JSON \t").unwrap();
    assert_eq!(basic.get_media_type(), "application/json");
    assert_eq!(basic.get_kind(), "application");
    assert_eq!(basic.get_subtype(), "json");
    assert!(basic.try_get_charset().is_none());
    assert!(basic.try_get_boundary().is_none());

    let long_valid: ParsedMediaType = ContentTypeGuardEngine::parse_content_type(
        "APPLICATION/VND.HYPERLANE.VERY-LONG-SUBTYPE+JSON; CHARSET=\"UTF-8\"; Boundary=\"AbC;\\DeF\\t123\"; custom=val_1",
    )
    .unwrap();
    assert_eq!(
        long_valid.get_media_type(),
        "application/vnd.hyperlane.very-long-subtype+json"
    );
    assert_eq!(long_valid.try_get_charset().as_deref(), Some("utf-8"));
    assert_eq!(
        long_valid.try_get_boundary().as_deref(),
        Some("AbC;DeFt123")
    );

    let long_special_tchar: ParsedMediaType = ContentTypeGuardEngine::parse_content_type(
        "application/vnd_custom!#$%&'*+-.^_`|~0123456789; charset=\"UTF-8\\t\"; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW",
    )
    .unwrap();
    assert_eq!(long_special_tchar.get_kind(), "application");
    assert_eq!(
        long_special_tchar.try_get_charset().as_deref(),
        Some("utf-8t")
    );
    assert_eq!(
        long_special_tchar.try_get_boundary().as_deref(),
        Some("----WebKitFormBoundary7MA4YWxkTrZu0gW")
    );

    let quoted_tab: ParsedMediaType =
        ContentTypeGuardEngine::parse_content_type("text/plain; boundary=\"a\tb\\\t\"").unwrap();
    assert_eq!(quoted_tab.try_get_boundary().as_deref(), Some("a\tb\t"));

    let long_no_semi: ParsedMediaType = ContentTypeGuardEngine::parse_content_type(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    .unwrap();
    assert_eq!(
        long_no_semi.get_subtype(),
        "vnd.openxmlformats-officedocument.wordprocessingml.document"
    );

    assert!(ContentTypeGuardEngine::parse_content_type("").is_none());
    assert!(ContentTypeGuardEngine::parse_content_type("   \t  ").is_none());
    let oversized: String = format!("application/{}", "a".repeat(MAX_CONTENT_TYPE_HEADER_LEN));
    assert!(ContentTypeGuardEngine::parse_content_type(&oversized).is_none());
    assert!(ContentTypeGuardEngine::parse_content_type("applicationjson").is_none());
    assert!(ContentTypeGuardEngine::parse_content_type("0123456789abcdef0123456789").is_none());
    assert!(ContentTypeGuardEngine::parse_content_type("/json").is_none());
    assert!(ContentTypeGuardEngine::parse_content_type("application/").is_none());
    assert!(ContentTypeGuardEngine::parse_content_type("bad type/json").is_none());
    assert!(ContentTypeGuardEngine::parse_content_type("application/bad type").is_none());
    assert!(
        ContentTypeGuardEngine::parse_content_type("application/0123456789abcde bad").is_none()
    );
    assert!(
        ContentTypeGuardEngine::parse_content_type("application/0123456789abcdef bad").is_none()
    );
    assert!(ContentTypeGuardEngine::parse_content_type("0123456789abcdef bad/json").is_none());
    assert!(ContentTypeGuardEngine::parse_content_type("application/json;").is_none());
    assert!(ContentTypeGuardEngine::parse_content_type("application/json;   ").is_none());
    assert!(
        ContentTypeGuardEngine::parse_content_type("application/json; ; charset=utf-8").is_none()
    );
    assert!(
        ContentTypeGuardEngine::parse_content_type("application/json; charset=utf-8;").is_none()
    );
    assert!(
        ContentTypeGuardEngine::parse_content_type("application/json; charset=\"a\\\"").is_none()
    );
    assert!(ContentTypeGuardEngine::parse_content_type("application/json; charset").is_none());
    assert!(ContentTypeGuardEngine::parse_content_type("application/json; =utf-8").is_none());
    assert!(ContentTypeGuardEngine::parse_content_type("application/json; bad name=1").is_none());
    assert!(ContentTypeGuardEngine::parse_content_type("application/json; charset=").is_none());
    assert!(ContentTypeGuardEngine::parse_content_type("application/json; charset=\"\"").is_none());
    assert!(ContentTypeGuardEngine::parse_content_type("application/json; charset=\"").is_none());
    assert!(
        ContentTypeGuardEngine::parse_content_type("application/json; charset=\"utf-8").is_none()
    );
    assert!(
        ContentTypeGuardEngine::parse_content_type("application/json; charset=\"utf-8\\").is_none()
    );
    assert!(
        ContentTypeGuardEngine::parse_content_type("application/json; charset=\"a\\\x01\"")
            .is_none()
    );
    assert!(
        ContentTypeGuardEngine::parse_content_type("application/json; charset=\"a\\\x7f\"")
            .is_none()
    );
    assert!(
        ContentTypeGuardEngine::parse_content_type("application/json; charset=\"a\"b\"").is_none()
    );
    assert!(
        ContentTypeGuardEngine::parse_content_type("application/json; charset=\"a\x01b\"")
            .is_none()
    );
    assert!(
        ContentTypeGuardEngine::parse_content_type("application/json; charset=\"a\x7fb\"")
            .is_none()
    );
    assert!(
        ContentTypeGuardEngine::parse_content_type("application/json; charset=utf 8").is_none()
    );
    assert!(
        ContentTypeGuardEngine::parse_content_type("application/json; charset=\"UTF-8\\A\"")
            .is_some()
    );
}

#[test]
fn test_compile_validation_and_path_matching() {
    assert!(matches!(
        ContentTypeGuardEngine::compile(
            ContentTypeGuardConfig::default()
                .with_exact_rule("", ContentTypeGuardPolicy::default())
        ),
        Err(ContentTypeGuardError::InvalidPath(_))
    ));
    assert!(matches!(
        ContentTypeGuardEngine::compile(
            ContentTypeGuardConfig::default()
                .with_exact_rule("no-slash", ContentTypeGuardPolicy::default())
        ),
        Err(ContentTypeGuardError::InvalidPath(_))
    ));
    assert!(matches!(
        ContentTypeGuardEngine::compile(
            ContentTypeGuardConfig::default()
                .with_exact_rule("/bad path", ContentTypeGuardPolicy::default())
        ),
        Err(ContentTypeGuardError::InvalidPath(_))
    ));
    assert!(matches!(
        ContentTypeGuardEngine::compile(
            ContentTypeGuardConfig::default()
                .with_exact_rule("/bad\x7f", ContentTypeGuardPolicy::default())
        ),
        Err(ContentTypeGuardError::InvalidPath(_))
    ));
    assert!(matches!(
        ContentTypeGuardEngine::compile(
            ContentTypeGuardConfig::default()
                .with_exact_rule("/api", ContentTypeGuardPolicy::default())
                .with_exact_rule("/api/", ContentTypeGuardPolicy::default())
        ),
        Err(ContentTypeGuardError::DuplicateRule(_))
    ));
    assert!(matches!(
        ContentTypeGuardEngine::compile(
            ContentTypeGuardConfig::default()
                .with_prefix_rule("/api", ContentTypeGuardPolicy::default())
                .with_prefix_rule("/api/", ContentTypeGuardPolicy::default())
        ),
        Err(ContentTypeGuardError::DuplicateRule(_))
    ));
    assert!(matches!(
        ContentTypeGuardEngine::compile(ContentTypeGuardConfig::default().with_default_policy(
            ContentTypeGuardPolicy::default().with_allowed_types(["not-a-mime"])
        )),
        Err(ContentTypeGuardError::InvalidMediaType(_))
    ));
    assert!(matches!(
        ContentTypeGuardEngine::compile(ContentTypeGuardConfig::default().with_default_policy(
            ContentTypeGuardPolicy::default().with_allowed_types(["bad type/json"])
        )),
        Err(ContentTypeGuardError::InvalidMediaType(_))
    ));
    assert!(matches!(
        ContentTypeGuardEngine::compile(
            ContentTypeGuardConfig::default()
                .with_default_policy(ContentTypeGuardPolicy::default().with_allowed_types(["*/*"]))
        ),
        Err(ContentTypeGuardError::InvalidMediaType(_))
    ));
    assert!(matches!(
        ContentTypeGuardEngine::compile(ContentTypeGuardConfig::default().with_default_policy(
            ContentTypeGuardPolicy::default().with_allowed_types(["application/bad type"])
        )),
        Err(ContentTypeGuardError::InvalidMediaType(_))
    ));
    assert!(matches!(
        ContentTypeGuardEngine::compile(ContentTypeGuardConfig::default().with_default_policy(
            ContentTypeGuardPolicy::default().with_denied_types(["bad/ type"])
        )),
        Err(ContentTypeGuardError::InvalidMediaType(_))
    ));
    assert!(matches!(
        ContentTypeGuardEngine::compile(ContentTypeGuardConfig::default().with_default_policy(
            ContentTypeGuardPolicy::default().with_required_charset("bad cs")
        )),
        Err(ContentTypeGuardError::InvalidCharset(_))
    ));
    assert!(matches!(
        ContentTypeGuardEngine::compile(ContentTypeGuardConfig::default().with_default_policy(
            ContentTypeGuardPolicy::default().with_default_response_content_type("not-valid")
        )),
        Err(ContentTypeGuardError::InvalidDefaultResponseContentType(_))
    ));
    assert!(matches!(
        ContentTypeGuardEngine::compile(ContentTypeGuardConfig::default().with_exact_rule(
            "/bad-exact",
            ContentTypeGuardPolicy::default().with_required_charset("bad cs"),
        )),
        Err(ContentTypeGuardError::InvalidCharset(_))
    ));
    assert!(matches!(
        ContentTypeGuardEngine::compile(ContentTypeGuardConfig::default().with_prefix_rule(
            "/bad-prefix",
            ContentTypeGuardPolicy::default().with_required_charset("bad cs"),
        )),
        Err(ContentTypeGuardError::InvalidCharset(_))
    ));

    let cfg: ContentTypeGuardConfig =
        ContentTypeGuardConfig::from_preset(ContentTypeGuardPreset::NoSniffOnly)
            .with_prefix_rule(
                "/",
                ContentTypeGuardPolicy::from_preset(ContentTypeGuardPreset::Disabled),
            )
            .with_prefix_rule(
                "/api",
                ContentTypeGuardPolicy::from_preset(ContentTypeGuardPreset::JsonApiStrict),
            )
            .with_prefix_rule(
                "/api/v2",
                ContentTypeGuardPolicy::from_preset(ContentTypeGuardPreset::WebFormAndJson),
            )
            .with_exact_rule(
                "/api/v2/strict",
                ContentTypeGuardPolicy::from_preset(ContentTypeGuardPreset::JsonApiStrict)
                    .with_required_charset(CHARSET_UTF8),
            );
    let engine: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(cfg).unwrap();

    let mut ctx_root: Context = make_ctx(Method::Post, "/", None);
    assert_eq!(engine.evaluate_request(&mut ctx_root), Ok(Status::Continue));
    assert!(
        ContentTypeGuardPlugin::get_decision_with_engine(&ctx_root, &engine)
            .unwrap()
            .get_matched_override()
    );

    let slashes: String = "/".repeat(3);
    let mut ctx_slashes: Context = make_ctx(Method::Post, &slashes, None);
    assert_eq!(
        engine.evaluate_request(&mut ctx_slashes),
        Ok(Status::Continue)
    );

    let mut ctx_exact: Context = make_ctx(
        Method::Post,
        "/api/v2/strict/",
        Some("application/json; charset=UTF-8"),
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_exact),
        Ok(Status::Continue)
    );
    let dec_exact: ContentTypeGuardDecision =
        ContentTypeGuardPlugin::get_decision_with_engine(&ctx_exact, &engine).unwrap();
    assert_eq!(dec_exact.get_outcome(), ContentTypeGuardOutcome::Allowed);
    assert_eq!(
        dec_exact.try_get_media_type().as_deref(),
        Some("application/json")
    );
    assert_eq!(dec_exact.try_get_charset().as_deref(), Some("utf-8"));
    assert!(dec_exact.get_matched_override());
    assert!(dec_exact.get_nosniff_enabled());

    let mut ctx_v2: Context = make_ctx(
        Method::Post,
        "/api/v2/upload",
        Some("multipart/form-data; boundary=xyz"),
    );
    assert_eq!(engine.evaluate_request(&mut ctx_v2), Ok(Status::Continue));

    let mut ctx_api_sibling: Context = make_ctx(Method::Post, "/apiv2", None);
    assert_eq!(
        engine.evaluate_request(&mut ctx_api_sibling),
        Ok(Status::Continue)
    );

    let mut ctx_api_exact_prefix: Context =
        make_ctx(Method::Post, "/api", Some("application/json"));
    assert_eq!(
        engine.evaluate_request(&mut ctx_api_exact_prefix),
        Ok(Status::Continue)
    );
    let mut ctx_api: Context = make_ctx(Method::Post, "/api/items", Some("text/plain"));
    assert!(engine.evaluate_request(&mut ctx_api).is_err());

    let no_root_cfg: ContentTypeGuardConfig =
        ContentTypeGuardConfig::from_preset(ContentTypeGuardPreset::Disabled).with_prefix_rule(
            "/only",
            ContentTypeGuardPolicy::from_preset(ContentTypeGuardPreset::JsonApiStrict),
        );
    let no_root_engine: ContentTypeGuardEngine =
        ContentTypeGuardEngine::compile(no_root_cfg).unwrap();
    let mut ctx_default: Context = make_ctx(Method::Post, "/other", None);
    assert_eq!(
        no_root_engine.evaluate_request(&mut ctx_default),
        Ok(Status::Continue)
    );
    assert!(
        !ContentTypeGuardPlugin::get_decision_with_engine(&ctx_default, &no_root_engine)
            .unwrap()
            .get_matched_override()
    );

    let exact_only_engine: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::from_preset(ContentTypeGuardPreset::Disabled).with_exact_rule(
            "/exact-only",
            ContentTypeGuardPolicy::from_preset(ContentTypeGuardPreset::JsonApiStrict),
        ),
    )
    .unwrap();
    let mut ctx_exact_miss: Context = make_ctx(Method::Post, "/other-path", None);
    assert_eq!(
        exact_only_engine.evaluate_request(&mut ctx_exact_miss),
        Ok(Status::Continue)
    );
    assert!(
        !ContentTypeGuardPlugin::get_decision_with_engine(&ctx_exact_miss, &exact_only_engine)
            .unwrap()
            .get_matched_override()
    );
}

#[test]
fn test_enforcement_methods_wildcards_empty_body_and_415_wires() {
    let policy: ContentTypeGuardPolicy = ContentTypeGuardPolicy::default()
        .with_allowed_types(["application/json", "text/*"])
        .with_allowed_type("image/png")
        .with_denied_types(["text/html"])
        .with_denied_type("image/*")
        .with_enforced_methods(
            METHOD_BIT_POST
                | METHOD_BIT_PUT
                | METHOD_BIT_PATCH
                | METHOD_BIT_DELETE
                | METHOD_BIT_GET
                | METHOD_BIT_HEAD
                | METHOD_BIT_OPTIONS
                | METHOD_BIT_OTHER,
        )
        .with_allow_empty_body(true);
    let engine: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::default().with_default_policy(policy),
    )
    .unwrap();

    for method in [
        Method::Post,
        Method::Put,
        Method::Patch,
        Method::Delete,
        Method::Get,
        Method::Head,
        Method::Options,
        Method::Connect,
    ] {
        let mut ctx: Context = make_ctx(method, "/items", Some("application/json"));
        assert_eq!(engine.evaluate_request(&mut ctx), Ok(Status::Continue));
        let dec: ContentTypeGuardDecision =
            ContentTypeGuardPlugin::get_decision_with_engine(&ctx, &engine).unwrap();
        assert_eq!(dec.get_outcome(), ContentTypeGuardOutcome::Allowed);
        assert_eq!(
            dec.try_get_media_type().as_deref(),
            Some("application/json")
        );
        assert!(dec.try_get_charset().is_none());
    }

    let mut ctx_json_cs: Context = make_ctx(
        Method::Post,
        "/items",
        Some("application/json; charset=utf-8"),
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_json_cs),
        Ok(Status::Continue)
    );
    let dec_json_cs: ContentTypeGuardDecision =
        ContentTypeGuardPlugin::get_decision_with_engine(&ctx_json_cs, &engine).unwrap();
    assert_eq!(dec_json_cs.try_get_charset().as_deref(), Some("utf-8"));

    let mut ctx_wild_ok: Context = make_ctx(Method::Post, "/items", Some("text/plain"));
    assert_eq!(
        engine.evaluate_request(&mut ctx_wild_ok),
        Ok(Status::Continue)
    );
    let dec_wild: ContentTypeGuardDecision =
        ContentTypeGuardPlugin::get_decision_with_engine(&ctx_wild_ok, &engine).unwrap();
    assert_eq!(dec_wild.try_get_media_type().as_deref(), Some("text/plain"));

    let mut ctx_denied_exact: Context = make_ctx(Method::Post, "/items", Some("text/html"));
    let wire_err: Option<Vec<u8>> = engine.evaluate_request(&mut ctx_denied_exact).unwrap_err();
    let wire_str: String = String::from_utf8(wire_err.unwrap()).unwrap();
    assert!(wire_str.starts_with("HTTP/1.1 415 Unsupported Media Type\r\n"));
    assert!(wire_str.contains("x-content-type-options: nosniff\r\n"));
    assert!(wire_str.contains("accept-post: application/json, text/*, image/png\r\n"));
    assert!(wire_str.contains("accept-patch: application/json, text/*, image/png\r\n"));
    assert!(wire_str.ends_with("{\"error\":\"unsupported_media_type\",\"status\":415}"));

    let mut ctx_denied_wild: Context = make_ctx(Method::Post, "/items", Some("image/png"));
    assert!(engine.evaluate_request(&mut ctx_denied_wild).is_err());

    let mut ctx_head_415: Context = make_ctx(Method::Head, "/items", Some("application/xml"));
    let head_wire: String = String::from_utf8(
        engine
            .evaluate_request(&mut ctx_head_415)
            .unwrap_err()
            .unwrap(),
    )
    .unwrap();
    assert!(head_wire.starts_with("HTTP/1.1 415 Unsupported Media Type\r\n"));
    assert!(head_wire.ends_with("\r\n\r\n"));

    let mut ctx_h2_415: Context = make_ctx(Method::Post, "/items", Some("application/xml"));
    ctx_h2_415.get_mut_request().set_version(HttpVersion::Http2);
    assert_eq!(engine.evaluate_request(&mut ctx_h2_415), Err(None));
    assert_eq!(
        ctx_h2_415.get_response().get_status_code(),
        HttpStatus::UnsupportedMediaType.code()
    );
    assert_eq!(
        response_header_value(&ctx_h2_415, HEADER_X_CONTENT_TYPE_OPTIONS).as_deref(),
        Some(VALUE_NOSNIFF)
    );
    assert_eq!(
        response_header_value(&ctx_h2_415, HEADER_ACCEPT_POST).as_deref(),
        Some("application/json, text/*, image/png")
    );
    assert_eq!(
        response_header_value(&ctx_h2_415, HEADER_ACCEPT_PATCH).as_deref(),
        Some("application/json, text/*, image/png")
    );
    assert!(!ctx_h2_415.get_response().get_body().is_empty());

    let mut ctx_h2_head: Context = make_ctx(Method::Head, "/items", Some("application/xml"));
    ctx_h2_head
        .get_mut_request()
        .set_version(HttpVersion::Http2);
    assert_eq!(engine.evaluate_request(&mut ctx_h2_head), Err(None));
    assert!(ctx_h2_head.get_response().get_body().is_empty());

    let mut ctx_empty_ok: Context = make_ctx(Method::Post, "/items", None);
    assert_eq!(
        engine.evaluate_request(&mut ctx_empty_ok),
        Ok(Status::Continue)
    );

    let mut ctx_cl_zero: Context = make_ctx(Method::Post, "/items", None);
    set_req_header(&mut ctx_cl_zero, CONTENT_LENGTH, " 0 ");
    assert_eq!(
        engine.evaluate_request(&mut ctx_cl_zero),
        Ok(Status::Continue)
    );

    let mut ctx_cl_empty_vec: Context = make_ctx(Method::Post, "/items", None);
    let _: Option<VecDeque<String>> = ctx_cl_empty_vec
        .get_mut_request()
        .get_mut_headers()
        .insert(CONTENT_LENGTH.to_owned(), VecDeque::new());
    assert_eq!(
        engine.evaluate_request(&mut ctx_cl_empty_vec),
        Ok(Status::Continue)
    );

    let mut ctx_cl_blank: Context = make_ctx(Method::Post, "/items", None);
    set_req_header(&mut ctx_cl_blank, CONTENT_LENGTH, "   ");
    assert!(engine.evaluate_request(&mut ctx_cl_blank).is_err());

    let mut ctx_cl_nonzero: Context = make_ctx(Method::Post, "/items", None);
    set_req_header(&mut ctx_cl_nonzero, CONTENT_LENGTH, "12");
    assert!(engine.evaluate_request(&mut ctx_cl_nonzero).is_err());

    let mut ctx_body_nonempty: Context = make_ctx(Method::Post, "/items", None);
    ctx_body_nonempty.get_mut_request().set_body(b"{}".to_vec());
    assert!(engine.evaluate_request(&mut ctx_body_nonempty).is_err());

    let mut ctx_malformed: Context = make_ctx(Method::Post, "/items", Some("invalid"));
    assert!(engine.evaluate_request(&mut ctx_malformed).is_err());
    assert_eq!(
        ContentTypeGuardPlugin::get_decision_with_engine(&ctx_malformed, &engine)
            .unwrap()
            .get_outcome(),
        ContentTypeGuardOutcome::RejectedMalformed
    );

    let snap: ContentTypeGuardMetricsSnapshot = engine.metrics();
    assert!(snap.get_requests_evaluated() > 0);
    assert!(snap.get_requests_allowed() > 0);
    assert!(snap.get_requests_bypassed() > 0);
    assert!(snap.get_rejected_415_total() > 0);
    assert!(snap.get_rejected_missing() > 0);
    assert!(snap.get_rejected_malformed() > 0);
    assert!(snap.get_rejected_media_type() > 0);
    assert!(snap.get_nosniff_injected() > 0);
    assert!(snap.get_accept_post_injected() > 0);

    engine.reset_metrics();
    assert_eq!(engine.metrics(), ContentTypeGuardMetricsSnapshot::default());
}

#[test]
fn test_charset_reject_lenient_malformed_and_response_headers() {
    let lenient_policy: ContentTypeGuardPolicy = ContentTypeGuardPolicy::default()
        .with_allowed_types(Vec::<String>::new())
        .with_required_charset(CHARSET_UTF8)
        .with_enforced_methods(METHOD_BIT_POST)
        .with_reject_malformed(false)
        .with_emit_accept_post(false)
        .with_emit_nosniff(false);
    let lenient_engine: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::default().with_default_policy(lenient_policy),
    )
    .unwrap();

    let mut ctx_mal_bypass: Context = make_ctx(Method::Post, "/x", Some("not-a-mime"));
    assert_eq!(
        lenient_engine.evaluate_request(&mut ctx_mal_bypass),
        Ok(Status::Continue)
    );
    assert_eq!(
        ContentTypeGuardPlugin::get_decision_with_engine(&ctx_mal_bypass, &lenient_engine)
            .unwrap()
            .get_outcome(),
        ContentTypeGuardOutcome::Bypassed
    );

    let mut ctx_any_ok: Context = make_ctx(Method::Post, "/x", Some("text/csv; charset=UTF-8"));
    assert_eq!(
        lenient_engine.evaluate_request(&mut ctx_any_ok),
        Ok(Status::Continue)
    );

    let mut ctx_bad_cs: Context = make_ctx(Method::Post, "/x", Some("text/csv; charset=latin1"));
    ctx_bad_cs.get_mut_request().set_version(HttpVersion::Http2);
    assert_eq!(lenient_engine.evaluate_request(&mut ctx_bad_cs), Err(None));
    assert_eq!(
        ContentTypeGuardPlugin::get_decision_with_engine(&ctx_bad_cs, &lenient_engine)
            .unwrap()
            .get_outcome(),
        ContentTypeGuardOutcome::RejectedCharset
    );
    assert_eq!(
        response_header_value(&ctx_bad_cs, HEADER_X_CONTENT_TYPE_OPTIONS),
        None
    );
    assert_eq!(response_header_value(&ctx_bad_cs, HEADER_ACCEPT_POST), None);
    assert_eq!(lenient_engine.metrics().get_rejected_charset(), 1);

    let mut ctx_missing_cs: Context = make_ctx(Method::Post, "/x", Some("text/csv"));
    let no_nosniff_wire: String = String::from_utf8(
        lenient_engine
            .evaluate_request(&mut ctx_missing_cs)
            .unwrap_err()
            .unwrap(),
    )
    .unwrap();
    assert!(!no_nosniff_wire.contains("nosniff"));
    assert!(!no_nosniff_wire.contains("accept-post"));

    let resp_policy: ContentTypeGuardPolicy = ContentTypeGuardPolicy::default()
        .with_enforced_methods(METHOD_BIT_POST)
        .with_default_response_content_type("application/octet-stream");
    let skip_engine: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::default()
            .with_default_policy(resp_policy.clone())
            .with_skip_if_present(true),
    )
    .unwrap();

    let mut ctx_resp: Context = make_ctx(Method::Get, "/download", None);
    assert_eq!(skip_engine.apply_response(&mut ctx_resp), 2);
    assert_eq!(
        response_header_value(&ctx_resp, HEADER_X_CONTENT_TYPE_OPTIONS).as_deref(),
        Some(VALUE_NOSNIFF)
    );
    assert_eq!(
        response_header_value(&ctx_resp, CONTENT_TYPE).as_deref(),
        Some("application/octet-stream")
    );
    assert_eq!(skip_engine.apply_response(&mut ctx_resp), 0);
    let mut ctx_skip_empty_dq: Context = make_ctx(Method::Get, "/download", None);
    let _: Option<VecDeque<String>> = ctx_skip_empty_dq
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_X_CONTENT_TYPE_OPTIONS.to_owned(), VecDeque::new());
    assert_eq!(skip_engine.apply_response(&mut ctx_skip_empty_dq), 2);

    let emit_empty_allowed: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::default().with_default_policy(
            ContentTypeGuardPolicy::default()
                .with_allowed_types(Vec::<String>::new())
                .with_emit_accept_post(true),
        ),
    )
    .unwrap();
    let mut ctx_ea: Context = make_ctx(Method::Post, "/any", Some("text/plain"));
    assert_eq!(
        emit_empty_allowed.evaluate_request(&mut ctx_ea),
        Ok(Status::Continue)
    );

    let mut ctx_415_post_only: Context = make_ctx(Method::Post, "/download", None);
    ctx_415_post_only
        .get_mut_response()
        .set_status_code(HttpStatus::UnsupportedMediaType.code());
    assert_eq!(skip_engine.apply_response(&mut ctx_415_post_only), 3);
    assert_eq!(
        response_header_value(&ctx_415_post_only, HEADER_ACCEPT_POST).as_deref(),
        Some(MIME_APPLICATION_JSON)
    );
    assert_eq!(
        response_header_value(&ctx_415_post_only, HEADER_ACCEPT_PATCH),
        None
    );
    assert_eq!(skip_engine.apply_response(&mut ctx_415_post_only), 0);

    let overwrite_engine: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::default()
            .with_default_policy(
                ContentTypeGuardPolicy::default()
                    .with_default_response_content_type("text/plain; charset=utf-8"),
            )
            .with_skip_if_present(false),
    )
    .unwrap();
    let mut ctx_ow: Context = make_ctx(Method::Post, "/ow", Some("application/json"));
    assert_eq!(
        overwrite_engine.evaluate_request(&mut ctx_ow),
        Ok(Status::Continue)
    );
    ctx_ow
        .get_mut_response()
        .set_status_code(HttpStatus::UnsupportedMediaType.code());
    let _: Option<VecDeque<String>> = ctx_ow
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_X_CONTENT_TYPE_OPTIONS.to_owned(), VecDeque::new());
    ctx_ow
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/html");
    assert_eq!(overwrite_engine.apply_response(&mut ctx_ow), 4);
    assert_eq!(
        response_header_value(&ctx_ow, HEADER_X_CONTENT_TYPE_OPTIONS).as_deref(),
        Some(VALUE_NOSNIFF)
    );
    assert_eq!(
        response_header_value(&ctx_ow, CONTENT_TYPE).as_deref(),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(
        response_header_value(&ctx_ow, HEADER_ACCEPT_POST).as_deref(),
        Some(MIME_APPLICATION_JSON)
    );
    assert_eq!(
        response_header_value(&ctx_ow, HEADER_ACCEPT_PATCH).as_deref(),
        Some(MIME_APPLICATION_JSON)
    );
    assert_eq!(overwrite_engine.apply_response(&mut ctx_ow), 4);

    let mut ctx_h2_post_only: Context = make_ctx(Method::Post, "/download", Some("text/plain"));
    ctx_h2_post_only
        .get_mut_request()
        .set_version(HttpVersion::Http2);
    assert_eq!(
        skip_engine.evaluate_request(&mut ctx_h2_post_only),
        Err(None)
    );
    assert_eq!(
        response_header_value(&ctx_h2_post_only, HEADER_ACCEPT_POST).as_deref(),
        Some(MIME_APPLICATION_JSON)
    );
    assert_eq!(
        response_header_value(&ctx_h2_post_only, HEADER_ACCEPT_PATCH),
        None
    );

    let disabled_engine: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::from_preset(ContentTypeGuardPreset::Disabled),
    )
    .unwrap();
    let mut ctx_dis: Context = make_ctx(Method::Get, "/none", None);
    ctx_dis
        .get_mut_response()
        .set_status_code(HttpStatus::UnsupportedMediaType.code());
    assert_eq!(disabled_engine.apply_response(&mut ctx_dis), 0);

    let mut ctx_reuse: Context = make_ctx(Method::Get, "/keepalive", None);
    assert_eq!(
        skip_engine.evaluate_request(&mut ctx_reuse),
        Ok(Status::Continue)
    );
    ctx_reuse.get_mut_request().set_method(Method::Post);
    set_req_header(&mut ctx_reuse, CONTENT_TYPE, MIME_APPLICATION_JSON);
    assert_eq!(
        skip_engine.evaluate_request(&mut ctx_reuse),
        Ok(Status::Continue)
    );
    assert_eq!(
        ContentTypeGuardPlugin::get_decision_with_engine(&ctx_reuse, &skip_engine)
            .unwrap()
            .get_outcome(),
        ContentTypeGuardOutcome::Allowed
    );
    let empty_ctx: Context = Context::default();
    assert!(ContentTypeGuardPlugin::get_decision_with_engine(&empty_ctx, &skip_engine).is_none());
}

#[tokio::test]
async fn test_plugin_lifecycle_and_server_hooks_end_to_end() {
    let (mut stream_uninit, _client_uninit): (Stream, TcpStream) = make_test_stream_pair().await;
    let mut ctx_uninit: Context = make_ctx(Method::Post, "/uninit", None);
    assert!(!ContentTypeGuardPlugin::is_initialized());
    assert!(ContentTypeGuardPlugin::engine().is_none());
    assert!(ContentTypeGuardPlugin::metrics().is_none());
    assert!(ContentTypeGuardPlugin::get_decision(&ctx_uninit).is_none());
    assert_eq!(
        ContentTypeGuardRequestHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let req_uninit: ContentTypeGuardRequestHook =
        ContentTypeGuardRequestHook::new(&mut stream_uninit, &mut ctx_uninit).await;
    assert_eq!(
        req_uninit.handle(&mut stream_uninit, &mut ctx_uninit).await,
        Status::Continue
    );
    assert_eq!(
        ContentTypeGuardResponseHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );

    assert!(matches!(
        ContentTypeGuardPlugin::init(ContentTypeGuardConfig::default().with_default_policy(
            ContentTypeGuardPolicy::default().with_required_charset("bad cs")
        )),
        Err(ContentTypeGuardError::InvalidCharset(_))
    ));

    let engine: ContentTypeGuardEngine = ContentTypeGuardPlugin::init(
        ContentTypeGuardConfig::from_preset(ContentTypeGuardPreset::JsonApiStrict),
    )
    .unwrap();
    assert!(ContentTypeGuardPlugin::is_initialized());
    assert!(ContentTypeGuardPlugin::engine().is_some());
    assert!(matches!(
        ContentTypeGuardPlugin::init(ContentTypeGuardConfig::default()),
        Err(ContentTypeGuardError::AlreadyInitialized)
    ));
    assert!(matches!(
        ContentTypeGuardPlugin::init_with_engine(engine),
        Err(ContentTypeGuardError::AlreadyInitialized)
    ));

    let (mut stream_ok, _client_ok): (Stream, TcpStream) = make_test_stream_pair().await;
    let mut ctx_ok: Context = make_ctx(Method::Post, "/users", Some(MIME_APPLICATION_JSON));
    assert_eq!(
        ContentTypeGuardRequestHook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    let dec_ok: ContentTypeGuardDecision = ContentTypeGuardPlugin::get_decision(&ctx_ok).unwrap();
    assert_eq!(dec_ok.get_outcome(), ContentTypeGuardOutcome::Allowed);
    assert_eq!(
        ContentTypeGuardResponseHook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert_eq!(
        response_header_value(&ctx_ok, HEADER_X_CONTENT_TYPE_OPTIONS).as_deref(),
        Some(VALUE_NOSNIFF)
    );
    let resp_hook: ContentTypeGuardResponseHook =
        ContentTypeGuardResponseHook::new(&mut stream_ok, &mut ctx_ok).await;
    assert_eq!(
        resp_hook.handle(&mut stream_ok, &mut ctx_ok).await,
        Status::Continue
    );

    let (mut stream_h2, _client_h2): (Stream, TcpStream) = make_test_stream_pair().await;
    let mut ctx_h2: Context = make_ctx(Method::Post, "/users", Some("text/plain"));
    ctx_h2.get_mut_request().set_version(HttpVersion::Http2);
    assert_eq!(
        ContentTypeGuardRequestHook::try_handle_sync(&mut stream_h2, &mut ctx_h2),
        Some(Status::Reject)
    );

    let (mut stream_rej, mut client_rej): (Stream, TcpStream) = make_test_stream_pair().await;
    let mut ctx_rej: Context = make_ctx(Method::Post, "/users", Some("text/plain"));
    assert_eq!(
        ContentTypeGuardRequestHook::try_handle_sync(&mut stream_rej, &mut ctx_rej),
        None
    );
    let hook_staged: ContentTypeGuardRequestHook =
        ContentTypeGuardRequestHook::new(&mut stream_rej, &mut ctx_rej).await;
    assert_eq!(
        hook_staged.handle(&mut stream_rej, &mut ctx_rej).await,
        Status::Reject
    );
    drop(stream_rej);
    let mut wire_buf: Vec<u8> = Vec::new();
    let _: usize = client_rej.read_to_end(&mut wire_buf).await.unwrap();
    let wire_text: String = String::from_utf8(wire_buf).unwrap();
    assert!(wire_text.starts_with("HTTP/1.1 415 Unsupported Media Type\r\n"));
    assert!(wire_text.contains("x-content-type-options: nosniff\r\n"));
    assert!(wire_text.contains("accept-post: application/json\r\n"));
    assert!(wire_text.ends_with("{\"error\":\"unsupported_media_type\",\"status\":415}"));

    let (mut stream_direct, mut client_direct): (Stream, TcpStream) = make_test_stream_pair().await;
    let mut ctx_direct_rej: Context = make_ctx(Method::Post, "/users", None);
    let hook_direct_rej: ContentTypeGuardRequestHook =
        ContentTypeGuardRequestHook::new(&mut stream_direct, &mut ctx_direct_rej).await;
    assert_eq!(
        hook_direct_rej
            .handle(&mut stream_direct, &mut ctx_direct_rej)
            .await,
        Status::Reject
    );
    drop(stream_direct);
    let mut wire_buf2: Vec<u8> = Vec::new();
    let _: usize = client_direct.read_to_end(&mut wire_buf2).await.unwrap();
    assert!(
        String::from_utf8(wire_buf2)
            .unwrap()
            .starts_with("HTTP/1.1 415 Unsupported Media Type\r\n")
    );

    let (mut stream_direct_ok, _client_direct_ok): (Stream, TcpStream) =
        make_test_stream_pair().await;
    let mut ctx_direct_ok: Context = make_ctx(Method::Get, "/users", None);
    let _: Option<ArcAnySendSync> = ctx_direct_ok
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_PENDING_415.to_owned(), Arc::new(42_usize));
    let hook_direct_ok: ContentTypeGuardRequestHook =
        ContentTypeGuardRequestHook::new(&mut stream_direct_ok, &mut ctx_direct_ok).await;
    assert_eq!(
        hook_direct_ok
            .handle(&mut stream_direct_ok, &mut ctx_direct_ok)
            .await,
        Status::Continue
    );

    assert!(
        ContentTypeGuardPlugin::metrics()
            .unwrap()
            .get_rejected_415_total()
            >= 3
    );

    let custom_eng: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::default().with_default_policy(
            ContentTypeGuardPolicy::default()
                .with_allowed_types(["application/vnd.long-type+json"])
                .with_required_charset("utf-8"),
        ),
    )
    .unwrap();
    let mut ctx_param: Context = make_ctx(
        Method::Post,
        "/p",
        Some("application/vnd.long-type+json; charfoo=bar; charset=utf-8"),
    );
    assert_eq!(
        custom_eng.evaluate_request(&mut ctx_param),
        Ok(Status::Continue)
    );

    let mut lg_req: Context = make_ctx(Method::Post, "/p", None);
    lg_req.get_mut_request().get_mut_headers().reserve(32);
    set_req_header(&mut lg_req, "x-len14-xxxxxx", "0");
    set_req_header(&mut lg_req, "x-len12-xxxx", "v");
    assert!(request_has_empty_body(lg_req.get_request()));
    assert!(request_content_type(lg_req.get_request()).is_none());
    set_req_header(&mut lg_req, CONTENT_LENGTH, "10");
    set_req_header(&mut lg_req, CONTENT_TYPE, MIME_APPLICATION_JSON);
    assert!(!request_has_empty_body(lg_req.get_request()));
    assert_eq!(
        request_content_type(lg_req.get_request()),
        Some(MIME_APPLICATION_JSON)
    );
    let mut sm_req: Context = make_ctx(Method::Post, "/p", None);
    set_req_header(&mut sm_req, "x-len14-xxxxxx", "0");
    set_req_header(&mut sm_req, "x-len12-xxxx", "v");
    assert!(request_has_empty_body(sm_req.get_request()));
    assert!(request_content_type(sm_req.get_request()).is_none());

    let mut lg_hdrs: ResponseHeaders = ResponseHeaders::default();
    lg_hdrs.reserve(32);
    assert!(write_response_header(
        &mut lg_hdrs,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        "nosniff",
        false
    ));
    assert!(!write_response_header(
        &mut lg_hdrs,
        HEADER_X_CONTENT_TYPE_OPTIONS,
        "nosniff",
        true
    ));

    let mut sm_attr_c: Context = Context::default();
    sm_attr_c.set_attribute("other", 1u8);
    assert!(find_guard_slot_ref(&sm_attr_c).is_none());
    let a1: ArcAnySendSync = Arc::new(1u32);
    let a2: ArcAnySendSync = Arc::new(2u32);
    set_context_attr_reusing_slot_ref(&mut sm_attr_c, ATTR_MAP_KEY_DECISION, &a1);
    set_context_attr_reusing_slot_ref(&mut sm_attr_c, ATTR_MAP_KEY_DECISION, &a1);
    set_context_attr_reusing_slot_ref(&mut sm_attr_c, ATTR_MAP_KEY_DECISION, &a2);
    set_context_attr_reusing_slot(&mut sm_attr_c, ATTR_MAP_KEY_PENDING_415, Arc::new(1u8));
    set_context_attr_reusing_slot(&mut sm_attr_c, ATTR_MAP_KEY_PENDING_415, Arc::new(2u8));

    let mut lg_attr_c: Context = Context::default();
    lg_attr_c.get_mut_attributes().reserve(32);
    lg_attr_c.set_attribute("other", 1u8);
    assert!(find_guard_slot_ref(&lg_attr_c).is_none());
    set_context_attr_reusing_slot_ref(&mut lg_attr_c, ATTR_MAP_KEY_DECISION, &a1);
    assert!(find_guard_slot_ref(&lg_attr_c).is_none());
    set_context_attr_reusing_slot_ref(&mut lg_attr_c, ATTR_MAP_KEY_DECISION, &a2);
    set_context_attr_reusing_slot(&mut lg_attr_c, ATTR_MAP_KEY_PENDING_415, Arc::new(1u8));
    set_context_attr_reusing_slot(&mut lg_attr_c, ATTR_MAP_KEY_PENDING_415, Arc::new(2u8));

    let long_p: String = format!("/{}", "q".repeat(70));
    let route_eng: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::default()
            .with_skip_if_present(false)
            .with_default_policy(
                ContentTypeGuardPolicy::default()
                    .with_allowed_types(["text/*"])
                    .with_emit_nosniff(false)
                    .with_enforced_methods(METHOD_BIT_POST)
                    .with_default_response_content_type("text/plain"),
            )
            .with_exact_rule("/", ContentTypeGuardPolicy::default())
            .with_exact_rule(long_p.clone(), ContentTypeGuardPolicy::default())
            .with_prefix_rule("/p1", ContentTypeGuardPolicy::default())
            .with_prefix_rule("/p2", ContentTypeGuardPolicy::default()),
    )
    .unwrap();
    let mut r_root: Context = make_ctx(Method::Post, "/", Some("application/json"));
    assert_eq!(
        route_eng.evaluate_request(&mut r_root),
        Ok(Status::Continue)
    );
    let mut r_long: Context = make_ctx(Method::Post, &long_p, Some("application/json"));
    assert_eq!(
        route_eng.evaluate_request(&mut r_long),
        Ok(Status::Continue)
    );
    let mut r_wild: Context = make_ctx(Method::Post, "/z", Some("text/plain"));
    assert_eq!(
        route_eng.evaluate_request(&mut r_wild),
        Ok(Status::Continue)
    );
    let mut r_short: Context = make_ctx(Method::Get, "/a", None);
    assert_eq!(
        route_eng.evaluate_request(&mut r_short),
        Ok(Status::Continue)
    );

    let mut sm_415_ctx: Context = make_ctx(Method::Post, "/z", None);
    sm_415_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::UnsupportedMediaType.code())
        .set_header("x-len11-xxx", "v")
        .set_header("x-len12-xxxx", "v")
        .set_header("x-len22-xxxxxxxxxxxxxx", "v")
        .set_header(HEADER_ACCEPT_POST, "old")
        .set_header(HEADER_ACCEPT_PATCH, "old")
        .set_header(CONTENT_TYPE, "old")
        .set_header(HEADER_X_CONTENT_TYPE_OPTIONS, "old");
    assert_eq!(route_eng.apply_response(&mut sm_415_ctx), 2);
    let mut sm_200_ctx: Context = make_ctx(Method::Get, "/z", None);
    sm_200_ctx
        .get_mut_response()
        .set_header(HEADER_ACCEPT_POST, "old")
        .set_header(HEADER_ACCEPT_PATCH, "old")
        .set_header(CONTENT_TYPE, "old")
        .set_header(HEADER_X_CONTENT_TYPE_OPTIONS, "old");
    assert_eq!(route_eng.apply_response(&mut sm_200_ctx), 1);

    let full_415_eng: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::default()
            .with_skip_if_present(false)
            .with_default_policy(
                ContentTypeGuardPolicy::default()
                    .with_allowed_types(["application/json"])
                    .with_emit_nosniff(true)
                    .with_enforced_methods(METHOD_BIT_POST | METHOD_BIT_PATCH)
                    .with_default_response_content_type("application/json"),
            ),
    )
    .unwrap();
    let mut sm_415_full: Context = make_ctx(Method::Post, "/x", None);
    sm_415_full
        .get_mut_response()
        .set_status_code(HttpStatus::UnsupportedMediaType.code())
        .set_header("x-len12-xxxx", "v")
        .set_header(HEADER_ACCEPT_POST, "old")
        .set_header(HEADER_ACCEPT_PATCH, "old")
        .set_header(CONTENT_TYPE, "old")
        .set_header(HEADER_X_CONTENT_TYPE_OPTIONS, "old");
    assert_eq!(full_415_eng.apply_response(&mut sm_415_full), 4);
    let mut lg_415_nopatch: Context = make_ctx(Method::Post, "/z", None);
    lg_415_nopatch
        .get_mut_response()
        .set_status_code(HttpStatus::UnsupportedMediaType.code())
        .get_mut_headers()
        .reserve(32);
    assert_eq!(route_eng.apply_response(&mut lg_415_nopatch), 2);
    let mut lg_415_full: Context = make_ctx(Method::Post, "/x", None);
    lg_415_full
        .get_mut_response()
        .set_status_code(HttpStatus::UnsupportedMediaType.code())
        .get_mut_headers()
        .reserve(32);
    assert_eq!(full_415_eng.apply_response(&mut lg_415_full), 4);
    let mut lg_200_none: Context = make_ctx(Method::Get, "/z", None);
    lg_200_none.get_mut_response().get_mut_headers().reserve(32);
    assert_eq!(route_eng.apply_response(&mut lg_200_none), 1);

    let no_hint_eng: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::default()
            .with_skip_if_present(true)
            .with_default_policy(
                ContentTypeGuardPolicy::from_preset(ContentTypeGuardPreset::NoSniffOnly)
                    .with_enforced_methods(METHOD_BIT_POST | METHOD_BIT_PATCH),
            ),
    )
    .unwrap();
    let mut nh_sm: Context = make_ctx(Method::Post, "/x", None);
    nh_sm
        .get_mut_response()
        .set_status_code(HttpStatus::UnsupportedMediaType.code())
        .set_header(HEADER_ACCEPT_POST, "old")
        .set_header(HEADER_ACCEPT_PATCH, "old")
        .set_header(CONTENT_TYPE, "old");
    assert_eq!(no_hint_eng.apply_response(&mut nh_sm), 1);
    let mut nh_lg: Context = make_ctx(Method::Post, "/x", None);
    nh_lg
        .get_mut_response()
        .set_status_code(HttpStatus::UnsupportedMediaType.code())
        .set_header(HEADER_X_CONTENT_TYPE_OPTIONS, "nosniff")
        .get_mut_headers()
        .reserve(32);
    assert_eq!(no_hint_eng.apply_response(&mut nh_lg), 0);

    let mut lg_skip_415: Context = make_ctx(Method::Post, "/x", None);
    lg_skip_415
        .get_mut_response()
        .set_status_code(HttpStatus::UnsupportedMediaType.code())
        .set_header(HEADER_ACCEPT_POST, "a")
        .set_header(HEADER_ACCEPT_PATCH, "b")
        .set_header(CONTENT_TYPE, "c")
        .set_header(HEADER_X_CONTENT_TYPE_OPTIONS, "d")
        .get_mut_headers()
        .reserve(32);
    let skip_full_eng: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::default()
            .with_skip_if_present(true)
            .with_default_policy(
                ContentTypeGuardPolicy::default()
                    .with_allowed_types(["application/json"])
                    .with_emit_nosniff(true)
                    .with_enforced_methods(METHOD_BIT_POST | METHOD_BIT_PATCH)
                    .with_default_response_content_type("application/json"),
            ),
    )
    .unwrap();
    assert_eq!(skip_full_eng.apply_response(&mut lg_skip_415), 0);
    let mut sm_skip_415: Context = make_ctx(Method::Post, "/x", None);
    sm_skip_415
        .get_mut_response()
        .set_status_code(HttpStatus::UnsupportedMediaType.code())
        .set_header(HEADER_ACCEPT_POST, "a")
        .set_header(HEADER_ACCEPT_PATCH, "b")
        .set_header(CONTENT_TYPE, "c")
        .set_header(HEADER_X_CONTENT_TYPE_OPTIONS, "d");
    assert_eq!(skip_full_eng.apply_response(&mut sm_skip_415), 0);

    let utf8_none_eng: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::from_preset(ContentTypeGuardPreset::JsonApiStrict),
    )
    .unwrap();
    let mut c_utf8_spaced: Context = make_ctx(
        Method::Post,
        "/api",
        Some("application/json; charset=utf-8"),
    );
    assert!(utf8_none_eng.evaluate_request(&mut c_utf8_spaced).is_ok());
    let mut c_utf8_compact: Context =
        make_ctx(Method::Post, "/api", Some("application/json;charset=utf-8"));
    assert!(utf8_none_eng.evaluate_request(&mut c_utf8_compact).is_ok());

    let req_cs_eng: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::default().with_default_policy(
            ContentTypeGuardPolicy::default()
                .with_allowed_types(["application/json"])
                .with_required_charset("utf-8"),
        ),
    )
    .unwrap();
    let mut c_req_spaced: Context = make_ctx(
        Method::Post,
        "/api",
        Some("application/json; charset=utf-8"),
    );
    assert!(req_cs_eng.evaluate_request(&mut c_req_spaced).is_ok());
    let mut c_req_compact: Context =
        make_ctx(Method::Post, "/api", Some("application/json;charset=utf-8"));
    assert!(req_cs_eng.evaluate_request(&mut c_req_compact).is_ok());

    let no_nosniff_eng: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::default()
            .with_default_policy(ContentTypeGuardPolicy::default().with_emit_nosniff(false)),
    )
    .unwrap();
    let mut c_empty_zero: Context = make_ctx(Method::Get, "/z", None);
    assert_eq!(no_nosniff_eng.apply_response(&mut c_empty_zero), 0);

    let mut lg_200_nonempty: Context = make_ctx(Method::Get, "/z", None);
    let _: &mut Response = lg_200_nonempty.get_mut_response().set_header("x-seed", "1");
    lg_200_nonempty
        .get_mut_response()
        .get_mut_headers()
        .reserve(32);
    assert_eq!(full_415_eng.apply_response(&mut lg_200_nonempty), 2);
    let mut lg_415_nonempty: Context = make_ctx(Method::Post, "/z", None);
    let _: &mut Response = lg_415_nonempty
        .get_mut_response()
        .set_status_code(HttpStatus::UnsupportedMediaType.code())
        .set_header("x-seed", "1");
    lg_415_nonempty
        .get_mut_response()
        .get_mut_headers()
        .reserve(32);
    assert_eq!(full_415_eng.apply_response(&mut lg_415_nonempty), 4);
    let mut lg_415_nopatch_ne: Context = make_ctx(Method::Post, "/z", None);
    let _: &mut Response = lg_415_nopatch_ne
        .get_mut_response()
        .set_status_code(HttpStatus::UnsupportedMediaType.code())
        .set_header("x-seed", "1");
    lg_415_nopatch_ne
        .get_mut_response()
        .get_mut_headers()
        .reserve(32);
    assert_eq!(route_eng.apply_response(&mut lg_415_nopatch_ne), 2);

    let wild_cs_eng: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(
        ContentTypeGuardConfig::default().with_default_policy(
            ContentTypeGuardPolicy::default()
                .with_allowed_types(["application/*"])
                .with_required_charset("utf-8"),
        ),
    )
    .unwrap();
    let mut c_wild_cs: Context = make_ctx(
        Method::Post,
        "/api",
        Some("application/json; charset=utf-8"),
    );
    assert!(wild_cs_eng.evaluate_request(&mut c_wild_cs).is_ok());

    let mut c_present_all: Context = make_ctx(Method::Get, "/api", None);
    let _: &mut Response = c_present_all
        .get_mut_response()
        .set_header(HEADER_X_CONTENT_TYPE_OPTIONS, VALUE_NOSNIFF);
    assert_eq!(utf8_none_eng.apply_response(&mut c_present_all), 0);
}
