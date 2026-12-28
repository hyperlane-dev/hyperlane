use super::*;

fn make_ctx(method: Method, path: &str, content_type: Option<&str>) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_method(method);
    ctx.get_mut_request().set_path(path.to_owned());
    ctx.get_mut_request().set_version(HttpVersion::Http1_1);
    if let Some(ct) = content_type {
        let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
        vals.push_back(ct.to_owned());
        let _: Option<VecDeque<String>> = ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(CONTENT_TYPE.to_owned(), vals);
    }
    ctx
}

async fn run_wire_exchange<F, Fut>(handler: F) -> String
where
    F: FnOnce(Stream) -> Fut,
    Fut: Future<Output = ()>,
{
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client_task: JoinHandle<String> = spawn(async move {
        let mut client: TcpStream = TcpStream::connect(addr).await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let _: usize = client.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    });
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    handler(stream).await;
    client_task.await.unwrap()
}

#[test]
fn test_simd_and_token_validation_and_normalization() {
    assert_eq!(
        find_byte_simd(b"application/json; charset=utf-8", b';'),
        Some(16)
    );
    assert_eq!(find_byte_simd(b"0123456789abcdef;tail", b';'), Some(16));
    assert_eq!(find_byte_simd(b"0123456789abcde;tail", b';'), Some(15));
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef", b';'),
        None
    );
    assert_eq!(find_byte_simd(b"short;x", b';'), Some(5));
    assert_eq!(find_byte_simd(b"short", b';'), None);

    assert!(!is_valid_tchar_token(b""));
    assert!(is_valid_tchar_token(b"json"));
    assert!(!is_valid_tchar_token(b"bad space"));
    assert!(is_valid_tchar_token(b"strategic-merge-patch+json"));
    assert!(is_valid_tchar_token(b"0123456789abcdef0123456789abcdef"));
    assert!(!is_valid_tchar_token(b"0123456789abcdef invalid-token!!"));
    assert!(!is_valid_tchar_token(b"0123456789abcdef0123456789abcde "));

    assert!(!has_ctl_bytes(b"short-ok"));
    assert!(has_ctl_bytes(b"bad\r\n"));
    assert!(has_ctl_bytes(b"bad\x7f"));
    assert!(!has_ctl_bytes(
        b"application/json; charset=utf-8; profile=v1"
    ));
    assert!(!has_ctl_bytes(b"0123456789abcdef"));
    assert!(has_ctl_bytes(b"0123456789abcdef\r\n0123456789abcdef"));
    assert!(has_ctl_bytes(b"0123456789abcdef0123456789abcde\x7f"));

    assert_eq!(
        normalize_media_type("  Application/Merge-Patch+JSON ")
            .unwrap()
            .as_ref(),
        MIME_MERGE_PATCH_JSON
    );
    assert!(matches!(
        normalize_media_type("no-slash"),
        Err(AcceptPatchError::InvalidMediaType(_))
    ));
    assert!(matches!(
        normalize_media_type("/subtype"),
        Err(AcceptPatchError::InvalidMediaType(_))
    ));
    assert!(matches!(
        normalize_media_type("application/bad;charset=utf-8"),
        Err(AcceptPatchError::InvalidMediaType(_))
    ));

    assert_eq!(normalize_method_name(" patch ").unwrap().as_ref(), "PATCH");
    assert!(matches!(
        normalize_method_name(""),
        Err(AcceptPatchError::InvalidMethodName(_))
    ));
    assert!(matches!(
        normalize_method_name("BAD METHOD"),
        Err(AcceptPatchError::InvalidMethodName(_))
    ));

    assert_eq!(normalize_path_pattern("/").unwrap().as_ref(), "/");
    assert_eq!(normalize_path_pattern("///").unwrap().as_ref(), "/");
    assert_eq!(
        normalize_path_pattern("/v1/users/").unwrap().as_ref(),
        "/v1/users"
    );
    assert!(matches!(
        normalize_path_pattern(""),
        Err(AcceptPatchError::InvalidPath(_))
    ));
    assert!(matches!(
        normalize_path_pattern("relative"),
        Err(AcceptPatchError::InvalidPath(_))
    ));
    assert!(matches!(
        normalize_path_pattern("/bad\r\n"),
        Err(AcceptPatchError::InvalidPath(_))
    ));
    assert!(matches!(
        normalize_path_pattern("/bad space"),
        Err(AcceptPatchError::InvalidPath(_))
    ));

    assert_eq!(normalize_request_path("/"), "/");
    assert_eq!(normalize_request_path("///"), "/");
    assert_eq!(normalize_request_path("/v1/users/"), "/v1/users");
    assert_eq!(normalize_request_path("/v1/users"), "/v1/users");

    assert_eq!(
        extract_media_type_essence_simd("application/merge-patch+json; charset=utf-8"),
        MIME_MERGE_PATCH_JSON
    );
    assert_eq!(
        extract_media_type_essence_simd("  application/json-patch+json  "),
        MIME_JSON_PATCH_JSON
    );

    let mut num_buf: [MaybeUninit<u8>; USIZE_STACK_CAP] =
        [const { MaybeUninit::uninit() }; USIZE_STACK_CAP];
    assert_eq!(format_usize_stack(0, &mut num_buf), b"0");
    assert_eq!(format_usize_stack(9, &mut num_buf), b"9");
    assert_eq!(format_usize_stack(42, &mut num_buf), b"42");
    assert_eq!(format_usize_stack(12345, &mut num_buf), b"12345");
}

#[test]
fn test_error_display_outcomes_and_presets() {
    assert!(
        AcceptPatchError::InvalidPath("x".to_owned())
            .to_string()
            .contains("x")
    );
    assert!(
        AcceptPatchError::InvalidMediaType("x".to_owned())
            .to_string()
            .contains("x")
    );
    assert!(
        AcceptPatchError::InvalidMethodName("x".to_owned())
            .to_string()
            .contains("x")
    );
    assert!(
        AcceptPatchError::InvalidHeaderValue("x".to_owned())
            .to_string()
            .contains("x")
    );
    assert!(
        !AcceptPatchError::EmptyPatchMediaTypes
            .to_string()
            .is_empty()
    );
    assert!(
        AcceptPatchError::DuplicateRule("/a".to_owned())
            .to_string()
            .contains("/a")
    );
    assert!(!AcceptPatchError::AlreadyInitialized.to_string().is_empty());

    assert_eq!(AcceptPatchOutcome::Allowed.as_action_str(), ACTION_ALLOW);
    assert_eq!(
        AcceptPatchOutcome::OptionsHandled.as_action_str(),
        ACTION_OPTIONS
    );
    assert_eq!(
        AcceptPatchOutcome::Monitored.as_action_str(),
        ACTION_MONITOR
    );
    assert_eq!(
        AcceptPatchOutcome::Rejected415.as_action_str(),
        ACTION_REJECT_415
    );
    assert_eq!(AcceptPatchOutcome::Bypassed.as_action_str(), ACTION_BYPASS);

    let merge_eng: AcceptPatchEngine =
        AcceptPatchEngine::from_preset(AcceptPatchPreset::JsonMergePatch).unwrap();
    assert_eq!(
        merge_eng.accept_patch_header("/items"),
        Some(MIME_MERGE_PATCH_JSON)
    );
    assert_eq!(merge_eng.accept_post_header("/items"), None);
    assert_eq!(merge_eng.allow_header("/items"), None);

    let rfc6902_eng: AcceptPatchEngine =
        AcceptPatchEngine::from_preset(AcceptPatchPreset::JsonPatchRfc6902).unwrap();
    assert_eq!(
        rfc6902_eng.accept_patch_header("/items"),
        Some(MIME_JSON_PATCH_JSON)
    );

    let dual_eng: AcceptPatchEngine =
        AcceptPatchEngine::from_preset(AcceptPatchPreset::DualJsonPatch).unwrap();
    assert_eq!(
        dual_eng.accept_patch_header("/items"),
        Some("application/merge-patch+json, application/json-patch+json")
    );

    let audit_eng: AcceptPatchEngine =
        AcceptPatchEngine::from_preset(AcceptPatchPreset::AuditOnly).unwrap();
    let mut audit_ctx: Context = make_ctx(Method::Patch, "/items", Some(MIME_TEXT_PLAIN));
    assert_eq!(
        audit_eng.evaluate_request_sync(&mut audit_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        AcceptPatchPlugin::summary(&audit_ctx)
            .unwrap()
            .get_outcome(),
        AcceptPatchOutcome::Monitored
    );
    audit_ctx.get_mut_response().set_status_code(200);
    assert_eq!(
        audit_eng.apply_response_sync(&mut audit_ctx),
        Status::Continue
    );
    assert_eq!(
        audit_ctx
            .get_response()
            .get_headers()
            .get(HEADER_X_ACCEPT_PATCH_ACTION)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some(ACTION_MONITOR)
    );

    let disabled_eng: AcceptPatchEngine =
        AcceptPatchEngine::from_preset(AcceptPatchPreset::Disabled).unwrap();
    assert_eq!(disabled_eng.accept_patch_header("/items"), None);
    assert_eq!(disabled_eng.accept_post_header("/items"), None);
    assert_eq!(disabled_eng.allow_header("/items"), None);
    assert!(disabled_eng.is_media_type_allowed("/items", &Method::Patch, Some(MIME_TEXT_PLAIN)));

    let mut dis_cfg: AcceptPatchConfig =
        AcceptPatchConfig::from_preset(AcceptPatchPreset::Disabled)
            .with_emit_diagnostic_header(true);
    dis_cfg.set_enabled(false);
    let dis_diag_eng: AcceptPatchEngine = AcceptPatchEngine::compile(dis_cfg).unwrap();
    let mut dis_ctx: Context = make_ctx(Method::Patch, "/items", Some(MIME_TEXT_PLAIN));
    assert_eq!(
        dis_diag_eng.evaluate_request_sync(&mut dis_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        dis_diag_eng.apply_response_sync(&mut dis_ctx),
        Status::Continue
    );
    assert_eq!(
        dis_ctx
            .get_response()
            .get_headers()
            .get(HEADER_X_ACCEPT_PATCH_ACTION)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some(ACTION_BYPASS)
    );
    let mut dis_no_diag_ctx: Context = make_ctx(Method::Get, "/items", None);
    assert_eq!(
        disabled_eng.apply_response_sync(&mut dis_no_diag_ctx),
        Status::Continue
    );
}

#[test]
fn test_compile_validation_and_duplicate_errors() {
    let bad_ct_cfg: AcceptPatchConfig =
        AcceptPatchConfig::default().with_reject_content_type("bad\r\n");
    assert!(matches!(
        AcceptPatchEngine::compile(bad_ct_cfg),
        Err(AcceptPatchError::InvalidHeaderValue(_))
    ));
    let empty_ct_cfg: AcceptPatchConfig =
        AcceptPatchConfig::default().with_reject_content_type("   ");
    assert!(matches!(
        AcceptPatchEngine::compile(empty_ct_cfg),
        Err(AcceptPatchError::InvalidHeaderValue(_))
    ));

    let empty_patch_cfg: AcceptPatchConfig =
        AcceptPatchConfig::default().with_patch_media_types(Vec::<String>::new());
    assert!(matches!(
        AcceptPatchEngine::compile(empty_patch_cfg),
        Err(AcceptPatchError::EmptyPatchMediaTypes)
    ));

    let bad_media_cfg: AcceptPatchConfig =
        AcceptPatchConfig::default().with_patch_media_types(["not-a-mime"]);
    assert!(matches!(
        AcceptPatchEngine::compile(bad_media_cfg),
        Err(AcceptPatchError::InvalidMediaType(_))
    ));

    let bad_post_cfg: AcceptPatchConfig =
        AcceptPatchConfig::default().with_post_media_types(["bad"]);
    assert!(matches!(
        AcceptPatchEngine::compile(bad_post_cfg),
        Err(AcceptPatchError::InvalidMediaType(_))
    ));

    let bad_allow_cfg: AcceptPatchConfig =
        AcceptPatchConfig::default().with_allow_methods(["BAD METHOD"]);
    assert!(matches!(
        AcceptPatchEngine::compile(bad_allow_cfg),
        Err(AcceptPatchError::InvalidMethodName(_))
    ));

    let bad_rule_path_cfg: AcceptPatchConfig = AcceptPatchConfig::default().with_path_rule(
        AcceptPatchPathRule::prefix("no-slash", [MIME_JSON_PATCH_JSON]),
    );
    assert!(matches!(
        AcceptPatchEngine::compile(bad_rule_path_cfg),
        Err(AcceptPatchError::InvalidPath(_))
    ));

    let bad_excl_path_cfg: AcceptPatchConfig =
        AcceptPatchConfig::default().with_excluded_path("no-slash");
    assert!(matches!(
        AcceptPatchEngine::compile(bad_excl_path_cfg),
        Err(AcceptPatchError::InvalidPath(_))
    ));

    let bad_excl_pref_cfg: AcceptPatchConfig =
        AcceptPatchConfig::default().with_excluded_prefix("no-slash");
    assert!(matches!(
        AcceptPatchEngine::compile(bad_excl_pref_cfg),
        Err(AcceptPatchError::InvalidPath(_))
    ));

    let dup_exact_cfg: AcceptPatchConfig = AcceptPatchConfig::default()
        .with_path_rule(AcceptPatchPathRule::exact("/v1/a/", [MIME_JSON_PATCH_JSON]))
        .with_path_rule(AcceptPatchPathRule::exact("/v1/a", [MIME_MERGE_PATCH_JSON]));
    assert!(matches!(
        AcceptPatchEngine::compile(dup_exact_cfg),
        Err(AcceptPatchError::DuplicateRule(_))
    ));

    let dup_pref_cfg: AcceptPatchConfig = AcceptPatchConfig::default()
        .with_path_rule(AcceptPatchPathRule::prefix(
            "/v1/p/",
            [MIME_JSON_PATCH_JSON],
        ))
        .with_path_rule(AcceptPatchPathRule::prefix(
            "/v1/p",
            [MIME_MERGE_PATCH_JSON],
        ));
    assert!(matches!(
        AcceptPatchEngine::compile(dup_pref_cfg),
        Err(AcceptPatchError::DuplicateRule(_))
    ));

    let bad_rule_media_cfg: AcceptPatchConfig = AcceptPatchConfig::default()
        .with_path_rule(AcceptPatchPathRule::exact("/v1/b", ["bad-mime"]));
    assert!(matches!(
        AcceptPatchEngine::compile(bad_rule_media_cfg),
        Err(AcceptPatchError::InvalidMediaType(_))
    ));
}

#[test]
fn test_enforcement_path_rules_exclusions_and_headers() {
    let cfg: AcceptPatchConfig = AcceptPatchConfig::default()
        .with_patch_media_types([
            MIME_MERGE_PATCH_JSON,
            "APPLICATION/MERGE-PATCH+JSON",
            MIME_STRATEGIC_MERGE_PATCH_JSON,
        ])
        .with_post_media_types([MIME_APPLICATION_JSON, MIME_XML_PATCH_XML])
        .with_allow_methods(["get", "GET", "head", "options", "patch", "post"])
        .with_enforce_patch(true)
        .with_enforce_post(true)
        .with_require_content_type(true)
        .with_handle_options(true)
        .with_advertise_mode(AcceptPatchAdvertiseMode::SuccessAndMethodErrors)
        .with_overwrite_existing(false)
        .with_monitor_only(false)
        .with_emit_diagnostic_header(true)
        .with_reject_body("custom-415")
        .with_excluded_path("/healthz")
        .with_excluded_prefix("/static")
        .with_excluded_prefix("/a")
        .with_path_rule(
            AcceptPatchPathRule::prefix("/v1/docs", [MIME_JSON_PATCH_JSON])
                .with_post_media_types([MIME_TEXT_PLAIN])
                .with_allow_methods(["GET", "OPTIONS", "PATCH"])
                .with_enforce_patch(true)
                .with_enforce_post(true)
                .with_handle_options(true)
                .with_monitor_only(false),
        )
        .with_path_rule(AcceptPatchPathRule::prefix(
            "/v1/docs/nested",
            [MIME_XML_PATCH_XML],
        ))
        .with_path_rule(AcceptPatchPathRule::exact(
            "/v1/exact",
            Vec::<String>::new(),
        ))
        .with_path_rule(AcceptPatchPathRule::bypass_prefix("/v1/bypass"));
    let engine: AcceptPatchEngine = AcceptPatchEngine::compile(cfg).unwrap();

    assert_eq!(engine.accept_patch_header("/healthz"), None);
    assert_eq!(engine.accept_post_header("/healthz"), None);
    assert_eq!(engine.allow_header("/healthz"), None);
    assert!(engine.is_media_type_allowed("/healthz", &Method::Patch, Some(MIME_TEXT_PLAIN)));
    assert!(engine.is_media_type_allowed("/static/app.js", &Method::Patch, Some(MIME_TEXT_PLAIN)));
    assert!(engine.is_media_type_allowed("/a/item", &Method::Patch, Some(MIME_TEXT_PLAIN)));
    assert_eq!(engine.accept_patch_header("/v1/bypass/sub"), None);
    assert_eq!(engine.accept_post_header("/v1/bypass/sub"), None);
    assert_eq!(engine.allow_header("/v1/bypass/sub"), None);
    assert!(engine.is_media_type_allowed("/v1/bypass/sub", &Method::Patch, Some(MIME_TEXT_PLAIN)));

    assert_eq!(
        engine.accept_patch_header("/v1/docs/123"),
        Some(MIME_JSON_PATCH_JSON)
    );
    assert_eq!(
        engine.accept_post_header("/v1/docs/123"),
        Some(MIME_TEXT_PLAIN)
    );
    assert_eq!(
        engine.allow_header("/v1/docs/123"),
        Some("GET, OPTIONS, PATCH")
    );
    assert_eq!(
        engine.accept_patch_header("/v1/docs/nested/1"),
        Some(MIME_XML_PATCH_XML)
    );
    assert_eq!(
        engine.accept_patch_header("/v1/exact"),
        Some("application/merge-patch+json, application/strategic-merge-patch+json")
    );
    assert_eq!(
        engine.accept_post_header("/v1/users"),
        Some("application/json, application/xml-patch+xml")
    );
    assert_eq!(
        engine.allow_header("/v1/users"),
        Some("GET, HEAD, OPTIONS, PATCH, POST")
    );

    assert!(engine.is_media_type_allowed(
        "/v1/users",
        &Method::Patch,
        Some("APPLICATION/MERGE-PATCH+JSON; charset=utf-8")
    ));
    assert!(!engine.is_media_type_allowed("/v1/users", &Method::Patch, Some(MIME_JSON_PATCH_JSON)));
    assert!(!engine.is_media_type_allowed("/v1/users", &Method::Patch, None));
    assert!(engine.is_media_type_allowed("/v1/users", &Method::Post, Some(MIME_APPLICATION_JSON)));
    assert!(!engine.is_media_type_allowed("/v1/users", &Method::Post, Some(MIME_TEXT_PLAIN)));
    assert!(engine.is_media_type_allowed("/v1/users", &Method::Get, None));

    let mut ctx_ok: Context = make_ctx(
        Method::Patch,
        "/v1/users",
        Some("application/merge-patch+json; charset=utf-8"),
    );
    assert_eq!(
        engine.evaluate_request_sync(&mut ctx_ok),
        Some(Status::Continue)
    );
    let sum_ok: AcceptPatchSummary = AcceptPatchPlugin::summary(&ctx_ok).unwrap();
    assert_eq!(sum_ok.get_outcome(), AcceptPatchOutcome::Allowed);
    assert!(!sum_ok.get_matched_override());
    assert!(sum_ok.get_method_enforced());
    assert!(sum_ok.get_media_type_valid());
    assert!(!sum_ok.get_advertised_accept_patch());

    ctx_ok.get_mut_response().set_status_code(200);
    assert_eq!(engine.apply_response_sync(&mut ctx_ok), Status::Continue);
    assert!(
        AcceptPatchPlugin::summary(&ctx_ok)
            .unwrap()
            .get_advertised_accept_patch()
    );
    assert_eq!(
        ctx_ok
            .get_response()
            .get_headers()
            .get(HEADER_ACCEPT_PATCH)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("application/merge-patch+json, application/strategic-merge-patch+json")
    );

    let mut ctx_post_ok: Context = make_ctx(Method::Post, "/v1/docs/1", Some(MIME_TEXT_PLAIN));
    assert_eq!(
        engine.evaluate_request_sync(&mut ctx_post_ok),
        Some(Status::Continue)
    );
    assert!(
        AcceptPatchPlugin::summary(&ctx_post_ok)
            .unwrap()
            .get_matched_override()
    );

    let mut ctx_get: Context = make_ctx(Method::Get, "/v1/users", None);
    assert_eq!(
        engine.evaluate_request_sync(&mut ctx_get),
        Some(Status::Continue)
    );
    ctx_get.get_mut_response().set_status_code(500);
    assert_eq!(engine.apply_response_sync(&mut ctx_get), Status::Continue);
    assert!(
        !ctx_get
            .get_response()
            .get_headers()
            .contains_key(HEADER_ACCEPT_PATCH)
    );

    let mut ctx_405: Context = make_ctx(Method::Get, "/v1/users", None);
    ctx_405.get_mut_response().set_status_code(405);
    assert_eq!(engine.apply_response_sync(&mut ctx_405), Status::Continue);
    assert!(
        ctx_405
            .get_response()
            .get_headers()
            .contains_key(HEADER_ACCEPT_PATCH)
    );

    let mut ctx_415_resp: Context = make_ctx(Method::Get, "/v1/users", None);
    ctx_415_resp.get_mut_response().set_status_code(415);
    ctx_415_resp
        .get_mut_response()
        .set_header("Accept-Patch", "custom/existing");
    assert_eq!(
        engine.apply_response_sync(&mut ctx_415_resp),
        Status::Continue
    );
    assert_eq!(
        ctx_415_resp
            .get_response()
            .get_headers()
            .get("Accept-Patch")
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("custom/existing")
    );

    let mut ctx_excl: Context = make_ctx(Method::Patch, "/healthz", Some(MIME_TEXT_PLAIN));
    assert_eq!(
        engine.evaluate_request_sync(&mut ctx_excl),
        Some(Status::Continue)
    );
    assert_eq!(engine.apply_response_sync(&mut ctx_excl), Status::Continue);
    assert_eq!(
        AcceptPatchPlugin::summary(&ctx_excl).unwrap().get_outcome(),
        AcceptPatchOutcome::Bypassed
    );

    let mut ctx_byp: Context = make_ctx(Method::Patch, "/v1/bypass/1", Some(MIME_TEXT_PLAIN));
    assert_eq!(
        engine.evaluate_request_sync(&mut ctx_byp),
        Some(Status::Continue)
    );
    assert_eq!(engine.apply_response_sync(&mut ctx_byp), Status::Continue);
    assert_eq!(
        AcceptPatchPlugin::summary(&ctx_byp).unwrap().get_outcome(),
        AcceptPatchOutcome::Bypassed
    );

    let mut ctx_rej: Context = make_ctx(Method::Patch, "/v1/users", Some(MIME_TEXT_PLAIN));
    assert_eq!(engine.evaluate_request_sync(&mut ctx_rej), None);
    assert_eq!(
        AcceptPatchPlugin::summary(&ctx_rej).unwrap().get_outcome(),
        AcceptPatchOutcome::Rejected415
    );
    assert_eq!(
        take_pending_wire(&mut ctx_rej),
        Some(PendingWireKind::Reject415(0))
    );
    assert_eq!(take_pending_wire(&mut ctx_rej), None);

    let mut ctx_opt: Context = make_ctx(Method::Options, "/v1/docs/1", None);
    assert_eq!(engine.evaluate_request_sync(&mut ctx_opt), None);
    assert_eq!(
        AcceptPatchPlugin::summary(&ctx_opt).unwrap().get_outcome(),
        AcceptPatchOutcome::OptionsHandled
    );
    assert_eq!(
        take_pending_wire(&mut ctx_opt),
        Some(PendingWireKind::Options204(1))
    );

    let snap: AcceptPatchMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_total_requests(), 7);
    assert_eq!(snap.get_patch_allowed(), 1);
    assert_eq!(snap.get_post_allowed(), 1);
    assert_eq!(snap.get_rejected_415(), 1);
    assert_eq!(snap.get_options_handled(), 1);
    assert_eq!(snap.get_bypassed(), 2);
    assert!(snap.get_headers_advertised() >= 3);
    assert_eq!(snap.get_monitored(), 0);
    engine.reset_metrics();
    assert_eq!(engine.metrics().get_total_requests(), 0);
}

#[test]
fn test_advertise_modes_overwrite_large_tables_and_optional_ct() {
    let mut big_cfg: AcceptPatchConfig = AcceptPatchConfig::default()
        .with_require_content_type(false)
        .with_advertise_mode(AcceptPatchAdvertiseMode::OptionsOnly)
        .with_overwrite_existing(true)
        .with_excluded_prefix("/");
    for i in 0..10usize {
        big_cfg = big_cfg.with_path_rule(AcceptPatchPathRule::exact(
            format!("/exact/{i}"),
            [MIME_JSON_PATCH_JSON],
        ));
    }
    let big_excl_eng: AcceptPatchEngine = AcceptPatchEngine::compile(big_cfg).unwrap();
    assert!(big_excl_eng.is_media_type_allowed("/anything", &Method::Patch, Some(MIME_TEXT_PLAIN)));

    let mut exact_map_cfg: AcceptPatchConfig = AcceptPatchConfig::default()
        .with_require_content_type(false)
        .with_advertise_mode(AcceptPatchAdvertiseMode::OptionsOnly)
        .with_overwrite_existing(true)
        .with_path_rule(AcceptPatchPathRule::prefix("/", [MIME_MERGE_PATCH_JSON]));
    for i in 0..10usize {
        exact_map_cfg = exact_map_cfg.with_path_rule(AcceptPatchPathRule::exact(
            format!("/exact/{i}"),
            [MIME_JSON_PATCH_JSON],
        ));
    }
    let map_eng: AcceptPatchEngine = AcceptPatchEngine::compile(exact_map_cfg).unwrap();
    assert_eq!(
        map_eng.accept_patch_header("/exact/5"),
        Some(MIME_JSON_PATCH_JSON)
    );
    assert_eq!(
        map_eng.accept_patch_header("/fallback"),
        Some(MIME_MERGE_PATCH_JSON)
    );
    assert!(map_eng.is_media_type_allowed("/exact/5", &Method::Patch, None));
    let mut ctx_no_ct: Context = make_ctx(Method::Patch, "/exact/5", None);
    assert_eq!(
        map_eng.evaluate_request_sync(&mut ctx_no_ct),
        Some(Status::Continue)
    );

    let mut ctx_get_opt_only: Context = make_ctx(Method::Get, "/exact/5", None);
    ctx_get_opt_only.get_mut_response().set_status_code(200);
    assert_eq!(
        map_eng.apply_response_sync(&mut ctx_get_opt_only),
        Status::Continue
    );
    assert!(
        !ctx_get_opt_only
            .get_response()
            .get_headers()
            .contains_key(HEADER_ACCEPT_PATCH)
    );

    let mut ctx_opt_only: Context = make_ctx(Method::Options, "/exact/5", None);
    ctx_opt_only.get_mut_response().set_status_code(200);
    ctx_opt_only
        .get_mut_response()
        .set_header("Accept-Patch", "old/type");
    assert_eq!(
        map_eng.apply_response_sync(&mut ctx_opt_only),
        Status::Continue
    );
    assert_eq!(
        ctx_opt_only
            .get_response()
            .get_headers()
            .get(HEADER_ACCEPT_PATCH)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some(MIME_JSON_PATCH_JSON)
    );

    let always_cfg: AcceptPatchConfig = AcceptPatchConfig::default()
        .with_enforce_patch(false)
        .with_patch_media_types(Vec::<String>::new())
        .with_advertise_mode(AcceptPatchAdvertiseMode::Always)
        .with_excluded_path("/skip")
        .with_path_rule(AcceptPatchPathRule::bypass_prefix("/byp"));
    let always_eng: AcceptPatchEngine = AcceptPatchEngine::compile(always_cfg).unwrap();
    let mut ctx_always: Context = make_ctx(Method::Get, "/any", None);
    ctx_always.get_mut_response().set_status_code(500);
    assert_eq!(
        always_eng.apply_response_sync(&mut ctx_always),
        Status::Continue
    );
    let mut ctx_always_excl: Context = make_ctx(Method::Get, "/skip", None);
    assert_eq!(
        always_eng.apply_response_sync(&mut ctx_always_excl),
        Status::Continue
    );
    let mut ctx_always_byp: Context = make_ctx(Method::Get, "/byp/1", None);
    assert_eq!(
        always_eng.apply_response_sync(&mut ctx_always_byp),
        Status::Continue
    );

    let pref_only_cfg: AcceptPatchConfig = AcceptPatchConfig::default()
        .with_path_rule(AcceptPatchPathRule::prefix("/docs", [MIME_JSON_PATCH_JSON]));
    let pref_eng: AcceptPatchEngine = AcceptPatchEngine::compile(pref_only_cfg).unwrap();
    assert_eq!(
        pref_eng.accept_patch_header("/x"),
        Some(MIME_MERGE_PATCH_JSON)
    );
    assert_eq!(
        pref_eng.accept_patch_header("/docs/1"),
        Some(MIME_JSON_PATCH_JSON)
    );
    assert_eq!(
        pref_eng.accept_patch_header("/doc"),
        Some(MIME_MERGE_PATCH_JSON)
    );
    assert_eq!(
        pref_eng.accept_patch_header("/docsx"),
        Some(MIME_MERGE_PATCH_JSON)
    );
}

#[test]
fn test_compact_and_large_map_helpers() {
    let mut req_hdrs: RequestHeaders = RequestHeaders::default();
    assert_eq!(find_request_content_type(&req_hdrs), None);
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back(MIME_MERGE_PATCH_JSON.to_owned());
    let _: Option<VecDeque<String>> = req_hdrs.insert("x-a".to_owned(), dq.clone());
    assert_eq!(find_request_content_type(&req_hdrs), None);
    let _: Option<VecDeque<String>> = req_hdrs.insert("Content-Type".to_owned(), dq.clone());
    assert_eq!(
        find_request_content_type(&req_hdrs),
        Some(MIME_MERGE_PATCH_JSON)
    );
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = req_hdrs.insert(format!("x-h-{i}"), dq.clone());
    }
    assert_eq!(
        find_request_content_type(&req_hdrs),
        Some(MIME_MERGE_PATCH_JSON)
    );
    let _: Option<VecDeque<String>> = req_hdrs.insert(CONTENT_TYPE.to_owned(), dq.clone());
    assert_eq!(
        find_request_content_type(&req_hdrs),
        Some(MIME_MERGE_PATCH_JSON)
    );
    let mut big_miss: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = big_miss.insert(format!("x-m-{i}"), dq.clone());
    }
    assert_eq!(find_request_content_type(&big_miss), None);

    let mut resp: Response = Response::default();
    assert!(stamp_response_header_in_place(
        &mut resp,
        HEADER_ACCEPT_PATCH,
        "a/b",
        false
    ));
    assert!(!stamp_response_header_in_place(
        &mut resp,
        HEADER_ACCEPT_PATCH,
        "c/d",
        false
    ));
    assert!(stamp_response_header_in_place(
        &mut resp,
        HEADER_ACCEPT_PATCH,
        "a/b",
        true
    ));
    assert!(stamp_response_header_in_place(
        &mut resp,
        HEADER_ACCEPT_PATCH,
        "c/d",
        true
    ));
    resp.get_mut_headers()
        .get_mut(HEADER_ACCEPT_PATCH)
        .unwrap()
        .clear();
    assert!(stamp_response_header_in_place(
        &mut resp,
        HEADER_ACCEPT_PATCH,
        "e/f",
        true
    ));
    resp.set_header("x-other", "1");
    assert!(stamp_response_header_in_place(
        &mut resp,
        HEADER_ALLOW,
        "GET",
        false
    ));
    resp.set_header("Accept-Post", "old/v");
    assert!(!stamp_response_header_in_place(
        &mut resp,
        HEADER_ACCEPT_POST,
        "new/v",
        false
    ));
    assert!(stamp_response_header_in_place(
        &mut resp,
        HEADER_ACCEPT_POST,
        "new/v",
        true
    ));

    let mut big_resp: Response = Response::default();
    for i in 0..20usize {
        big_resp.set_header(format!("x-r-{i}"), "v");
    }
    assert!(stamp_response_header_in_place(
        &mut big_resp,
        HEADER_ACCEPT_PATCH,
        "a/b",
        false
    ));
    assert!(!stamp_response_header_in_place(
        &mut big_resp,
        HEADER_ACCEPT_PATCH,
        "c/d",
        false
    ));
    assert!(stamp_response_header_in_place(
        &mut big_resp,
        HEADER_ACCEPT_PATCH,
        "a/b",
        true
    ));
    assert!(stamp_response_header_in_place(
        &mut big_resp,
        HEADER_ACCEPT_PATCH,
        "c/d",
        true
    ));
    big_resp.set_header("Accept-Post", "old/v");
    assert!(!stamp_response_header_in_place(
        &mut big_resp,
        HEADER_ACCEPT_POST,
        "new/v",
        false
    ));
    assert!(stamp_response_header_in_place(
        &mut big_resp,
        HEADER_ACCEPT_POST,
        "new/v",
        true
    ));

    let mut ctx: Context = Context::default();
    assert!(get_summary_slot(&ctx).is_none());
    assert!(take_pending_wire(&mut ctx).is_none());
    ctx.set_attribute("p0", 1u8);
    assert!(get_summary_slot(&ctx).is_none());
    assert!(take_pending_wire(&mut ctx).is_none());
    let summary: AcceptPatchSummary = AcceptPatchSummary::default();
    put_summary_slot(&mut ctx, summary);
    put_summary_slot(&mut ctx, summary);
    let shared_s: ArcAnySendSync =
        Arc::clone(ctx.get_attributes().get(ATTR_SUMMARY_MAP_KEY).unwrap());
    put_summary_slot(&mut ctx, summary);
    drop(shared_s);
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(9u8));
    put_summary_slot(&mut ctx, summary);

    store_pending_wire(&mut ctx, PendingWireKind::Reject415(0));
    store_pending_wire(&mut ctx, PendingWireKind::Options204(0));
    let shared_w: ArcAnySendSync =
        Arc::clone(ctx.get_attributes().get(ATTR_PENDING_WIRE_MAP_KEY).unwrap());
    assert_eq!(take_pending_wire(&mut ctx), None);
    store_pending_wire(&mut ctx, PendingWireKind::Reject415(0));
    drop(shared_w);
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_PENDING_WIRE_MAP_KEY.to_owned(), Arc::new(9u8));
    store_pending_wire(&mut ctx, PendingWireKind::Reject415(0));
    assert_eq!(
        take_pending_wire(&mut ctx),
        Some(PendingWireKind::Reject415(0))
    );

    for i in 0..20usize {
        ctx.set_attribute(format!("big-{i}"), i);
    }
    assert!(get_summary_slot(&ctx).is_some());
    put_summary_slot(&mut ctx, summary);
    store_pending_wire(&mut ctx, PendingWireKind::Options204(0));
    assert_eq!(
        take_pending_wire(&mut ctx),
        Some(PendingWireKind::Options204(0))
    );

    let mut big_empty: Context = Context::default();
    for i in 0..20usize {
        big_empty.set_attribute(format!("be-{i}"), i);
    }
    assert!(get_summary_slot(&big_empty).is_none());
    assert!(take_pending_wire(&mut big_empty).is_none());
    put_summary_slot(&mut big_empty, summary);
    store_pending_wire(&mut big_empty, PendingWireKind::Reject415(0));
}

#[test]
fn test_wire_frames_h2_fallback_and_global_plugin_hooks() {
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let mut uninit_ctx: Context = make_ctx(Method::Patch, "/items", Some(MIME_TEXT_PLAIN));
        assert!(!AcceptPatchPlugin::is_initialized());
        assert!(AcceptPatchPlugin::get().is_none());
        assert!(AcceptPatchPlugin::metrics().is_none());
        AcceptPatchPlugin::reset_metrics();
        let _: String = run_wire_exchange(|mut stream: Stream| async move {
            assert_eq!(
                AcceptPatchRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
                Some(Status::Continue)
            );
            assert_eq!(
                AcceptPatchResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
                Some(Status::Continue)
            );
            let req_hook: AcceptPatchRequestHook =
                AcceptPatchRequestHook::new(&mut stream, &mut uninit_ctx).await;
            assert_eq!(
                req_hook.handle(&mut stream, &mut uninit_ctx).await,
                Status::Continue
            );
            let resp_hook: AcceptPatchResponseHook =
                AcceptPatchResponseHook::new(&mut stream, &mut uninit_ctx).await;
            assert_eq!(
                resp_hook.handle(&mut stream, &mut uninit_ctx).await,
                Status::Continue
            );
        })
        .await;

        let cfg: AcceptPatchConfig =
            AcceptPatchConfig::from_preset(AcceptPatchPreset::DualJsonPatch)
                .with_post_media_types([MIME_APPLICATION_JSON])
                .with_allow_methods(["GET", "OPTIONS", "PATCH", "POST"])
                .with_handle_options(true)
                .with_emit_diagnostic_header(true);
        let engine: AcceptPatchEngine = AcceptPatchPlugin::init(cfg).unwrap();
        assert!(AcceptPatchPlugin::is_initialized());
        assert!(AcceptPatchPlugin::get().is_some());
        assert!(matches!(
            AcceptPatchPlugin::init_preset(AcceptPatchPreset::JsonMergePatch),
            Err(AcceptPatchError::AlreadyInitialized)
        ));

        let wire_415_full: String = run_wire_exchange(|mut stream: Stream| async move {
            let mut ctx: Context = make_ctx(Method::Patch, "/v1/items", Some(MIME_TEXT_PLAIN));
            assert_eq!(
                AcceptPatchRequestHook::try_handle_sync(&mut stream, &mut ctx),
                None
            );
            let hook: AcceptPatchRequestHook =
                AcceptPatchRequestHook::new(&mut stream, &mut ctx).await;
            assert_eq!(hook.handle(&mut stream, &mut ctx).await, Status::Reject);
        })
        .await;
        assert!(wire_415_full.starts_with("HTTP/1.1 415 Unsupported Media Type\r\n"));
        assert!(wire_415_full.contains(
            "accept-patch: application/merge-patch+json, application/json-patch+json\r\n"
        ));
        assert!(wire_415_full.contains("accept-post: application/json\r\n"));
        assert!(wire_415_full.contains("allow: GET, OPTIONS, PATCH, POST\r\n"));
        assert!(wire_415_full.contains("x-accept-patch-action: reject-415\r\n"));
        assert!(wire_415_full.contains("unsupported_media_type"));

        let eng_head: AcceptPatchEngine = engine.clone();
        let wire_415_head: String = run_wire_exchange(|mut stream: Stream| async move {
            let mut ctx: Context = make_ctx(Method::Head, "/v1/items", None);
            let _: Result<(), ResponseError> = eng_head
                .emit_pending_wire(&mut stream, &mut ctx, PendingWireKind::Reject415(0))
                .await;
        })
        .await;
        assert!(wire_415_head.starts_with("HTTP/1.1 415 Unsupported Media Type\r\n"));
        assert!(wire_415_head.ends_with("\r\n\r\n"));

        let wire_204_opt: String = run_wire_exchange(|mut stream: Stream| async move {
            let mut ctx: Context = make_ctx(Method::Options, "/v1/items", None);
            let hook: AcceptPatchRequestHook =
                AcceptPatchRequestHook::new(&mut stream, &mut ctx).await;
            assert_eq!(hook.handle(&mut stream, &mut ctx).await, Status::Reject);
        })
        .await;
        assert!(wire_204_opt.starts_with("HTTP/1.1 204 No Content\r\n"));
        assert!(wire_204_opt.contains(
            "accept-patch: application/merge-patch+json, application/json-patch+json\r\n"
        ));
        assert!(wire_204_opt.contains("x-accept-patch-action: options\r\n"));

        let eng_h2_415: AcceptPatchEngine = engine.clone();
        let wire_h2_415: String = run_wire_exchange(|mut stream: Stream| async move {
            let mut ctx: Context = make_ctx(Method::Patch, "/v1/items", Some(MIME_TEXT_PLAIN));
            ctx.get_mut_request().set_version(HttpVersion::Http2);
            let _: Result<(), ResponseError> = eng_h2_415
                .emit_pending_wire(&mut stream, &mut ctx, PendingWireKind::Reject415(0))
                .await;
        })
        .await;
        assert!(wire_h2_415.contains("415"));
        assert!(wire_h2_415.contains("accept-patch"));

        let eng_h2_head: AcceptPatchEngine = engine.clone();
        let wire_h2_head_415: String = run_wire_exchange(|mut stream: Stream| async move {
            let mut ctx: Context = make_ctx(Method::Head, "/v1/items", None);
            ctx.get_mut_request().set_version(HttpVersion::Http2);
            let _: Result<(), ResponseError> = eng_h2_head
                .emit_pending_wire(&mut stream, &mut ctx, PendingWireKind::Reject415(0))
                .await;
        })
        .await;
        assert!(wire_h2_head_415.contains("415"));

        let wire_h2_204: String = run_wire_exchange(|mut stream: Stream| async move {
            let mut ctx: Context = make_ctx(Method::Options, "/v1/items", None);
            ctx.get_mut_request().set_version(HttpVersion::Http2);
            let _: Result<(), ResponseError> = engine
                .emit_pending_wire(&mut stream, &mut ctx, PendingWireKind::Options204(0))
                .await;
        })
        .await;
        assert!(wire_h2_204.contains("204"));
        assert!(wire_h2_204.contains("accept-patch"));

        let mut h2_minimal_cfg: AcceptPatchConfig = AcceptPatchConfig::default()
            .with_enforce_patch(false)
            .with_patch_media_types(Vec::<String>::new());
        h2_minimal_cfg.set_emit_diagnostic_header(false);
        let h2_min_eng: AcceptPatchEngine = AcceptPatchEngine::compile(h2_minimal_cfg).unwrap();
        let _: String = run_wire_exchange(|mut stream: Stream| async move {
            let mut ctx: Context = make_ctx(Method::Patch, "/v1/items", None);
            ctx.get_mut_request().set_version(HttpVersion::Http2);
            let _: Result<(), ResponseError> = h2_min_eng
                .emit_pending_wire(&mut stream, &mut ctx, PendingWireKind::Reject415(0))
                .await;
            let _: Result<(), ResponseError> = h2_min_eng
                .emit_pending_wire(&mut stream, &mut ctx, PendingWireKind::Options204(0))
                .await;
        })
        .await;

        let mut pass_ctx: Context =
            make_ctx(Method::Patch, "/v1/items", Some(MIME_MERGE_PATCH_JSON));
        let _: String = run_wire_exchange(|mut stream: Stream| async move {
            assert_eq!(
                AcceptPatchRequestHook::try_handle_sync(&mut stream, &mut pass_ctx),
                Some(Status::Continue)
            );
            pass_ctx.get_mut_response().set_status_code(200);
            assert_eq!(
                AcceptPatchResponseHook::try_handle_sync(&mut stream, &mut pass_ctx),
                Some(Status::Continue)
            );
            let req_hook: AcceptPatchRequestHook =
                AcceptPatchRequestHook::new(&mut stream, &mut pass_ctx).await;
            assert_eq!(
                req_hook.handle(&mut stream, &mut pass_ctx).await,
                Status::Continue
            );
            let resp_hook: AcceptPatchResponseHook =
                AcceptPatchResponseHook::new(&mut stream, &mut pass_ctx).await;
            assert_eq!(
                resp_hook.handle(&mut stream, &mut pass_ctx).await,
                Status::Continue
            );
        })
        .await;

        assert!(AcceptPatchPlugin::metrics().unwrap().get_total_requests() >= 3);
        AcceptPatchPlugin::reset_metrics();
        assert_eq!(
            AcceptPatchPlugin::metrics().unwrap().get_total_requests(),
            0
        );
    });
}

#[test]
fn test_accept_patch_full_branch_coverage_edges() {
    let allowed_slice: [Box<str>; 1] = [Box::from(MIME_MERGE_PATCH_JSON)];
    let len_mask: u64 = build_media_type_len_mask(&allowed_slice);
    assert!(!content_type_matches_allowed_masked(
        "application/merge-patch+xxxx",
        &allowed_slice,
        len_mask
    ));
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/docs", "/docs"));

    let mut fresh_pending_ctx: Context = Context::default();
    store_pending_wire(&mut fresh_pending_ctx, PendingWireKind::Reject415(0));
    assert_eq!(
        take_pending_wire(&mut fresh_pending_ctx),
        Some(PendingWireKind::Reject415(0))
    );
    let _: Option<ArcAnySendSync> = fresh_pending_ctx
        .get_mut_attributes()
        .insert(ATTR_PENDING_WIRE_MAP_KEY.to_owned(), Arc::new(9u8));
    assert_eq!(take_pending_wire(&mut fresh_pending_ctx), None);

    let mut req_hdrs: RequestHeaders = RequestHeaders::default();
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back(MIME_MERGE_PATCH_JSON.to_owned());
    let _: Option<VecDeque<String>> = req_hdrs.insert("x-twelve-len".to_owned(), dq.clone());
    assert_eq!(find_request_content_type(&req_hdrs), None);
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = req_hdrs.insert(format!("x-h-{i}"), dq.clone());
    }
    assert_eq!(find_request_content_type(&req_hdrs), None);

    let mut resp_sm: Response = Response::default();
    resp_sm.set_header("x-accept-123", "1");
    assert!(stamp_response_header_in_place(
        &mut resp_sm,
        HEADER_ACCEPT_PATCH,
        MIME_MERGE_PATCH_JSON,
        false
    ));
    let mut resp_big: Response = Response::default();
    for i in 0..20usize {
        resp_big.set_header(format!("x-b-{i}"), "v");
    }
    let _: Option<VecDeque<String>> = resp_big
        .get_mut_headers()
        .insert(HEADER_ACCEPT_PATCH.to_owned(), VecDeque::new());
    assert!(stamp_response_header_in_place(
        &mut resp_big,
        HEADER_ACCEPT_PATCH,
        MIME_MERGE_PATCH_JSON,
        true
    ));

    let mut big_ctx: Context = Context::default();
    for i in 0..20usize {
        big_ctx.set_attribute(format!("k-{i}"), i);
    }
    assert!(get_summary_slot(&big_ctx).is_none());
    assert!(take_pending_wire(&mut big_ctx).is_none());
    store_pending_wire(&mut big_ctx, PendingWireKind::Options204(0));
    assert_eq!(
        take_pending_wire(&mut big_ctx),
        Some(PendingWireKind::Options204(0))
    );

    let mut many_exact_cfg: AcceptPatchConfig = AcceptPatchConfig::default()
        .with_path_rule(AcceptPatchPathRule::prefix(
            "/v1/docs",
            [MIME_JSON_PATCH_JSON],
        ))
        .with_path_rule(AcceptPatchPathRule::prefix(
            "/v1/cats",
            [MIME_JSON_PATCH_JSON],
        ));
    for i in 0..10usize {
        many_exact_cfg = many_exact_cfg.with_path_rule(AcceptPatchPathRule::exact(
            format!("/ex-{i}"),
            [MIME_JSON_PATCH_JSON],
        ));
    }
    let many_exact_eng: AcceptPatchEngine = AcceptPatchEngine::compile(many_exact_cfg).unwrap();
    assert_eq!(
        many_exact_eng.accept_patch_header("/ex-5"),
        Some(MIME_JSON_PATCH_JSON)
    );
    assert_eq!(
        many_exact_eng.accept_patch_header("/ex-miss"),
        Some(MIME_MERGE_PATCH_JSON)
    );

    let no_enforce_eng: AcceptPatchEngine = AcceptPatchEngine::compile(
        AcceptPatchConfig::default()
            .with_enforce_patch(false)
            .with_enforce_post(false)
            .with_handle_options(false)
            .with_patch_media_types(Vec::<String>::new())
            .with_post_media_types(Vec::<String>::new())
            .with_allow_methods(Vec::<String>::new()),
    )
    .unwrap();
    assert!(no_enforce_eng.is_media_type_allowed("/x", &Method::Patch, Some("text/plain")));
    assert!(no_enforce_eng.is_media_type_allowed("/x", &Method::Post, Some("text/plain")));
    let mut opt_ctx: Context = make_ctx(Method::Options, "/x", None);
    assert_eq!(
        no_enforce_eng.evaluate_request_sync(&mut opt_ctx),
        Some(Status::Continue)
    );
    opt_ctx.get_mut_response().set_status_code(200);
    assert_eq!(
        no_enforce_eng.apply_response_sync(&mut opt_ctx),
        Status::Continue
    );
    opt_ctx.get_mut_response().set_header("x-pre", "1");
    assert_eq!(
        no_enforce_eng.apply_response_sync(&mut opt_ctx),
        Status::Continue
    );

    let direct_resp_eng: AcceptPatchEngine =
        AcceptPatchEngine::from_preset(AcceptPatchPreset::JsonMergePatch).unwrap();
    let mut direct_ctx: Context = make_ctx(Method::Get, "/direct", None);
    direct_ctx.get_mut_response().set_status_code(200);
    assert_eq!(
        direct_resp_eng.apply_response_sync(&mut direct_ctx),
        Status::Continue
    );
    assert!(
        AcceptPatchPlugin::summary(&direct_ctx)
            .unwrap()
            .get_advertised_accept_patch()
    );
}

#[test]
fn test_accept_patch_r80_coverage_edges() {
    let allowed_pair: [Box<str>; 2] = [
        Box::from("application/json"),
        Box::from("application/merge-patch+json"),
    ];
    let pair_mask: u64 = build_media_type_len_mask(&allowed_pair);
    assert!(content_type_matches_allowed_masked(
        "application/merge-patch+json",
        &allowed_pair,
        pair_mask
    ));
    let mut cfg: AcceptPatchConfig = AcceptPatchConfig::default()
        .with_advertise_mode(AcceptPatchAdvertiseMode::OptionsOnly)
        .with_excluded_path("/longer-ex")
        .with_excluded_path("/ex")
        .with_excluded_path("/")
        .with_excluded_prefix("/longer-pref")
        .with_excluded_prefix("/pr")
        .with_excluded_prefix("/")
        .with_path_rule(AcceptPatchPathRule::exact("/", [MIME_JSON_PATCH_JSON]))
        .with_path_rule(AcceptPatchPathRule::exact(
            "/longer-rule",
            [MIME_JSON_PATCH_JSON],
        ))
        .with_path_rule(AcceptPatchPathRule::exact("/a", [MIME_JSON_PATCH_JSON]))
        .with_path_rule(AcceptPatchPathRule::prefix(
            "/longer-p",
            [MIME_JSON_PATCH_JSON],
        ))
        .with_path_rule(AcceptPatchPathRule::prefix("/d", [MIME_JSON_PATCH_JSON]))
        .with_path_rule(AcceptPatchPathRule::prefix("/", [MIME_JSON_PATCH_JSON]));
    for i in 0..10usize {
        cfg = cfg.with_path_rule(AcceptPatchPathRule::exact(
            format!("/r-{i}"),
            [MIME_JSON_PATCH_JSON],
        ));
    }
    let eng: AcceptPatchEngine = AcceptPatchEngine::compile(cfg).unwrap();
    let mut ctx_root_excl: Context = make_ctx(Method::Patch, "/", Some("text/plain"));
    assert_eq!(
        eng.evaluate_request_sync(&mut ctx_root_excl),
        Some(Status::Continue)
    );
    let eng_no_root_pref: AcceptPatchEngine = AcceptPatchEngine::compile(
        AcceptPatchConfig::default()
            .with_advertise_mode(AcceptPatchAdvertiseMode::OptionsOnly)
            .with_excluded_path("/ex-a")
            .with_excluded_path("/ex-long-path")
            .with_excluded_path("/")
            .with_excluded_prefix("/ign-long")
            .with_excluded_prefix("/ig")
            .with_path_rule(AcceptPatchPathRule::exact("/r-0", [MIME_JSON_PATCH_JSON]))
            .with_path_rule(AcceptPatchPathRule::exact("/r-1", [MIME_JSON_PATCH_JSON]))
            .with_path_rule(AcceptPatchPathRule::exact("/r-2", [MIME_JSON_PATCH_JSON]))
            .with_path_rule(AcceptPatchPathRule::exact("/r-3", [MIME_JSON_PATCH_JSON]))
            .with_path_rule(AcceptPatchPathRule::exact("/r-4", [MIME_JSON_PATCH_JSON]))
            .with_path_rule(AcceptPatchPathRule::exact("/r-5", [MIME_JSON_PATCH_JSON]))
            .with_path_rule(AcceptPatchPathRule::exact("/r-6", [MIME_JSON_PATCH_JSON]))
            .with_path_rule(AcceptPatchPathRule::exact("/r-7", [MIME_JSON_PATCH_JSON]))
            .with_path_rule(AcceptPatchPathRule::exact("/r-8", [MIME_JSON_PATCH_JSON]))
            .with_path_rule(AcceptPatchPathRule::exact(
                "/r-999999",
                [MIME_JSON_PATCH_JSON],
            ))
            .with_path_rule(AcceptPatchPathRule::prefix("/docs", [MIME_JSON_PATCH_JSON])),
    )
    .unwrap();
    let mut ctx_excl_miss: Context = make_ctx(Method::Get, "/ex-b", None);
    assert_eq!(
        eng_no_root_pref.evaluate_request_sync(&mut ctx_excl_miss),
        Some(Status::Continue)
    );
    ctx_excl_miss.get_mut_response().set_status_code(200);
    ctx_excl_miss.get_mut_response().set_header("x-pre", "1");
    assert_eq!(
        eng_no_root_pref.apply_response_sync(&mut ctx_excl_miss),
        Status::Continue
    );
    let mut ctx_map_miss: Context = make_ctx(Method::Get, "/r-x", None);
    assert_eq!(
        eng_no_root_pref.evaluate_request_sync(&mut ctx_map_miss),
        Some(Status::Continue)
    );
    let eng_adv: AcceptPatchEngine = AcceptPatchEngine::compile(
        AcceptPatchConfig::default()
            .with_path_rule(AcceptPatchPathRule::prefix("/docs", [MIME_JSON_PATCH_JSON])),
    )
    .unwrap();
    let mut ctx_big: Context = make_ctx(Method::Get, "/docs/x", None);
    for i in 0..20usize {
        ctx_big.set_attribute(format!("pad-{i}"), i);
    }
    assert_eq!(
        eng_adv.evaluate_request_sync(&mut ctx_big),
        Some(Status::Continue)
    );
    let shared_arc: ArcAnySendSync =
        Arc::clone(ctx_big.get_attributes().get(ATTR_SUMMARY_MAP_KEY).unwrap());
    ctx_big.get_mut_response().set_status_code(200);
    assert_eq!(eng_adv.apply_response_sync(&mut ctx_big), Status::Continue);
    drop(shared_arc);
    let mut ctx_wrong_slot: Context = make_ctx(Method::Get, "/docs/x", None);
    let _: Option<ArcAnySendSync> = ctx_wrong_slot
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(1u8));
    ctx_wrong_slot.get_mut_response().set_status_code(200);
    assert_eq!(
        eng_adv.apply_response_sync(&mut ctx_wrong_slot),
        Status::Continue
    );
    let mut ctx_no_ow: Context = make_ctx(Method::Get, "/docs/x", None);
    ctx_no_ow.get_mut_response().set_status_code(200);
    ctx_no_ow
        .get_mut_response()
        .set_header(HEADER_ACCEPT_PATCH, "custom/patch");
    ctx_no_ow
        .get_mut_response()
        .set_header(HEADER_ACCEPT_POST, "custom/post");
    ctx_no_ow.get_mut_response().set_header(HEADER_ALLOW, "GET");
    assert_eq!(
        eng_adv.apply_response_sync(&mut ctx_no_ow),
        Status::Continue
    );
}

#[test]
fn test_accept_patch_r99_simd_and_single_pass_coverage() {
    assert_eq!(extract_media_type_essence_simd(""), "");
    assert_eq!(extract_media_type_essence_simd("   "), "");
    assert_eq!(
        extract_media_type_essence_simd(" application/json "),
        "application/json"
    );
    assert_eq!(
        extract_media_type_essence_simd("application/json "),
        "application/json"
    );

    let long_allowed: [Box<str>; 1] = [Box::from("application/vnd.acme.enterprise-patch+json")];
    let long_mask: u64 = build_media_type_len_mask(&long_allowed);
    assert!(content_type_matches_allowed_masked(
        "APPLICATION/VND.ACME.ENTERPRISE-PATCH+JSON",
        &long_allowed,
        long_mask
    ));
    assert!(!content_type_matches_allowed_masked(
        "xpplication/vnd.acme.enterprise-patch+json",
        &long_allowed,
        long_mask
    ));
    assert!(!content_type_matches_allowed_masked(
        "application/vnd.acme.enterprise-patch+jsox",
        &long_allowed,
        long_mask
    ));

    let mut resp_empty_dq: Response = Response::default();
    resp_empty_dq
        .get_mut_headers()
        .insert(HEADER_ACCEPT_PATCH.to_owned(), VecDeque::new());
    resp_empty_dq.get_mut_headers().insert(
        HEADER_ACCEPT_POST.to_owned(),
        VecDeque::from(["old".to_owned()]),
    );
    resp_empty_dq
        .get_mut_headers()
        .insert(HEADER_ALLOW.to_owned(), VecDeque::from(["GET".to_owned()]));
    resp_empty_dq.get_mut_headers().insert(
        HEADER_X_ACCEPT_PATCH_ACTION.to_owned(),
        VecDeque::from(["allowed".to_owned()]),
    );
    assert_eq!(
        stamp_capability_headers_single_pass(
            &mut resp_empty_dq,
            Some("application/json"),
            Some("application/json"),
            Some("GET, PATCH"),
            Some("advertised"),
            true
        ),
        (true, true)
    );
    assert_eq!(
        stamp_capability_headers_single_pass(
            &mut resp_empty_dq,
            Some("application/json"),
            Some("application/json"),
            Some("GET, PATCH"),
            Some("advertised"),
            false
        ),
        (false, false)
    );

    let mut resp_noise: Response = Response::default();
    resp_noise.set_header("accept-other", "1");
    resp_noise.set_header("content-type", "1");
    resp_noise.set_header("x-other-11c", "1");
    resp_noise.set_header("x-5ch", "1");
    resp_noise.set_header("x-other-header-21char", "1");
    assert_eq!(
        stamp_capability_headers_single_pass(&mut resp_noise, None, None, None, None, false),
        (false, false)
    );
    assert_eq!(
        stamp_capability_headers_single_pass(
            &mut resp_noise,
            Some("application/json"),
            Some("application/json"),
            Some("GET"),
            Some("advertised"),
            false
        ),
        (true, true)
    );

    let mut resp_ci_ap: Response = Response::default();
    resp_ci_ap.get_mut_headers().insert(
        "Accept-Patch".to_owned(),
        VecDeque::from(["old".to_owned()]),
    );
    assert_eq!(
        stamp_capability_headers_single_pass(
            &mut resp_ci_ap,
            Some("application/json"),
            None,
            None,
            None,
            true
        ),
        (true, true)
    );
    let mut resp_ci_apost: Response = Response::default();
    resp_ci_apost
        .get_mut_headers()
        .insert("Accept-Post".to_owned(), VecDeque::from(["old".to_owned()]));
    assert_eq!(
        stamp_capability_headers_single_pass(
            &mut resp_ci_apost,
            None,
            Some("application/json"),
            None,
            None,
            false
        ),
        (false, false)
    );
    let mut resp_ci_allow: Response = Response::default();
    resp_ci_allow
        .get_mut_headers()
        .insert("Allow".to_owned(), VecDeque::from(["GET".to_owned()]));
    assert_eq!(
        stamp_capability_headers_single_pass(
            &mut resp_ci_allow,
            None,
            None,
            Some("GET, PATCH"),
            None,
            true
        ),
        (true, false)
    );
    let mut resp_ci_diag: Response = Response::default();
    resp_ci_diag.get_mut_headers().insert(
        "X-Accept-Patch-Action".to_owned(),
        VecDeque::from(["old".to_owned()]),
    );
    assert_eq!(
        stamp_capability_headers_single_pass(
            &mut resp_ci_diag,
            None,
            None,
            None,
            Some("advertised"),
            false
        ),
        (false, false)
    );

    let mut resp_big: Response = Response::default();
    resp_big.get_mut_headers().reserve(32);
    for i in 0..20usize {
        resp_big.set_header(format!("x-pad-{i}"), "1");
    }
    assert_eq!(
        stamp_capability_headers_single_pass(
            &mut resp_big,
            Some("application/json"),
            Some("application/json"),
            Some("GET"),
            Some("advertised"),
            false
        ),
        (true, true)
    );
    assert_eq!(
        stamp_capability_headers_single_pass(
            &mut resp_big,
            Some("application/json"),
            Some("application/json"),
            Some("GET"),
            Some("advertised"),
            false
        ),
        (false, false)
    );

    let mut empty_ctx_mark: Context = Context::default();
    assert_eq!(
        update_summary_for_response(&mut empty_ctx_mark, false, false),
        AcceptPatchOutcome::Allowed
    );
    let mut ctx_mark: Context = make_ctx(Method::Get, "/m", None);
    ctx_mark.set_attribute("x", 1u8);
    let same_len_sum: String = "z".repeat(ATTR_SUMMARY_MAP_KEY.len());
    ctx_mark
        .get_mut_attributes()
        .insert(same_len_sum, Arc::new(1u8));
    assert_eq!(
        update_summary_for_response(&mut ctx_mark, false, false),
        AcceptPatchOutcome::Allowed
    );
    assert_eq!(
        update_summary_for_response(&mut ctx_mark, true, false),
        AcceptPatchOutcome::Allowed
    );
    assert_eq!(
        update_summary_for_response(&mut ctx_mark, false, false),
        AcceptPatchOutcome::Allowed
    );
    ctx_mark
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(7u8));
    assert_eq!(
        update_summary_for_response(&mut ctx_mark, false, false),
        AcceptPatchOutcome::Allowed
    );

    let diag_eng: AcceptPatchEngine = AcceptPatchEngine::compile(
        AcceptPatchConfig::default()
            .with_emit_diagnostic_header(true)
            .with_excluded_path("/healthz")
            .with_path_rule(AcceptPatchPathRule::bypass_prefix("/bypass")),
    )
    .unwrap();
    let mut ctx_byp_sum: Context = make_ctx(Method::Get, "/healthz", None);
    assert_eq!(
        diag_eng.evaluate_request_sync(&mut ctx_byp_sum),
        Some(Status::Continue)
    );
    ctx_byp_sum.get_mut_response().set_status_code(200);
    assert_eq!(
        diag_eng.apply_response_sync(&mut ctx_byp_sum),
        Status::Continue
    );
    let mut ctx_dir_excl: Context = make_ctx(Method::Get, "/healthz", None);
    ctx_dir_excl.get_mut_response().set_status_code(200);
    assert_eq!(
        diag_eng.apply_response_sync(&mut ctx_dir_excl),
        Status::Continue
    );
    let mut ctx_dir_byp: Context = make_ctx(Method::Get, "/bypass/item", None);
    ctx_dir_byp.get_mut_response().set_status_code(200);
    assert_eq!(
        diag_eng.apply_response_sync(&mut ctx_dir_byp),
        Status::Continue
    );
    let no_diag_eng: AcceptPatchEngine = AcceptPatchEngine::compile(
        AcceptPatchConfig::default()
            .with_emit_diagnostic_header(false)
            .with_excluded_path("/healthz")
            .with_path_rule(AcceptPatchPathRule::bypass_prefix("/bypass")),
    )
    .unwrap();
    let mut ctx_dir_excl2: Context = make_ctx(Method::Get, "/healthz", None);
    ctx_dir_excl2.get_mut_response().set_status_code(200);
    assert_eq!(
        no_diag_eng.apply_response_sync(&mut ctx_dir_excl2),
        Status::Continue
    );
    let mut ctx_byp_sum2: Context = make_ctx(Method::Get, "/healthz", None);
    assert_eq!(
        no_diag_eng.evaluate_request_sync(&mut ctx_byp_sum2),
        Some(Status::Continue)
    );
    ctx_byp_sum2.get_mut_response().set_status_code(200);
    assert_eq!(
        no_diag_eng.apply_response_sync(&mut ctx_byp_sum2),
        Status::Continue
    );
    let mut ctx_dir_byp2: Context = make_ctx(Method::Get, "/bypass/item", None);
    ctx_dir_byp2.get_mut_response().set_status_code(200);
    assert_eq!(
        no_diag_eng.apply_response_sync(&mut ctx_dir_byp2),
        Status::Continue
    );
}
