use super::*;

fn make_ctx(
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    querys: &[(&str, &str)],
) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    let _: &mut Request = req
        .set_method(method)
        .set_version(HttpVersion::Http1_1)
        .set_path(path.to_owned());
    for &(k, v) in headers {
        let mut dq: VecDeque<String> = VecDeque::new();
        dq.push_back(v.to_owned());
        let _: Option<VecDeque<String>> = req.get_mut_headers().insert(k.to_ascii_lowercase(), dq);
    }
    for &(k, v) in querys {
        let mut dq: VecDeque<String> = VecDeque::new();
        dq.push_back(v.to_owned());
        let _: Option<VecDeque<String>> = req.get_mut_querys().insert(k.to_owned(), dq);
    }
    ctx
}

async fn make_connected_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr: SocketAddr = listener.local_addr().expect("local addr");
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.expect("client connect");
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.expect("server accept");
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

#[test]
fn test_simd_validators_method_mask_and_error_display() {
    assert!(!is_valid_ascii_token_simd(b"", 16));
    assert!(!is_valid_ascii_token_simd(b"0123456789abcdefg", 16));
    assert!(is_valid_ascii_token_simd(b"X-HTTP-Method-Override", 64));
    assert!(is_valid_ascii_token_simd(b"0123456789abcdef", 64));
    assert!(is_valid_ascii_token_simd(b"0123456789abcdef!#$%", 64));
    assert!(is_valid_ascii_token_simd(b"0123456789!bcdefghij", 64));
    assert!(!is_valid_ascii_token_simd(b"0123456789abcdef bad", 64));
    assert!(!is_valid_ascii_token_simd(b"bad header", 64));
    assert!(!is_valid_ascii_token_simd(b"0123456789abcde\n", 64));
    assert_eq!(find_byte_simd(b"abc,def", b','), Some(3));
    assert_eq!(find_byte_simd(b"abcdef", b','), None);
    assert_eq!(find_byte_simd(b"0123456789abcdef,tail", b','), Some(16));
    assert_eq!(find_byte_simd(b"0123456789,bcdefghijklmn", b','), Some(10));
    assert_eq!(find_byte_simd(b"0123456789abcdefghijklmnop", b','), None);
    assert_eq!(
        parse_canonical_override_method("PUT"),
        Some((Method::Put, METHOD_BIT_PUT))
    );
    assert_eq!(
        parse_canonical_override_method(" get "),
        Some((Method::Get, METHOD_BIT_GET))
    );
    assert_eq!(
        parse_canonical_override_method("post"),
        Some((Method::Post, METHOD_BIT_POST))
    );
    assert_eq!(
        parse_canonical_override_method("HeAd"),
        Some((Method::Head, METHOD_BIT_HEAD))
    );
    assert_eq!(
        parse_canonical_override_method("patch"),
        Some((Method::Patch, METHOD_BIT_PATCH))
    );
    assert_eq!(
        parse_canonical_override_method("DELETE"),
        Some((Method::Delete, METHOD_BIT_DELETE))
    );
    assert_eq!(
        parse_canonical_override_method("options"),
        Some((Method::Options, METHOD_BIT_OPTIONS))
    );
    assert_eq!(parse_canonical_override_method("TRACE"), None);
    assert_eq!(parse_canonical_override_method("CONNECT"), None);
    assert_eq!(parse_canonical_override_method("FOO"), None);
    assert_eq!(parse_canonical_override_method("FOOB"), None);
    assert_eq!(parse_canonical_override_method("FOOBA"), None);
    assert_eq!(parse_canonical_override_method("FOOBAR"), None);
    assert_eq!(parse_canonical_override_method("FOOBARZ"), None);
    assert_eq!(parse_canonical_override_method("LONGMETHOD"), None);
    assert_eq!(parse_canonical_override_method("BAD\r\n"), None);
    assert_eq!(parse_canonical_override_method(""), None);
    let mut mask: MethodOverrideMethodMask = MethodOverrideMethodMask::empty();
    assert!(mask.is_empty());
    mask |= MethodOverrideMethodMask::single(&Method::Post);
    assert!(!mask.is_empty());
    assert!(mask.contains(&Method::Post));
    assert!(!mask.contains(&Method::Get));
    let combined: MethodOverrideMethodMask =
        MethodOverrideMethodMask::post_only() | MethodOverrideMethodMask::rest_targets();
    let intersect: MethodOverrideMethodMask = combined & MethodOverrideMethodMask::post_only();
    assert_eq!(intersect, MethodOverrideMethodMask::post_only());
    assert!(MethodOverrideMethodMask::from_bits(METHOD_BIT_TRACE).contains_forbidden_target());
    assert!(MethodOverrideMethodMask::from_bits(METHOD_BIT_CONNECT).contains_forbidden_target());
    assert!(!MethodOverrideMethodMask::rest_targets().contains_forbidden_target());
    assert_eq!(method_to_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_to_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_to_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_to_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(method_to_bit(&Method::Trace), METHOD_BIT_TRACE);
    assert_eq!(method_to_bit(&Method::Connect), METHOD_BIT_CONNECT);
    assert_eq!(method_to_bit(&Method::Unknown("CUSTOM".to_owned())), 0);
    assert_eq!(method_as_str(&Method::Get), "GET");
    assert_eq!(method_as_str(&Method::Post), "POST");
    assert_eq!(method_as_str(&Method::Put), "PUT");
    assert_eq!(method_as_str(&Method::Delete), "DELETE");
    assert_eq!(method_as_str(&Method::Patch), "PATCH");
    assert_eq!(method_as_str(&Method::Head), "HEAD");
    assert_eq!(method_as_str(&Method::Options), "OPTIONS");
    assert_eq!(method_as_str(&Method::Trace), "TRACE");
    assert_eq!(method_as_str(&Method::Connect), "CONNECT");
    assert_eq!(
        method_as_str(&Method::Unknown("PROPFIND".to_owned())),
        "PROPFIND"
    );
    let all_mask: u16 = (((((METHOD_BIT_GET | METHOD_BIT_HEAD) | METHOD_BIT_POST)
        | METHOD_BIT_PUT)
        | METHOD_BIT_PATCH)
        | METHOD_BIT_DELETE)
        | METHOD_BIT_OPTIONS;
    assert_eq!(
        format_allow_header(all_mask).as_ref(),
        "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
    );
    let errs: [MethodOverrideError; 8] = [
        MethodOverrideError::InvalidHeaderName("bad".to_owned()),
        MethodOverrideError::InvalidQueryParam("bad".to_owned()),
        MethodOverrideError::InvalidPath("bad".to_owned()),
        MethodOverrideError::EmptySourceMethods,
        MethodOverrideError::EmptyTargetMethods,
        MethodOverrideError::ForbiddenTargetMethod,
        MethodOverrideError::NoOverrideSources,
        MethodOverrideError::AlreadyInitialized,
    ];
    for err in errs {
        assert!(!err.to_string().is_empty());
    }
}

#[test]
fn test_config_presets_validation_and_debug() {
    let default_cfg: MethodOverrideConfig = MethodOverrideConfig::default();
    assert_eq!(
        default_cfg,
        MethodOverrideConfig::from_preset(MethodOverridePreset::RestStandard)
    );
    let q_cfg: MethodOverrideConfig =
        MethodOverrideConfig::from_preset(MethodOverridePreset::RestWithQuery);
    assert!(q_cfg.get_allow_query_param());
    let strict_cfg: MethodOverrideConfig =
        MethodOverrideConfig::from_preset(MethodOverridePreset::StrictEnforce);
    assert_eq!(
        strict_cfg.get_disallowed_action(),
        MethodOverrideDisallowedAction::RejectMethodNotAllowed
    );
    let disabled_cfg: MethodOverrideConfig =
        MethodOverrideConfig::from_preset(MethodOverridePreset::Disabled);
    assert!(!disabled_cfg.get_enabled());
    let disabled_eng: MethodOverrideEngine =
        MethodOverrideEngine::compile(disabled_cfg).expect("disabled compile");
    let dbg_str: String = format!("{disabled_eng:?}");
    assert!(dbg_str.contains("MethodOverrideEngine"));
    assert_eq!(
        MethodOverrideEngine::compile(
            MethodOverrideConfig::default()
                .with_allowed_source_methods(MethodOverrideMethodMask::empty())
        )
        .unwrap_err(),
        MethodOverrideError::EmptySourceMethods
    );
    assert_eq!(
        MethodOverrideEngine::compile(
            MethodOverrideConfig::default()
                .with_allowed_target_methods(MethodOverrideMethodMask::empty())
        )
        .unwrap_err(),
        MethodOverrideError::EmptyTargetMethods
    );
    assert_eq!(
        MethodOverrideEngine::compile(
            MethodOverrideConfig::default()
                .with_allowed_target_methods(MethodOverrideMethodMask::from_bits(METHOD_BIT_TRACE))
        )
        .unwrap_err(),
        MethodOverrideError::ForbiddenTargetMethod
    );
    assert_eq!(
        MethodOverrideEngine::compile(
            MethodOverrideConfig::default().with_header_names(["bad header"])
        )
        .unwrap_err(),
        MethodOverrideError::InvalidHeaderName("bad header".to_owned())
    );
    assert_eq!(
        MethodOverrideEngine::compile(
            MethodOverrideConfig::default().with_query_param_name("bad param")
        )
        .unwrap_err(),
        MethodOverrideError::InvalidQueryParam("bad param".to_owned())
    );
    assert_eq!(
        MethodOverrideEngine::compile(
            MethodOverrideConfig::default()
                .with_header_names(Vec::<String>::new())
                .with_allow_query_param(false)
        )
        .unwrap_err(),
        MethodOverrideError::NoOverrideSources
    );
    assert_eq!(
        MethodOverrideEngine::compile(
            MethodOverrideConfig::default()
                .with_path_rule(MethodOverridePathRule::new("no-leading-slash"))
        )
        .unwrap_err(),
        MethodOverrideError::InvalidPath("no-leading-slash".to_owned())
    );
    assert_eq!(
        MethodOverrideEngine::compile(
            MethodOverrideConfig::default().with_path_rule(
                MethodOverridePathRule::new("/api")
                    .with_allowed_source_methods(MethodOverrideMethodMask::empty())
            )
        )
        .unwrap_err(),
        MethodOverrideError::EmptySourceMethods
    );
    assert_eq!(
        MethodOverrideEngine::compile(
            MethodOverrideConfig::default().with_path_rule(
                MethodOverridePathRule::new("/api")
                    .with_allowed_target_methods(MethodOverrideMethodMask::empty())
            )
        )
        .unwrap_err(),
        MethodOverrideError::EmptyTargetMethods
    );
    assert_eq!(
        MethodOverrideEngine::compile(MethodOverrideConfig::default().with_path_rule(
            MethodOverridePathRule::new("/api").with_allowed_target_methods(
                MethodOverrideMethodMask::from_bits(METHOD_BIT_CONNECT)
            )
        ))
        .unwrap_err(),
        MethodOverrideError::ForbiddenTargetMethod
    );
    assert_eq!(
        MethodOverrideEngine::compile(
            MethodOverrideConfig::default().with_excluded_path("/bad path")
        )
        .unwrap_err(),
        MethodOverrideError::InvalidPath("/bad path".to_owned())
    );
    assert_eq!(
        MethodOverrideEngine::compile(MethodOverrideConfig::default().with_excluded_prefix(""))
            .unwrap_err(),
        MethodOverrideError::InvalidPath(String::new())
    );
    let dedup_cfg: MethodOverrideConfig = MethodOverrideConfig::default()
        .with_enabled(true)
        .with_header_names(["X-HTTP-Method-Override", "x-http-method-override"])
        .with_allow_query_param(true)
        .with_query_param_name("_method")
        .with_disallowed_action(MethodOverrideDisallowedAction::Ignore)
        .with_emit_vary(true)
        .with_emit_original_method_header(true);
    let dedup_eng: MethodOverrideEngine =
        MethodOverrideEngine::compile(dedup_cfg).expect("dedup compile");
    assert_eq!(dedup_eng.frozen_vary_header(), "X-HTTP-Method-Override");
    assert!(normalize_path_pattern("/").unwrap().as_ref() == "/");
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(!matches_segment_prefix("/a", "/api"));
    assert!(!matches_segment_prefix("/apiv2", "/api"));
    assert!(matches_segment_prefix("/api/v1", "/api"));
}

#[test]
fn test_header_priority_query_exclusions_path_rules_and_keepalive() {
    let cfg: MethodOverrideConfig =
        MethodOverrideConfig::from_preset(MethodOverridePreset::RestWithQuery)
            .with_emit_original_method_header(true)
            .with_excluded_path("/health")
            .with_excluded_prefix("/internal")
            .with_path_rule(MethodOverridePathRule::disabled("/readonly"))
            .with_path_rule(
                MethodOverridePathRule::new("/forms")
                    .with_allow_query_param(true)
                    .with_allowed_target_methods(MethodOverrideMethodMask::single(&Method::Delete))
                    .with_disallowed_action(MethodOverrideDisallowedAction::RejectBadRequest),
            )
            .with_path_rule(
                MethodOverridePathRule::new("/forms/special")
                    .with_allow_query_param(false)
                    .with_allowed_source_methods(
                        MethodOverrideMethodMask::post_only()
                            | MethodOverrideMethodMask::single(&Method::Put),
                    ),
            );
    let engine: MethodOverrideEngine = MethodOverrideEngine::compile(cfg).expect("compile");
    let mut ctx_prio: Context = make_ctx(
        Method::Post,
        "/items/1",
        &[
            ("x-method-override", "PATCH"),
            ("x-http-method", "PUT"),
            ("x-http-method-override", "DELETE"),
        ],
        &[("_method", "PUT")],
    );
    assert_eq!(
        engine.process_request_sync(&mut ctx_prio),
        Some(Status::Continue)
    );
    assert_eq!(*ctx_prio.get_request().get_method(), Method::Delete);
    let state: MethodOverrideState = MethodOverridePlugin::state(&ctx_prio).expect("state");
    assert!(state.get_overridden());
    assert_eq!(*state.get_original_method(), Method::Post);
    assert_eq!(*state.get_effective_method(), Method::Delete);
    assert_eq!(state.get_source(), Some(MethodOverrideSource::Header));
    assert_eq!(state.get_outcome(), MethodOverrideOutcome::Applied);
    assert_eq!(
        MethodOverridePlugin::original_method(&ctx_prio),
        Some(Method::Post)
    );
    assert!(engine.apply_response(&mut ctx_prio));
    assert_eq!(
        ctx_prio
            .get_response()
            .try_get_header_front(HEADER_X_ORIGINAL_METHOD)
            .as_deref(),
        Some("POST")
    );
    let _: &mut Request = ctx_prio.get_mut_request().set_method(Method::Post);
    assert_eq!(
        engine.process_request_sync(&mut ctx_prio),
        Some(Status::Continue)
    );
    assert!(engine.apply_response(&mut ctx_prio));
    let mut ctx_rank2: Context = make_ctx(
        Method::Post,
        "/items/2",
        &[("x-method-override", "PATCH")],
        &[],
    );
    assert_eq!(
        engine.process_request_sync(&mut ctx_rank2),
        Some(Status::Continue)
    );
    assert_eq!(*ctx_rank2.get_request().get_method(), Method::Patch);
    let mut ctx_query: Context = make_ctx(Method::Post, "/items/3", &[], &[("_method", "put")]);
    assert_eq!(
        engine.process_request_sync(&mut ctx_query),
        Some(Status::Continue)
    );
    assert_eq!(*ctx_query.get_request().get_method(), Method::Put);
    assert_eq!(
        MethodOverridePlugin::state(&ctx_query)
            .unwrap()
            .get_source(),
        Some(MethodOverrideSource::QueryParam)
    );
    let mut ctx_get_blocked: Context = make_ctx(
        Method::Get,
        "/items/4",
        &[("x-http-method-override", "DELETE")],
        &[],
    );
    assert_eq!(
        engine.process_request_sync(&mut ctx_get_blocked),
        Some(Status::Continue)
    );
    assert_eq!(*ctx_get_blocked.get_request().get_method(), Method::Get);
    assert_eq!(
        MethodOverridePlugin::state(&ctx_get_blocked)
            .unwrap()
            .get_outcome(),
        MethodOverrideOutcome::IgnoredDisallowed
    );
    assert_eq!(
        MethodOverridePlugin::original_method(&ctx_get_blocked),
        None
    );
    let mut ctx_trace: Context = make_ctx(
        Method::Post,
        "/items/5",
        &[("x-http-method-override", "TRACE")],
        &[],
    );
    assert_eq!(
        engine.process_request_sync(&mut ctx_trace),
        Some(Status::Continue)
    );
    assert_eq!(*ctx_trace.get_request().get_method(), Method::Post);
    let mut ctx_no_cand: Context = make_ctx(Method::Post, "/", &[], &[]);
    assert_eq!(
        engine.process_request_sync(&mut ctx_no_cand),
        Some(Status::Continue)
    );
    assert!(engine.apply_response(&mut ctx_no_cand));
    let mut ctx_excl: Context = make_ctx(
        Method::Post,
        "/health",
        &[("x-http-method-override", "DELETE")],
        &[],
    );
    assert_eq!(
        engine.process_request_sync(&mut ctx_excl),
        Some(Status::Continue)
    );
    assert_eq!(*ctx_excl.get_request().get_method(), Method::Post);
    assert!(!engine.apply_response(&mut ctx_excl));
    let mut ctx_excl_pref: Context = make_ctx(
        Method::Post,
        "/internal/job",
        &[("x-http-method-override", "DELETE")],
        &[],
    );
    assert_eq!(
        engine.process_request_sync(&mut ctx_excl_pref),
        Some(Status::Continue)
    );
    assert!(!engine.apply_response(&mut ctx_excl_pref));
    let mut ctx_disabled_rule: Context = make_ctx(
        Method::Post,
        "/readonly/doc",
        &[("x-http-method-override", "DELETE")],
        &[],
    );
    assert_eq!(
        engine.process_request_sync(&mut ctx_disabled_rule),
        Some(Status::Continue)
    );
    assert!(!engine.apply_response(&mut ctx_disabled_rule));
    let mut ctx_form_bad: Context =
        make_ctx(Method::Post, "/forms/submit", &[], &[("_method", "PATCH")]);
    assert_eq!(engine.process_request_sync(&mut ctx_form_bad), None);
    let mut ctx_form_special: Context = make_ctx(
        Method::Put,
        "/forms/special/item",
        &[("x-http-method-override", "PATCH")],
        &[],
    );
    assert_eq!(
        engine.process_request_sync(&mut ctx_form_special),
        Some(Status::Continue)
    );
    assert_eq!(*ctx_form_special.get_request().get_method(), Method::Patch);
    let mut ctx_empty_hdr_val: Context = make_ctx(Method::Post, "/items/6", &[], &[]);
    let _: Option<VecDeque<String>> = ctx_empty_hdr_val
        .get_mut_request()
        .get_mut_headers()
        .insert("x-http-method-override".to_owned(), VecDeque::new());
    assert_eq!(
        engine.process_request_sync(&mut ctx_empty_hdr_val),
        Some(Status::Continue)
    );
    let snap: MethodOverrideMetricsSnapshot = engine.metrics();
    assert!(snap.get_total_requests() >= 10);
    assert!(snap.get_overridden_total() >= 4);
    assert!(snap.get_overridden_via_header() >= 3);
    assert!(snap.get_overridden_via_query() >= 1);
    assert!(snap.get_disallowed_ignored() >= 2);
    assert!(snap.get_disallowed_rejected() >= 1);
    assert!(snap.get_skipped_requests() >= 4);
    assert!(snap.get_vary_emitted() >= 2);
    assert!(snap.get_original_method_emitted() >= 2);
}

#[test]
fn test_large_maps_exclusions_vary_merging_and_slot_edge_cases() {
    let mut cfg: MethodOverrideConfig =
        MethodOverrideConfig::from_preset(MethodOverridePreset::RestWithQuery);
    for idx in 0..10 {
        cfg = cfg.with_excluded_path(format!("/skip/{idx}"));
    }
    let engine: MethodOverrideEngine = MethodOverrideEngine::compile(cfg).expect("compile");
    let mut ctx_skip: Context = make_ctx(
        Method::Post,
        "/skip/7",
        &[("x-http-method-override", "DELETE")],
        &[],
    );
    assert_eq!(
        engine.process_request_sync(&mut ctx_skip),
        Some(Status::Continue)
    );
    assert_eq!(*ctx_skip.get_request().get_method(), Method::Post);
    let mut ctx_many: Context = make_ctx(Method::Post, "/many", &[], &[]);
    for idx in 0..14 {
        let mut dq: VecDeque<String> = VecDeque::new();
        dq.push_back("v".to_owned());
        let _: Option<VecDeque<String>> = ctx_many
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-extra-{idx}"), dq);
    }
    let mut dq_ov: VecDeque<String> = VecDeque::new();
    dq_ov.push_back("PATCH".to_owned());
    let _: Option<VecDeque<String>> = ctx_many
        .get_mut_request()
        .get_mut_headers()
        .insert("x-http-method-override".to_owned(), dq_ov);
    assert_eq!(
        engine.process_request_sync(&mut ctx_many),
        Some(Status::Continue)
    );
    assert_eq!(*ctx_many.get_request().get_method(), Method::Patch);
    let mut ctx_many_q: Context = make_ctx(Method::Post, "/many-q", &[], &[]);
    for idx in 0..6 {
        let mut dq: VecDeque<String> = VecDeque::new();
        dq.push_back("v".to_owned());
        let _: Option<VecDeque<String>> = ctx_many_q
            .get_mut_request()
            .get_mut_querys()
            .insert(format!("q{idx}"), dq);
    }
    let mut dq_mq: VecDeque<String> = VecDeque::new();
    dq_mq.push_back("DELETE".to_owned());
    let _: Option<VecDeque<String>> = ctx_many_q
        .get_mut_request()
        .get_mut_querys()
        .insert("_method".to_owned(), dq_mq);
    assert_eq!(
        engine.process_request_sync(&mut ctx_many_q),
        Some(Status::Continue)
    );
    assert_eq!(*ctx_many_q.get_request().get_method(), Method::Delete);
    let mut ctx_attrs: Context = Context::default();
    assert_eq!(MethodOverridePlugin::state(&ctx_attrs), None);
    assert_eq!(take_reject_pending(&mut ctx_attrs), None);
    for idx in 0..6 {
        let _: &mut Context = ctx_attrs.set_attribute(format!("k{idx}"), idx);
    }
    let st: MethodOverrideState = MethodOverrideState {
        original_method: Method::Post,
        effective_method: Method::Put,
        overridden: true,
        source: Some(MethodOverrideSource::Header),
        outcome: MethodOverrideOutcome::Applied,
    };
    store_state_in_place(&mut ctx_attrs, st.clone());
    assert_eq!(MethodOverridePlugin::state(&ctx_attrs), Some(st.clone()));
    let shared_st: ArcAnySendSync = Arc::clone(
        ctx_attrs
            .get_attributes()
            .get(ATTR_METHOD_OVERRIDE_STATE_MAP_KEY)
            .unwrap(),
    );
    store_state_in_place(&mut ctx_attrs, st.clone());
    drop(shared_st);
    let _: Option<ArcAnySendSync> = ctx_attrs
        .get_mut_attributes()
        .insert(ATTR_METHOD_OVERRIDE_STATE_MAP_KEY.to_owned(), Arc::new(1u8));
    store_state_in_place(&mut ctx_attrs, st.clone());
    let pending: MethodOverrideRejectPending = MethodOverrideRejectPending {
        action: MethodOverrideDisallowedAction::RejectMethodNotAllowed,
        allow_mask: DEFAULT_ALLOWED_TARGET_BITS,
    };
    stage_reject_pending(&mut ctx_attrs, pending);
    assert_eq!(take_reject_pending(&mut ctx_attrs), Some(pending));
    assert_eq!(take_reject_pending(&mut ctx_attrs), None);
    let shared_p: ArcAnySendSync = Arc::clone(
        ctx_attrs
            .get_attributes()
            .get(ATTR_METHOD_OVERRIDE_REJECT_MAP_KEY)
            .unwrap(),
    );
    stage_reject_pending(&mut ctx_attrs, pending);
    drop(shared_p);
    let mut ctx_small_attr: Context = Context::default();
    let _: &mut Context = ctx_small_attr.set_attribute("other", 1u8);
    assert_eq!(MethodOverridePlugin::state(&ctx_small_attr), None);
    assert_eq!(take_reject_pending(&mut ctx_small_attr), None);
    stage_reject_pending(&mut ctx_small_attr, pending);
    let shared_sp: ArcAnySendSync = Arc::clone(
        ctx_small_attr
            .get_attributes()
            .get(ATTR_METHOD_OVERRIDE_REJECT_MAP_KEY)
            .unwrap(),
    );
    stage_reject_pending(&mut ctx_small_attr, pending);
    drop(shared_sp);
    let shared_take: ArcAnySendSync = Arc::clone(
        ctx_small_attr
            .get_attributes()
            .get(ATTR_METHOD_OVERRIDE_REJECT_MAP_KEY)
            .unwrap(),
    );
    assert_eq!(take_reject_pending(&mut ctx_small_attr), None);
    drop(shared_take);
    assert_eq!(take_reject_pending(&mut ctx_small_attr), Some(pending));
    let mut resp: Response = Response::default();
    let tokens: [Box<str>; 2] = [
        Box::from("X-HTTP-Method-Override"),
        Box::from("X-HTTP-Method"),
    ];
    assert!(!merge_vary_headers(&mut resp, &[], ""));
    let _: &mut Response = resp.set_header("x-other", "1");
    assert!(merge_vary_headers(
        &mut resp,
        &tokens,
        "X-HTTP-Method-Override, X-HTTP-Method"
    ));
    assert!(!merge_vary_headers(
        &mut resp,
        &tokens,
        "X-HTTP-Method-Override, X-HTTP-Method"
    ));
    let mut resp_star: Response = Response::default();
    let _: &mut Response = resp_star.set_header(VARY, "*");
    assert!(!merge_vary_headers(
        &mut resp_star,
        &tokens,
        "X-HTTP-Method-Override, X-HTTP-Method"
    ));
    let mut resp_empty_dq: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_empty_dq
        .get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    assert!(merge_vary_headers(
        &mut resp_empty_dq,
        &tokens,
        "X-HTTP-Method-Override"
    ));
    let mut resp_blank: Response = Response::default();
    let _: &mut Response = resp_blank.set_header(VARY, "   ");
    assert!(merge_vary_headers(
        &mut resp_blank,
        &tokens,
        "X-HTTP-Method-Override"
    ));
    let mut resp_merge: Response = Response::default();
    let _: &mut Response = resp_merge.set_header(VARY, "Accept-Encoding");
    assert!(merge_vary_headers(
        &mut resp_merge,
        &tokens,
        "X-HTTP-Method-Override, X-HTTP-Method"
    ));
    assert_eq!(
        resp_merge.try_get_header_front(VARY).as_deref(),
        Some("Accept-Encoding, X-HTTP-Method-Override, X-HTTP-Method")
    );
    let long_tokens: Vec<Box<str>> = (0..12)
        .map(|i: usize| Box::from(format!("X-Very-Long-Method-Override-Header-{i:02}")))
        .collect();
    let mut resp_spill: Response = Response::default();
    let _: &mut Response = resp_spill.set_header(VARY, "Origin");
    assert!(merge_vary_headers(&mut resp_spill, &long_tokens, "Origin"));
    assert!(resp_spill.try_get_header_front(VARY).unwrap().len() > VARY_MERGE_STACK_CAP);
    let mut resp_hdr: Response = Response::default();
    set_response_header_in_place(&mut resp_hdr, HEADER_X_ORIGINAL_METHOD, "POST");
    set_response_header_in_place(&mut resp_hdr, HEADER_X_ORIGINAL_METHOD, "POST");
    set_response_header_in_place(&mut resp_hdr, HEADER_X_ORIGINAL_METHOD, "PUT");
    set_response_header_in_place(&mut resp_hdr, "X-Custom", "1");
}

#[tokio::test]
async fn test_async_rejections_wire_frames_and_global_hooks() {
    let (mut s_uninit, _c_uninit): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_uninit: Context = make_ctx(Method::Post, "/", &[], &[]);
    assert!(MethodOverridePlugin::engine().is_none());
    assert_eq!(MethodOverridePlugin::metrics().get_total_requests(), 0);
    assert_eq!(
        MethodOverrideRequestHook::try_handle_sync(&mut s_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let req_hook_u: MethodOverrideRequestHook =
        MethodOverrideRequestHook::new(&mut s_uninit, &mut ctx_uninit).await;
    assert_eq!(
        req_hook_u.handle(&mut s_uninit, &mut ctx_uninit).await,
        Status::Continue
    );
    assert_eq!(
        MethodOverrideResponseHook::try_handle_sync(&mut s_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let resp_hook_u: MethodOverrideResponseHook =
        MethodOverrideResponseHook::new(&mut s_uninit, &mut ctx_uninit).await;
    assert_eq!(
        resp_hook_u.handle(&mut s_uninit, &mut ctx_uninit).await,
        Status::Continue
    );
    let strict_cfg: MethodOverrideConfig =
        MethodOverrideConfig::from_preset(MethodOverridePreset::StrictEnforce).with_path_rule(
            MethodOverridePathRule::new("/bad")
                .with_disallowed_action(MethodOverrideDisallowedAction::RejectBadRequest),
        );
    let engine: MethodOverrideEngine =
        MethodOverridePlugin::init(strict_cfg.clone()).expect("init global");
    assert_eq!(
        MethodOverridePlugin::init(strict_cfg).unwrap_err(),
        MethodOverrideError::AlreadyInitialized
    );
    assert!(MethodOverridePlugin::engine().is_some());
    let (mut s405, mut c405): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx405: Context = make_ctx(
        Method::Post,
        "/orders",
        &[("x-http-method-override", "TRACE")],
        &[],
    );
    assert_eq!(
        MethodOverrideRequestHook::try_handle_sync(&mut s405, &mut ctx405),
        None
    );
    let hook405: MethodOverrideRequestHook =
        MethodOverrideRequestHook::new(&mut s405, &mut ctx405).await;
    assert_eq!(hook405.handle(&mut s405, &mut ctx405).await, Status::Reject);
    drop(s405);
    let mut buf405: Vec<u8> = Vec::new();
    let _: usize = c405.read_to_end(&mut buf405).await.expect("read 405");
    let wire405: &str = from_utf8(&buf405).expect("utf8");
    assert!(wire405.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
    assert!(wire405.contains("Allow: PUT, PATCH, DELETE"));
    assert!(wire405.contains("Vary: X-HTTP-Method-Override"));
    let (mut s400, mut c400): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx400: Context = make_ctx(
        Method::Post,
        "/bad/form",
        &[("x-http-method-override", "CONNECT")],
        &[],
    );
    assert_eq!(
        engine.process_request_async(&mut s400, &mut ctx400).await,
        Status::Reject
    );
    drop(s400);
    let mut buf400: Vec<u8> = Vec::new();
    let _: usize = c400.read_to_end(&mut buf400).await.expect("read 400");
    let wire400: &str = from_utf8(&buf400).expect("utf8");
    assert!(wire400.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    let (mut s_ok, _c_ok): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_ok: Context = make_ctx(
        Method::Post,
        "/orders/1",
        &[("x-http-method-override", "PATCH")],
        &[],
    );
    let hook_ok: MethodOverrideRequestHook =
        MethodOverrideRequestHook::new(&mut s_ok, &mut ctx_ok).await;
    assert_eq!(
        hook_ok.handle(&mut s_ok, &mut ctx_ok).await,
        Status::Continue
    );
    assert_eq!(*ctx_ok.get_request().get_method(), Method::Patch);
    let resp_hook_ok: MethodOverrideResponseHook =
        MethodOverrideResponseHook::new(&mut s_ok, &mut ctx_ok).await;
    assert_eq!(
        resp_hook_ok.handle(&mut s_ok, &mut ctx_ok).await,
        Status::Continue
    );
    assert_eq!(
        ctx_ok
            .get_response()
            .try_get_header_front(HEADER_X_ORIGINAL_METHOD)
            .as_deref(),
        Some("POST")
    );
    let (mut s_head, mut c_head): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_head: Context = make_ctx(
        Method::Head,
        "/orders",
        &[("x-http-method-override", "DELETE")],
        &[],
    );
    assert_eq!(
        engine
            .process_request_async(&mut s_head, &mut ctx_head)
            .await,
        Status::Reject
    );
    drop(s_head);
    let mut buf_head: Vec<u8> = Vec::new();
    let _: usize = c_head.read_to_end(&mut buf_head).await.expect("read head");
    assert!(!buf_head.is_empty());
    let (mut s_h2_400, _c_h2_400): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_h2_400: Context = make_ctx(
        Method::Post,
        "/bad/h2",
        &[("x-http-method-override", "TRACE")],
        &[],
    );
    let _: &mut Request = ctx_h2_400.get_mut_request().set_version(HttpVersion::Http2);
    assert_eq!(
        engine
            .process_request_async(&mut s_h2_400, &mut ctx_h2_400)
            .await,
        Status::Reject
    );
    assert_eq!(ctx_h2_400.get_response().get_status_code(), 400);
    let no_vary_eng: MethodOverrideEngine = MethodOverrideEngine::compile(
        MethodOverrideConfig::from_preset(MethodOverridePreset::StrictEnforce)
            .with_emit_vary(false),
    )
    .expect("no vary");
    let (mut s_nv, _c_nv): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_nv: Context = make_ctx(Method::Head, "/", &[], &[]);
    no_vary_eng
        .send_reject(
            &mut s_nv,
            &mut ctx_nv,
            MethodOverrideRejectPending {
                action: MethodOverrideDisallowedAction::RejectMethodNotAllowed,
                allow_mask: METHOD_BIT_PUT,
            },
        )
        .await;
    assert_eq!(ctx_nv.get_response().get_status_code(), 405);
    assert!(MethodOverridePlugin::metrics().get_total_requests() >= 3);
    assert!(MethodOverridePlugin::engine().is_some());
    assert!(!engine.frozen_vary_header().is_empty());

    let (mut s_cont, _c_cont): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_cont: Context = make_ctx(Method::Get, "/orders", &[], &[]);
    assert_eq!(
        engine
            .process_request_async(&mut s_cont, &mut ctx_cont)
            .await,
        Status::Continue
    );
    let (mut s_h405, _c_h405): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_h405: Context = make_ctx(Method::Head, "/orders", &[], &[]);
    engine
        .send_reject(
            &mut s_h405,
            &mut ctx_h405,
            MethodOverrideRejectPending {
                action: MethodOverrideDisallowedAction::RejectMethodNotAllowed,
                allow_mask: DEFAULT_ALLOWED_TARGET_BITS,
            },
        )
        .await;
    assert_eq!(ctx_h405.get_response().get_status_code(), 405);
}

#[test]
fn test_method_override_exhaustive_branch_edges() {
    assert!(normalize_path_pattern("/bad\x01path").is_err());
    let huge_path: String = format!("/{}", "a".repeat(MAX_PATH_LEN + 5));
    assert!(normalize_path_pattern(huge_path.as_str()).is_err());
    assert!(matches_segment_prefix("/anything", "/"));
    let wire_empty_vary: Box<[u8]> =
        build_reject_wire_response(405, Some("PUT"), Some(""), "denied");
    assert!(!from_utf8(&wire_empty_vary).unwrap().contains("Vary:"));

    let disabled_no_hdr: MethodOverrideEngine = MethodOverrideEngine::compile(
        MethodOverrideConfig::from_preset(MethodOverridePreset::Disabled)
            .with_header_names(Vec::<String>::new()),
    )
    .unwrap();
    assert!(disabled_no_hdr.frozen_vary_header().is_empty());

    let qonly: MethodOverrideEngine = MethodOverrideEngine::compile(
        MethodOverrideConfig::from_preset(MethodOverridePreset::RestWithQuery)
            .with_header_names(Vec::<String>::new())
            .with_emit_vary(false),
    )
    .unwrap();
    let mut ctx_qonly: Context = make_ctx(Method::Post, "/items", &[], &[("_method", "PUT")]);
    assert_eq!(
        qonly.process_request_sync(&mut ctx_qonly),
        Some(Status::Continue)
    );
    assert_eq!(*ctx_qonly.get_request().get_method(), Method::Put);

    let mut req_empty_dq: Request = Request::default();
    let _: Option<VecDeque<String>> = req_empty_dq
        .get_mut_headers()
        .insert("x-http-method-override".to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = req_empty_dq
        .get_mut_querys()
        .insert("_method".to_owned(), VecDeque::new());
    let names: [Box<str>; 2] = [
        Box::from("x-http-method-override"),
        Box::from("x-method-override"),
    ];
    let names_len_mask: u64 = (1u64 << 22) | (1u64 << 17);
    let mut names_first_mask: [u64; 4] = [0u64; 4];
    names_first_mask[usize::from(b'x') >> 6] |= 1u64 << (usize::from(b'x') & 63);
    names_first_mask[usize::from(b'X') >> 6] |= 1u64 << (usize::from(b'X') & 63);
    assert!(
        extract_override_candidate(
            &req_empty_dq,
            &names,
            names_len_mask,
            &names_first_mask,
            true,
            "_method"
        )
        .is_none()
    );

    let mut req_rank: Request = Request::default();
    let mut dq2: VecDeque<String> = VecDeque::new();
    dq2.push_back("DELETE".to_owned());
    let mut dq1: VecDeque<String> = VecDeque::new();
    dq1.push_back("PATCH".to_owned());
    let _: Option<VecDeque<String>> = req_rank
        .get_mut_headers()
        .insert("x-method-override".to_owned(), dq2.clone());
    let _: Option<VecDeque<String>> = req_rank
        .get_mut_headers()
        .insert("x-http-method-override".to_owned(), dq1);
    assert_eq!(
        extract_override_candidate(
            &req_rank,
            &names,
            names_len_mask,
            &names_first_mask,
            false,
            "_method"
        ),
        Some(("PATCH", MethodOverrideSource::Header))
    );
    let names3: [Box<str>; 3] = [
        Box::from("x-http-method-override"),
        Box::from("x-http-method"),
        Box::from("x-method-override"),
    ];
    let names3_len_mask: u64 = names_len_mask | (1u64 << 13);
    let mut req_rank2: Request = Request::default();
    let _: Option<VecDeque<String>> = req_rank2
        .get_mut_headers()
        .insert("x-http-method".to_owned(), dq2.clone());
    let _: Option<VecDeque<String>> = req_rank2
        .get_mut_headers()
        .insert("x-method-override".to_owned(), dq2.clone());
    assert_eq!(
        extract_override_candidate(
            &req_rank2,
            &names3,
            names3_len_mask,
            &names_first_mask,
            false,
            "_method"
        ),
        Some(("DELETE", MethodOverrideSource::Header))
    );

    let mut req_big: Request = Request::default();
    for i in 0..18usize {
        let _: Option<VecDeque<String>> = req_big
            .get_mut_headers()
            .insert(format!("x-h-{i}"), dq2.clone());
        let _: Option<VecDeque<String>> = req_big
            .get_mut_querys()
            .insert(format!("q_{i}"), dq2.clone());
    }
    assert!(
        extract_override_candidate(
            &req_big,
            &names,
            names_len_mask,
            &names_first_mask,
            true,
            "_method"
        )
        .is_none()
    );
    let _: Option<VecDeque<String>> = req_big
        .get_mut_querys()
        .insert("_method".to_owned(), dq2.clone());
    assert_eq!(
        extract_override_candidate(
            &req_big,
            &names,
            names_len_mask,
            &names_first_mask,
            true,
            "_method"
        ),
        Some(("DELETE", MethodOverrideSource::QueryParam))
    );
    let _: Option<VecDeque<String>> = req_big
        .get_mut_headers()
        .insert("x-method-override".to_owned(), dq2);
    assert_eq!(
        extract_override_candidate(
            &req_big,
            &names,
            names_len_mask,
            &names_first_mask,
            true,
            "_method"
        ),
        Some(("DELETE", MethodOverrideSource::Header))
    );

    let mut ctx_slot: Context = Context::default();
    assert!(take_reject_pending(&mut ctx_slot).is_none());
    ctx_slot.set_attribute("pad_0", 1u8);
    assert!(take_reject_pending(&mut ctx_slot).is_none());
    let st: MethodOverrideState = MethodOverrideState {
        original_method: Method::Post,
        effective_method: Method::Patch,
        overridden: true,
        source: Some(MethodOverrideSource::Header),
        outcome: MethodOverrideOutcome::Applied,
    };
    store_state_in_place(&mut ctx_slot, st.clone());
    let shared_st: ArcAnySendSync = Arc::clone(
        ctx_slot
            .get_attributes()
            .get(ATTR_METHOD_OVERRIDE_STATE_MAP_KEY)
            .unwrap(),
    );
    store_state_in_place(&mut ctx_slot, st.clone());
    drop(shared_st);
    let _: Option<ArcAnySendSync> = ctx_slot
        .get_mut_attributes()
        .insert(ATTR_METHOD_OVERRIDE_STATE_MAP_KEY.to_owned(), Arc::new(5u8));
    store_state_in_place(&mut ctx_slot, st.clone());
    let pend: MethodOverrideRejectPending = MethodOverrideRejectPending {
        action: MethodOverrideDisallowedAction::RejectBadRequest,
        allow_mask: METHOD_BIT_PUT,
    };
    stage_reject_pending(&mut ctx_slot, pend);
    let _: Option<ArcAnySendSync> = ctx_slot.get_mut_attributes().insert(
        ATTR_METHOD_OVERRIDE_REJECT_MAP_KEY.to_owned(),
        Arc::new(5u8),
    );
    assert!(take_reject_pending(&mut ctx_slot).is_none());
    stage_reject_pending(&mut ctx_slot, pend);
    for i in 1..7usize {
        ctx_slot.set_attribute(format!("pad_{i}"), i);
    }
    store_state_in_place(&mut ctx_slot, st.clone());
    assert!(find_state_ref(ctx_slot.get_attributes()).is_some());
    assert_eq!(take_reject_pending(&mut ctx_slot), Some(pend));
    stage_reject_pending(&mut ctx_slot, pend);
    assert_eq!(take_reject_pending(&mut ctx_slot), Some(pend));
    let mut big_miss: Context = Context::default();
    for i in 0..7usize {
        big_miss.set_attribute(format!("bm_{i}"), i);
    }
    assert!(find_state_ref(big_miss.get_attributes()).is_none());
    assert!(take_reject_pending(&mut big_miss).is_none());
    store_state_in_place(&mut big_miss, st);
    stage_reject_pending(&mut big_miss, pend);

    let mut cfg_big_excl: MethodOverrideConfig = MethodOverrideConfig::default();
    for i in 0..10usize {
        cfg_big_excl = cfg_big_excl.with_excluded_path(format!("/skip-{i}"));
    }
    let eng_excl: MethodOverrideEngine = MethodOverrideEngine::compile(cfg_big_excl).unwrap();
    let mut ctx_not_excl: Context = make_ctx(
        Method::Post,
        "/allowed",
        &[("x-http-method-override", "PATCH")],
        &[],
    );
    assert_eq!(
        eng_excl.process_request_sync(&mut ctx_not_excl),
        Some(Status::Continue)
    );
    assert_eq!(*ctx_not_excl.get_request().get_method(), Method::Patch);

    assert!(matches_segment_prefix("/api", "/api"));
    assert!(vary_contains_token_simd(b"*", b"X-HTTP-Method-Override"));
    assert!(
        MethodOverridePlugin::init(
            MethodOverrideConfig::default().with_header_names(Vec::<String>::new())
        )
        .is_err()
    );
    let mut ctx_empty_stage: Context = Context::default();
    stage_reject_pending(&mut ctx_empty_stage, pend);
    assert_eq!(take_reject_pending(&mut ctx_empty_stage), Some(pend));

    let mut req_no_hdr_src: Request = Request::default();
    let mut dq_x: VecDeque<String> = VecDeque::new();
    dq_x.push_back("PUT".to_owned());
    let _: Option<VecDeque<String>> = req_no_hdr_src
        .get_mut_headers()
        .insert("x-xxxx-xxxxxx-xxxxxxxx".to_owned(), dq_x.clone());
    let _: Option<VecDeque<String>> = req_no_hdr_src
        .get_mut_querys()
        .insert("other_q".to_owned(), dq_x.clone());
    assert!(
        extract_override_candidate(&req_no_hdr_src, &[], 0, &[0u64; 4], false, "_method").is_none()
    );
    assert!(
        extract_override_candidate(
            &req_no_hdr_src,
            &names,
            names_len_mask,
            &names_first_mask,
            true,
            "_method"
        )
        .is_none()
    );

    let mut req_big_empty: Request = Request::default();
    for i in 0..18usize {
        let _: Option<VecDeque<String>> = req_big_empty
            .get_mut_headers()
            .insert(format!("x-bh-{i}"), dq_x.clone());
    }
    let _: Option<VecDeque<String>> = req_big_empty
        .get_mut_headers()
        .insert("x-http-method-override".to_owned(), VecDeque::new());
    assert!(
        extract_override_candidate(
            &req_big_empty,
            &names,
            names_len_mask,
            &names_first_mask,
            false,
            "_method"
        )
        .is_none()
    );

    let mut resp_empty_dq: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_empty_dq
        .get_mut_headers()
        .insert(HEADER_X_ORIGINAL_METHOD.to_owned(), VecDeque::new());
    set_response_header_in_place(&mut resp_empty_dq, HEADER_X_ORIGINAL_METHOD, "POST");
    assert_eq!(
        resp_empty_dq
            .try_get_header_front(HEADER_X_ORIGINAL_METHOD)
            .as_deref(),
        Some("POST")
    );

    let eq_len_eng: MethodOverrideEngine = MethodOverrideEngine::compile(
        MethodOverrideConfig::from_preset(MethodOverridePreset::RestWithQuery)
            .with_header_names(Vec::<String>::new())
            .with_emit_vary(true)
            .with_emit_original_method_header(false)
            .with_excluded_prefix("/internal")
            .with_path_rule(MethodOverridePathRule::new("/bbb"))
            .with_path_rule(MethodOverridePathRule::new("/aaa")),
    )
    .unwrap();
    let mut ctx_eq: Context = make_ctx(Method::Post, "/aaa", &[], &[("_method", "PATCH")]);
    assert_eq!(
        eq_len_eng.process_request_sync(&mut ctx_eq),
        Some(Status::Continue)
    );
    assert!(!eq_len_eng.apply_response(&mut ctx_eq));
    let no_vary_eng2: MethodOverrideEngine = MethodOverrideEngine::compile(
        MethodOverrideConfig::default()
            .with_emit_vary(false)
            .with_emit_original_method_header(false),
    )
    .unwrap();
    let mut ctx_nv2: Context = make_ctx(Method::Get, "/items", &[], &[]);
    assert!(!no_vary_eng2.apply_response(&mut ctx_nv2));
    assert!(parse_canonical_override_method("pax").is_none());
    assert!(parse_canonical_override_method("pux").is_none());
    assert!(parse_canonical_override_method("gax").is_none());
    assert!(parse_canonical_override_method("gex").is_none());
    assert!(parse_canonical_override_method("patcx").is_none());
    assert!(parse_canonical_override_method("deletx").is_none());
    assert!(parse_canonical_override_method("deleax").is_none());
    assert!(parse_canonical_override_method("optixxx").is_none());
    assert!(parse_canonical_override_method("optioxx").is_none());
    assert!(parse_canonical_override_method("optionx").is_none());
    assert_eq!(normalize_runtime_path("/"), "/");
    assert_eq!(normalize_runtime_path("/abc/"), "/abc");
    assert_eq!(normalize_runtime_path("///"), "/");
    let root_filter: SecondBytePrefixFilter =
        build_second_byte_prefix_filter(["/", "/short", "/longer-prefix"]);
    assert!(matches_second_byte_prefix_filter(
        &root_filter.0,
        root_filter.1,
        root_filter.2,
        "/any"
    ));
    let mut req_empty_key: Request = Request::default();
    let _: Option<VecDeque<String>> = req_empty_key
        .get_mut_headers()
        .insert(String::new(), dq_x.clone());
    let _: Option<VecDeque<String>> = req_empty_key
        .get_mut_headers()
        .insert("x-short".to_owned(), dq_x.clone());
    let _: Option<VecDeque<String>> = req_empty_key
        .get_mut_headers()
        .insert("y-http-method-override".to_owned(), dq_x.clone());
    let _: Option<VecDeque<String>> = req_empty_key
        .get_mut_querys()
        .insert("a".to_owned(), dq_x.clone());
    let _: Option<VecDeque<String>> = req_empty_key
        .get_mut_querys()
        .insert("_other!".to_owned(), dq_x.clone());
    let _: Option<VecDeque<String>> = req_empty_key
        .get_mut_querys()
        .insert("_method".to_owned(), VecDeque::new());
    assert!(
        extract_override_candidate(
            &req_empty_key,
            &names,
            names_len_mask,
            &names_first_mask,
            true,
            "_method"
        )
        .is_none()
    );
    let mut ctx_other_attr: Context = Context::default();
    ctx_other_attr.set_attribute("unrelated", 1u8);
    assert!(find_state_ref(ctx_other_attr.get_attributes()).is_none());
    assert!(take_reject_pending(&mut ctx_other_attr).is_none());
    store_state_in_place(
        &mut ctx_other_attr,
        MethodOverrideState {
            original_method: Method::Get,
            effective_method: Method::Get,
            overridden: false,
            source: None,
            outcome: MethodOverrideOutcome::NotOverridden,
        },
    );
    stage_reject_pending(&mut ctx_other_attr, pend);
    let mut ctx_two_attrs: Context = Context::default();
    ctx_two_attrs.set_attribute("unrelated-a", 1u8);
    store_state_in_place(
        &mut ctx_two_attrs,
        MethodOverrideState {
            original_method: Method::Get,
            effective_method: Method::Get,
            overridden: false,
            source: None,
            outcome: MethodOverrideOutcome::NotOverridden,
        },
    );
    stage_reject_pending(&mut ctx_two_attrs, pend);
    assert!(find_state_ref(ctx_two_attrs.get_attributes()).is_some());
    assert!(take_reject_pending(&mut ctx_two_attrs).is_some());
    let mut resp_other_hdr: Response = Response::default();
    resp_other_hdr.set_header("x-other", "1");
    resp_other_hdr.set_header("x-ab", "2");
    assert!(merge_vary_headers(
        &mut resp_other_hdr,
        &[Box::from("X-HTTP-Method-Override")],
        "X-HTTP-Method-Override"
    ));
    let mut resp_other_same_len: Response = Response::default();
    resp_other_same_len.set_header("x-different-len!", "1");
    set_response_header_in_place(&mut resp_other_same_len, HEADER_X_ORIGINAL_METHOD, "POST");
    let cfg_ex_edges: MethodOverrideConfig = MethodOverrideConfig::default()
        .with_excluded_path("/skip")
        .with_excluded_prefix("/")
        .with_excluded_prefix("/admin")
        .with_excluded_prefix("/longer-ex")
        .with_path_rule(MethodOverridePathRule::new("/"))
        .with_path_rule(MethodOverridePathRule::new("/aa"))
        .with_path_rule(MethodOverridePathRule::new("/longer-rule"));
    let _eng_root_all: MethodOverrideEngine = MethodOverrideEngine::compile(cfg_ex_edges).unwrap();
    let cfg_ex_only: MethodOverrideConfig = MethodOverrideConfig::default()
        .with_excluded_path("/skip")
        .with_excluded_prefix("/admin");
    let eng_ex_small: MethodOverrideEngine = MethodOverrideEngine::compile(cfg_ex_only).unwrap();
    let mut ctx_ex_small_miss: Context = make_ctx(
        Method::Post,
        "/abcd",
        &[("x-http-method-override", "PATCH")],
        &[],
    );
    assert_eq!(
        eng_ex_small.process_request_sync(&mut ctx_ex_small_miss),
        Some(Status::Continue)
    );
    let mut ctx_ex_pfx_miss: Context = make_ctx(
        Method::Post,
        "/administer",
        &[("x-http-method-override", "PATCH")],
        &[],
    );
    assert_eq!(
        eng_ex_small.process_request_sync(&mut ctx_ex_pfx_miss),
        Some(Status::Continue)
    );
    let mut ctx_big_ex_same_len: Context = make_ctx(
        Method::Post,
        "/skip-x",
        &[("x-http-method-override", "PATCH")],
        &[],
    );
    assert_eq!(
        eng_excl.process_request_sync(&mut ctx_big_ex_same_len),
        Some(Status::Continue)
    );
    let mut big_ctx_mo: Context = Context::default();
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = big_ctx_mo
            .get_mut_request()
            .get_mut_querys()
            .insert(format!("q-{i}"), dq_x.clone());
        big_ctx_mo.set_attribute(format!("a-{i}"), i);
        big_ctx_mo
            .get_mut_response()
            .set_header(format!("x-r-{i}"), "v");
    }
    let _: Option<VecDeque<String>> = big_ctx_mo
        .get_mut_request()
        .get_mut_querys()
        .insert("_method".to_owned(), dq_x.clone());
    assert_eq!(
        extract_override_candidate(
            big_ctx_mo.get_request(),
            &names,
            names_len_mask,
            &names_first_mask,
            true,
            "_method"
        ),
        Some(("PUT", MethodOverrideSource::QueryParam))
    );
    assert!(find_state_ref(big_ctx_mo.get_attributes()).is_none());
    store_state_in_place(
        &mut big_ctx_mo,
        MethodOverrideState {
            original_method: Method::Post,
            effective_method: Method::Put,
            overridden: true,
            source: Some(MethodOverrideSource::QueryParam),
            outcome: MethodOverrideOutcome::Applied,
        },
    );
    assert!(find_state_ref(big_ctx_mo.get_attributes()).is_some());
    store_state_in_place(
        &mut big_ctx_mo,
        MethodOverrideState {
            original_method: Method::Post,
            effective_method: Method::Patch,
            overridden: true,
            source: Some(MethodOverrideSource::Header),
            outcome: MethodOverrideOutcome::Applied,
        },
    );
    assert!(take_reject_pending(&mut big_ctx_mo).is_none());
    stage_reject_pending(&mut big_ctx_mo, pend);
    stage_reject_pending(&mut big_ctx_mo, pend);
    assert_eq!(take_reject_pending(&mut big_ctx_mo), Some(pend));
    assert!(merge_vary_headers(
        big_ctx_mo.get_mut_response(),
        &[Box::from("X-HTTP-Method-Override")],
        "X-HTTP-Method-Override"
    ));
    assert!(!merge_vary_headers(
        big_ctx_mo.get_mut_response(),
        &[Box::from("X-HTTP-Method-Override")],
        "X-HTTP-Method-Override"
    ));
    set_response_header_in_place(
        big_ctx_mo.get_mut_response(),
        HEADER_X_ORIGINAL_METHOD,
        "POST",
    );
    set_response_header_in_place(
        big_ctx_mo.get_mut_response(),
        HEADER_X_ORIGINAL_METHOD,
        "POST",
    );
}
