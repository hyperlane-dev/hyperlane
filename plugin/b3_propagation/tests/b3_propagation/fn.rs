use super::*;

fn make_ctx(path: &str, headers: &[(&str, &str)]) -> Context {
    let mut req: Request = Request::default();
    req.set_method(Method::Get).set_path(path.to_owned());
    for &(k, v) in headers {
        let entry: &mut VecDeque<String> = req.get_mut_headers().entry(k.to_owned()).or_default();
        entry.push_back(v.to_owned());
    }
    let mut ctx: Context = Context::default();
    ctx.set_request(req);
    ctx
}

fn get_resp_header(ctx: &Context, name: &str) -> Option<String> {
    ctx.get_response()
        .get_headers()
        .get(name)
        .and_then(|vals: &VecDeque<String>| vals.front())
        .cloned()
}

fn get_req_header(ctx: &Context, name: &str) -> Option<String> {
    ctx.get_request()
        .get_headers()
        .get(name)
        .and_then(|vals: &VecDeque<String>| vals.front())
        .cloned()
}

async fn make_connected_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    (Stream::new(server, RequestConfig::default(), false), client)
}

#[test]
fn test_b3_single_and_multi_parsers_and_formatters() {
    let tid128: &str = "80f198ee56343ba864fe8b2a57d3eff7";
    let tid64: &str = "463ac35c9f6413ad";
    let sid: &str = "e457b5a2e4d86bd1";
    let pid: &str = "05e3ac9a4f6e3b90";

    let full_128: B3Context = B3Context::parse_single(&format!("{tid128}-{sid}-1-{pid}")).unwrap();
    assert_eq!(full_128.get_trace_id(), tid128);
    assert_eq!(full_128.get_span_id(), sid);
    assert_eq!(full_128.try_get_parent_span_id().as_deref(), Some(pid));
    assert_eq!(full_128.get_sample_state(), B3SampleState::Accept);
    assert_eq!(full_128.get_origin(), B3Origin::SingleHeader);
    assert!(full_128.is_sampled());
    assert!(!full_128.is_debug());
    assert!(full_128.is_128bit());
    assert_eq!(full_128.padded_trace_id_128(), tid128);
    assert_eq!(
        full_128.format_b3_single(),
        format!("{tid128}-{sid}-1-{pid}")
    );
    assert_eq!(
        full_128.format_w3c_traceparent(),
        format!("00-{tid128}-{sid}-01")
    );

    let child: B3Context = full_128.child_span();
    assert_eq!(child.get_trace_id(), tid128);
    assert_eq!(child.try_get_parent_span_id().as_deref(), Some(sid));
    assert_eq!(child.get_span_id().len(), B3_SPAN_ID_LEN);
    assert_ne!(child.get_span_id(), sid);

    let full_64_defer: B3Context = B3Context::parse_single(&format!("{tid64}-{sid}")).unwrap();
    assert!(!full_64_defer.is_128bit());
    assert!(!full_64_defer.is_sampled());
    assert_eq!(full_64_defer.get_sample_state(), B3SampleState::Defer);
    assert_eq!(
        full_64_defer.padded_trace_id_128(),
        format!("0000000000000000{tid64}")
    );
    assert_eq!(full_64_defer.format_b3_single(), format!("{tid64}-{sid}"));
    assert_eq!(
        full_64_defer.format_w3c_traceparent(),
        format!("00-0000000000000000{tid64}-{sid}-00")
    );

    let full_64_debug: B3Context = B3Context::parse_single(&format!("{tid64}-{sid}-d")).unwrap();
    assert!(full_64_debug.is_debug());
    assert!(full_64_debug.is_sampled());
    assert_eq!(full_64_debug.format_b3_single(), format!("{tid64}-{sid}-d"));

    let full_64_deny: B3Context =
        B3Context::parse_single(&format!(" {tid64}-{sid}-0-{pid} ")).unwrap();
    assert_eq!(full_64_deny.get_sample_state(), B3SampleState::Deny);
    assert!(!full_64_deny.is_sampled());
    assert_eq!(
        full_64_deny.format_b3_single(),
        format!("{tid64}-{sid}-0-{pid}")
    );

    let mut defer_with_parent: B3Context = full_64_defer.clone();
    defer_with_parent.set_parent_span_id(Some(pid.to_owned()));
    assert_eq!(
        defer_with_parent.format_b3_single(),
        format!("{tid64}-{sid}-0-{pid}")
    );

    assert!(B3Context::parse_single("").is_none());
    assert!(B3Context::parse_single("short").is_none());
    assert!(B3Context::parse_single(&format!("{tid64}_{sid}")).is_none());
    assert!(B3Context::parse_single(&format!("0000000000000000-{sid}")).is_none());
    assert!(B3Context::parse_single(&format!("ZZZZZZZZZZZZZZZZ-{sid}")).is_none());
    assert!(B3Context::parse_single(&format!("00000000000000000000000000000000-{sid}")).is_none());
    assert!(B3Context::parse_single(&format!("80f198ee56343ba864fe8b2a57d3effG-{sid}")).is_none());
    assert!(B3Context::parse_single(&format!("{tid64}-0000000000000000")).is_none());
    assert!(B3Context::parse_single(&format!("{tid64}-ABCDEF0123456789")).is_none());
    assert!(B3Context::parse_single(&format!("{tid64}-{sid}_1")).is_none());
    assert!(B3Context::parse_single(&format!("{tid64}-{sid}-x")).is_none());
    assert!(B3Context::parse_single(&format!("{tid64}-{sid}-1_{pid}")).is_none());
    assert!(B3Context::parse_single(&format!("{tid64}-{sid}-1-0000000000000000")).is_none());

    let multi_true: B3Context =
        B3Context::parse_multi(Some(tid128), Some(sid), Some(pid), Some("true"), Some("0"))
            .unwrap();
    assert_eq!(multi_true.get_sample_state(), B3SampleState::Accept);
    assert_eq!(multi_true.get_origin(), B3Origin::MultiHeader);

    let multi_false: B3Context =
        B3Context::parse_multi(Some(tid64), Some(sid), None, Some("FALSE"), None).unwrap();
    assert_eq!(multi_false.get_sample_state(), B3SampleState::Deny);

    let multi_debug: B3Context =
        B3Context::parse_multi(Some(tid64), Some(sid), None, Some("0"), Some("1")).unwrap();
    assert_eq!(multi_debug.get_sample_state(), B3SampleState::Debug);

    let multi_defer: B3Context =
        B3Context::parse_multi(Some(tid64), Some(sid), None, None, None).unwrap();
    assert_eq!(multi_defer.get_sample_state(), B3SampleState::Defer);

    assert!(B3Context::parse_multi(None, Some(sid), None, None, None).is_none());
    assert!(B3Context::parse_multi(Some(tid64), None, None, None, None).is_none());
    assert!(B3Context::parse_multi(Some("bad"), Some(sid), None, None, None).is_none());
    assert!(B3Context::parse_multi(Some(tid64), Some("bad"), None, None, None).is_none());
    assert!(B3Context::parse_multi(Some(tid64), Some(sid), Some("bad"), None, None).is_none());
    assert!(B3Context::parse_multi(Some(tid64), Some(sid), None, Some("maybe"), None).is_none());
    assert!(B3Context::parse_multi(Some(tid64), Some(sid), None, None, Some("2")).is_none());

    let w3c_sampled: B3Context =
        B3Context::parse_w3c_traceparent(&format!("00-{tid128}-{sid}-01")).unwrap();
    assert_eq!(w3c_sampled.get_origin(), B3Origin::W3cBridge);
    assert_eq!(w3c_sampled.get_sample_state(), B3SampleState::Accept);

    let w3c_unsampled: B3Context =
        B3Context::parse_w3c_traceparent(&format!("0a-{tid128}-{sid}-00")).unwrap();
    assert_eq!(w3c_unsampled.get_sample_state(), B3SampleState::Deny);

    assert!(B3Context::parse_w3c_traceparent("short").is_none());
    assert!(B3Context::parse_w3c_traceparent(&format!("00_{tid128}-{sid}-01")).is_none());
    assert!(B3Context::parse_w3c_traceparent(&format!("00-{tid128}_{sid}-01")).is_none());
    assert!(B3Context::parse_w3c_traceparent(&format!("00-{tid128}-{sid}_01")).is_none());
    assert!(B3Context::parse_w3c_traceparent(&format!("zz-{tid128}-{sid}-01")).is_none());
    assert!(B3Context::parse_w3c_traceparent(&format!("0z-{tid128}-{sid}-01")).is_none());
    assert!(B3Context::parse_w3c_traceparent(&format!("ff-{tid128}-{sid}-01")).is_none());
    assert!(B3Context::parse_w3c_traceparent(&format!("00-{tid128}-{sid}-z1")).is_none());
    assert!(B3Context::parse_w3c_traceparent(&format!("00-{tid128}-{sid}-0z")).is_none());
    assert!(
        B3Context::parse_w3c_traceparent(&format!("00-00000000000000000000000000000000-{sid}-01"))
            .is_none()
    );
    assert!(
        B3Context::parse_w3c_traceparent(&format!("00-{tid128}-0000000000000000-01")).is_none()
    );
}

#[test]
fn test_config_validation_exemptions_and_errors() {
    let err_bps: B3PropagationError =
        B3PropagationEngine::compile(B3PropagationConfig::default().with_sampling_bps(10_001))
            .err()
            .unwrap();
    assert_eq!(err_bps, B3PropagationError::InvalidSamplingBps(10_001));
    assert!(format!("{err_bps}").contains("10001"));

    let err_path: B3PropagationError = B3PropagationEngine::compile(
        B3PropagationConfig::default().with_exempt_paths(["no-leading-slash"]),
    )
    .err()
    .unwrap();
    assert!(matches!(err_path, B3PropagationError::InvalidPath(_)));
    assert!(format!("{err_path}").contains("no-leading-slash"));

    let err_ctl: B3PropagationError = B3PropagationEngine::compile(
        B3PropagationConfig::default().with_exempt_prefixes(["/bad\r\npath"]),
    )
    .err()
    .unwrap();
    assert!(matches!(err_ctl, B3PropagationError::InvalidPath(_)));

    let err_del: B3PropagationError = B3PropagationEngine::compile(
        B3PropagationConfig::default().with_exempt_paths(["/bad\x7f"]),
    )
    .err()
    .unwrap();
    assert!(matches!(err_del, B3PropagationError::InvalidPath(_)));

    let err_space: B3PropagationError = B3PropagationEngine::compile(
        B3PropagationConfig::default().with_exempt_paths(["/bad path"]),
    )
    .err()
    .unwrap();
    assert!(matches!(err_space, B3PropagationError::InvalidPath(_)));

    assert!(format!("{}", B3PropagationError::AlreadyInitialized).contains("initialized"));

    let small_engine: B3PropagationEngine = B3PropagationEngine::compile(
        B3PropagationConfig::default()
            .with_exempt_paths(["/", "///", "/healthz/"])
            .with_exempt_prefixes(["/internal/"]),
    )
    .unwrap();
    assert!(small_engine.is_path_exempt("/"));
    assert!(small_engine.is_path_exempt("/healthz"));
    assert!(small_engine.is_path_exempt("/internal"));
    assert!(small_engine.is_path_exempt("/internal/metrics"));
    assert!(!small_engine.is_path_exempt("/internalize"));
    assert!(!small_engine.is_path_exempt("/api"));
    assert!(!small_engine.is_path_exempt("/in"));
    assert!(!small_engine.is_path_exempt("/internax"));

    let root_prefix_engine: B3PropagationEngine =
        B3PropagationEngine::compile(B3PropagationConfig::default().with_exempt_prefixes(["/"]))
            .unwrap();
    assert!(root_prefix_engine.is_path_exempt("/anything"));

    let large_set_engine: B3PropagationEngine = B3PropagationEngine::compile(
        B3PropagationConfig::default().with_exempt_paths(["/p1", "/p2", "/p3", "/p4", "/p5"]),
    )
    .unwrap();
    assert!(large_set_engine.is_path_exempt("/p5"));
    assert!(!large_set_engine.is_path_exempt("/p6"));

    let mut exempt_ctx: Context = make_ctx("/p5", &[]);
    assert!(large_set_engine.apply_request(&mut exempt_ctx));
    assert!(B3PropagationPlugin::get_b3_context(&exempt_ctx).is_none());
}

#[test]
fn test_engine_single_multi_padding_sampling_and_child_span() {
    let tid64: &str = "463ac35c9f6413ad";
    let tid128: &str = "80f198ee56343ba864fe8b2a57d3eff7";
    let sid: &str = "e457b5a2e4d86bd1";
    let pid: &str = "05e3ac9a4f6e3b90";

    let engine_pad_child: B3PropagationEngine = B3PropagationEngine::compile(
        B3PropagationConfig::default()
            .with_emit_format(B3HeaderFormat::Both)
            .with_pad_64bit_to_128bit(true)
            .with_create_child_span(true)
            .with_honor_debug_flag(false)
            .with_sampling_bps(0),
    )
    .unwrap();

    let mut ctx_single: Context = make_ctx(
        "/orders",
        &[(B3_HEADER_SINGLE, &format!("{tid64}-{sid}-d"))],
    );
    assert!(engine_pad_child.apply_request(&mut ctx_single));
    let b3_single: B3Context = B3PropagationPlugin::get_b3_context(&ctx_single).unwrap();
    assert_eq!(
        b3_single.get_trace_id(),
        &format!("0000000000000000{tid64}")
    );
    assert_eq!(b3_single.try_get_parent_span_id().as_deref(), Some(sid));
    assert_ne!(b3_single.get_span_id(), sid);
    assert_eq!(b3_single.get_sample_state(), B3SampleState::Accept);
    engine_pad_child.apply_response(&mut ctx_single);
    assert!(get_resp_header(&ctx_single, B3_WIRE_SINGLE).is_some());
    assert_eq!(
        get_resp_header(&ctx_single, B3_WIRE_TRACE_ID).as_deref(),
        Some(format!("0000000000000000{tid64}").as_str())
    );
    assert_eq!(
        get_resp_header(&ctx_single, B3_WIRE_PARENT_SPAN_ID).as_deref(),
        Some(sid)
    );
    assert_eq!(
        get_resp_header(&ctx_single, B3_WIRE_SAMPLED).as_deref(),
        Some("1")
    );

    let mut ctx_multi: Context = make_ctx(
        "/orders",
        &[
            (B3_HEADER_TRACE_ID, tid128),
            (B3_HEADER_SPAN_ID, sid),
            (B3_HEADER_PARENT_SPAN_ID, pid),
            (B3_HEADER_SAMPLED, "0"),
        ],
    );
    assert!(engine_pad_child.apply_request(&mut ctx_multi));
    let b3_multi: B3Context = B3PropagationPlugin::get_b3_context(&ctx_multi).unwrap();
    assert_eq!(b3_multi.get_origin(), B3Origin::MultiHeader);
    assert_eq!(b3_multi.get_sample_state(), B3SampleState::Deny);
    engine_pad_child.apply_response(&mut ctx_multi);
    assert_eq!(
        get_resp_header(&ctx_multi, B3_WIRE_SAMPLED).as_deref(),
        Some("0")
    );

    let mut ctx_short_single: Context = make_ctx("/orders", &[(B3_HEADER_SINGLE, "1")]);
    assert!(engine_pad_child.apply_request(&mut ctx_short_single));
    let b3_short: B3Context = B3PropagationPlugin::get_b3_context(&ctx_short_single).unwrap();
    assert_eq!(b3_short.get_origin(), B3Origin::Generated);
    assert_eq!(b3_short.get_sample_state(), B3SampleState::Accept);

    let mut ctx_short_multi: Context = make_ctx("/orders", &[(B3_HEADER_SAMPLED, "1")]);
    assert!(engine_pad_child.apply_request(&mut ctx_short_multi));
    assert_eq!(
        B3PropagationPlugin::get_b3_context(&ctx_short_multi)
            .unwrap()
            .get_sample_state(),
        B3SampleState::Accept
    );

    let mut ctx_short_multi_bad: Context = make_ctx("/orders", &[(B3_HEADER_FLAGS, "9")]);
    assert!(engine_pad_child.apply_request(&mut ctx_short_multi_bad));
    assert_eq!(
        B3PropagationPlugin::get_b3_context(&ctx_short_multi_bad)
            .unwrap()
            .get_sample_state(),
        B3SampleState::Deny
    );

    let mut ctx_partial_multi_bad: Context = make_ctx("/orders", &[(B3_HEADER_TRACE_ID, tid128)]);
    assert!(engine_pad_child.apply_request(&mut ctx_partial_multi_bad));

    let mut ctx_only_span_bad: Context = make_ctx("/orders", &[(B3_HEADER_SPAN_ID, sid)]);
    assert!(engine_pad_child.apply_request(&mut ctx_only_span_bad));

    let mut ctx_only_parent_bad: Context = make_ctx("/orders", &[(B3_HEADER_PARENT_SPAN_ID, pid)]);
    assert!(engine_pad_child.apply_request(&mut ctx_only_parent_bad));

    let mut ctx_invalid_single: Context = make_ctx("/orders", &[(B3_HEADER_SINGLE, "not-valid")]);
    assert!(engine_pad_child.apply_request(&mut ctx_invalid_single));

    let snap: B3PropagationMetricsSnapshot = engine_pad_child.metrics_snapshot();
    assert_eq!(snap.get_total_requests(), 9);
    assert_eq!(snap.get_single_header_parsed(), 1);
    assert_eq!(snap.get_multi_header_parsed(), 1);
    assert_eq!(snap.get_invalid_headers(), 5);
    assert_eq!(snap.get_generated_traces(), 7);
    assert_eq!(snap.get_response_headers_emitted(), 2);

    let engine_64_det: B3PropagationEngine = B3PropagationEngine::compile(
        B3PropagationConfig::default()
            .with_generate_128bit_trace_id(false)
            .with_sampling_bps(5_000)
            .with_deterministic_sampling(true)
            .with_emit_format(B3HeaderFormat::Multi),
    )
    .unwrap();
    let mut saw_accept: bool = false;
    let mut saw_deny: bool = false;
    for _ in 0..64 {
        let mut c: Context = make_ctx("/sample", &[]);
        assert!(engine_64_det.apply_request(&mut c));
        let b3: B3Context = B3PropagationPlugin::get_b3_context(&c).unwrap();
        assert!(!b3.is_128bit());
        if b3.is_sampled() {
            saw_accept = true;
        } else {
            saw_deny = true;
        }
    }
    assert!(saw_accept && saw_deny);

    let engine_rng: B3PropagationEngine = B3PropagationEngine::compile(
        B3PropagationConfig::default()
            .with_sampling_bps(5_000)
            .with_deterministic_sampling(false)
            .with_emit_format(B3HeaderFormat::Multi),
    )
    .unwrap();
    let mut rng_accept: bool = false;
    let mut rng_deny: bool = false;
    for _ in 0..64 {
        let mut c: Context = make_ctx("/rng", &[]);
        assert!(engine_rng.apply_request(&mut c));
        let b3: B3Context = B3PropagationPlugin::get_b3_context(&c).unwrap();
        if b3.is_sampled() {
            rng_accept = true;
        } else {
            rng_deny = true;
        }
    }
    assert!(rng_accept && rng_deny);

    let mut debug_ctx: Context =
        make_ctx("/dbg", &[(B3_HEADER_SINGLE, &format!("{tid128}-{sid}-d"))]);
    assert!(engine_rng.apply_request(&mut debug_ctx));
    assert_eq!(
        B3PropagationPlugin::get_b3_context(&debug_ctx)
            .unwrap()
            .get_sample_state(),
        B3SampleState::Debug
    );
    engine_rng.apply_response(&mut debug_ctx);
    assert_eq!(
        get_resp_header(&debug_ctx, B3_WIRE_FLAGS).as_deref(),
        Some("1")
    );
    assert!(get_resp_header(&debug_ctx, B3_WIRE_SINGLE).is_none());

    let mut defer_resp_ctx: Context = make_ctx("/defer", &[]);
    B3PropagationPlugin::set_b3_context(
        &mut defer_resp_ctx,
        B3Context::parse_single(&format!("{tid128}-{sid}")).unwrap(),
    );
    engine_rng.apply_response(&mut defer_resp_ctx);
    assert!(get_resp_header(&defer_resp_ctx, B3_WIRE_SAMPLED).is_none());

    let no_emit_engine: B3PropagationEngine = B3PropagationEngine::compile(
        B3PropagationConfig::default().with_emit_response_headers(false),
    )
    .unwrap();
    let mut no_emit_ctx: Context = make_ctx("/no-emit", &[]);
    assert!(no_emit_engine.apply_request(&mut no_emit_ctx));
    no_emit_engine.apply_response(&mut no_emit_ctx);
    assert!(get_resp_header(&no_emit_ctx, B3_WIRE_SINGLE).is_none());

    let mut empty_resp_ctx: Context = make_ctx("/empty", &[]);
    engine_rng.apply_response(&mut empty_resp_ctx);
    assert!(get_resp_header(&empty_resp_ctx, B3_WIRE_TRACE_ID).is_none());
}

#[test]
fn test_w3c_bridge_large_maps_and_keepalive_slot_reuse() {
    let tid128: &str = "80f198ee56343ba864fe8b2a57d3eff7";
    let sid: &str = "e457b5a2e4d86bd1";
    let engine: B3PropagationEngine = B3PropagationEngine::compile(
        B3PropagationConfig::default()
            .with_w3c_traceparent_bridge(true)
            .with_emit_format(B3HeaderFormat::Both),
    )
    .unwrap();

    let mut ctx_in: Context = make_ctx(
        "/bridge-in",
        &[
            (HEADER_TRACEPARENT, &format!("00-{tid128}-{sid}-01")),
            (B3_HEADER_SINGLE, "0"),
        ],
    );
    assert!(engine.apply_request(&mut ctx_in));
    let b3_in: B3Context = B3PropagationPlugin::get_b3_context(&ctx_in).unwrap();
    assert_eq!(b3_in.get_origin(), B3Origin::W3cBridge);
    assert_eq!(b3_in.get_sample_state(), B3SampleState::Deny);
    engine.apply_response(&mut ctx_in);
    assert_eq!(
        get_resp_header(&ctx_in, HEADER_TRACEPARENT).as_deref(),
        Some(format!("00-{tid128}-{sid}-00").as_str())
    );

    let mut ctx_in_no_hint: Context = make_ctx(
        "/bridge-in-2",
        &[(HEADER_TRACEPARENT, &format!("00-{tid128}-{sid}-01"))],
    );
    assert!(engine.apply_request(&mut ctx_in_no_hint));
    assert_eq!(
        B3PropagationPlugin::get_b3_context(&ctx_in_no_hint)
            .unwrap()
            .get_sample_state(),
        B3SampleState::Accept
    );

    let mut ctx_in_bad_tp: Context = make_ctx("/bridge-bad-tp", &[(HEADER_TRACEPARENT, "invalid")]);
    assert!(engine.apply_request(&mut ctx_in_bad_tp));
    assert_eq!(
        B3PropagationPlugin::get_b3_context(&ctx_in_bad_tp)
            .unwrap()
            .get_origin(),
        B3Origin::Generated
    );

    let no_bridge_engine: B3PropagationEngine =
        B3PropagationEngine::compile(B3PropagationConfig::default()).unwrap();
    let mut ctx_large_no_bridge: Context = make_ctx(
        "/large-no-bridge",
        &[
            ("x-h1", "1"),
            ("x-h2", "2"),
            ("x-h3", "3"),
            ("x-h4", "4"),
            ("x-h5", "5"),
            ("x-h6", "6"),
            ("x-h7", "7"),
            ("x-h8", "8"),
            (HEADER_TRACEPARENT, &format!("00-{tid128}-{sid}-01")),
        ],
    );
    assert!(no_bridge_engine.apply_request(&mut ctx_large_no_bridge));
    assert_eq!(
        B3PropagationPlugin::get_b3_context(&ctx_large_no_bridge)
            .unwrap()
            .get_origin(),
        B3Origin::Generated
    );

    let mut ctx_small_no_bridge_tp: Context = make_ctx(
        "/small-no-bridge",
        &[(HEADER_TRACEPARENT, &format!("00-{tid128}-{sid}-01"))],
    );
    assert!(no_bridge_engine.apply_request(&mut ctx_small_no_bridge_tp));
    assert_eq!(
        B3PropagationPlugin::get_b3_context(&ctx_small_no_bridge_tp)
            .unwrap()
            .get_origin(),
        B3Origin::Generated
    );

    let mut ctx_large_multi: Context = make_ctx(
        "/large-multi",
        &[
            ("x-h1", "1"),
            ("x-h2", "2"),
            ("x-h3", "3"),
            ("x-h4", "4"),
            ("x-h5", "5"),
            ("x-h6", "6"),
            (B3_HEADER_TRACE_ID, tid128),
            (B3_HEADER_SPAN_ID, sid),
            (B3_HEADER_PARENT_SPAN_ID, sid),
            (B3_HEADER_SAMPLED, "1"),
            (B3_HEADER_FLAGS, "0"),
            (HEADER_TRACEPARENT, &format!("00-{tid128}-{sid}-01")),
        ],
    );
    assert!(engine.apply_request(&mut ctx_large_multi));
    assert_eq!(
        B3PropagationPlugin::get_b3_context(&ctx_large_multi)
            .unwrap()
            .get_origin(),
        B3Origin::MultiHeader
    );

    let mut ctx_small_resp_miss: Context = make_ctx("/small-resp-miss", &[]);
    ctx_small_resp_miss
        .get_mut_response()
        .set_header("X-Other", "v");
    assert!(no_bridge_engine.apply_request(&mut ctx_small_resp_miss));
    no_bridge_engine.apply_response(&mut ctx_small_resp_miss);
    assert!(get_resp_header(&ctx_small_resp_miss, B3_WIRE_SINGLE).is_some());

    let mut ctx_wrong_attr: Context = make_ctx("/wrong-attr", &[]);
    let _: Option<ArcAnySendSync> = ctx_wrong_attr
        .get_mut_attributes()
        .insert(ATTR_B3_CONTEXT_MAP_KEY.to_owned(), Arc::new(99usize));
    assert!(no_bridge_engine.apply_request(&mut ctx_wrong_attr));
    let _: Option<ArcAnySendSync> = ctx_wrong_attr
        .get_mut_attributes()
        .insert(ATTR_B3_REJECT_MAP_KEY.to_owned(), Arc::new(99usize));
    assert!(!take_b3_rejected(&mut ctx_wrong_attr));
    stash_b3_rejected(&mut ctx_wrong_attr);
    assert!(take_b3_rejected(&mut ctx_wrong_attr));
    assert!(!take_b3_rejected(&mut ctx_wrong_attr));

    let mut ctx_out: Context = make_ctx(
        "/bridge-out",
        &[
            ("x-h1", "1"),
            ("x-h2", "2"),
            ("x-h3", "3"),
            ("x-h4", "4"),
            ("x-h5", "5"),
            ("x-h6", "6"),
            ("x-h7", "7"),
            ("x-h8", "8"),
            (B3_HEADER_SINGLE, &format!("{tid128}-{sid}-1")),
        ],
    );
    assert!(engine.apply_request(&mut ctx_out));
    assert_eq!(
        get_req_header(&ctx_out, HEADER_TRACEPARENT).as_deref(),
        Some(format!("00-{tid128}-{sid}-01").as_str())
    );

    assert!(engine.apply_request(&mut ctx_out));
    engine.apply_response(&mut ctx_out);
    engine.apply_response(&mut ctx_out);
    assert_eq!(
        B3PropagationPlugin::format_b3_single(&ctx_out).as_deref(),
        Some(format!("{tid128}-{sid}-1").as_str())
    );
    assert!(B3PropagationPlugin::child_span(&ctx_out).is_some());

    let mut ctx_resp_large: Context = make_ctx("/large-resp", &[]);
    for i in 0..8 {
        ctx_resp_large
            .get_mut_response()
            .set_header(format!("X-Extra-{i}"), "val");
    }
    ctx_resp_large
        .get_mut_response()
        .get_mut_headers()
        .insert(B3_WIRE_SINGLE.to_owned(), VecDeque::new());
    assert!(engine.apply_request(&mut ctx_resp_large));
    engine.apply_response(&mut ctx_resp_large);
    engine.apply_response(&mut ctx_resp_large);
    assert!(get_resp_header(&ctx_resp_large, B3_WIRE_SINGLE).is_some());

    let mut ctx_attr_large: Context = make_ctx("/large-attrs", &[]);
    for i in 0..9usize {
        ctx_attr_large.set_attribute(format!("k{i}"), i);
    }
    assert!(B3PropagationPlugin::get_b3_context(&ctx_attr_large).is_none());
    assert!(engine.apply_request(&mut ctx_attr_large));
    let shared_clone: ArcAnySendSync = ctx_attr_large
        .get_attributes()
        .get(ATTR_B3_CONTEXT_MAP_KEY)
        .unwrap()
        .clone();
    assert!(engine.apply_request(&mut ctx_attr_large));
    drop(shared_clone);
    assert!(engine.apply_request(&mut ctx_attr_large));

    let mut ctx_small_attr_miss: Context = make_ctx("/small-miss", &[]);
    ctx_small_attr_miss.set_attribute("other", 42usize);
    assert!(B3PropagationPlugin::get_b3_context(&ctx_small_attr_miss).is_none());
    assert!(engine.apply_request(&mut ctx_small_attr_miss));

    let mut ctx_opt_reuse: Context = make_ctx(
        "/opt-reuse",
        &[(B3_HEADER_SINGLE, &format!("{tid128}-{sid}-1"))],
    );
    assert!(engine.apply_request(&mut ctx_opt_reuse));
    ctx_opt_reuse.get_mut_request().get_mut_headers().insert(
        B3_HEADER_SINGLE.to_owned(),
        VecDeque::from([format!("{tid128}-{sid}-1-{sid}")]),
    );
    assert!(engine.apply_request(&mut ctx_opt_reuse));
    assert!(engine.apply_request(&mut ctx_opt_reuse));
    ctx_opt_reuse.get_mut_request().get_mut_headers().clear();
    assert!(engine.apply_request(&mut ctx_opt_reuse));

    let snap: B3PropagationMetricsSnapshot = engine.metrics_snapshot();
    assert!(snap.get_w3c_bridged_in() >= 2);
    assert!(snap.get_w3c_bridged_out() >= 2);
}

#[tokio::test]
async fn test_global_plugin_hooks_and_enforce_wire_responses() {
    let (mut stream, mut client): (Stream, TcpStream) = make_connected_stream_pair().await;

    let mut uninit_ctx: Context = make_ctx("/uninit", &[]);
    assert!(B3PropagationPlugin::get().is_none());
    assert!(B3PropagationPlugin::metrics_snapshot().is_none());
    assert_eq!(
        B3PropagationRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        B3PropagationResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_hook_u: B3PropagationRequestHook =
        B3PropagationRequestHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        req_hook_u.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    let resp_hook_u: B3PropagationResponseHook =
        B3PropagationResponseHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        resp_hook_u.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );

    let handle: B3PropagationEngine = B3PropagationPlugin::init(
        B3PropagationConfig::default()
            .with_invalid_policy(B3InvalidPolicy::Enforce)
            .with_reject_body("bad b3 header"),
    )
    .unwrap();
    assert_eq!(handle.reject_body(), "bad b3 header");
    assert_eq!(
        B3PropagationPlugin::init(B3PropagationConfig::default()).err(),
        Some(B3PropagationError::AlreadyInitialized)
    );
    assert!(B3PropagationPlugin::metrics_snapshot().is_some());

    let mut ok_ctx: Context = make_ctx(
        "/ok",
        &[(
            B3_HEADER_SINGLE,
            "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-1",
        )],
    );
    assert_eq!(
        B3PropagationRequestHook::try_handle_sync(&mut stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    let req_hook_ok: B3PropagationRequestHook =
        B3PropagationRequestHook::new(&mut stream, &mut ok_ctx).await;
    assert_eq!(
        req_hook_ok.handle(&mut stream, &mut ok_ctx).await,
        Status::Continue
    );
    let resp_hook_ok: B3PropagationResponseHook =
        B3PropagationResponseHook::new(&mut stream, &mut ok_ctx).await;
    assert_eq!(
        resp_hook_ok.handle(&mut stream, &mut ok_ctx).await,
        Status::Continue
    );
    assert_eq!(
        get_resp_header(&ok_ctx, B3_WIRE_SINGLE).as_deref(),
        Some("80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-1")
    );

    let mut bad_h1_ctx: Context = make_ctx("/bad-h1", &[(B3_HEADER_SINGLE, "malformed")]);
    bad_h1_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1);
    assert_eq!(
        B3PropagationRequestHook::try_handle_sync(&mut stream, &mut bad_h1_ctx),
        None
    );
    let req_hook_h1: B3PropagationRequestHook =
        B3PropagationRequestHook::new(&mut stream, &mut bad_h1_ctx).await;
    assert_eq!(
        req_hook_h1.handle(&mut stream, &mut bad_h1_ctx).await,
        Status::Reject
    );
    let mut wire_buf: [u8; 256] = [0u8; 256];
    let n: usize = client.read(&mut wire_buf).await.unwrap();
    let wire_str: &str = from_utf8(&wire_buf[..n]).unwrap();
    assert!(wire_str.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(wire_str.ends_with("bad b3 header"));

    assert_eq!(
        B3PropagationRequestHook::try_handle_sync(&mut stream, &mut bad_h1_ctx),
        None
    );
    let shared_reject: ArcAnySendSync = bad_h1_ctx
        .get_attributes()
        .get(ATTR_B3_REJECT_MAP_KEY)
        .unwrap()
        .clone();
    assert_eq!(
        B3PropagationRequestHook::try_handle_sync(&mut stream, &mut bad_h1_ctx),
        None
    );
    drop(shared_reject);
    let shared_reject_take: ArcAnySendSync = bad_h1_ctx
        .get_attributes()
        .get(ATTR_B3_REJECT_MAP_KEY)
        .unwrap()
        .clone();
    let req_hook_h1_2: B3PropagationRequestHook =
        B3PropagationRequestHook::new(&mut stream, &mut bad_h1_ctx).await;
    assert_eq!(
        req_hook_h1_2.handle(&mut stream, &mut bad_h1_ctx).await,
        Status::Reject
    );
    drop(shared_reject_take);
    let _: usize = client.read(&mut wire_buf).await.unwrap();

    let mut bad_h2_ctx: Context = make_ctx("/bad-h2", &[(B3_HEADER_SINGLE, "malformed")]);
    bad_h2_ctx.get_mut_request().set_version(HttpVersion::Http2);
    let req_hook_h2: B3PropagationRequestHook =
        B3PropagationRequestHook::new(&mut stream, &mut bad_h2_ctx).await;
    assert_eq!(
        req_hook_h2.handle(&mut stream, &mut bad_h2_ctx).await,
        Status::Reject
    );
    let n2: usize = client.read(&mut wire_buf).await.unwrap();
    assert!(n2 > 0);
    let mut bad_head_ctx: Context = make_ctx("/bad-head", &[(B3_HEADER_SINGLE, "malformed")]);
    bad_head_ctx.get_mut_request().set_method(Method::Head);
    bad_head_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1);
    assert_eq!(
        B3PropagationRequestHook::try_handle_sync(&mut stream, &mut bad_head_ctx),
        None
    );
    let req_hook_head: B3PropagationRequestHook =
        B3PropagationRequestHook::new(&mut stream, &mut bad_head_ctx).await;
    assert_eq!(
        req_hook_head.handle(&mut stream, &mut bad_head_ctx).await,
        Status::Reject
    );
    let n_head: usize = client.read(&mut wire_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&wire_buf[..n_head]).starts_with("HTTP/1.1 400"));
    assert_eq!(bad_h2_ctx.get_response().get_status_code(), 400);
}

#[test]
fn b3_propagation_w15_prefilter_and_large_map_edges() {
    assert!(path_matches_prefix("/anything", "/"));
    assert!(!path_matches_prefix("/a", "/health"));
    assert_eq!(normalize_route_path(concat!("/", "/")).unwrap(), ROOT_PATH);

    let mut sm_hdrs: RequestHeaders = RequestHeaders::default();
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back("1".to_owned());
    let _: Option<VecDeque<String>> = sm_hdrs.insert("xx".to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = sm_hdrs.insert("x-ten-char".to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = sm_hdrs.insert("x-eleven-ch".to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = sm_hdrs.insert(HEADER_TRACEPARENT.to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = sm_hdrs.insert("x-twelve-chr".to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = sm_hdrs.insert("x-seventeen-chars".to_owned(), dq.clone());
    let ex_no_tp: ExtractedB3Headers<'_> = extract_b3_headers(&sm_hdrs, false);
    assert!(ex_no_tp.traceparent.is_none());
    let ex_tp: ExtractedB3Headers<'_> = extract_b3_headers(&sm_hdrs, true);
    assert_eq!(ex_tp.traceparent, Some("1"));

    let mut big_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = big_hdrs.insert(format!("x-b3-k-{i}"), dq.clone());
    }
    let _: Option<VecDeque<String>> = big_hdrs.insert(B3_HEADER_SINGLE.to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = big_hdrs.insert(B3_HEADER_TRACE_ID.to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = big_hdrs.insert(B3_HEADER_SPAN_ID.to_owned(), dq.clone());
    let _: Option<VecDeque<String>> =
        big_hdrs.insert(B3_HEADER_PARENT_SPAN_ID.to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = big_hdrs.insert(B3_HEADER_SAMPLED.to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = big_hdrs.insert(B3_HEADER_FLAGS.to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = big_hdrs.insert(HEADER_TRACEPARENT.to_owned(), dq);
    let big_no_tp: ExtractedB3Headers<'_> = extract_b3_headers(&big_hdrs, false);
    assert!(big_no_tp.traceparent.is_none());
    assert_eq!(big_no_tp.single, Some("1"));
    let big_tp: ExtractedB3Headers<'_> = extract_b3_headers(&big_hdrs, true);
    assert_eq!(big_tp.traceparent, Some("1"));

    let mut big_ctx: Context = make_ctx("/x", &[]);
    for i in 0..20usize {
        big_ctx.set_attribute(format!("b3-{i}"), i);
    }
    assert!(find_attr_ref(big_ctx.get_attributes(), ATTR_B3_CONTEXT_MAP_KEY).is_none());
    assert!(find_attr_slot_mut(big_ctx.get_mut_attributes(), ATTR_B3_CONTEXT_MAP_KEY).is_none());

    let mut big_resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    for i in 0..20usize {
        let mut v: VecDeque<String> = VecDeque::new();
        v.push_back("v".to_owned());
        let _: Option<VecDeque<String>> = big_resp_hdrs.insert(format!("x-r-{i}"), v);
    }
    set_header_reuse(&mut big_resp_hdrs, B3_HEADER_SINGLE, "abc");
    set_header_reuse(&mut big_resp_hdrs, B3_HEADER_SINGLE, "def");

    let pref_eng: B3PropagationEngine = B3PropagationEngine::compile(
        B3PropagationConfig::default().with_exempt_prefixes(["/health", "/internal/metrics"]),
    )
    .unwrap();
    assert!(!pref_eng.is_path_exempt("/"));
    assert!(!pref_eng.is_path_exempt("/zzz/item"));
}

#[test]
fn test_b3_propagation_r80_coverage_edges() {
    let b128: u16 = deterministic_bps_bucket(b"0123456789abcdef0123456789abcdef");
    assert!(b128 < B3_MAX_SAMPLING_BPS);
    let b64: u16 = deterministic_bps_bucket(b"0123456789abcdef");
    assert!(b64 < B3_MAX_SAMPLING_BPS);
    let b_other: u16 = deterministic_bps_bucket(b"short");
    assert!(b_other < B3_MAX_SAMPLING_BPS);
    assert_eq!(path_filter_bit(b"/a", 2), usize::from(b'a'));
    let fast_no_debug_eng: B3PropagationEngine = B3PropagationEngine::compile(
        B3PropagationConfig::default()
            .with_honor_debug_flag(false)
            .with_w3c_traceparent_bridge(true),
    )
    .unwrap();
    let mut ctx_d: Context = make_ctx(
        "/api",
        &[(
            B3_HEADER_SINGLE,
            "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-d",
        )],
    );
    assert!(fast_no_debug_eng.apply_request(&mut ctx_d));
    assert_eq!(
        B3PropagationPlugin::get_b3_context(&ctx_d)
            .unwrap()
            .get_sample_state(),
        B3SampleState::Accept
    );
    let mut ctx_0: Context = make_ctx(
        "/api",
        &[(
            B3_HEADER_SINGLE,
            "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-0",
        )],
    );
    assert!(fast_no_debug_eng.apply_request(&mut ctx_0));
    assert_eq!(
        B3PropagationPlugin::get_b3_context(&ctx_0)
            .unwrap()
            .get_sample_state(),
        B3SampleState::Deny
    );
    let fast_debug_bridge_eng: B3PropagationEngine = B3PropagationEngine::compile(
        B3PropagationConfig::default()
            .with_honor_debug_flag(true)
            .with_w3c_traceparent_bridge(true),
    )
    .unwrap();
    let mut ctx_dbg_fast: Context = make_ctx(
        "/api",
        &[(
            B3_HEADER_SINGLE,
            "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-d",
        )],
    );
    assert!(fast_debug_bridge_eng.apply_request(&mut ctx_dbg_fast));
    assert_eq!(
        B3PropagationPlugin::get_b3_context(&ctx_dbg_fast)
            .unwrap()
            .get_sample_state(),
        B3SampleState::Debug
    );
    let mut ctx_dbg_general: Context = make_ctx(
        "/api",
        &[
            (B3_HEADER_TRACE_ID, "80f198ee56343ba8"),
            (B3_HEADER_SPAN_ID, "e457b5a2e4d86bd1"),
            (B3_HEADER_FLAGS, "1"),
        ],
    );
    assert!(fast_debug_bridge_eng.apply_request(&mut ctx_dbg_general));
    assert_eq!(
        B3PropagationPlugin::get_b3_context(&ctx_dbg_general)
            .unwrap()
            .get_sample_state(),
        B3SampleState::Debug
    );
    let mut ctx_ex_miss: Context = make_ctx("/a", &[]);
    let mut ex_list: Vec<String> = Vec::new();
    for i in 0..12usize {
        ex_list.push(format!("/ex-{i}"));
    }
    let ex_eng: B3PropagationEngine = B3PropagationEngine::compile(
        B3PropagationConfig::default()
            .with_exempt_paths(ex_list)
            .with_exempt_prefixes(["/a"]),
    )
    .unwrap();
    assert!(ex_eng.apply_request(&mut ctx_ex_miss));
    assert!(!ex_eng.is_path_exempt("/ex-z"));
    let fast_no_bridge_eng: B3PropagationEngine = B3PropagationEngine::compile(
        B3PropagationConfig::default().with_w3c_traceparent_bridge(false),
    )
    .unwrap();
    let mut ctx_nb: Context = make_ctx(
        "/api",
        &[(
            B3_HEADER_SINGLE,
            "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-1",
        )],
    );
    assert!(fast_no_bridge_eng.apply_request(&mut ctx_nb));
    let bad_51_cases: [&str; 5] = [
        "80f198ee56343ba864fe8b2a57d3eff7Xe457b5a2e4d86bd1-1",
        "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1X1",
        "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-z",
        "00000000000000000000000000000000-e457b5a2e4d86bd1-1",
        "80f198ee56343ba864fe8b2a57d3eff7-0000000000000000-1",
    ];
    for raw in bad_51_cases {
        let mut ctx_bad: Context = make_ctx("/api", &[(B3_HEADER_SINGLE, raw)]);
        let _: bool = fast_no_bridge_eng.apply_request(&mut ctx_bad);
    }
}

#[test]
fn test_b3_r88_simd_full_large_multi_and_long_exempt() {
    let parsed_51: ParsedB3Fields =
        parse_b3_single_full("80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-1", true).unwrap();
    assert_eq!(parsed_51.trace_len, B3_TRACE_ID_128_LEN);
    assert!(
        parse_b3_single_full("80f198ee56343ba864fe8b2a57d3eff7-0000000000000000-1", true,)
            .is_none()
    );
    let mut big_multi: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        let _: Option<VecDeque<String>> =
            big_multi.insert(format!("x-pad-{i}"), VecDeque::from(["v".to_owned()]));
    }
    let _: Option<VecDeque<String>> = big_multi.insert(
        B3_HEADER_TRACE_ID.to_owned(),
        VecDeque::from(["80f198ee56343ba864fe8b2a57d3eff7".to_owned()]),
    );
    let _: Option<VecDeque<String>> = big_multi.insert(
        B3_HEADER_SPAN_ID.to_owned(),
        VecDeque::from(["e457b5a2e4d86bd1".to_owned()]),
    );
    let _: Option<VecDeque<String>> = big_multi.insert(
        B3_HEADER_PARENT_SPAN_ID.to_owned(),
        VecDeque::from(["05e3ac9a4f6e3b90".to_owned()]),
    );
    let _: Option<VecDeque<String>> = big_multi.insert(
        B3_HEADER_SAMPLED.to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    let _: Option<VecDeque<String>> =
        big_multi.insert(B3_HEADER_FLAGS.to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> = big_multi.insert(
        HEADER_TRACEPARENT.to_owned(),
        VecDeque::from(["00-80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-01".to_owned()]),
    );
    let ex_no: ExtractedB3Headers<'_> = extract_b3_headers(&big_multi, false);
    assert!(ex_no.trace_id.is_some());
    assert!(ex_no.traceparent.is_none());
    let ex_yes: ExtractedB3Headers<'_> = extract_b3_headers(&big_multi, true);
    assert!(ex_yes.traceparent.is_some());
    let long_ex: String = format!("/{}", "a".repeat(66));
    let long_miss: String = format!("/{}", "b".repeat(66));
    let ex_eng: B3PropagationEngine = B3PropagationEngine::compile(
        B3PropagationConfig::default().with_exempt_paths(["/ok", long_ex.as_str()]),
    )
    .unwrap();
    assert!(ex_eng.is_path_exempt(long_ex.as_str()));
    assert!(!ex_eng.is_path_exempt(long_miss.as_str()));
    assert!(!ex_eng.is_path_exempt("/1234567"));

    let child_eng: B3PropagationEngine = B3PropagationEngine::compile(
        B3PropagationConfig::default()
            .with_emit_format(B3HeaderFormat::Both)
            .with_emit_response_headers(true)
            .with_w3c_traceparent_bridge(true)
            .with_create_child_span(true)
            .with_honor_debug_flag(true),
    )
    .unwrap();
    let mut ctx_child: Context = make_ctx(
        "/api/child",
        &[(
            B3_HEADER_SINGLE,
            "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-1",
        )],
    );
    assert!(child_eng.apply_request(&mut ctx_child));
    assert_eq!(
        B3PropagationPlugin::get_b3_context(&ctx_child)
            .unwrap()
            .try_get_parent_span_id()
            .as_deref(),
        Some("e457b5a2e4d86bd1")
    );
    child_eng.apply_response(&mut ctx_child);
    let resp_hdrs: &mut ResponseHeaders = ctx_child.get_mut_response().get_mut_headers();
    let _: Option<VecDeque<String>> =
        resp_hdrs.insert("xx".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> =
        resp_hdrs.insert("x-ten-char".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> =
        resp_hdrs.insert("x-eleven-ch".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> =
        resp_hdrs.insert("x-twelve-chr".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> = resp_hdrs.insert(
        "x-seventeen-chars".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    child_eng.apply_response(&mut ctx_child);
    let mut ctx_dbg: Context = make_ctx(
        "/api/dbg",
        &[(
            B3_HEADER_SINGLE,
            "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-d",
        )],
    );
    assert!(child_eng.apply_request(&mut ctx_dbg));
    child_eng.apply_response(&mut ctx_dbg);
    child_eng.apply_response(&mut ctx_dbg);

    let mut ctx_big_resp: Context = make_ctx(
        "/api/big",
        &[(
            B3_HEADER_SINGLE,
            "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-1",
        )],
    );
    assert!(child_eng.apply_request(&mut ctx_big_resp));
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = ctx_big_resp
            .get_mut_response()
            .get_mut_headers()
            .insert(format!("x-resp-pad-{i}"), VecDeque::from(["v".to_owned()]));
    }
    child_eng.apply_response(&mut ctx_big_resp);
}
