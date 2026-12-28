use super::*;

async fn make_test_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

fn put_req_header(ctx: &mut Context, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), dq);
}

fn get_req_header(ctx: &Context, key: &str) -> Option<String> {
    ctx.get_request()
        .get_headers()
        .get(key)
        .and_then(|v: &VecDeque<String>| v.back())
        .cloned()
}

fn get_resp_header(ctx: &Context, key: &str) -> Option<String> {
    ctx.get_response()
        .get_headers()
        .get(key)
        .and_then(|v: &VecDeque<String>| v.back())
        .cloned()
}

#[test]
fn test_config_validation_presets_and_error_display() {
    let err_sr: TraceContextBridgeError = TraceContextBridgeEngine::new(
        TraceContextBridgeConfig::default().with_sample_rate_bps(10_001),
    )
    .err()
    .unwrap();
    assert_eq!(err_sr, TraceContextBridgeError::InvalidSampleRate(10_001));
    assert!(err_sr.to_string().contains("sample_rate_bps"));
    let err_prec: TraceContextBridgeError =
        TraceContextBridgeEngine::new(TraceContextBridgeConfig::default().with_precedence([]))
            .err()
            .unwrap();
    assert_eq!(err_prec, TraceContextBridgeError::EmptyPrecedence);
    assert!(err_prec.to_string().contains("precedence"));
    let err_path1: TraceContextBridgeError = TraceContextBridgeEngine::new(
        TraceContextBridgeConfig::default().with_excluded_paths(["no-slash"]),
    )
    .err()
    .unwrap();
    assert!(matches!(err_path1, TraceContextBridgeError::InvalidPath(_)));
    assert!(err_path1.to_string().contains("no-slash"));
    let err_path2: TraceContextBridgeError = TraceContextBridgeEngine::new(
        TraceContextBridgeConfig::default().with_excluded_prefixes(["bad-prefix"]),
    )
    .err()
    .unwrap();
    assert!(matches!(err_path2, TraceContextBridgeError::InvalidPath(_)));
    let err_hdr: TraceContextBridgeError = TraceContextBridgeEngine::new(
        TraceContextBridgeConfig::default()
            .with_echo_trace_id_header(Some("bad header!".to_owned())),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_hdr,
        TraceContextBridgeError::InvalidHeaderName(_)
    ));
    assert!(err_hdr.to_string().contains("bad header!"));
    let err_ts_empty: TraceContextBridgeError = TraceContextBridgeEngine::new(
        TraceContextBridgeConfig::default().with_tracestate_limits(0, 512),
    )
    .err()
    .unwrap();
    assert_eq!(
        err_ts_empty,
        TraceContextBridgeError::InvalidTracestateLimits
    );
    assert!(err_ts_empty.to_string().contains("max_tracestate"));
    let err_ts_bytes: TraceContextBridgeError = TraceContextBridgeEngine::new(
        TraceContextBridgeConfig::default().with_tracestate_limits(32, 0),
    )
    .err()
    .unwrap();
    assert_eq!(
        err_ts_bytes,
        TraceContextBridgeError::InvalidTracestateLimits
    );
    let err_ts_kv1: TraceContextBridgeError = TraceContextBridgeEngine::new(
        TraceContextBridgeConfig::default().with_tracestate_vendor_entry("BAD_UPPER", "ok"),
    )
    .err()
    .unwrap();
    assert_eq!(err_ts_kv1, TraceContextBridgeError::InvalidTracestateEntry);
    assert!(err_ts_kv1.to_string().contains("tracestate"));
    let err_ts_kv2: TraceContextBridgeError = TraceContextBridgeEngine::new(
        TraceContextBridgeConfig::default().with_tracestate_vendor_entry("vendor", "a,b=c"),
    )
    .err()
    .unwrap();
    assert_eq!(err_ts_kv2, TraceContextBridgeError::InvalidTracestateEntry);
    assert!(
        TraceContextBridgeError::AlreadyInitialized
            .to_string()
            .contains("initialized")
    );
    let p1: TraceContextBridgeEngine =
        TraceContextBridgeEngine::new(TraceContextBridgeConfig::w3c_canonical_mesh()).unwrap();
    assert!(p1.is_path_excluded("/healthz"));
    assert!(p1.get_config().get_echo_source_header());
    let p2: TraceContextBridgeEngine =
        TraceContextBridgeEngine::new(TraceContextBridgeConfig::aws_xray_to_w3c()).unwrap();
    assert_eq!(p2.get_config().get_precedence()[0], TraceFormat::AwsXRay);
    let p3: TraceContextBridgeEngine =
        TraceContextBridgeEngine::new(TraceContextBridgeConfig::gcp_to_w3c()).unwrap();
    assert_eq!(
        p3.get_config().get_precedence()[0],
        TraceFormat::GcpCloudTrace
    );
    let p4: TraceContextBridgeEngine =
        TraceContextBridgeEngine::new(TraceContextBridgeConfig::datadog_b3_bridge()).unwrap();
    assert_eq!(p4.get_config().get_sample_rate_bps(), 1_000u16);
    let p5: TraceContextBridgeEngine =
        TraceContextBridgeEngine::new(TraceContextBridgeConfig::monitor_audit()).unwrap();
    assert!(p5.get_config().get_monitor_only());
    for fmt in [
        TraceFormat::W3c,
        TraceFormat::B3Single,
        TraceFormat::B3Multi,
        TraceFormat::AwsXRay,
        TraceFormat::GcpCloudTrace,
        TraceFormat::Datadog,
    ] {
        assert!(!fmt.as_str().is_empty());
        assert_ne!(fmt.mask_bit(), 0u8);
        assert_eq!(TraceOrigin::Extracted(fmt).as_str(), fmt.as_str());
    }
    assert_eq!(TraceOrigin::Generated.as_str(), "generated");
    assert_eq!(TraceOrigin::None.as_str(), "none");
}

#[test]
fn test_all_six_formats_parsing_validation_and_all_zero_rejection() {
    let w3c_ok: ParsedWireTrace =
        parse_w3c_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
    assert_eq!(
        w3c_ok.trace_id,
        0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736u128
    );
    assert_eq!(w3c_ok.span_id, 0x00f0_67aa_0ba9_02b7u64);
    assert_eq!(w3c_ok.sampled, Some(true));
    assert_eq!(w3c_ok.flags, 1u8);
    let w3c_v1: ParsedWireTrace =
        parse_w3c_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00-ext")
            .unwrap();
    assert_eq!(w3c_v1.sampled, Some(false));
    assert!(parse_w3c_traceparent("short").is_none());
    assert!(
        parse_w3c_traceparent("00x4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none()
    );
    assert!(
        parse_w3c_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736x00f067aa0ba902b7-01").is_none()
    );
    assert!(
        parse_w3c_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7x01").is_none()
    );
    assert!(
        parse_w3c_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none()
    );
    assert!(
        parse_w3c_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra")
            .is_none()
    );
    assert!(
        parse_w3c_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01extra")
            .is_none()
    );
    assert!(
        parse_w3c_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none()
    );
    assert!(
        parse_w3c_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01").is_none()
    );
    assert!(
        parse_w3c_traceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01").is_none()
    );
    assert!(
        parse_w3c_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0G").is_none()
    );
    assert!(
        parse_w3c_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0A").is_none()
    );
    assert!(
        parse_w3c_traceparent("A0-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none()
    );
    assert!(
        parse_w3c_traceparent("zz-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none()
    );
    let b3_128: ParsedWireTrace =
        parse_b3_single("4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-1-1122334455667788")
            .unwrap();
    assert_eq!(b3_128.sampled, Some(true));
    let b3_64: ParsedWireTrace = parse_b3_single("00f067aa0ba902b7-1122334455667788-d").unwrap();
    assert_eq!(b3_64.trace_id, 0x00f0_67aa_0ba9_02b7u128);
    assert_eq!(b3_64.sampled, Some(true));
    let b3_zero_s: ParsedWireTrace =
        parse_b3_single("00f067aa0ba902b7-1122334455667788-0").unwrap();
    assert_eq!(b3_zero_s.sampled, Some(false));
    let b3_none: ParsedWireTrace = parse_b3_single("00f067aa0ba902b7-1122334455667788").unwrap();
    assert_eq!(b3_none.sampled, None);
    assert!(parse_b3_single("only-one").is_none());
    assert!(parse_b3_single("00f067aa0ba902b7-1122334455667788-x").is_none());
    assert!(parse_b3_single("00f067aa0ba902b7-1122334455667788-1-bad").is_none());
    assert!(
        parse_b3_single("00f067aa0ba902b7-1122334455667788-1-1122334455667788-extra").is_none()
    );
    assert!(parse_b3_single("0000000000000000-1122334455667788-1").is_none());
    assert!(parse_b3_single("00f067aa0ba902b7-0000000000000000-1").is_none());
    assert!(parse_b3_single("badlen-1122334455667788").is_none());
    let xray_ok: ParsedWireTrace = parse_aws_xray(
        "Root=1-5759e988-bd862e3fe1be46a994272793;Parent=53995c3f42cd8ad8;Sampled=1;Self=ignored;",
    )
    .unwrap();
    assert_eq!(
        xray_ok.trace_id,
        0x5759_e988_bd86_2e3f_e1be_46a9_9427_2793u128
    );
    assert_eq!(xray_ok.span_id, 0x5399_5c3f_42cd_8ad8u64);
    assert_eq!(xray_ok.sampled, Some(true));
    let xray_no_parent: ParsedWireTrace =
        parse_aws_xray("Root=1-5759E988-BD862E3FE1BE46A994272793;Sampled=0").unwrap();
    assert_eq!(xray_no_parent.span_id, 0u64);
    assert_eq!(xray_no_parent.sampled, Some(false));
    assert!(parse_aws_xray("bad-no-eq").is_none());
    assert!(parse_aws_xray("Root=2-5759e988-bd862e3fe1be46a994272793").is_none());
    assert!(parse_aws_xray("Root=1-zzzzzzzz-bd862e3fe1be46a994272793").is_none());
    assert!(parse_aws_xray("Root=1-5759e988-zzzzzzzz1be46a9942727930").is_none());
    assert!(parse_aws_xray("Root=1-5759e988-bd862e3fzzzzzzzzzzzzzzzz").is_none());
    assert!(parse_aws_xray("Root=1-00000000-000000000000000000000000").is_none());
    assert!(
        parse_aws_xray("Root=1-5759e988-bd862e3fe1be46a994272793;Parent=0000000000000000")
            .is_none()
    );
    assert!(parse_aws_xray("Root=1-5759e988-bd862e3fe1be46a994272793;Sampled=9").is_none());
    assert!(parse_aws_xray("Parent=53995c3f42cd8ad8").is_none());
    let gcp_ok: ParsedWireTrace =
        parse_gcp_cloud_trace("105445aa7843bc8bf206b12000100000/123456789;o=1").unwrap();
    assert_eq!(gcp_ok.span_id, 123_456_789u64);
    assert_eq!(gcp_ok.sampled, Some(true));
    let gcp_zero: ParsedWireTrace =
        parse_gcp_cloud_trace("105445aa7843bc8bf206b12000100000/18446744073709551615;foo=bar;o=0")
            .unwrap();
    assert_eq!(gcp_zero.span_id, u64::MAX);
    assert_eq!(gcp_zero.sampled, Some(false));
    let gcp_no_opt: ParsedWireTrace =
        parse_gcp_cloud_trace("105445aa7843bc8bf206b12000100000/42").unwrap();
    assert_eq!(gcp_no_opt.sampled, None);
    assert!(parse_gcp_cloud_trace("no-slash").is_none());
    assert!(parse_gcp_cloud_trace("00000000000000000000000000000000/42;o=1").is_none());
    assert!(parse_gcp_cloud_trace("105445aa7843bc8bf206b12000100000/0;o=1").is_none());
    assert!(
        parse_gcp_cloud_trace("105445aa7843bc8bf206b12000100000/99999999999999999999;o=1")
            .is_none()
    );
    assert!(
        parse_gcp_cloud_trace("105445aa7843bc8bf206b12000100000/1234567890123456789x;o=1")
            .is_none()
    );
    assert!(parse_gcp_cloud_trace("105445aa7843bc8bf206b12000100000/12x;o=1").is_none());
    assert!(parse_gcp_cloud_trace("105445aa7843bc8bf206b12000100000/42;o=9").is_none());
    assert!(parse_gcp_cloud_trace("105445aa7843bc8bf206b12000100000/").is_none());
    assert!(parse_u64_dec(b"123456789012345678901").is_none());
    assert_eq!(parse_i64_dec(b"-5"), Some(-5i64));
    assert_eq!(parse_i64_dec(b"+2"), Some(2i64));
    assert_eq!(parse_i64_dec(b"0"), Some(0i64));
    assert!(parse_i64_dec(b"").is_none());
    assert!(parse_i64_dec(b"-bad").is_none());
    assert!(parse_i64_dec(b"-9999999999999999999").is_none());
    assert!(parse_i64_dec(b"9999999999999999999").is_none());
}

#[test]
fn test_b3_multi_datadog_tracestate_and_sampling() {
    let mut b3_hdrs: RequestHeaders = RequestHeaders::default();
    assert_eq!(parse_b3_multi(&b3_hdrs), FormatParseResult::Absent);
    b3_hdrs.insert(
        HEADER_B3_TRACE_ID.to_owned(),
        VecDeque::from(["4bf92f3577b34da6a3ce929d0e0e4736".to_owned()]),
    );
    assert_eq!(parse_b3_multi(&b3_hdrs), FormatParseResult::Malformed);
    b3_hdrs.insert(
        HEADER_B3_SPAN_ID.to_owned(),
        VecDeque::from(["00f067aa0ba902b7".to_owned()]),
    );
    assert!(matches!(
        parse_b3_multi(&b3_hdrs),
        FormatParseResult::Parsed(p) if p.sampled.is_none()
    ));
    b3_hdrs.insert(
        HEADER_B3_SAMPLED.to_owned(),
        VecDeque::from(["true".to_owned()]),
    );
    assert!(matches!(
        parse_b3_multi(&b3_hdrs),
        FormatParseResult::Parsed(p) if p.sampled == Some(true)
    ));
    b3_hdrs.insert(
        HEADER_B3_SAMPLED.to_owned(),
        VecDeque::from(["false".to_owned()]),
    );
    assert!(matches!(
        parse_b3_multi(&b3_hdrs),
        FormatParseResult::Parsed(p) if p.sampled == Some(false)
    ));
    b3_hdrs.insert(
        HEADER_B3_SAMPLED.to_owned(),
        VecDeque::from(["invalid".to_owned()]),
    );
    assert_eq!(parse_b3_multi(&b3_hdrs), FormatParseResult::Malformed);
    b3_hdrs.insert(HEADER_B3_FLAGS.to_owned(), VecDeque::from(["1".to_owned()]));
    assert!(matches!(
        parse_b3_multi(&b3_hdrs),
        FormatParseResult::Parsed(p) if p.sampled == Some(true)
    ));
    b3_hdrs.insert(
        HEADER_B3_TRACE_ID.to_owned(),
        VecDeque::from(["0000000000000000".to_owned()]),
    );
    assert_eq!(parse_b3_multi(&b3_hdrs), FormatParseResult::Malformed);
    b3_hdrs.insert(
        HEADER_B3_TRACE_ID.to_owned(),
        VecDeque::from(["00f067aa0ba902b7".to_owned()]),
    );
    b3_hdrs.insert(
        HEADER_B3_SPAN_ID.to_owned(),
        VecDeque::from(["0000000000000000".to_owned()]),
    );
    assert_eq!(parse_b3_multi(&b3_hdrs), FormatParseResult::Malformed);
    let mut dd_hdrs: RequestHeaders = RequestHeaders::default();
    assert_eq!(parse_datadog(&dd_hdrs), FormatParseResult::Absent);
    dd_hdrs.insert(
        HEADER_DATADOG_TRACE_ID.to_owned(),
        VecDeque::from(["12345".to_owned()]),
    );
    assert_eq!(parse_datadog(&dd_hdrs), FormatParseResult::Malformed);
    dd_hdrs.insert(
        HEADER_DATADOG_PARENT_ID.to_owned(),
        VecDeque::from(["67890".to_owned()]),
    );
    assert!(matches!(
        parse_datadog(&dd_hdrs),
        FormatParseResult::Parsed(p) if p.trace_id == 12345u128 && p.span_id == 67890u64 && p.sampled.is_none()
    ));
    dd_hdrs.insert(
        HEADER_DATADOG_SAMPLING_PRIORITY.to_owned(),
        VecDeque::from(["2".to_owned()]),
    );
    assert!(matches!(
        parse_datadog(&dd_hdrs),
        FormatParseResult::Parsed(p) if p.sampled == Some(true)
    ));
    dd_hdrs.insert(
        HEADER_DATADOG_SAMPLING_PRIORITY.to_owned(),
        VecDeque::from(["-1".to_owned()]),
    );
    assert!(matches!(
        parse_datadog(&dd_hdrs),
        FormatParseResult::Parsed(p) if p.sampled == Some(false)
    ));
    dd_hdrs.insert(
        HEADER_DATADOG_SAMPLING_PRIORITY.to_owned(),
        VecDeque::from(["nan".to_owned()]),
    );
    assert_eq!(parse_datadog(&dd_hdrs), FormatParseResult::Malformed);
    dd_hdrs.insert(
        HEADER_DATADOG_TRACE_ID.to_owned(),
        VecDeque::from(["0".to_owned()]),
    );
    assert_eq!(parse_datadog(&dd_hdrs), FormatParseResult::Malformed);
    dd_hdrs.insert(
        HEADER_DATADOG_TRACE_ID.to_owned(),
        VecDeque::from(["bad".to_owned()]),
    );
    assert_eq!(parse_datadog(&dd_hdrs), FormatParseResult::Malformed);
    dd_hdrs.insert(
        HEADER_DATADOG_TRACE_ID.to_owned(),
        VecDeque::from(["12345".to_owned()]),
    );
    dd_hdrs.insert(
        HEADER_DATADOG_PARENT_ID.to_owned(),
        VecDeque::from(["bad".to_owned()]),
    );
    assert_eq!(parse_datadog(&dd_hdrs), FormatParseResult::Malformed);
    assert_eq!(merge_and_clamp_tracestate(None, None, 32, 512), None);
    let vendor: (Box<str>, Box<str>) = ("hyperlane".into(), "hyperlane=edge1".into());
    assert_eq!(
        merge_and_clamp_tracestate(
            Some("a=1, invalid, hyperlane=old, =empty, empty=, b=2, c=3"),
            Some(&vendor),
            3,
            512
        ),
        Some("hyperlane=edge1,a=1,b=2".to_owned())
    );
    assert_eq!(
        merge_and_clamp_tracestate(Some("a=1,b=2,c=3"), Some(&vendor), 32, 18),
        Some("hyperlane=edge1".to_owned())
    );
    assert_eq!(
        merge_and_clamp_tracestate(Some("a=1"), Some(&vendor), 32, 5),
        Some("a=1".to_owned())
    );
    assert!(!sample_deterministic_bps(12345u128, 0u16));
    assert!(sample_deterministic_bps(12345u128, MAX_SAMPLE_RATE_BPS));
    let mut hits: usize = 0;
    for id in 1u128..=200u128 {
        let first: bool = sample_deterministic_bps(id, 5_000u16);
        assert_eq!(first, sample_deterministic_bps(id, 5_000u16));
        if first {
            hits += 1;
        }
    }
    assert!(hits > 50 && hits < 150);
}

#[test]
fn test_engine_translation_all_formats_exclusions_keepalive_and_large_maps() {
    let cfg: TraceContextBridgeConfig = TraceContextBridgeConfig::default()
        .with_precedence([
            TraceFormat::W3c,
            TraceFormat::W3c,
            TraceFormat::B3Single,
            TraceFormat::B3Multi,
            TraceFormat::AwsXRay,
            TraceFormat::GcpCloudTrace,
            TraceFormat::Datadog,
        ])
        .with_emit_formats_mask(FORMAT_MASK_ALL)
        .with_advance_span_id(true)
        .with_tracestate_vendor_entry("mesh", "v1")
        .with_echo_source_header(true)
        .with_excluded_paths(["/", "/healthz"])
        .with_excluded_prefixes(["/internal/"]);
    let engine: TraceContextBridgeEngine = TraceContextBridgeEngine::new(cfg).unwrap();
    assert!(engine.is_path_excluded("/"));
    assert!(engine.is_path_excluded("/healthz"));
    assert!(engine.is_path_excluded("/internal"));
    assert!(engine.is_path_excluded("/internal/probe"));
    assert!(!engine.is_path_excluded("/internal2"));
    assert!(!engine.is_path_excluded("/api/orders"));
    assert!(!engine.is_path_excluded(""));
    let mut ctx_excl: Context = Context::default();
    ctx_excl.get_mut_request().set_path("/healthz".to_owned());
    assert!(engine.process_request(&mut ctx_excl).is_none());
    assert!(!engine.process_response(&mut ctx_excl));
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/api/orders".to_owned());
    put_req_header(&mut ctx, HEADER_TRACEPARENT, "malformed-w3c");
    put_req_header(
        &mut ctx,
        HEADER_AWS_XRAY,
        "Root=1-5759e988-bd862e3fe1be46a994272793;Sampled=1",
    );
    put_req_header(&mut ctx, HEADER_TRACESTATE, "vendor=abc");
    let s1: TraceContextSummary = engine.process_request(&mut ctx).unwrap();
    assert_eq!(
        s1.get_origin(),
        TraceOrigin::Extracted(TraceFormat::AwsXRay)
    );
    assert_eq!(s1.get_malformed_count(), 1u8);
    assert_eq!(s1.get_parent_span_id(), None);
    assert!(s1.get_sampled());
    assert!(get_req_header(&ctx, HEADER_TRACEPARENT).is_some());
    assert!(
        get_req_header(&ctx, HEADER_TRACESTATE)
            .unwrap()
            .starts_with("mesh=v1")
    );
    assert!(get_req_header(&ctx, HEADER_B3).is_some());
    assert!(get_req_header(&ctx, HEADER_B3_TRACE_ID).is_some());
    assert!(get_req_header(&ctx, HEADER_B3_SPAN_ID).is_some());
    assert_eq!(
        get_req_header(&ctx, HEADER_B3_SAMPLED).as_deref(),
        Some("1")
    );
    assert!(
        get_req_header(&ctx, HEADER_AWS_XRAY)
            .unwrap()
            .starts_with("Root=1-5759e988-")
    );
    assert!(
        get_req_header(&ctx, HEADER_GCP_TRACE)
            .unwrap()
            .ends_with(";o=1")
    );
    assert!(get_req_header(&ctx, HEADER_DATADOG_TRACE_ID).is_some());
    assert!(get_req_header(&ctx, HEADER_DATADOG_PARENT_ID).is_some());
    assert_eq!(
        get_req_header(&ctx, HEADER_DATADOG_SAMPLING_PRIORITY).as_deref(),
        Some("1")
    );
    assert!(engine.process_response(&mut ctx));
    assert_eq!(
        get_resp_header(&ctx, HEADER_TRACEPARENT).as_deref(),
        Some(s1.get_traceparent().as_str())
    );
    assert_eq!(
        get_resp_header(&ctx, DEFAULT_TRACE_ID_HEADER).as_deref(),
        Some(s1.get_trace_id_hex().as_str())
    );
    assert_eq!(
        get_resp_header(&ctx, HEADER_TRACE_BRIDGE_SOURCE).as_deref(),
        Some("aws-xray")
    );
    assert_eq!(s1.format_b3_single().len(), B3_SINGLE_LEN);
    assert_eq!(s1.format_aws_xray().len(), AWS_XRAY_WIRE_LEN);
    assert!(s1.format_gcp_cloud_trace().ends_with(";o=1"));
    ctx.get_mut_request().get_mut_headers().clear();
    put_req_header(
        &mut ctx,
        HEADER_TRACEPARENT,
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
    );
    let s2: TraceContextSummary = engine.process_request(&mut ctx).unwrap();
    assert_eq!(s2.get_origin(), TraceOrigin::Extracted(TraceFormat::W3c));
    assert_eq!(s2.get_parent_span_id(), Some(0x00f0_67aa_0ba9_02b7u64));
    assert_ne!(s2.get_span_id(), 0x00f0_67aa_0ba9_02b7u64);
    assert!(!s2.get_sampled());
    assert_eq!(
        get_req_header(&ctx, HEADER_B3_SAMPLED).as_deref(),
        Some("0")
    );
    assert_eq!(
        get_req_header(&ctx, HEADER_DATADOG_SAMPLING_PRIORITY).as_deref(),
        Some("0")
    );
    assert!(s2.format_b3_single().ends_with("-0"));
    assert!(s2.format_aws_xray().ends_with(";Sampled=0"));
    assert!(s2.format_gcp_cloud_trace().ends_with(";o=0"));
    assert!(engine.process_response(&mut ctx));
    ctx.get_mut_request().get_mut_headers().clear();
    put_req_header(
        &mut ctx,
        HEADER_B3,
        "4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-1",
    );
    assert_eq!(
        engine.process_request(&mut ctx).unwrap().get_origin(),
        TraceOrigin::Extracted(TraceFormat::B3Single)
    );
    ctx.get_mut_request().get_mut_headers().clear();
    put_req_header(
        &mut ctx,
        HEADER_B3_TRACE_ID,
        "4bf92f3577b34da6a3ce929d0e0e4736",
    );
    put_req_header(&mut ctx, HEADER_B3_SPAN_ID, "00f067aa0ba902b7");
    assert_eq!(
        engine.process_request(&mut ctx).unwrap().get_origin(),
        TraceOrigin::Extracted(TraceFormat::B3Multi)
    );
    ctx.get_mut_request().get_mut_headers().clear();
    put_req_header(
        &mut ctx,
        HEADER_GCP_TRACE,
        "4bf92f3577b34da6a3ce929d0e0e4736/999;o=1",
    );
    assert_eq!(
        engine.process_request(&mut ctx).unwrap().get_origin(),
        TraceOrigin::Extracted(TraceFormat::GcpCloudTrace)
    );
    ctx.get_mut_request().get_mut_headers().clear();
    put_req_header(&mut ctx, HEADER_DATADOG_TRACE_ID, "99999");
    put_req_header(&mut ctx, HEADER_DATADOG_PARENT_ID, "88888");
    assert_eq!(
        engine.process_request(&mut ctx).unwrap().get_origin(),
        TraceOrigin::Extracted(TraceFormat::Datadog)
    );
    ctx.get_mut_request().get_mut_headers().clear();
    put_req_header(&mut ctx, HEADER_B3, "bad");
    put_req_header(&mut ctx, HEADER_AWS_XRAY, "bad");
    put_req_header(&mut ctx, HEADER_GCP_TRACE, "bad");
    let s_root: TraceContextSummary = engine.process_request(&mut ctx).unwrap();
    assert_eq!(s_root.get_origin(), TraceOrigin::Generated);
    assert_eq!(s_root.get_malformed_count(), 3u8);
    assert_ne!(s_root.get_trace_id(), 0u128);
    assert_ne!(s_root.get_span_id(), 0u64);
    let snap: TraceContextBridgeMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_bypassed(), 1u64);
    assert_eq!(snap.get_extracted_w3c(), 1u64);
    assert_eq!(snap.get_extracted_b3_single(), 1u64);
    assert_eq!(snap.get_extracted_b3_multi(), 1u64);
    assert_eq!(snap.get_extracted_aws_xray(), 1u64);
    assert_eq!(snap.get_extracted_gcp(), 1u64);
    assert_eq!(snap.get_extracted_datadog(), 1u64);
    assert_eq!(snap.get_generated_root(), 1u64);
    assert_eq!(snap.get_malformed_headers(), 4u64);
    assert!(snap.get_sampled_in() >= 1u64);
    assert!(snap.get_sampled_out() >= 1u64);
    assert_eq!(snap.get_response_echoed(), 2u64);
    let mut big_ctx: Context = Context::default();
    big_ctx.get_mut_request().set_path("/api/big".to_owned());
    for i in 0..24usize {
        put_req_header(&mut big_ctx, &format!("x-extra-req-{i}"), "v");
        let _: Option<VecDeque<String>> = big_ctx.get_mut_response().get_mut_headers().insert(
            format!("x-extra-resp-{i}"),
            VecDeque::from(["v".to_owned()]),
        );
        let _: Option<ArcAnySendSync> = big_ctx
            .get_mut_attributes()
            .insert(format!("extra_attr_{i}"), Arc::new(i));
    }
    assert!(get_trace_summary_ref(&big_ctx).is_none());
    let _: Option<TraceContextSummary> = engine.process_request(&mut big_ctx);
    assert!(engine.process_response(&mut big_ctx));
    let _: Option<TraceContextSummary> = engine.process_request(&mut big_ctx);
    assert!(engine.process_response(&mut big_ctx));
    let mut small_attr_ctx: Context = Context::default();
    let _: Option<ArcAnySendSync> = small_attr_ctx
        .get_mut_attributes()
        .insert("unrelated_small_key".to_owned(), Arc::new(1u8));
    assert!(get_trace_summary_ref(&small_attr_ctx).is_none());
    small_attr_ctx
        .get_mut_request()
        .set_path("/api/small".to_owned());
    let _: Option<TraceContextSummary> = engine.process_request(&mut small_attr_ctx);
    assert!(TraceContextSummary::from_context(&small_attr_ctx).is_some());
    let shared_slot_clone: ArcAnySendSync = Arc::clone(
        small_attr_ctx
            .get_attributes()
            .get(ATTR_TRACE_CONTEXT_BRIDGE_MAP_KEY)
            .unwrap(),
    );
    let _: Option<TraceContextSummary> = engine.process_request(&mut small_attr_ctx);
    drop(shared_slot_clone);
    small_attr_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(HEADER_TRACEPARENT.to_owned(), VecDeque::new());
    set_req_header_reuse(
        small_attr_ctx.get_mut_request().get_mut_headers(),
        HEADER_TRACEPARENT,
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    );
    small_attr_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_TRACEPARENT.to_owned(), VecDeque::new());
    set_resp_header_reuse(
        small_attr_ctx.get_mut_response().get_mut_headers(),
        HEADER_TRACEPARENT,
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    );
}

#[test]
fn test_large_exclusions_root_prefix_monitor_mode_and_no_root_gen() {
    let paths: Vec<String> = (0..10usize).map(|i: usize| format!("/exc/{i}")).collect();
    let engine_large: TraceContextBridgeEngine = TraceContextBridgeEngine::new(
        TraceContextBridgeConfig::default()
            .with_excluded_paths(paths)
            .with_excluded_prefixes(["/skip"]),
    )
    .unwrap();
    assert!(engine_large.is_path_excluded("/exc/4"));
    assert!(!engine_large.is_path_excluded("/exc/99"));
    assert!(engine_large.is_path_excluded("/skip/a"));
    let engine_root_pfx: TraceContextBridgeEngine = TraceContextBridgeEngine::new(
        TraceContextBridgeConfig::default().with_excluded_prefixes(["/"]),
    )
    .unwrap();
    assert!(engine_root_pfx.is_path_excluded("/anything"));
    let engine_none: TraceContextBridgeEngine = TraceContextBridgeEngine::new(
        TraceContextBridgeConfig::default()
            .with_generate_root_if_missing(false)
            .with_echo_traceparent(true),
    )
    .unwrap();
    let mut ctx_none: Context = Context::default();
    ctx_none.get_mut_request().set_path("/api/none".to_owned());
    let empty: TraceContextSummary = engine_none.process_request(&mut ctx_none).unwrap();
    assert_eq!(empty.get_origin(), TraceOrigin::None);
    assert_eq!(empty.format_b3_single(), "");
    assert_eq!(empty.format_aws_xray(), "");
    assert_eq!(empty.format_gcp_cloud_trace(), "");
    assert!(!engine_none.process_response(&mut ctx_none));
    let engine_mon: TraceContextBridgeEngine =
        TraceContextBridgeEngine::new(TraceContextBridgeConfig::monitor_audit()).unwrap();
    let mut ctx_mon: Context = Context::default();
    ctx_mon.get_mut_request().set_path("/api/mon".to_owned());
    put_req_header(
        &mut ctx_mon,
        HEADER_B3,
        "4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-1",
    );
    let mon_sum: TraceContextSummary = engine_mon.process_request(&mut ctx_mon).unwrap();
    assert_eq!(
        mon_sum.get_origin(),
        TraceOrigin::Extracted(TraceFormat::B3Single)
    );
    assert!(get_req_header(&ctx_mon, HEADER_TRACEPARENT).is_none());
    assert!(!engine_mon.process_response(&mut ctx_mon));
    let engine_keep_span: TraceContextBridgeEngine = TraceContextBridgeEngine::new(
        TraceContextBridgeConfig::default()
            .with_advance_span_id(false)
            .with_emit_formats_mask(0),
    )
    .unwrap();
    let mut ctx_keep: Context = Context::default();
    ctx_keep.get_mut_request().set_path("/api/keep".to_owned());
    put_req_header(
        &mut ctx_keep,
        HEADER_TRACEPARENT,
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    );
    let keep_sum: TraceContextSummary = engine_keep_span.process_request(&mut ctx_keep).unwrap();
    assert_eq!(keep_sum.get_span_id(), 0x00f0_67aa_0ba9_02b7u64);
    assert_eq!(
        keep_sum.get_parent_span_id(),
        Some(0x00f0_67aa_0ba9_02b7u64)
    );
    assert!(!segment_prefix_matches("/a", "/api"));
    assert!(!segment_prefix_matches("/xpi", "/api"));
    assert!(!segment_prefix_matches("/apz", "/api"));
    assert!(is_valid_header_name("X_Trace-1"));
    assert!(!is_valid_header_name("X Bad"));
    assert!(!is_valid_header_name(""));
    assert!(is_valid_tracestate_kv("a_b-c*d/e@f1", "v1:2"));
    assert!(!is_valid_tracestate_kv("", "v"));
    assert!(!is_valid_tracestate_kv("k", ""));
    assert!(!is_valid_tracestate_kv(&"a".repeat(257), "v"));
    assert!(!is_valid_tracestate_kv("BadUpper", "v"));
    assert!(!is_valid_tracestate_kv("ok", &"v".repeat(257)));
    assert!(!is_valid_tracestate_kv("ok", "a,b"));
    assert!(!is_valid_tracestate_kv("ok", "a=b"));
    assert!(!is_valid_tracestate_kv("ok", "\x1f"));
    assert!(parse_hex_trace_id(b"0000000000000000", false, true).is_none());
    assert!(parse_hex_trace_id(b"zzzzzzzzzzzzzzzz", false, true).is_none());
    assert!(parse_hex_trace_id(b"4bf92f3577b34da6", false, false).is_none());
    assert!(
        parse_w3c_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_some()
    );
    assert!(
        parse_w3c_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-ext")
            .is_some()
    );
    assert!(
        parse_w3c_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01Xext")
            .is_none()
    );
    let mut b3_h: RequestHeaders = RequestHeaders::default();
    b3_h.insert(
        HEADER_B3_SPAN_ID.to_owned(),
        VecDeque::from(["00f067aa0ba902b7".to_owned()]),
    );
    assert_eq!(parse_b3_multi(&b3_h), FormatParseResult::Malformed);
    b3_h.insert(
        HEADER_B3_TRACE_ID.to_owned(),
        VecDeque::from(["4bf92f3577b34da6a3ce929d0e0e4736".to_owned()]),
    );
    b3_h.insert(
        HEADER_B3_SAMPLED.to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    assert!(matches!(
        parse_b3_multi(&b3_h),
        FormatParseResult::Parsed(_)
    ));
    b3_h.insert(
        HEADER_B3_SAMPLED.to_owned(),
        VecDeque::from(["0".to_owned()]),
    );
    assert!(matches!(
        parse_b3_multi(&b3_h),
        FormatParseResult::Parsed(_)
    ));
    b3_h.insert(
        HEADER_B3_SAMPLED.to_owned(),
        VecDeque::from(["true".to_owned()]),
    );
    assert!(matches!(
        parse_b3_multi(&b3_h),
        FormatParseResult::Parsed(_)
    ));
    b3_h.insert(
        HEADER_B3_SAMPLED.to_owned(),
        VecDeque::from(["false".to_owned()]),
    );
    assert!(matches!(
        parse_b3_multi(&b3_h),
        FormatParseResult::Parsed(_)
    ));
    assert!(parse_aws_xray("Root=1-short").is_none());
    assert!(parse_aws_xray("Root=2-5759e988-bd862e3fe1be46a994272793").is_none());
    assert!(parse_aws_xray("Root=1X5759e988-bd862e3fe1be46a994272793").is_none());
    assert!(parse_aws_xray("Root=1-5759e988Xbd862e3fe1be46a994272793").is_none());
    assert!(
        parse_gcp_cloud_trace("4bf92f3577b34da6a3ce929d0e0e4736/123;noequals;foo=bar;o=0")
            .is_some()
    );
    assert!(parse_gcp_cloud_trace("4bf92f3577b34da6a3ce929d0e0e4736/0;o=1").is_none());
    assert_eq!(
        merge_and_clamp_tracestate(Some("a=1,b=2"), None, 4, 64),
        Some("a=1,b=2".to_owned())
    );
    assert!(!engine_root_pfx.is_path_excluded("noslash"));
    assert!(!engine_large.is_path_excluded("/"));
    assert!(!engine_large.is_path_excluded("/exx/z"));
    assert!(!engine_large.is_path_excluded("/very_long_non_excluded_path"));
    let mut wrong_sum_ctx: Context = Context::default();
    wrong_sum_ctx
        .get_mut_attributes()
        .insert(ATTR_TRACE_CONTEXT_BRIDGE_MAP_KEY.to_owned(), Arc::new(1u8));
    wrong_sum_ctx
        .get_mut_request()
        .set_path("/api/wrong_sum".to_owned());
    let _: Option<TraceContextSummary> = engine_keep_span.process_request(&mut wrong_sum_ctx);
    assert!(TraceContextSummary::from_context(&wrong_sum_ctx).is_some());
    let mut dd_h: RequestHeaders = RequestHeaders::default();
    dd_h.insert(
        HEADER_DATADOG_PARENT_ID.to_owned(),
        VecDeque::from(["12345".to_owned()]),
    );
    assert_eq!(parse_datadog(&dd_h), FormatParseResult::Malformed);
    dd_h.insert(
        HEADER_DATADOG_TRACE_ID.to_owned(),
        VecDeque::from(["12345".to_owned()]),
    );
    dd_h.insert(
        HEADER_DATADOG_PARENT_ID.to_owned(),
        VecDeque::from(["0".to_owned()]),
    );
    assert_eq!(parse_datadog(&dd_h), FormatParseResult::Malformed);
    let vendor_pair: (Box<str>, Box<str>) = ("hl".into(), "hl=123456".into());
    assert!(merge_and_clamp_tracestate(None, Some(&vendor_pair), 4, 3).is_none());
    let long_exc: String = format!("/{}", "q".repeat(66));
    let long_exc_miss: String = format!("/{}", "w".repeat(66));
    let engine_exc: TraceContextBridgeEngine = TraceContextBridgeEngine::new(
        TraceContextBridgeConfig::default()
            .with_excluded_paths(["/", "/abx", long_exc.as_str()])
            .with_excluded_prefixes(["/v1", "/longer_skip"])
            .with_echo_traceparent(false)
            .with_echo_trace_id_header(None::<String>)
            .with_echo_source_header(true),
    )
    .unwrap();
    assert!(engine_exc.is_path_excluded("/"));
    assert!(!engine_exc.is_path_excluded(""));
    assert!(!engine_exc.is_path_excluded("x"));
    assert!(engine_exc.is_path_excluded(&long_exc));
    assert!(!engine_exc.is_path_excluded(&long_exc_miss));
    assert!(!engine_exc.is_path_excluded("/zbx"));
    assert!(!engine_exc.is_path_excluded("/abz"));
    assert!(!engine_exc.is_path_excluded("/z"));
    assert!(!engine_exc.is_path_excluded("/zz_miss"));
    assert!(engine_exc.is_path_excluded("/v1/ok"));
    let mut ctx_echo_src: Context = Context::default();
    ctx_echo_src
        .get_mut_request()
        .set_path("/api/echo_src".to_owned());
    let _: Option<TraceContextSummary> = engine_exc.process_request(&mut ctx_echo_src);
    assert!(engine_exc.process_response(&mut ctx_echo_src));
    assert!(get_resp_header(&ctx_echo_src, HEADER_TRACEPARENT).is_none());
    assert!(get_resp_header(&ctx_echo_src, HEADER_TRACE_BRIDGE_SOURCE).is_some());
    let engine_echo_only_tp: TraceContextBridgeEngine = TraceContextBridgeEngine::new(
        TraceContextBridgeConfig::default()
            .with_echo_traceparent(true)
            .with_echo_trace_id_header(None::<String>)
            .with_echo_source_header(false),
    )
    .unwrap();
    let mut ctx_tp_only: Context = Context::default();
    ctx_tp_only
        .get_mut_request()
        .set_path("/api/tp_only".to_owned());
    ctx_tp_only.get_mut_attributes().insert(
        "s".repeat(ATTR_TRACE_CONTEXT_BRIDGE_MAP_KEY.len()),
        Arc::new(1u8),
    );
    ctx_tp_only.get_mut_response().get_mut_headers().insert(
        "r".repeat(HEADER_TRACEPARENT.len()),
        VecDeque::from(["v".to_owned()]),
    );
    assert!(get_trace_summary_ref(&ctx_tp_only).is_none());
    let _: Option<TraceContextSummary> = engine_echo_only_tp.process_request(&mut ctx_tp_only);
    assert!(engine_echo_only_tp.process_response(&mut ctx_tp_only));
    assert!(get_resp_header(&ctx_tp_only, HEADER_TRACEPARENT).is_some());
    assert!(get_resp_header(&ctx_tp_only, HEADER_TRACE_BRIDGE_SOURCE).is_none());
}

#[tokio::test]
async fn test_plugin_lifecycle_and_server_hooks() {
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_method(Method::Get);
    ctx.get_mut_request().set_path("/api/hook".to_owned());
    assert!(!TraceContextBridgePlugin::is_initialized());
    assert!(TraceContextBridgePlugin::engine().is_none());
    assert!(TraceContextBridgePlugin::metrics().is_none());
    assert_eq!(
        TraceContextBridgeRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        TraceContextBridgeResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let engine: TraceContextBridgeEngine =
        TraceContextBridgePlugin::init(TraceContextBridgeConfig::w3c_canonical_mesh()).unwrap();
    assert!(TraceContextBridgePlugin::is_initialized());
    assert!(TraceContextBridgePlugin::engine().is_some());
    assert_eq!(
        TraceContextBridgePlugin::init(TraceContextBridgeConfig::default()).err(),
        Some(TraceContextBridgeError::AlreadyInitialized)
    );
    let req_hook: TraceContextBridgeRequestHook =
        TraceContextBridgeRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let resp_hook: TraceContextBridgeResponseHook =
        TraceContextBridgeResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let summary: TraceContextSummary = TraceContextBridgePlugin::get_summary(&ctx).unwrap();
    assert_eq!(summary.get_origin(), TraceOrigin::Generated);
    assert_eq!(
        get_resp_header(&ctx, HEADER_TRACEPARENT).as_deref(),
        Some(summary.get_traceparent().as_str())
    );
    assert_eq!(
        TraceContextBridgePlugin::metrics()
            .unwrap()
            .get_requests_total(),
        engine.metrics().get_requests_total()
    );
}
