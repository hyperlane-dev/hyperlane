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

fn set_req_header(req: &mut Request, key: &str, val: &str) {
    let _: Option<VecDeque<String>> = req
        .get_mut_headers()
        .insert(key.to_owned(), VecDeque::from([val.to_owned()]));
}

fn make_req(method: Method, path: &str, early_data: Option<&str>) -> Request {
    let mut req: Request = Request::default();
    req.set_method(method).set_path(path.to_owned());
    if let Some(val) = early_data {
        set_req_header(&mut req, HEADER_EARLY_DATA, val);
    }
    req
}

#[test]
fn test_early_data_simd_helpers_and_validation() {
    assert!(is_printable_ascii_simd(b""));
    assert!(is_printable_ascii_simd(b"short"));
    assert!(is_printable_ascii_simd(
        b"0123456789abcdef0123456789abcdef printable ASCII"
    ));
    assert!(!is_printable_ascii_simd(b"bad\x01short"));
    assert!(!is_printable_ascii_simd(b"bad\x7fshort"));
    assert!(!is_printable_ascii_simd(
        b"0123456789abcdef\x0a123456789abcdef"
    ));
    assert!(!is_printable_ascii_simd(
        b"0123456789abcdef\x7f123456789abcdef"
    ));
    assert_eq!(find_comma_offset_simd(b"Accept-Encoding"), 15usize);
    assert_eq!(find_comma_offset_simd(b"Accept, Host"), 6usize);
    assert_eq!(
        find_comma_offset_simd(b"Accept-Encoding-Long-Header-Name, Early-Data"),
        32usize
    );
    assert_eq!(
        find_comma_offset_simd(b"Accept-Encoding-Long-Header-Without-Any-Comma"),
        45usize
    );
    assert_eq!(trim_http_ows(b" \t 1 \t "), b"1");
    assert_eq!(trim_http_ows(b"   "), b"");
    assert_eq!(parse_early_data_value("1"), EarlyDataHeaderState::ValidOne);
    assert_eq!(
        parse_early_data_value(" \t1\t "),
        EarlyDataHeaderState::ValidOne
    );
    assert_eq!(parse_early_data_value("0"), EarlyDataHeaderState::Malformed);
    assert_eq!(
        parse_early_data_value("1, 1"),
        EarlyDataHeaderState::Malformed
    );
    assert_eq!(parse_early_data_value(""), EarlyDataHeaderState::Malformed);
    let mut empty_val_req: Request = Request::default();
    let _: Option<VecDeque<String>> = empty_val_req
        .get_mut_headers()
        .insert(HEADER_EARLY_DATA.to_owned(), VecDeque::new());
    assert_eq!(
        inspect_early_data_headers(&empty_val_req),
        EarlyDataHeaderState::Absent
    );
    let mut multi_valid_req: Request = Request::default();
    let _: Option<VecDeque<String>> = multi_valid_req.get_mut_headers().insert(
        HEADER_EARLY_DATA.to_owned(),
        VecDeque::from(["1".to_owned(), " 1 ".to_owned()]),
    );
    assert_eq!(
        inspect_early_data_headers(&multi_valid_req),
        EarlyDataHeaderState::ValidOne
    );
    let mut multi_bad_req: Request = Request::default();
    let _: Option<VecDeque<String>> = multi_bad_req.get_mut_headers().insert(
        HEADER_EARLY_DATA.to_owned(),
        VecDeque::from(["1".to_owned(), "2".to_owned()]),
    );
    assert_eq!(
        inspect_early_data_headers(&multi_bad_req),
        EarlyDataHeaderState::Malformed
    );
    let mut other_hdr_req: Request = Request::default();
    set_req_header(&mut other_hdr_req, "x-other", "val");
    assert_eq!(
        inspect_early_data_headers(&other_hdr_req),
        EarlyDataHeaderState::Absent
    );
    assert!(vary_contains_early_data_or_star("*"));
    assert!(vary_contains_early_data_or_star(
        "Accept-Encoding, Early-Data"
    ));
    assert!(vary_contains_early_data_or_star(
        "Accept-Encoding, Accept-Language, early-data, User-Agent"
    ));
    assert!(!vary_contains_early_data_or_star(
        "Accept-Encoding, Accept-Language, User-Agent"
    ));
    assert!(!vary_contains_early_data_or_star(""));
    assert_eq!(validate_path("/api", false).unwrap(), "/api");
    assert_eq!(validate_path("/api/", true).unwrap(), "/api");
    assert_eq!(validate_path("/", true).unwrap(), "/");
    assert_eq!(validate_path("///", true).unwrap(), "/");
    assert!(validate_path("no-slash", false).is_err());
    assert!(validate_path("/bad\npath", true).is_err());
    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/auth", "/auth"));
    assert!(path_matches_prefix("/auth/login", "/auth"));
    assert!(!path_matches_prefix("/a", "/auth"));
    assert!(!path_matches_prefix("/authz", "/auth"));
    assert!(!path_matches_prefix("/autx", "/auth"));
    assert!(!path_matches_prefix("/xuth", "/auth"));
    assert_eq!(
        EarlyDataEngine::default_safe_methods_mask(),
        DEFAULT_SAFE_METHODS_MASK
    );
    assert_eq!(method_to_bit(&Method::Get), 1 << 0);
    assert_eq!(method_to_bit(&Method::Post), 1 << 1);
    assert_eq!(method_to_bit(&Method::Put), 1 << 2);
    assert_eq!(method_to_bit(&Method::Delete), 1 << 3);
    assert_eq!(method_to_bit(&Method::Patch), 1 << 4);
    assert_eq!(method_to_bit(&Method::Head), 1 << 5);
    assert_eq!(method_to_bit(&Method::Options), 1 << 6);
    assert_eq!(method_to_bit(&Method::Connect), 1 << 7);
    assert_eq!(method_to_bit(&Method::Trace), 1 << 8);
    assert_eq!(method_to_bit(&Method::Unknown("CUSTOM".to_owned())), 0);
    let json_body: Box<[u8]> =
        build_425_body(EarlyDataResponseFormat::Json, "bad \"quote\" and \\slash");
    assert_eq!(
        json_body.as_ref(),
        br#"{"error":"too_early","status":425,"message":"bad \"quote\" and \\slash"}"#
    );
    let plain_body: Box<[u8]> = build_425_body(EarlyDataResponseFormat::PlainText, "Retry later");
    assert_eq!(plain_body.as_ref(), b"Retry later");
    assert!(EarlyDataDecision::AllowedSafe.is_early_data());
    assert!(EarlyDataDecision::AllowedByRule.is_early_data());
    assert!(EarlyDataDecision::RejectedTooEarly.is_early_data());
    assert!(EarlyDataDecision::MonitoredUnsafe.is_early_data());
    assert!(!EarlyDataDecision::NotEarlyData.is_early_data());
    assert!(!EarlyDataDecision::Bypassed.is_early_data());
    assert!(EarlyDataDecision::RejectedTooEarly.is_rejected());
    assert!(EarlyDataDecision::RejectedMalformed.is_rejected());
    assert!(!EarlyDataDecision::AllowedSafe.is_rejected());
    assert_eq!(
        format!("{}", EarlyDataError::InvalidPath("bad".to_owned())),
        "invalid Early-Data path rule: bad"
    );
    assert_eq!(
        format!("{}", EarlyDataError::InvalidRejectedMessage),
        ERR_INVALID_REJECTED_MESSAGE
    );
    assert_eq!(
        format!("{}", EarlyDataError::AlreadyInitialized),
        ERR_ALREADY_INITIALIZED
    );
    assert_eq!(
        decision_status_str(EarlyDataDecision::NotEarlyData),
        STATUS_NONE
    );
    assert_eq!(
        decision_status_str(EarlyDataDecision::AllowedSafe),
        STATUS_ALLOWED
    );
    assert_eq!(
        decision_status_str(EarlyDataDecision::AllowedByRule),
        STATUS_ALLOWED
    );
    assert_eq!(
        decision_status_str(EarlyDataDecision::RejectedTooEarly),
        STATUS_REJECTED
    );
    assert_eq!(
        decision_status_str(EarlyDataDecision::RejectedMalformed),
        STATUS_REJECTED
    );
    assert_eq!(
        decision_status_str(EarlyDataDecision::MonitoredUnsafe),
        STATUS_MONITORED
    );
    assert_eq!(
        decision_status_str(EarlyDataDecision::MonitoredMalformed),
        STATUS_MONITORED
    );
    assert_eq!(
        decision_status_str(EarlyDataDecision::Bypassed),
        STATUS_BYPASSED
    );
    let _: &'static ArcAnySendSync = static_decision_arc_ref(EarlyDataDecision::NotEarlyData);
}

#[test]
fn test_early_data_config_modes_rules_and_vary_merging() {
    assert_eq!(
        EarlyDataEngine::try_new(EarlyDataConfig::default().with_rejected_message("   ")).err(),
        Some(EarlyDataError::InvalidRejectedMessage)
    );
    assert_eq!(
        EarlyDataEngine::try_new(EarlyDataConfig::default().with_rejected_message("bad\nmsg"))
            .err(),
        Some(EarlyDataError::InvalidRejectedMessage)
    );
    assert_eq!(
        EarlyDataEngine::try_new(
            EarlyDataConfig::default().with_path_rule(EarlyDataPathRule::exact_allow("bad"))
        )
        .err(),
        Some(EarlyDataError::InvalidPath("bad".to_owned()))
    );
    assert_eq!(
        EarlyDataEngine::try_new(
            EarlyDataConfig::default().with_path_rule(EarlyDataPathRule::prefix_reject("bad"))
        )
        .err(),
        Some(EarlyDataError::InvalidPath("bad".to_owned()))
    );
    let cfg: EarlyDataConfig = EarlyDataConfig::default()
        .with_mode(EarlyDataMode::AllowSafe)
        .with_safe_methods([Method::Get, Method::Head])
        .with_path_rules([
            EarlyDataPathRule::exact_allow("/api/idempotent"),
            EarlyDataPathRule::exact_reject("/safe-blocked"),
            EarlyDataPathRule::exact_bypass("/healthz"),
            EarlyDataPathRule::prefix_reject("/auth"),
            EarlyDataPathRule::prefix_allow("/auth/public"),
            EarlyDataPathRule::prefix_bypass("/internal"),
        ])
        .with_reject_safe_with_query(true)
        .with_reject_malformed_header(true)
        .with_vary_policy(EarlyDataVaryPolicy::Always)
        .with_emit_status_header(true)
        .with_response_format(EarlyDataResponseFormat::PlainText)
        .with_retry_after_secs(None)
        .with_rejected_message("Custom 425 message");
    let engine: EarlyDataEngine = EarlyDataEngine::try_new(cfg).unwrap();
    assert_eq!(
        engine.evaluate(&make_req(Method::Get, "/items", None)),
        EarlyDataDecision::NotEarlyData
    );
    assert_eq!(
        engine.evaluate(&make_req(Method::Get, "/items", Some("1"))),
        EarlyDataDecision::AllowedSafe
    );
    assert_eq!(
        engine.evaluate(&make_req(Method::Post, "/items", Some("1"))),
        EarlyDataDecision::RejectedTooEarly
    );
    assert_eq!(
        engine.evaluate(&make_req(Method::Options, "/items", Some("1"))),
        EarlyDataDecision::RejectedTooEarly
    );
    assert_eq!(
        engine.evaluate(&make_req(Method::Post, "/api/idempotent", Some("1"))),
        EarlyDataDecision::AllowedByRule
    );
    assert_eq!(
        engine.evaluate(&make_req(Method::Get, "/safe-blocked", Some("1"))),
        EarlyDataDecision::RejectedTooEarly
    );
    assert_eq!(
        engine.evaluate(&make_req(Method::Post, "/healthz", Some("1"))),
        EarlyDataDecision::Bypassed
    );
    assert_eq!(
        engine.evaluate(&make_req(Method::Get, "/auth/login", Some("1"))),
        EarlyDataDecision::RejectedTooEarly
    );
    assert_eq!(
        engine.evaluate(&make_req(Method::Post, "/auth/public/info", Some("1"))),
        EarlyDataDecision::AllowedByRule
    );
    assert_eq!(
        engine.evaluate(&make_req(Method::Post, "/internal/metrics", Some("1"))),
        EarlyDataDecision::Bypassed
    );
    assert_eq!(
        engine.evaluate(&make_req(Method::Get, "/items", Some("invalid"))),
        EarlyDataDecision::RejectedMalformed
    );
    let mut query_req: Request = make_req(Method::Get, "/search", Some("1"));
    let _: Option<VecDeque<String>> = query_req
        .get_mut_querys()
        .insert("q".to_owned(), VecDeque::from(["rust".to_owned()]));
    assert_eq!(
        engine.evaluate(&query_req),
        EarlyDataDecision::RejectedTooEarly
    );
    let strict_engine: EarlyDataEngine = EarlyDataEngine::try_new(
        EarlyDataConfig::default()
            .with_mode(EarlyDataMode::Strict)
            .with_reject_malformed_header(false)
            .with_path_rule(EarlyDataPathRule::exact_allow("/ok")),
    )
    .unwrap();
    assert_eq!(
        strict_engine.evaluate(&make_req(Method::Get, "/items", Some("1"))),
        EarlyDataDecision::RejectedTooEarly
    );
    assert_eq!(
        strict_engine.evaluate(&make_req(Method::Get, "/ok", Some("1"))),
        EarlyDataDecision::AllowedByRule
    );
    assert_eq!(
        strict_engine.evaluate(&make_req(Method::Get, "/items", Some("bad"))),
        EarlyDataDecision::MonitoredMalformed
    );
    let monitor_engine: EarlyDataEngine = EarlyDataEngine::try_new(
        EarlyDataConfig::default()
            .with_mode(EarlyDataMode::Monitor)
            .with_path_rule(EarlyDataPathRule::prefix_reject("/pay")),
    )
    .unwrap();
    assert_eq!(
        monitor_engine.evaluate(&make_req(Method::Post, "/items", Some("1"))),
        EarlyDataDecision::MonitoredUnsafe
    );
    assert_eq!(
        monitor_engine.evaluate(&make_req(Method::Get, "/pay/now", Some("1"))),
        EarlyDataDecision::MonitoredUnsafe
    );
    assert_eq!(
        monitor_engine.evaluate(&make_req(Method::Get, "/items", Some("bad"))),
        EarlyDataDecision::MonitoredMalformed
    );
    let mut many_rules: Vec<EarlyDataPathRule> = Vec::with_capacity(10);
    for idx in 0..10usize {
        many_rules.push(EarlyDataPathRule::exact_reject(format!("/r{idx}")));
    }
    let hashed_engine: EarlyDataEngine =
        EarlyDataEngine::try_new(EarlyDataConfig::default().with_path_rules(many_rules)).unwrap();
    assert_eq!(
        hashed_engine.evaluate(&make_req(Method::Get, "/r5", Some("1"))),
        EarlyDataDecision::RejectedTooEarly
    );
    assert_eq!(
        hashed_engine.evaluate(&make_req(Method::Get, "/other", Some("1"))),
        EarlyDataDecision::AllowedSafe
    );
    let mut resp_empty: Response = Response::default();
    assert!(inject_vary_early_data(&mut resp_empty));
    assert_eq!(
        resp_empty
            .get_headers()
            .get(VARY)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("Early-Data")
    );
    assert!(!inject_vary_early_data(&mut resp_empty));
    let mut resp_star: Response = Response::default();
    resp_star.set_header(VARY, "*");
    assert!(!inject_vary_early_data(&mut resp_star));
    let mut resp_existing: Response = Response::default();
    resp_existing.set_header(VARY, "Accept-Encoding");
    assert!(inject_vary_early_data(&mut resp_existing));
    assert_eq!(
        resp_existing
            .get_headers()
            .get(VARY)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("Accept-Encoding, Early-Data")
    );
    let mut resp_blank: Response = Response::default();
    resp_blank.set_header(VARY, "   ");
    assert!(inject_vary_early_data(&mut resp_blank));
    let mut resp_empty_deque: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_empty_deque
        .get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    assert!(inject_vary_early_data(&mut resp_empty_deque));
    let long_vary: String = "X-Custom-Header-".repeat(20);
    let mut resp_long: Response = Response::default();
    resp_long.set_header(VARY, long_vary.as_str());
    assert!(inject_vary_early_data(&mut resp_long));
    assert!(
        resp_long
            .get_headers()
            .get(VARY)
            .and_then(|v: &VecDeque<String>| v.back())
            .unwrap()
            .ends_with(VARY_APPEND_SUFFIX)
    );
}

#[tokio::test]
async fn test_early_data_hooks_wire_h2_telemetry_and_singleton() {
    let (mut stream, mut client): (Stream, TcpStream) = make_test_stream().await;
    let mut uninit_ctx: Context = Context::default();
    assert!(EarlyDataPlugin::get().is_none());
    assert!(EarlyDataPlugin::metrics().is_none());
    assert!(EarlyDataPlugin::decision(&uninit_ctx).is_none());
    assert!(!EarlyDataPlugin::is_early_data(&uninit_ctx));
    assert_eq!(
        EarlyDataRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        EarlyDataResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_h0: EarlyDataRequestHook =
        EarlyDataRequestHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        req_h0.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    let resp_h0: EarlyDataResponseHook =
        EarlyDataResponseHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        resp_h0.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    let local_slot: OnceLock<EarlyDataEngine> = OnceLock::new();
    assert!(
        EarlyDataPlugin::init_in(
            &local_slot,
            EarlyDataConfig::default().with_rejected_message("")
        )
        .is_err()
    );
    let _: &EarlyDataEngine =
        EarlyDataPlugin::init_in(&local_slot, EarlyDataConfig::default()).unwrap();
    assert_eq!(
        EarlyDataPlugin::init_in(&local_slot, EarlyDataConfig::default()).err(),
        Some(EarlyDataError::AlreadyInitialized)
    );
    let rule_allow_engine: EarlyDataEngine = EarlyDataEngine::try_new(
        EarlyDataConfig::default().with_path_rule(EarlyDataPathRule::exact_allow("/ok-post")),
    )
    .unwrap();
    let mut allow_rule_ctx: Context = Context::default();
    *allow_rule_ctx.get_mut_request() = make_req(Method::Post, "/ok-post", Some("1"));
    assert_eq!(
        rule_allow_engine.handle_request_sync(&mut allow_rule_ctx),
        Some(Status::Continue)
    );
    allow_rule_ctx.get_mut_response().set_header(VARY, "*");
    assert_eq!(
        rule_allow_engine.handle_response(&mut allow_rule_ctx),
        Status::Continue
    );
    let engine_no_rules: EarlyDataEngine = EarlyDataEngine::try_new(
        EarlyDataConfig::default()
            .with_vary_policy(EarlyDataVaryPolicy::WhenEarlyDataPresent)
            .with_emit_status_header(false),
    )
    .unwrap();
    let mut plain_ctx: Context = Context::default();
    plain_ctx.get_mut_request().set_path("/plain".to_owned());
    assert_eq!(
        engine_no_rules.handle_request_sync(&mut plain_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        engine_no_rules.handle_response(&mut plain_ctx),
        Status::Continue
    );
    assert!(plain_ctx.get_response().get_headers().get(VARY).is_none());
    let engine_disabled_vary: EarlyDataEngine = EarlyDataEngine::try_new(
        EarlyDataConfig::default()
            .with_vary_policy(EarlyDataVaryPolicy::Disabled)
            .with_retry_after_secs(None)
            .with_path_rule(EarlyDataPathRule::exact_bypass("/skip")),
    )
    .unwrap();
    let mut skip_ctx: Context = Context::default();
    skip_ctx.get_mut_request().set_path("/skip".to_owned());
    assert_eq!(
        engine_disabled_vary.handle_request_sync(&mut skip_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        engine_disabled_vary.handle_response(&mut skip_ctx),
        Status::Continue
    );
    let mut h2_no_vary_ctx: Context = Context::default();
    *h2_no_vary_ctx.get_mut_request() = make_req(Method::Post, "/write", Some("1"));
    h2_no_vary_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2);
    assert_eq!(
        engine_disabled_vary
            .handle_request(&mut stream, &mut h2_no_vary_ctx)
            .await,
        Status::Reject
    );
    let mut drain_buf: [u8; 1024] = [0u8; 1024];
    let _: usize = client.read(&mut drain_buf).await.unwrap();
    let mut mon_ctx: Context = Context::default();
    *mon_ctx.get_mut_request() = make_req(Method::Post, "/mon", Some("1"));
    let mon_engine: EarlyDataEngine = EarlyDataEngine::try_new(
        EarlyDataConfig::default()
            .with_mode(EarlyDataMode::Monitor)
            .with_vary_policy(EarlyDataVaryPolicy::Disabled),
    )
    .unwrap();
    assert_eq!(
        mon_engine.handle_request_sync(&mut mon_ctx),
        Some(Status::Continue)
    );
    let mut mon_bad_ctx: Context = Context::default();
    *mon_bad_ctx.get_mut_request() = make_req(Method::Post, "/mon", Some("bad"));
    assert_eq!(
        mon_engine.handle_request_sync(&mut mon_bad_ctx),
        Some(Status::Continue)
    );
    let mon_snap: EarlyDataMetricsSnapshot = mon_engine.metrics();
    assert_eq!(mon_snap.get_monitored_unsafe(), 2);
    assert_eq!(mon_snap.get_malformed_header(), 1);
    assert_eq!(mon_engine.handle_response(&mut mon_ctx), Status::Continue);
    let global_cfg: EarlyDataConfig = EarlyDataConfig::default()
        .with_emit_status_header(true)
        .with_path_rule(EarlyDataPathRule::exact_bypass("/bypass"))
        .with_path_rule(EarlyDataPathRule::prefix_reject("/auth"));
    let _: &EarlyDataEngine = EarlyDataPlugin::init(global_cfg).unwrap();
    assert!(EarlyDataPlugin::get().is_some());
    assert!(!take_pending_reject(&mut Context::default()));
    let mut absent_ctx: Context = Context::default();
    absent_ctx.get_mut_request().set_path("/normal".to_owned());
    assert_eq!(
        EarlyDataRequestHook::try_handle_sync(&mut stream, &mut absent_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        EarlyDataResponseHook::try_handle_sync(&mut stream, &mut absent_ctx),
        Some(Status::Continue)
    );
    let mut bypass_ctx: Context = Context::default();
    bypass_ctx.get_mut_request().set_path("/bypass".to_owned());
    assert_eq!(
        EarlyDataRequestHook::try_handle_sync(&mut stream, &mut bypass_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        EarlyDataResponseHook::try_handle_sync(&mut stream, &mut bypass_ctx),
        Some(Status::Continue)
    );
    let mut allow_ctx: Context = Context::default();
    *allow_ctx.get_mut_request() = make_req(Method::Get, "/items", Some("1"));
    assert_eq!(
        EarlyDataRequestHook::try_handle_sync(&mut stream, &mut allow_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        EarlyDataPlugin::decision(&allow_ctx),
        Some(EarlyDataDecision::AllowedSafe)
    );
    assert!(EarlyDataPlugin::is_early_data(&allow_ctx));
    set_decision_attr(&mut allow_ctx, EarlyDataDecision::AllowedSafe);
    let resp_h1: EarlyDataResponseHook =
        EarlyDataResponseHook::new(&mut stream, &mut allow_ctx).await;
    assert_eq!(
        resp_h1.handle(&mut stream, &mut allow_ctx).await,
        Status::Continue
    );
    assert_eq!(
        allow_ctx
            .get_response()
            .get_headers()
            .get(HEADER_EARLY_DATA_STATUS)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some(STATUS_ALLOWED)
    );
    let mut rej_ctx: Context = Context::default();
    *rej_ctx.get_mut_request() = make_req(Method::Post, "/orders", Some("1"));
    assert_eq!(
        EarlyDataRequestHook::try_handle_sync(&mut stream, &mut rej_ctx),
        None
    );
    mark_pending_reject(&mut rej_ctx);
    let req_h_rej: EarlyDataRequestHook =
        EarlyDataRequestHook::new(&mut stream, &mut rej_ctx).await;
    assert_eq!(
        req_h_rej.handle(&mut stream, &mut rej_ctx).await,
        Status::Reject
    );
    let mut wire_buf: [u8; 1024] = [0u8; 1024];
    let n: usize = client.read(&mut wire_buf).await.unwrap();
    let wire_str: &str = from_utf8(&wire_buf[..n]).unwrap();
    let lower_wire: String = wire_str.to_ascii_lowercase();
    assert!(wire_str.starts_with("HTTP/1.1 425 Too Early\r\n"));
    assert!(lower_wire.contains("retry-after: 1\r\n") || lower_wire.contains("retry-after:1\r\n"));
    assert!(
        lower_wire.contains("cache-control: no-store\r\n")
            || lower_wire.contains("cache-control:no-store\r\n")
    );
    assert!(
        lower_wire.contains("vary: early-data\r\n") || lower_wire.contains("vary:early-data\r\n")
    );
    assert!(
        lower_wire.contains("early-data-status: rejected\r\n")
            || lower_wire.contains("early-data-status:rejected\r\n")
    );
    let mut head_rej_ctx: Context = Context::default();
    *head_rej_ctx.get_mut_request() = make_req(Method::Head, "/auth/check", Some("1"));
    let req_h_head: EarlyDataRequestHook =
        EarlyDataRequestHook::new(&mut stream, &mut head_rej_ctx).await;
    assert_eq!(
        req_h_head.handle(&mut stream, &mut head_rej_ctx).await,
        Status::Reject
    );
    let n_head: usize = client.read(&mut wire_buf).await.unwrap();
    let head_str: &str = from_utf8(&wire_buf[..n_head]).unwrap();
    assert!(head_str.starts_with("HTTP/1.1 425 Too Early\r\n"));
    assert!(head_str.ends_with("\r\n\r\n"));
    let mut bad_hdr_ctx: Context = Context::default();
    *bad_hdr_ctx.get_mut_request() = make_req(Method::Get, "/items", Some("invalid"));
    let req_h_bad: EarlyDataRequestHook =
        EarlyDataRequestHook::new(&mut stream, &mut bad_hdr_ctx).await;
    assert_eq!(
        req_h_bad.handle(&mut stream, &mut bad_hdr_ctx).await,
        Status::Reject
    );
    let _: usize = client.read(&mut wire_buf).await.unwrap();
    let mut direct_ok_ctx: Context = Context::default();
    *direct_ok_ctx.get_mut_request() = make_req(Method::Get, "/items", Some("1"));
    let req_h_ok: EarlyDataRequestHook =
        EarlyDataRequestHook::new(&mut stream, &mut direct_ok_ctx).await;
    assert_eq!(
        req_h_ok.handle(&mut stream, &mut direct_ok_ctx).await,
        Status::Continue
    );
    let mut h2_post_ctx: Context = Context::default();
    *h2_post_ctx.get_mut_request() = make_req(Method::Post, "/orders", Some("1"));
    h2_post_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2);
    let req_h_h2: EarlyDataRequestHook =
        EarlyDataRequestHook::new(&mut stream, &mut h2_post_ctx).await;
    assert_eq!(
        req_h_h2.handle(&mut stream, &mut h2_post_ctx).await,
        Status::Reject
    );
    assert_eq!(
        h2_post_ctx.get_response().get_status_code(),
        HttpStatus::TooEarly.code()
    );
    assert_eq!(
        h2_post_ctx
            .get_response()
            .get_headers()
            .get(CACHE_CONTROL)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some(CACHE_CONTROL_NO_STORE)
    );
    assert_eq!(
        h2_post_ctx
            .get_response()
            .get_headers()
            .get(RETRY_AFTER)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("1")
    );
    assert!(
        h2_post_ctx
            .get_response()
            .get_headers()
            .get(CONTENT_TYPE)
            .is_some()
    );
    let mut h2_head_ctx: Context = Context::default();
    *h2_head_ctx.get_mut_request() = make_req(Method::Head, "/auth/check", Some("1"));
    h2_head_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2);
    let req_h_h2h: EarlyDataRequestHook =
        EarlyDataRequestHook::new(&mut stream, &mut h2_head_ctx).await;
    assert_eq!(
        req_h_h2h.handle(&mut stream, &mut h2_head_ctx).await,
        Status::Reject
    );
    assert!(h2_head_ctx.get_response().get_body().is_empty());
    let snap: EarlyDataMetricsSnapshot = EarlyDataPlugin::metrics().unwrap();
    assert!(snap.get_total_requests() >= 8);
    assert!(snap.get_early_data_requests() >= 6);
    assert!(snap.get_allowed_early_data() >= 2);
    assert!(snap.get_rejected_425() >= 5);
    assert_eq!(snap.get_malformed_header(), 1);
    assert!(snap.get_vary_injected() >= 2);
}

#[test]
fn test_early_data_large_maps_and_vary_ows_coverage() {
    let mut ctx: Context = Context::default();
    for i in 0..20usize {
        set_req_header(ctx.get_mut_request(), &format!("x-extra-{i}"), "v");
        ctx.set_attribute(format!("attr-{i}"), i);
        ctx.get_mut_response()
            .set_header(format!("x-resp-{i}"), "v");
    }
    assert_eq!(
        inspect_early_data_headers(ctx.get_request()),
        EarlyDataHeaderState::Absent
    );
    set_req_header(ctx.get_mut_request(), HEADER_EARLY_DATA, "1");
    assert_eq!(
        inspect_early_data_headers(ctx.get_request()),
        EarlyDataHeaderState::ValidOne
    );

    assert!(get_decision_attr(&ctx).is_none());
    set_decision_attr(&mut ctx, EarlyDataDecision::AllowedSafe);
    set_decision_attr(&mut ctx, EarlyDataDecision::Bypassed);
    assert_eq!(get_decision_attr(&ctx), Some(EarlyDataDecision::Bypassed));
    mark_pending_reject(&mut ctx);
    mark_pending_reject(&mut ctx);
    assert!(take_pending_reject(&mut ctx));

    ctx.get_mut_response()
        .set_header(VARY, "  Accept-Encoding  ");
    assert!(inject_vary_early_data(ctx.get_mut_response()));
    assert_eq!(
        ctx.get_response().try_get_header_back(VARY).as_deref(),
        Some("Accept-Encoding, Early-Data")
    );

    let mut ws_resp: Response = Response::default();
    ws_resp.set_header(VARY, "   \t  ");
    assert!(inject_vary_early_data(&mut ws_resp));
    assert_eq!(
        ws_resp.try_get_header_back(VARY).as_deref(),
        Some(HEADER_EARLY_DATA_VARY_TOKEN)
    );

    let mut trail_resp: Response = Response::default();
    trail_resp.set_header(VARY, "Host   ");
    assert!(inject_vary_early_data(&mut trail_resp));
    assert_eq!(
        trail_resp.try_get_header_back(VARY).as_deref(),
        Some("Host, Early-Data")
    );

    let mut empty_dq_resp: Response = Response::default();
    let _: Option<VecDeque<String>> = empty_dq_resp
        .get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    assert!(inject_vary_early_data(&mut empty_dq_resp));
    assert_eq!(
        empty_dq_resp.try_get_header_back(VARY).as_deref(),
        Some(HEADER_EARLY_DATA_VARY_TOKEN)
    );

    let mut small_other: Context = Context::default();
    small_other.set_attribute("other", 1u8);
    assert!(get_decision_attr(&small_other).is_none());
    set_decision_attr(&mut small_other, EarlyDataDecision::AllowedSafe);
    assert_eq!(
        get_decision_attr(&small_other),
        Some(EarlyDataDecision::AllowedSafe)
    );
    set_decision_attr(&mut small_other, EarlyDataDecision::AllowedSafe);
    set_decision_attr(&mut small_other, EarlyDataDecision::Bypassed);
    set_decision_attr(&mut ctx, EarlyDataDecision::Bypassed);
    assert_eq!(find_comma_offset_simd(b"abcdefgh,ij"), 8);
    assert_eq!(find_comma_offset_simd(b"abcdefgh"), 8);
    assert_eq!(find_comma_offset_simd(b"ab,cd"), 2);
    assert!(!vary_contains_early_data_or_star("?"));
    assert!(!vary_contains_early_data_or_star("early-daxx"));

    let mut dq_same: VecDeque<String> = VecDeque::new();
    dq_same.push_back("none".to_owned());
    set_header_deque_in_place(&mut dq_same, "none");
    set_header_deque_in_place(&mut dq_same, "allowed");
    dq_same.push_back("extra".to_owned());
    set_header_deque_in_place(&mut dq_same, "bypassed");
    assert_eq!(dq_same.len(), 1);
    assert_eq!(dq_same[0], "bypassed");

    let mut resp_small: Response = Response::default();
    resp_small.set_header("x-unrelated-17chr", "v");
    let _: Option<VecDeque<String>> = resp_small
        .get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    resp_small.set_header(HEADER_EARLY_DATA_STATUS, STATUS_NONE);
    assert!(apply_response_headers(
        &mut resp_small,
        true,
        Some(STATUS_ALLOWED)
    ));
    assert_eq!(
        resp_small
            .try_get_header_back(HEADER_EARLY_DATA_STATUS)
            .as_deref(),
        Some(STATUS_ALLOWED)
    );

    let mut resp_status_first: Response = Response::default();
    resp_status_first.set_header(HEADER_EARLY_DATA_STATUS, STATUS_NONE);
    resp_status_first.set_header("x-a", "1");
    resp_status_first.set_header("x-b", "2");
    assert!(!apply_response_headers(
        &mut resp_status_first,
        false,
        Some(STATUS_ALLOWED)
    ));
    let mut resp_host_only: Response = Response::default();
    resp_host_only.set_header("host", "example.com");
    assert!(apply_response_headers(&mut resp_host_only, true, None));
    let mut resp_both_vary_only: Response = Response::default();
    resp_both_vary_only.set_header("host", "example.com");
    resp_both_vary_only.set_header("x-other-len17-key", "v");
    resp_both_vary_only.set_header(VARY, "Host");
    assert!(apply_response_headers(&mut resp_both_vary_only, true, None));
    let mut resp_vary_then_status: Response = Response::default();
    resp_vary_then_status.set_header("x-other-len17-key", "v");
    resp_vary_then_status.set_header("host", "example.com");
    resp_vary_then_status.set_header(VARY, "Host");
    assert!(apply_response_headers(
        &mut resp_vary_then_status,
        true,
        Some(STATUS_ALLOWED)
    ));
    let mut resp_status_and_vary: Response = Response::default();
    resp_status_and_vary.set_header(HEADER_EARLY_DATA_STATUS, STATUS_NONE);
    resp_status_and_vary.set_header(VARY, "Host");
    assert!(apply_response_headers(
        &mut resp_status_and_vary,
        true,
        Some(STATUS_ALLOWED)
    ));
    assert!(!apply_response_headers(
        &mut resp_status_and_vary,
        false,
        None
    ));

    let mut resp_large: Response = Response::default();
    resp_large.get_mut_headers().reserve(32);
    resp_large.set_header("x-k", "v");
    assert!(apply_response_headers(
        &mut resp_large,
        true,
        Some(STATUS_NONE)
    ));
    assert!(!apply_response_headers(
        &mut resp_large,
        false,
        Some(STATUS_ALLOWED)
    ));
    assert!(!apply_response_headers(&mut resp_large, true, None));

    let mut many_cfg: EarlyDataConfig = EarlyDataConfig::default()
        .with_path_rule(EarlyDataPathRule::exact_allow("/"))
        .with_path_rule(EarlyDataPathRule::prefix_reject("/"));
    for idx in 0..10usize {
        many_cfg = many_cfg.with_path_rule(EarlyDataPathRule::exact_allow(format!("/item-{idx}")));
    }
    let many_eng: EarlyDataEngine = EarlyDataEngine::try_new(many_cfg).unwrap();
    let mut req_root: Request = Request::default();
    req_root.set_path("/".to_owned());
    set_req_header(&mut req_root, HEADER_EARLY_DATA, "1");
    assert_eq!(
        many_eng.evaluate(&req_root),
        EarlyDataDecision::AllowedByRule
    );
    let mut req_miss: Request = Request::default();
    req_miss.set_path("/item-z".to_owned());
    set_req_header(&mut req_miss, HEADER_EARLY_DATA, "1");
    assert_eq!(
        many_eng.evaluate(&req_miss),
        EarlyDataDecision::RejectedTooEarly
    );
    let non_root_pref_eng: EarlyDataEngine = EarlyDataEngine::try_new(
        EarlyDataConfig::default().with_path_rule(EarlyDataPathRule::prefix_reject("/admin")),
    )
    .unwrap();
    let mut req_slash: Request = Request::default();
    req_slash.set_method(Method::Get).set_path("/".to_owned());
    set_req_header(&mut req_slash, HEADER_EARLY_DATA, "1");
    assert_eq!(
        non_root_pref_eng.evaluate(&req_slash),
        EarlyDataDecision::AllowedSafe
    );

    assert_eq!(path_mix_byte(b"/a", 2), b'a');
    let mut empty_vary_only: Response = Response::default();
    assert!(apply_response_headers(&mut empty_vary_only, true, None));
    let mut sm_no_pending: Context = Context::default();
    sm_no_pending.set_attribute("other", 1u8);
    assert!(!take_pending_reject(&mut sm_no_pending));

    let mut req_exact_miss: Request = Request::default();
    req_exact_miss.set_path("/ixxxx0".to_owned());
    set_req_header(&mut req_exact_miss, HEADER_EARLY_DATA, "1");
    assert_eq!(
        many_eng.evaluate(&req_exact_miss),
        EarlyDataDecision::RejectedTooEarly
    );

    let mode1_eng: EarlyDataEngine = EarlyDataEngine::try_new(
        EarlyDataConfig::default()
            .with_vary_policy(EarlyDataVaryPolicy::Always)
            .with_emit_status_header(false),
    )
    .unwrap();
    let mut mode1_ctx: Context = Context::default();
    assert_eq!(mode1_eng.handle_response(&mut mode1_ctx), Status::Continue);
    assert_eq!(mode1_eng.metrics().get_vary_injected(), 1);

    let mode2_disabled_vary: EarlyDataEngine = EarlyDataEngine::try_new(
        EarlyDataConfig::default()
            .with_vary_policy(EarlyDataVaryPolicy::Disabled)
            .with_emit_status_header(true),
    )
    .unwrap();
    let mut mode2_ctx: Context = Context::default();
    assert_eq!(
        mode2_disabled_vary.handle_response(&mut mode2_ctx),
        Status::Continue
    );

    let mode2_bypass: EarlyDataEngine = EarlyDataEngine::try_new(
        EarlyDataConfig::default()
            .with_vary_policy(EarlyDataVaryPolicy::Always)
            .with_emit_status_header(false)
            .with_path_rule(EarlyDataPathRule::exact_bypass("/bp")),
    )
    .unwrap();
    let mut bp_ctx: Context = Context::default();
    bp_ctx.get_mut_request().set_path("/bp".to_owned());
    assert_eq!(
        mode2_bypass.handle_request_sync(&mut bp_ctx),
        Some(Status::Continue)
    );
    assert_eq!(mode2_bypass.handle_response(&mut bp_ctx), Status::Continue);
}
