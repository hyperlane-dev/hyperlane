use super::*;

fn make_ctx(method: Method, path: &str, version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    let _: &mut Request = ctx
        .get_mut_request()
        .set_method(method)
        .set_path(path.to_owned())
        .set_version(version);
    ctx
}

fn add_req_header(ctx: &mut Context, name: &str, val: &str) {
    let mut q: VecDeque<String> = VecDeque::new();
    q.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(name.to_owned(), q);
}

async fn make_connected_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_sock, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server_sock, RequestConfig::default(), false);
    (stream, client)
}

async fn read_all_response(stream: Stream, mut client: TcpStream) -> String {
    drop(stream);
    let mut buf: Vec<u8> = Vec::new();
    let _: usize = timeout(Duration::from_secs(5), client.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
fn test_graceful_drain_enums_errors_and_helpers() {
    let err_path: GracefulDrainError = GracefulDrainError::InvalidPath("bad".to_owned());
    assert!(err_path.to_string().contains("bad"));
    let err_name: GracefulDrainError = GracefulDrainError::InvalidHeaderName("bad name".to_owned());
    assert!(err_name.to_string().contains("bad name"));
    let err_val: GracefulDrainError = GracefulDrainError::InvalidHeaderValue("bad\r\n".to_owned());
    assert!(err_val.to_string().contains("header value"));
    let err_status: GracefulDrainError = GracefulDrainError::InvalidStatusCode(200);
    assert!(err_status.to_string().contains("200"));
    let err_init: GracefulDrainError = GracefulDrainError::AlreadyInitialized;
    assert!(err_init.to_string().contains("already initialized"));

    assert_eq!(DrainPhase::Serving.as_str(), "serving");
    assert_eq!(DrainPhase::SoftDraining.as_str(), "soft-draining");
    assert_eq!(DrainPhase::HardDraining.as_str(), "hard-draining");
    assert_eq!(DrainPhase::Drained.as_str(), "drained");
    assert_eq!(DrainPhase::Serving.to_string(), "serving");
    assert!(!DrainPhase::Serving.is_draining());
    assert!(DrainPhase::SoftDraining.is_draining());
    assert!(DrainPhase::HardDraining.is_draining());
    assert!(DrainPhase::Drained.is_draining());

    assert_eq!(phase_from_u8(PHASE_SERVING), DrainPhase::Serving);
    assert_eq!(phase_from_u8(PHASE_SOFT_DRAINING), DrainPhase::SoftDraining);
    assert_eq!(phase_from_u8(PHASE_HARD_DRAINING), DrainPhase::HardDraining);
    assert_eq!(phase_from_u8(PHASE_DRAINED), DrainPhase::Drained);
    assert_eq!(phase_to_u8(DrainPhase::Serving), PHASE_SERVING);
    assert_eq!(phase_to_u8(DrainPhase::SoftDraining), PHASE_SOFT_DRAINING);
    assert_eq!(phase_to_u8(DrainPhase::HardDraining), PHASE_HARD_DRAINING);
    assert_eq!(phase_to_u8(DrainPhase::Drained), PHASE_DRAINED);

    assert_eq!(DrainOutcome::Serving.as_str(), "serving");
    assert_eq!(
        DrainOutcome::SoftDrainAllowed.as_str(),
        "soft-drain-allowed"
    );
    assert_eq!(DrainOutcome::ExemptBypass.as_str(), "exempt-bypass");
    assert_eq!(
        DrainOutcome::BypassTokenAllowed.as_str(),
        "bypass-token-allowed"
    );
    assert_eq!(DrainOutcome::MonitoredReject.as_str(), "monitored-reject");
    assert_eq!(
        DrainOutcome::HardDrainRejected.as_str(),
        "hard-drain-rejected"
    );
    assert_eq!(DrainOutcome::DrainedRejected.as_str(), "drained-rejected");
    assert_eq!(DrainOutcome::Disabled.as_str(), "disabled");
    assert_eq!(DrainOutcome::Disabled.to_string(), "disabled");

    assert_eq!(method_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(method_bit(&Method::Trace), METHOD_BIT_TRACE);
    assert_eq!(method_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_bit(&Method::Connect), METHOD_BIT_CONNECT);
    assert_eq!(method_bit(&Method::Unknown("CUSTOM".to_owned())), 0);

    assert!(!is_valid_header_name(""));
    assert!(!is_valid_header_name(&"a".repeat(MAX_HEADER_LEN + 1)));
    assert!(!is_valid_header_name("bad header"));
    assert!(is_valid_header_name("X-Drain_Bypass.1"));

    assert!(!is_valid_header_value(""));
    assert!(!is_valid_header_value(&"a".repeat(MAX_HEADER_LEN + 1)));
    assert!(!is_valid_header_value("bad\rvalue"));
    assert!(!is_valid_header_value("bad\x7fvalue"));
    assert!(is_valid_header_value("ok\tvalue 123"));

    assert!(normalize_and_validate_path("").is_err());
    assert!(normalize_and_validate_path("no-slash").is_err());
    assert!(normalize_and_validate_path(&format!("/{}", "a".repeat(MAX_PATH_LEN))).is_err());
    assert!(normalize_and_validate_path("/bad path").is_err());
    assert!(normalize_and_validate_path("/bad\x7fpath").is_err());
    assert_eq!(normalize_and_validate_path("/").unwrap().as_ref(), "/");
    assert_eq!(
        normalize_and_validate_path("/healthz///").unwrap().as_ref(),
        "/healthz"
    );
    assert_eq!(normalize_request_path("/"), "/");
    assert_eq!(normalize_request_path("/readyz/"), "/readyz");

    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/internal", "/internal"));
    assert!(path_matches_prefix("/internal/status", "/internal"));
    assert!(!path_matches_prefix("/int", "/internal"));
    assert!(!path_matches_prefix("/other/status", "/internal"));
    assert!(!path_matches_prefix("/internal2", "/internal"));

    assert!(!constant_time_eq(b"abc", b"abcd"));
    assert!(constant_time_eq(b"1234567890abcdef!", b"1234567890abcdef!"));
    assert!(!constant_time_eq(
        b"1234567890abcdef!",
        b"1234567890abcdeX!"
    ));
    assert!(!constant_time_eq(
        b"1234567890abcdef!",
        b"X234567890abcdef!"
    ));
}

#[test]
fn test_graceful_drain_config_validation_and_presets() {
    let presets: [GracefulDrainPreset; 5] = [
        GracefulDrainPreset::ZeroDowntimeRolling,
        GracefulDrainPreset::KubernetesPodTerm,
        GracefulDrainPreset::ImmediateHardDrain,
        GracefulDrainPreset::AuditOnly,
        GracefulDrainPreset::Disabled,
    ];
    for preset in presets {
        let engine: GracefulDrainEngine = GracefulDrainEngine::from_preset(preset).unwrap();
        assert_eq!(engine.phase(), DrainPhase::Serving);
    }

    let default_cfg: GracefulDrainConfig = GracefulDrainConfig::default();
    assert!(default_cfg.get_enabled());
    assert_eq!(
        default_cfg,
        GracefulDrainConfig::from_preset(GracefulDrainPreset::ZeroDowntimeRolling)
    );

    assert!(matches!(
        GracefulDrainConfig::default()
            .with_hard_drain_status(200)
            .compile(),
        Err(GracefulDrainError::InvalidStatusCode(200))
    ));
    assert!(matches!(
        GracefulDrainConfig::default()
            .with_hard_drain_status(600)
            .compile(),
        Err(GracefulDrainError::InvalidStatusCode(600))
    ));
    assert!(matches!(
        GracefulDrainConfig::default()
            .with_reject_response("text/plain\r\n", b"bad".to_vec())
            .compile(),
        Err(GracefulDrainError::InvalidHeaderValue(_))
    ));
    assert!(matches!(
        GracefulDrainConfig::default()
            .with_exempt_path("relative")
            .compile(),
        Err(GracefulDrainError::InvalidPath(_))
    ));
    assert!(matches!(
        GracefulDrainConfig::default()
            .with_exempt_prefix("relative")
            .compile(),
        Err(GracefulDrainError::InvalidPath(_))
    ));
    assert!(matches!(
        GracefulDrainConfig::default()
            .with_bypass_header("bad header", "secret")
            .compile(),
        Err(GracefulDrainError::InvalidHeaderName(_))
    ));
    assert!(matches!(
        GracefulDrainConfig::default()
            .with_bypass_header("x-bypass", "bad\ntoken")
            .compile(),
        Err(GracefulDrainError::InvalidHeaderValue(_))
    ));

    let mut only_name: GracefulDrainConfig = GracefulDrainConfig::default();
    only_name.set_bypass_header_name(Some("x-bypass".to_owned()));
    assert!(matches!(
        only_name.compile(),
        Err(GracefulDrainError::InvalidHeaderValue(_))
    ));

    let mut only_token: GracefulDrainConfig = GracefulDrainConfig::default();
    only_token.set_bypass_header_token(Some("secret".to_owned()));
    assert!(matches!(
        only_token.compile(),
        Err(GracefulDrainError::InvalidHeaderName(_))
    ));

    let built: GracefulDrainEngine = GracefulDrainConfig::default()
        .with_enabled(true)
        .with_monitor_only(false)
        .with_retry_after_secs(45)
        .with_soft_drain_duration_ms(500)
        .with_soft_drain_add_connection_close(true)
        .with_hard_drain_http_status(HttpStatus::ServiceUnavailable)
        .with_reject_response("text/plain", b"draining".to_vec())
        .with_emit_drain_state_header(true)
        .with_emit_diagnostic_header(true)
        .with_exempt_paths(["/healthz", "/healthz/"])
        .with_exempt_path("/readyz")
        .with_exempt_prefixes(["/internal", "/internal/"])
        .with_exempt_prefix("/ops")
        .with_exempt_methods([Method::Options, Method::Trace])
        .with_default_bypass_token("drain-secret-token-123")
        .compile()
        .unwrap();
    assert_eq!(built.epoch(), 0);
    assert!(!built.is_draining());
}

#[test]
fn test_graceful_drain_lifecycle_exemptions_bypass_and_keepalive_slots() {
    let engine: GracefulDrainEngine = GracefulDrainConfig::default()
        .with_soft_drain_duration_ms(0)
        .with_emit_drain_state_header(true)
        .with_emit_diagnostic_header(true)
        .with_exempt_paths(["/healthz", "/readyz"])
        .with_exempt_prefixes(["/internal"])
        .with_exempt_methods([Method::Options])
        .with_default_bypass_token("secret-token-0123456789")
        .compile()
        .unwrap();

    let mut ctx: Context = make_ctx(Method::Get, "/api/orders", HttpVersion::Http1_1);
    let s1: GracefulDrainSummary = engine.process_request_sync(&mut ctx);
    assert_eq!(s1.get_phase(), DrainPhase::Serving);
    assert_eq!(s1.get_outcome(), DrainOutcome::Serving);
    assert!(s1.get_in_flight_tracked());
    assert!(!s1.get_connection_close_applied());
    assert_eq!(s1.get_epoch(), 0);
    assert_eq!(engine.in_flight_count(), 1);
    assert_eq!(GracefulDrainPlugin::summary(&ctx), Some(s1));

    let r1: GracefulDrainSummary = engine.process_response_sync(&mut ctx).unwrap();
    assert!(!r1.get_in_flight_tracked());
    assert!(!r1.get_connection_close_applied());
    assert_eq!(engine.in_flight_count(), 0);
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_X_DRAIN_STATE)
            .and_then(|q: &VecDeque<String>| q.back().map(String::as_str)),
        Some("serving")
    );
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_X_GRACEFUL_DRAIN)
            .and_then(|q: &VecDeque<String>| q.back().map(String::as_str)),
        Some("serving")
    );
    let r1_repeat: GracefulDrainSummary = engine.process_response_sync(&mut ctx).unwrap();
    assert!(!r1_repeat.get_in_flight_tracked());
    assert_eq!(engine.in_flight_count(), 0);

    let e1: u64 = engine.start_soft_drain();
    assert_eq!(e1, 1);
    assert_eq!(engine.phase(), DrainPhase::SoftDraining);
    assert!(engine.is_draining());
    let s2: GracefulDrainSummary = engine.process_request_sync(&mut ctx);
    assert_eq!(s2.get_phase(), DrainPhase::SoftDraining);
    assert_eq!(s2.get_outcome(), DrainOutcome::SoftDrainAllowed);
    assert_eq!(s2.get_epoch(), 1);
    let r2: GracefulDrainSummary = engine.process_response_sync(&mut ctx).unwrap();
    assert!(r2.get_connection_close_applied());
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(CONNECTION)
            .and_then(|q: &VecDeque<String>| q.back().map(String::as_str)),
        Some(VALUE_CONNECTION_CLOSE)
    );

    let _: u64 = engine.start_hard_drain();
    assert_eq!(engine.phase(), DrainPhase::HardDraining);
    let mut ctx_hard: Context = make_ctx(Method::Post, "/api/orders", HttpVersion::Http1_1);
    let s_hard: GracefulDrainSummary = engine.process_request_sync(&mut ctx_hard);
    assert_eq!(s_hard.get_outcome(), DrainOutcome::HardDrainRejected);
    assert!(!s_hard.get_in_flight_tracked());
    assert!(s_hard.get_connection_close_applied());

    let mut ctx_exempt_method: Context =
        make_ctx(Method::Options, "/api/orders", HttpVersion::Http1_1);
    let s_em: GracefulDrainSummary = engine.process_request_sync(&mut ctx_exempt_method);
    assert_eq!(s_em.get_outcome(), DrainOutcome::ExemptBypass);
    let _: Option<GracefulDrainSummary> = engine.process_response_sync(&mut ctx_exempt_method);

    let mut ctx_exempt_path: Context = make_ctx(Method::Get, "/healthz/", HttpVersion::Http1_1);
    let s_ep: GracefulDrainSummary = engine.process_request_sync(&mut ctx_exempt_path);
    assert_eq!(s_ep.get_outcome(), DrainOutcome::ExemptBypass);
    let _: Option<GracefulDrainSummary> = engine.process_response_sync(&mut ctx_exempt_path);

    let mut ctx_exempt_pref: Context =
        make_ctx(Method::Get, "/internal/metrics", HttpVersion::Http1_1);
    let s_epref: GracefulDrainSummary = engine.process_request_sync(&mut ctx_exempt_pref);
    assert_eq!(s_epref.get_outcome(), DrainOutcome::ExemptBypass);
    let _: Option<GracefulDrainSummary> = engine.process_response_sync(&mut ctx_exempt_pref);

    let mut ctx_root_miss: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
    let s_root_miss: GracefulDrainSummary = engine.process_request_sync(&mut ctx_root_miss);
    assert_eq!(s_root_miss.get_outcome(), DrainOutcome::HardDrainRejected);

    let mut ctx_prefix_miss: Context = make_ctx(Method::Get, "/hello", HttpVersion::Http1_1);
    let s_pmiss: GracefulDrainSummary = engine.process_request_sync(&mut ctx_prefix_miss);
    assert_eq!(s_pmiss.get_outcome(), DrainOutcome::HardDrainRejected);

    let mut ctx_bypass_bad: Context = make_ctx(Method::Get, "/api/orders", HttpVersion::Http1_1);
    add_req_header(&mut ctx_bypass_bad, "X-Drain-Bypass", "wrong-token");
    let s_bbad: GracefulDrainSummary = engine.process_request_sync(&mut ctx_bypass_bad);
    assert_eq!(s_bbad.get_outcome(), DrainOutcome::HardDrainRejected);

    let mut ctx_bypass_ok: Context = make_ctx(Method::Get, "/api/orders", HttpVersion::Http1_1);
    add_req_header(
        &mut ctx_bypass_ok,
        "X-Drain-Bypass",
        "secret-token-0123456789",
    );
    let s_bok: GracefulDrainSummary = engine.process_request_sync(&mut ctx_bypass_ok);
    assert_eq!(s_bok.get_outcome(), DrainOutcome::BypassTokenAllowed);
    let _: Option<GracefulDrainSummary> = engine.process_response_sync(&mut ctx_bypass_ok);

    let _: u64 = engine.mark_drained();
    assert_eq!(engine.phase(), DrainPhase::Drained);
    let mut ctx_drained: Context = make_ctx(Method::Get, "/api/orders", HttpVersion::Http1_1);
    let s_dr: GracefulDrainSummary = engine.process_request_sync(&mut ctx_drained);
    assert_eq!(s_dr.get_outcome(), DrainOutcome::DrainedRejected);

    let _: u64 = engine.resume_serving();
    assert_eq!(engine.phase(), DrainPhase::Serving);
    assert!(!engine.is_draining());

    let snap: GracefulDrainMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_requests_serving(), 1);
    assert_eq!(snap.get_requests_soft_draining(), 1);
    assert_eq!(snap.get_requests_exempt(), 3);
    assert_eq!(snap.get_requests_bypass_token(), 1);
    assert_eq!(snap.get_requests_rejected(), 5);
    assert_eq!(snap.get_requests_monitored(), 0);
    assert!(snap.get_connection_close_emitted() >= 1);
    assert_eq!(snap.get_current_in_flight(), 0);
    assert_eq!(snap.get_current_phase(), DrainPhase::Serving);
    assert_eq!(snap.get_current_epoch(), 4);
}

#[test]
fn test_graceful_drain_disabled_monitor_hashset_large_maps_and_shared_arc_slots() {
    let disabled: GracefulDrainEngine =
        GracefulDrainEngine::from_preset(GracefulDrainPreset::Disabled).unwrap();
    let mut ctx_dis: Context = make_ctx(Method::Get, "/api", HttpVersion::Http1_1);
    let s_dis: GracefulDrainSummary = disabled.process_request_sync(&mut ctx_dis);
    assert_eq!(s_dis.get_outcome(), DrainOutcome::Disabled);
    assert_eq!(disabled.process_response_sync(&mut ctx_dis), None);
    assert_eq!(GracefulDrainPlugin::summary(&ctx_dis), None);

    let audit: GracefulDrainEngine =
        GracefulDrainEngine::from_preset(GracefulDrainPreset::AuditOnly).unwrap();
    let _: u64 = audit.start_hard_drain();
    let mut ctx_aud: Context = make_ctx(Method::Get, "/api/data", HttpVersion::Http1_1);
    let s_aud: GracefulDrainSummary = audit.process_request_sync(&mut ctx_aud);
    assert_eq!(s_aud.get_outcome(), DrainOutcome::MonitoredReject);
    let r_aud: GracefulDrainSummary = audit.process_response_sync(&mut ctx_aud).unwrap();
    assert!(!r_aud.get_connection_close_applied());
    assert_eq!(audit.metrics().get_requests_monitored(), 1);

    let mut many_paths: Vec<String> = Vec::new();
    for i in 0..12usize {
        many_paths.push(format!("/probe-{i}"));
    }
    let big_engine: GracefulDrainEngine = GracefulDrainConfig::default()
        .with_exempt_paths(many_paths)
        .with_exempt_methods(Vec::new())
        .with_default_bypass_token("big-map-token")
        .compile()
        .unwrap();
    let _: u64 = big_engine.start_hard_drain();

    let mut ctx_big: Context = make_ctx(Method::Get, "/probe-9", HttpVersion::Http1_1);
    for i in 0..20usize {
        let _: Option<ArcAnySendSync> = ctx_big
            .get_mut_attributes()
            .insert(format!("extra-{i}"), Arc::new(i));
    }
    assert_eq!(GracefulDrainPlugin::summary(&ctx_big), None);
    assert_eq!(big_engine.process_response_sync(&mut ctx_big), None);
    let s_hit: GracefulDrainSummary = big_engine.process_request_sync(&mut ctx_big);
    assert_eq!(s_hit.get_outcome(), DrainOutcome::ExemptBypass);
    assert_eq!(GracefulDrainPlugin::summary(&ctx_big), Some(s_hit));

    let shared_clone: ArcAnySendSync = ctx_big
        .get_attributes()
        .get(ATTR_SUMMARY_MAP_KEY)
        .unwrap()
        .clone();
    let s_hit2: GracefulDrainSummary = big_engine.process_request_sync(&mut ctx_big);
    assert_eq!(s_hit2.get_outcome(), DrainOutcome::ExemptBypass);
    let shared_clone2: ArcAnySendSync = ctx_big
        .get_attributes()
        .get(ATTR_SUMMARY_MAP_KEY)
        .unwrap()
        .clone();
    let r_big: GracefulDrainSummary = big_engine.process_response_sync(&mut ctx_big).unwrap();
    assert!(r_big.get_connection_close_applied());
    drop(shared_clone);
    drop(shared_clone2);

    let mut ctx_many_hdrs: Context = make_ctx(Method::Get, "/miss", HttpVersion::Http1_1);
    for i in 0..20usize {
        add_req_header(&mut ctx_many_hdrs, &format!("x-extra-{i}"), "v");
    }
    add_req_header(&mut ctx_many_hdrs, DEFAULT_BYPASS_HEADER, "big-map-token");
    let s_big_tok: GracefulDrainSummary = big_engine.process_request_sync(&mut ctx_many_hdrs);
    assert_eq!(s_big_tok.get_outcome(), DrainOutcome::BypassTokenAllowed);

    let no_exempt: GracefulDrainEngine = GracefulDrainConfig::default()
        .with_exempt_paths(Vec::<String>::new())
        .with_exempt_prefixes(Vec::<String>::new())
        .with_exempt_methods(Vec::new())
        .compile()
        .unwrap();
    let _: u64 = no_exempt.start_hard_drain();
    let mut ctx_ne: Context = make_ctx(Method::Get, "/healthz", HttpVersion::Http1_1);
    assert_eq!(
        no_exempt.process_request_sync(&mut ctx_ne).get_outcome(),
        DrainOutcome::HardDrainRejected
    );

    let root_exempt: GracefulDrainEngine = GracefulDrainConfig::default()
        .with_exempt_paths(["/"])
        .with_exempt_prefixes(["/"])
        .compile()
        .unwrap();
    let _: u64 = root_exempt.start_hard_drain();
    let mut ctx_root: Context = make_ctx(Method::Get, "/anything", HttpVersion::Http1_1);
    assert_eq!(
        root_exempt
            .process_request_sync(&mut ctx_root)
            .get_outcome(),
        DrainOutcome::ExemptBypass
    );

    let mut ctx_slot: Context = make_ctx(Method::Get, "/api", HttpVersion::Http1_1);
    assert_eq!(take_pending_reject(&mut ctx_slot), None);
    stage_pending_reject(&mut ctx_slot, DrainPhase::HardDraining);
    stage_pending_reject(&mut ctx_slot, DrainPhase::Drained);
    assert_eq!(
        take_pending_reject(&mut ctx_slot),
        Some(DrainPhase::Drained)
    );
    assert_eq!(take_pending_reject(&mut ctx_slot), None);
    stage_pending_reject(&mut ctx_slot, DrainPhase::HardDraining);
    let slot_ref: ArcAnySendSync = ctx_slot
        .get_attributes()
        .get(ATTR_SLOT_MAP_KEY)
        .unwrap()
        .clone();
    stage_pending_reject(&mut ctx_slot, DrainPhase::Drained);
    let slot_ref2: ArcAnySendSync = ctx_slot
        .get_attributes()
        .get(ATTR_SLOT_MAP_KEY)
        .unwrap()
        .clone();
    assert_eq!(
        take_pending_reject(&mut ctx_slot),
        Some(DrainPhase::Drained)
    );
    let slot_ref3: ArcAnySendSync = ctx_slot
        .get_attributes()
        .get(ATTR_SLOT_MAP_KEY)
        .unwrap()
        .clone();
    assert_eq!(take_pending_reject(&mut ctx_slot), None);
    drop(slot_ref);
    drop(slot_ref2);
    drop(slot_ref3);

    let mut resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    set_resp_header_in_place(&mut resp_hdrs, HEADER_X_DRAIN_STATE, "serving");
    set_resp_header_in_place(&mut resp_hdrs, HEADER_X_DRAIN_STATE, "serving");
    set_resp_header_in_place(&mut resp_hdrs, HEADER_X_DRAIN_STATE, "soft-draining");
    assert_eq!(
        resp_hdrs
            .get(HEADER_X_DRAIN_STATE)
            .and_then(|q: &VecDeque<String>| q.back().map(String::as_str)),
        Some("soft-draining")
    );

    let local_slot: OnceLock<GracefulDrainEngine> = OnceLock::new();
    assert!(
        GracefulDrainPlugin::init_in_slot(
            &local_slot,
            GracefulDrainConfig::default().with_hard_drain_status(200)
        )
        .is_err()
    );
    let _: &GracefulDrainEngine =
        GracefulDrainPlugin::init_in_slot(&local_slot, GracefulDrainConfig::default()).unwrap();
    assert_eq!(
        GracefulDrainPlugin::init_in_slot(&local_slot, GracefulDrainConfig::default()).err(),
        Some(GracefulDrainError::AlreadyInitialized)
    );

    let mut ctx_small_miss: Context = make_ctx(Method::Get, "/api", HttpVersion::Http1_1);
    add_req_header(&mut ctx_small_miss, "x-other-header", "val");
    add_req_header(&mut ctx_small_miss, "x-short", "val");
    assert_eq!(
        find_req_header_back(
            ctx_small_miss.get_request().get_headers(),
            DEFAULT_BYPASS_HEADER
        ),
        None
    );
    let _: Option<ArcAnySendSync> = ctx_small_miss
        .get_mut_attributes()
        .insert("unrelated-key".to_owned(), Arc::new(1u8));
    assert_eq!(GracefulDrainPlugin::summary(&ctx_small_miss), None);

    let _: Option<ArcAnySendSync> = ctx_small_miss
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(7u8));
    assert_eq!(GracefulDrainPlugin::summary(&ctx_small_miss), None);
    write_summary_reusing_slot(&mut ctx_small_miss, GracefulDrainSummary::default());
    assert_eq!(
        GracefulDrainPlugin::summary(&ctx_small_miss),
        Some(GracefulDrainSummary::default())
    );

    let _: Option<ArcAnySendSync> = ctx_small_miss
        .get_mut_attributes()
        .insert(ATTR_SLOT_MAP_KEY.to_owned(), Arc::new(7u8));
    assert_eq!(take_pending_reject(&mut ctx_small_miss), None);
    stage_pending_reject(&mut ctx_small_miss, DrainPhase::HardDraining);
    assert_eq!(
        take_pending_reject(&mut ctx_small_miss),
        Some(DrainPhase::HardDraining)
    );

    let mut multi_resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    let mut multi_dq: VecDeque<String> = VecDeque::new();
    multi_dq.push_back("a".to_owned());
    multi_dq.push_back("b".to_owned());
    let _: Option<VecDeque<String>> = multi_resp_hdrs.insert("x-multi".to_owned(), multi_dq);
    set_resp_header_in_place(&mut multi_resp_hdrs, "x-multi", "c");
    assert_eq!(
        multi_resp_hdrs
            .get("x-multi")
            .and_then(|q: &VecDeque<String>| q.back().map(String::as_str)),
        Some("c")
    );

    let mut ctx_set_miss: Context = make_ctx(Method::Get, "/probe-999", HttpVersion::Http1_1);
    assert_eq!(
        big_engine
            .process_request_sync(&mut ctx_set_miss)
            .get_outcome(),
        DrainOutcome::HardDrainRejected
    );
    let mut ctx_h2_hard: Context = make_ctx(Method::Get, "/miss", HttpVersion::Http2);
    let s_h2_hard: GracefulDrainSummary = big_engine.process_request_sync(&mut ctx_h2_hard);
    assert_eq!(s_h2_hard.get_outcome(), DrainOutcome::HardDrainRejected);
    assert!(!s_h2_hard.get_connection_close_applied());

    let _: u64 = big_engine.start_soft_drain();
    let mut ctx_h2_soft: Context = make_ctx(Method::Get, "/miss", HttpVersion::Http2);
    let _: GracefulDrainSummary = big_engine.process_request_sync(&mut ctx_h2_soft);
    let r_h2_soft: GracefulDrainSummary =
        big_engine.process_response_sync(&mut ctx_h2_soft).unwrap();
    assert!(!r_h2_soft.get_connection_close_applied());

    let pref_only: GracefulDrainEngine = GracefulDrainConfig::default()
        .with_exempt_paths(Vec::<String>::new())
        .with_exempt_prefixes(["/ops"])
        .with_soft_drain_add_connection_close(false)
        .compile()
        .unwrap();
    let _: u64 = pref_only.start_hard_drain();
    let mut ctx_pref_only: Context = make_ctx(Method::Get, "/ops/info", HttpVersion::Http1_1);
    assert_eq!(
        pref_only
            .process_request_sync(&mut ctx_pref_only)
            .get_outcome(),
        DrainOutcome::ExemptBypass
    );
    let mut ctx_no_close: Context = make_ctx(Method::Get, "/work", HttpVersion::Http1_1);
    let s_nc: GracefulDrainSummary = pref_only.process_request_sync(&mut ctx_no_close);
    assert_eq!(s_nc.get_outcome(), DrainOutcome::HardDrainRejected);
    assert!(!s_nc.get_connection_close_applied());
}

#[tokio::test]
async fn test_graceful_drain_auto_escalation_and_send_reject_protocols() {
    let engine: GracefulDrainEngine = GracefulDrainConfig::default()
        .with_soft_drain_duration_ms(15)
        .with_emit_drain_state_header(true)
        .with_emit_diagnostic_header(true)
        .with_soft_drain_add_connection_close(true)
        .compile()
        .unwrap();

    assert_eq!(engine.try_escalate_soft_drain(), DrainPhase::Serving);
    let _: u64 = engine.start_soft_drain_for(15);
    assert_eq!(engine.phase(), DrainPhase::SoftDraining);
    sleep(Duration::from_millis(25)).await;
    assert_eq!(engine.phase(), DrainPhase::HardDraining);
    assert_eq!(engine.try_escalate_soft_drain(), DrainPhase::HardDraining);

    let (mut s_h1_hard, c_h1_hard): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_h1_hard: Context = make_ctx(Method::Get, "/work", HttpVersion::Http1_1);
    engine
        .send_reject(&mut s_h1_hard, &mut ctx_h1_hard, DrainPhase::HardDraining)
        .await;
    let resp_h1_hard: String = read_all_response(s_h1_hard, c_h1_hard).await;
    assert!(resp_h1_hard.starts_with("HTTP/1.1 503"));
    assert!(resp_h1_hard.contains("retry-after:30"));
    assert!(resp_h1_hard.contains("connection:close"));
    assert!(resp_h1_hard.contains("x-drain-state:hard-draining"));
    assert!(resp_h1_hard.contains("x-graceful-drain:hard-drain-rejected"));
    assert!(resp_h1_hard.contains("service_draining"));

    let (mut s_h1_head, c_h1_head): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_h1_head: Context = make_ctx(Method::Head, "/work", HttpVersion::Http1_1);
    engine
        .send_reject(&mut s_h1_head, &mut ctx_h1_head, DrainPhase::HardDraining)
        .await;
    let resp_h1_head: String = read_all_response(s_h1_head, c_h1_head).await;
    assert!(resp_h1_head.starts_with("HTTP/1.1 503"));
    assert!(!resp_h1_head.contains("service_draining"));

    let (mut s_h1_dr, c_h1_dr): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_h1_dr: Context = make_ctx(Method::Get, "/work", HttpVersion::Http1_1);
    engine
        .send_reject(&mut s_h1_dr, &mut ctx_h1_dr, DrainPhase::Drained)
        .await;
    let resp_h1_dr: String = read_all_response(s_h1_dr, c_h1_dr).await;
    assert!(resp_h1_dr.contains("x-drain-state:drained"));
    assert!(resp_h1_dr.contains("x-graceful-drain:drained-rejected"));

    let (mut s_h1_dr_head, c_h1_dr_head): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_h1_dr_head: Context = make_ctx(Method::Head, "/work", HttpVersion::Http1_1);
    engine
        .send_reject(&mut s_h1_dr_head, &mut ctx_h1_dr_head, DrainPhase::Drained)
        .await;
    let resp_h1_dr_head: String = read_all_response(s_h1_dr_head, c_h1_dr_head).await;
    assert!(resp_h1_dr_head.contains("x-drain-state:drained"));
    assert!(!resp_h1_dr_head.contains("service_draining"));

    let (mut s_h2, c_h2): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_h2: Context = make_ctx(Method::Get, "/work", HttpVersion::Http2);
    engine
        .send_reject(&mut s_h2, &mut ctx_h2, DrainPhase::HardDraining)
        .await;
    let resp_h2: String = read_all_response(s_h2, c_h2).await;
    assert!(resp_h2.contains("503"));
    assert!(resp_h2.contains("service_draining"));

    let (mut s_h2_head, c_h2_head): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_h2_head: Context = make_ctx(Method::Head, "/work", HttpVersion::Http2);
    engine
        .send_reject(&mut s_h2_head, &mut ctx_h2_head, DrainPhase::Drained)
        .await;
    let resp_h2_head: String = read_all_response(s_h2_head, c_h2_head).await;
    assert!(resp_h2_head.contains("503"));
    assert!(!resp_h2_head.contains("service_draining"));

    let minimal: GracefulDrainEngine = GracefulDrainConfig::default()
        .with_soft_drain_add_connection_close(false)
        .with_emit_drain_state_header(false)
        .with_emit_diagnostic_header(false)
        .compile()
        .unwrap();
    let (mut s_min, c_min): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_min: Context = make_ctx(Method::Get, "/work", HttpVersion::Http2);
    minimal
        .send_reject(&mut s_min, &mut ctx_min, DrainPhase::HardDraining)
        .await;
    let resp_min: String = read_all_response(s_min, c_min).await;
    assert!(resp_min.contains("503"));
    assert!(!resp_min.contains("x-drain-state"));
}

#[tokio::test]
async fn test_graceful_drain_global_hooks_and_controller_lifecycle() {
    assert!(GracefulDrainPlugin::get().is_none());
    assert!(GracefulDrainPlugin::metrics().is_none());
    assert!(GracefulDrainController::phase().is_none());
    assert!(GracefulDrainController::epoch().is_none());
    assert!(!GracefulDrainController::is_draining());
    assert_eq!(GracefulDrainController::in_flight_count(), 0);
    assert!(GracefulDrainController::start_soft_drain().is_none());
    assert!(GracefulDrainController::start_soft_drain_for(10).is_none());
    assert!(GracefulDrainController::start_hard_drain().is_none());
    assert!(GracefulDrainController::mark_drained().is_none());
    assert!(GracefulDrainController::resume_serving().is_none());

    let (mut s_uninit, _c_uninit): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_uninit: Context = make_ctx(Method::Get, "/api", HttpVersion::Http1_1);
    assert_eq!(
        GracefulDrainRequestHook::try_handle_sync(&mut s_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let req_hook_uninit: GracefulDrainRequestHook =
        GracefulDrainRequestHook::new(&mut s_uninit, &mut ctx_uninit).await;
    assert_eq!(
        req_hook_uninit.handle(&mut s_uninit, &mut ctx_uninit).await,
        Status::Continue
    );
    assert_eq!(
        GracefulDrainResponseHook::try_handle_sync(&mut s_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let resp_hook_uninit: GracefulDrainResponseHook =
        GracefulDrainResponseHook::new(&mut s_uninit, &mut ctx_uninit).await;
    assert_eq!(
        resp_hook_uninit
            .handle(&mut s_uninit, &mut ctx_uninit)
            .await,
        Status::Continue
    );

    let _: &'static GracefulDrainEngine =
        GracefulDrainPlugin::init_preset(GracefulDrainPreset::KubernetesPodTerm).unwrap();
    assert_eq!(
        GracefulDrainPlugin::init(GracefulDrainConfig::default()).err(),
        Some(GracefulDrainError::AlreadyInitialized)
    );
    assert!(GracefulDrainPlugin::metrics().is_some());
    assert_eq!(GracefulDrainController::phase(), Some(DrainPhase::Serving));
    assert_eq!(GracefulDrainController::epoch(), Some(0));
    assert!(!GracefulDrainController::is_draining());

    let (mut s_ok, _c_ok): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_ok: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    assert_eq!(
        GracefulDrainRequestHook::try_handle_sync(&mut s_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert_eq!(GracefulDrainController::in_flight_count(), 1);
    let _: Option<u64> = GracefulDrainController::start_soft_drain();
    assert!(GracefulDrainController::is_draining());
    assert_eq!(
        GracefulDrainResponseHook::try_handle_sync(&mut s_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert_eq!(GracefulDrainController::in_flight_count(), 0);
    assert_eq!(
        ctx_ok
            .get_response()
            .get_headers()
            .get(CONNECTION)
            .and_then(|q: &VecDeque<String>| q.back().map(String::as_str)),
        Some(VALUE_CONNECTION_CLOSE)
    );

    let _: Option<u64> = GracefulDrainController::start_soft_drain_for(5_000);
    let req_hook_soft: GracefulDrainRequestHook =
        GracefulDrainRequestHook::new(&mut s_ok, &mut ctx_ok).await;
    assert_eq!(
        req_hook_soft.handle(&mut s_ok, &mut ctx_ok).await,
        Status::Continue
    );
    let resp_hook_soft: GracefulDrainResponseHook =
        GracefulDrainResponseHook::new(&mut s_ok, &mut ctx_ok).await;
    assert_eq!(
        resp_hook_soft.handle(&mut s_ok, &mut ctx_ok).await,
        Status::Continue
    );

    let _: Option<u64> = GracefulDrainController::start_hard_drain();
    let (mut s_rej, c_rej): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_rej: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    assert_eq!(
        GracefulDrainRequestHook::try_handle_sync(&mut s_rej, &mut ctx_rej),
        None
    );
    let req_hook_rej: GracefulDrainRequestHook =
        GracefulDrainRequestHook::new(&mut s_rej, &mut ctx_rej).await;
    assert_eq!(
        req_hook_rej.handle(&mut s_rej, &mut ctx_rej).await,
        Status::Reject
    );
    let wire_rej: String = read_all_response(s_rej, c_rej).await;
    assert!(wire_rej.starts_with("HTTP/1.1 503"));

    let (mut s_rej_direct, c_rej_direct): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_rej_direct: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    let req_hook_direct: GracefulDrainRequestHook =
        GracefulDrainRequestHook::new(&mut s_rej_direct, &mut ctx_rej_direct).await;
    assert_eq!(
        req_hook_direct
            .handle(&mut s_rej_direct, &mut ctx_rej_direct)
            .await,
        Status::Reject
    );
    let wire_direct: String = read_all_response(s_rej_direct, c_rej_direct).await;
    assert!(wire_direct.starts_with("HTTP/1.1 503"));

    let _: Option<u64> = GracefulDrainController::mark_drained();
    let (mut s_dr_sync, c_dr_sync): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_dr_sync: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    assert_eq!(
        GracefulDrainRequestHook::try_handle_sync(&mut s_dr_sync, &mut ctx_dr_sync),
        None
    );
    let req_hook_dr_sync: GracefulDrainRequestHook =
        GracefulDrainRequestHook::new(&mut s_dr_sync, &mut ctx_dr_sync).await;
    assert_eq!(
        req_hook_dr_sync
            .handle(&mut s_dr_sync, &mut ctx_dr_sync)
            .await,
        Status::Reject
    );
    let wire_dr_sync: String = read_all_response(s_dr_sync, c_dr_sync).await;
    assert!(wire_dr_sync.contains("x-drain-state:drained"));

    let (mut s_dr, c_dr): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_dr: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    let req_hook_dr: GracefulDrainRequestHook =
        GracefulDrainRequestHook::new(&mut s_dr, &mut ctx_dr).await;
    assert_eq!(
        req_hook_dr.handle(&mut s_dr, &mut ctx_dr).await,
        Status::Reject
    );
    let wire_dr: String = read_all_response(s_dr, c_dr).await;
    assert!(wire_dr.contains("x-drain-state:drained"));

    let _: Option<u64> = GracefulDrainController::resume_serving();
    assert_eq!(GracefulDrainController::phase(), Some(DrainPhase::Serving));
    assert!(!GracefulDrainController::is_draining());
    let mut rh_small: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> =
        rh_small.insert("x-unrel".to_owned(), VecDeque::from(["0".to_owned()]));
    let _: Option<VecDeque<String>> =
        rh_small.insert("x-same-len-13".to_owned(), VecDeque::from(["0".to_owned()]));
    set_resp_header_in_place(&mut rh_small, "x-drain-state", "serving");
    set_resp_header_in_place(&mut rh_small, "x-drain-state", "serving");
    set_resp_header_in_place(&mut rh_small, "x-drain-state", "draining");
    write_drain_response_headers(
        &mut rh_small,
        &[("x-drain-state", "draining"), ("x-extra", "1")],
    );
    rh_small
        .get_mut("x-drain-state")
        .unwrap()
        .push_back("dup".to_owned());
    write_drain_response_headers(&mut rh_small, &[("x-drain-state", "serving")]);
    let mut rh_big: ResponseHeaders = ResponseHeaders::default();
    for idx in 0..20usize {
        let _: Option<VecDeque<String>> =
            rh_big.insert(format!("x-pad-{idx}"), VecDeque::from(["v".to_owned()]));
    }
    set_resp_header_in_place(&mut rh_big, "x-drain-state", "serving");
    write_drain_response_headers(&mut rh_big, &[("x-drain-state", "serving"), ("x-new", "a")]);
    write_drain_response_headers(&mut rh_big, &[("x-drain-state", "draining")]);
    rh_big
        .get_mut("x-drain-state")
        .unwrap()
        .push_back("dup".to_owned());
    write_drain_response_headers(&mut rh_big, &[("x-drain-state", "final")]);
    let mut wrong_type_ctx: Context = Context::default();
    let _: Option<ArcAnySendSync> = wrong_type_ctx
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(123u32));
    assert!(finalize_summary_in_place(&mut wrong_type_ctx, true, true).is_none());
    let mut shared_ctx: Context = Context::default();
    let shared_sum: GracefulDrainSummary = GracefulDrainSummary {
        phase: DrainPhase::Serving,
        outcome: DrainOutcome::Serving,
        epoch: 1,
        in_flight_tracked: true,
        connection_close_applied: false,
    };
    let shared_arc: ArcAnySendSync = Arc::new(shared_sum);
    let _hold_ref: ArcAnySendSync = Arc::clone(&shared_arc);
    let _: Option<ArcAnySendSync> = shared_ctx
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), shared_arc);
    let (s_no_close, _): (GracefulDrainSummary, bool) =
        finalize_summary_in_place(&mut shared_ctx, true, false).unwrap();
    assert!(!s_no_close.connection_close_applied);
    let shared_arc2: ArcAnySendSync = Arc::new(shared_sum);
    let _hold_ref2: ArcAnySendSync = Arc::clone(&shared_arc2);
    let _: Option<ArcAnySendSync> = shared_ctx
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), shared_arc2);
    let (s_live_close, _): (GracefulDrainSummary, bool) =
        finalize_summary_in_place(&mut shared_ctx, false, true).unwrap();
    assert!(!s_live_close.connection_close_applied);
}
