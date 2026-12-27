use super::*;

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server_tcp, Default::default(), false);
    (stream, client)
}

fn make_request(path: &str, priority_header: Option<(&str, &str)>) -> Request {
    let mut req: Request = Request::default();
    req.set_path(path.to_owned());
    req.set_version(HttpVersion::Http1_1);
    if let Some((key, val)) = priority_header {
        let mut vals: VecDeque<String> = VecDeque::new();
        vals.push_back(val.to_owned());
        req.get_mut_headers().insert(key.to_owned(), vals);
    }
    req
}

#[test]
fn priority_parsing_display_and_config_builders() {
    assert_eq!(LoadPriority::Background.to_string(), "background");
    assert_eq!(LoadPriority::Low.to_string(), "low");
    assert_eq!(LoadPriority::Normal.to_string(), "normal");
    assert_eq!(LoadPriority::High.to_string(), "high");
    assert_eq!(LoadPriority::Critical.to_string(), "critical");
    assert_eq!(LoadShedReason::CoDel.to_string(), "codel");
    assert_eq!(LoadShedReason::Red.to_string(), "red");
    assert_eq!(LoadShedReason::Overload.to_string(), "overload");
    assert_eq!(
        LoadPriority::from_header_value("CRITICAL"),
        Some(LoadPriority::Critical)
    );
    assert_eq!(
        LoadPriority::from_header_value("4"),
        Some(LoadPriority::Critical)
    );
    assert_eq!(
        LoadPriority::from_header_value("high"),
        Some(LoadPriority::High)
    );
    assert_eq!(
        LoadPriority::from_header_value("3"),
        Some(LoadPriority::High)
    );
    assert_eq!(
        LoadPriority::from_header_value("Normal"),
        Some(LoadPriority::Normal)
    );
    assert_eq!(
        LoadPriority::from_header_value("2"),
        Some(LoadPriority::Normal)
    );
    assert_eq!(
        LoadPriority::from_header_value("low"),
        Some(LoadPriority::Low)
    );
    assert_eq!(
        LoadPriority::from_header_value("1"),
        Some(LoadPriority::Low)
    );
    assert_eq!(
        LoadPriority::from_header_value("background"),
        Some(LoadPriority::Background)
    );
    assert_eq!(
        LoadPriority::from_header_value("0"),
        Some(LoadPriority::Background)
    );
    assert_eq!(LoadPriority::from_header_value("invalid"), None);
    let cfg: LoadShedConfig = LoadShedConfig::new(0, 0)
        .with_inflight_thresholds(0, 0)
        .with_protect_critical(false)
        .with_priority_header("X-Custom-Prio")
        .with_honor_priority_header(false)
        .with_default_priority(LoadPriority::Low)
        .with_route_priority("api/payments/", LoadPriority::Critical)
        .with_route_priority("/", LoadPriority::Normal)
        .with_route_priority(" ", LoadPriority::Background)
        .with_exempt_path("/healthz")
        .with_exempt_path(" ")
        .with_emit_headers(true)
        .with_retry_after_secs(0)
        .with_reject_body("application/json", b"{\"error\":\"busy\"}".to_vec());
    assert_eq!(cfg.get_target_sojourn_ms(), 1);
    assert_eq!(cfg.get_interval_ms(), 1);
    assert_eq!(cfg.get_soft_inflight(), 1);
    assert_eq!(cfg.get_hard_inflight(), 1);
    assert!(!cfg.get_protect_critical());
    assert_eq!(cfg.get_priority_header(), "X-Custom-Prio");
    assert!(!cfg.get_honor_priority_header());
    assert_eq!(cfg.get_default_priority(), LoadPriority::Low);
    assert!(cfg.get_emit_headers());
    assert_eq!(cfg.get_retry_after_secs(), 1);
    assert_eq!(cfg.get_reject_content_type(), "application/json");
    assert_eq!(cfg.get_reject_body().as_slice(), b"{\"error\":\"busy\"}");
    let engine: LoadShedEngine = LoadShedEngine::new(cfg.clone());
    assert_eq!(engine.get_config(), &cfg);
}

#[test]
fn route_classification_header_fallback_and_exempt_paths() {
    let cfg: LoadShedConfig = LoadShedConfig::default()
        .with_route_priority("/api", LoadPriority::Normal)
        .with_route_priority("/api/payments", LoadPriority::Critical)
        .with_route_priority("/api/batch", LoadPriority::Background)
        .with_exempt_path("/healthz")
        .with_exempt_path("/livez")
        .with_exempt_path("/readyz")
        .with_exempt_path("/metrics")
        .with_exempt_path("/status");
    let engine: LoadShedEngine = LoadShedEngine::new(cfg);
    assert!(engine.is_exempt("/healthz"));
    assert!(engine.is_exempt("/status"));
    assert!(!engine.is_exempt("/api/payments"));
    let req_pay: Request = make_request(
        "/api/payments/charge",
        Some(("x-request-priority", "background")),
    );
    assert_eq!(engine.classify_priority(&req_pay), LoadPriority::Critical);
    let req_pay_exact: Request = make_request("/api/payments", None);
    assert_eq!(
        engine.classify_priority(&req_pay_exact),
        LoadPriority::Critical
    );
    let req_pay_sibling: Request = make_request("/api/payments-other", None);
    assert_eq!(
        engine.classify_priority(&req_pay_sibling),
        LoadPriority::Normal
    );
    let req_batch: Request = make_request("/api/batch/job", None);
    assert_eq!(
        engine.classify_priority(&req_batch),
        LoadPriority::Background
    );
    let req_hdr: Request = make_request("/other", Some(("x-request-priority", "high")));
    assert_eq!(engine.classify_priority(&req_hdr), LoadPriority::High);
    let req_hdr_invalid: Request = make_request("/other", Some(("x-request-priority", "unknown")));
    assert_eq!(
        engine.classify_priority(&req_hdr_invalid),
        LoadPriority::Normal
    );
    let req_hdr_empty: Request = {
        let mut req: Request = make_request("/other", None);
        req.get_mut_headers()
            .insert("x-request-priority".to_owned(), VecDeque::new());
        req
    };
    assert_eq!(
        engine.classify_priority(&req_hdr_empty),
        LoadPriority::Normal
    );
    let req_hdr_missing: Request = make_request("/other", Some(("x-other", "1")));
    assert_eq!(
        engine.classify_priority(&req_hdr_missing),
        LoadPriority::Normal
    );
    let req_plain: Request = make_request("/other", None);
    assert_eq!(engine.classify_priority(&req_plain), LoadPriority::Normal);
    let cfg_no_hdr: LoadShedConfig = LoadShedConfig::default()
        .with_honor_priority_header(false)
        .with_exempt_path("/ping");
    let engine_no_hdr: LoadShedEngine = LoadShedEngine::new(cfg_no_hdr);
    assert!(engine_no_hdr.is_exempt("/ping"));
    assert!(!engine_no_hdr.is_exempt("/pong"));
    assert_eq!(
        engine_no_hdr.classify_priority(&req_hdr),
        LoadPriority::Normal
    );
    let root_engine: LoadShedEngine = LoadShedEngine::new(
        LoadShedConfig::default()
            .with_route_priority("/", LoadPriority::High)
            .with_honor_priority_header(false),
    );
    assert_eq!(
        root_engine.classify_priority(&make_request("/anything", None)),
        LoadPriority::High
    );
    assert_eq!(
        root_engine.classify_priority(&make_request("relative", None)),
        LoadPriority::Normal
    );
}

#[test]
fn codel_state_machine_priority_escalation_and_recovery() {
    let cfg: LoadShedConfig = LoadShedConfig::new(20, 100)
        .with_inflight_thresholds(100, 200)
        .with_protect_critical(true);
    let engine: LoadShedEngine = LoadShedEngine::new(cfg);
    engine.record_sojourn(Duration::from_millis(5));
    let snap0: LoadShedMetricsSnapshot = engine.metrics();
    assert!(!snap0.get_codel_dropping());
    assert!(snap0.get_ewma_sojourn_us() > 0);
    engine.record_sojourn_at_us(25_000, 10_000);
    assert!(!engine.metrics().get_codel_dropping());
    engine.record_sojourn_at_us(25_000, 50_000);
    assert!(!engine.metrics().get_codel_dropping());
    engine.record_sojourn_at_us(25_000, 120_000);
    let snap1: LoadShedMetricsSnapshot = engine.metrics();
    assert!(snap1.get_codel_dropping());
    assert_eq!(snap1.get_codel_drop_count(), 1);
    let bg_req: Request = make_request("/job", Some(("x-request-priority", "background")));
    let low_req: Request = make_request("/job", Some(("x-request-priority", "low")));
    let norm_req: Request = make_request("/job", Some(("x-request-priority", "normal")));
    let high_req: Request = make_request("/job", Some(("x-request-priority", "high")));
    let crit_req: Request = make_request("/job", Some(("x-request-priority", "critical")));
    assert_eq!(
        engine.try_admit(&bg_req).unwrap_err(),
        LoadShedDecision::Shed {
            priority: LoadPriority::Background,
            reason: LoadShedReason::CoDel,
        }
    );
    let t_low: LoadShedTicket = engine.try_admit(&low_req).unwrap();
    assert_eq!(t_low.priority(), LoadPriority::Low);
    engine.record_sojourn_at_us(30_000, 150_000);
    assert_eq!(engine.metrics().get_codel_drop_count(), 1);
    engine.record_sojourn_at_us(30_000, 220_000);
    assert!(engine.metrics().get_codel_drop_count() >= 2);
    assert!(matches!(
        engine.try_admit(&low_req),
        Err(LoadShedDecision::Shed {
            priority: LoadPriority::Low,
            reason: LoadShedReason::CoDel,
        })
    ));
    let t_norm: LoadShedTicket = engine.try_admit(&norm_req).unwrap();
    let mut ts: u64 = 350_000;
    for _ in 0..10 {
        engine.record_sojourn_at_us(35_000, ts);
        ts += 100_000;
    }
    assert!(engine.metrics().get_codel_drop_count() >= 8);
    assert!(matches!(
        engine.try_admit(&norm_req),
        Err(LoadShedDecision::Shed {
            priority: LoadPriority::Normal,
            reason: LoadShedReason::CoDel,
        })
    ));
    assert!(matches!(
        engine.try_admit(&high_req),
        Err(LoadShedDecision::Shed {
            priority: LoadPriority::High,
            reason: LoadShedReason::CoDel,
        })
    ));
    let t_crit: LoadShedTicket = engine.try_admit(&crit_req).unwrap();
    assert_eq!(t_crit.priority(), LoadPriority::Critical);
    assert!(engine.metrics().get_protected_critical() >= 1);
    t_low.release();
    t_low.release();
    drop(t_norm);
    drop(t_crit);
    engine.record_sojourn_at_us(5_000, ts + 10_000);
    assert!(!engine.metrics().get_codel_dropping());
    engine.record_sojourn_at_us(5_000, ts + 20_000);
    assert!(!engine.metrics().get_codel_dropping());
    engine.record_sojourn_at_us(30_000, ts + 30_000);
    engine.record_sojourn_at_us(30_000, ts + 140_000);
    assert!(engine.metrics().get_codel_dropping());
    assert!(engine.metrics().get_codel_drop_count() >= 2);
    engine.record_sojourn_at_us(5_000, ts + 200_000);
    assert!(!engine.metrics().get_codel_dropping());
    engine.record_sojourn_at_us(30_000, ts + 2_000_000);
    engine.record_sojourn_at_us(30_000, ts + 2_200_000);
    assert!(engine.metrics().get_codel_dropping());
    assert_eq!(engine.metrics().get_codel_drop_count(), 1);
    let cfg_unprot: LoadShedConfig = LoadShedConfig::new(10, 50)
        .with_inflight_thresholds(100, 200)
        .with_protect_critical(false);
    let engine_unprot: LoadShedEngine = LoadShedEngine::new(cfg_unprot);
    engine_unprot.record_sojourn_at_us(20_000, 10_000);
    engine_unprot.record_sojourn_at_us(20_000, 70_000);
    assert!(engine_unprot.metrics().get_codel_dropping());
    assert_eq!(engine_unprot.metrics().get_codel_drop_count(), 1);
    let t_unprot_crit: LoadShedTicket = engine_unprot.try_admit(&crit_req).unwrap();
    drop(t_unprot_crit);
    let mut uts: u64 = 100_000;
    for _ in 0..20 {
        engine_unprot.record_sojourn_at_us(20_000, uts);
        uts += 60_000;
    }
    assert!(engine_unprot.metrics().get_codel_drop_count() >= 16);
    assert!(matches!(
        engine_unprot.try_admit(&crit_req),
        Err(LoadShedDecision::Shed {
            priority: LoadPriority::Critical,
            reason: LoadShedReason::CoDel,
        })
    ));
}

#[test]
fn deterministic_red_curve_and_hard_overload_shedding() {
    let cfg: LoadShedConfig = LoadShedConfig::new(1_000, 1_000)
        .with_inflight_thresholds(2, 6)
        .with_protect_critical(true);
    let engine: LoadShedEngine = LoadShedEngine::new(cfg);
    let norm_req: Request = make_request("/api", None);
    let bg_req: Request = make_request("/api", Some(("x-request-priority", "background")));
    let low_req: Request = make_request("/api", Some(("x-request-priority", "low")));
    let high_req: Request = make_request("/api", Some(("x-request-priority", "high")));
    let crit_req: Request = make_request("/api", Some(("x-request-priority", "critical")));
    let t1: LoadShedTicket = engine.try_admit_with_roll(&norm_req, 9_999).unwrap();
    let t2: LoadShedTicket = engine.try_admit_with_roll(&norm_req, 9_999).unwrap();
    assert_eq!(engine.metrics().get_in_flight(), 2);
    let t3: LoadShedTicket = engine.try_admit_with_roll(&norm_req, 9_999).unwrap();
    assert_eq!(engine.metrics().get_in_flight(), 3);
    assert_eq!(
        engine.try_admit_with_roll(&bg_req, 0).unwrap_err(),
        LoadShedDecision::Shed {
            priority: LoadPriority::Background,
            reason: LoadShedReason::Red,
        }
    );
    assert_eq!(
        engine.try_admit_with_roll(&low_req, 0).unwrap_err(),
        LoadShedDecision::Shed {
            priority: LoadPriority::Low,
            reason: LoadShedReason::Red,
        }
    );
    assert_eq!(
        engine.try_admit_with_roll(&norm_req, 0).unwrap_err(),
        LoadShedDecision::Shed {
            priority: LoadPriority::Normal,
            reason: LoadShedReason::Red,
        }
    );
    assert_eq!(
        engine.try_admit_with_roll(&high_req, 0).unwrap_err(),
        LoadShedDecision::Shed {
            priority: LoadPriority::High,
            reason: LoadShedReason::Red,
        }
    );
    let t4: LoadShedTicket = engine.try_admit_with_roll(&crit_req, 0).unwrap();
    let t5: LoadShedTicket = engine.try_admit_with_roll(&norm_req, 9_999).unwrap();
    let t6: LoadShedTicket = engine.try_admit_with_roll(&norm_req, 9_999).unwrap();
    assert_eq!(engine.metrics().get_in_flight(), 6);
    assert_eq!(
        engine.try_admit(&norm_req).unwrap_err(),
        LoadShedDecision::Shed {
            priority: LoadPriority::Normal,
            reason: LoadShedReason::Overload,
        }
    );
    let t7: LoadShedTicket = engine.try_admit(&crit_req).unwrap();
    let snap: LoadShedMetricsSnapshot = engine.metrics();
    assert!(snap.get_shed_red() >= 4);
    assert_eq!(snap.get_shed_overload(), 1);
    assert!(snap.get_protected_critical() >= 2);
    assert_eq!(snap.get_in_flight(), 7);
    drop((t1, t2, t3, t4, t5, t6, t7));
    assert_eq!(engine.metrics().get_in_flight(), 0);
    let cfg_unprot: LoadShedConfig = LoadShedConfig::new(1_000, 1_000)
        .with_inflight_thresholds(1, 3)
        .with_protect_critical(false);
    let engine_unprot: LoadShedEngine = LoadShedEngine::new(cfg_unprot);
    let u1: LoadShedTicket = engine_unprot.try_admit_with_roll(&crit_req, 9_999).unwrap();
    let u2: LoadShedTicket = engine_unprot.try_admit_with_roll(&crit_req, 9_999).unwrap();
    assert_eq!(
        engine_unprot.try_admit_with_roll(&crit_req, 0).unwrap_err(),
        LoadShedDecision::Shed {
            priority: LoadPriority::Critical,
            reason: LoadShedReason::Red,
        }
    );
    let u3: LoadShedTicket = engine_unprot.try_admit_with_roll(&crit_req, 9_999).unwrap();
    assert_eq!(
        engine_unprot.try_admit(&crit_req).unwrap_err(),
        LoadShedDecision::Shed {
            priority: LoadPriority::Critical,
            reason: LoadShedReason::Overload,
        }
    );
    drop((u1, u2, u3));
    assert_eq!(
        compute_red_drop_bp_fast(2, 1, FastDiv64::new(2), LoadPriority::Critical, true),
        0
    );
}

#[tokio::test]
async fn hooks_wire_rejection_h1_h2_head_and_e2e_server() {
    let (mut stream_uninit, _client_uninit): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_uninit: Context = Context::default();
    assert_eq!(
        LoadShedRequestHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let req_hook_u: LoadShedRequestHook =
        LoadShedRequestHook::new(&mut stream_uninit, &mut ctx_uninit).await;
    assert_eq!(
        req_hook_u.handle(&mut stream_uninit, &mut ctx_uninit).await,
        Status::Continue
    );
    assert_eq!(
        LoadShedResponseHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let resp_hook_u: LoadShedResponseHook =
        LoadShedResponseHook::new(&mut stream_uninit, &mut ctx_uninit).await;
    assert_eq!(
        resp_hook_u
            .handle(&mut stream_uninit, &mut ctx_uninit)
            .await,
        Status::Continue
    );
    assert!(LoadShedPlugin::get().is_none());
    let plugin: &'static LoadShedPlugin = LoadShedPlugin::init(
        LoadShedConfig::new(50, 100)
            .with_inflight_thresholds(1, 1)
            .with_protect_critical(true)
            .with_route_priority("/critical", LoadPriority::Critical)
            .with_exempt_path("/healthz")
            .with_emit_headers(true)
            .with_retry_after_secs(2),
    );
    assert!(LoadShedPlugin::get().is_some());
    let (mut stream_ex, _client_ex): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_ex: Context = Context::default();
    ctx_ex.get_mut_request().set_path("/healthz".to_owned());
    assert_eq!(
        LoadShedRequestHook::try_handle_sync(&mut stream_ex, &mut ctx_ex),
        Some(Status::Continue)
    );
    assert_eq!(
        LoadShedResponseHook::try_handle_sync(&mut stream_ex, &mut ctx_ex),
        Some(Status::Continue)
    );
    let (mut stream_ok, _client_ok): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_ok: Context = Context::default();
    ctx_ok.get_mut_request().set_path("/work".to_owned());
    let req_hook_ok: LoadShedRequestHook =
        LoadShedRequestHook::new(&mut stream_ok, &mut ctx_ok).await;
    assert_eq!(
        req_hook_ok.handle(&mut stream_ok, &mut ctx_ok).await,
        Status::Continue
    );
    let (mut stream_shed_sync, mut client_shed_sync): (Stream, TcpStream) =
        make_stream_pair().await;
    let mut ctx_shed_sync: Context = Context::default();
    ctx_shed_sync.get_mut_request().set_path("/work".to_owned());
    ctx_shed_sync
        .get_mut_request()
        .set_version(HttpVersion::Http1_1);
    assert_eq!(
        LoadShedRequestHook::try_handle_sync(&mut stream_shed_sync, &mut ctx_shed_sync),
        None
    );
    let req_hook_s: LoadShedRequestHook =
        LoadShedRequestHook::new(&mut stream_shed_sync, &mut ctx_shed_sync).await;
    assert_eq!(
        req_hook_s
            .handle(&mut stream_shed_sync, &mut ctx_shed_sync)
            .await,
        Status::Reject
    );
    let mut wire_buf: [u8; 512] = [0; 512];
    let n_read: usize = client_shed_sync.read(&mut wire_buf).await.unwrap();
    let wire_str: &str = from_utf8(&wire_buf[..n_read]).unwrap();
    assert!(wire_str.starts_with("HTTP/1.1 503 Service Unavailable"));
    assert!(wire_str.contains("retry-after:2"));
    assert!(wire_str.contains("Service Overloaded"));
    let (mut stream_shed_async, mut client_shed_async): (Stream, TcpStream) =
        make_stream_pair().await;
    let mut ctx_shed_async: Context = Context::default();
    ctx_shed_async
        .get_mut_request()
        .set_path("/work".to_owned());
    ctx_shed_async
        .get_mut_request()
        .set_version(HttpVersion::Http2);
    let req_hook_a: LoadShedRequestHook =
        LoadShedRequestHook::new(&mut stream_shed_async, &mut ctx_shed_async).await;
    assert_eq!(
        req_hook_a
            .handle(&mut stream_shed_async, &mut ctx_shed_async)
            .await,
        Status::Reject
    );
    let n_h2: usize = client_shed_async.read(&mut wire_buf).await.unwrap();
    let wire_h2: &str = from_utf8(&wire_buf[..n_h2]).unwrap();
    assert!(wire_h2.contains("503"));
    assert_eq!(
        ctx_shed_async.get_response().get_status_code(),
        HttpStatus::ServiceUnavailable.code()
    );
    assert_eq!(
        ctx_shed_async
            .get_response()
            .try_get_header_front(RETRY_AFTER),
        Some("2".to_owned())
    );
    assert_eq!(
        ctx_shed_async
            .get_response()
            .try_get_header_front(CONTENT_TYPE),
        Some(DEFAULT_LOAD_SHED_REJECT_CONTENT_TYPE.to_owned())
    );
    let (mut stream_head, mut client_head): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_head: Context = Context::default();
    ctx_head.get_mut_request().set_path("/work".to_owned());
    ctx_head.get_mut_request().set_method(Method::Head);
    ctx_head.get_mut_request().set_version(HttpVersion::Http1_1);
    let req_hook_h: LoadShedRequestHook =
        LoadShedRequestHook::new(&mut stream_head, &mut ctx_head).await;
    assert_eq!(
        req_hook_h.handle(&mut stream_head, &mut ctx_head).await,
        Status::Reject
    );
    let n_head: usize = client_head.read(&mut wire_buf).await.unwrap();
    let wire_head: &str = from_utf8(&wire_buf[..n_head]).unwrap();
    assert!(wire_head.starts_with("HTTP/1.1 503 Service Unavailable"));
    assert!(!wire_head.contains("Service Overloaded"));
    let (mut stream_hdr, mut client_hdr): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_hdr: Context = Context::default();
    ctx_hdr
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Get)
        .set_path("/work".to_owned());
    ctx_hdr.get_mut_response().set_header("x-preexisting", "1");
    assert_eq!(
        LoadShedRequestHook::try_handle_sync(&mut stream_hdr, &mut ctx_hdr),
        None
    );
    let req_hook_hdr: LoadShedRequestHook =
        LoadShedRequestHook::new(&mut stream_hdr, &mut ctx_hdr).await;
    assert_eq!(
        req_hook_hdr.handle(&mut stream_hdr, &mut ctx_hdr).await,
        Status::Reject
    );
    let n_hdr: usize = client_hdr.read(&mut wire_buf).await.unwrap();
    let wire_hdr: &str = from_utf8(&wire_buf[..n_hdr]).unwrap();
    assert!(wire_hdr.starts_with("HTTP/1.1 503 Service Unavailable"));
    assert!(wire_hdr.contains("x-preexisting"));
    let no_emit_engine: LoadShedEngine =
        LoadShedEngine::new(LoadShedConfig::default().with_emit_headers(false));
    let mut ctx_no_emit: Context = Context::default();
    ctx_no_emit.get_mut_request().set_path("/work".to_owned());
    assert!(no_emit_engine.try_admit_context_sync(&mut ctx_no_emit));
    no_emit_engine.complete_context_sync(&mut ctx_no_emit);
    assert!(ctx_no_emit.get_response().get_headers().is_empty());
    let resp_hook_ok: LoadShedResponseHook =
        LoadShedResponseHook::new(&mut stream_ok, &mut ctx_ok).await;
    assert_eq!(
        resp_hook_ok.handle(&mut stream_ok, &mut ctx_ok).await,
        Status::Continue
    );
    assert_eq!(
        ctx_ok
            .get_response()
            .try_get_header_front(HEADER_X_LOAD_PRIORITY),
        Some("normal".to_owned())
    );
    assert_eq!(
        ctx_ok
            .get_response()
            .try_get_header_front(HEADER_X_LOAD_SHED_STATE),
        Some("normal".to_owned())
    );
    plugin.get_engine().record_sojourn_at_us(80_000, 10_000);
    plugin.get_engine().record_sojourn_at_us(80_000, 150_000);
    let (mut stream_drop, _client_drop): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_drop: Context = Context::default();
    ctx_drop.get_mut_request().set_path("/critical".to_owned());
    assert_eq!(
        LoadShedRequestHook::try_handle_sync(&mut stream_drop, &mut ctx_drop),
        Some(Status::Continue)
    );
    assert_eq!(
        LoadShedResponseHook::try_handle_sync(&mut stream_drop, &mut ctx_drop),
        Some(Status::Continue)
    );
    assert_eq!(
        ctx_drop
            .get_response()
            .try_get_header_front(HEADER_X_LOAD_PRIORITY),
        Some("critical".to_owned())
    );
    assert_eq!(
        ctx_drop
            .get_response()
            .try_get_header_front(HEADER_X_LOAD_SHED_STATE),
        Some("dropping".to_owned())
    );
    plugin.get_engine().record_sojourn_at_us(1_000, 200_000);
    struct OkRoute;
    impl ServerHook for OkRoute {
        async fn new(_: &mut Stream, _: &mut Context) -> Self {
            Self
        }
        async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
            ctx.get_mut_response()
                .set_status_code(HttpStatus::Ok.code())
                .set_body(b"ok");
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            Status::Continue
        }
    }
    let probe: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind_addr: SocketAddr = probe.local_addr().unwrap();
    drop(probe);
    let mut server_cfg: ServerConfig = ServerConfig::default();
    server_cfg.set_address(bind_addr.to_string());
    let mut server: Server = Server::default();
    server
        .server_config(server_cfg)
        .request_middleware::<LoadShedRequestHook>()
        .route::<OkRoute>("/ok")
        .response_middleware::<LoadShedResponseHook>();
    let control: ServerControlHook = server.run().await.unwrap();
    let mut conn: TcpStream = TcpStream::connect(bind_addr).await.unwrap();
    conn.write_all(b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut reply: Vec<u8> = Vec::new();
    let _: usize = conn.read_to_end(&mut reply).await.unwrap();
    let reply_text: &str = from_utf8(&reply).unwrap();
    assert!(reply_text.starts_with("HTTP/1.1 200 OK"));
    assert!(reply_text.ends_with("ok"));
    control.shutdown().await;
    control.wait().await;
    assert_eq!(LoadPriority::from_header_value("vip"), None);
    assert_eq!(LoadPriority::from_header_value("9"), None);
    let eng_no_ex: LoadShedEngine = LoadShedEngine::new(
        LoadShedConfig::new(20, 100)
            .with_inflight_thresholds(1, 3)
            .with_emit_headers(true),
    );
    assert!(!eng_no_ex.is_exempt("/work"));
    let t_hold: LoadShedTicket = eng_no_ex.try_admit(&Request::default()).unwrap();
    let _: Result<LoadShedTicket, LoadShedDecision> = eng_no_ex.try_admit(&Request::default());
    drop(t_hold);
    let mut ctx_ka: Context = Context::default();
    ctx_ka.get_mut_request().set_path("/work".to_owned());
    assert!(eng_no_ex.try_admit_context_sync(&mut ctx_ka));
    eng_no_ex.complete_context_sync(&mut ctx_ka);
    eng_no_ex.complete_context_sync(&mut ctx_ka);
    assert!(eng_no_ex.try_admit_context_sync(&mut ctx_ka));
    assert!(eng_no_ex.try_admit_context_sync(&mut ctx_ka));
    let other_eng: LoadShedEngine = LoadShedEngine::new(LoadShedConfig::new(20, 100));
    assert!(other_eng.try_admit_context_sync(&mut ctx_ka));
    let shared_slot: ArcAnySendSync =
        Arc::clone(ctx_ka.get_attributes().get(ATTR_LOAD_SHED_TICKET).unwrap());
    assert!(other_eng.try_admit_context_sync(&mut ctx_ka));
    other_eng.complete_context_sync(&mut ctx_ka);
    let shared_slot2: ArcAnySendSync =
        Arc::clone(ctx_ka.get_attributes().get(ATTR_LOAD_SHED_TICKET).unwrap());
    other_eng.complete_context_sync(&mut ctx_ka);
    mark_load_shed_rejected(&mut ctx_ka, &other_eng.inner);
    drop(shared_slot);
    drop(shared_slot2);
    let shared_slot_rej: ArcAnySendSync =
        Arc::clone(ctx_ka.get_attributes().get(ATTR_LOAD_SHED_TICKET).unwrap());
    assert!(!take_load_shed_rejected(&mut ctx_ka));
    drop(shared_slot_rej);
    assert!(take_load_shed_rejected(&mut ctx_ka));
    assert!(!take_load_shed_rejected(&mut ctx_ka));
    other_eng.complete_context_sync(&mut ctx_ka);
    mark_load_shed_rejected(&mut ctx_ka, &other_eng.inner);
    assert!(take_load_shed_rejected(&mut ctx_ka));
    let mut ctx_drop_active: Context = Context::default();
    assert!(other_eng.try_admit_context_sync(&mut ctx_drop_active));
    drop(ctx_drop_active);
    let mut ctx_other_attr: Context = Context::default();
    ctx_other_attr.set_attribute("unrelated", 1u8);
    assert!(!take_load_shed_rejected(&mut ctx_other_attr));
    other_eng.complete_context_sync(&mut ctx_other_attr);
    let mut ctx_wrong: Context = Context::default();
    assert!(!take_load_shed_rejected(&mut ctx_wrong));
    other_eng.complete_context_sync(&mut ctx_wrong);
    ctx_wrong
        .get_mut_attributes()
        .insert(ATTR_LOAD_SHED_TICKET.to_owned(), Arc::new(1u8));
    other_eng.complete_context_sync(&mut ctx_wrong);
    assert!(!take_load_shed_rejected(&mut ctx_wrong));
    assert!(other_eng.try_admit_context_sync(&mut ctx_wrong));
    other_eng.complete_context_sync(&mut ctx_wrong);
    ctx_wrong
        .get_mut_attributes()
        .insert(ATTR_LOAD_SHED_TICKET.to_owned(), Arc::new(1u8));
    mark_load_shed_rejected(&mut ctx_wrong, &other_eng.inner);
    assert!(take_load_shed_rejected(&mut ctx_wrong));
    let (mut stream_h2_head, mut client_h2_head): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_h2_head: Context = Context::default();
    ctx_h2_head
        .get_mut_request()
        .set_method(Method::Head)
        .set_version(HttpVersion::Http2);
    other_eng
        .inner
        .send_reject(&mut stream_h2_head, &mut ctx_h2_head)
        .await;
    drop(stream_h2_head);
    let mut h2_head_buf: Vec<u8> = Vec::new();
    let _: usize = client_h2_head.read_to_end(&mut h2_head_buf).await.unwrap();
    assert!(!h2_head_buf.is_empty());
}

#[test]
fn load_shed_wave15_large_maps_and_mask_edges() {
    let root_rule: FlatRouteRule = FlatRouteRule {
        tail8: 0,
        offset: 0,
        len: 1,
        priority: LoadPriority::Low,
    };
    assert!(!flat_rule_matches(b"", &root_rule, b"/"));
    assert!(!flat_rule_matches(b"abc", &root_rule, b"/"));
    assert!(flat_rule_matches(b"/a", &root_rule, b"/"));
    let pay_bytes: &[u8] = b"/payments";
    let pay_rule: FlatRouteRule = FlatRouteRule {
        tail8: read_u64_unaligned_at(pay_bytes, 1),
        offset: 0,
        len: pay_bytes.len() as u16,
        priority: LoadPriority::Critical,
    };
    assert!(!flat_rule_matches(b"/a", &pay_rule, pay_bytes));
    assert!(!flat_rule_matches(b"/paymentx", &pay_rule, pay_bytes));
    assert!(!flat_rule_matches(b"/xayments", &pay_rule, pay_bytes));
    assert!(flat_rule_matches(b"/payments/1", &pay_rule, pay_bytes));
    let short_rule: FlatRouteRule = FlatRouteRule {
        tail8: 0,
        offset: 0,
        len: 4,
        priority: LoadPriority::High,
    };
    assert!(flat_rule_matches(b"/api/v1", &short_rule, b"/api"));
    assert!(!flat_rule_matches(b"/apx/v1", &short_rule, b"/api"));

    let fd_pow2: FastDiv64 = FastDiv64::new(64);
    assert_eq!(fd_pow2.div(640), 10);
    let fd_norm: FastDiv64 = FastDiv64::new(100);
    assert_eq!(fd_norm.div(5_000), 50);
    let huge_n: u64 = FAST_DIV_MAX + 500;
    assert_eq!(fd_norm.div(huge_n), huge_n / 100);
    let fd_huge: FastDiv64 = FastDiv64::new(FAST_DIV_MAX + 1);
    assert_eq!(fd_huge.div((FAST_DIV_MAX + 1) * 3 + 7), 3);
    assert_eq!(
        compute_red_drop_bp_fast(60, 10, fd_norm, LoadPriority::Critical, true),
        0
    );
    assert_eq!(
        compute_red_drop_bp_fast(60, 10, fd_norm, LoadPriority::Critical, false),
        1_250
    );

    let (mask, min_len, no_root): ([u64; 4], usize, bool) = build_path_mix_mask(&["/payments"]);
    assert!(!no_root);
    assert!(!path_mix_may_match("/", &mask, min_len, no_root));
    assert!(path_mix_may_match("/payments/1", &mask, min_len, no_root));
    let (mask2, min_len2, has_root2): ([u64; 4], usize, bool) =
        build_path_mix_mask(&["/", "/a", "/api"]);
    assert!(has_root2);
    assert_eq!(min_len2, 2);
    assert!(path_mix_may_match("/a/1", &mask2, min_len2, false));
    assert!(!path_mix_may_match("/z/1", &mask2, min_len2, false));

    let mut big_req: Request = Request::default();
    for i in 0..24usize {
        let _: Option<VecDeque<String>> = big_req
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from([format!("v-{i}")]));
    }
    assert_eq!(
        find_req_header_front(big_req.get_headers(), "x-h-3"),
        Some("v-3")
    );
    assert_eq!(
        find_req_header_front(big_req.get_headers(), "x-missing"),
        None
    );

    let eng: LoadShedEngine = LoadShedEngine::new(
        LoadShedConfig::new(20, 100)
            .with_inflight_thresholds(1, 5)
            .with_emit_headers(true),
    );
    let mut ctx_hold1: Context = Context::default();
    ctx_hold1.get_mut_request().set_path("/work".to_owned());
    assert!(eng.try_admit_context_sync(&mut ctx_hold1));
    eng.record_sojourn_at_us(80_000, 10_000);
    eng.record_sojourn_at_us(80_000, 150_000);
    let mut req_high_drop: Request = Request::default();
    req_high_drop.set_path("/work".to_owned());
    let _: Option<VecDeque<String>> = req_high_drop.get_mut_headers().insert(
        DEFAULT_PRIORITY_HEADER.to_owned(),
        VecDeque::from(["high".to_owned()]),
    );
    let _: Result<LoadShedTicket, LoadShedDecision> = eng.try_admit(&req_high_drop);
    let mut ctx_hold2: Context = Context::default();
    ctx_hold2.get_mut_request().set_path("/work".to_owned());
    let _: bool = eng.try_admit_context_sync(&mut ctx_hold2);
    ctx_hold1
        .get_mut_response()
        .set_header(HEADER_X_LOAD_PRIORITY, "normal")
        .set_header(HEADER_X_LOAD_SHED_STATE, "other");
    eng.complete_context_sync(&mut ctx_hold1);
    let _: Option<VecDeque<String>> = ctx_hold2
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_X_LOAD_PRIORITY.to_owned(), VecDeque::new());
    eng.complete_context_sync(&mut ctx_hold2);

    let mut resp_large: Response = Response::default();
    for i in 0..24usize {
        resp_large.set_header(format!("x-ls-{i}"), "1");
    }
    upsert_response_header_fast(&mut resp_large, HEADER_X_LOAD_PRIORITY, "high");
    assert_eq!(
        resp_large.try_get_header_front(HEADER_X_LOAD_PRIORITY),
        Some("high".to_owned())
    );

    let mut big_ctx: Context = Context::default();
    for i in 0..24usize {
        big_ctx.set_attribute(format!("k{i}"), i);
    }
    assert!(!take_load_shed_rejected(&mut big_ctx));
    mark_load_shed_rejected(&mut big_ctx, &eng.inner);
    assert!(take_load_shed_rejected(&mut big_ctx));

    let eng_ex_same: LoadShedEngine = LoadShedEngine::new(
        LoadShedConfig::default()
            .with_exempt_path("/alpha")
            .with_exempt_path("/al_longer")
            .with_exempt_path("/alzzz"),
    );
    assert!(!eng_ex_same.is_exempt("/albbb"));
    assert!(eng_ex_same.is_exempt("/alzzz"));

    let mut resp_up_s: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_up_s
        .get_mut_headers()
        .insert(HEADER_X_LOAD_PRIORITY.to_owned(), VecDeque::new());
    upsert_response_header_fast(&mut resp_up_s, HEADER_X_LOAD_PRIORITY, "high");
    upsert_response_header_fast(&mut resp_up_s, HEADER_X_LOAD_PRIORITY, "high");
    upsert_response_header_fast(&mut resp_up_s, HEADER_X_LOAD_PRIORITY, "low");
    upsert_response_header_fast(&mut resp_up_s, HEADER_X_LOAD_SHED_STATE, "normal");

    let mut resp_ls_s: Response = Response::default();
    resp_ls_s.set_header("x-unrelated", "1");
    upsert_load_shed_headers_fast(&mut resp_ls_s, "high", "normal");
    upsert_load_shed_headers_fast(&mut resp_ls_s, "high", "dropping");
    let mut resp_ls_p_only: Response = Response::default();
    resp_ls_p_only.set_header(HEADER_X_LOAD_PRIORITY, "low");
    upsert_load_shed_headers_fast(&mut resp_ls_p_only, "high", "normal");
    let mut resp_ls_st_only: Response = Response::default();
    resp_ls_st_only.set_header(HEADER_X_LOAD_SHED_STATE, "normal");
    upsert_load_shed_headers_fast(&mut resp_ls_st_only, "low", "dropping");
    let mut resp_ls_empty_vd: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_ls_empty_vd
        .get_mut_headers()
        .insert(HEADER_X_LOAD_PRIORITY.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = resp_ls_empty_vd
        .get_mut_headers()
        .insert(HEADER_X_LOAD_SHED_STATE.to_owned(), VecDeque::new());
    upsert_load_shed_headers_fast(&mut resp_ls_empty_vd, "high", "normal");
    let mut resp_ls_big: Response = Response::default();
    for i in 0..24usize {
        resp_ls_big.set_header(format!("x-big-{i}"), "1");
    }
    upsert_load_shed_headers_fast(&mut resp_ls_big, "normal", "normal");
    upsert_load_shed_headers_fast(&mut resp_ls_big, "high", "dropping");
    assert_eq!(
        resp_ls_big.try_get_header_front(HEADER_X_LOAD_PRIORITY),
        Some("high".to_owned())
    );
}
