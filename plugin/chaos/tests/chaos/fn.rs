use super::*;

struct RecordingObserver {
    events: Mutex<Vec<ChaosEvent>>,
}

impl RecordingObserver {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }

    fn snapshot(&self) -> Vec<ChaosEvent> {
        let Self { events } = self;
        events.lock().unwrap().clone()
    }
}

impl ChaosObserver for RecordingObserver {
    fn on_chaos_event(&self, event: &ChaosEvent) {
        let Self { events } = self;
        events.lock().unwrap().push(event.clone());
    }
}

fn make_ctx(method: Method, path: &str, headers: &[(&str, &str)], version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method)
        .set_path(path.to_owned())
        .set_version(version);
    for (name, value) in headers {
        let _: Option<VecDeque<String>> = req.get_mut_headers().insert(
            (*name).to_owned(),
            VecDeque::from(vec![(*value).to_owned()]),
        );
    }
    ctx
}

async fn make_connected_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        hyperlane::tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

#[test]
fn chaos_pure_helpers_and_simd_validators() {
    let mut seed: u64 = 12345;
    let first: u64 = splitmix64_next(&mut seed);
    let second: u64 = splitmix64_next(&mut seed);
    assert_ne!(first, second);
    assert_eq!(u64_to_bps_bucket(0), 0);
    assert_eq!(u64_to_bps_bucket(u64::MAX), MAX_FAULT_BPS - 1);
    assert_eq!(u64_to_bounded_delay(0, 10, 10), 10);
    assert_eq!(u64_to_bounded_delay(0, 15, 10), 15);
    assert_eq!(u64_to_bounded_delay(0, 5, 25), 5);
    assert_eq!(u64_to_bounded_delay(u64::MAX, 5, 25), 25);
    let d_mid: u64 = u64_to_bounded_delay(u64::MAX / 2, 5, 25);
    assert!((5..=25).contains(&d_mid));
    assert_eq!(hash_bytes_xxh3(b"abc"), hash_bytes_xxh3(b"abc"));
    assert_ne!(hash_bytes_xxh3(b"abc"), hash_bytes_xxh3(b"abd"));
    assert!(!is_valid_header_name_simd(""));
    assert!(is_valid_header_name_simd("x-chaos"));
    assert!(is_valid_header_name_simd(
        "X-Chaos-Long-Header-Name-0123456789_OK"
    ));
    assert!(is_valid_header_name_simd("x-special-tchar!#$%&'*+.^`|~"));
    assert!(!is_valid_header_name_simd("bad header"));
    assert!(!is_valid_header_name_simd(
        "X-Long-Bad-Header-Name\r\nInject"
    ));
    assert!(!is_valid_header_name_simd(
        "X-Long-Header-Name-0123456789:bad"
    ));
    assert!(is_valid_header_value_swar(b"short"));
    assert!(is_valid_header_value_swar(b"exact8ch"));
    assert!(is_valid_header_value_swar(b"good\tvalue12345678"));
    assert!(!is_valid_header_value_swar(b"bad\rvalue"));
    assert!(!is_valid_header_value_swar(b"1234567\x7f"));
    assert!(!is_valid_header_value_swar(b"12345678\x00tail"));
    assert!(!is_valid_header_value_swar(b"1234567890\x01"));
    assert!(is_valid_header_value_simd(""));
    assert!(is_valid_header_value_simd("short-val"));
    assert!(is_valid_header_value_simd(
        "long-printable-header-value-0123456789\twith-tab"
    ));
    assert!(!is_valid_header_value_simd(
        "long-bad-header-value-with-newline\n0123456789"
    ));
    assert!(!is_valid_header_value_simd(
        "bad\n0123456789abcdef0123456789ab"
    ));
    assert!(!is_valid_header_value_simd("bad\x7fvalue"));
    assert!(is_valid_path("/"));
    assert!(is_valid_path("/api/v1/orders"));
    assert!(!is_valid_path("api/no-leading-slash"));
    assert!(!is_valid_path("/bad path"));
    assert!(!is_valid_path("/bad\x7fpath"));
    assert_eq!(normalize_prefix("/"), "/");
    assert_eq!(normalize_prefix("///"), "/");
    assert_eq!(normalize_prefix("/api/v1/"), "/api/v1");
    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/api", "/api"));
    assert!(path_matches_prefix("/api/orders", "/api"));
    assert!(!path_matches_prefix("/ap", "/api"));
    assert!(!path_matches_prefix("/apiv2", "/api"));
    assert!(!path_matches_prefix("/other", "/api"));
    assert_eq!(method_to_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_to_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_to_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_to_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(method_to_bit(&Method::Connect), METHOD_BIT_CONNECT);
    assert_eq!(method_to_bit(&Method::Trace), METHOD_BIT_TRACE);
    assert_eq!(
        method_to_bit(&Method::Unknown("CUSTOM".to_owned())),
        METHOD_BIT_OTHER
    );
    let mut headers: RequestHeaders = RequestHeaders::default();
    let _: Option<_> = headers.insert(
        "X-Custom-Key".to_owned(),
        VecDeque::from(vec!["v1".to_owned()]),
    );
    assert_eq!(find_header_value_ci(&headers, "x-custom-key"), Some("v1"));
    assert_eq!(find_header_value_ci(&headers, "missing"), None);
    let _: Option<_> = headers.insert(
        "x-exact".to_owned(),
        VecDeque::from(vec!["exact-v".to_owned()]),
    );
    assert_eq!(find_header_value_ci(&headers, "x-exact"), Some("exact-v"));
    let _: Option<_> = headers.insert("x-empty".to_owned(), VecDeque::new());
    assert_eq!(find_header_value_ci(&headers, "x-empty"), None);
    assert_eq!(
        abort_status_line(ChaosAbortStatus::InternalServerError),
        WIRE_STATUS_500
    );
    assert_eq!(
        abort_status_line(ChaosAbortStatus::BadGateway),
        WIRE_STATUS_502
    );
    assert_eq!(
        abort_status_line(ChaosAbortStatus::ServiceUnavailable),
        WIRE_STATUS_503
    );
    assert_eq!(
        abort_status_line(ChaosAbortStatus::GatewayTimeout),
        WIRE_STATUS_504
    );
    assert_eq!(
        abort_status_line(ChaosAbortStatus::TooManyRequests),
        WIRE_STATUS_429
    );
    assert_eq!(
        abort_http_status(ChaosAbortStatus::InternalServerError),
        HttpStatus::InternalServerError
    );
    assert_eq!(
        abort_http_status(ChaosAbortStatus::BadGateway),
        HttpStatus::BadGateway
    );
    assert_eq!(
        abort_http_status(ChaosAbortStatus::ServiceUnavailable),
        HttpStatus::ServiceUnavailable
    );
    assert_eq!(
        abort_http_status(ChaosAbortStatus::GatewayTimeout),
        HttpStatus::GatewayTimeout
    );
    assert_eq!(
        abort_http_status(ChaosAbortStatus::TooManyRequests),
        HttpStatus::TooManyRequests
    );
    let wire_full: Box<[u8]> = build_frozen_abort_wire(
        ChaosAbortStatus::TooManyRequests,
        DEFAULT_ABORT_CONTENT_TYPE,
        b"throttled",
        "",
        &[("x-extra".to_owned(), "1".to_owned())],
        false,
    );
    let wire_str: &str = from_utf8(&wire_full).unwrap();
    assert!(wire_str.starts_with(WIRE_STATUS_429));
    assert!(wire_str.contains("x-extra: 1\r\n"));
    assert!(!wire_str.contains(DEFAULT_CHAOS_HEADER));
    assert!(wire_str.ends_with("\r\n\r\nthrottled"));
    let wire_head: Box<[u8]> = build_frozen_abort_wire(
        ChaosAbortStatus::ServiceUnavailable,
        DEFAULT_ABORT_CONTENT_TYPE,
        b"throttled",
        DEFAULT_CHAOS_HEADER,
        &[],
        true,
    );
    let head_str: &str = from_utf8(&wire_head).unwrap();
    assert!(head_str.contains("x-chaos-injected: abort\r\n"));
    assert!(head_str.ends_with("\r\n\r\n"));
    let mut body_t: Vec<u8> = b"hello world".to_vec();
    apply_body_corruption(&mut body_t, ChaosCorruptKind::Truncate(5));
    assert_eq!(body_t, b"hello");
    apply_body_corruption(&mut body_t, ChaosCorruptKind::Truncate(20));
    assert_eq!(body_t, b"hello");
    let mut body_x: Vec<u8> = b"AB".to_vec();
    apply_body_corruption(&mut body_x, ChaosCorruptKind::XorMask(0x55));
    assert_eq!(body_x, vec![b'A' ^ 0x55, b'B' ^ 0x55]);
    let mut body_z: Vec<u8> = vec![0x0f, 0xf0];
    apply_body_corruption(&mut body_z, ChaosCorruptKind::XorMask(0));
    assert_eq!(body_z, vec![0xf0, 0x0f]);
    let mut rng: Xoroshiro128PlusPlus = Xoroshiro128PlusPlus::from_seed(42);
    let r1: u64 = rng.next_u64();
    let r2: u64 = rng.next_u64();
    assert_ne!(r1, r2);
}

#[test]
fn chaos_config_validation_and_error_display() {
    let e_path: ChaosError = ChaosError::InvalidPath("bad".to_owned());
    let e_name: ChaosError = ChaosError::InvalidHeaderName("bad name".to_owned());
    let e_val: ChaosError = ChaosError::InvalidHeaderValue("bad\r\n".to_owned());
    let e_rate: ChaosError = ChaosError::InvalidFaultRate;
    let e_delay: ChaosError = ChaosError::InvalidDelayRange;
    let e_init: ChaosError = ChaosError::AlreadyInitialized;
    assert!(e_path.to_string().contains("bad"));
    assert!(e_name.to_string().contains("bad name"));
    assert!(e_val.to_string().contains("bad"));
    assert_eq!(e_rate.to_string(), ERR_INVALID_FAULT_RATE);
    assert_eq!(e_delay.to_string(), ERR_INVALID_DELAY_RANGE);
    assert_eq!(e_init.to_string(), ERR_ALREADY_INITIALIZED);
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_fault_bps(MAX_FAULT_BPS + 1);
    assert_eq!(
        ChaosEngine::compile(cfg).err(),
        Some(ChaosError::InvalidFaultRate)
    );
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_fault(ChaosFault::Delay {
        min_ms: 0,
        max_ms: 0,
    });
    assert_eq!(
        ChaosEngine::compile(cfg).err(),
        Some(ChaosError::InvalidDelayRange)
    );
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_fault(ChaosFault::Delay {
        min_ms: 20,
        max_ms: 10,
    });
    assert_eq!(
        ChaosEngine::compile(cfg).err(),
        Some(ChaosError::InvalidDelayRange)
    );
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_sampling_strategy(ChaosSamplingStrategy::DeterministicHeader(
        "bad header".to_owned(),
    ));
    assert!(matches!(
        ChaosEngine::compile(cfg).err(),
        Some(ChaosError::InvalidHeaderName(_))
    ));
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_activation_header(Some(("bad name".to_owned(), None)));
    assert!(matches!(
        ChaosEngine::compile(cfg).err(),
        Some(ChaosError::InvalidHeaderName(_))
    ));
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_activation_header(Some(("x-chaos".to_owned(), Some("bad\r\nval".to_owned()))));
    assert!(matches!(
        ChaosEngine::compile(cfg).err(),
        Some(ChaosError::InvalidHeaderValue(_))
    ));
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_include_prefixes(vec!["no-slash".to_owned()]);
    assert!(matches!(
        ChaosEngine::compile(cfg).err(),
        Some(ChaosError::InvalidPath(_))
    ));
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_exclude_paths(vec!["no-slash".to_owned()]);
    assert!(matches!(
        ChaosEngine::compile(cfg).err(),
        Some(ChaosError::InvalidPath(_))
    ));
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_exclude_prefixes(vec!["no-slash".to_owned()]);
    assert!(matches!(
        ChaosEngine::compile(cfg).err(),
        Some(ChaosError::InvalidPath(_))
    ));
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_abort_content_type(String::new());
    assert!(matches!(
        ChaosEngine::compile(cfg).err(),
        Some(ChaosError::InvalidHeaderValue(_))
    ));
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_abort_content_type("text/plain\r\n".to_owned());
    assert!(matches!(
        ChaosEngine::compile(cfg).err(),
        Some(ChaosError::InvalidHeaderValue(_))
    ));
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_diagnostic_header("bad diag".to_owned());
    assert!(matches!(
        ChaosEngine::compile(cfg).err(),
        Some(ChaosError::InvalidHeaderName(_))
    ));
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_inject_headers(vec![("bad inject".to_owned(), "ok".to_owned())]);
    assert!(matches!(
        ChaosEngine::compile(cfg).err(),
        Some(ChaosError::InvalidHeaderName(_))
    ));
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_inject_headers(vec![("x-ok".to_owned(), "bad\nval".to_owned())]);
    assert!(matches!(
        ChaosEngine::compile(cfg).err(),
        Some(ChaosError::InvalidHeaderValue(_))
    ));
}

#[test]
fn chaos_engine_killswitch_scoping_sampling_modes_and_metrics() {
    let observer: Arc<RecordingObserver> = Arc::new(RecordingObserver::new());
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_initially_enabled(false)
        .set_fault_bps(MAX_FAULT_BPS)
        .set_allowed_methods(METHOD_MASK_SAFE)
        .set_activation_header(Some(("X-Chaos-Opt".to_owned(), Some("yes".to_owned()))))
        .set_include_prefixes(vec!["/api/".to_owned()])
        .set_exclude_paths(vec!["/api/health".to_owned()])
        .set_exclude_prefixes(vec!["/api/internal".to_owned()])
        .set_fault(ChaosFault::Abort(ChaosAbortStatus::BadGateway))
        .set_inject_headers(vec![("X-Fault-Tag".to_owned(), "r18".to_owned())]);
    let engine: ChaosEngine = ChaosEngine::compile_with_observer(cfg, observer.clone()).unwrap();
    assert!(!engine.is_enabled());
    let mut ctx_ks: Context = make_ctx(
        Method::Get,
        "/api/orders",
        &[("x-chaos-opt", "yes")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_ks),
        ChaosDecision::BypassedKillSwitch
    );
    assert!(!engine.apply_response(&mut ctx_ks));
    engine.enable();
    assert!(engine.is_enabled());
    let mut ctx_method: Context = make_ctx(
        Method::Post,
        "/api/orders",
        &[("x-chaos-opt", "yes")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_method),
        ChaosDecision::SkippedMethod
    );
    let mut ctx_ex_exact: Context = make_ctx(
        Method::Get,
        "/api/health",
        &[("x-chaos-opt", "yes")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_ex_exact),
        ChaosDecision::SkippedRoute
    );
    let mut ctx_ex_pref: Context = make_ctx(
        Method::Get,
        "/api/internal/metrics",
        &[("x-chaos-opt", "yes")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_ex_pref),
        ChaosDecision::SkippedRoute
    );
    let mut ctx_not_inc: Context = make_ctx(
        Method::Get,
        "/public",
        &[("x-chaos-opt", "yes")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_not_inc),
        ChaosDecision::SkippedRoute
    );
    let mut ctx_no_act: Context = make_ctx(Method::Get, "/api/orders", &[], HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_request(&mut ctx_no_act),
        ChaosDecision::SkippedActivation
    );
    let mut ctx_bad_act: Context = make_ctx(
        Method::Get,
        "/api/orders",
        &[("x-chaos-opt", "no")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_bad_act),
        ChaosDecision::SkippedActivation
    );
    let mut ctx_hit: Context = make_ctx(
        Method::Get,
        "/api/orders",
        &[("x-chaos-opt", "yes")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_hit),
        ChaosDecision::InjectedAbort(ChaosAbortStatus::BadGateway)
    );
    let evs: Vec<ChaosEvent> = observer.snapshot();
    assert_eq!(evs.len(), 1);
    assert_eq!(
        evs[0].get_decision(),
        ChaosDecision::InjectedAbort(ChaosAbortStatus::BadGateway)
    );
    assert_eq!(evs[0].get_path(), "/api/orders");
    assert_eq!(*evs[0].get_method(), Method::Get);
    let snap: ChaosMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_evaluated(), 8);
    assert_eq!(snap.get_bypassed_killswitch(), 1);
    assert_eq!(snap.get_skipped(), 6);
    assert_eq!(snap.get_injected_abort(), 1);
    assert_eq!(snap.get_injected_delay(), 0);
    assert_eq!(snap.get_injected_corrupt(), 0);
    assert_eq!(snap.get_injected_headers(), 0);
    engine.reset_metrics();
    assert_eq!(engine.metrics(), ChaosMetricsSnapshot::default());
    engine.disable();
    assert!(!engine.is_enabled());
}

#[test]
fn chaos_engine_large_exclude_set_sampling_strategies_and_modes() {
    let mut large_excludes: Vec<String> = Vec::new();
    for idx in 0..10usize {
        large_excludes.push(format!("/skip-{idx}"));
    }
    let mut cfg: ChaosConfig = ChaosConfig::default();
    cfg.set_exclude_paths(large_excludes)
        .set_activation_header(Some(("x-any-present".to_owned(), None)))
        .set_sampling_strategy(ChaosSamplingStrategy::DeterministicHeader(
            "X-User-Id".to_owned(),
        ))
        .set_fault_bps(5_000)
        .set_mode(ChaosMode::Monitor);
    let engine: ChaosEngine = ChaosEngine::compile(cfg).unwrap();
    let mut ctx_ex: Context = make_ctx(
        Method::Get,
        "/skip-5",
        &[("x-any-present", "anything")],
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_ex),
        ChaosDecision::SkippedRoute
    );
    let mut hits: usize = 0;
    let mut misses: usize = 0;
    for idx in 0..64usize {
        let user: String = format!("user-{idx}");
        let mut ctx: Context = make_ctx(
            Method::Get,
            "/ok",
            &[("x-any-present", "1"), ("x-user-id", &user)],
            HttpVersion::Http1_1,
        );
        let d1: ChaosDecision = engine.evaluate_request(&mut ctx);
        let mut ctx2: Context = make_ctx(
            Method::Get,
            "/ok",
            &[("x-any-present", "1"), ("x-user-id", &user)],
            HttpVersion::Http1_1,
        );
        let d2: ChaosDecision = engine.evaluate_request(&mut ctx2);
        assert_eq!(d1, d2);
        if d1 == ChaosDecision::Monitored {
            hits += 1;
            let rec: ChaosDecisionRecord = ChaosPlugin::decision(&ctx).unwrap();
            assert_eq!(rec.get_decision(), ChaosDecision::Monitored);
            assert_eq!(rec.get_fault_bps(), 5_000);
        } else {
            misses += 1;
            assert!(ChaosPlugin::decision(&ctx).is_none());
        }
    }
    assert!(hits > 0 && misses > 0);
    let mut ctx_fallback: Context = make_ctx(
        Method::Get,
        "/fallback-path",
        &[("x-any-present", "1")],
        HttpVersion::Http1_1,
    );
    let fb1: ChaosDecision = engine.evaluate_request(&mut ctx_fallback);
    let mut ctx_fallback2: Context = make_ctx(
        Method::Get,
        "/fallback-path",
        &[("x-any-present", "1")],
        HttpVersion::Http1_1,
    );
    let fb2: ChaosDecision = engine.evaluate_request(&mut ctx_fallback2);
    assert_eq!(fb1, fb2);
    let mut cfg_dry: ChaosConfig = ChaosConfig::default();
    cfg_dry
        .set_mode(ChaosMode::DryRun)
        .set_fault_bps(MAX_FAULT_BPS)
        .set_sampling_strategy(ChaosSamplingStrategy::DeterministicPath);
    let dry_engine: ChaosEngine = ChaosEngine::compile(cfg_dry).unwrap();
    let mut ctx_dry: Context = make_ctx(Method::Get, "/dry", &[], HttpVersion::Http1_1);
    assert_eq!(
        dry_engine.evaluate_request(&mut ctx_dry),
        ChaosDecision::DryRunTriggered
    );
    let mut cfg_zero: ChaosConfig = ChaosConfig::default();
    cfg_zero.set_fault_bps(0);
    let zero_engine: ChaosEngine = ChaosEngine::compile(cfg_zero).unwrap();
    let mut ctx_zero: Context = make_ctx(Method::Get, "/z", &[], HttpVersion::Http1_1);
    assert_eq!(
        zero_engine.evaluate_request(&mut ctx_zero),
        ChaosDecision::SkippedProbability
    );
    let mut cfg_rand: ChaosConfig = ChaosConfig::default();
    cfg_rand.set_fault_bps(5_000);
    let rand_engine: ChaosEngine = ChaosEngine::compile(cfg_rand).unwrap();
    let mut r_hits: usize = 0;
    let mut r_misses: usize = 0;
    for _ in 0..128usize {
        let mut ctx_r: Context = make_ctx(Method::Get, "/r", &[], HttpVersion::Http1_1);
        match rand_engine.evaluate_request(&mut ctx_r) {
            ChaosDecision::InjectedAbort(_) => r_hits += 1,
            ChaosDecision::SkippedProbability => r_misses += 1,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(r_hits > 0 && r_misses > 0);
}

#[test]
fn chaos_engine_faults_wire_responses_and_response_mutations() {
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let mut cfg_abort: ChaosConfig = ChaosConfig::default();
        cfg_abort
            .set_fault_bps(MAX_FAULT_BPS)
            .set_fault(ChaosFault::Abort(ChaosAbortStatus::GatewayTimeout))
            .set_abort_body("upstream timeout".to_owned())
            .set_inject_headers(vec![("x-env".to_owned(), "chaos".to_owned())]);
        let abort_engine: ChaosEngine = ChaosEngine::compile(cfg_abort).unwrap();
        let (mut stream_h1, mut client_h1): (Stream, TcpStream) =
            make_connected_stream_pair().await;
        let mut ctx_h1: Context = make_ctx(Method::Get, "/a", &[], HttpVersion::Http1_1);
        abort_engine
            .write_abort_response(&mut stream_h1, &mut ctx_h1)
            .await;
        drop(stream_h1);
        let mut buf_h1: Vec<u8> = Vec::new();
        let _: usize = client_h1.read_to_end(&mut buf_h1).await.unwrap();
        let text_h1: String = String::from_utf8(buf_h1).unwrap();
        assert!(text_h1.starts_with(WIRE_STATUS_504));
        assert!(text_h1.contains("x-chaos-injected: abort\r\n"));
        assert!(text_h1.contains("x-env: chaos\r\n"));
        assert!(text_h1.ends_with("\r\n\r\nupstream timeout"));
        let (mut stream_head, mut client_head): (Stream, TcpStream) =
            make_connected_stream_pair().await;
        let mut ctx_head: Context = make_ctx(Method::Head, "/a", &[], HttpVersion::Http1_1);
        abort_engine
            .write_abort_response(&mut stream_head, &mut ctx_head)
            .await;
        drop(stream_head);
        let mut buf_head: Vec<u8> = Vec::new();
        let _: usize = client_head.read_to_end(&mut buf_head).await.unwrap();
        let text_head: String = String::from_utf8(buf_head).unwrap();
        assert!(text_head.starts_with(WIRE_STATUS_504));
        assert!(text_head.ends_with("\r\n\r\n"));
        let (mut stream_h2, mut client_h2): (Stream, TcpStream) =
            make_connected_stream_pair().await;
        let mut ctx_h2: Context = make_ctx(Method::Get, "/a", &[], HttpVersion::Http2);
        abort_engine
            .write_abort_response(&mut stream_h2, &mut ctx_h2)
            .await;
        drop(stream_h2);
        let mut buf_h2: Vec<u8> = Vec::new();
        let _: usize = client_h2.read_to_end(&mut buf_h2).await.unwrap();
        assert!(!buf_h2.is_empty());
        assert_eq!(
            ctx_h2.get_response().get_status_code(),
            HttpStatus::GatewayTimeout.code()
        );
        let mut cfg_delay_nohdr: ChaosConfig = ChaosConfig::default();
        cfg_delay_nohdr
            .set_fault_bps(MAX_FAULT_BPS)
            .set_diagnostic_header(String::new())
            .set_fault(ChaosFault::Delay {
                min_ms: 2,
                max_ms: 4,
            });
        let delay_nohdr: ChaosEngine = ChaosEngine::compile(cfg_delay_nohdr).unwrap();
        let mut ctx_d0: Context = make_ctx(Method::Get, "/d0", &[], HttpVersion::Http1_1);
        match delay_nohdr.evaluate_request(&mut ctx_d0) {
            ChaosDecision::InjectedDelay(ms) => assert!((2..=4).contains(&ms)),
            other => panic!("unexpected {other:?}"),
        }
        assert!(!delay_nohdr.apply_response(&mut ctx_d0));
        let (mut stream_h2d, _client_h2d): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx_h2d: Context = make_ctx(Method::Get, "/d0", &[], HttpVersion::Http2);
        delay_nohdr
            .write_abort_response(&mut stream_h2d, &mut ctx_h2d)
            .await;
        assert_eq!(
            ctx_h2d.get_response().get_status_code(),
            HttpStatus::ServiceUnavailable.code()
        );
        let mut cfg_delay_custom_only: ChaosConfig = ChaosConfig::default();
        cfg_delay_custom_only
            .set_fault_bps(MAX_FAULT_BPS)
            .set_diagnostic_header(String::new())
            .set_fault(ChaosFault::Delay {
                min_ms: 1,
                max_ms: 1,
            })
            .set_inject_headers(vec![("x-only-custom".to_owned(), "v".to_owned())]);
        let delay_custom_only: ChaosEngine = ChaosEngine::compile(cfg_delay_custom_only).unwrap();
        let (mut stream_dc, _client_dc): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx_dc: Context = make_ctx(Method::Get, "/dc", &[], HttpVersion::Http1_1);
        assert_eq!(delay_custom_only.try_handle_request_sync(&mut ctx_dc), None);
        assert_eq!(
            delay_custom_only
                .handle_request_async(&mut stream_dc, &mut ctx_dc)
                .await,
            Status::Continue
        );
        assert!(delay_custom_only.apply_response(&mut ctx_dc));
        let mut ctx_dc2: Context = make_ctx(Method::Get, "/dc2", &[], HttpVersion::Http1_1);
        assert_eq!(
            delay_custom_only
                .handle_request_async(&mut stream_dc, &mut ctx_dc2)
                .await,
            Status::Continue
        );
        let mut cfg_delay: ChaosConfig = ChaosConfig::default();
        cfg_delay
            .set_fault_bps(MAX_FAULT_BPS)
            .set_fault(ChaosFault::Delay {
                min_ms: 1,
                max_ms: 1,
            })
            .set_inject_headers(vec![("x-delay-tag".to_owned(), "yes".to_owned())]);
        let delay_engine: ChaosEngine = ChaosEngine::compile(cfg_delay).unwrap();
        let mut ctx_d: Context = make_ctx(Method::Get, "/d", &[], HttpVersion::Http1_1);
        assert_eq!(
            delay_engine.evaluate_request(&mut ctx_d),
            ChaosDecision::InjectedDelay(1)
        );
        assert!(delay_engine.apply_response(&mut ctx_d));
        assert_eq!(
            ctx_d
                .get_response()
                .try_get_header(DEFAULT_CHAOS_HEADER)
                .and_then(|v: VecDeque<String>| v.front().cloned()),
            Some(CHAOS_LABEL_DELAY.to_owned())
        );
        assert_eq!(
            ctx_d
                .get_response()
                .try_get_header("x-delay-tag")
                .and_then(|v: VecDeque<String>| v.front().cloned()),
            Some("yes".to_owned())
        );
        let mut cfg_corrupt: ChaosConfig = ChaosConfig::default();
        cfg_corrupt
            .set_fault_bps(MAX_FAULT_BPS)
            .set_fault(ChaosFault::CorruptBody(ChaosCorruptKind::Truncate(4)));
        let corrupt_engine: ChaosEngine = ChaosEngine::compile(cfg_corrupt).unwrap();
        let mut ctx_c: Context = make_ctx(Method::Get, "/c", &[], HttpVersion::Http1_1);
        ctx_c.get_mut_response().set_body(b"0123456789");
        assert_eq!(
            corrupt_engine.evaluate_request(&mut ctx_c),
            ChaosDecision::InjectedCorrupt(ChaosCorruptKind::Truncate(4))
        );
        assert!(corrupt_engine.apply_response(&mut ctx_c));
        assert_eq!(ctx_c.get_response().get_body(), b"0123");
        assert_eq!(corrupt_engine.metrics().get_injected_corrupt(), 1);
        let mut cfg_hdr: ChaosConfig = ChaosConfig::default();
        cfg_hdr
            .set_fault_bps(MAX_FAULT_BPS)
            .set_fault(ChaosFault::InjectHeaders)
            .set_inject_headers(vec![("x-custom-chaos".to_owned(), "ok".to_owned())]);
        let hdr_engine: ChaosEngine = ChaosEngine::compile(cfg_hdr).unwrap();
        let mut ctx_h: Context = make_ctx(Method::Get, "/h", &[], HttpVersion::Http1_1);
        assert_eq!(
            hdr_engine.evaluate_request(&mut ctx_h),
            ChaosDecision::InjectedHeaders
        );
        assert!(hdr_engine.apply_response(&mut ctx_h));
        assert_eq!(hdr_engine.metrics().get_injected_headers(), 1);
        assert_eq!(
            ctx_h
                .get_response()
                .try_get_header(DEFAULT_CHAOS_HEADER)
                .and_then(|v: VecDeque<String>| v.front().cloned()),
            Some(CHAOS_LABEL_HEADERS.to_owned())
        );
    });
    let engine_arc: ChaosEngine = ChaosEngine::compile(ChaosConfig::default()).unwrap();
    let mut handles: Vec<thread::JoinHandle<()>> = Vec::new();
    for _ in 0..4usize {
        let e: ChaosEngine = engine_arc.clone();
        handles.push(thread::spawn(move || {
            let mut ctx: Context = make_ctx(Method::Get, "/mt", &[], HttpVersion::Http1_1);
            let _: ChaosDecision = e.evaluate_request(&mut ctx);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(engine_arc.metrics().get_evaluated(), 4);
}

#[test]
fn chaos_plugin_global_lifecycle_and_server_hooks() {
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        assert!(!ChaosPlugin::is_initialized());
        assert!(ChaosPlugin::engine().is_none());
        assert!(!ChaosPlugin::is_enabled());
        assert!(ChaosPlugin::metrics().is_none());
        ChaosPlugin::enable();
        ChaosPlugin::disable();
        let (mut stream0, _client0): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx0: Context = make_ctx(Method::Get, "/pre", &[], HttpVersion::Http1_1);
        assert_eq!(
            ChaosRequestHook::try_handle_sync(&mut stream0, &mut ctx0),
            Some(Status::Continue)
        );
        assert_eq!(
            ChaosResponseHook::try_handle_sync(&mut stream0, &mut ctx0),
            Some(Status::Continue)
        );
        let req_h0: ChaosRequestHook = ChaosRequestHook::new(&mut stream0, &mut ctx0).await;
        assert_eq!(
            req_h0.handle(&mut stream0, &mut ctx0).await,
            Status::Continue
        );
        let resp_h0: ChaosResponseHook = ChaosResponseHook::new(&mut stream0, &mut ctx0).await;
        assert_eq!(
            resp_h0.handle(&mut stream0, &mut ctx0).await,
            Status::Continue
        );
        let mut bad_cfg: ChaosConfig = ChaosConfig::default();
        bad_cfg.set_fault_bps(MAX_FAULT_BPS + 1);
        assert_eq!(
            ChaosPlugin::init(bad_cfg).err(),
            Some(ChaosError::InvalidFaultRate)
        );
        let mut cfg: ChaosConfig = ChaosConfig::default();
        cfg.set_fault_bps(MAX_FAULT_BPS)
            .set_fault(ChaosFault::Abort(ChaosAbortStatus::ServiceUnavailable))
            .set_activation_header(Some(("x-chaos-run".to_owned(), None)));
        let engine: ChaosEngine = ChaosPlugin::init(cfg.clone()).unwrap();
        assert!(ChaosPlugin::is_initialized());
        assert!(ChaosPlugin::engine().is_some());
        assert!(ChaosPlugin::is_enabled());
        assert!(ChaosPlugin::metrics().is_some());
        assert_eq!(
            ChaosPlugin::init(cfg.clone()).err(),
            Some(ChaosError::AlreadyInitialized)
        );
        let obs: Arc<RecordingObserver> = Arc::new(RecordingObserver::new());
        assert_eq!(
            ChaosPlugin::init_with_observer(cfg, obs).err(),
            Some(ChaosError::AlreadyInitialized)
        );
        let (mut stream1, mut client1): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx1: Context = make_ctx(
            Method::Get,
            "/live",
            &[("x-chaos-run", "1")],
            HttpVersion::Http1_1,
        );
        assert_eq!(
            ChaosRequestHook::try_handle_sync(&mut stream1, &mut ctx1),
            None
        );
        let req_h1: ChaosRequestHook = ChaosRequestHook::new(&mut stream1, &mut ctx1).await;
        assert_eq!(req_h1.handle(&mut stream1, &mut ctx1).await, Status::Reject);
        drop(stream1);
        let mut raw1: Vec<u8> = Vec::new();
        let _: usize = client1.read_to_end(&mut raw1).await.unwrap();
        assert!(
            String::from_utf8(raw1)
                .unwrap()
                .starts_with(WIRE_STATUS_503)
        );
        let (mut stream2, _client2): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx2: Context = make_ctx(Method::Get, "/skip", &[], HttpVersion::Http1_1);
        assert_eq!(
            ChaosRequestHook::try_handle_sync(&mut stream2, &mut ctx2),
            Some(Status::Continue)
        );
        let req_h2: ChaosRequestHook = ChaosRequestHook::new(&mut stream2, &mut ctx2).await;
        assert_eq!(
            req_h2.handle(&mut stream2, &mut ctx2).await,
            Status::Continue
        );
        let (mut stream3, mut client3): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx3: Context = make_ctx(
            Method::Get,
            "/direct-handle",
            &[("x-chaos-run", "1")],
            HttpVersion::Http1_1,
        );
        let req_h3: ChaosRequestHook = ChaosRequestHook::new(&mut stream3, &mut ctx3).await;
        assert_eq!(req_h3.handle(&mut stream3, &mut ctx3).await, Status::Reject);
        drop(stream3);
        let mut raw3: Vec<u8> = Vec::new();
        let _: usize = client3.read_to_end(&mut raw3).await.unwrap();
        assert!(
            String::from_utf8(raw3)
                .unwrap()
                .starts_with(WIRE_STATUS_503)
        );
        let (mut stream4, _client4): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx4: Context = make_ctx(Method::Get, "/delay-attr", &[], HttpVersion::Http1_1);
        put_pending_req(&mut ctx4, ChaosPendingRequest::Delay(2));
        let t0: Instant = Instant::now();
        let req_h4: ChaosRequestHook = ChaosRequestHook::new(&mut stream4, &mut ctx4).await;
        assert_eq!(
            req_h4.handle(&mut stream4, &mut ctx4).await,
            Status::Continue
        );
        assert!(t0.elapsed() >= Duration::from_millis(1));
        put_pending_resp(
            &mut ctx4,
            ChaosPendingResponse::Corrupt(ChaosCorruptKind::XorMask(0x11)),
        );
        ctx4.get_mut_response().set_body(vec![0x11, 0x22]);
        assert_eq!(
            ChaosResponseHook::try_handle_sync(&mut stream4, &mut ctx4),
            Some(Status::Continue)
        );
        assert_eq!(ctx4.get_response().get_body(), &[0x00, 0x33]);
        let resp_h4: ChaosResponseHook = ChaosResponseHook::new(&mut stream4, &mut ctx4).await;
        assert_eq!(
            resp_h4.handle(&mut stream4, &mut ctx4).await,
            Status::Continue
        );
        ChaosPlugin::disable();
        assert!(!ChaosPlugin::is_enabled());
        assert!(!engine.is_enabled());
        ChaosPlugin::enable();
        assert!(ChaosPlugin::is_enabled());
        assert!(ChaosPlugin::metrics().unwrap().get_injected_abort() >= 2);
    });
}

#[test]
fn test_chaos_wave10_simd_xor_slot_reuse_and_headers() {
    for sz in [0usize, 10usize, 20usize, 128usize, 147usize] {
        let mut body: Vec<u8> = vec![0x5Au8; sz];
        apply_body_corruption(&mut body, ChaosCorruptKind::XorMask(0xFF));
        assert!(body.iter().all(|&b: &u8| b == 0xA5));
    }

    let mut ctx: Context = Context::default();
    let rec1: ChaosDecisionRecord = ChaosDecisionRecord {
        decision: ChaosDecision::Monitored,
        fault_bps: 100,
    };
    let rec2: ChaosDecisionRecord = ChaosDecisionRecord {
        decision: ChaosDecision::Monitored,
        fault_bps: 200,
    };
    put_chaos_decision(&mut ctx, rec1);
    put_chaos_decision(&mut ctx, rec2);
    let shared_dec: ArcAnySendSync = Arc::new(rec1);
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_CHAOS_DECISION_MAP_KEY.to_owned(),
        Arc::clone(&shared_dec),
    );
    put_chaos_decision(&mut ctx, rec2);
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_CHAOS_DECISION_MAP_KEY.to_owned(), Arc::new(7u32));
    put_chaos_decision(&mut ctx, rec2);
    drop(shared_dec);

    put_pending_resp(&mut ctx, ChaosPendingResponse::HeadersOnly);
    put_pending_resp(
        &mut ctx,
        ChaosPendingResponse::Corrupt(ChaosCorruptKind::XorMask(1)),
    );
    assert_eq!(
        take_pending_resp(&mut ctx),
        ChaosPendingResponse::Corrupt(ChaosCorruptKind::XorMask(1))
    );
    assert_eq!(take_pending_resp(&mut ctx), ChaosPendingResponse::Idle);
    let shared_resp: ArcAnySendSync = Arc::new(ChaosPendingResponse::HeadersOnly);
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_CHAOS_PENDING_RESP_MAP_KEY.to_owned(),
        Arc::clone(&shared_resp),
    );
    put_pending_resp(&mut ctx, ChaosPendingResponse::HeadersOnly);
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_CHAOS_PENDING_RESP_MAP_KEY.to_owned(),
        Arc::clone(&shared_resp),
    );
    assert_eq!(
        take_pending_resp(&mut ctx),
        ChaosPendingResponse::HeadersOnly
    );
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_CHAOS_PENDING_RESP_MAP_KEY.to_owned(), Arc::new(9u32));
    put_pending_resp(&mut ctx, ChaosPendingResponse::HeadersOnly);
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_CHAOS_PENDING_RESP_MAP_KEY.to_owned(), Arc::new(9u32));
    assert_eq!(take_pending_resp(&mut ctx), ChaosPendingResponse::Idle);
    let shared_wrong: ArcAnySendSync = Arc::new(9u32);
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_CHAOS_PENDING_RESP_MAP_KEY.to_owned(),
        Arc::clone(&shared_wrong),
    );
    assert_eq!(take_pending_resp(&mut ctx), ChaosPendingResponse::Idle);
    drop(shared_resp);

    put_pending_req(&mut ctx, ChaosPendingRequest::Abort);
    put_pending_req(&mut ctx, ChaosPendingRequest::Delay(5));
    assert_eq!(take_pending_req(&mut ctx), ChaosPendingRequest::Delay(5));
    assert_eq!(take_pending_req(&mut ctx), ChaosPendingRequest::Idle);
    let shared_req: ArcAnySendSync = Arc::new(ChaosPendingRequest::Abort);
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_CHAOS_PENDING_REQ_MAP_KEY.to_owned(),
        Arc::clone(&shared_req),
    );
    put_pending_req(&mut ctx, ChaosPendingRequest::Abort);
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_CHAOS_PENDING_REQ_MAP_KEY.to_owned(),
        Arc::clone(&shared_req),
    );
    assert_eq!(take_pending_req(&mut ctx), ChaosPendingRequest::Abort);
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_CHAOS_PENDING_REQ_MAP_KEY.to_owned(), Arc::new(9u32));
    assert_eq!(take_pending_req(&mut ctx), ChaosPendingRequest::Idle);
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_CHAOS_PENDING_REQ_MAP_KEY.to_owned(),
        Arc::clone(&shared_wrong),
    );
    assert_eq!(take_pending_req(&mut ctx), ChaosPendingRequest::Idle);
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_CHAOS_PENDING_REQ_MAP_KEY.to_owned(), Arc::new(9u32));
    put_pending_req(&mut ctx, ChaosPendingRequest::Abort);
    drop(shared_req);
    drop(shared_wrong);

    ctx.set_attribute("k1", "1".to_owned());
    ctx.set_attribute("k2", "2".to_owned());
    ctx.set_attribute("k3", "3".to_owned());
    put_chaos_decision(&mut ctx, rec1);

    let mut resp: Response = Response::default();
    set_response_header_in_place(&mut resp, "x-chaos", "a");
    set_response_header_in_place(&mut resp, "x-chaos", "a");
    set_response_header_in_place(&mut resp, "x-chaos", "b");
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back("1".to_owned());
    dq.push_back("2".to_owned());
    let _: Option<VecDeque<String>> = resp.get_mut_headers().insert("x-chaos".to_owned(), dq);
    set_response_header_in_place(&mut resp, "x-chaos", "c");
    assert_eq!(
        resp.get_headers().get("x-chaos").unwrap().front().unwrap(),
        "c"
    );

    let mut resp_large: Response = Response::default();
    let _: &mut Response = resp_large
        .set_header("h1", "1")
        .set_header("h2", "2")
        .set_header("h3", "3");
    set_response_header_in_place(&mut resp_large, "x-chaos", "a");
    set_response_header_in_place(&mut resp_large, "x-chaos", "b");

    let mut hdrs_large: RequestHeaders = RequestHeaders::default();
    hdrs_large.insert("h1".to_owned(), VecDeque::from(["1".to_owned()]));
    hdrs_large.insert("h2".to_owned(), VecDeque::from(["2".to_owned()]));
    hdrs_large.insert("x-exact".to_owned(), VecDeque::from(["exact".to_owned()]));
    hdrs_large.insert("X-Mixed".to_owned(), VecDeque::from(["mixed".to_owned()]));
    hdrs_large.insert("x-empty".to_owned(), VecDeque::new());
    assert_eq!(find_header_value_ci(&hdrs_large, "x-exact"), Some("exact"));
    assert_eq!(find_header_value_ci(&hdrs_large, "x-mixed"), Some("mixed"));
    assert_eq!(find_header_value_ci(&hdrs_large, "x-empty"), None);
    assert_eq!(find_header_value_ci(&hdrs_large, "x-other"), None);

    let mut hdrs_small: RequestHeaders = RequestHeaders::default();
    hdrs_small.insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    assert_eq!(find_header_value_ci(&hdrs_small, "x-exact"), None);

    let mut cfg_root: ChaosConfig = ChaosConfig::default();
    cfg_root
        .set_fault_bps(10_000)
        .set_include_prefixes(vec!["/".to_owned()])
        .set_exclude_prefixes(vec!["/".to_owned()]);
    let eng_root: ChaosEngine = ChaosEngine::compile(cfg_root).unwrap();
    let mut ctx_r: Context = Context::default();
    ctx_r.get_mut_request().set_path("/any".to_owned());
    assert_eq!(
        eng_root.evaluate_request(&mut ctx_r),
        ChaosDecision::SkippedRoute
    );

    let mut cfg_inc: ChaosConfig = ChaosConfig::default();
    cfg_inc
        .set_fault_bps(10_000)
        .set_include_prefixes(vec!["/api".to_owned()])
        .set_exclude_paths(vec!["/healthz".to_owned()]);
    let eng_inc: ChaosEngine = ChaosEngine::compile(cfg_inc).unwrap();
    let mut ctx_m: Context = Context::default();
    ctx_m.get_mut_request().set_path("/".to_owned());
    assert_eq!(
        eng_inc.evaluate_request(&mut ctx_m),
        ChaosDecision::SkippedRoute
    );
    ctx_m.get_mut_request().set_path("/zzz".to_owned());
    assert_eq!(
        eng_inc.evaluate_request(&mut ctx_m),
        ChaosDecision::SkippedRoute
    );
    ctx_m.get_mut_request().set_path("/about".to_owned());
    assert_eq!(
        eng_inc.evaluate_request(&mut ctx_m),
        ChaosDecision::SkippedRoute
    );
    ctx_m.get_mut_request().set_path("/help".to_owned());
    assert_eq!(
        eng_inc.evaluate_request(&mut ctx_m),
        ChaosDecision::SkippedRoute
    );

    let mut cfg_root_inc: ChaosConfig = ChaosConfig::default();
    cfg_root_inc
        .set_fault_bps(10_000)
        .set_include_prefixes(vec!["/".to_owned()]);
    let eng_root_inc: ChaosEngine = ChaosEngine::compile(cfg_root_inc).unwrap();
    let mut ctx_ri: Context = Context::default();
    ctx_ri.get_mut_request().set_path("/any".to_owned());
    let _: ChaosDecision = eng_root_inc.evaluate_request(&mut ctx_ri);

    let mut ctx_large_attr: Context = Context::default();
    for i in 0..20usize {
        ctx_large_attr.set_attribute(format!("k_{i}"), i);
    }
    assert!(ChaosPlugin::decision(&ctx_large_attr).is_none());
    put_chaos_decision(
        &mut ctx_large_attr,
        ChaosDecisionRecord {
            decision: ChaosDecision::Monitored,
            fault_bps: 100,
        },
    );
    assert!(ChaosPlugin::decision(&ctx_large_attr).is_some());

    let mut cfg_large_ex: ChaosConfig = ChaosConfig::default();
    cfg_large_ex
        .set_fault_bps(10_000)
        .set_exclude_paths((0..12usize).map(|i: usize| format!("/ex-{i}")).collect());
    let eng_large_ex: ChaosEngine = ChaosEngine::compile(cfg_large_ex).unwrap();
    let mut ctx_le: Context = Context::default();
    ctx_le.get_mut_request().set_path("/env".to_owned());
    let _: ChaosDecision = eng_large_ex.evaluate_request(&mut ctx_le);

    let mut ctx_small_attr: Context = Context::default();
    assert!(ChaosPlugin::decision(&ctx_small_attr).is_none());
    ctx_small_attr.set_attribute("other", 1u8);
    assert!(ChaosPlugin::decision(&ctx_small_attr).is_none());
}

#[test]
fn test_chaos_wave27_route_prefilter_and_large_response_coverage() {
    assert_eq!(path_mix_byte(b"/a", 2), b'a');
    let mut resp_large: Response = Response::default();
    for i in 0..20usize {
        resp_large.set_header(format!("x-rh-{i}"), "1");
    }
    set_response_header_in_place(&mut resp_large, "x-chaos-injected", "abort");
    set_response_header_in_place(&mut resp_large, "x-chaos-injected", "delay");
    let mut cfg_small_ex_only: ChaosConfig = ChaosConfig::default();
    cfg_small_ex_only
        .set_fault_bps(MAX_FAULT_BPS)
        .set_exclude_paths(vec!["/healthz".to_owned(), "/readyz".to_owned()]);
    let eng_small_ex: ChaosEngine = ChaosEngine::compile(cfg_small_ex_only).unwrap();
    let mut c1: Context = make_ctx(Method::Get, "/healthz", &[], HttpVersion::Http1_1);
    assert_eq!(
        eng_small_ex.evaluate_request(&mut c1),
        ChaosDecision::SkippedRoute
    );
    let mut c2: Context = make_ctx(Method::Get, "/healtxx", &[], HttpVersion::Http1_1);
    assert_eq!(
        eng_small_ex.evaluate_request(&mut c2),
        ChaosDecision::InjectedAbort(ChaosAbortStatus::ServiceUnavailable)
    );
    let mut cfg_large_ex_only: ChaosConfig = ChaosConfig::default();
    cfg_large_ex_only
        .set_fault_bps(MAX_FAULT_BPS)
        .set_exclude_paths((0..12usize).map(|i: usize| format!("/ex-{i:02}")).collect());
    let eng_large_ex_only: ChaosEngine = ChaosEngine::compile(cfg_large_ex_only).unwrap();
    let mut c3: Context = make_ctx(Method::Get, "/ex-05", &[], HttpVersion::Http1_1);
    assert_eq!(
        eng_large_ex_only.evaluate_request(&mut c3),
        ChaosDecision::SkippedRoute
    );
    let mut c4: Context = make_ctx(Method::Get, "/ex-99", &[], HttpVersion::Http1_1);
    assert_eq!(
        eng_large_ex_only.evaluate_request(&mut c4),
        ChaosDecision::InjectedAbort(ChaosAbortStatus::ServiceUnavailable)
    );
    let mut cfg_large_ex_pfx: ChaosConfig = ChaosConfig::default();
    cfg_large_ex_pfx
        .set_fault_bps(MAX_FAULT_BPS)
        .set_exclude_paths((0..12usize).map(|i: usize| format!("/ex-{i:02}")).collect())
        .set_exclude_prefixes(vec!["/internal".to_owned()])
        .set_include_prefixes(vec!["/api/v1".to_owned(), "/v2/orders".to_owned()]);
    let eng_multi: ChaosEngine = ChaosEngine::compile(cfg_large_ex_pfx).unwrap();
    let mut c5: Context = make_ctx(Method::Get, "/ex-03", &[], HttpVersion::Http1_1);
    assert_eq!(
        eng_multi.evaluate_request(&mut c5),
        ChaosDecision::SkippedRoute
    );
    let mut c6: Context = make_ctx(Method::Get, "/ex-99", &[], HttpVersion::Http1_1);
    assert_eq!(
        eng_multi.evaluate_request(&mut c6),
        ChaosDecision::SkippedRoute
    );
    let mut c7: Context = make_ctx(Method::Get, "/x", &[], HttpVersion::Http1_1);
    assert_eq!(
        eng_multi.evaluate_request(&mut c7),
        ChaosDecision::SkippedRoute
    );
    let mut c8: Context = make_ctx(Method::Get, "/zzzzzzzz", &[], HttpVersion::Http1_1);
    assert_eq!(
        eng_multi.evaluate_request(&mut c8),
        ChaosDecision::SkippedRoute
    );
    let mut c9: Context = make_ctx(Method::Get, "/apx/orders", &[], HttpVersion::Http1_1);
    assert_eq!(
        eng_multi.evaluate_request(&mut c9),
        ChaosDecision::SkippedRoute
    );
    let mut c10: Context = make_ctx(Method::Get, "/v2/orders/9", &[], HttpVersion::Http1_1);
    assert_eq!(
        eng_multi.evaluate_request(&mut c10),
        ChaosDecision::InjectedAbort(ChaosAbortStatus::ServiceUnavailable)
    );
    let mut cfg_small_ex_pfx: ChaosConfig = ChaosConfig::default();
    cfg_small_ex_pfx
        .set_fault_bps(MAX_FAULT_BPS)
        .set_exclude_paths(vec!["/ex-aa".to_owned(), "/ex-bb".to_owned()])
        .set_exclude_prefixes(vec!["/internal".to_owned()]);
    let eng_s_pfx: ChaosEngine = ChaosEngine::compile(cfg_small_ex_pfx).unwrap();
    let mut c11: Context = make_ctx(Method::Get, "/ex-cc", &[], HttpVersion::Http1_1);
    assert_eq!(
        eng_s_pfx.evaluate_request(&mut c11),
        ChaosDecision::InjectedAbort(ChaosAbortStatus::ServiceUnavailable)
    );
    let mut c12: Context = make_ctx(Method::Get, "/ex-aa", &[], HttpVersion::Http1_1);
    assert_eq!(
        eng_s_pfx.evaluate_request(&mut c12),
        ChaosDecision::SkippedRoute
    );
    let mut cfg_delay_full: ChaosConfig = ChaosConfig::default();
    cfg_delay_full
        .set_fault_bps(MAX_FAULT_BPS)
        .set_fault(ChaosFault::Delay {
            min_ms: 1,
            max_ms: 5,
        });
    let eng_delay_full: ChaosEngine = ChaosEngine::compile(cfg_delay_full).unwrap();
    let mut c13: Context = make_ctx(Method::Get, "/slow", &[], HttpVersion::Http1_1);
    assert!(matches!(
        eng_delay_full.evaluate_request(&mut c13),
        ChaosDecision::InjectedDelay(_)
    ));
    let mut cfg_det_path: ChaosConfig = ChaosConfig::default();
    cfg_det_path
        .set_fault_bps(5_000)
        .set_sampling_strategy(ChaosSamplingStrategy::DeterministicPath);
    let eng_det_path: ChaosEngine = ChaosEngine::compile(cfg_det_path).unwrap();
    let mut c14: Context = make_ctx(Method::Get, "/det-path", &[], HttpVersion::Http1_1);
    let _: ChaosDecision = eng_det_path.evaluate_request(&mut c14);
}
