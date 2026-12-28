use super::*;

struct CountingSink {
    seen: AtomicUsize,
}

impl ShadowSink for CountingSink {
    fn on_shadow_request(&self, request: &ShadowRequest) {
        let Self { seen } = self;
        assert!(!request.get_correlation_id().is_empty());
        seen.fetch_add(1, Ordering::Relaxed);
    }
}

fn make_ctx(
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    querys: &[(&str, &str)],
    body: &[u8],
) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method);
    req.set_path(path.to_owned());
    req.set_body(body.to_vec());
    for (k, v) in headers {
        req.get_mut_headers()
            .entry((*k).to_owned())
            .or_default()
            .push_back((*v).to_owned());
    }
    for (k, v) in querys {
        req.get_mut_querys()
            .entry((*k).to_owned())
            .or_default()
            .push_back((*v).to_owned());
    }
    ctx
}

#[test]
fn simd_and_swar_header_validation_full_coverage() {
    assert!(!is_valid_header_name_simd(""));
    assert!(is_valid_header_name_simd("x-short"));
    assert!(is_valid_header_name_simd(
        "X-Long-Header-Name-0123456789_abc"
    ));
    assert!(is_valid_header_name_simd(
        "x-long-header-name-with-tchar!#$%&'*+"
    ));
    assert!(!is_valid_header_name_simd("x-long-header-name-bad space"));
    assert!(!is_valid_header_name_simd("bad:name"));
    assert!(is_valid_header_value_simd(""));
    assert!(is_valid_header_value_simd("short-val"));
    assert!(is_valid_header_value_simd(
        "0123456789abcdef0123456789abcdef"
    ));
    assert!(is_valid_header_value_simd(
        "01234567\t9abcdef0123456789abcdef"
    ));
    assert!(is_valid_header_value_simd(
        "0123456789abcde\u{00e9}valid-utf8"
    ));
    assert!(!is_valid_header_value_simd("0123456789abcdef\r\nEvil: 1"));
    assert!(!is_valid_header_value_simd("01234567\x019abcdef"));
    assert!(!is_valid_header_value_simd("0123456789\x7fabcdef"));
    assert!(is_valid_header_value_swar(b"12345678abcdefgh"));
    assert!(is_valid_header_value_swar(b"1234567\t"));
    assert!(!is_valid_header_value_swar(b"1234567\x00"));
    assert!(!is_valid_header_value_swar(b"1234567\x7f"));
    assert!(is_valid_header_value_swar(b"1234\xc3\xa978"));
    assert!(!is_valid_header_value_swar(b"12345678\x02"));
    assert!(is_valid_target("https://shadow.example.com:8443"));
    assert!(!is_valid_target(""));
    assert!(!is_valid_target("http://bad target"));
    assert!(is_valid_path("/api/v1"));
    assert!(!is_valid_path("api/v1"));
    assert!(!is_valid_path("/api/bad\n"));
    assert_eq!(normalize_prefix("/"), "/");
    assert_eq!(normalize_prefix("///"), "/");
    assert_eq!(normalize_prefix("/api/v1/"), "/api/v1");
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(matches_segment_prefix("/api/users", "/api"));
    assert!(!matches_segment_prefix("/apiv2", "/api"));
    assert!(!matches_segment_prefix("/other", "/api"));
}

#[test]
fn config_validation_and_error_display_full_coverage() {
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_target(String::new());
    let err_t: ShadowError = ShadowEngine::compile(cfg).err().unwrap();
    assert!(err_t.to_string().contains("invalid shadow target"));
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_sample_bps(MAX_SAMPLE_BPS + 1);
    let err_s: ShadowError = ShadowEngine::compile(cfg).err().unwrap();
    assert!(err_s.to_string().contains("0..=10000"));
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_queue_capacity(0);
    let err_q: ShadowError = ShadowEngine::compile(cfg).err().unwrap();
    assert!(err_q.to_string().contains("at least 1"));
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_sampling_strategy(ShadowSamplingStrategy::DeterministicHeader(
        "bad header".to_owned(),
    ));
    let err_sh: ShadowError = ShadowEngine::compile(cfg).err().unwrap();
    assert!(err_sh.to_string().contains("invalid shadow header name"));
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_include_prefixes(vec!["no-leading-slash".to_owned()]);
    let err_p: ShadowError = ShadowEngine::compile(cfg).err().unwrap();
    assert!(err_p.to_string().contains("invalid shadow path"));
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_exclude_paths(vec!["bad".to_owned()]);
    assert!(matches!(
        ShadowEngine::compile(cfg),
        Err(ShadowError::InvalidPath(_))
    ));
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_exclude_prefixes(vec!["bad".to_owned()]);
    assert!(matches!(
        ShadowEngine::compile(cfg),
        Err(ShadowError::InvalidPath(_))
    ));
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_required_headers(vec![("bad name".to_owned(), None)]);
    assert!(matches!(
        ShadowEngine::compile(cfg),
        Err(ShadowError::InvalidHeaderName(_))
    ));
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_required_headers(vec![("x-cohort".to_owned(), Some("bad\r\nval".to_owned()))]);
    let err_hv: ShadowError = ShadowEngine::compile(cfg).err().unwrap();
    assert!(err_hv.to_string().contains("invalid shadow header value"));
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_strip_headers(vec!["bad strip".to_owned()]);
    assert!(matches!(
        ShadowEngine::compile(cfg),
        Err(ShadowError::InvalidHeaderName(_))
    ));
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_inject_headers(vec![("bad inject".to_owned(), "ok".to_owned())]);
    assert!(matches!(
        ShadowEngine::compile(cfg),
        Err(ShadowError::InvalidHeaderName(_))
    ));
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_inject_headers(vec![("x-inject".to_owned(), "bad\nval".to_owned())]);
    assert!(matches!(
        ShadowEngine::compile(cfg),
        Err(ShadowError::InvalidHeaderValue(_))
    ));
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_marker_header("bad marker".to_owned());
    assert!(matches!(
        ShadowEngine::compile(cfg),
        Err(ShadowError::InvalidHeaderName(_))
    ));
    assert!(
        ShadowError::AlreadyInitialized
            .to_string()
            .contains("already")
    );
}

#[test]
fn method_bitmask_and_route_scoping_and_loop_prevention() {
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
        method_to_bit(&Method::Unknown("PURGE".to_owned())),
        METHOD_BIT_OTHER
    );
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_sample_bps(MAX_SAMPLE_BPS)
        .set_allowed_methods(METHOD_MASK_SAFE)
        .set_include_prefixes(vec!["/api/".to_owned()])
        .set_exclude_paths(vec!["/api/health".to_owned()])
        .set_exclude_prefixes(vec!["/api/internal".to_owned()])
        .set_required_headers(vec![
            ("X-Cohort".to_owned(), Some("beta".to_owned())),
            ("X-Present".to_owned(), None),
        ])
        .set_max_body_bytes(4);
    let engine: ShadowEngine = ShadowEngine::compile(cfg).unwrap();
    let mut ctx_loop: Context = make_ctx(
        Method::Get,
        "/api/orders",
        &[("X-Shadow-Traffic", "true")],
        &[],
        &[],
    );
    assert_eq!(engine.evaluate(&mut ctx_loop), ShadowDecision::SkippedLoop);
    let mut ctx_method: Context = make_ctx(Method::Post, "/api/orders", &[], &[], &[]);
    assert_eq!(
        engine.evaluate(&mut ctx_method),
        ShadowDecision::SkippedMethod
    );
    let mut ctx_not_inc: Context = make_ctx(Method::Get, "/public", &[], &[], &[]);
    assert_eq!(
        engine.evaluate(&mut ctx_not_inc),
        ShadowDecision::SkippedRoute
    );
    let mut ctx_ex_exact: Context = make_ctx(Method::Get, "/api/health", &[], &[], &[]);
    assert_eq!(
        engine.evaluate(&mut ctx_ex_exact),
        ShadowDecision::SkippedRoute
    );
    let mut ctx_ex_pref: Context = make_ctx(Method::Get, "/api/internal/metrics", &[], &[], &[]);
    assert_eq!(
        engine.evaluate(&mut ctx_ex_pref),
        ShadowDecision::SkippedRoute
    );
    let mut ctx_no_hdr: Context = make_ctx(Method::Get, "/api/orders", &[], &[], &[]);
    assert_eq!(
        engine.evaluate(&mut ctx_no_hdr),
        ShadowDecision::SkippedHeader
    );
    let mut ctx_bad_hdr: Context = make_ctx(
        Method::Get,
        "/api/orders",
        &[("x-cohort", "alpha"), ("x-present", "1")],
        &[],
        &[],
    );
    assert_eq!(
        engine.evaluate(&mut ctx_bad_hdr),
        ShadowDecision::SkippedHeader
    );
    let mut ctx_big_body: Context = make_ctx(
        Method::Get,
        "/api/orders",
        &[("x-cohort", "beta"), ("x-present", "1")],
        &[],
        b"12345",
    );
    assert_eq!(
        engine.evaluate(&mut ctx_big_body),
        ShadowDecision::SkippedBodyTooLarge
    );
    let mut ctx_ok: Context = make_ctx(
        Method::Get,
        "/api/orders",
        &[("x-cohort", "beta"), ("x-present", "1")],
        &[],
        b"1234",
    );
    assert_eq!(engine.evaluate(&mut ctx_ok), ShadowDecision::Mirrored);
    let snap: ShadowMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_evaluated(), 9);
    assert_eq!(snap.get_mirrored(), 1);
    assert_eq!(snap.get_skipped_loop(), 1);
    assert_eq!(snap.get_skipped_method(), 1);
    assert_eq!(snap.get_skipped_route(), 3);
    assert_eq!(snap.get_skipped_header(), 2);
    assert_eq!(snap.get_skipped_body_too_large(), 1);
    engine.reset_metrics();
    assert_eq!(engine.metrics().get_evaluated(), 0);
}

#[test]
fn large_exclude_set_sampling_strategies_and_modes() {
    let excludes: Vec<String> = (0..10).map(|i: usize| format!("/ex/{i}")).collect();
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_exclude_paths(excludes)
        .set_sample_bps(0)
        .set_mode(ShadowMode::DryRun);
    let eng_zero: ShadowEngine = ShadowEngine::compile(cfg).unwrap();
    let mut ctx_ex: Context = make_ctx(Method::Get, "/ex/5", &[], &[], &[]);
    assert_eq!(eng_zero.evaluate(&mut ctx_ex), ShadowDecision::SkippedRoute);
    let mut ctx_miss: Context = make_ctx(Method::Get, "/keep", &[], &[], &[]);
    assert_eq!(
        eng_zero.evaluate(&mut ctx_miss),
        ShadowDecision::SkippedSample
    );
    assert_eq!(eng_zero.metrics().get_skipped_sample(), 1);
    let mut cfg_dry: ShadowConfig = ShadowConfig::default();
    cfg_dry
        .set_mode(ShadowMode::DryRun)
        .set_sample_bps(MAX_SAMPLE_BPS);
    let eng_dry: ShadowEngine = ShadowEngine::compile(cfg_dry).unwrap();
    let mut ctx_dry: Context = make_ctx(Method::Get, "/dry", &[], &[], &[]);
    assert_eq!(
        eng_dry.evaluate(&mut ctx_dry),
        ShadowDecision::DryRunMirrored
    );
    assert!(eng_dry.try_recv().is_none());
    let mut cfg_mon: ShadowConfig = ShadowConfig::default();
    cfg_mon
        .set_mode(ShadowMode::Monitor)
        .set_sample_bps(MAX_SAMPLE_BPS);
    let eng_mon: ShadowEngine = ShadowEngine::compile(cfg_mon).unwrap();
    let mut ctx_mon: Context = make_ctx(Method::Get, "/mon", &[], &[], &[]);
    assert_eq!(eng_mon.evaluate(&mut ctx_mon), ShadowDecision::Monitored);
    let rec: ShadowDecisionRecord = ShadowPlugin::decision(&ctx_mon).unwrap();
    assert_eq!(rec.get_decision(), ShadowDecision::Monitored);
    assert_eq!(rec.get_sample_bps(), MAX_SAMPLE_BPS);
    let mut cfg_rand: ShadowConfig = ShadowConfig::default();
    cfg_rand.set_mode(ShadowMode::DryRun).set_sample_bps(5000);
    let eng_rand: ShadowEngine = ShadowEngine::compile(cfg_rand).unwrap();
    let mut mirrored_cnt: usize = 0;
    let mut skipped_cnt: usize = 0;
    for _ in 0..200 {
        let mut c: Context = make_ctx(Method::Get, "/rand", &[], &[], &[]);
        if eng_rand.evaluate(&mut c) == ShadowDecision::DryRunMirrored {
            mirrored_cnt += 1;
        } else {
            skipped_cnt += 1;
        }
    }
    assert!(mirrored_cnt > 0 && skipped_cnt > 0);
    let mut cfg_dp: ShadowConfig = ShadowConfig::default();
    cfg_dp
        .set_mode(ShadowMode::DryRun)
        .set_sample_bps(5000)
        .set_sampling_strategy(ShadowSamplingStrategy::DeterministicPath);
    let eng_dp: ShadowEngine = ShadowEngine::compile(cfg_dp).unwrap();
    let mut c1: Context = make_ctx(Method::Get, "/sticky-path-a", &[], &[], &[]);
    let d1: ShadowDecision = eng_dp.evaluate(&mut c1);
    let mut c2: Context = make_ctx(Method::Get, "/sticky-path-a", &[], &[], &[]);
    assert_eq!(eng_dp.evaluate(&mut c2), d1);
    let mut cfg_dh: ShadowConfig = ShadowConfig::default();
    cfg_dh
        .set_mode(ShadowMode::DryRun)
        .set_sample_bps(5000)
        .set_sampling_strategy(ShadowSamplingStrategy::DeterministicHeader(
            "X-User-Id".to_owned(),
        ));
    let eng_dh: ShadowEngine = ShadowEngine::compile(cfg_dh).unwrap();
    let mut ch1: Context = make_ctx(Method::Get, "/p", &[("x-user-id", "u-42")], &[], &[]);
    let dh1: ShadowDecision = eng_dh.evaluate(&mut ch1);
    let mut ch2: Context = make_ctx(Method::Get, "/p", &[("x-user-id", "u-42")], &[], &[]);
    assert_eq!(eng_dh.evaluate(&mut ch2), dh1);
    let mut ch_fb: Context = make_ctx(Method::Get, "/fallback-path", &[], &[], &[]);
    let _: ShadowDecision = eng_dh.evaluate(&mut ch_fb);
}

#[test]
fn header_transforms_backpressure_sink_and_queue_draining() {
    let sink: Arc<CountingSink> = Arc::new(CountingSink {
        seen: AtomicUsize::new(0),
    });
    let mut cfg: ShadowConfig = ShadowConfig::default();
    cfg.set_sample_bps(MAX_SAMPLE_BPS)
        .set_queue_capacity(2)
        .set_target("https://dark.internal".to_owned())
        .set_inject_headers(vec![("x-env".to_owned(), "canary".to_owned())]);
    let engine: ShadowEngine =
        ShadowEngine::compile_with_sink(cfg, Arc::clone(&sink) as Arc<dyn ShadowSink>).unwrap();
    assert_eq!(engine.queue_capacity(), 2);
    assert_eq!(engine.queue_len(), 0);
    let mut ctx1: Context = make_ctx(
        Method::Post,
        "/v1/pay",
        &[
            ("Authorization", "Bearer secret"),
            ("Cookie", "sid=1"),
            ("X-Shadow-Target", "spoofed"),
            ("X-Shadow-Correlation-Id", "spoofed-cid"),
            ("X-Request-Id", "req-999"),
            ("X-Custom", "keep"),
        ],
        &[("b", "2"), ("a", "1"), ("flag", "")],
        b"payload-1",
    );
    assert_eq!(engine.evaluate(&mut ctx1), ShadowDecision::Mirrored);
    assert_eq!(engine.queue_len(), 1);
    let mut ctx2: Context = make_ctx(Method::Get, "/v1/items", &[("X-Request-Id", "")], &[], &[]);
    assert_eq!(engine.evaluate(&mut ctx2), ShadowDecision::Mirrored);
    assert_eq!(engine.queue_len(), 2);
    let mut ctx3: Context = make_ctx(Method::Get, "/v1/drop", &[], &[], &[]);
    assert_eq!(engine.evaluate(&mut ctx3), ShadowDecision::DroppedFull);
    assert_eq!(engine.metrics().get_dropped_full(), 1);
    assert_eq!(sink.seen.load(Ordering::Relaxed), 2);
    let first: ShadowRequest = engine.try_recv().unwrap();
    assert_eq!(first.get_target(), "https://dark.internal");
    assert_eq!(first.get_method(), &Method::Post);
    assert_eq!(first.get_path(), "/v1/pay");
    assert_eq!(first.get_query(), "a=1&b=2&flag");
    assert_eq!(first.get_body().as_slice(), b"payload-1");
    assert_eq!(first.get_correlation_id(), "req-999");
    assert!(
        !first.get_headers().iter().any(|(k, _): &(String, String)| k
            .eq_ignore_ascii_case("authorization")
            || k.eq_ignore_ascii_case("cookie"))
    );
    assert!(
        first
            .get_headers()
            .iter()
            .any(|(k, v): &(String, String)| k == "x-shadow-traffic" && v == "true")
    );
    assert!(
        first
            .get_headers()
            .iter()
            .any(|(k, v): &(String, String)| k == "x-shadow-target"
                && v == "https://dark.internal")
    );
    assert!(
        first
            .get_headers()
            .iter()
            .any(|(k, v): &(String, String)| k == "x-shadow-correlation-id" && v == "req-999")
    );
    assert!(
        first
            .get_headers()
            .iter()
            .any(|(k, v): &(String, String)| k == "x-env" && v == "canary")
    );
    assert!(
        first
            .get_headers()
            .iter()
            .any(|(k, v): &(String, String)| k == "X-Custom" && v == "keep")
    );
    let batch: Vec<ShadowRequest> = engine.drain_batch(1);
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].get_correlation_id().len(), 16);
    assert_eq!(batch[0].get_query(), "");
    assert!(engine.drain_batch(4).is_empty());
    assert_eq!(engine.queue_len(), 0);
    let eng_close: ShadowEngine = ShadowEngine::compile(ShadowConfig::default()).unwrap();
    eng_close.inner.queue_rx.lock().unwrap().close();
    let mut ctx_closed: Context = make_ctx(Method::Get, "/closed", &[], &[], &[]);
    let mut cfg_c: ShadowConfig = ShadowConfig::default();
    cfg_c.set_sample_bps(MAX_SAMPLE_BPS);
    let eng_c: ShadowEngine = ShadowEngine::compile(cfg_c).unwrap();
    eng_c.inner.queue_rx.lock().unwrap().close();
    assert_eq!(eng_c.evaluate(&mut ctx_closed), ShadowDecision::DroppedFull);
    assert!(eng_c.try_recv().is_none());
}

#[test]
fn plugin_lifecycle_hook_sync_and_async_paths() {
    let runtime: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let client_stream: TcpStream = TcpStream::connect(addr).await.unwrap();
        let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
        drop(client_stream);
        let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
        let mut ctx: Context = make_ctx(Method::Get, "/before-init", &[], &[], &[]);
        assert!(!ShadowPlugin::is_initialized());
        assert!(ShadowPlugin::engine().is_none());
        assert!(ShadowPlugin::metrics().is_none());
        assert_eq!(
            ShadowHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        let hook_before: ShadowHook = ShadowHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            hook_before.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        let sink: Arc<CountingSink> = Arc::new(CountingSink {
            seen: AtomicUsize::new(0),
        });
        let mut bad_cfg: ShadowConfig = ShadowConfig::default();
        bad_cfg.set_queue_capacity(0);
        assert!(ShadowPlugin::init(bad_cfg.clone()).is_err());
        assert!(
            ShadowPlugin::init_with_sink(bad_cfg, Arc::clone(&sink) as Arc<dyn ShadowSink>)
                .is_err()
        );
        let mut cfg: ShadowConfig = ShadowConfig::default();
        cfg.set_sample_bps(MAX_SAMPLE_BPS).set_queue_capacity(8);
        let engine: ShadowEngine = ShadowPlugin::init(cfg.clone()).unwrap();
        assert!(matches!(
            ShadowPlugin::init(cfg.clone()),
            Err(ShadowError::AlreadyInitialized)
        ));
        assert!(matches!(
            ShadowPlugin::init_with_sink(cfg, sink),
            Err(ShadowError::AlreadyInitialized)
        ));
        assert!(ShadowPlugin::is_initialized());
        assert!(ShadowPlugin::engine().is_some());
        assert_eq!(
            ShadowHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        let hook_after: ShadowHook = ShadowHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            hook_after.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        assert_eq!(ShadowPlugin::metrics().unwrap().get_mirrored(), 2);
        let drained: Vec<ShadowRequest> = engine.drain_batch(8);
        assert_eq!(drained.len(), 2);
        let clone_eng: ShadowEngine = engine.clone();
        let handle: thread::JoinHandle<()> = thread::spawn(move || {
            let mut tctx: Context = make_ctx(Method::Get, "/threaded", &[], &[], &[]);
            assert_eq!(clone_eng.evaluate(&mut tctx), ShadowDecision::Mirrored);
        });
        handle.join().unwrap();
        assert_eq!(engine.drain_batch(4).len(), 1);
    });
}

#[test]
fn test_shadow_wave10_simd_tail_and_slot_reuse() {
    assert!(is_valid_header_name_simd("x-long-valid-header-name-24"));
    assert!(!is_valid_header_name_simd("x-long-invalid-header-name "));
    assert!(!matches_segment_prefix("/ax", "/ab"));

    let mut ctx: Context = Context::default();
    let rec: ShadowDecisionRecord = ShadowDecisionRecord {
        decision: ShadowDecision::Monitored,
        sample_bps: 500,
    };
    put_shadow_decision(&mut ctx, rec);
    put_shadow_decision(&mut ctx, rec);
    let shared: ArcAnySendSync = Arc::new(rec);
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_SHADOW_DECISION_MAP_KEY.to_owned(), Arc::clone(&shared));
    put_shadow_decision(&mut ctx, rec);
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_SHADOW_DECISION_MAP_KEY.to_owned(), Arc::new(1u32));
    put_shadow_decision(&mut ctx, rec);
    drop(shared);
    ctx.set_attribute("k1", "1".to_owned());
    ctx.set_attribute("k2", "2".to_owned());
    ctx.set_attribute("k3", "3".to_owned());
    put_shadow_decision(&mut ctx, rec);

    assert_eq!(len_mask_bit(100), 1u64);
    let mut big_ctx: Context = Context::default();
    for i in 0..24usize {
        big_ctx.set_attribute(format!("bk{i}"), i);
    }
    assert!(ShadowPlugin::decision(&big_ctx).is_none());
    put_shadow_decision(&mut big_ctx, rec);
    assert_eq!(ShadowPlugin::decision(&big_ctx), Some(rec));

    let mut cfg_big: ShadowConfig = ShadowConfig::default();
    cfg_big
        .set_mode(ShadowMode::Active)
        .set_sample_bps(MAX_SAMPLE_BPS)
        .set_sampling_strategy(ShadowSamplingStrategy::DeterministicHeader(
            "x-sample-hdr".to_owned(),
        ))
        .set_include_prefixes(vec!["/".to_owned(), "/api".to_owned()])
        .set_exclude_paths(vec!["/".to_owned(), "/api/ex".to_owned()])
        .set_exclude_prefixes(vec!["/".to_owned()])
        .set_required_headers(vec![("x-req-only".to_owned(), Some("ok".to_owned()))]);
    let eng_root_ex: ShadowEngine = ShadowEngine::compile(cfg_big).unwrap();
    let mut ctx_r: Context = make_ctx(Method::Get, "/api/a", &[], &[], &[]);
    assert_eq!(
        eng_root_ex.evaluate(&mut ctx_r),
        ShadowDecision::SkippedRoute
    );
    let mut ctx_r1: Context = make_ctx(Method::Get, "/", &[], &[], &[]);
    assert_eq!(
        eng_root_ex.evaluate(&mut ctx_r1),
        ShadowDecision::SkippedRoute
    );

    let mut cfg_scan: ShadowConfig = ShadowConfig::default();
    cfg_scan
        .set_mode(ShadowMode::Active)
        .set_sample_bps(MAX_SAMPLE_BPS)
        .set_sampling_strategy(ShadowSamplingStrategy::DeterministicHeader(
            "x-sample-hdr".to_owned(),
        ))
        .set_include_prefixes(vec!["/api".to_owned()])
        .set_exclude_paths(vec!["/api/exact".to_owned()])
        .set_exclude_prefixes(vec!["/api/skip".to_owned()])
        .set_required_headers(vec![("x-req-only".to_owned(), Some("ok".to_owned()))]);
    let eng_scan: ShadowEngine = ShadowEngine::compile(cfg_scan).unwrap();
    let mut ctx_small_ci: Context = make_ctx(
        Method::Get,
        "/api/ok",
        &[
            ("X-Req-Only", "ok"),
            ("X-Sample-Hdr", "u1"),
            ("X-Request-Id", "c1"),
            ("X-Shadow-Target", "t"),
        ],
        &[],
        &[],
    );
    assert_eq!(
        eng_scan.evaluate(&mut ctx_small_ci),
        ShadowDecision::Mirrored
    );
    let mut ctx_small_bad_req: Context =
        make_ctx(Method::Get, "/api/ok", &[("x-req-only", "nope")], &[], &[]);
    assert_eq!(
        eng_scan.evaluate(&mut ctx_small_bad_req),
        ShadowDecision::SkippedHeader
    );
    let mut ctx_small_mark: Context = make_ctx(
        Method::Get,
        "/api/ok",
        &[("X-Shadow-Traffic", "true")],
        &[],
        &[],
    );
    assert_eq!(
        eng_scan.evaluate(&mut ctx_small_mark),
        ShadowDecision::SkippedLoop
    );
    let mut ctx_short_path: Context = make_ctx(Method::Get, "/a", &[], &[], &[]);
    assert_eq!(
        eng_scan.evaluate(&mut ctx_short_path),
        ShadowDecision::SkippedRoute
    );
    let mut ctx_same_b1: Context = make_ctx(Method::Get, "/abc/def", &[], &[], &[]);
    assert_eq!(
        eng_scan.evaluate(&mut ctx_same_b1),
        ShadowDecision::SkippedRoute
    );
    let mut ctx_ex_len: Context = make_ctx(Method::Get, "/api/other", &[], &[], &[]);
    assert_eq!(
        eng_scan.evaluate(&mut ctx_ex_len),
        ShadowDecision::SkippedHeader
    );

    let mut big_hdrs: Vec<(String, String)> = (0..22usize)
        .map(|i: usize| (format!("x-pad-hdr-{i:02}"), format!("v{i}")))
        .collect();
    big_hdrs.push(("X-Req-Only".to_owned(), "ok".to_owned()));
    big_hdrs.push(("X-Sample-Hdr".to_owned(), "u2".to_owned()));
    big_hdrs.push(("X-Request-Id".to_owned(), "c2".to_owned()));
    let mut ctx_big_hdr: Context = Context::default();
    ctx_big_hdr
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/api/big".to_owned());
    for (k, v) in &big_hdrs {
        let _: Option<VecDeque<String>> = ctx_big_hdr
            .get_mut_request()
            .get_mut_headers()
            .insert(k.clone(), VecDeque::from([v.clone()]));
    }
    assert_eq!(
        eng_scan.evaluate(&mut ctx_big_hdr),
        ShadowDecision::Mirrored
    );
    let _: Option<VecDeque<String>> = ctx_big_hdr.get_mut_request().get_mut_headers().insert(
        "X-Shadow-Traffic".to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    assert_eq!(
        eng_scan.evaluate(&mut ctx_big_hdr),
        ShadowDecision::SkippedLoop
    );

    let mut cfg_noreq: ShadowConfig = ShadowConfig::default();
    cfg_noreq
        .set_mode(ShadowMode::Active)
        .set_sample_bps(MAX_SAMPLE_BPS);
    let eng_noreq: ShadowEngine = ShadowEngine::compile(cfg_noreq).unwrap();
    let mut ctx_big_noreq: Context = Context::default();
    ctx_big_noreq
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/ok".to_owned());
    for i in 0..22usize {
        let _: Option<VecDeque<String>> = ctx_big_noreq
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-p-{i:02}"), VecDeque::from(["v".to_owned()]));
    }
    assert_eq!(
        eng_noreq.evaluate(&mut ctx_big_noreq),
        ShadowDecision::Mirrored
    );

    let mut big_querys: RequestQuerys = RequestQuerys::default();
    for i in 0..20usize {
        let _: Option<VecDeque<String>> =
            big_querys.insert(format!("q{i:02}"), VecDeque::from([format!("v{i}")]));
    }
    let qstr: String = serialize_query(&big_querys);
    assert!(qstr.contains("q00=v0"));
    assert!(qstr.contains("q19=v19"));
    let mut one_query: RequestQuerys = RequestQuerys::default();
    let _: Option<VecDeque<String>> =
        one_query.insert("only".to_owned(), VecDeque::from([String::new()]));
    assert_eq!(serialize_query(&one_query), "only");

    assert!(!matches_segment_prefix("/a", "/api/v1"));
    let empty_ctx_dec: Context = Context::default();
    assert!(ShadowPlugin::decision(&empty_ctx_dec).is_none());
    let mut no_dec_small: Context = Context::default();
    no_dec_small.set_attribute("unrelated", 1u8);
    assert!(ShadowPlugin::decision(&no_dec_small).is_none());

    let mut small_ci_hdrs: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> =
        small_ci_hdrs.insert("X-Test-Hdr".to_owned(), VecDeque::from(["v".to_owned()]));
    assert_eq!(
        find_header_value_ci(&small_ci_hdrs, "x-test-hdr"),
        Some("v")
    );
    assert_eq!(find_header_value_ci(&small_ci_hdrs, "x-diff-hdr"), None);
    let mut big_ci_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..22usize {
        let _: Option<VecDeque<String>> =
            big_ci_hdrs.insert(format!("x-bh-{i:02}"), VecDeque::from(["v".to_owned()]));
    }
    let _: Option<VecDeque<String>> =
        big_ci_hdrs.insert("x-lower-hit".to_owned(), VecDeque::from(["ok".to_owned()]));
    assert_eq!(
        find_header_value_ci(&big_ci_hdrs, "x-lower-hit"),
        Some("ok")
    );

    let mut cfg_set_ex: ShadowConfig = ShadowConfig::default();
    let mut many_ex: Vec<String> = (0..10usize)
        .map(|i: usize| format!("/api/ex-{i:02}"))
        .collect();
    many_ex.push("/api/ex-99".to_owned());
    cfg_set_ex
        .set_mode(ShadowMode::Active)
        .set_sample_bps(MAX_SAMPLE_BPS)
        .set_exclude_paths(many_ex)
        .set_exclude_prefixes(vec!["/zzz".to_owned()]);
    let eng_set_ex: ShadowEngine = ShadowEngine::compile(cfg_set_ex).unwrap();
    let mut ctx_set_miss: Context = make_ctx(Method::Get, "/api/ex-88", &[], &[], &[]);
    let _: Option<VecDeque<String>> = ctx_set_miss
        .get_mut_request()
        .get_mut_headers()
        .insert(String::new(), VecDeque::from(["empty-name".to_owned()]));
    let _: Option<VecDeque<String>> = ctx_set_miss.get_mut_request().get_mut_headers().insert(
        "x-not-stripped1".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    let _: Option<VecDeque<String>> = ctx_set_miss.get_mut_request().get_mut_headers().insert(
        "z-other-1234567".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    assert_eq!(
        eng_set_ex.evaluate(&mut ctx_set_miss),
        ShadowDecision::Mirrored
    );

    let mut ctx_empty_vals: Context = Context::default();
    ctx_empty_vals
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/api/ok".to_owned());
    let _: Option<VecDeque<String>> = ctx_empty_vals
        .get_mut_request()
        .get_mut_headers()
        .insert("x-shadow-traffic".to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = ctx_empty_vals
        .get_mut_request()
        .get_mut_headers()
        .insert("x-req-only".to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = ctx_empty_vals
        .get_mut_request()
        .get_mut_headers()
        .insert("x-other-10".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> = ctx_empty_vals
        .get_mut_request()
        .get_mut_headers()
        .insert("x-other-12ab".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> = ctx_empty_vals.get_mut_request().get_mut_headers().insert(
        "x-other-16abcdef".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    let _: Option<VecDeque<String>> = ctx_empty_vals
        .get_mut_request()
        .get_mut_headers()
        .insert("x-request-id".to_owned(), VecDeque::from(["c".to_owned()]));
    assert_eq!(
        eng_scan.evaluate(&mut ctx_empty_vals),
        ShadowDecision::SkippedHeader
    );
    let mut ctx_lower_ok: Context = make_ctx(
        Method::Get,
        "/api/ok",
        &[
            ("x-req-only", "ok"),
            ("x-sample-hdr", "u1"),
            ("x-request-id", "c1"),
        ],
        &[],
        &[],
    );
    assert_eq!(
        eng_scan.evaluate(&mut ctx_lower_ok),
        ShadowDecision::Mirrored
    );
    let mut ctx_lower_mark: Context = make_ctx(
        Method::Get,
        "/api/ok",
        &[("x-shadow-traffic", "true")],
        &[],
        &[],
    );
    assert_eq!(
        eng_scan.evaluate(&mut ctx_lower_mark),
        ShadowDecision::SkippedLoop
    );
    let mut ctx_no_sample_match: Context = make_ctx(
        Method::Get,
        "/api/ok",
        &[("x-req-only", "ok"), ("x-other-hdr1", "1")],
        &[],
        &[],
    );
    assert_eq!(
        eng_scan.evaluate(&mut ctx_no_sample_match),
        ShadowDecision::Mirrored
    );
}
