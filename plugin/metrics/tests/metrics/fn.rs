use super::*;

async fn make_loopback_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

#[test]
fn test_metrics_lock_free_concurrency_and_prometheus_exposition() {
    let registry: MetricsRegistry = MetricsRegistry::new("svc");
    let custom_counter: Arc<Counter> =
        registry.register_counter("svc_jobs_completed_total", "Completed background jobs.");
    let custom_gauge: Arc<Gauge> = registry.register_gauge("svc_queue_depth", "Pending jobs.");
    let custom_hist: Arc<Histogram> =
        registry.register_histogram("svc_job_seconds", "Job duration.", &[0.01, 0.1, 1.0]);
    let mut handles: Vec<JoinHandle<()>> = Vec::with_capacity(8);
    for _ in 0..8usize {
        let reg: MetricsRegistry = registry.clone();
        let ctr: Arc<Counter> = Arc::clone(&custom_counter);
        let hist: Arc<Histogram> = Arc::clone(&custom_hist);
        handles.push(spawn(move || {
            for _ in 0..100usize {
                reg.record_request_start();
                reg.record_request_finish(200, 128, 0.004);
                ctr.inc();
                hist.observe(0.05);
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    custom_gauge.set(42);
    assert_eq!(registry.total_http_requests(), 800u64);
    assert_eq!(custom_counter.get(), 800u64);
    assert_eq!(custom_hist.count(), 800u64);
    let text: String = registry.render_prometheus();
    assert!(text.contains("svc_http_requests_total{status_class=\"2xx\"} 800"));
    assert!(text.contains("svc_http_requests_in_flight 0"));
    assert!(text.contains("svc_http_response_bytes_total 102400"));
    assert!(text.contains("svc_jobs_completed_total 800"));
    assert!(text.contains("svc_queue_depth 42"));
    assert!(text.contains("svc_job_seconds_bucket{le=\"0.1\"} 800"));
    assert!(text.contains("svc_job_seconds_count 800"));
}

#[test]
fn test_metrics_formatting_auth_atomic_f64_and_started_at_helpers() {
    let mut buf: [MaybeUninit<u8>; INT_STACK_BUF_LEN] = [MaybeUninit::uninit(); INT_STACK_BUF_LEN];
    let p0: usize = format_u64_nl_into(0, &mut buf);
    assert_eq!(
        from_utf8(unsafe {
            from_raw_parts(buf.as_ptr().add(p0).cast::<u8>(), INT_STACK_BUF_LEN - p0)
        })
        .unwrap(),
        "0\n"
    );
    let p42: usize = format_u64_nl_into(42, &mut buf);
    assert_eq!(
        from_utf8(unsafe {
            from_raw_parts(buf.as_ptr().add(p42).cast::<u8>(), INT_STACK_BUF_LEN - p42)
        })
        .unwrap(),
        "42\n"
    );
    let p105: usize = format_u64_nl_into(105, &mut buf);
    assert_eq!(
        from_utf8(unsafe {
            from_raw_parts(
                buf.as_ptr().add(p105).cast::<u8>(),
                INT_STACK_BUF_LEN - p105,
            )
        })
        .unwrap(),
        "105\n"
    );
    let p1234: usize = format_u64_nl_into(1234, &mut buf);
    assert_eq!(
        from_utf8(unsafe {
            from_raw_parts(
                buf.as_ptr().add(p1234).cast::<u8>(),
                INT_STACK_BUF_LEN - p1234,
            )
        })
        .unwrap(),
        "1234\n"
    );
    let p10005: usize = format_u64_nl_into(10_005, &mut buf);
    assert_eq!(
        from_utf8(unsafe {
            from_raw_parts(
                buf.as_ptr().add(p10005).cast::<u8>(),
                INT_STACK_BUF_LEN - p10005,
            )
        })
        .unwrap(),
        "10005\n"
    );
    let pbig: usize = format_u64_nl_into(123_456_789, &mut buf);
    assert_eq!(
        from_utf8(unsafe {
            from_raw_parts(
                buf.as_ptr().add(pbig).cast::<u8>(),
                INT_STACK_BUF_LEN - pbig,
            )
        })
        .unwrap(),
        "123456789\n"
    );
    let mut out: String = String::new();
    push_u64_nl(0, &mut out);
    push_u64_nl(99, &mut out);
    push_u64_nl(100, &mut out);
    push_u64_nl(12_345, &mut out);
    push_i64_nl(-7, &mut out);
    push_i64_nl(5, &mut out);
    push_f64_nl(0.0, &mut out);
    push_f64_nl(240.0, &mut out);
    push_f64_nl(-1.0, &mut out);
    push_f64_nl(1.25, &mut out);
    push_f64_nl(1e20, &mut out);
    assert_eq!(
        out,
        "0\n99\n100\n12345\n-7\n5\n0\n240\n-1\n1.25\n100000000000000000000\n"
    );
    assert!(!constant_time_eq(b"a", b"ab"));
    assert!(!constant_time_eq(b"ab", b"ac"));
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(constant_time_eq(b"", b""));
    let mut ctx: Context = Context::default();
    assert!(request_header_back(ctx.get_request(), AUTHORIZATION).is_none());
    assert!(is_scrape_authorized(&ctx, None));
    assert!(!is_scrape_authorized(&ctx, Some("secret")));
    ctx.get_mut_request().get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from(["Bear".to_owned()]),
    );
    assert!(!is_scrape_authorized(&ctx, Some("secret")));
    ctx.get_mut_request().get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from(["Basic secret".to_owned()]),
    );
    assert!(!is_scrape_authorized(&ctx, Some("secret")));
    ctx.get_mut_request().get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from(["Bearer wrong!".to_owned()]),
    );
    assert!(!is_scrape_authorized(&ctx, Some("secret")));
    ctx.get_mut_request().get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from(["  bEaReR  secret ".to_owned()]),
    );
    assert!(is_scrape_authorized(&ctx, Some("secret")));
    let shared_sum: Arc<AtomicU64> = Arc::new(AtomicU64::new(0.0_f64.to_bits()));
    let mut cas_handles: Vec<JoinHandle<()>> = Vec::with_capacity(6);
    for _ in 0..6usize {
        let target: Arc<AtomicU64> = Arc::clone(&shared_sum);
        cas_handles.push(spawn(move || {
            for _ in 0..20_000usize {
                atomic_f64_add(&target, 1.0);
            }
        }));
    }
    for h in cas_handles {
        h.join().unwrap();
    }
    assert_eq!(
        f64::from_bits(shared_sum.load(Ordering::Relaxed)),
        120_000.0
    );
    let idx1: usize = worker_metrics_shard_index();
    let idx2: usize = worker_metrics_shard_index();
    assert_eq!(idx1, idx2);
    let mut attr_ctx: Context = Context::default();
    assert!(get_metrics_started_at(&attr_ctx).is_none());
    let t1: Instant = Instant::now();
    put_metrics_started_at(&mut attr_ctx, t1);
    assert_eq!(get_metrics_started_at(&attr_ctx), Some(t1));
    let t2: Instant = Instant::now();
    put_metrics_started_at(&mut attr_ctx, t2);
    assert_eq!(get_metrics_started_at(&attr_ctx), Some(t2));
    let pinned: ArcAnySendSync = Arc::clone(
        attr_ctx
            .get_attributes()
            .get(ATTR_METRICS_STARTED_AT_MAP_KEY)
            .unwrap(),
    );
    let t3: Instant = Instant::now();
    put_metrics_started_at(&mut attr_ctx, t3);
    drop(pinned);
    assert_eq!(get_metrics_started_at(&attr_ctx), Some(t3));
    attr_ctx.get_mut_attributes().insert(
        ATTR_METRICS_STARTED_AT_MAP_KEY.to_owned(),
        Arc::new(123usize),
    );
    assert!(get_metrics_started_at(&attr_ctx).is_none());
    let t4: Instant = Instant::now();
    put_metrics_started_at(&mut attr_ctx, t4);
    assert_eq!(get_metrics_started_at(&attr_ctx), Some(t4));
}

#[test]
fn test_metrics_types_registry_large_histograms_and_poison_fallbacks() {
    let ctr_def: Counter = Counter::default();
    ctr_def.inc_by(5);
    assert_eq!(ctr_def.get(), 5u64);
    let gauge_def: Gauge = Gauge::default();
    gauge_def.inc();
    gauge_def.inc();
    gauge_def.dec();
    gauge_def.add(-5);
    assert_eq!(gauge_def.get(), -4i64);
    gauge_def.set(9);
    assert_eq!(gauge_def.get(), 9i64);
    let small_hist: Histogram = Histogram::new(&[1.0, f64::NAN, 0.1, 0.1, f64::INFINITY, 0.5]);
    small_hist.observe(f64::NAN);
    small_hist.observe(f64::INFINITY);
    for _ in 0..105usize {
        small_hist.observe(0.05);
    }
    small_hist.observe(2.0);
    assert_eq!(small_hist.count(), 106u64);
    assert!(small_hist.sum() > 7.0);
    let mut small_out: String = String::new();
    let small_tpl: &str = "# TYPE h histogram\nh_bucket{le=\"0.1\"} h_bucket{le=\"0.5\"} h_bucket{le=\"1\"} h_bucket{le=\"+Inf\"} h_sum h_count ";
    let small_off: [usize; 7] = [0, 38, 57, 74, 94, 100, 108];
    small_hist.write_prometheus_template(small_tpl, &small_off, 256, &mut small_out);
    assert!(small_out.contains("h_bucket{le=\"0.1\"} 105\n"));
    assert!(small_out.contains("h_bucket{le=\"0.5\"} 105\n"));
    assert!(small_out.contains("h_bucket{le=\"+Inf\"} 106\n"));
    let large_bounds: Vec<f64> = (1..=17usize).map(|i: usize| i as f64).collect();
    let large_hist: Histogram = Histogram::new(&large_bounds);
    large_hist.observe(f64::NAN);
    large_hist.observe(1.0);
    large_hist.observe(10.0);
    large_hist.observe(100.0);
    assert_eq!(large_hist.count(), 3u64);
    assert_eq!(large_hist.sum(), 111.0);
    let cfg: MetricsConfig = MetricsConfig::default()
        .with_endpoint("/prom")
        .with_namespace("ns")
        .with_bearer_token("tok");
    assert_eq!(cfg.get_endpoint(), "/prom");
    assert_eq!(cfg.get_namespace(), "ns");
    assert_eq!(cfg.get_bearer_token().as_deref(), Some("tok"));
    assert_eq!(cfg.get_bearer_token_ref(), Some("tok"));
    assert_eq!(MetricsConfig::default().get_bearer_token_ref(), None);
    let def_reg: MetricsRegistry = MetricsRegistry::default();
    let empty_prom: String = def_reg.render_prometheus();
    assert!(empty_prom.contains("hyperlane_http_requests_in_flight 0\n"));
    assert!(empty_prom.contains("hyperlane_http_request_duration_seconds_count 0\n"));
    let c1: Arc<Counter> = def_reg.register_counter("dup_c", "help");
    let c2: Arc<Counter> = def_reg.register_counter("dup_c", "help");
    assert!(Arc::ptr_eq(&c1, &c2));
    let g1: Arc<Gauge> = def_reg.register_gauge("dup_g", "help");
    let g2: Arc<Gauge> = def_reg.register_gauge("dup_g", "help");
    assert!(Arc::ptr_eq(&g1, &g2));
    let h1: Arc<Histogram> = def_reg.register_histogram("dup_h", "help", &large_bounds);
    let h2: Arc<Histogram> = def_reg.register_histogram("dup_h", "help", &large_bounds);
    assert!(Arc::ptr_eq(&h1, &h2));
    h1.observe(2.0);
    let with_small_custom: String = def_reg.render_prometheus();
    assert!(with_small_custom.contains("dup_h_count 1\n"));
    for code in [100usize, 200, 302, 404, 503, 600] {
        def_reg.record_request_start();
        def_reg.record_request_finish_nanos(code, 10, 500_000);
    }
    for code in [101usize, 204, 301, 400, 500, 99] {
        def_reg.record_request_start();
        def_reg.record_request_finish(code, 20, 0.0005);
    }
    def_reg.record_request_start();
    def_reg.record_request_finish(200, 1, -0.5);
    def_reg.record_request_start();
    def_reg.record_request_finish(200, 1, 2_000_000_000.0);
    def_reg.record_request_start();
    def_reg.record_request_finish(200, 1, f64::NAN);
    let reg_100: MetricsRegistry = MetricsRegistry::new("r100");
    for _ in 0..105usize {
        reg_100.record_request_start();
        reg_100.record_request_finish(200, 1, 0.0001);
    }
    let text_no_ovf: String = reg_100.render_prometheus();
    assert!(text_no_ovf.contains("r100_http_request_duration_seconds_bucket{le=\"0.001\"} 105\n"));
    assert!(text_no_ovf.contains("r100_http_request_duration_seconds_bucket{le=\"+Inf\"} 105\n"));
    reg_100.record_request_start();
    reg_100.record_request_finish(200, 1, 20.0);
    let text_with_ovf: String = reg_100.render_prometheus();
    assert!(text_with_ovf.contains("r100_http_request_duration_seconds_bucket{le=\"+Inf\"} 106\n"));
    let poisoned_reg: MetricsRegistry = MetricsRegistry::new("poison");
    let _: Arc<Counter> = poisoned_reg.register_counter("p_c", "h");
    let _: Arc<Gauge> = poisoned_reg.register_gauge("p_g", "h");
    let _: Arc<Histogram> = poisoned_reg.register_histogram("p_h", "h", &[0.1]);
    let p_clone_c: MetricsRegistry = poisoned_reg.clone();
    assert!(
        spawn(move || {
            if let Ok(_guard) = p_clone_c.inner.custom_counters.write() {
                panic!("poison counters");
            }
        })
        .join()
        .is_err()
    );
    let p_clone_g: MetricsRegistry = poisoned_reg.clone();
    assert!(
        spawn(move || {
            if let Ok(_guard) = p_clone_g.inner.custom_gauges.write() {
                panic!("poison gauges");
            }
        })
        .join()
        .is_err()
    );
    let p_clone_h: MetricsRegistry = poisoned_reg.clone();
    assert!(
        spawn(move || {
            if let Ok(_guard) = p_clone_h.inner.custom_histograms.write() {
                panic!("poison histograms");
            }
        })
        .join()
        .is_err()
    );
    let fallback_c: Arc<Counter> = poisoned_reg.register_counter("new_c", "h");
    fallback_c.inc();
    assert_eq!(fallback_c.get(), 1u64);
    let fallback_g: Arc<Gauge> = poisoned_reg.register_gauge("new_g", "h");
    fallback_g.set(3);
    assert_eq!(fallback_g.get(), 3i64);
    let fallback_h: Arc<Histogram> = poisoned_reg.register_histogram("new_h", "h", &[1.0]);
    fallback_h.observe(0.5);
    assert_eq!(fallback_h.count(), 1u64);
    let poisoned_prom: String = poisoned_reg.render_prometheus();
    assert!(poisoned_prom.contains("poison_http_requests_total"));
}

#[tokio::test]
async fn test_metrics_plugin_and_hooks_lifecycle() {
    assert!(MetricsPlugin::get().is_none());
    let (mut stream0, _client0): (Stream, TcpStream) = make_loopback_stream().await;
    let mut ctx0: Context = Context::default();
    assert_eq!(
        MetricsRequestHook::try_handle_sync(&mut stream0, &mut ctx0),
        Some(Status::Continue)
    );
    let req_hook0: MetricsRequestHook = MetricsRequestHook::new(&mut stream0, &mut ctx0).await;
    assert_eq!(
        req_hook0.handle(&mut stream0, &mut ctx0).await,
        Status::Continue
    );
    assert_eq!(
        MetricsResponseHook::try_handle_sync(&mut stream0, &mut ctx0),
        Some(Status::Continue)
    );
    let resp_hook0: MetricsResponseHook = MetricsResponseHook::new(&mut stream0, &mut ctx0).await;
    assert_eq!(
        resp_hook0.handle(&mut stream0, &mut ctx0).await,
        Status::Continue
    );
    let plugin: &'static MetricsPlugin = MetricsPlugin::init(
        MetricsConfig::default()
            .with_endpoint("/metrics")
            .with_namespace("app")
            .with_bearer_token("secret-token"),
    );
    assert!(MetricsPlugin::get().is_some());
    assert_eq!(plugin.get_config().get_endpoint(), "/metrics");
    let (mut stream1, _client1): (Stream, TcpStream) = make_loopback_stream().await;
    let mut normal_ctx: Context = Context::default();
    normal_ctx.get_mut_request().set_path("/hello".to_owned());
    assert_eq!(
        MetricsResponseHook::try_handle_sync(&mut stream1, &mut normal_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        MetricsRequestHook::try_handle_sync(&mut stream1, &mut normal_ctx),
        Some(Status::Continue)
    );
    assert!(get_metrics_started_at(&normal_ctx).is_some());
    let req_hook1: MetricsRequestHook =
        MetricsRequestHook::new(&mut stream1, &mut normal_ctx).await;
    assert_eq!(
        req_hook1.handle(&mut stream1, &mut normal_ctx).await,
        Status::Continue
    );
    normal_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body(b"hello");
    let resp_hook1: MetricsResponseHook =
        MetricsResponseHook::new(&mut stream1, &mut normal_ctx).await;
    assert_eq!(
        resp_hook1.handle(&mut stream1, &mut normal_ctx).await,
        Status::Continue
    );
    assert!(plugin.get_registry().total_http_requests() >= 1u64);
    let (mut stream_unauth, mut client_unauth): (Stream, TcpStream) = make_loopback_stream().await;
    let mut unauth_ctx: Context = Context::default();
    unauth_ctx.get_mut_request().set_path("/metrics".to_owned());
    assert_eq!(
        MetricsRequestHook::try_handle_sync(&mut stream_unauth, &mut unauth_ctx),
        None
    );
    let hook_unauth: MetricsRequestHook =
        MetricsRequestHook::new(&mut stream_unauth, &mut unauth_ctx).await;
    assert_eq!(
        hook_unauth
            .handle(&mut stream_unauth, &mut unauth_ctx)
            .await,
        Status::Reject
    );
    drop(stream_unauth);
    let mut unauth_buf: Vec<u8> = Vec::new();
    let _: usize = client_unauth.read_to_end(&mut unauth_buf).await.unwrap();
    let unauth_text: &str = from_utf8(&unauth_buf).unwrap();
    assert!(unauth_text.contains("401"));
    let (mut stream_get, mut client_get): (Stream, TcpStream) = make_loopback_stream().await;
    let mut get_ctx: Context = Context::default();
    get_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/metrics".to_owned())
        .get_mut_headers()
        .insert(
            AUTHORIZATION.to_owned(),
            VecDeque::from(["Bearer secret-token".to_owned()]),
        );
    let hook_get: MetricsRequestHook = MetricsRequestHook::new(&mut stream_get, &mut get_ctx).await;
    assert_eq!(
        hook_get.handle(&mut stream_get, &mut get_ctx).await,
        Status::Reject
    );
    drop(stream_get);
    let mut get_buf: Vec<u8> = Vec::new();
    let _: usize = client_get.read_to_end(&mut get_buf).await.unwrap();
    let get_text: &str = from_utf8(&get_buf).unwrap();
    assert!(get_text.contains("200"));
    assert!(get_text.contains("app_http_requests_total"));
    let (mut stream_head, mut client_head): (Stream, TcpStream) = make_loopback_stream().await;
    let mut head_ctx: Context = Context::default();
    head_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/metrics".to_owned())
        .get_mut_headers()
        .insert(
            AUTHORIZATION.to_owned(),
            VecDeque::from(["Bearer secret-token".to_owned()]),
        );
    let hook_head: MetricsRequestHook =
        MetricsRequestHook::new(&mut stream_head, &mut head_ctx).await;
    assert_eq!(
        hook_head.handle(&mut stream_head, &mut head_ctx).await,
        Status::Reject
    );
    drop(stream_head);
    let mut head_buf: Vec<u8> = Vec::new();
    let _: usize = client_head.read_to_end(&mut head_buf).await.unwrap();
    let head_text: &str = from_utf8(&head_buf).unwrap();
    assert!(head_text.contains("200"));
    assert!(!head_text.contains("app_http_requests_total"));
    let (mut stream_h2, _client_h2): (Stream, TcpStream) = make_loopback_stream().await;
    let mut h2_unauth: Context = Context::default();
    h2_unauth
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_path("/metrics".to_owned());
    let hook_h2_unauth: MetricsRequestHook =
        MetricsRequestHook::new(&mut stream_h2, &mut h2_unauth).await;
    assert_eq!(
        hook_h2_unauth.handle(&mut stream_h2, &mut h2_unauth).await,
        Status::Reject
    );
    let mut h2_get: Context = Context::default();
    h2_get
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_method(Method::Get)
        .set_path("/metrics".to_owned())
        .get_mut_headers()
        .insert(
            AUTHORIZATION.to_owned(),
            VecDeque::from(["Bearer secret-token".to_owned()]),
        );
    let hook_h2_get: MetricsRequestHook =
        MetricsRequestHook::new(&mut stream_h2, &mut h2_get).await;
    assert_eq!(
        hook_h2_get.handle(&mut stream_h2, &mut h2_get).await,
        Status::Reject
    );
    let mut h2_head: Context = Context::default();
    h2_head
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_method(Method::Head)
        .set_path("/metrics".to_owned())
        .get_mut_headers()
        .insert(
            AUTHORIZATION.to_owned(),
            VecDeque::from(["Bearer secret-token".to_owned()]),
        );
    let hook_h2_head: MetricsRequestHook =
        MetricsRequestHook::new(&mut stream_h2, &mut h2_head).await;
    assert_eq!(
        hook_h2_head.handle(&mut stream_h2, &mut h2_head).await,
        Status::Reject
    );
    return_metrics_wire_buf(String::with_capacity(METRICS_WIRE_POOL_MAX_CAP + 1));
    let mut m_pooled: Vec<String> = Vec::new();
    for _ in 0..(METRICS_WIRE_POOL_MAX_BUFS + 2) {
        m_pooled.push(take_metrics_wire_buf(64));
    }
    for b in m_pooled {
        return_metrics_wire_buf(b);
    }
    let m_reused: String = take_metrics_wire_buf(64);
    return_metrics_wire_buf(m_reused);

    assert!(constant_time_eq(b"0123456789abcdef", b"0123456789abcdef"));
    assert!(constant_time_eq(
        b"0123456789abcdef012345",
        b"0123456789abcdef012345"
    ));
    assert!(!constant_time_eq(
        b"0123456789abcdef012345",
        b"0123456789abcdef01234X"
    ));
    assert!(constant_time_eq(
        b"0123456789abcdef0123456789abcdef",
        b"0123456789abcdef0123456789abcdef"
    ));
    assert!(!constant_time_eq(
        b"0123456789abcdef0123456789abcdef",
        b"0123456789abcdef0123456789abcdeX"
    ));

    let mut req_large: Request = Request::default();
    for i in 0..9usize {
        req_large
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["v".to_owned()]));
    }
    assert!(request_header_back(&req_large, AUTHORIZATION).is_none());
    req_large.get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from(["Bearer t".to_owned()]),
    );
    assert_eq!(
        request_header_back(&req_large, AUTHORIZATION),
        Some("Bearer t")
    );

    let mut req_small_miss: Request = Request::default();
    req_small_miss
        .get_mut_headers()
        .insert("x-other".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(request_header_back(&req_small_miss, AUTHORIZATION).is_none());

    let mut ctx_small_miss: Context = Context::default();
    ctx_small_miss.set_attribute("other", 1usize);
    ctx_small_miss.get_mut_attributes().insert(
        "z".repeat(ATTR_METRICS_STARTED_AT_MAP_KEY.len()),
        Arc::new(1u8),
    );
    assert!(get_metrics_started_at(&ctx_small_miss).is_none());
    put_metrics_started_at(&mut ctx_small_miss, Instant::now());
    assert!(get_metrics_started_at(&ctx_small_miss).is_some());
    let extra_reg: MetricsRegistry = MetricsRegistry::new("extra");
    extra_reg.record_request_start();
    extra_reg.record_request_finish_nanos(200, 0, 0);
    extra_reg.record_request_start();
    extra_reg.record_request_finish_nanos(200, 128, 500_000);
    extra_reg.record_request_start();
    extra_reg.record_request_finish_nanos(200, 256, 50_000_000);
    extra_reg.record_request_start();
    extra_reg.record_request_finish_nanos(200, 512, 5_000_000_000);
    extra_reg.record_request_start();
    extra_reg.record_request_finish(200, 10, 1.0e12_f64);
    let prom_extra: String = extra_reg.render_prometheus();
    assert!(prom_extra.contains("http_request_duration_seconds_sum"));
    let mut small_prom_buf: String = String::new();
    extra_reg.render_prometheus_into(&mut small_prom_buf);
    assert!(small_prom_buf.contains("http_request_duration_seconds_sum"));

    let mut ctx_large: Context = Context::default();
    for i in 0..20usize {
        ctx_large.set_attribute(format!("k_{i}"), i);
    }
    assert!(get_metrics_started_at(&ctx_large).is_none());
    put_metrics_started_at(&mut ctx_large, Instant::now());
    put_metrics_started_at(&mut ctx_large, Instant::now());
    assert!(get_metrics_started_at(&ctx_large).is_some());

    let mut req_same_len: Request = Request::default();
    req_same_len
        .get_mut_headers()
        .insert("x-abcdefghijk".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(request_header_back(&req_same_len, AUTHORIZATION).is_none());

    let mut sum_out: String = String::new();
    push_duration_sum_nl(0, 0, &mut sum_out);
    push_duration_sum_nl(2_000_000_000, 0, &mut sum_out);
    push_duration_sum_nl(1_230_000_000, 0, &mut sum_out);
    push_duration_sum_nl(5, 0, &mut sum_out);
    push_duration_sum_nl(1_000_000, 1.5_f64.to_bits(), &mut sum_out);
    assert!(sum_out.contains("0\n"));
    assert!(sum_out.contains("2\n"));
    assert!(sum_out.contains("1.23\n"));
    assert!(sum_out.contains("0.000000005\n"));

    let mut req_big: Request = Request::default();
    for i in 0..24usize {
        req_big
            .get_mut_headers()
            .insert(format!("x-m-{i}"), VecDeque::from(["v".to_owned()]));
    }
    assert_eq!(request_header_back(&req_big, "x-m-5"), Some("v"));
    assert_eq!(request_header_back(&req_big, "x-missing"), None);

    let reg_w19: MetricsRegistry = MetricsRegistry::new("w19");
    reg_w19.record_request_finish(200, 10, 0.001);
    let empty_h: Arc<Histogram> = reg_w19.register_histogram("empty_h", "empty", &[]);
    empty_h.observe(0.5);
    let big_bounds: Vec<f64> = (1..=36usize).map(|i: usize| i as f64).collect();
    let big_h: Arc<Histogram> = reg_w19.register_histogram("big_h", "big", &big_bounds);
    big_h.observe(3.5);
    let rendered_w19: String = reg_w19.render_prometheus();
    assert!(rendered_w19.contains("w19_http_requests_in_flight -1\n"));
    assert!(rendered_w19.contains("empty_h_count 1\n"));
    assert!(rendered_w19.contains("big_h_count 1\n"));
}
