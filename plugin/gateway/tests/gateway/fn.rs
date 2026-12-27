use super::*;

#[test]
fn test_gateway_prefix_boundary_hop_by_hop_and_weighted_selection() {
    assert!(GatewayPlugin::path_matches_prefix("/api", "/api"));
    assert!(GatewayPlugin::path_matches_prefix("/api/v1/users", "/api"));
    assert!(!GatewayPlugin::path_matches_prefix("/apiv2/users", "/api"));
    assert_eq!(
        GatewayPlugin::build_upstream_url(
            "http://127.0.0.1:9000",
            "/api/users",
            "a=1",
            "/api",
            true
        ),
        "http://127.0.0.1:9000/users?a=1"
    );
    assert_eq!(
        GatewayPlugin::build_upstream_url("http://127.0.0.1:9000", "/api", "", "/api", true),
        "http://127.0.0.1:9000/"
    );
    let extra: HashSet<String> = HashSet::from(["x-internal-hop".to_owned()]);
    assert!(GatewayPlugin::is_hop_by_hop_header("Connection", &extra));
    assert!(GatewayPlugin::is_hop_by_hop_header(
        "Transfer-Encoding",
        &extra
    ));
    assert!(GatewayPlugin::is_hop_by_hop_header(
        "X-Internal-Hop",
        &extra
    ));
    assert!(!GatewayPlugin::is_hop_by_hop_header("X-Request-Id", &extra));
    let mut route: GatewayRoute = GatewayRoute::new(
        "/svc",
        vec![
            UpstreamTarget::new("http://u1.local").with_weight(2),
            UpstreamTarget::new("http://u2.local").with_weight(1),
        ],
    );
    route.set_strategy(LoadBalanceStrategy::WeightedRoundRobin);
    let mut cfg: GatewayConfig = GatewayConfig::default();
    cfg.set_routes(vec![route]);
    let runtime: GatewayRuntime = GatewayRuntime::new(cfg);
    let picks: Vec<String> = (0..3usize)
        .map(|_: usize| runtime.select_target_url(None, "/svc/ping").unwrap())
        .collect();
    assert_eq!(
        picks,
        vec!["http://u1.local", "http://u1.local", "http://u2.local"]
    );
}

#[tokio::test]
async fn test_gateway_end_to_end_forward_rate_limit_and_circuit_breaker() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server: task::JoinHandle<()> = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf: [u8; 1024] = [0u8; 1024];
                let n: usize = stream.read(&mut buf).await.unwrap_or(0);
                let req_str: String = String::from_utf8_lossy(&buf[..n]).into_owned();
                let resp_body: String = if req_str.starts_with("GET /hello") {
                    "proxied-ok".to_owned()
                } else {
                    "unexpected".to_owned()
                };
                let wire: String = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\nX-Backend: up\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _: Result<(), Error> = stream.write_all(wire.as_bytes()).await;
            });
        }
    });
    let mut route: GatewayRoute =
        GatewayRoute::new("/api", vec![UpstreamTarget::new(format!("http://{addr}"))]);
    route
        .set_strip_prefix(true)
        .set_rate_limit(Some(RateLimitConfig {
            requests_per_second: 1,
            burst: 1,
        }));
    let dead_route: GatewayRoute =
        GatewayRoute::new("/dead", vec![UpstreamTarget::new("http://127.0.0.1:1")]);
    let mut cfg: GatewayConfig = GatewayConfig::default();
    cfg.set_routes(vec![route, dead_route])
        .set_circuit_failure_threshold(1)
        .set_circuit_reset_ms(5_000);
    let runtime: GatewayRuntime = GatewayRuntime::new(cfg);
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Get)
        .set_path("/api/hello".to_owned());
    ctx.get_mut_request()
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["gateway.test".to_owned()]));
    ctx.get_mut_request().get_mut_headers().insert(
        CONNECTION.to_owned(),
        VecDeque::from(["keep-alive, x-secret-hop".to_owned()]),
    );
    ctx.get_mut_request().get_mut_headers().insert(
        "x-secret-hop".to_owned(),
        VecDeque::from(["drop-me".to_owned()]),
    );
    assert!(runtime.forward(&mut ctx, Some("10.0.0.5")).await);
    assert_eq!(ctx.get_response().get_status_code(), 200usize);
    assert_eq!(ctx.get_response().get_body().as_slice(), b"proxied-ok");
    assert_eq!(
        ctx.get_response()
            .try_get_header_back("x-backend")
            .as_deref(),
        Some("up")
    );
    let mut limited_ctx: Context = Context::default();
    limited_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/api/hello".to_owned());
    assert!(runtime.forward(&mut limited_ctx, None).await);
    assert_eq!(
        limited_ctx.get_response().get_status_code(),
        HttpStatus::TooManyRequests.code()
    );
    let mut dead_ctx1: Context = Context::default();
    dead_ctx1
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/dead/ping".to_owned());
    assert!(runtime.forward(&mut dead_ctx1, None).await);
    assert_eq!(
        dead_ctx1.get_response().get_status_code(),
        HttpStatus::BadGateway.code()
    );
    let mut dead_ctx2: Context = Context::default();
    dead_ctx2
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/dead/ping".to_owned());
    assert!(runtime.forward(&mut dead_ctx2, None).await);
    assert_eq!(
        dead_ctx2.get_response().get_status_code(),
        HttpStatus::ServiceUnavailable.code()
    );
    server.abort();
}

#[test]
fn test_gateway_segment_indexed_routing_for_many_routes() {
    let mut cfg: GatewayConfig = GatewayConfig::default();
    cfg.set_routes(vec![
        GatewayRoute::new("/", vec![UpstreamTarget::new("http://root.local")]),
        GatewayRoute::new("/alpha", vec![UpstreamTarget::new("http://alpha.local")]),
        GatewayRoute::new(
            "/alpha/v2",
            vec![UpstreamTarget::new("http://alpha-v2.local")],
        ),
        GatewayRoute::new("/beta", vec![UpstreamTarget::new("http://beta.local")]),
        GatewayRoute::new("/gamma", vec![UpstreamTarget::new("http://gamma.local")]),
        GatewayRoute::new("/delta", vec![UpstreamTarget::new("http://delta.local")]),
    ]);
    let runtime: GatewayRuntime = GatewayRuntime::new(cfg);
    assert_eq!(
        runtime
            .select_target_url(None, "/alpha/v2/items")
            .as_deref(),
        Some("http://alpha-v2.local")
    );
    assert_eq!(
        runtime.select_target_url(None, "/alpha/items").as_deref(),
        Some("http://alpha.local")
    );
    assert_eq!(
        runtime.select_target_url(None, "/alphabet").as_deref(),
        Some("http://root.local")
    );
    assert_eq!(
        runtime.select_target_url(None, "/gamma/ping").as_deref(),
        Some("http://gamma.local")
    );
    assert_eq!(
        runtime.select_target_url(None, "/other").as_deref(),
        Some("http://root.local")
    );
}

#[test]
fn test_gateway_fn_helpers_and_edge_cases() {
    let empty_req: Request = Request::default();
    assert_eq!(request_header_back(&empty_req, HOST), None);
    let mut req: Request = Request::default();
    req.get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["a.test".to_owned()]));
    assert_eq!(request_header_back(&req, HOST), Some("a.test"));
    assert_eq!(request_header_back(&req, "x-missing"), None);
    assert_eq!(first_path_segment(""), "");
    assert_eq!(first_path_segment("/"), "");
    assert_eq!(first_path_segment("/api/v1"), "api");
    assert_eq!(first_path_segment("api/v1"), "api");
    assert_eq!(normalize_prefix(""), "/");
    assert_eq!(normalize_prefix("   "), "/");
    assert_eq!(normalize_prefix("/"), "/");
    assert_eq!(normalize_prefix("api/"), "/api");
    assert_eq!(normalize_prefix("/api/v1/"), "/api/v1");
    assert!(GatewayPlugin::path_matches_prefix("/anything", "/"));
    assert!(GatewayPlugin::path_matches_prefix("a", "a"));
    assert!(!GatewayPlugin::path_matches_prefix("/a", "/api"));
    assert!(!GatewayPlugin::path_matches_prefix("/apx", "/api"));
    assert!(!GatewayPlugin::path_matches_prefix("/xpi", "/api"));
    assert!(GatewayPlugin::path_matches_prefix("/a", ""));
    assert_eq!(
        GatewayPlugin::build_upstream_url("http://u", "/x", "", "/", true),
        "http://u/x"
    );
    assert_eq!(
        GatewayPlugin::build_upstream_url("http://u", "", "", "/api", false),
        "http://u/"
    );
    assert_eq!(
        GatewayPlugin::build_upstream_url("http://u", "/api/x", "", "/api", false),
        "http://u/api/x"
    );
    let mut qreq: Request = Request::default();
    qreq.set_path("/api".to_owned());
    assert_eq!(
        build_upstream_url_from_request("http://u", &qreq, "/api", true),
        "http://u/"
    );
    qreq.set_path("".to_owned());
    assert_eq!(
        build_upstream_url_from_request("http://u", &qreq, "/", true),
        "http://u/"
    );
    qreq.set_path("/api/items".to_owned());
    qreq.get_mut_querys()
        .insert("flag".to_owned(), VecDeque::from(["".to_owned()]));
    qreq.get_mut_querys().insert(
        "k".to_owned(),
        VecDeque::from(["1".to_owned(), "2".to_owned()]),
    );
    let with_q: String = build_upstream_url_from_request("http://u", &qreq, "/api", false);
    assert!(with_q.starts_with("http://u/api/items?"));
    assert!(with_q.contains("flag"));
    assert!(with_q.contains("k=1"));
    assert!(with_q.contains("k=2"));
    let empty_extra: HashSet<String> = HashSet::new();
    assert!(GatewayPlugin::is_hop_by_hop_header("TE", &empty_extra));
    assert!(GatewayPlugin::is_hop_by_hop_header("Upgrade", &empty_extra));
    assert!(GatewayPlugin::is_hop_by_hop_header("Trailer", &empty_extra));
    assert!(!GatewayPlugin::is_hop_by_hop_header(
        "abcdefg",
        &empty_extra
    ));
    assert!(GatewayPlugin::is_hop_by_hop_header(
        "Connection",
        &empty_extra
    ));
    assert!(GatewayPlugin::is_hop_by_hop_header(
        "Keep-Alive",
        &empty_extra
    ));
    assert!(!GatewayPlugin::is_hop_by_hop_header(
        "0123456789",
        &empty_extra
    ));
    assert!(GatewayPlugin::is_hop_by_hop_header(
        "Proxy-Connection",
        &empty_extra
    ));
    assert!(GatewayPlugin::is_hop_by_hop_header(
        "Transfer-Encoding",
        &empty_extra
    ));
    assert!(GatewayPlugin::is_hop_by_hop_header(
        "Proxy-Authenticate",
        &empty_extra
    ));
    assert!(GatewayPlugin::is_hop_by_hop_header(
        "Proxy-Authorization",
        &empty_extra
    ));
    assert!(!GatewayPlugin::is_hop_by_hop_header(
        "x-other",
        &empty_extra
    ));
    let extra: HashSet<String> = HashSet::from(["x-hop".to_owned()]);
    assert!(GatewayPlugin::is_hop_by_hop_header("x-hop", &extra));
    assert!(!GatewayPlugin::is_hop_by_hop_header("x-miss", &extra));
    assert!(GatewayPlugin::is_hop_by_hop_header("X-Hop", &extra));
    assert!(!GatewayPlugin::is_hop_by_hop_header("X-Miss", &extra));
    let mut tokens: HashSet<String> = HashSet::new();
    collect_custom_connection_tokens(", , keep-alive, close, X-Custom-Hop", &mut tokens);
    assert!(tokens.contains("x-custom-hop"));
    assert_eq!(tokens.len(), 1usize);
    let mut resp_hdrs: HashMapXxHash3_64<String, String> =
        HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    assert!(extract_response_connection_tokens(&resp_hdrs).is_empty());
    resp_hdrs.insert(CONNECTION.to_owned(), "close, x-resp-hop".to_owned());
    let resp_tokens: HashSet<String> = extract_response_connection_tokens(&resp_hdrs);
    assert!(resp_tokens.contains("x-resp-hop"));
}

#[test]
fn test_gateway_builders_fast_mod_stack_ip_and_token_bucket() {
    let rl: RateLimitConfig = RateLimitConfig::new(100, 10);
    assert_eq!(rl.get_requests_per_second(), 100u64);
    assert_eq!(rl.get_burst(), 10u64);
    let built_route: GatewayRoute =
        GatewayRoute::new("/built", vec![UpstreamTarget::new("http://u1.local")])
            .with_strip_prefix(true)
            .with_strategy(LoadBalanceStrategy::LeastConnections)
            .with_rate_limit(rl);
    assert!(built_route.get_strip_prefix());
    assert_eq!(
        built_route.get_strategy(),
        LoadBalanceStrategy::LeastConnections
    );
    assert_eq!(built_route.get_rate_limit(), Some(rl));
    let mod_pow2: FastModU64 = FastModU64::new(4);
    assert_eq!(mod_pow2.rem(11), 3usize);
    let mod_three: FastModU64 = FastModU64::new(3);
    assert_eq!(mod_three.rem(11), 2usize);
    let mod_max: FastModU64 = FastModU64::new(usize::MAX);
    assert_eq!(mod_max.rem(12345), 12345usize);
    let mut stack_v4: StackIpFmt = StackIpFmt::from_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 12, 1)));
    assert_eq!(stack_v4.as_str(), "127.0.12.1");
    let stack_v6: StackIpFmt = StackIpFmt::from_ip(IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(stack_v6.as_str(), "::1");
    let overflow_text: String = "a".repeat(GATEWAY_PEER_IP_STACK_CAP + 8);
    assert!(stack_v4.write_str(&overflow_text).is_err());
    let bucket: Arc<TokenBucket> = Arc::new(TokenBucket::new(RateLimitConfig::new(
        1_000_000_000,
        1_000_000,
    )));
    let mut handles: Vec<thread::JoinHandle<()>> = Vec::new();
    for _ in 0..8usize {
        let shared: Arc<TokenBucket> = Arc::clone(&bucket);
        let handle: thread::JoinHandle<()> = thread::spawn(move || {
            for _ in 0..4_000usize {
                let _: bool = shared.try_acquire();
            }
        });
        handles.push(handle);
    }
    for handle in handles {
        handle.join().unwrap();
    }
    let upstream: UpstreamRuntime = UpstreamRuntime {
        base_url: "http://node.local".to_owned(),
        weight: 1,
        active_conns: AtomicUsize::new(0),
        consecutive_failures: AtomicU32::new(0),
        open_until_ms: AtomicU64::new(0),
    };
    upstream.record_failure(0, 5_000);
    assert_eq!(upstream.open_until_ms.load(Ordering::Relaxed), 0u64);
    upstream.record_failure(3, 5_000);
    assert_eq!(upstream.open_until_ms.load(Ordering::Relaxed), 0u64);
    upstream.record_failure(3, 5_000);
    assert_ne!(upstream.open_until_ms.load(Ordering::Relaxed), 0u64);
    let mut cache: Option<u64> = None;
    assert!(!upstream.is_available_lazy(&mut cache));
    upstream.record_success();
    assert_eq!(upstream.consecutive_failures.load(Ordering::Relaxed), 0u32);
    assert_eq!(upstream.open_until_ms.load(Ordering::Relaxed), 0u64);
    upstream.record_failure(1, 0);
    let mut probe_cache: Option<u64> = None;
    assert!(upstream.is_available_lazy(&mut probe_cache));
}

#[test]
fn test_gateway_load_balancers_all_strategies_and_circuit_fallbacks() {
    let empty_wrr: GatewayRoute = GatewayRoute::new("/empty", Vec::new())
        .with_strategy(LoadBalanceStrategy::WeightedRoundRobin);
    let rr_route: GatewayRoute = GatewayRoute::new(
        "/rr",
        vec![
            UpstreamTarget::new("http://rr0.local"),
            UpstreamTarget::new("http://rr1.local"),
            UpstreamTarget::new("http://rr2.local"),
        ],
    );
    let lc_route: GatewayRoute = GatewayRoute::new(
        "/lc",
        vec![
            UpstreamTarget::new("http://lc0.local"),
            UpstreamTarget::new("http://lc1.local"),
            UpstreamTarget::new("http://lc2.local"),
        ],
    )
    .with_strategy(LoadBalanceStrategy::LeastConnections);
    let wrr_large: GatewayRoute = GatewayRoute::new(
        "/wrr-large",
        vec![
            UpstreamTarget::new("http://w0.local").with_weight(200),
            UpstreamTarget::new("http://w1.local").with_weight(100),
        ],
    )
    .with_strategy(LoadBalanceStrategy::WeightedRoundRobin);
    let wrr_ring: GatewayRoute = GatewayRoute::new(
        "/wrr-ring",
        vec![
            UpstreamTarget::new("http://r0.local").with_weight(1),
            UpstreamTarget::new("http://r1.local").with_weight(1),
        ],
    )
    .with_strategy(LoadBalanceStrategy::WeightedRoundRobin);
    let p2c_route: GatewayRoute = GatewayRoute::new(
        "/p2c",
        vec![
            UpstreamTarget::new("http://p0.local"),
            UpstreamTarget::new("http://p1.local"),
            UpstreamTarget::new("http://p2.local"),
        ],
    )
    .with_strategy(LoadBalanceStrategy::PowerOfTwoChoices);
    let mut cfg: GatewayConfig = GatewayConfig::default();
    cfg.set_routes(vec![
        empty_wrr, rr_route, lc_route, wrr_large, wrr_ring, p2c_route,
    ]);
    let runtime: GatewayRuntime = GatewayRuntime::new(cfg);
    assert_eq!(runtime.select_target_url(None, "/empty/x"), None);
    let rr: &CompiledRoute = runtime.match_route(None, "/rr/x").unwrap();
    assert_eq!(
        rr.select_upstream_ref().unwrap().base_url,
        "http://rr0.local"
    );
    let far_future: u64 = gateway_now_ms().saturating_add(60_000);
    rr.upstreams[1]
        .open_until_ms
        .store(far_future, Ordering::Relaxed);
    assert_eq!(
        rr.select_upstream_ref().unwrap().base_url,
        "http://rr2.local"
    );
    rr.upstreams[2]
        .open_until_ms
        .store(far_future, Ordering::Relaxed);
    assert_eq!(
        rr.select_upstream_ref().unwrap().base_url,
        "http://rr0.local"
    );
    rr.upstreams[0]
        .open_until_ms
        .store(far_future, Ordering::Relaxed);
    assert!(rr.select_upstream_ref().is_none());
    let lc: &CompiledRoute = runtime.match_route(None, "/lc/x").unwrap();
    lc.upstreams[0].active_conns.store(5, Ordering::Relaxed);
    lc.upstreams[1].active_conns.store(2, Ordering::Relaxed);
    lc.upstreams[2].active_conns.store(7, Ordering::Relaxed);
    assert_eq!(
        lc.select_upstream_ref().unwrap().base_url,
        "http://lc1.local"
    );
    lc.upstreams[1]
        .open_until_ms
        .store(far_future, Ordering::Relaxed);
    assert_eq!(
        lc.select_upstream_ref().unwrap().base_url,
        "http://lc0.local"
    );
    lc.upstreams[0]
        .open_until_ms
        .store(far_future, Ordering::Relaxed);
    lc.upstreams[2]
        .open_until_ms
        .store(far_future, Ordering::Relaxed);
    assert!(lc.select_upstream_ref().is_none());
    let wrr_l: &CompiledRoute = runtime.match_route(None, "/wrr-large/x").unwrap();
    wrr_l.cursor.store(0, Ordering::Relaxed);
    assert_eq!(
        wrr_l.select_upstream_ref().unwrap().base_url,
        "http://w0.local"
    );
    wrr_l.cursor.store(250, Ordering::Relaxed);
    assert_eq!(
        wrr_l.select_upstream_ref().unwrap().base_url,
        "http://w1.local"
    );
    wrr_l.upstreams[0]
        .open_until_ms
        .store(far_future, Ordering::Relaxed);
    assert_eq!(
        wrr_l.select_upstream_ref().unwrap().base_url,
        "http://w1.local"
    );
    wrr_l.upstreams[1]
        .open_until_ms
        .store(far_future, Ordering::Relaxed);
    assert!(wrr_l.select_upstream_ref().is_none());
    let wrr_r: &CompiledRoute = runtime.match_route(None, "/wrr-ring/x").unwrap();
    wrr_r.upstreams[0]
        .open_until_ms
        .store(far_future, Ordering::Relaxed);
    wrr_r.cursor.store(0, Ordering::Relaxed);
    assert_eq!(
        wrr_r.select_upstream_ref().unwrap().base_url,
        "http://r1.local"
    );
    let p2c: &CompiledRoute = runtime.match_route(None, "/p2c/x").unwrap();
    p2c.upstreams[0].active_conns.store(10, Ordering::Relaxed);
    p2c.upstreams[1].active_conns.store(2, Ordering::Relaxed);
    p2c.upstreams[2].active_conns.store(6, Ordering::Relaxed);
    for _ in 0..16usize {
        assert!(p2c.select_upstream_ref().is_some());
    }
    p2c.upstreams[0]
        .open_until_ms
        .store(far_future, Ordering::Relaxed);
    for _ in 0..16usize {
        let picked: &UpstreamRuntime = p2c.select_upstream_ref().unwrap();
        assert_ne!(picked.base_url, "http://p0.local");
    }
    p2c.upstreams[1]
        .open_until_ms
        .store(far_future, Ordering::Relaxed);
    for _ in 0..16usize {
        assert_eq!(
            p2c.select_upstream_ref().unwrap().base_url,
            "http://p2.local"
        );
    }
    p2c.upstreams[2]
        .open_until_ms
        .store(far_future, Ordering::Relaxed);
    assert!(p2c.select_upstream_ref().is_none());
    let huge_upstreams: Vec<UpstreamTarget> =
        vec![UpstreamTarget::new("http://u.local"); usize::from(u16::MAX) + 1];
    let mut huge_cfg: GatewayConfig = GatewayConfig::default();
    huge_cfg.set_routes(vec![
        GatewayRoute::new("/huge", huge_upstreams)
            .with_strategy(LoadBalanceStrategy::WeightedRoundRobin),
    ]);
    let huge_rt: GatewayRuntime = GatewayRuntime::new(huge_cfg);
    assert!(
        huge_rt
            .match_route(None, "/huge")
            .unwrap()
            .weighted_ring
            .is_empty()
    );
}

#[tokio::test]
async fn test_gateway_route_matching_host_linear_and_indexed() {
    let empty_rt: GatewayRuntime = GatewayRuntime::new(GatewayConfig::default());
    assert!(empty_rt.match_route(None, "/any").is_none());
    let mut empty_ctx: Context = Context::default();
    empty_ctx.get_mut_request().set_path("/any".to_owned());
    assert!(!empty_rt.forward(&mut empty_ctx, None).await);
    let mut r_host: GatewayRoute =
        GatewayRoute::new("/api", vec![UpstreamTarget::new("http://host.local")]);
    r_host.set_host(Some("  api.test  ".to_owned()));
    let mut r_blank_host: GatewayRoute =
        GatewayRoute::new("/open", vec![UpstreamTarget::new("http://open.local")]);
    r_blank_host.set_host(Some("   ".to_owned()));
    let mut linear_cfg: GatewayConfig = GatewayConfig::default();
    linear_cfg.set_routes(vec![r_host, r_blank_host]);
    let linear_rt: GatewayRuntime = GatewayRuntime::new(linear_cfg);
    assert_eq!(
        linear_rt
            .select_target_url(Some("API.TEST"), "/api/v1")
            .as_deref(),
        Some("http://host.local")
    );
    assert_eq!(
        linear_rt.select_target_url(Some("other.test"), "/api/v1"),
        None
    );
    assert_eq!(linear_rt.select_target_url(None, "/api/v1"), None);
    assert_eq!(linear_rt.select_target_url(None, "/missing"), None);
    let mut host_ctx: Context = Context::default();
    host_ctx.get_mut_request().set_path("/api/v1".to_owned());
    host_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["api.test".to_owned()]));
    assert!(linear_rt.match_route_for_ctx(&host_ctx).is_some());
    let mut seg_host: GatewayRoute =
        GatewayRoute::new("/alpha/v2", vec![UpstreamTarget::new("http://av2.local")]);
    seg_host.set_host(Some("alpha.test".to_owned()));
    let mut root_host: GatewayRoute =
        GatewayRoute::new("/", vec![UpstreamTarget::new("http://root-host.local")]);
    root_host.set_host(Some("root.test".to_owned()));
    let mut idx_cfg: GatewayConfig = GatewayConfig::default();
    idx_cfg.set_routes(vec![
        seg_host,
        GatewayRoute::new("/beta", vec![UpstreamTarget::new("http://b.local")]),
        GatewayRoute::new("/gamma", vec![UpstreamTarget::new("http://g.local")]),
        GatewayRoute::new("/delta", vec![UpstreamTarget::new("http://d.local")]),
        root_host,
    ]);
    let idx_rt: GatewayRuntime = GatewayRuntime::new(idx_cfg);
    assert_eq!(
        idx_rt
            .select_target_url(Some("alpha.test"), "/alpha/v2/item")
            .as_deref(),
        Some("http://av2.local")
    );
    assert_eq!(
        idx_rt.select_target_url(Some("wrong.test"), "/alpha/v2/item"),
        None
    );
    assert_eq!(
        idx_rt.select_target_url(Some("alpha.test"), "/alpha/v1"),
        None
    );
    assert_eq!(
        idx_rt.select_target_url(Some("root.test"), "/").as_deref(),
        Some("http://root-host.local")
    );
    assert_eq!(idx_rt.select_target_url(Some("wrong.test"), "/"), None);
}

#[tokio::test]
async fn test_gateway_forward_headers_interceptors_http2_active_conns_and_outcomes() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server: task::JoinHandle<()> = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf: [u8; 2048] = [0u8; 2048];
                let n: usize = stream.read(&mut buf).await.unwrap_or(0);
                let req_str: String = String::from_utf8_lossy(&buf[..n]).into_owned();
                let wire: String = if req_str.contains("/fail503") {
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndown".to_owned()
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Resp-Hdr-14c: kept\r\nConnection: keep-alive, x-resp-hop\r\nx-resp-hop: drop\r\n\r\nok".to_owned()
                };
                let _: Result<(), Error> = stream.write_all(wire.as_bytes()).await;
            });
        }
    });
    let base: String = format!("http://{addr}");
    let lc_route: GatewayRoute = GatewayRoute::new("/lc", vec![UpstreamTarget::new(base.clone())])
        .with_strategy(LoadBalanceStrategy::LeastConnections);
    let mut h2_route: GatewayRoute =
        GatewayRoute::new("/h2", vec![UpstreamTarget::new(base.clone())]);
    h2_route.set_use_http2(true);
    let rr_route: GatewayRoute = GatewayRoute::new("/rr", vec![UpstreamTarget::new(base)]);
    let mut cfg: GatewayConfig = GatewayConfig::default();
    cfg.set_routes(vec![lc_route, h2_route, rr_route])
        .set_max_body_size(8)
        .set_circuit_failure_threshold(2)
        .set_circuit_reset_ms(5_000);
    let runtime: GatewayRuntime =
        GatewayRuntime::new(cfg.clone()).with_interceptor(DefaultGatewayInterceptor);
    let mut too_big: Context = Context::default();
    too_big
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/lc/big".to_owned())
        .set_body(b"0123456789".to_vec());
    assert!(runtime.forward(&mut too_big, None).await);
    assert_eq!(
        too_big.get_response().get_status_code(),
        HttpStatus::PayloadTooLarge.code()
    );
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Post)
        .set_path("/lc/ok".to_owned())
        .set_body(b"hi".to_vec());
    ctx.get_mut_request()
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["edge.test".to_owned()]));
    ctx.get_mut_request()
        .get_mut_headers()
        .insert("x-id".to_owned(), VecDeque::from(["1".to_owned()]));
    ctx.get_mut_request().get_mut_headers().insert(
        "content-length".to_owned(),
        VecDeque::from(["2".to_owned()]),
    );
    ctx.get_mut_request().get_mut_headers().insert(
        "x-custom-14chr".to_owned(),
        VecDeque::from(["val".to_owned()]),
    );
    ctx.get_mut_request()
        .get_mut_headers()
        .insert("x-empty-hdr".to_owned(), VecDeque::new());
    ctx.get_mut_request()
        .get_mut_headers()
        .insert("X-Upper-Hdr".to_owned(), VecDeque::from(["up".to_owned()]));
    let mut long_extra: HashSet<String> = HashSet::new();
    let _: bool = long_extra.insert(
        "x-very-long-hop-header-name-exceeding-sixty-four-bytes-in-total-length-test".to_owned(),
    );
    assert!(GatewayPlugin::is_hop_by_hop_header(
        "X-Very-Long-Hop-Header-Name-Exceeding-Sixty-Four-Bytes-In-Total-Length-Test",
        &long_extra
    ));
    ctx.get_mut_request().get_mut_headers().insert(
        HEADER_X_FORWARDED_HOST.to_owned(),
        VecDeque::from(["orig.test".to_owned()]),
    );
    ctx.get_mut_request().get_mut_headers().insert(
        HEADER_X_FORWARDED_PROTO.to_owned(),
        VecDeque::from(["https".to_owned()]),
    );
    ctx.get_mut_request().get_mut_headers().insert(
        HEADER_X_FORWARDED_FOR.to_owned(),
        VecDeque::from(["".to_owned()]),
    );
    assert!(runtime.forward(&mut ctx, Some("10.0.0.1")).await);
    assert_eq!(ctx.get_response().get_status_code(), 200usize);
    assert_eq!(
        ctx.get_response()
            .try_get_header_back("x-resp-hdr-14c")
            .as_deref(),
        Some("kept")
    );
    assert_eq!(ctx.get_response().try_get_header_back("x-resp-hop"), None);
    let mut ctx_xff: Context = Context::default();
    ctx_xff
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/lc/fail503".to_owned());
    ctx_xff.get_mut_request().get_mut_headers().insert(
        HEADER_X_FORWARDED_FOR.to_owned(),
        VecDeque::from(["192.168.1.1".to_owned()]),
    );
    assert!(runtime.forward(&mut ctx_xff, Some("10.0.0.2")).await);
    assert_eq!(ctx_xff.get_response().get_status_code(), 503usize);
    let h2_compiled: &CompiledRoute = runtime.match_route(None, "/h2/test").unwrap();
    let mut h2_ctx: Context = Context::default();
    h2_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/h2/test".to_owned());
    assert!(
        runtime
            .prepare_upstream_request(h2_compiled, &mut h2_ctx, Some(""))
            .is_some()
    );
    let lc_compiled: &CompiledRoute = runtime.match_route(None, "/lc/ip").unwrap();
    let mut ip_ctx1: Context = Context::default();
    ip_ctx1
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/lc/ip".to_owned());
    runtime
        .forward_matched_ip(
            lc_compiled,
            &mut ip_ctx1,
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
        )
        .await;
    assert_eq!(ip_ctx1.get_response().get_status_code(), 200usize);
    let rr_compiled: &CompiledRoute = runtime.match_route(None, "/rr/ip").unwrap();
    let mut ip_ctx2: Context = Context::default();
    ip_ctx2
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/rr/ip".to_owned());
    runtime
        .forward_matched_ip(rr_compiled, &mut ip_ctx2, None)
        .await;
    assert_eq!(ip_ctx2.get_response().get_status_code(), 200usize);
    let mut ip_ctx_short: Context = Context::default();
    ip_ctx_short
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/rr/big".to_owned())
        .set_body(b"0123456789".to_vec());
    runtime
        .forward_matched_ip(rr_compiled, &mut ip_ctx_short, None)
        .await;
    assert_eq!(
        ip_ctx_short.get_response().get_status_code(),
        HttpStatus::PayloadTooLarge.code()
    );
    let blocked_rt: GatewayRuntime =
        GatewayRuntime::new(cfg).with_interceptor(BlockingGatewayInterceptor);
    let mut blk_ctx: Context = Context::default();
    blk_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/rr/block".to_owned());
    assert!(blocked_rt.forward(&mut blk_ctx, None).await);
    assert_eq!(
        blk_ctx.get_response().get_status_code(),
        HttpStatus::Forbidden.code()
    );
    server.abort();
}

#[tokio::test]
async fn test_gateway_plugin_and_hook_lifecycle() {
    assert!(GatewayPlugin::get().is_none());
    let upstream_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr: SocketAddr = upstream_listener.local_addr().unwrap();
    let upstream_server: task::JoinHandle<()> = tokio::spawn(async move {
        while let Ok((mut stream, _)) = upstream_listener.accept().await {
            tokio::spawn(async move {
                let mut buf: [u8; 512] = [0u8; 512];
                let _: usize = stream.read(&mut buf).await.unwrap_or(0);
                let wire: &[u8] =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nhook";
                let _: Result<(), Error> = stream.write_all(wire).await;
            });
        }
    });
    let pair_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr: SocketAddr = pair_listener.local_addr().unwrap();
    let mut client_tcp: TcpStream = TcpStream::connect(pair_addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = pair_listener.accept().await.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Get)
        .set_path("/hook/ping".to_owned());
    assert_eq!(
        GatewayHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let hook_before: GatewayHook = GatewayHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        hook_before.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let mut cfg: GatewayConfig = GatewayConfig::default();
    cfg.set_routes(vec![GatewayRoute::new(
        "/hook",
        vec![UpstreamTarget::new(format!("http://{upstream_addr}"))],
    )]);
    let plugin: &GatewayPlugin = GatewayPlugin::init(cfg);
    assert!(GatewayPlugin::get().is_some());
    assert_eq!(plugin.get_runtime().get_config().get_routes().len(), 1usize);
    let mut miss_ctx: Context = Context::default();
    miss_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/nomatch".to_owned());
    assert_eq!(
        GatewayHook::try_handle_sync(&mut stream, &mut miss_ctx),
        Some(Status::Continue)
    );
    let hook_miss: GatewayHook = GatewayHook::new(&mut stream, &mut miss_ctx).await;
    assert_eq!(
        hook_miss.handle(&mut stream, &mut miss_ctx).await,
        Status::Continue
    );
    assert_eq!(GatewayHook::try_handle_sync(&mut stream, &mut ctx), None);
    let hook_hit: GatewayHook = GatewayHook::new(&mut stream, &mut ctx).await;
    assert_eq!(hook_hit.handle(&mut stream, &mut ctx).await, Status::Reject);
    let mut wire_buf: [u8; 512] = [0u8; 512];
    let read_n: usize = client_tcp.read(&mut wire_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&wire_buf[..read_n]).contains("hook"));
    let exe: PathBuf = current_exe().unwrap();
    let status: ExitStatus = Command::new(exe)
        .arg("test_gateway_plugin_init_runtime_subprocess")
        .env("GATEWAY_INIT_RUNTIME_SUBPROC", "1")
        .status()
        .unwrap();
    assert!(status.success());
    upstream_server.abort();
}

#[test]
fn test_gateway_plugin_init_runtime_subprocess() {
    if var("GATEWAY_INIT_RUNTIME_SUBPROC").is_err() {
        return;
    }
    let runtime: GatewayRuntime = GatewayRuntime::new(GatewayConfig::default());
    let plugin: &GatewayPlugin = GatewayPlugin::init_runtime(runtime);
    assert!(plugin.get_runtime().get_config().get_routes().is_empty());
}

#[test]
fn test_gateway_connection_fast_path_and_header_length_collisions() {
    let mut tokens: HashSet<String> = HashSet::new();
    collect_custom_connection_tokens("", &mut tokens);
    collect_custom_connection_tokens("keep-alive", &mut tokens);
    collect_custom_connection_tokens("close", &mut tokens);
    assert!(tokens.is_empty());
    collect_custom_connection_tokens("keep-alive, , close, X-Custom-Hop", &mut tokens);
    assert!(tokens.contains("x-custom-hop"));
    let mut cfg: GatewayConfig = GatewayConfig::default();
    cfg.set_routes(vec![GatewayRoute::new(
        "/api",
        vec![UpstreamTarget::new("http://127.0.0.1:9")],
    )]);
    let runtime: GatewayRuntime = GatewayRuntime::new(cfg);
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Get)
        .set_path("/api/test".to_owned());
    for (k, v) in [
        ("x-custom-len-15", "v1"),
        ("x-custom-len--16", "v2"),
        ("x-custom-len---17", "v3"),
    ] {
        let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
        dq.push_back(v.to_owned());
        let _: Option<VecDeque<String>> = ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(k.to_owned(), dq);
    }
    let compiled: &CompiledRoute = runtime.match_route_for_ctx(&ctx).expect("matched route");
    assert!(
        runtime
            .prepare_upstream_request(compiled, &mut ctx, None)
            .is_some()
    );
    assert_eq!(
        first_path_segment("/very-long-segment-without-slash"),
        "very-long-segment-without-slash"
    );
    assert_eq!(
        first_path_segment("/0123456789abcdef/tail"),
        "0123456789abcdef"
    );
    assert_eq!(
        first_path_segment("/0123456789abcde/f0123456789"),
        "0123456789abcde"
    );
    let mut long_tokens: HashSet<String> = HashSet::new();
    collect_custom_connection_tokens("x-very-long-custom-header-name-only", &mut long_tokens);
    assert!(long_tokens.contains("x-very-long-custom-header-name-only"));

    let mut large_req: Request = Request::default();
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = large_req
            .get_mut_headers()
            .insert(format!("x-extra-{i}"), VecDeque::from(["v".to_owned()]));
    }
    assert_eq!(request_header_back(&large_req, "x-missing"), None);
    assert_eq!(request_header_back(&large_req, "x-extra-3"), Some("v"));
    assert!(extract_request_connection_tokens(&large_req).is_empty());
    let _: Option<VecDeque<String>> = large_req.get_mut_headers().insert(
        CONNECTION.to_owned(),
        VecDeque::from(["x-hop-a".to_owned()]),
    );
    let conn_large: HashSet<String> = extract_request_connection_tokens(&large_req);
    assert!(conn_large.contains("x-hop-a"));

    let mut small_req: Request = Request::default();
    let _: Option<VecDeque<String>> = small_req
        .get_mut_headers()
        .insert("x-same-len".to_owned(), VecDeque::from(["1".to_owned()]));
    assert!(extract_request_connection_tokens(&small_req).is_empty());
    assert_eq!(request_header_back(&small_req, "x-diff-key"), None);

    let mut short_cfg: GatewayConfig = GatewayConfig::default();
    short_cfg.set_routes(vec![GatewayRoute::new(
        "/api/v1",
        vec![UpstreamTarget::new(format!(
            "http:{}127.0.0.1:1",
            concat!("/", "/")
        ))],
    )]);
    let short_rt: GatewayRuntime = GatewayRuntime::new(short_cfg);
    assert!(short_rt.match_route(None, "/a").is_none());
}
