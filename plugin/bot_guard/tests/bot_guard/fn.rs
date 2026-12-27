use super::*;

#[derive(Debug)]
struct MockTransport {
    peer: Option<SocketAddr>,
}

impl AsyncRead for MockTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut task::Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MockTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Transport for MockTransport {
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        self.peer.ok_or_else(|| io::Error::other("no peer"))
    }

    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(io::Error::other("no local"))
    }
}

fn make_mock_stream(peer: Option<SocketAddr>) -> Stream {
    Stream::from_transport(MockTransport { peer }, RequestConfig::default(), false)
}

fn make_runtime() -> Runtime {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

async fn make_connected_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let client_task: JoinHandle<io::Result<TcpStream>> = spawn(TcpStream::connect(addr));
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.expect("accept");
    let client_tcp: TcpStream = client_task.await.expect("join").expect("connect");
    let stream: Stream = Stream::from_transport(server_tcp, RequestConfig::default(), false);
    (stream, client_tcp)
}

fn build_context(
    method: Method,
    path: &str,
    version: HttpVersion,
    headers: &[(&str, &str)],
) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method);
    req.set_path(path.to_owned());
    req.set_version(version);
    for (k, v) in headers {
        set_request_header(req, k, v);
    }
    ctx
}

fn normal_browser_headers() -> [(&'static str, &'static str); 5] {
    [
        (
            "user-agent",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/125.0.0.0 Safari/537.36",
        ),
        ("accept", "text/html,application/xhtml+xml"),
        ("accept-language", "en-US,en;q=0.9"),
        ("sec-fetch-mode", "navigate"),
        ("sec-ch-ua", "\"Chromium\";v=\"125\""),
    ]
}

#[test]
fn test_error_display_and_category_labels() {
    let errors: [BotGuardError; 5] = [
        BotGuardError::InvalidPath("no-slash".to_owned()),
        BotGuardError::InvalidHeaderName("bad name".to_owned()),
        BotGuardError::InvalidHeaderValue("bad\r\nval".to_owned()),
        BotGuardError::InvalidThreshold,
        BotGuardError::AlreadyInitialized,
    ];
    for err in errors {
        let rendered: String = err.to_string();
        assert!(!rendered.is_empty());
        let _: &dyn Error = &err;
    }
    assert_eq!(BotCategory::Standard.as_label(), "standard");
    assert_eq!(BotCategory::VerifiedCrawler.as_label(), "verified-crawler");
    assert_eq!(
        BotCategory::HeadlessAutomation.as_label(),
        "headless-automation"
    );
    assert_eq!(BotCategory::MaliciousBot.as_label(), "malicious-bot");
}

#[test]
fn test_config_validation_and_helpers() {
    let mut cfg: BotGuardConfig = BotGuardConfig::default();
    cfg.set_risk_threshold(0);
    assert_eq!(
        BotGuardEngine::compile(cfg).err(),
        Some(BotGuardError::InvalidThreshold)
    );
    let mut cfg: BotGuardConfig = BotGuardConfig::default();
    cfg.set_risk_threshold(101);
    assert_eq!(
        BotGuardEngine::compile(cfg).err(),
        Some(BotGuardError::InvalidThreshold)
    );
    let mut cfg: BotGuardConfig = BotGuardConfig::default();
    cfg.set_rate_window_ms(0);
    assert_eq!(
        BotGuardEngine::compile(cfg).err(),
        Some(BotGuardError::InvalidThreshold)
    );
    let mut cfg: BotGuardConfig = BotGuardConfig::default();
    cfg.set_max_tracked_clients(0);
    assert_eq!(
        BotGuardEngine::compile(cfg).err(),
        Some(BotGuardError::InvalidThreshold)
    );
    let mut cfg: BotGuardConfig = BotGuardConfig::default();
    cfg.set_rate_max_requests(0);
    cfg.set_rate_window_ms(0);
    cfg.set_max_tracked_clients(0);
    assert!(BotGuardEngine::compile(cfg).is_ok());
    let mut cfg: BotGuardConfig = BotGuardConfig::default();
    cfg.set_category_header(String::new());
    assert!(matches!(
        BotGuardEngine::compile(cfg),
        Err(BotGuardError::InvalidHeaderName(_))
    ));
    let mut cfg: BotGuardConfig = BotGuardConfig::default();
    cfg.set_score_header("X Bad Header".to_owned());
    assert!(matches!(
        BotGuardEngine::compile(cfg),
        Err(BotGuardError::InvalidHeaderName(_))
    ));
    let mut cfg: BotGuardConfig = BotGuardConfig::default();
    cfg.set_anomalies_header("X-Valid!#$%&'*+-.^_`|~".to_owned());
    cfg.set_reject_content_type(String::new());
    assert!(matches!(
        BotGuardEngine::compile(cfg),
        Err(BotGuardError::InvalidHeaderValue(_))
    ));
    let mut cfg: BotGuardConfig = BotGuardConfig::default();
    cfg.set_reject_content_type("text/plain\r\nX-Inject: 1".to_owned());
    assert!(matches!(
        BotGuardEngine::compile(cfg),
        Err(BotGuardError::InvalidHeaderValue(_))
    ));
    let mut cfg: BotGuardConfig = BotGuardConfig::default();
    cfg.set_reject_content_type("text/plain;\tcharset=utf-8".to_owned());
    assert!(BotGuardEngine::compile(cfg).is_ok());
    for bad_path in ["", "relative", "/bad\x01path", "/del\x7fpath"] {
        let mut cfg_e: BotGuardConfig = BotGuardConfig::default();
        cfg_e.set_exempt_paths(vec![bad_path.to_owned()]);
        assert!(matches!(
            BotGuardEngine::compile(cfg_e),
            Err(BotGuardError::InvalidPath(_))
        ));
        let mut cfg_ep: BotGuardConfig = BotGuardConfig::default();
        cfg_ep.set_exempt_prefixes(vec![bad_path.to_owned()]);
        assert!(matches!(
            BotGuardEngine::compile(cfg_ep),
            Err(BotGuardError::InvalidPath(_))
        ));
        let mut cfg_ip: BotGuardConfig = BotGuardConfig::default();
        cfg_ip.set_include_prefixes(vec![bad_path.to_owned()]);
        assert!(matches!(
            BotGuardEngine::compile(cfg_ip),
            Err(BotGuardError::InvalidPath(_))
        ));
    }
    assert_eq!(normalize_route_path("/").expect("root"), "/");
    assert_eq!(normalize_route_path("/api/v1/").expect("trim"), "/api/v1");
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(matches_segment_prefix("/api/users", "/api"));
    assert!(!matches_segment_prefix("/api2", "/api"));
    assert!(!matches_segment_prefix("/other", "/api"));
    let mut score_buf: [u8; 8] = [0; 8];
    assert_eq!(format_score_stack(0, &mut score_buf), "0");
    assert_eq!(format_score_stack(7, &mut score_buf), "7");
    assert_eq!(format_score_stack(100, &mut score_buf), "100");
    let mut mask_buf: [u8; 6] = [0; 6];
    assert_eq!(format_anomalies_stack(0, &mut mask_buf), "0x0000");
    assert_eq!(format_anomalies_stack(0x12ab, &mut mask_buf), "0x12ab");
    assert!(!contains_ascii_case_insensitive(b"ab", b"abcd"));
    assert!(!contains_ascii_case_insensitive(b"axxx", b"abcd"));
    assert!(contains_ascii_case_insensitive(b"ZZaBcDyy", b"abcd"));
}

#[test]
fn test_ua_dfa_compilation_priorities_and_classification() {
    let mut cfg: BotGuardConfig = BotGuardConfig::default();
    cfg.set_enable_builtin_crawlers(false);
    cfg.set_enable_builtin_headless(false);
    cfg.set_enable_builtin_malicious(false);
    cfg.set_custom_allow_crawlers(vec![
        String::new(),
        "PartnerBot".to_owned(),
        "overlap".to_owned(),
        "superoverlap".to_owned(),
    ]);
    cfg.set_custom_headless_bots(vec![
        String::new(),
        "CustomHeadless".to_owned(),
        "overlap".to_owned(),
    ]);
    cfg.set_custom_deny_bots(vec![
        String::new(),
        "BadScraper".to_owned(),
        "xbad".to_owned(),
    ]);
    let engine: BotGuardEngine = BotGuardEngine::compile(cfg).expect("compile");
    assert_eq!(
        engine.classify_user_agent(b"Mozilla/5.0 PARTNERBOT/1.0"),
        BotCategory::VerifiedCrawler
    );
    assert_eq!(
        engine.classify_user_agent(b"my customheadless agent"),
        BotCategory::HeadlessAutomation
    );
    assert_eq!(
        engine.classify_user_agent(b"superoverlap"),
        BotCategory::HeadlessAutomation
    );
    assert_eq!(
        engine.classify_user_agent(b"PartnerBot + BadScraper"),
        BotCategory::MaliciousBot
    );
    assert_eq!(
        engine.classify_user_agent(b"ordinary-client/1.0"),
        BotCategory::Standard
    );
    let reverse_dfa: UaDfa = compile_ua_dfa(&[
        ("dup".to_owned(), DFA_CLASS_MALICIOUS),
        ("dup".to_owned(), DFA_CLASS_VERIFIED),
        ("ab".to_owned(), DFA_CLASS_VERIFIED),
        ("xab".to_owned(), DFA_CLASS_HEADLESS),
    ]);
    assert_eq!(reverse_dfa.classify(b"dup"), BotCategory::MaliciousBot);
    assert_eq!(
        reverse_dfa.classify(b"xab"),
        BotCategory::HeadlessAutomation
    );
    assert_eq!(reverse_dfa.classify(b"ab"), BotCategory::VerifiedCrawler);
    assert_eq!(reverse_dfa.classify(b"none"), BotCategory::Standard);
    let default_engine: BotGuardEngine =
        BotGuardEngine::compile(BotGuardConfig::default()).expect("default");
    assert_eq!(
        default_engine.classify_user_agent(b"Googlebot/2.1"),
        BotCategory::VerifiedCrawler
    );
    assert_eq!(
        default_engine.classify_user_agent(b"HeadlessChrome/124.0"),
        BotCategory::HeadlessAutomation
    );
    assert_eq!(
        default_engine.classify_user_agent(b"sqlmap/1.8"),
        BotCategory::MaliciousBot
    );
}

#[test]
fn test_header_anomalies_and_risk_scoring() {
    let mut cfg: BotGuardConfig = BotGuardConfig::default();
    cfg.set_max_ua_len(20);
    cfg.set_rate_max_requests(0);
    cfg.set_risk_threshold(50);
    let engine: BotGuardEngine = BotGuardEngine::compile(cfg).expect("compile");
    let mut stream: Stream = make_mock_stream(None);
    let mut ctx_no_ua: Context = build_context(Method::Get, "/items", HttpVersion::Http1_1, &[]);
    let a_no_ua: BotAssessment = engine.evaluate(&mut stream, &mut ctx_no_ua);
    let mut expected_no_ua: u16 = ANOMALY_MISSING_UA | ANOMALY_MISSING_ACCEPT;
    expected_no_ua |= ANOMALY_MISSING_ACCEPT_LANGUAGE;
    assert_eq!(a_no_ua.get_anomaly_mask(), expected_no_ua);
    assert_eq!(a_no_ua.get_risk_score(), 75);
    assert_eq!(a_no_ua.get_decision(), BotGuardDecision::Blocked);
    let mut ctx_ws_ua: Context = build_context(
        Method::Get,
        "/items",
        HttpVersion::Http1_1,
        &[
            ("user-agent", "   "),
            ("accept", "*/*"),
            ("accept-language", "en"),
        ],
    );
    let a_ws_ua: BotAssessment = engine.evaluate(&mut stream, &mut ctx_ws_ua);
    assert_eq!(a_ws_ua.get_anomaly_mask(), ANOMALY_MISSING_UA);
    assert_eq!(a_ws_ua.get_risk_score(), 45);
    assert_eq!(a_ws_ua.get_decision(), BotGuardDecision::Allowed);
    let mut ctx_big_ua: Context = build_context(
        Method::Get,
        "/items",
        HttpVersion::Http1_1,
        &[
            ("user-agent", "Mozilla/5.0 Edg/125.0.0.0 ExtraLong"),
            ("accept", "*/*"),
            ("accept-language", "en"),
        ],
    );
    let a_big_ua: BotAssessment = engine.evaluate(&mut stream, &mut ctx_big_ua);
    let mut expected_big_ua: u16 = ANOMALY_OVERSIZED_UA | ANOMALY_MISSING_SEC_FETCH;
    expected_big_ua |= ANOMALY_MISSING_SEC_CH_UA;
    assert_eq!(a_big_ua.get_anomaly_mask(), expected_big_ua);
    assert_eq!(a_big_ua.get_risk_score(), 80);
    let mut cfg_long: BotGuardConfig = BotGuardConfig::default();
    cfg_long.set_rate_max_requests(0);
    let engine_long: BotGuardEngine = BotGuardEngine::compile(cfg_long).expect("compile");
    let mut ctx_ff_10: Context = build_context(
        Method::Get,
        "/items",
        HttpVersion::Http1_0,
        &[
            ("user-agent", "Mozilla/5.0 (X11; Linux) Firefox/126.0"),
            ("accept", "text/html"),
            ("accept-language", "en-US"),
            ("sec-fetch-site", "same-origin"),
        ],
    );
    let a_ff_10: BotAssessment = engine_long.evaluate(&mut stream, &mut ctx_ff_10);
    assert_eq!(a_ff_10.get_anomaly_mask(), ANOMALY_HTTP10_MODERN_BROWSER);
    assert_eq!(a_ff_10.get_risk_score(), 30);
    let mut ctx_safari: Context = build_context(
        Method::Get,
        "/items",
        HttpVersion::Http1_1,
        &[
            ("user-agent", "Mozilla/5.0 (Macintosh) Safari/605.1"),
            ("accept", "text/html"),
            ("accept-language", "en-US"),
        ],
    );
    let a_safari: BotAssessment = engine_long.evaluate(&mut stream, &mut ctx_safari);
    assert_eq!(a_safari.get_anomaly_mask(), ANOMALY_NONE);
    assert_eq!(a_safari.get_risk_score(), 0);
    let mut ctx_chrome_ok: Context = build_context(
        Method::Get,
        "/items",
        HttpVersion::Http1_1,
        &normal_browser_headers(),
    );
    let a_chrome_ok: BotAssessment = engine_long.evaluate(&mut stream, &mut ctx_chrome_ok);
    assert_eq!(a_chrome_ok.get_anomaly_mask(), ANOMALY_NONE);
    assert_eq!(a_chrome_ok.get_risk_score(), 0);
    assert_eq!(a_chrome_ok.get_decision(), BotGuardDecision::Allowed);
    let mut ctx_crawler: Context = build_context(
        Method::Get,
        "/items",
        HttpVersion::Http1_1,
        &[("user-agent", "Googlebot/2.1")],
    );
    let a_crawler: BotAssessment = engine_long.evaluate(&mut stream, &mut ctx_crawler);
    assert_eq!(a_crawler.get_category(), BotCategory::VerifiedCrawler);
    assert_eq!(a_crawler.get_risk_score(), 0);
    assert_eq!(a_crawler.get_decision(), BotGuardDecision::Allowed);
    let mut cfg_untrusted: BotGuardConfig = BotGuardConfig::default();
    cfg_untrusted.set_trust_verified_crawlers(false);
    cfg_untrusted.set_rate_max_requests(0);
    let engine_untrusted: BotGuardEngine =
        BotGuardEngine::compile(cfg_untrusted).expect("untrusted");
    let mut ctx_crawler2: Context = build_context(
        Method::Get,
        "/items",
        HttpVersion::Http1_1,
        &[("user-agent", "Googlebot/2.1")],
    );
    let a_crawler2: BotAssessment = engine_untrusted.evaluate(&mut stream, &mut ctx_crawler2);
    assert_eq!(a_crawler2.get_category(), BotCategory::VerifiedCrawler);
    assert_eq!(a_crawler2.get_risk_score(), 30);
    let mut ctx_headless: Context = build_context(
        Method::Get,
        "/items",
        HttpVersion::Http1_1,
        &[
            ("user-agent", "Mozilla/5.0 HeadlessChrome/125.0"),
            ("accept", "*/*"),
            ("accept-language", "en"),
            ("sec-fetch-mode", "navigate"),
            ("sec-ch-ua", "\"Headless\""),
        ],
    );
    let a_headless: BotAssessment = engine_long.evaluate(&mut stream, &mut ctx_headless);
    assert_eq!(a_headless.get_category(), BotCategory::HeadlessAutomation);
    assert_eq!(a_headless.get_risk_score(), 60);
    assert_eq!(a_headless.get_decision(), BotGuardDecision::Blocked);
    let mut ctx_cap: Context = build_context(
        Method::Get,
        "/items",
        HttpVersion::Http1_0,
        &[(
            "user-agent",
            "Mozilla/5.0 HeadlessChrome/125.0 Chrome/125.0",
        )],
    );
    let a_cap: BotAssessment = engine_long.evaluate(&mut stream, &mut ctx_cap);
    assert_eq!(a_cap.get_risk_score(), 100);
}

#[test]
fn test_rate_shard_eviction_poison_and_client_key_extraction() {
    let shard: BotRateShard = BotRateShard {
        fast_key: AtomicU64::new(0),
        fast_state: AtomicU64::new(0),
        entries: Mutex::new(Vec::new()),
    };
    assert!(!shard.record_hit(10, 100, 50, 2, 2));
    assert!(!shard.record_hit(10, 110, 50, 2, 2));
    assert!(shard.record_hit(10, 120, 50, 2, 2));
    assert!(!shard.record_hit(10, 200, 50, 2, 2));
    assert!(!shard.record_hit(20, 210, 50, 2, 2));
    assert!(!shard.record_hit(30, 220, 50, 2, 2));
    assert!(!shard.record_hit(40, 300, 50, 2, 2));
    let _: Result<(), _> = catch_unwind(AssertUnwindSafe(|| {
        let _guard: MutexGuard<'_, Vec<BotRateEntry>> = shard.entries.lock().expect("lock");
        panic!("poison shard");
    }));
    assert!(!shard.record_hit(50, 310, 50, 2, 2));
    let v4_peer: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 1234);
    let v6_peer: SocketAddr = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        4321,
    );
    let mut req: Request = Request::default();
    let k_v4: u64 = compute_client_key_hash(Some(v4_peer), req.get_headers(), false);
    let k_v6: u64 = compute_client_key_hash(Some(v6_peer), req.get_headers(), false);
    let k_none: u64 = compute_client_key_hash(None, req.get_headers(), false);
    assert_ne!(k_v4, k_v6);
    assert_eq!(k_none, 1);
    set_request_header(&mut req, "x-forwarded-for", "203.0.113.5, 10.0.0.1");
    let k_xff_multi: u64 = compute_client_key_hash(Some(v4_peer), req.get_headers(), true);
    set_request_header(&mut req, "x-forwarded-for", "203.0.113.5");
    let k_xff_single: u64 = compute_client_key_hash(Some(v4_peer), req.get_headers(), true);
    assert_eq!(k_xff_multi, k_xff_single);
    set_request_header(&mut req, "x-forwarded-for", " , 10.0.0.1");
    set_request_header(&mut req, "x-real-ip", "203.0.113.9");
    let k_real: u64 = compute_client_key_hash(Some(v4_peer), req.get_headers(), true);
    assert_ne!(k_real, k_v4);
    set_request_header(&mut req, "x-real-ip", "   ");
    let k_fallback: u64 = compute_client_key_hash(Some(v4_peer), req.get_headers(), true);
    assert_eq!(k_fallback, k_v4);
    let mut cfg: BotGuardConfig = BotGuardConfig::default();
    cfg.set_rate_max_requests(1);
    cfg.set_rate_window_ms(60_000);
    cfg.set_trust_proxy_headers(true);
    let engine: BotGuardEngine = BotGuardEngine::compile(cfg).expect("compile");
    let mut stream: Stream = make_mock_stream(Some(v4_peer));
    let mut ctx1: Context = build_context(
        Method::Get,
        "/rate",
        HttpVersion::Http1_1,
        &normal_browser_headers(),
    );
    let a1: BotAssessment = engine.evaluate(&mut stream, &mut ctx1);
    assert_eq!(a1.get_decision(), BotGuardDecision::Allowed);
    let mut ctx2: Context = build_context(
        Method::Get,
        "/rate",
        HttpVersion::Http1_1,
        &normal_browser_headers(),
    );
    let a2: BotAssessment = engine.evaluate(&mut stream, &mut ctx2);
    assert_eq!(a2.get_decision(), BotGuardDecision::RateLimited);
    assert_ne!(a2.get_anomaly_mask() & ANOMALY_RATE_EXCEEDED, 0);
    assert_eq!(a2.get_risk_score(), 100);
    let mut ctx_bot: Context = build_context(
        Method::Get,
        "/rate",
        HttpVersion::Http1_1,
        &[("user-agent", "Googlebot/2.1")],
    );
    let a_bot: BotAssessment = engine.evaluate(&mut stream, &mut ctx_bot);
    assert_eq!(a_bot.get_decision(), BotGuardDecision::Allowed);
}

#[test]
fn test_scoping_modes_tagging_and_metrics() {
    let methods: [Method; 10] = [
        Method::Get,
        Method::Post,
        Method::Put,
        Method::Delete,
        Method::Patch,
        Method::Head,
        Method::Options,
        Method::Connect,
        Method::Trace,
        Method::Unknown("PURGE".to_owned()),
    ];
    for m in methods {
        assert_ne!(method_to_mask(&m), 0);
    }
    let mut cfg_small: BotGuardConfig = BotGuardConfig::default();
    cfg_small.set_allowed_methods(METHOD_MASK_GET);
    cfg_small.set_include_prefixes(vec!["/api".to_owned()]);
    cfg_small.set_exempt_paths(vec!["/api/health".to_owned()]);
    cfg_small.set_exempt_prefixes(vec!["/api/public".to_owned()]);
    cfg_small.set_rate_max_requests(0);
    let eng_small: BotGuardEngine = BotGuardEngine::compile(cfg_small).expect("small");
    let mut stream: Stream = make_mock_stream(None);
    for (method, path) in [
        (Method::Post, "/api/data"),
        (Method::Get, "/other"),
        (Method::Get, "/api/health"),
        (Method::Get, "/api/public/doc"),
    ] {
        let mut ctx: Context = build_context(method, path, HttpVersion::Http1_1, &[]);
        let a: BotAssessment = eng_small.evaluate(&mut stream, &mut ctx);
        assert_eq!(a.get_decision(), BotGuardDecision::Exempted);
    }
    let mut ctx_checked: Context =
        build_context(Method::Get, "/api/private", HttpVersion::Http1_1, &[]);
    let a_checked: BotAssessment = eng_small.evaluate(&mut stream, &mut ctx_checked);
    assert_eq!(a_checked.get_decision(), BotGuardDecision::Blocked);
    let mut cfg_large: BotGuardConfig = BotGuardConfig::default();
    cfg_large.set_rate_max_requests(0);
    cfg_large.set_exempt_paths(vec![
        "/e1".to_owned(),
        "/e2".to_owned(),
        "/e3".to_owned(),
        "/e4".to_owned(),
        "/e5".to_owned(),
        "/e6".to_owned(),
        "/e7".to_owned(),
        "/e8".to_owned(),
        "/e9".to_owned(),
    ]);
    let eng_large: BotGuardEngine = BotGuardEngine::compile(cfg_large).expect("large");
    let mut ctx_hit: Context = build_context(Method::Get, "/e9", HttpVersion::Http1_1, &[]);
    assert_eq!(
        eng_large.evaluate(&mut stream, &mut ctx_hit).get_decision(),
        BotGuardDecision::Exempted
    );
    let mut ctx_miss: Context =
        build_context(Method::Get, "/not-exempt", HttpVersion::Http1_1, &[]);
    assert_eq!(
        eng_large
            .evaluate(&mut stream, &mut ctx_miss)
            .get_decision(),
        BotGuardDecision::Blocked
    );
    for (tag_req, tag_resp) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut cfg_tag: BotGuardConfig = BotGuardConfig::default();
        cfg_tag.set_mode(BotGuardMode::TagHeader);
        cfg_tag.set_tag_request_headers(tag_req);
        cfg_tag.set_tag_response_headers(tag_resp);
        cfg_tag.set_rate_max_requests(0);
        let eng_tag: BotGuardEngine = BotGuardEngine::compile(cfg_tag).expect("tag");
        let mut ctx_t: Context = build_context(
            Method::Get,
            "/tag",
            HttpVersion::Http1_1,
            &[("user-agent", "sqlmap/1.8")],
        );
        let a_t: BotAssessment = eng_tag.evaluate(&mut stream, &mut ctx_t);
        assert_eq!(a_t.get_decision(), BotGuardDecision::Tagged);
        assert_eq!(
            first_header_value(ctx_t.get_request().get_headers(), "x-bot-category").is_some(),
            tag_req
        );
        assert_eq!(
            ctx_t
                .get_response()
                .try_get_header_back("X-Bot-Category")
                .is_some(),
            tag_resp
        );
    }
    let mut cfg_mon: BotGuardConfig = BotGuardConfig::default();
    cfg_mon.set_mode(BotGuardMode::Monitor);
    cfg_mon.set_rate_max_requests(0);
    let eng_mon: BotGuardEngine = BotGuardEngine::compile(cfg_mon).expect("monitor");
    let mut ctx_ok: Context = build_context(
        Method::Get,
        "/mon",
        HttpVersion::Http1_1,
        &normal_browser_headers(),
    );
    assert_eq!(
        eng_mon.evaluate(&mut stream, &mut ctx_ok).get_decision(),
        BotGuardDecision::Allowed
    );
    let mut ctx_bad: Context = build_context(
        Method::Get,
        "/mon",
        HttpVersion::Http1_1,
        &[("user-agent", "nikto/2.5")],
    );
    assert_eq!(
        eng_mon.evaluate(&mut stream, &mut ctx_bad).get_decision(),
        BotGuardDecision::Monitored
    );
    let eng_clone: BotGuardEngine = eng_mon.clone();
    let worker: thread::JoinHandle<()> = thread::spawn(move || {
        let mut s: Stream = make_mock_stream(None);
        let mut c: Context = build_context(
            Method::Get,
            "/mon",
            HttpVersion::Http1_1,
            &normal_browser_headers(),
        );
        let _: BotAssessment = eng_clone.evaluate(&mut s, &mut c);
    });
    worker.join().expect("worker");
    let snap: BotGuardMetricsSnapshot = eng_mon.metrics();
    assert_eq!(snap.get_evaluated(), 3);
    assert_eq!(snap.get_allowed(), 2);
    assert_eq!(snap.get_monitored(), 1);
    assert_eq!(snap.get_malicious_bots(), 1);
}

#[test]
fn test_reject_wire_responses_h1_head_and_h2() {
    let rt: Runtime = make_runtime();
    rt.block_on(async {
        let engine: BotGuardEngine =
            BotGuardEngine::compile(BotGuardConfig::default()).expect("compile");
        for (method, decision, expected_status, expect_body) in [
            (
                Method::Get,
                BotGuardDecision::Blocked,
                "403 Forbidden",
                true,
            ),
            (
                Method::Head,
                BotGuardDecision::Blocked,
                "403 Forbidden",
                false,
            ),
            (
                Method::Get,
                BotGuardDecision::RateLimited,
                "429 Too Many Requests",
                true,
            ),
            (
                Method::Head,
                BotGuardDecision::RateLimited,
                "429 Too Many Requests",
                false,
            ),
        ] {
            let (mut stream, mut client): (Stream, TcpStream) = make_connected_stream_pair().await;
            let mut ctx: Context = build_context(method, "/api", HttpVersion::Http1_1, &[]);
            engine
                .send_reject_response(&mut stream, &mut ctx, decision)
                .await;
            drop(stream);
            let mut raw: Vec<u8> = Vec::new();
            let _: usize = client.read_to_end(&mut raw).await.expect("read");
            let text: String = String::from_utf8(raw).expect("utf8");
            assert!(text.contains(expected_status));
            if expect_body {
                assert!(text.ends_with("Forbidden") || text.ends_with("Too Many Requests"));
            } else {
                assert!(text.ends_with("\r\n\r\n"));
            }
        }
        for (decision, expected_code) in [
            (BotGuardDecision::Blocked, 403usize),
            (BotGuardDecision::RateLimited, 429usize),
        ] {
            let (mut stream, mut client): (Stream, TcpStream) = make_connected_stream_pair().await;
            let mut ctx: Context = build_context(Method::Get, "/h2", HttpVersion::Http2, &[]);
            engine
                .send_reject_response(&mut stream, &mut ctx, decision)
                .await;
            drop(stream);
            let mut raw: Vec<u8> = Vec::new();
            let _: usize = client.read_to_end(&mut raw).await.expect("read");
            assert_eq!(ctx.get_response().get_status_code(), expected_code);
            assert!(!raw.is_empty());
        }
    });
}

#[test]
fn test_global_plugin_lifecycle_and_server_hook() {
    let rt: Runtime = make_runtime();
    rt.block_on(async {
        assert!(BotGuardPlugin::engine().is_none());
        assert!(BotGuardPlugin::metrics().is_none());
        let mut s0: Stream = make_mock_stream(None);
        let mut c0: Context = build_context(Method::Get, "/", HttpVersion::Http1_1, &[]);
        assert_eq!(BotGuardPlugin::get_assessment(&c0), None);
        assert_eq!(
            BotGuardHook::try_handle_sync(&mut s0, &mut c0),
            Some(Status::Continue)
        );
        let hook0: BotGuardHook = BotGuardHook::new(&mut s0, &mut c0).await;
        assert_eq!(hook0.handle(&mut s0, &mut c0).await, Status::Continue);
        let mut cfg: BotGuardConfig = BotGuardConfig::default();
        cfg.set_rate_max_requests(2);
        let engine: BotGuardEngine = BotGuardPlugin::init(cfg).expect("init");
        assert!(BotGuardPlugin::engine().is_some());
        assert_eq!(
            BotGuardPlugin::init(BotGuardConfig::default()).err(),
            Some(BotGuardError::AlreadyInitialized)
        );
        let peer: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 8080);
        let mut s_ok: Stream = make_mock_stream(Some(peer));
        let mut c_ok: Context = build_context(
            Method::Get,
            "/ok",
            HttpVersion::Http1_1,
            &normal_browser_headers(),
        );
        assert_eq!(
            BotGuardHook::try_handle_sync(&mut s_ok, &mut c_ok),
            Some(Status::Continue)
        );
        let a_ok: BotAssessment = BotGuardPlugin::get_assessment(&c_ok).expect("assessment");
        assert_eq!(a_ok.get_decision(), BotGuardDecision::Allowed);
        let mut c_direct_ok: Context = build_context(
            Method::Get,
            "/direct-ok",
            HttpVersion::Http1_1,
            &normal_browser_headers(),
        );
        let hook_ok: BotGuardHook = BotGuardHook::new(&mut s_ok, &mut c_direct_ok).await;
        assert_eq!(
            hook_ok.handle(&mut s_ok, &mut c_direct_ok).await,
            Status::Continue
        );
        let (mut s_blk, mut cl_blk): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut c_blk: Context = build_context(
            Method::Get,
            "/blocked",
            HttpVersion::Http1_1,
            &[("user-agent", "sqlmap/1.8")],
        );
        assert_eq!(BotGuardHook::try_handle_sync(&mut s_blk, &mut c_blk), None);
        let hook_blk: BotGuardHook = BotGuardHook::new(&mut s_blk, &mut c_blk).await;
        assert_eq!(
            hook_blk.handle(&mut s_blk, &mut c_blk).await,
            Status::Reject
        );
        drop(s_blk);
        let mut wire_blk: Vec<u8> = Vec::new();
        let _: usize = cl_blk.read_to_end(&mut wire_blk).await.expect("read");
        assert!(
            String::from_utf8(wire_blk)
                .expect("utf8")
                .contains("403 Forbidden")
        );
        let mut c_rate: Context = build_context(
            Method::Get,
            "/rate-direct",
            HttpVersion::Http1_1,
            &normal_browser_headers(),
        );
        let hook_rate: BotGuardHook = BotGuardHook::new(&mut s_ok, &mut c_rate).await;
        assert_eq!(
            hook_rate.handle(&mut s_ok, &mut c_rate).await,
            Status::Reject
        );
        let snap: BotGuardMetricsSnapshot = BotGuardPlugin::metrics().expect("metrics");
        assert_eq!(snap.get_evaluated(), engine.metrics().get_evaluated());
        assert_eq!(snap.get_blocked(), 1);
        assert_eq!(snap.get_rate_limited(), 1);
    });
}

#[test]
fn test_bot_guard_simd_dfa_and_case_insensitive_edges() {
    let engine: BotGuardEngine =
        BotGuardEngine::compile(BotGuardConfig::default()).expect("compile");
    let long_clean: &[u8] =
        b"0123456789012345678901234567890123456789CustomClient/1.0 (Platform; Detail)";
    assert_eq!(
        engine.classify_user_agent(long_clean),
        BotCategory::Standard
    );
    let long_bot: &[u8] =
        b"0123456789012345678901234567890123456789 Mozilla/5.0 (compatible; Googlebot/2.1)";
    assert_eq!(
        engine.classify_user_agent(long_bot),
        BotCategory::VerifiedCrawler
    );
    let long_mal: &[u8] = b"0123456789012345678901234567890123456789 sqlmap/1.8";
    assert_eq!(
        engine.classify_user_agent(long_mal),
        BotCategory::MaliciousBot
    );
    let custom_hi: UaDfa = compile_ua_dfa(&[("\u{00c9}bot".to_owned(), DFA_CLASS_HEADLESS)]);
    assert_eq!(
        custom_hi.classify("\u{00c9}bot".as_bytes()),
        BotCategory::HeadlessAutomation
    );
    assert!(contains_ascii_case_insensitive(
        b"012345CHROME/130.0 012345678901234567890",
        b"chrome/"
    ));
    assert!(contains_ascii_case_insensitive(
        b"01234567890123456789Mozilla/5.0 CHROME/130.0",
        b"chrome/"
    ));
    let mut reuse_req: Request = Request::default();
    set_request_header_lower_reused(&mut reuse_req, "x-bot-score", "10");
    set_request_header_lower_reused(&mut reuse_req, "x-bot-score", "10");
    set_request_header_lower_reused(&mut reuse_req, "x-bot-score", "25");
    reuse_req
        .get_mut_headers()
        .get_mut("x-bot-score")
        .unwrap()
        .push_back("extra".to_owned());
    set_request_header_lower_reused(&mut reuse_req, "x-bot-score", "30");
    let pref_only_cfg: BotGuardConfig = BotGuardConfig {
        exempt_prefixes: vec!["/public".to_owned()],
        ..BotGuardConfig::default()
    };
    let pref_only_engine: BotGuardEngine = BotGuardEngine::compile(pref_only_cfg).unwrap();
    let mut stream_ka: Stream = make_mock_stream(None);
    let mut ctx_ka: Context = Context::default();
    ctx_ka.get_mut_request().set_path("/api/check".to_owned());
    let _: BotAssessment = pref_only_engine.evaluate(&mut stream_ka, &mut ctx_ka);
    let _: BotAssessment = pref_only_engine.evaluate(&mut stream_ka, &mut ctx_ka);
    let shared_ka: ArcAnySendSync = Arc::clone(
        ctx_ka
            .get_attributes()
            .get(ATTR_BOT_GUARD_ASSESSMENT_MAP_KEY)
            .unwrap(),
    );
    let _: BotAssessment = pref_only_engine.evaluate(&mut stream_ka, &mut ctx_ka);
    drop(shared_ka);
    let _: Option<ArcAnySendSync> = ctx_ka
        .get_mut_attributes()
        .insert(ATTR_BOT_GUARD_ASSESSMENT_MAP_KEY.to_owned(), Arc::new(1u8));
    let _: BotAssessment = pref_only_engine.evaluate(&mut stream_ka, &mut ctx_ka);
    let mut bad_init_cfg: BotGuardConfig = BotGuardConfig::default();
    bad_init_cfg.set_risk_threshold(0);
    assert!(BotGuardPlugin::init(bad_init_cfg).is_err());
    assert!(!contains_ascii_case_insensitive(
        b"01234567890123456789cccccccccccccccccccc",
        b"chrome/"
    ));
    assert!(contains_ascii_case_insensitive(
        b"short firefox/120",
        b"firefox/"
    ));
    assert!(!contains_ascii_case_insensitive(b"abc", b"firefox/"));
    #[cfg(target_arch = "x86_64")]
    {
        assert_eq!(
            engine.inner.ua_dfa.classify_scalar_with_hints(long_clean).0,
            BotCategory::Standard
        );
        assert_eq!(
            engine.inner.ua_dfa.classify_scalar_with_hints(b"abc").0,
            BotCategory::Standard
        );
        assert_eq!(
            engine.inner.ua_dfa.classify_scalar_with_hints(long_bot).0,
            BotCategory::VerifiedCrawler
        );
        assert_eq!(
            engine.inner.ua_dfa.classify_scalar_with_hints(long_mal).0,
            BotCategory::MaliciousBot
        );
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    {
        assert_eq!(
            engine
                .inner
                .ua_dfa
                .classify_x86_or_scalar(long_clean, false),
            BotCategory::Standard
        );
        assert_eq!(
            engine.inner.ua_dfa.classify_x86_or_scalar(long_clean, true),
            BotCategory::Standard
        );
        assert_eq!(
            engine.inner.ua_dfa.classify_x86_or_scalar(b"abc", true),
            BotCategory::Standard
        );
        assert_eq!(
            engine.inner.ua_dfa.classify_x86_or_scalar(long_bot, true),
            BotCategory::VerifiedCrawler
        );
        assert_eq!(
            engine.inner.ua_dfa.classify_x86_or_scalar(long_mal, true),
            BotCategory::MaliciousBot
        );
    }

    let mut large_attrs: HashMap<String, ArcAnySendSync> = HashMap::new();
    assert!(find_attr_slot_mut(&mut large_attrs, "missing").is_none());
    assert!(find_attr_ref(&large_attrs, "missing").is_none());
    let _: Option<ArcAnySendSync> = large_attrs.insert("only_small".to_owned(), Arc::new(1usize));
    assert!(find_attr_slot_mut(&mut large_attrs, "missing").is_none());
    assert!(find_attr_ref(&large_attrs, "missing").is_none());
    for idx in 0..20usize {
        let _: Option<ArcAnySendSync> = large_attrs.insert(format!("k{idx}"), Arc::new(idx));
    }
    assert!(find_attr_slot_mut(&mut large_attrs, "missing").is_none());
    assert!(find_attr_slot_mut(&mut large_attrs, "k3").is_some());
    assert!(find_attr_ref(&large_attrs, "missing").is_none());
    assert!(find_attr_ref(&large_attrs, "k3").is_some());

    let mut root_bot_cfg: BotGuardConfig = BotGuardConfig::default();
    root_bot_cfg.set_exempt_paths(vec!["/".to_owned(), "/healthz".to_owned()]);
    root_bot_cfg.set_exempt_prefixes(vec!["/".to_owned()]);
    root_bot_cfg.set_include_prefixes(vec!["/".to_owned()]);
    let root_bot: BotGuardEngine = BotGuardEngine::compile(root_bot_cfg).unwrap();
    assert!(root_bot.inner.is_exempt("/", &Method::Get));
    assert!(root_bot.inner.is_exempt("/any", &Method::Get));

    let mut scoped_bot_cfg: BotGuardConfig = BotGuardConfig::default();
    scoped_bot_cfg.set_include_prefixes(vec!["/api".to_owned()]);
    scoped_bot_cfg.set_exempt_paths(vec!["/api/ping".to_owned()]);
    scoped_bot_cfg.set_exempt_prefixes(vec!["/api/public".to_owned()]);
    let scoped_bot: BotGuardEngine = BotGuardEngine::compile(scoped_bot_cfg).unwrap();
    assert!(scoped_bot.inner.is_exempt("/", &Method::Get));
    assert!(scoped_bot.inner.is_exempt("/zzz", &Method::Get));
    assert!(scoped_bot.inner.is_exempt("/app", &Method::Get));
    assert!(scoped_bot.inner.is_exempt("/api/ping", &Method::Get));
    assert!(scoped_bot.inner.is_exempt("/api/public/doc", &Method::Get));
    assert!(!scoped_bot.inner.is_exempt("/api/v1", &Method::Get));

    let mut exempt_only_cfg: BotGuardConfig = BotGuardConfig::default();
    exempt_only_cfg.set_exempt_paths(vec!["/healthz".to_owned()]);
    exempt_only_cfg.set_exempt_prefixes(vec!["/public".to_owned()]);
    let exempt_only_bot: BotGuardEngine = BotGuardEngine::compile(exempt_only_cfg).unwrap();
    assert!(!exempt_only_bot.inner.is_exempt("/", &Method::Get));
    assert!(!exempt_only_bot.inner.is_exempt("/xhealth", &Method::Get));
    assert!(!exempt_only_bot.inner.is_exempt("/h_other", &Method::Get));
    assert!(!exempt_only_bot.inner.is_exempt("/other", &Method::Get));
    assert!(!exempt_only_bot.inner.is_exempt("/pub", &Method::Get));
    assert!(exempt_only_bot.inner.is_exempt("/public/a", &Method::Get));

    let mut set_exempt_cfg: BotGuardConfig = BotGuardConfig::default();
    let mut many_exempts: Vec<String> = Vec::new();
    for idx in 0..10usize {
        many_exempts.push(format!("/exempt-{idx}"));
    }
    set_exempt_cfg.set_exempt_paths(many_exempts);
    let set_exempt_bot: BotGuardEngine = BotGuardEngine::compile(set_exempt_cfg).unwrap();
    assert!(set_exempt_bot.inner.is_exempt("/exempt-0", &Method::Get));
    assert!(!set_exempt_bot.inner.is_exempt("/exempt-x", &Method::Get));

    let mut two_exempt_cfg: BotGuardConfig = BotGuardConfig::default();
    two_exempt_cfg.set_exempt_paths(vec!["/healthz".to_owned(), "/status_check".to_owned()]);
    let two_exempt_bot: BotGuardEngine = BotGuardEngine::compile(two_exempt_cfg).unwrap();
    assert!(!two_exempt_bot.inner.is_exempt("/h_other", &Method::Get));
}

#[test]
fn test_bot_guard_wave20_full_coverage() {
    let mut short_pat_cfg: BotGuardConfig = BotGuardConfig::default();
    short_pat_cfg.set_enable_builtin_crawlers(false);
    short_pat_cfg.set_enable_builtin_malicious(false);
    short_pat_cfg.set_enable_builtin_headless(false);
    short_pat_cfg.set_custom_deny_bots(vec!["zz".to_owned()]);
    let short_eng: BotGuardEngine = BotGuardEngine::compile(short_pat_cfg).unwrap();
    let (cat_clean, _): (BotCategory, u8) = short_eng
        .inner
        .ua_dfa
        .classify_with_hints(b"abcdefghijklmnopqrstuvwx0123456789");
    assert_eq!(cat_clean, BotCategory::Standard);
    let (cat_hit, _): (BotCategory, u8) = short_eng
        .inner
        .ua_dfa
        .classify_with_hints(b"abcdefghijklmnopzz0123456789");
    assert_eq!(cat_hit, BotCategory::MaliciousBot);
    let mut non_ascii_pat_cfg: BotGuardConfig = BotGuardConfig::default();
    non_ascii_pat_cfg.set_custom_deny_bots(vec!["a\u{00e9}bc".to_owned()]);
    let non_ascii_eng: BotGuardEngine = BotGuardEngine::compile(non_ascii_pat_cfg).unwrap();
    let (cat_na, _): (BotCategory, u8) = non_ascii_eng
        .inner
        .ua_dfa
        .classify_with_hints(b"clean-browser-agent-0123456789");
    assert_eq!(cat_na, BotCategory::Standard);
    let mut empty_val_req: Request = Request::default();
    let _: Option<VecDeque<String>> = empty_val_req
        .get_mut_headers()
        .insert("x-6chr".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> = empty_val_req
        .get_mut_headers()
        .insert(ACCEPT.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = empty_val_req
        .get_mut_headers()
        .insert("x-9bytes!".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> = empty_val_req
        .get_mut_headers()
        .insert("x-10bytes!".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> = empty_val_req.get_mut_headers().insert(
        "x-14bytes-name".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    let _: Option<VecDeque<String>> = empty_val_req.get_mut_headers().insert(
        "x-15bytes-name!".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    let _: Option<VecDeque<String>> = empty_val_req
        .get_mut_headers()
        .insert(X_REAL_IP.to_owned(), VecDeque::from(["1.2.3.4".to_owned()]));
    let _: Option<VecDeque<String>> = empty_val_req.get_mut_headers().insert(
        X_FORWARDED_FOR.to_owned(),
        VecDeque::from(["1.2.3.4".to_owned()]),
    );
    let _: Option<VecDeque<String>> = empty_val_req.get_mut_headers().insert(
        HEADER_SEC_FETCH_SITE.to_owned(),
        VecDeque::from(["same-origin".to_owned()]),
    );
    let scan_noproxy: ScannedBotHeaders<'_> = scan_bot_headers(empty_val_req.get_headers(), false);
    assert!(scan_noproxy.has_sec_fetch);
    assert!(scan_noproxy.x_real_ip.is_none());
    assert!(scan_noproxy.x_forwarded_for.is_none());
    let scan_proxy: ScannedBotHeaders<'_> = scan_bot_headers(empty_val_req.get_headers(), true);
    assert_eq!(scan_proxy.x_real_ip, Some("1.2.3.4"));
    assert_eq!(scan_proxy.x_forwarded_for, Some("1.2.3.4"));
    let mut large_req: Request = Request::default();
    for idx in 0usize..24usize {
        let _: Option<VecDeque<String>> = large_req
            .get_mut_headers()
            .insert(format!("x-hdr-{idx}"), VecDeque::from(["1".to_owned()]));
    }
    let _: Option<VecDeque<String>> = large_req.get_mut_headers().insert(
        USER_AGENT.to_owned(),
        VecDeque::from(["Mozilla/5.0 Chrome/120.0".to_owned()]),
    );
    let _: Option<VecDeque<String>> = large_req
        .get_mut_headers()
        .insert(ACCEPT.to_owned(), VecDeque::from(["*/*".to_owned()]));
    let _: Option<VecDeque<String>> = large_req.get_mut_headers().insert(
        ACCEPT_LANGUAGE.to_owned(),
        VecDeque::from(["en".to_owned()]),
    );
    let _: Option<VecDeque<String>> = large_req.get_mut_headers().insert(
        X_FORWARDED_FOR.to_owned(),
        VecDeque::from(["2.2.2.2".to_owned()]),
    );
    let _: Option<VecDeque<String>> = large_req
        .get_mut_headers()
        .insert(X_REAL_IP.to_owned(), VecDeque::from(["3.3.3.3".to_owned()]));
    let scan_big_no: ScannedBotHeaders<'_> = scan_bot_headers(large_req.get_headers(), false);
    assert!(!scan_big_no.scanned_sec_headers);
    let an_missing: u16 = compute_header_anomalies_from_scan(
        &large_req,
        &scan_big_no,
        256,
        UA_HINT_MOZILLA5 | UA_HINT_CHROME_EDGE,
    );
    assert!((an_missing & ANOMALY_MISSING_SEC_FETCH) != 0);
    assert!((an_missing & ANOMALY_MISSING_SEC_CH_UA) != 0);
    let _: Option<VecDeque<String>> = large_req.get_mut_headers().insert(
        HEADER_SEC_FETCH_SITE.to_owned(),
        VecDeque::from(["none".to_owned()]),
    );
    let _: Option<VecDeque<String>> = large_req.get_mut_headers().insert(
        HEADER_SEC_CH_UA.to_owned(),
        VecDeque::from(["\"Chromium\"".to_owned()]),
    );
    let scan_big_yes: ScannedBotHeaders<'_> = scan_bot_headers(large_req.get_headers(), true);
    assert_eq!(scan_big_yes.x_real_ip, Some("3.3.3.3"));
    let an_present: u16 = compute_header_anomalies_from_scan(
        &large_req,
        &scan_big_yes,
        256,
        UA_HINT_MOZILLA5 | UA_HINT_CHROME_EDGE,
    );
    assert_eq!(an_present, ANOMALY_NONE);
    let _: Option<VecDeque<String>> = large_req.get_mut_headers().insert(
        HEADER_SEC_FETCH_MODE.to_owned(),
        VecDeque::from(["navigate".to_owned()]),
    );
    let scan_big_mode: ScannedBotHeaders<'_> = scan_bot_headers(large_req.get_headers(), true);
    let an_mode: u16 = compute_header_anomalies_from_scan(
        &large_req,
        &scan_big_mode,
        256,
        UA_HINT_MOZILLA5 | UA_HINT_CHROME_EDGE,
    );
    assert_eq!(an_mode, ANOMALY_NONE);
}

#[test]
fn test_bot_guard_r88_short_ua_lockfree_shard_and_proxy_hints() {
    let mut cfg: BotGuardConfig = BotGuardConfig::default();
    let _: &mut BotGuardConfig = cfg.set_rate_max_requests(100).set_trust_proxy_headers(true);
    let eng: BotGuardEngine = BotGuardEngine::compile(cfg).unwrap();
    assert_eq!(
        eng.classify_user_agent(b"curl/8.4.0"),
        BotCategory::HeadlessAutomation
    );
    assert_eq!(
        eng.classify_user_agent(b"short-agent"),
        BotCategory::Standard
    );
    assert_eq!(
        eng.classify_user_agent(b"Mozilla/5.0 (x17)"),
        BotCategory::Standard
    );
    let shard: Arc<BotRateShard> = Arc::new(BotRateShard {
        fast_key: AtomicU64::new(0),
        fast_state: AtomicU64::new(0),
        entries: Mutex::new(Vec::new()),
    });
    assert!(!shard.record_hit(0, 100, 50, 2, 2));
    assert!(!shard.record_hit(10, 100, 50, 2, 1));
    assert!(!shard.record_hit(10, FAST_RATE_MAX_MS, 50, 2, 2));
    assert!(!shard.record_hit(10, 100, 50, FAST_RATE_MAX_LIMIT + 1, 2));
    assert!(!shard.record_hit(77, 100, 50, 2, 3));
    assert!(!shard.record_hit(77, 110, 50, 2, 3));
    assert!(shard.record_hit(77, 120, 50, 2, 3));
    assert!(!shard.record_hit(77, 200, 50, 2, 3));
    assert!(!shard.record_hit(88, 210, 50, 2, 3));
    assert!(!shard.record_hit(88, 220, 50, 2, 3));
    assert!(shard.record_hit(88, 230, 50, 2, 3));
    assert!(!shard.record_hit(88, 300, 50, 2, 3));
    assert!(!shard.record_hit(99, 310, 50, 2, 3));
    assert!(!shard.record_hit(111, 312, 50, 2, 3));
    assert!(!shard.record_hit(122, 314, 50, 2, 3));
    assert!(!shard.record_hit(133, 316, 50, 2, 3));
    let shard2: BotRateShard = BotRateShard {
        fast_key: AtomicU64::new(0),
        fast_state: AtomicU64::new(0),
        entries: Mutex::new(Vec::new()),
    };
    assert!(!shard2.record_hit(77, 100, 50, 2, 3));
    assert!(!shard2.record_hit(88, 100, 50, 2, 3));
    assert!(!shard2.record_hit(89, 110, 50, 2, 3));
    assert!(!shard2.record_hit(90, 120, 50, 2, 3));
    assert!(!shard2.record_hit(91, 250, 50, 2, 3));
    shard2.fast_state.store(
        (250u64 << FAST_RATE_WINDOW_SHIFT) | FAST_RATE_SATURATE_BIT,
        Ordering::Relaxed,
    );
    assert!(shard2.record_hit(77, 255, 50, 2, 3));
    let mut handles: Vec<thread::JoinHandle<()>> = Vec::new();
    for _ in 0..4usize {
        let s: Arc<BotRateShard> = Arc::clone(&shard);
        handles.push(thread::spawn(move || {
            for i in 0..500u64 {
                let _: bool = s.record_hit(77, 400 + (i / 100), 1_000, 10_000, 3);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let _client: TcpStream = TcpStream::connect(addr).await.unwrap();
        let (srv, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
        let mut stream: Stream = Stream::new(srv, RequestConfig::default(), false);
        let mut ctx_xff_ws: Context = Context::default();
        ctx_xff_ws.get_mut_request().set_path("/p".to_owned());
        for (k, v) in [
            (USER_AGENT, "short-agent"),
            (ACCEPT, "*/*"),
            (ACCEPT_LANGUAGE, "en"),
            (X_FORWARDED_FOR, "   "),
            (X_REAL_IP, "   "),
        ] {
            let _: Option<VecDeque<String>> = ctx_xff_ws
                .get_mut_request()
                .get_mut_headers()
                .insert(k.to_owned(), VecDeque::from([v.to_owned()]));
        }
        let _: BotAssessment = eng.evaluate(&mut stream, &mut ctx_xff_ws);
        let mut ctx_xri: Context = Context::default();
        ctx_xri.get_mut_request().set_path("/p".to_owned());
        for (k, v) in [
            (USER_AGENT, "short-agent"),
            (ACCEPT, "*/*"),
            (ACCEPT_LANGUAGE, "en"),
            (X_REAL_IP, "198.51.100.9"),
        ] {
            let _: Option<VecDeque<String>> = ctx_xri
                .get_mut_request()
                .get_mut_headers()
                .insert(k.to_owned(), VecDeque::from([v.to_owned()]));
        }
        let _: BotAssessment = eng.evaluate(&mut stream, &mut ctx_xri);
        let mut ctx_xff_ok: Context = Context::default();
        ctx_xff_ok.get_mut_request().set_path("/p".to_owned());
        for (k, v) in [
            (USER_AGENT, "short-agent"),
            (ACCEPT, "*/*"),
            (ACCEPT_LANGUAGE, "en"),
            (X_FORWARDED_FOR, "198.51.100.5"),
        ] {
            let _: Option<VecDeque<String>> = ctx_xff_ok
                .get_mut_request()
                .get_mut_headers()
                .insert(k.to_owned(), VecDeque::from([v.to_owned()]));
        }
        let _: BotAssessment = eng.evaluate(&mut stream, &mut ctx_xff_ok);
    });
}
