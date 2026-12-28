use super::*;

fn make_ctx(method: Method, path: &str, version: HttpVersion, headers: &[(&str, &str)]) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_method(method);
    ctx.get_mut_request().set_path(path.to_owned());
    ctx.get_mut_request().set_version(version);
    for &(key, value) in headers {
        let mut vals: VecDeque<String> = VecDeque::new();
        vals.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(key.to_owned(), vals);
    }
    ctx
}

fn make_tcp_stream_pair() -> (Runtime, Stream, TcpStream) {
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    let (stream, peer): (Stream, TcpStream) = rt.block_on(async {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (client_res, server_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
            join!(TcpStream::connect(addr), listener.accept());
        let client: TcpStream = client_res.unwrap();
        let (server_sock, _): (TcpStream, SocketAddr) = server_res.unwrap();
        (
            Stream::new(client, RequestConfig::default(), false),
            server_sock,
        )
    });
    (rt, stream, peer)
}

#[test]
fn test_robots_helpers_simd_patterns_and_validation() {
    assert_eq!(method_to_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_to_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_to_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_to_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(method_to_bit(&Method::Connect), METHOD_BIT_OTHER);
    assert_eq!(trim_ows(b" \t hello \t "), b"hello");
    assert_eq!(trim_ows(b"   "), b"");
    assert_eq!(find_byte_simd(b"0123456789abcdef,tail", b','), Some(16));
    assert_eq!(find_byte_simd(b"0123456789abcde,tail", b','), Some(15));
    assert_eq!(find_byte_simd(b"0123456789abcdef01234", b','), None);
    assert_eq!(find_byte_simd(b"short,val", b','), Some(5));
    assert_eq!(find_byte_simd(b"short", b','), None);
    assert!(!has_invalid_header_byte_simd(
        b"0123456789abcdef\tclean-value"
    ));
    assert!(has_invalid_header_byte_simd(b"0123456789abcd\r\n"));
    assert!(has_invalid_header_byte_simd(b"0123456789abcde\x7f"));
    assert!(has_invalid_header_byte_simd(b"bad\x01tail"));
    assert!(has_invalid_header_byte_simd(b"bad\x7f"));
    assert!(!has_invalid_header_byte_simd(b"ok\tval"));
    assert!(!contains_ascii_icase_simd(b"abc", b""));
    assert!(!contains_ascii_icase_simd(b"abc", b"abcd"));
    assert!(contains_ascii_icase_simd(
        b"Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com)",
        b"gptbot"
    ));
    assert!(contains_ascii_icase_simd(
        b"ggggggggggggggggggggggggGPTBot/1.0",
        b"gptbot"
    ));
    assert!(!contains_ascii_icase_simd(
        b"ggggggggggggggggggggggggGoogleChrome/130",
        b"gptbot"
    ));
    assert!(contains_ascii_icase_simd(
        b"01234567890123456789-bot/1",
        b"-bot"
    ));
    assert!(!contains_ascii_icase_simd(
        b"01234567890123456789-xyz/1",
        b"-bot"
    ));
    assert!(contains_ascii_icase_simd(b"123-bot", b"-bot"));
    assert!(!contains_ascii_icase_simd(b"123-xyz", b"-bot"));
    assert!(contains_ascii_icase_simd(b"Hello ClaudeBot", b"claudebot"));
    assert!(!contains_ascii_icase_simd(b"Hello Browser", b"claudebot"));
    let etag: String = format_strong_etag(0x0123_4567_89ab_cdef);
    assert_eq!(etag, "\"0123456789abcdef\"");
    assert!(if_none_match_matches("*", &etag));
    assert!(if_none_match_matches(&etag, &etag));
    assert!(if_none_match_matches(
        "\"aaaaaaaaaaaaaaaa\", W/\"0123456789abcdef\"",
        &etag
    ));
    assert!(!if_none_match_matches("W", &etag));
    assert!(!if_none_match_matches("X/\"0123456789abcdef\"", &etag));
    assert!(!if_none_match_matches("WX\"0123456789abcdef\"", &etag));
    assert!(!if_none_match_matches("\"bbbbbbbbbbbbbbbb\"", &etag));
    assert_eq!(normalize_path("/").unwrap(), "/");
    assert_eq!(normalize_path("/admin/").unwrap(), "/admin");
    assert!(normalize_path("relative").is_err());
    assert!(normalize_path("/bad\r\n").is_err());
    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/admin", "/admin"));
    assert!(path_matches_prefix("/admin/users", "/admin"));
    assert!(!path_matches_prefix("/administrator", "/admin"));
    assert!(!path_matches_prefix("/public", "/admin"));
    assert_eq!(strip_host_port("Example.COM:8080"), "Example.COM");
    assert_eq!(strip_host_port("example.com"), "example.com");
    assert_eq!(strip_host_port("[::1]:8080"), "[::1]");
    assert_eq!(strip_host_port("[::1"), "[::1");
    assert_eq!(
        normalize_host("API.Example.COM:443").unwrap(),
        "api.example.com"
    );
    assert!(normalize_host("").is_err());
    assert!(normalize_host("bad/host").is_err());
    assert!(normalize_host("bad host").is_err());
    assert!(normalize_host("bad\r\n").is_err());
    assert!(compile_rule_pattern(false, "").is_err());
    assert!(compile_rule_pattern(true, "").is_err());
    assert!(compile_rule_pattern(false, "no-slash").is_err());
    assert!(compile_rule_pattern(false, "/bad\r\n").is_err());
    let simple: CompiledRulePattern = compile_rule_pattern(false, "/private/").unwrap();
    assert!(matches_rfc9309_pattern(&simple, b"/private/data"));
    assert!(!matches_rfc9309_pattern(&simple, b"/public"));
    let exact: CompiledRulePattern = compile_rule_pattern(true, "/exact$").unwrap();
    assert!(matches_rfc9309_pattern(&exact, b"/exact"));
    assert!(!matches_rfc9309_pattern(&exact, b"/exact/more"));
    assert!(!matches_rfc9309_pattern(&exact, b"/other"));
    let wild_end: CompiledRulePattern = compile_rule_pattern(false, "/*.pdf$").unwrap();
    assert!(matches_rfc9309_pattern(&wild_end, b"/docs/report.pdf"));
    assert!(!matches_rfc9309_pattern(&wild_end, b"/docs/report.pdf?v=1"));
    assert!(!matches_rfc9309_pattern(&wild_end, b"/a"));
    let wild_start: CompiledRulePattern = compile_rule_pattern(false, "*.pdf$").unwrap();
    assert!(matches_rfc9309_pattern(&wild_start, b"/docs/report.pdf"));
    let wild_mid: CompiledRulePattern = compile_rule_pattern(false, "/a**b*c*").unwrap();
    assert!(matches_rfc9309_pattern(&wild_mid, b"/aXXbYYcZZ"));
    assert!(!matches_rfc9309_pattern(&wild_mid, b"/aXXdYYcZZ"));
    let wild_tail: CompiledRulePattern = compile_rule_pattern(false, "/a*z").unwrap();
    assert!(matches_rfc9309_pattern(&wild_tail, b"/a123z456"));
    assert!(!matches_rfc9309_pattern(&wild_tail, b"/a123456"));
    assert!(format_directives(Some("bad\r\nbot"), &[RobotsDirective::NoIndex]).is_err());
    assert!(format_directives(Some("   "), &[RobotsDirective::NoIndex]).is_err());
    assert!(format_directives(Some("bot:name"), &[RobotsDirective::NoIndex]).is_err());
    assert!(format_directives(Some("bot name"), &[RobotsDirective::NoIndex]).is_err());
    assert_eq!(find_subslice(b"abc", b"abcd"), None);
    assert_eq!(find_subslice(b"abxabc", b"abc"), Some(3));
    assert_eq!(find_subslice(b"abxabd", b"abc"), None);
}

#[test]
fn test_robots_config_errors_and_display() {
    let errors: Vec<RobotsError> = vec![
        RobotsError::EmptyUserAgent,
        RobotsError::InvalidPath("bad".to_owned()),
        RobotsError::InvalidHeaderValue("bad\r\n".to_owned()),
        RobotsError::InvalidHost("bad host".to_owned()),
        RobotsError::InvalidSitemap("".to_owned()),
        RobotsError::InvalidRulePattern("bad".to_owned()),
        RobotsError::DuplicateHostOverride("dup.example.com".to_owned()),
        RobotsError::EmptyTagDirectives,
        RobotsError::AlreadyInitialized,
    ];
    for err in &errors {
        assert!(!err.to_string().is_empty());
    }
    assert_eq!(
        RobotsEngine::compile(RobotsConfig::default().with_robots_path("robots.txt")).err(),
        Some(RobotsError::InvalidPath("robots.txt".to_owned()))
    );
    assert_eq!(
        RobotsEngine::compile(RobotsConfig::default().with_cache_control("bad\r\n")).err(),
        Some(RobotsError::InvalidHeaderValue("bad\r\n".to_owned()))
    );
    assert_eq!(
        RobotsEngine::compile(RobotsConfig::default().with_group(RobotsGroup::new([""; 0]))).err(),
        Some(RobotsError::EmptyUserAgent)
    );
    assert_eq!(
        RobotsEngine::compile(RobotsConfig::default().with_group(RobotsGroup::new(["  "]))).err(),
        Some(RobotsError::EmptyUserAgent)
    );
    assert_eq!(
        RobotsEngine::compile(RobotsConfig::default().with_group(RobotsGroup::new(["bot\n"])))
            .err(),
        Some(RobotsError::EmptyUserAgent)
    );
    assert_eq!(
        RobotsEngine::compile(RobotsConfig::default().with_sitemap("")).err(),
        Some(RobotsError::InvalidSitemap("".to_owned()))
    );
    assert_eq!(
        RobotsEngine::compile(RobotsConfig::default().with_sitemap("https://a.com\r\n")).err(),
        Some(RobotsError::InvalidSitemap("https://a.com\r\n".to_owned()))
    );
    assert_eq!(
        RobotsEngine::compile(RobotsConfig::default().with_canonical_host("bad host")).err(),
        Some(RobotsError::InvalidHost("bad host".to_owned()))
    );
    assert_eq!(
        RobotsEngine::compile(
            RobotsConfig::default()
                .with_host_override(RobotsHostPolicy::new("a.example.com"))
                .with_host_override(RobotsHostPolicy::new("A.EXAMPLE.COM:8080"))
        )
        .err(),
        Some(RobotsError::DuplicateHostOverride(
            "a.example.com".to_owned()
        ))
    );
    assert_eq!(
        RobotsEngine::compile(
            RobotsConfig::default()
                .with_tag_rule(RobotsTagRule::suffix("", [RobotsDirective::All]))
        )
        .err(),
        Some(RobotsError::InvalidPath("".to_owned()))
    );
    assert_eq!(
        RobotsEngine::compile(
            RobotsConfig::default().with_tag_rule(RobotsTagRule::exact("/a", []))
        )
        .err(),
        Some(RobotsError::EmptyTagDirectives)
    );
    assert_eq!(
        RobotsEngine::compile(RobotsConfig::default().with_tag_rule(
            RobotsTagRule::exact("/a", [RobotsDirective::NoIndex]).for_bot("bad:bot")
        ))
        .err(),
        Some(RobotsError::InvalidHeaderValue("bad:bot".to_owned()))
    );
    assert_eq!(
        RobotsEngine::compile(RobotsConfig::default().with_tag_rule(RobotsTagRule::exact(
            "/a",
            [RobotsDirective::UnavailableAfter("".to_owned())]
        )))
        .err(),
        Some(RobotsError::InvalidHeaderValue("".to_owned()))
    );
    assert_eq!(
        RobotsEngine::compile(RobotsConfig::default().with_excluded_path("no-slash")).err(),
        Some(RobotsError::InvalidPath("no-slash".to_owned()))
    );
    assert_eq!(
        RobotsEngine::compile(RobotsConfig::default().with_excluded_prefix("no-slash")).err(),
        Some(RobotsError::InvalidPath("no-slash".to_owned()))
    );
    assert_eq!(
        RobotsEngine::compile(RobotsConfig::default().with_default_tag_directives([
            RobotsDirective::UnavailableAfter("bad\r\n".to_owned())
        ]))
        .err(),
        Some(RobotsError::InvalidHeaderValue("bad\r\n".to_owned()))
    );
}

#[test]
fn test_robots_txt_serialization_presets_host_overrides_and_rfc9309_precedence() {
    let config: RobotsConfig = RobotsConfig::default()
        .with_ai_preset(RobotsAiPreset::BlockTrainingCrawlers)
        .with_ai_preset(RobotsAiPreset::AllowAll)
        .with_group(
            RobotsGroup::new(["*"])
                .with_allow("/admin/public")
                .with_disallow("/admin")
                .with_disallow("/admin/public")
                .with_disallow("")
                .with_crawl_delay(5),
        )
        .with_group(
            RobotsGroup::new(["Googlebot"])
                .with_allow("/admin/special")
                .with_disallow("/admin"),
        )
        .with_sitemap("https://example.com/sitemap.xml")
        .with_canonical_host("example.com")
        .with_host_override(
            RobotsHostPolicy::new("staging.example.com")
                .with_ai_preset(RobotsAiPreset::BlockAllAiCrawlers)
                .with_group(RobotsGroup::new(["*"]).with_disallow("/"))
                .with_sitemap("https://staging.example.com/sitemap.xml")
                .with_canonical_host("staging.example.com"),
        )
        .with_host_override(
            RobotsHostPolicy::new("open.example.com")
                .with_group(RobotsGroup::new(["CustomBot"]).with_allow("/")),
        );
    let engine: RobotsEngine = RobotsEngine::compile(config).unwrap();
    let default_txt: &str = engine.robots_txt_for_host(None);
    assert!(default_txt.contains("User-agent: GPTBot\n"));
    assert!(default_txt.contains("Crawl-delay: 5\n"));
    assert!(default_txt.contains("Sitemap: https://example.com/sitemap.xml\n"));
    assert!(default_txt.contains("Host: example.com\n"));
    assert!(!engine.etag_for_host(None).is_empty());
    let staging_txt: &str = engine.robots_txt_for_host(Some("STAGING.EXAMPLE.COM:8443"));
    assert!(staging_txt.contains("User-agent: PerplexityBot\n"));
    assert!(staging_txt.contains("Host: staging.example.com\n"));
    assert_eq!(engine.robots_txt_for_host(Some("   ")), default_txt);
    assert_eq!(
        engine.robots_txt_for_host(Some("unknown.example.com")),
        default_txt
    );
    let gpt_eval: RobotsEvaluation =
        engine.evaluate_crawler("Mozilla/5.0 GPTBot/1.0", "/articles/1", None);
    assert!(!gpt_eval.get_allowed());
    assert_eq!(
        gpt_eval.try_get_matched_group_agent().as_deref(),
        Some("gptbot")
    );
    assert_eq!(gpt_eval.try_get_matched_rule().as_deref(), Some("/"));
    let gbot_allowed: RobotsEvaluation =
        engine.evaluate_crawler("Googlebot/2.1", "/admin/special/page", None);
    assert!(gbot_allowed.get_allowed());
    let gbot_blocked: RobotsEvaluation =
        engine.evaluate_crawler("Googlebot/2.1", "/admin/secret", None);
    assert!(!gbot_blocked.get_allowed());
    let gbot_unmatched: RobotsEvaluation =
        engine.evaluate_crawler("Googlebot/2.1", "/public/index.html", None);
    assert!(gbot_unmatched.get_allowed());
    assert_eq!(gbot_unmatched.try_get_matched_rule().as_deref(), None);
    let tie_eval: RobotsEvaluation =
        engine.evaluate_crawler("UnknownBot/1.0", "/admin/public", None);
    assert!(tie_eval.get_allowed());
    let empty_ua_eval: RobotsEvaluation = engine.evaluate_crawler("", "/admin/secret", None);
    assert!(!empty_ua_eval.get_allowed());
    let open_eval: RobotsEvaluation =
        engine.evaluate_crawler("UnknownBot/1.0", "/anything", Some("open.example.com"));
    assert!(open_eval.get_allowed());
    assert_eq!(open_eval.try_get_matched_group_agent().as_deref(), None);
}

#[test]
fn test_robots_engine_request_response_exclusions_and_telemetry() {
    let mut cfg: RobotsConfig = RobotsConfig::default()
        .with_mode(RobotsMode::Enforce)
        .with_enforce_crawlers(true)
        .with_group(RobotsGroup::new(["BadBot"]).with_disallow("/secret"))
        .with_tag_rule(RobotsTagRule::exact(
            "/login",
            [
                RobotsDirective::NoIndex,
                RobotsDirective::NoFollow,
                RobotsDirective::NoArchive,
                RobotsDirective::NoSnippet,
                RobotsDirective::NoImageIndex,
                RobotsDirective::NoAi,
                RobotsDirective::NoImageAi,
                RobotsDirective::None,
                RobotsDirective::All,
                RobotsDirective::MaxSnippet(120),
                RobotsDirective::UnavailableAfter("2030-01-01".to_owned()),
            ],
        ))
        .with_tag_rule(
            RobotsTagRule::prefix("/api", [RobotsDirective::NoIndex]).for_bot("googlebot"),
        )
        .with_tag_rule(RobotsTagRule::suffix(".pdf", [RobotsDirective::NoAi]))
        .with_default_tag_directives([RobotsDirective::All])
        .with_excluded_path("/healthz")
        .with_excluded_prefix("/internal")
        .with_excluded_method(Method::Options)
        .with_blocked_body("crawler denied");
    for i in 0..17usize {
        cfg = cfg.with_tag_rule(RobotsTagRule::exact(
            "/many-tags",
            [RobotsDirective::MaxSnippet(i as i32)],
        ));
    }
    let engine: RobotsEngine = RobotsEngine::compile(cfg).unwrap();
    let etag: String = engine.etag_for_host(None).to_owned();
    let mut get_h2: Context = make_ctx(Method::Get, "/robots.txt", HttpVersion::Http2, &[]);
    assert_eq!(
        engine.evaluate_request(&mut get_h2),
        RobotsDecision::ServedRobotsTxt
    );
    assert_eq!(
        get_h2.get_response().get_status_code(),
        HttpStatus::Ok.code()
    );
    assert!(!get_h2.get_response().get_body().is_empty());
    let mut head_h2: Context = make_ctx(Method::Head, "/robots.txt", HttpVersion::Http2, &[]);
    assert_eq!(
        engine.evaluate_request(&mut head_h2),
        RobotsDecision::ServedRobotsTxt
    );
    assert!(head_h2.get_response().get_body().is_empty());
    let mut inm_h2: Context = make_ctx(
        Method::Get,
        "/robots.txt",
        HttpVersion::Http2,
        &[(IF_NONE_MATCH, &etag)],
    );
    assert_eq!(
        engine.evaluate_request(&mut inm_h2),
        RobotsDecision::ServedNotModified
    );
    assert_eq!(
        inm_h2.get_response().get_status_code(),
        HttpStatus::NotModified.code()
    );
    let mut skipped_path: Context = make_ctx(Method::Get, "/healthz", HttpVersion::Http1_1, &[]);
    assert_eq!(
        engine.evaluate_request(&mut skipped_path),
        RobotsDecision::Skipped
    );
    let mut skipped_prefix: Context =
        make_ctx(Method::Get, "/internal/status", HttpVersion::Http1_1, &[]);
    assert_eq!(
        engine.evaluate_request(&mut skipped_prefix),
        RobotsDecision::Skipped
    );
    let mut skipped_method: Context =
        make_ctx(Method::Options, "/secret", HttpVersion::Http1_1, &[]);
    assert_eq!(
        engine.evaluate_request(&mut skipped_method),
        RobotsDecision::Skipped
    );
    let mut blocked_h2: Context = make_ctx(
        Method::Get,
        "/secret/data",
        HttpVersion::Http2,
        &[(USER_AGENT, "BadBot/1.0")],
    );
    assert_eq!(
        engine.evaluate_request(&mut blocked_h2),
        RobotsDecision::Blocked
    );
    assert_eq!(
        blocked_h2.get_response().get_status_code(),
        HttpStatus::Forbidden.code()
    );
    assert_eq!(blocked_h2.get_response().get_body(), b"crawler denied");
    assert_eq!(
        RobotsPlugin::decision(&blocked_h2),
        Some(RobotsDecision::Blocked)
    );
    assert_eq!(
        RobotsPlugin::evaluation(&blocked_h2).map(|e: RobotsEvaluation| e.get_allowed()),
        Some(false)
    );
    let mut blocked_head: Context = make_ctx(
        Method::Head,
        "/secret/data",
        HttpVersion::Http1_1,
        &[(USER_AGENT, "BadBot/1.0")],
    );
    assert_eq!(
        engine.evaluate_request(&mut blocked_head),
        RobotsDecision::Blocked
    );
    assert!(blocked_head.get_response().get_body().is_empty());
    let mut allowed_ctx: Context = make_ctx(
        Method::Get,
        "/public",
        HttpVersion::Http1_1,
        &[(USER_AGENT, "BadBot/1.0")],
    );
    assert_eq!(
        engine.evaluate_request(&mut allowed_ctx),
        RobotsDecision::Allowed
    );
    let mut login_ctx: Context = make_ctx(Method::Get, "/login/", HttpVersion::Http1_1, &[]);
    assert_eq!(engine.apply_response_headers(&mut login_ctx), 1);
    let mut root_ctx: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1, &[]);
    assert_eq!(engine.apply_response_headers(&mut root_ctx), 1);
    let mut api_pdf: Context = make_ctx(Method::Get, "/api/doc.pdf", HttpVersion::Http1_1, &[]);
    assert_eq!(engine.apply_response_headers(&mut api_pdf), 2);
    let mut many_ctx: Context = make_ctx(Method::Get, "/many-tags", HttpVersion::Http1_1, &[]);
    assert_eq!(engine.apply_response_headers(&mut many_ctx), 17);
    let mut robots_resp: Context = make_ctx(Method::Get, "/robots.txt", HttpVersion::Http1_1, &[]);
    assert_eq!(engine.apply_response_headers(&mut robots_resp), 0);
    assert_eq!(engine.apply_response_headers(&mut skipped_path), 0);
    let snap: RobotsMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_robots_txt_served(), 2);
    assert_eq!(snap.get_robots_txt_not_modified(), 1);
    assert_eq!(snap.get_crawlers_blocked(), 2);
    assert_eq!(snap.get_skipped(), 3);
    assert_eq!(snap.get_x_robots_tagged(), 4);
    engine.reset_metrics();
    assert_eq!(engine.metrics(), RobotsMetricsSnapshot::default());
}

#[test]
fn test_robots_monitor_mode_no_etag_no_cache_control_and_large_exclusions() {
    let mut cfg: RobotsConfig = RobotsConfig::default()
        .with_mode(RobotsMode::Monitor)
        .with_enforce_crawlers(true)
        .with_serve_robots_txt(false)
        .with_emit_etag(false)
        .with_cache_control("")
        .with_group(RobotsGroup::new(["BadBot"]).with_disallow("/secret"));
    for i in 0..10usize {
        cfg = cfg.with_excluded_path(format!("/skip-{i}"));
    }
    let engine: RobotsEngine = RobotsEngine::compile(cfg).unwrap();
    let mut mon_ctx: Context = make_ctx(
        Method::Get,
        "/secret",
        HttpVersion::Http1_1,
        &[(USER_AGENT, "BadBot/2.0")],
    );
    assert_eq!(
        engine.evaluate_request(&mut mon_ctx),
        RobotsDecision::Monitored
    );
    assert_eq!(engine.metrics().get_crawlers_monitored(), 1);
    assert_eq!(engine.apply_response_headers(&mut mon_ctx), 0);
    let mut skip_set_hit: Context = make_ctx(Method::Get, "/skip-5", HttpVersion::Http1_1, &[]);
    assert_eq!(
        engine.evaluate_request(&mut skip_set_hit),
        RobotsDecision::Skipped
    );
    let mut skip_set_miss: Context = make_ctx(Method::Get, "/other", HttpVersion::Http1_1, &[]);
    assert_eq!(
        engine.evaluate_request(&mut skip_set_miss),
        RobotsDecision::Allowed
    );
    let no_enforce: RobotsEngine = RobotsEngine::compile(
        RobotsConfig::default()
            .with_enforce_crawlers(false)
            .with_emit_etag(false)
            .with_cache_control("")
            .with_tag_rule(RobotsTagRule::exact(
                "/only-this",
                [RobotsDirective::NoIndex],
            )),
    )
    .unwrap();
    let mut r_h2: Context = make_ctx(Method::Get, "/robots.txt", HttpVersion::Http2, &[]);
    assert_eq!(
        no_enforce.evaluate_request(&mut r_h2),
        RobotsDecision::ServedRobotsTxt
    );
    let mut miss_tag: Context = make_ctx(Method::Get, "/elsewhere", HttpVersion::Http1_1, &[]);
    assert_eq!(
        no_enforce.evaluate_request(&mut miss_tag),
        RobotsDecision::Allowed
    );
    assert_eq!(no_enforce.apply_response_headers(&mut miss_tag), 0);
    let no_disallow: RobotsEngine = RobotsEngine::compile(
        RobotsConfig::default()
            .with_enforce_crawlers(true)
            .with_group(RobotsGroup::new(["*"]).with_allow("/")),
    )
    .unwrap();
    let mut allow_ctx: Context = make_ctx(Method::Get, "/any", HttpVersion::Http1_1, &[]);
    assert_eq!(
        no_disallow.evaluate_request(&mut allow_ctx),
        RobotsDecision::Allowed
    );
}

#[test]
fn test_robots_global_plugin_hooks_and_h11_wire() {
    assert!(!RobotsPlugin::is_initialized());
    assert!(RobotsPlugin::engine().is_none());
    assert_eq!(RobotsPlugin::metrics(), RobotsMetricsSnapshot::default());
    RobotsPlugin::reset_metrics();
    let (rt, mut stream, mut peer): (Runtime, Stream, TcpStream) = make_tcp_stream_pair();
    let mut uninit_ctx: Context = make_ctx(Method::Get, "/robots.txt", HttpVersion::Http1_1, &[]);
    assert_eq!(
        RobotsRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        RobotsResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    rt.block_on(async {
        let req_hook: RobotsRequestHook =
            RobotsRequestHook::new(&mut stream, &mut uninit_ctx).await;
        assert_eq!(
            req_hook.handle(&mut stream, &mut uninit_ctx).await,
            Status::Continue
        );
        let resp_hook: RobotsResponseHook =
            RobotsResponseHook::new(&mut stream, &mut uninit_ctx).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut uninit_ctx).await,
            Status::Continue
        );
    });
    let engine: RobotsEngine = RobotsPlugin::init(
        RobotsConfig::default()
            .with_enforce_crawlers(true)
            .with_group(RobotsGroup::new(["GPTBot"]).with_disallow("/"))
            .with_tag_rule(RobotsTagRule::prefix("/docs", [RobotsDirective::NoAi])),
    )
    .unwrap();
    assert!(RobotsPlugin::is_initialized());
    assert!(RobotsPlugin::engine().is_some());
    assert_eq!(
        RobotsPlugin::init(RobotsConfig::default()).err(),
        Some(RobotsError::AlreadyInitialized)
    );
    let etag: String = engine.etag_for_host(None).to_owned();
    let mut get_h11: Context = make_ctx(Method::Get, "/robots.txt", HttpVersion::Http1_1, &[]);
    assert_eq!(
        RobotsRequestHook::try_handle_sync(&mut stream, &mut get_h11),
        None
    );
    let mut head_h11: Context = make_ctx(Method::Head, "/robots.txt", HttpVersion::Http1_1, &[]);
    assert_eq!(
        RobotsRequestHook::try_handle_sync(&mut stream, &mut head_h11),
        None
    );
    let mut inm_h11: Context = make_ctx(
        Method::Get,
        "/robots.txt",
        HttpVersion::Http1_1,
        &[(IF_NONE_MATCH, &etag)],
    );
    assert_eq!(
        RobotsRequestHook::try_handle_sync(&mut stream, &mut inm_h11),
        None
    );
    let mut block_h11: Context = make_ctx(
        Method::Get,
        "/docs/guide",
        HttpVersion::Http1_1,
        &[(USER_AGENT, "GPTBot/1.0")],
    );
    assert_eq!(
        RobotsRequestHook::try_handle_sync(&mut stream, &mut block_h11),
        None
    );
    let mut direct_get: Context = make_ctx(Method::Get, "/robots.txt", HttpVersion::Http1_1, &[]);
    let mut direct_ok: Context = make_ctx(Method::Get, "/docs/guide", HttpVersion::Http1_1, &[]);
    assert_eq!(
        RobotsRequestHook::try_handle_sync(&mut stream, &mut direct_ok),
        Some(Status::Continue)
    );
    assert_eq!(
        RobotsResponseHook::try_handle_sync(&mut stream, &mut direct_ok),
        Some(Status::Continue)
    );
    assert!(
        direct_ok
            .get_response()
            .get_headers()
            .contains_key(HEADER_X_ROBOTS_TAG)
    );
    rt.block_on(async {
        for ctx in [
            &mut get_h11,
            &mut head_h11,
            &mut inm_h11,
            &mut block_h11,
            &mut direct_get,
        ] {
            let h: RobotsRequestHook = RobotsRequestHook::new(&mut stream, ctx).await;
            assert_eq!(h.handle(&mut stream, ctx).await, Status::Reject);
        }
        let ok_hook: RobotsRequestHook = RobotsRequestHook::new(&mut stream, &mut direct_ok).await;
        assert_eq!(
            ok_hook.handle(&mut stream, &mut direct_ok).await,
            Status::Continue
        );
        let resp_hook: RobotsResponseHook =
            RobotsResponseHook::new(&mut stream, &mut direct_ok).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut direct_ok).await,
            Status::Continue
        );
        drop(stream);
        let mut received: Vec<u8> = Vec::new();
        let _: usize = peer.read_to_end(&mut received).await.unwrap();
        let wire_text: String = String::from_utf8(received).unwrap();
        assert!(wire_text.contains("HTTP/1.1 200 OK\r\n"));
        assert!(wire_text.contains("HTTP/1.1 304 Not Modified\r\n"));
        assert!(wire_text.contains("HTTP/1.1 403 Forbidden\r\n"));
        assert!(wire_text.contains("User-agent: GPTBot\nDisallow: /\n"));
    });
    assert!(RobotsPlugin::metrics().get_robots_txt_served() >= 3);
    assert_eq!(RobotsPlugin::metrics().get_robots_txt_not_modified(), 1);
    assert_eq!(RobotsPlugin::metrics().get_crawlers_blocked(), 1);
    RobotsPlugin::reset_metrics();
    assert_eq!(RobotsPlugin::metrics(), RobotsMetricsSnapshot::default());
}

#[test]
fn test_robots_remaining_policy_and_response_edges() {
    let host_only_engine: RobotsEngine = RobotsEngine::compile(
        RobotsConfig::default()
            .with_canonical_host("only.example.com")
            .with_excluded_prefix("/health"),
    )
    .unwrap();
    assert_eq!(
        host_only_engine.robots_txt_for_host(None),
        "Host: only.example.com\n"
    );
    let mut ctx_no_tags: Context = make_ctx(Method::Get, "/page", HttpVersion::Http1_1, &[]);
    assert_eq!(host_only_engine.apply_response_headers(&mut ctx_no_tags), 0);
    assert!(
        RobotsEngine::compile(
            RobotsConfig::default()
                .with_tag_rule(RobotsTagRule::suffix("", [RobotsDirective::NoIndex]))
        )
        .is_err()
    );
    assert!(
        RobotsEngine::compile(RobotsConfig::default().with_tag_rule(RobotsTagRule::suffix(
            ".pdf\r\n",
            [RobotsDirective::NoIndex]
        )))
        .is_err()
    );
    assert!(
        RobotsEngine::compile(
            RobotsConfig::default().with_group(RobotsGroup::new(["*"]).with_disallow("/bad\r\n"))
        )
        .is_err()
    );
    let multi_group_engine: RobotsEngine = RobotsEngine::compile(
        RobotsConfig::default()
            .with_group(RobotsGroup::new(["GPTBot"]).with_disallow("/private"))
            .with_group(RobotsGroup::new(["GPTBot"]).with_allow("/private"))
            .with_group(RobotsGroup::new(["GPTBot"]).with_allow("/private"))
            .with_group(RobotsGroup::new(["GPTBot"]).with_disallow("/private"))
            .with_group(RobotsGroup::new(["GPTBot"]).with_disallow("/private/secret"))
            .with_group(RobotsGroup::new(["GPTBot"]).with_disallow("/p")),
    )
    .unwrap();
    let eval_eq: RobotsEvaluation =
        multi_group_engine.evaluate_crawler("GPTBot/1.0", "/private/open", None);
    assert!(eval_eq.get_allowed());
    let eval_deep: RobotsEvaluation =
        multi_group_engine.evaluate_crawler("GPTBot/1.0", "/private/secret/key", None);
    assert!(!eval_deep.get_allowed());
    let small_path_engine: RobotsEngine =
        RobotsEngine::compile(RobotsConfig::default().with_excluded_path("/skip-one")).unwrap();
    let mut ctx_small_skip: Context = make_ctx(Method::Get, "/skip-one", HttpVersion::Http1_1, &[]);
    assert_eq!(
        small_path_engine.evaluate_request(&mut ctx_small_skip),
        RobotsDecision::Skipped
    );
    let mut large_paths_cfg: RobotsConfig = RobotsConfig::default();
    for idx in 0..=EXCLUDE_HASH_THRESHOLD {
        large_paths_cfg = large_paths_cfg.with_excluded_path(format!("/skip-{idx}"));
    }
    let large_paths_engine: RobotsEngine = RobotsEngine::compile(large_paths_cfg).unwrap();
    let mut ctx_large_skip: Context = make_ctx(Method::Get, "/skip-0", HttpVersion::Http1_1, &[]);
    assert_eq!(
        large_paths_engine.evaluate_request(&mut ctx_large_skip),
        RobotsDecision::Skipped
    );
    let monitor_engine: RobotsEngine = RobotsEngine::compile(
        RobotsConfig::default()
            .with_mode(RobotsMode::Monitor)
            .with_default_tag_directives([RobotsDirective::NoIndex]),
    )
    .unwrap();
    let mut ctx_monitor: Context = make_ctx(Method::Get, "/page", HttpVersion::Http1_1, &[]);
    assert_eq!(monitor_engine.apply_response_headers(&mut ctx_monitor), 0);
    let no_serve_engine: RobotsEngine = RobotsEngine::compile(
        RobotsConfig::default()
            .with_serve_robots_txt(false)
            .with_default_tag_directives([RobotsDirective::NoIndex]),
    )
    .unwrap();
    let mut ctx_robots_path: Context =
        make_ctx(Method::Get, "/robots.txt", HttpVersion::Http1_1, &[]);
    assert_eq!(
        no_serve_engine.apply_response_headers(&mut ctx_robots_path),
        1
    );
    let mut big_cfg: RobotsConfig = RobotsConfig::default();
    for idx in 0..66 {
        big_cfg = big_cfg.with_group(
            RobotsGroup::new([format!("CustomBot{idx}")]).with_disallow(format!("/b{idx}")),
        );
    }
    big_cfg = big_cfg.with_group(RobotsGroup::new(["CustomBot65"]).with_allow("/b65/ok"));
    let big_engine: RobotsEngine = RobotsEngine::compile(big_cfg).unwrap();
    let ev_big: RobotsEvaluation = big_engine.evaluate_crawler("CustomBot65", "/b65/ok", None);
    assert!(ev_big.get_allowed());
    let long_host: String = format!("{}.EXAMPLE.COM", "A".repeat(260));
    let override_engine: RobotsEngine = RobotsEngine::compile(
        RobotsConfig::default().with_host_override(
            RobotsHostPolicy::new("api.example.com")
                .with_group(RobotsGroup::new(["*"]).with_disallow("/")),
        ),
    )
    .unwrap();
    let ev_long_host: RobotsEvaluation =
        override_engine.evaluate_crawler("TestBot", "/ok", Some(&long_host));
    assert!(ev_long_host.get_allowed());
}

#[test]
fn robots_teddy_short_agent_and_etag_branch_coverage() {
    assert!(if_none_match_matches("W/\"abc\"", "\"abc\""));
    assert!(!if_none_match_matches("W/\"xyz\"", "\"abc\""));
    assert!(!if_none_match_matches("W_\"abc\"", "\"abc\""));
    assert!(!if_none_match_matches("X/\"abc\"", "\"abc\""));
    let short_only: RobotsEngine = RobotsEngine::compile(
        RobotsConfig::default()
            .with_group(RobotsGroup::new(["x"]).with_disallow("/secret"))
            .with_group(RobotsGroup::new(["x"]).with_allow("/secret/ok")),
    )
    .unwrap();
    assert!(
        !short_only
            .evaluate_crawler("x", "/secret", None)
            .get_allowed()
    );
    assert!(
        short_only
            .evaluate_crawler("x", "/secret/ok", None)
            .get_allowed()
    );
    assert!(
        short_only
            .evaluate_crawler("z", "/secret", None)
            .get_allowed()
    );
    let mut big_short_cfg: RobotsConfig = RobotsConfig::default();
    for idx in 0..65 {
        big_short_cfg = big_short_cfg
            .with_group(RobotsGroup::new([format!("Bot{idx}")]).with_disallow(format!("/p{idx}")));
    }
    big_short_cfg = big_short_cfg
        .with_group(RobotsGroup::new(["q"]).with_disallow("/q-only"))
        .with_group(RobotsGroup::new(["q"]).with_allow("/q-only/ok"));
    let big_short: RobotsEngine = RobotsEngine::compile(big_short_cfg).unwrap();
    assert!(
        big_short
            .evaluate_crawler("q", "/q-only/ok", None)
            .get_allowed()
    );
    let mut teddy_cfg: RobotsConfig =
        RobotsConfig::default().with_group(RobotsGroup::new(["ab"]).with_disallow("/ab"));
    for tok in ["cc", "ff", "gg", "hh", "ii", "jj", "kk"] {
        teddy_cfg = teddy_cfg.with_group(RobotsGroup::new([tok]).with_disallow("/other"));
    }
    teddy_cfg = teddy_cfg.with_group(RobotsGroup::new(["tu"]).with_disallow("/tu"));
    let teddy_eng: RobotsEngine = RobotsEngine::compile(teddy_cfg).unwrap();
    assert!(
        teddy_eng
            .evaluate_crawler("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ", "/ab", None)
            .get_allowed()
    );
    assert!(
        teddy_eng
            .evaluate_crawler("zzzzzzzzdezzzzzzzzzzzzzzzzzzzzzz", "/ab", None)
            .get_allowed()
    );
    assert!(
        teddy_eng
            .evaluate_crawler("01234567890123456_a", "/ab", None)
            .get_allowed()
    );
}

#[test]
fn robots_wave14_large_maps_prefix_mask_and_host_policy_coverage() {
    assert!(has_invalid_header_byte_simd(
        b"0123456789abcde\x010123456789"
    ));
    let mut headers: RequestHeaders = RequestHeaders::default();
    for i in 0..24usize {
        let mut q: VecDeque<String> = VecDeque::new();
        q.push_back(format!("v{i}"));
        headers.insert(format!("x-pad-{i}"), q);
    }
    let mut host_q: VecDeque<String> = VecDeque::new();
    host_q.push_back("api.example.com".to_owned());
    headers.insert(HOST.to_owned(), host_q);
    assert_eq!(request_header_back(&headers, HOST), Some("api.example.com"));
    assert_eq!(request_header_back(&headers, "x-missing"), None);

    let mut ctx_attrs: Context = Context::default();
    assert!(find_attr_ref(&ctx_attrs, ROBOTS_DECISION_MAP_KEY).is_none());
    for i in 0..24usize {
        ctx_attrs
            .get_mut_attributes()
            .insert(format!("pad-{i}"), Arc::new(i));
    }
    assert!(find_attr_ref(&ctx_attrs, ROBOTS_DECISION_MAP_KEY).is_none());
    ctx_attrs.get_mut_attributes().insert(
        ROBOTS_DECISION_MAP_KEY.to_owned(),
        Arc::new(RobotsDecision::Allowed),
    );
    assert!(find_attr_ref(&ctx_attrs, ROBOTS_DECISION_MAP_KEY).is_some());

    let root_excl_eng: RobotsEngine =
        RobotsEngine::compile(RobotsConfig::default().with_excluded_prefix("/")).unwrap();
    let mut ctx_root: Context = make_ctx(Method::Get, "/anything/", HttpVersion::Http2, &[]);
    assert!(matches!(
        root_excl_eng.evaluate_request_internal(&mut ctx_root),
        Ok(Status::Continue)
    ));

    let mut small_hdrs: RequestHeaders = RequestHeaders::default();
    let mut other_hq: VecDeque<String> = VecDeque::new();
    other_hq.push_back("v".to_owned());
    small_hdrs.insert("x-other".to_owned(), other_hq);
    assert_eq!(request_header_back(&small_hdrs, HOST), None);

    let mut ctx_small_attr: Context = Context::default();
    ctx_small_attr
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1usize));
    assert!(find_attr_ref(&ctx_small_attr, ROBOTS_DECISION_MAP_KEY).is_none());

    let multi_excl_eng: RobotsEngine = RobotsEngine::compile(
        RobotsConfig::default()
            .with_enforce_crawlers(true)
            .with_excluded_prefix("/pub")
            .with_excluded_prefix("/health/live")
            .with_host_override(
                RobotsHostPolicy::new("api.example.com")
                    .with_group(RobotsGroup::new(["*"]).with_disallow("/secret")),
            ),
    )
    .unwrap();
    let mut ctx_short: Context = make_ctx(
        Method::Get,
        "/",
        HttpVersion::Http2,
        &[(HOST, "api.example.com"), (USER_AGENT, "TestBot")],
    );
    assert!(matches!(
        multi_excl_eng.evaluate_request_internal(&mut ctx_short),
        Ok(Status::Continue)
    ));
    let mut ctx_miss: Context = make_ctx(
        Method::Get,
        "/zzz/page/",
        HttpVersion::Http2,
        &[(HOST, "api.example.com"), (USER_AGENT, "TestBot")],
    );
    assert!(matches!(
        multi_excl_eng.evaluate_request_internal(&mut ctx_miss),
        Ok(Status::Continue)
    ));
    let mut ctx_hit: Context = make_ctx(
        Method::Get,
        "/pub/ok/",
        HttpVersion::Http2,
        &[(HOST, "api.example.com"), (USER_AGENT, "TestBot")],
    );
    assert!(matches!(
        multi_excl_eng.evaluate_request_internal(&mut ctx_hit),
        Ok(Status::Continue)
    ));
    let mut sl_hdrs: RequestHeaders = RequestHeaders::default();
    sl_hdrs.insert("zost".to_owned(), VecDeque::from(["v".to_owned()]));
    assert_eq!(request_header_back(&sl_hdrs, HOST), None);
    let mut sl_ctx: Context = make_ctx(Method::Get, "/", HttpVersion::Http2, &[]);
    sl_ctx.set_attribute("s", 1u8);
    let sl_attr: String = "z".repeat(ROBOTS_EVALUATION_MAP_KEY.len());
    sl_ctx.get_mut_attributes().insert(sl_attr, Arc::new(1u8));
    assert!(find_attr_ref(&sl_ctx, ROBOTS_EVALUATION_MAP_KEY).is_none());
    set_eval_and_decision_reusing_slot(&mut sl_ctx, true, Some("*"), None, RobotsDecision::Allowed);
    let sl_miss_key: String = "y".repeat(ROBOTS_EVALUATION_MAP_KEY.len());
    set_context_attr_reusing_slot(&mut sl_ctx, &sl_miss_key, Arc::new(1u8));
    set_context_attr_reusing_slot(&mut sl_ctx, ROBOTS_EVALUATION_MAP_KEY, Arc::new(1u8));
    set_eval_and_decision_reusing_slot(
        &mut sl_ctx,
        true,
        Some("*"),
        Some("/a"),
        RobotsDecision::Allowed,
    );
    set_eval_and_decision_reusing_slot(
        &mut sl_ctx,
        true,
        Some("*"),
        Some("/b"),
        RobotsDecision::Allowed,
    );
    let shared_eval: ArcAnySendSync = Arc::clone(
        sl_ctx
            .get_attributes()
            .get(ROBOTS_EVALUATION_MAP_KEY)
            .unwrap(),
    );
    set_eval_and_decision_reusing_slot(&mut sl_ctx, true, None, None, RobotsDecision::Blocked);
    drop(shared_eval);
    for i in 0..24usize {
        sl_ctx.set_attribute(format!("rb-{i}"), i);
    }
    set_context_attr_reusing_slot(&mut sl_ctx, "missing_large_key", Arc::new(1u8));
    set_context_attr_reusing_slot(&mut sl_ctx, ROBOTS_EVALUATION_MAP_KEY, Arc::new(1u8));
    set_eval_and_decision_reusing_slot(&mut sl_ctx, true, Some("*"), None, RobotsDecision::Allowed);
    set_eval_and_decision_reusing_slot(
        &mut sl_ctx,
        true,
        Some("*"),
        Some("/x"),
        RobotsDecision::Allowed,
    );
    let mut large_host_cfg: RobotsConfig = RobotsConfig::default()
        .with_enforce_crawlers(true)
        .with_excluded_path("/ok")
        .with_excluded_path("/skip1")
        .with_tag_rule(RobotsTagRule::exact("/", [RobotsDirective::NoIndex]))
        .with_tag_rule(RobotsTagRule::prefix("/short", [RobotsDirective::NoFollow]))
        .with_tag_rule(RobotsTagRule::prefix(
            "/longprefix",
            [RobotsDirective::NoFollow],
        ))
        .with_tag_rule(RobotsTagRule::suffix(".pdf", [RobotsDirective::NoArchive]))
        .with_tag_rule(RobotsTagRule::suffix(
            ".markdown",
            [RobotsDirective::NoArchive],
        ));
    for i in 0..20usize {
        large_host_cfg = large_host_cfg.with_host_override(
            RobotsHostPolicy::new(format!("h{i:02}.example.com"))
                .with_group(RobotsGroup::new(["*"]).with_disallow("/private")),
        );
    }
    let large_host_eng: RobotsEngine = RobotsEngine::compile(large_host_cfg).unwrap();
    let long_upper_host: String = format!("{}.EXAMPLE.COM", "A".repeat(260));
    for h in [
        "h05.example.com",
        "H05.EXAMPLE.COM",
        long_upper_host.as_str(),
    ] {
        let mut ctx_h: Context = make_ctx(
            Method::Get,
            "/skip2",
            HttpVersion::Http2,
            &[(HOST, h), (USER_AGENT, "TestBot")],
        );
        let _: Result<Status, PendingWireAction> =
            large_host_eng.evaluate_request_internal(&mut ctx_h);
    }
    let mut ctx_root_tag: Context = make_ctx(Method::Get, "/", HttpVersion::Http2, &[]);
    assert_eq!(large_host_eng.apply_response_headers(&mut ctx_root_tag), 1);
    let mut ctx_miss_tag: Context =
        make_ctx(Method::Get, "/unmatched.txt", HttpVersion::Http2, &[]);
    assert_eq!(large_host_eng.apply_response_headers(&mut ctx_miss_tag), 0);
    let mut ctx_pdf_tag: Context = make_ctx(Method::Get, "/x/doc.pdf", HttpVersion::Http2, &[]);
    assert_eq!(large_host_eng.apply_response_headers(&mut ctx_pdf_tag), 1);
    let root_pref_tag_eng: RobotsEngine = RobotsEngine::compile(
        RobotsConfig::default()
            .with_tag_rule(RobotsTagRule::prefix("/", [RobotsDirective::NoSnippet])),
    )
    .unwrap();
    let mut ctx_rpt: Context = make_ctx(Method::Get, "/any", HttpVersion::Http2, &[]);
    assert_eq!(root_pref_tag_eng.apply_response_headers(&mut ctx_rpt), 1);
    let non_root_exact_tag_eng: RobotsEngine = RobotsEngine::compile(
        RobotsConfig::default()
            .with_tag_rule(RobotsTagRule::exact("/admin", [RobotsDirective::NoIndex])),
    )
    .unwrap();
    let mut ctx_nr1: Context = make_ctx(Method::Get, "/", HttpVersion::Http2, &[]);
    assert_eq!(
        non_root_exact_tag_eng.apply_response_headers(&mut ctx_nr1),
        0
    );
    let mut ctx_nr2: Context = make_ctx(Method::Get, "/zzz", HttpVersion::Http2, &[]);
    assert_eq!(
        non_root_exact_tag_eng.apply_response_headers(&mut ctx_nr2),
        0
    );
    let mut ctx_nr3: Context = make_ctx(Method::Get, "/zzzzz", HttpVersion::Http2, &[]);
    assert_eq!(
        non_root_exact_tag_eng.apply_response_headers(&mut ctx_nr3),
        0
    );

    assert!(!has_invalid_header_byte_simd(b"abcdefghij"));
    assert!(!has_invalid_header_byte_simd(b"abcd\tfghij"));
    assert!(has_invalid_header_byte_simd(b"abcd\x01fghij"));
    assert!(has_invalid_header_byte_simd(b"abcd\x7ffghij"));

    let teddy_eng: RobotsEngine = RobotsEngine::compile(
        RobotsConfig::default()
            .with_enforce_crawlers(true)
            .with_group(
                RobotsGroup::new(["googlebot", "bingbot", "aqbot", "bpbot"]).with_disallow("/no"),
            ),
    )
    .unwrap();
    for ua in [
        "Mozilla/5.0 (compatible; aqxx0123456789; apxx) googlebot/2",
        "Mozilla/5.0 (compatible; aqxx012345678901234567; apxx)",
        "0123456789abcdef01234googlebot",
        "0123456789abcdefgooglebot01234",
        "0123456789abcdef01234aqxx5678",
        "0123456789aqxxdef0123456789",
    ] {
        let mut c: Context = make_ctx(Method::Get, "/no", HttpVersion::Http2, &[(USER_AGENT, ua)]);
        let _: Result<Status, PendingWireAction> = teddy_eng.evaluate_request_internal(&mut c);
    }

    let mut many_grp_cfg: RobotsConfig = RobotsConfig::default().with_enforce_crawlers(true);
    many_grp_cfg = many_grp_cfg
        .with_group(
            RobotsGroup::new(["*"])
                .with_disallow("/sec")
                .with_allow("/sec/ok"),
        )
        .with_group(
            RobotsGroup::new(["*"])
                .with_disallow("/sec/tie")
                .with_allow("/sec/tie"),
        )
        .with_group(RobotsGroup::new(["specialbot"]).with_disallow("/only"))
        .with_group(RobotsGroup::new(["specialbot"]).with_allow("/only/open"));
    for i in 0..64usize {
        many_grp_cfg = many_grp_cfg.with_group(
            RobotsGroup::new([format!("bot{i:02}")]).with_disallow(format!("/b{i:02}")),
        );
    }
    let many_grp_eng: RobotsEngine = RobotsEngine::compile(many_grp_cfg).unwrap();
    for (ua, path) in [
        ("specialbot/1.0", "/only"),
        ("specialbot/1.0", "/only/open"),
        ("specialbot/1.0", "/free"),
        ("unknowncrawler/1.0", "/sec/tie"),
        ("unknowncrawler/1.0", "/sec/ok"),
        ("unknowncrawler/1.0", "/open"),
    ] {
        let mut c: Context = make_ctx(Method::Get, path, HttpVersion::Http2, &[(USER_AGENT, ua)]);
        let _: Result<Status, PendingWireAction> = many_grp_eng.evaluate_request_internal(&mut c);
    }
    let mut no_wild_many: RobotsConfig = RobotsConfig::default().with_enforce_crawlers(true);
    for i in 0..66usize {
        no_wild_many =
            no_wild_many.with_group(RobotsGroup::new([format!("nbot{i:02}")]).with_disallow("/x"));
    }
    let no_wild_eng: RobotsEngine = RobotsEngine::compile(no_wild_many).unwrap();
    let mut c_nomatch: Context = make_ctx(
        Method::Get,
        "/x",
        HttpVersion::Http2,
        &[(USER_AGENT, "unlisted-bot")],
    );
    assert!(matches!(
        no_wild_eng.evaluate_request_internal(&mut c_nomatch),
        Ok(Status::Continue)
    ));

    let mut dec_first_ctx: Context = Context::default();
    set_decision_attr_reusing_slot(&mut dec_first_ctx, RobotsDecision::Allowed);
    set_decision_attr_reusing_slot(&mut dec_first_ctx, RobotsDecision::Allowed);
    set_decision_attr_reusing_slot(&mut dec_first_ctx, RobotsDecision::Skipped);
    set_eval_and_decision_reusing_slot(
        &mut dec_first_ctx,
        true,
        Some("*"),
        None,
        RobotsDecision::Skipped,
    );
    set_eval_and_decision_reusing_slot(
        &mut dec_first_ctx,
        true,
        Some("*"),
        None,
        RobotsDecision::Allowed,
    );
    let mut eval_first_ctx: Context = Context::default();
    eval_first_ctx.get_mut_attributes().insert(
        ROBOTS_EVALUATION_MAP_KEY.to_owned(),
        Arc::new(RobotsEvaluation {
            allowed: true,
            matched_group_agent: None,
            matched_rule: None,
        }),
    );
    eval_first_ctx.get_mut_attributes().insert(
        ROBOTS_DECISION_MAP_KEY.to_owned(),
        Arc::clone(decision_slot_ref(RobotsDecision::Allowed)),
    );
    set_eval_and_decision_reusing_slot(
        &mut eval_first_ctx,
        false,
        Some("bot"),
        Some("/no"),
        RobotsDecision::Blocked,
    );
    let mut big_eval_ctx: Context = Context::default();
    for i in 0..24usize {
        big_eval_ctx.set_attribute(format!("be-{i}"), i);
    }
    set_eval_and_decision_reusing_slot(
        &mut big_eval_ctx,
        true,
        Some("*"),
        None,
        RobotsDecision::Allowed,
    );
    set_eval_and_decision_reusing_slot(
        &mut big_eval_ctx,
        true,
        Some("*"),
        None,
        RobotsDecision::Allowed,
    );
    let pinned_big_eval: ArcAnySendSync = Arc::clone(
        big_eval_ctx
            .get_attributes()
            .get(ROBOTS_EVALUATION_MAP_KEY)
            .unwrap(),
    );
    set_eval_and_decision_reusing_slot(
        &mut big_eval_ctx,
        false,
        None,
        None,
        RobotsDecision::Blocked,
    );
    drop(pinned_big_eval);
    set_decision_attr_reusing_slot(&mut big_eval_ctx, RobotsDecision::Blocked);
    set_decision_attr_reusing_slot(&mut big_eval_ctx, RobotsDecision::Monitored);
    let mut big_dec_miss: Context = Context::default();
    for i in 0..24usize {
        big_dec_miss.set_attribute(format!("bd-{i}"), i);
    }
    set_decision_attr_reusing_slot(&mut big_dec_miss, RobotsDecision::ServedRobotsTxt);

    let mut tag_resp: Response = Response::default();
    add_robots_tag_header_reuse(&mut tag_resp, "noindex");
    add_robots_tag_header_reuse(&mut tag_resp, "nofollow");
    let mut tag_resp_other: Response = Response::default();
    tag_resp_other.set_header("x-same-len12", "v");
    add_robots_tag_header_reuse(&mut tag_resp_other, "noindex");
    let mut tag_resp_big: Response = Response::default();
    for i in 0..24usize {
        tag_resp_big.set_header(format!("x-tr-{i}"), "1");
    }
    add_robots_tag_header_reuse(&mut tag_resp_big, "noindex");
    add_robots_tag_header_reuse(&mut tag_resp_big, "nofollow");

    let teddy_fp_eng: RobotsEngine = RobotsEngine::compile(
        RobotsConfig::default()
            .with_enforce_crawlers(true)
            .with_group(
                RobotsGroup::new([
                    "googlebot",
                    "b1bot",
                    "b2bot",
                    "b3bot",
                    "b4bot",
                    "b5bot",
                    "b6bot",
                    "b7bot",
                    "ppbot",
                ])
                .with_disallow("/no"),
            ),
    )
    .unwrap();
    for ua in [
        "01234wo789abcdef01234wo789",
        "0123456789abcdgooglebot",
        "0123456789abcdef0123456wo",
    ] {
        let mut c: Context = make_ctx(Method::Get, "/no", HttpVersion::Http2, &[(USER_AGENT, ua)]);
        let _: Result<Status, PendingWireAction> = teddy_fp_eng.evaluate_request_internal(&mut c);
    }

    let mut tie_many_cfg: RobotsConfig = RobotsConfig::default().with_enforce_crawlers(true);
    tie_many_cfg = tie_many_cfg
        .with_group(RobotsGroup::new(["tiebot"]).with_allow("/a/b/c"))
        .with_group(RobotsGroup::new(["tiebot"]).with_disallow("/a"))
        .with_group(RobotsGroup::new(["tiebot"]).with_disallow("/a/b/c"))
        .with_group(RobotsGroup::new(["tiebot"]).with_allow("/a/b/c"))
        .with_group(RobotsGroup::new(["tiebot"]).with_disallow("/same"))
        .with_group(RobotsGroup::new(["tiebot"]).with_allow("/same"));
    for i in 0..64usize {
        tie_many_cfg =
            tie_many_cfg.with_group(RobotsGroup::new([format!("tbot{i:02}")]).with_disallow("/z"));
    }
    let tie_many_eng: RobotsEngine = RobotsEngine::compile(tie_many_cfg).unwrap();
    for path in ["/a/b/c", "/same"] {
        let mut c: Context = make_ctx(
            Method::Get,
            path,
            HttpVersion::Http2,
            &[(USER_AGENT, "tiebot/1.0")],
        );
        let _: Result<Status, PendingWireAction> = tie_many_eng.evaluate_request_internal(&mut c);
    }

    let mut small_rb_sl: Context = Context::default();
    small_rb_sl
        .get_mut_attributes()
        .insert("z".repeat(ROBOTS_DECISION_MAP_KEY.len()), Arc::new(1u8));
    small_rb_sl
        .get_mut_attributes()
        .insert("y".repeat(ROBOTS_EVALUATION_MAP_KEY.len()), Arc::new(1u8));
    set_decision_attr_reusing_slot(&mut small_rb_sl, RobotsDecision::Allowed);
    set_eval_and_decision_reusing_slot(
        &mut small_rb_sl,
        true,
        Some("*"),
        None,
        RobotsDecision::Allowed,
    );
    for i in 0..24usize {
        let mut ord_rb: Context = Context::default();
        if i % 2 == 0 {
            ord_rb.get_mut_attributes().insert(
                ROBOTS_EVALUATION_MAP_KEY.to_owned(),
                Arc::new(RobotsEvaluation {
                    allowed: true,
                    matched_group_agent: None,
                    matched_rule: None,
                }),
            );
            ord_rb.get_mut_attributes().insert(
                ROBOTS_DECISION_MAP_KEY.to_owned(),
                Arc::clone(decision_slot_ref(RobotsDecision::Allowed)),
            );
        } else {
            ord_rb.get_mut_attributes().insert(
                ROBOTS_DECISION_MAP_KEY.to_owned(),
                Arc::clone(decision_slot_ref(RobotsDecision::Allowed)),
            );
            ord_rb.get_mut_attributes().insert(
                ROBOTS_EVALUATION_MAP_KEY.to_owned(),
                Arc::new(RobotsEvaluation {
                    allowed: true,
                    matched_group_agent: None,
                    matched_rule: None,
                }),
            );
        }
        set_eval_and_decision_reusing_slot(&mut ord_rb, true, None, None, RobotsDecision::Allowed);
    }
    let mut tag_sl_resp: Response = Response::default();
    tag_sl_resp.set_header("x-a", "1");
    tag_sl_resp.set_header("z".repeat(HEADER_X_ROBOTS_TAG.len()), "1");
    add_robots_tag_header_reuse(&mut tag_sl_resp, "noindex");

    let mut c_overlap: Context = make_ctx(
        Method::Get,
        "/no",
        HttpVersion::Http2,
        &[(USER_AGENT, "0123456789abcdegooglebot12345678")],
    );
    let _: Result<Status, PendingWireAction> =
        teddy_fp_eng.evaluate_request_internal(&mut c_overlap);

    let mut eval_only_ctx: Context = Context::default();
    eval_only_ctx.get_mut_attributes().insert(
        ROBOTS_EVALUATION_MAP_KEY.to_owned(),
        Arc::new(RobotsEvaluation {
            allowed: true,
            matched_group_agent: None,
            matched_rule: None,
        }),
    );
    set_eval_and_decision_reusing_slot(
        &mut eval_only_ctx,
        true,
        Some("*"),
        None,
        RobotsDecision::Allowed,
    );
    for pad in 0..8usize {
        let mut cap_ctx: Context = Context::default();
        for p in 0..pad {
            cap_ctx.set_attribute(format!("p{p}"), p);
        }
        cap_ctx.get_mut_attributes().insert(
            ROBOTS_EVALUATION_MAP_KEY.to_owned(),
            Arc::new(RobotsEvaluation {
                allowed: true,
                matched_group_agent: None,
                matched_rule: None,
            }),
        );
        cap_ctx.get_mut_attributes().insert(
            ROBOTS_DECISION_MAP_KEY.to_owned(),
            Arc::clone(decision_slot_ref(RobotsDecision::Allowed)),
        );
        set_eval_and_decision_reusing_slot(&mut cap_ctx, true, None, None, RobotsDecision::Allowed);
    }
}
