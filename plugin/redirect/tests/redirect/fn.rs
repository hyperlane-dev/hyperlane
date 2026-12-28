use super::*;

fn make_request(
    method: Method,
    version: HttpVersion,
    path: &str,
    headers: &[(&str, &str)],
    querys: &[(&str, &str)],
) -> Request {
    let mut req: Request = Request::default();
    req.set_method(method)
        .set_version(version)
        .set_path(path.to_owned());
    for &(k, v) in headers {
        let mut dq: VecDeque<String> = VecDeque::new();
        dq.push_back(v.to_owned());
        req.get_mut_headers().insert(k.to_owned(), dq);
    }
    for &(k, v) in querys {
        req.get_mut_querys()
            .entry(k.to_owned())
            .or_default()
            .push_back(v.to_owned());
    }
    req
}

async fn make_connected_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("local_addr");
    let client: TcpStream = TcpStream::connect(addr).await.expect("connect");
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.expect("accept");
    let stream: Stream = Stream::new(server, RequestConfig::default(), false);
    (stream, client)
}

#[test]
fn test_error_display_and_status_codes() {
    let errors: [RedirectError; 9] = [
        RedirectError::InvalidPath,
        RedirectError::InvalidTarget,
        RedirectError::UnsafeHeaderValue,
        RedirectError::OpenRedirectBlocked,
        RedirectError::DuplicateRule,
        RedirectError::RedirectLoop,
        RedirectError::ZeroMaxHops,
        RedirectError::InvalidCanonicalHost,
        RedirectError::AlreadyInitialized,
    ];
    for err in errors {
        let text: String = format!("{err}");
        assert!(!text.is_empty());
    }
    assert_eq!(RedirectStatus::MovedPermanently301.code(), 301);
    assert_eq!(RedirectStatus::Found302.code(), 302);
    assert_eq!(RedirectStatus::Temporary307.code(), 307);
    assert_eq!(RedirectStatus::Permanent308.code(), 308);
    assert_eq!(RedirectStatus::default(), RedirectStatus::Permanent308);
    assert_eq!(RedirectMode::default(), RedirectMode::Enforce);
    assert_eq!(HostCanonicalization::default(), HostCanonicalization::None);
    assert_eq!(
        TrailingSlashPolicy::default(),
        TrailingSlashPolicy::Preserve
    );
    assert_eq!(RedirectReason::default(), RedirectReason::None);
}

#[test]
fn test_simd_ctl_and_validation_helpers() {
    assert!(!contains_ctl_simd(b""));
    assert!(!contains_ctl_simd(b"/short/path"));
    assert!(!contains_ctl_simd(
        b"/a/very/long/clean/path/that/spans/multiple/simd/vectors/0123456789"
    ));
    assert!(contains_ctl_simd(b"/short\r\n"));
    assert!(contains_ctl_simd(b"/short\x7f"));
    assert!(contains_ctl_simd(
        b"/0123456789abcdef/inject\r\nheader: bad"
    ));
    assert!(contains_ctl_simd(b"/0123456789abcdef\x7f/after/del/byte"));
    assert!(contains_ctl_simd(b"/0123456789abcdef/tail\n"));
    assert!(contains_ctl_simd(b"/0123456789abcdef/tail\x7f"));
    assert_eq!(normalize_source_path(""), Err(RedirectError::InvalidPath));
    assert_eq!(
        normalize_source_path("no-slash"),
        Err(RedirectError::InvalidPath)
    );
    assert_eq!(
        normalize_source_path("/bad\r\n"),
        Err(RedirectError::InvalidPath)
    );
    assert_eq!(normalize_source_path("/"), Ok("/".to_owned()));
    assert_eq!(normalize_source_path("///"), Ok("/".to_owned()));
    assert_eq!(normalize_source_path("/docs/"), Ok("/docs".to_owned()));
    assert_eq!(
        normalize_config_host(""),
        Err(RedirectError::InvalidCanonicalHost)
    );
    assert_eq!(
        normalize_config_host("bad\r\n.com"),
        Err(RedirectError::UnsafeHeaderValue)
    );
    assert_eq!(
        normalize_config_host("bad host.com"),
        Err(RedirectError::InvalidCanonicalHost)
    );
    assert_eq!(
        normalize_config_host("bad/host.com"),
        Err(RedirectError::InvalidCanonicalHost)
    );
    assert_eq!(
        normalize_config_host("bad\\host.com"),
        Err(RedirectError::InvalidCanonicalHost)
    );
    assert_eq!(
        normalize_config_host("user@host.com"),
        Err(RedirectError::InvalidCanonicalHost)
    );
    assert_eq!(
        normalize_config_host("Example.COM:443"),
        Ok("example.com".to_owned())
    );
    assert_eq!(
        normalize_config_host("Example.COM:80"),
        Ok("example.com".to_owned())
    );
    assert_eq!(
        normalize_config_host("Example.COM:8443"),
        Ok("example.com:8443".to_owned())
    );
    assert_eq!(extract_authority_host(""), None);
    assert_eq!(extract_authority_host(":80"), None);
    assert_eq!(extract_authority_host("[::1"), None);
    assert_eq!(extract_authority_host("[::1]:"), None);
    assert_eq!(extract_authority_host("[::1]extra"), None);
    assert_eq!(extract_authority_host("[::1]"), Some("[::1]"));
    assert_eq!(extract_authority_host("[::1]:8443"), Some("[::1]"));
    assert_eq!(
        extract_authority_host("example.com:8080"),
        Some("example.com")
    );
    assert_eq!(extract_authority_host("example.com"), Some("example.com"));
}

#[test]
fn test_open_redirect_protection_and_compile_errors() {
    let allowed: Vec<String> = vec!["trusted.example.com".to_owned(), ".corp.example".to_owned()];
    assert_eq!(
        validate_target_url("", false, &allowed),
        Err(RedirectError::InvalidTarget)
    );
    assert_eq!(
        validate_target_url("/ok\r\nX-Bad: 1", false, &allowed),
        Err(RedirectError::UnsafeHeaderValue)
    );
    assert_eq!(
        validate_target_url("/has space", false, &allowed),
        Err(RedirectError::OpenRedirectBlocked)
    );
    assert_eq!(
        validate_target_url("/\\evil.com", false, &allowed),
        Err(RedirectError::OpenRedirectBlocked)
    );
    assert_eq!(
        validate_target_url("//evil.com/path", false, &allowed),
        Err(RedirectError::OpenRedirectBlocked)
    );
    assert_eq!(
        validate_target_url("/safe/path", false, &allowed),
        Ok(false)
    );
    assert_eq!(
        validate_target_url("javascript:alert(1)", true, &allowed),
        Err(RedirectError::OpenRedirectBlocked)
    );
    assert_eq!(
        validate_target_url("http:", true, &allowed),
        Err(RedirectError::OpenRedirectBlocked)
    );
    assert_eq!(
        validate_target_url("https://evil.com?a=1", true, &allowed),
        Ok(true)
    );
    assert_eq!(
        validate_target_url("https://evil.com#frag", true, &allowed),
        Ok(true)
    );
    assert_eq!(
        validate_target_url("https://trusted.example.com@evil.com/x", true, &allowed),
        Err(RedirectError::OpenRedirectBlocked)
    );
    assert_eq!(
        validate_target_url("https://:443/path", true, &allowed),
        Err(RedirectError::InvalidTarget)
    );
    assert_eq!(
        validate_target_url("https://evil.com/phish", false, &allowed),
        Err(RedirectError::OpenRedirectBlocked)
    );
    assert_eq!(
        validate_target_url("https://evil.com/ok?a=1#frag", true, &allowed),
        Ok(true)
    );
    assert_eq!(
        validate_target_url("http://TRUSTED.example.com/a", false, &allowed),
        Ok(true)
    );
    assert_eq!(
        validate_target_url("https://corp.example/root", false, &allowed),
        Ok(true)
    );
    assert_eq!(
        validate_target_url("https://app.corp.example/dash", false, &allowed),
        Ok(true)
    );
    assert_eq!(
        validate_target_url("https://notcorp.example/dash", false, &allowed),
        Err(RedirectError::OpenRedirectBlocked)
    );
    assert_eq!(
        RedirectEngine::compile(RedirectConfig::default().with_max_redirect_chain(0)).err(),
        Some(RedirectError::ZeroMaxHops)
    );
    assert_eq!(
        RedirectEngine::compile(
            RedirectConfig::default()
                .with_host_canonicalization(HostCanonicalization::Fixed("".to_owned()))
        )
        .err(),
        Some(RedirectError::InvalidCanonicalHost)
    );
    assert_eq!(
        RedirectEngine::compile(RedirectConfig::default().with_allowed_target_host("")).err(),
        Some(RedirectError::InvalidCanonicalHost)
    );
    assert_eq!(
        RedirectEngine::compile(
            RedirectConfig::default()
                .with_exact_rule(RedirectRule::moved_permanently("/a", "/b"))
                .with_exact_rule(RedirectRule::found("/a", "/c"))
        )
        .err(),
        Some(RedirectError::DuplicateRule)
    );
    assert_eq!(
        RedirectEngine::compile(
            RedirectConfig::default()
                .with_exact_rule(RedirectRule::moved_permanently("/a", "/b").with_host("a.com"))
                .with_exact_rule(RedirectRule::found("/a", "/c").with_host("A.COM:80"))
        )
        .err(),
        Some(RedirectError::DuplicateRule)
    );
    assert_eq!(
        RedirectEngine::compile(
            RedirectConfig::default()
                .with_prefix_rule(RedirectRule::temporary("/v1", "/v2"))
                .with_prefix_rule(RedirectRule::permanent("/v1/", "/v3"))
        )
        .err(),
        Some(RedirectError::DuplicateRule)
    );
    assert_eq!(
        RedirectEngine::compile(
            RedirectConfig::default()
                .with_prefix_rule(RedirectRule::temporary("/v1", "/v2").with_host("a.com"))
                .with_prefix_rule(RedirectRule::permanent("/v1", "/v3").with_host("a.com"))
        )
        .err(),
        Some(RedirectError::DuplicateRule)
    );
    assert_eq!(
        RedirectEngine::compile(
            RedirectConfig::default().with_exact_rule(RedirectRule::permanent("/loop", "/loop"))
        )
        .err(),
        Some(RedirectError::RedirectLoop)
    );
    assert_eq!(
        RedirectEngine::compile(
            RedirectConfig::default()
                .with_exact_rule(RedirectRule::permanent("/a", "/b?k=1"))
                .with_exact_rule(RedirectRule::permanent("/b", "/a"))
        )
        .err(),
        Some(RedirectError::RedirectLoop)
    );
    assert_eq!(
        RedirectEngine::compile(
            RedirectConfig::default()
                .with_max_redirect_chain(2)
                .with_exact_rule(RedirectRule::permanent("/a", "/b"))
                .with_exact_rule(RedirectRule::permanent("/b", "/c"))
                .with_exact_rule(RedirectRule::permanent("/c", "/d"))
        )
        .err(),
        Some(RedirectError::RedirectLoop)
    );
    assert_eq!(
        RedirectEngine::compile(
            RedirectConfig::default()
                .with_exact_rule(RedirectRule::permanent("/a", "/b").with_host("h.com"))
                .with_exact_rule(RedirectRule::permanent("/b", "/a").with_host("h.com"))
        )
        .err(),
        Some(RedirectError::RedirectLoop)
    );
    assert_eq!(
        RedirectEngine::compile(
            RedirectConfig::default()
                .with_exact_rule(RedirectRule::permanent("/a", "/b"))
                .with_exact_rule(RedirectRule::permanent("/b", "/c"))
                .with_exact_rule(RedirectRule::permanent("/c", "/b"))
        )
        .err(),
        Some(RedirectError::RedirectLoop)
    );
    assert_eq!(
        RedirectEngine::compile(
            RedirectConfig::default().with_exact_rule(RedirectRule::permanent("/a", "///"))
        )
        .err(),
        Some(RedirectError::OpenRedirectBlocked)
    );
    assert!(
        RedirectEngine::compile(
            RedirectConfig::default().with_exact_rule(RedirectRule::permanent("/a", "/b/"))
        )
        .is_ok()
    );
    assert!(
        RedirectEngine::compile(
            RedirectConfig::default()
                .with_exact_rule(RedirectRule::permanent("/a", "/").with_host("h.com"))
                .with_exact_rule(RedirectRule::permanent("/", "/x"))
        )
        .is_ok()
    );
    assert!(
        RedirectEngine::compile(
            RedirectConfig::default()
                .with_allow_external_targets(true)
                .with_exact_rule(RedirectRule::permanent("/ext", "https://example.org/done"))
        )
        .is_ok()
    );
    assert_eq!(
        RedirectEngine::compile(
            RedirectConfig::default()
                .with_exact_rule(RedirectRule::permanent("/bad", "/ok").with_host(""))
        )
        .err(),
        Some(RedirectError::InvalidCanonicalHost)
    );
    assert_eq!(
        RedirectEngine::compile(
            RedirectConfig::default()
                .with_prefix_rule(RedirectRule::permanent("/bad", "/ok").with_host(""))
        )
        .err(),
        Some(RedirectError::InvalidCanonicalHost)
    );
    assert_eq!(
        RedirectEngine::compile(
            RedirectConfig::default().with_prefix_rule(RedirectRule::permanent("noslash", "/ok"))
        )
        .err(),
        Some(RedirectError::InvalidPath)
    );
    assert_eq!(
        RedirectEngine::compile(
            RedirectConfig::default().with_prefix_rule(RedirectRule::permanent("/p", "//evil.com"))
        )
        .err(),
        Some(RedirectError::OpenRedirectBlocked)
    );
    assert_eq!(
        RedirectEngine::compile(RedirectConfig::default().with_excluded_path("bad")).err(),
        Some(RedirectError::InvalidPath)
    );
    assert_eq!(
        RedirectEngine::compile(RedirectConfig::default().with_excluded_prefix("bad")).err(),
        Some(RedirectError::InvalidPath)
    );
    assert_eq!(
        RedirectEngine::compile(RedirectConfig::default().with_excluded_host("")).err(),
        Some(RedirectError::InvalidCanonicalHost)
    );
}

#[test]
fn test_exact_and_prefix_rules_with_host_and_query() {
    let config: RedirectConfig = RedirectConfig::default()
        .with_allowed_target_host("docs.example.com")
        .with_exact_rule(RedirectRule::moved_permanently("/old", "/new"))
        .with_exact_rule(RedirectRule::found("/noq", "/dest").with_preserve_query(false))
        .with_exact_rule(RedirectRule::temporary("/withq", "/dest?fixed=1"))
        .with_exact_rule(
            RedirectRule::permanent("/old", "https://docs.example.com/host-old")
                .with_host("legacy.example.com"),
        )
        .with_prefix_rule(RedirectRule::moved_permanently("/", "/root-fallback"))
        .with_prefix_rule(RedirectRule::temporary("/blog", "/articles/"))
        .with_prefix_rule(
            RedirectRule::permanent("/blog/rust", "/rust-notes").with_host("tech.example.com"),
        )
        .with_prefix_rule(RedirectRule::found("/legacy", "/v2"))
        .with_prefix_rule(RedirectRule::found("/pq-off", "/out").with_preserve_query(false))
        .with_prefix_rule(RedirectRule::found("/pq-has", "/out?k=1"));
    let engine: RedirectEngine = RedirectPlugin::compile(config).expect("compile");
    let wire: &[u8] = engine
        .frozen_wire_for_exact("/old", None)
        .expect("frozen wire");
    assert!(wire.starts_with(b"HTTP/1.1 301 Moved Permanently\r\n"));
    assert!(wire.ends_with(b"location:/new\r\n\r\n"));
    assert!(
        engine
            .frozen_wire_for_exact("/old", Some("LEGACY.EXAMPLE.COM"))
            .is_some()
    );
    assert!(
        engine
            .frozen_wire_for_exact("/old", Some("legacy.example.com"))
            .is_some()
    );
    assert!(
        engine
            .frozen_wire_for_exact("/missing", Some("legacy.example.com"))
            .is_none()
    );
    assert!(
        engine
            .frozen_wire_for_exact("/missing", Some("LEGACY.EXAMPLE.COM"))
            .is_none()
    );
    assert!(
        engine
            .frozen_wire_for_exact("/missing", Some("UNKNOWN.EXAMPLE.COM"))
            .is_none()
    );
    assert!(engine.frozen_wire_for_exact("/missing", None).is_none());
    let mut ctx: Context = Context::default();
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/old",
        &[(HOST, "app.example.com")],
        &[("page", "2"), ("flag", "")],
    ));
    let dec: RedirectDecision = engine.evaluate(&mut ctx);
    assert_eq!(dec.get_reason(), RedirectReason::ExactRule);
    assert_eq!(
        dec.try_get_status(),
        Some(RedirectStatus::MovedPermanently301)
    );
    assert!(dec.get_enforced());
    let loc: &str = dec.try_get_location().as_deref().expect("loc");
    assert!(loc.starts_with("/new?"));
    assert!(loc.contains("page=2"));
    assert!(loc.contains("flag"));
    assert_eq!(RedirectPlugin::get_decision(&ctx), Some(dec));
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/old",
        &[(HOST, "LEGACY.EXAMPLE.COM:80")],
        &[],
    ));
    let host_dec: RedirectDecision = engine.evaluate(&mut ctx);
    assert_eq!(host_dec.get_reason(), RedirectReason::ExactRule);
    assert_eq!(
        host_dec.try_get_location().as_deref(),
        Some("https://docs.example.com/host-old")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/noq",
        &[],
        &[("k", "v")],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).try_get_location().as_deref(),
        Some("/dest")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/withq",
        &[],
        &[("k", "v")],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).try_get_location().as_deref(),
        Some("/dest?fixed=1")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/blog/post-1",
        &[(HOST, "app.example.com")],
        &[("ref", "home")],
    ));
    let p_dec: RedirectDecision = engine.evaluate(&mut ctx);
    assert_eq!(p_dec.get_reason(), RedirectReason::PrefixRule);
    assert_eq!(
        p_dec.try_get_location().as_deref(),
        Some("/articles/post-1?ref=home")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/blog/rust/intro",
        &[(HOST, "TECH.EXAMPLE.COM")],
        &[],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).try_get_location().as_deref(),
        Some("/rust-notes/intro")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/blog/rust//extra",
        &[(HOST, "other.example.com")],
        &[],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).try_get_location().as_deref(),
        Some("/articles/rust//extra")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[],
        &[],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).try_get_location().as_deref(),
        Some("/root-fallback/")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "relative",
        &[],
        &[],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).get_reason(),
        RedirectReason::PrefixRule
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/legacy-not-segment",
        &[],
        &[],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).try_get_location().as_deref(),
        Some("/root-fallback/legacy-not-segment")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/pq-off/x",
        &[],
        &[("drop", "1")],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).try_get_location().as_deref(),
        Some("/out/x")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/pq-has/x",
        &[],
        &[("drop", "1")],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).try_get_location().as_deref(),
        Some("/out?k=1/x")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/legacy/bad",
        &[(HOST, "")],
        &[("evil", "a\r\nb")],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).get_reason(),
        RedirectReason::LoopPrevented
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/legacy/ok",
        &[(HOST, "bad\r\nhost")],
        &[],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).get_reason(),
        RedirectReason::PrefixRule
    );
    let snap: RedirectMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_redirected_exact(), 4);
    assert_eq!(snap.get_redirected_prefix(), 9);
}

#[test]
fn test_canonicalization_https_host_slash_and_combined() {
    let cfg_www: RedirectConfig = RedirectConfig::default()
        .with_force_https(true)
        .with_trust_forwarded_proto(true)
        .with_https_redirect_status(RedirectStatus::Permanent308)
        .with_host_canonicalization(HostCanonicalization::ForceWww)
        .with_host_redirect_status(RedirectStatus::MovedPermanently301)
        .with_trailing_slash(TrailingSlashPolicy::Strip)
        .with_slash_redirect_status(RedirectStatus::Found302)
        .with_preserve_query_on_canonical(true);
    let eng_www: RedirectEngine = RedirectEngine::compile(cfg_www).expect("compile");
    let mut ctx: Context = Context::default();
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/about/",
        &[(HOST, "example.com:80")],
        &[("lang", "en")],
    ));
    let combined: RedirectDecision = eng_www.evaluate(&mut ctx);
    assert_eq!(combined.get_reason(), RedirectReason::HttpsUpgrade);
    assert_eq!(
        combined.try_get_status(),
        Some(RedirectStatus::Permanent308)
    );
    assert_eq!(
        combined.try_get_location().as_deref(),
        Some("https://www.example.com/about?lang=en")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/about",
        &[
            (HOST, "example.com:8443"),
            (X_FORWARDED_PROTO, "https, http"),
        ],
        &[],
    ));
    let host_only: RedirectDecision = eng_www.evaluate(&mut ctx);
    assert_eq!(host_only.get_reason(), RedirectReason::HostCanonical);
    assert_eq!(
        host_only.try_get_status(),
        Some(RedirectStatus::MovedPermanently301)
    );
    assert_eq!(
        host_only.try_get_location().as_deref(),
        Some("https://www.example.com:8443/about")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/about/",
        &[
            (HOST, "www.example.com"),
            (FORWARDED, "for=1.2.3.4;proto=\"https\""),
        ],
        &[],
    ));
    let slash_only: RedirectDecision = eng_www.evaluate(&mut ctx);
    assert_eq!(slash_only.get_reason(), RedirectReason::TrailingSlash);
    assert_eq!(slash_only.try_get_status(), Some(RedirectStatus::Found302));
    assert_eq!(slash_only.try_get_location().as_deref(), Some("/about"));
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "///",
        &[(HOST, "www.example.com"), (X_FORWARDED_PROTO, "https")],
        &[],
    ));
    assert_eq!(
        eng_www.evaluate(&mut ctx).try_get_location().as_deref(),
        Some("/")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/ok",
        &[(HOST, "www.example.com"), (X_FORWARDED_PROTO, "https")],
        &[],
    ));
    assert_eq!(
        eng_www.evaluate(&mut ctx).get_reason(),
        RedirectReason::None
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[(HOST, "localhost"), (X_FORWARDED_PROTO, "https")],
        &[],
    ));
    assert_eq!(
        eng_www.evaluate(&mut ctx).get_reason(),
        RedirectReason::None
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[(HOST, "127.0.0.1"), (X_FORWARDED_PROTO, "https")],
        &[],
    ));
    assert_eq!(
        eng_www.evaluate(&mut ctx).get_reason(),
        RedirectReason::None
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[(HOST, "[::1]:8443"), (X_FORWARDED_PROTO, "https")],
        &[],
    ));
    assert_eq!(
        eng_www.evaluate(&mut ctx).get_reason(),
        RedirectReason::None
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[(HOST, "12345"), (X_FORWARDED_PROTO, "https")],
        &[],
    ));
    assert_eq!(
        eng_www.evaluate(&mut ctx).try_get_location().as_deref(),
        Some("https://www.12345/")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[(HOST, "a.b"), (X_FORWARDED_PROTO, "https")],
        &[],
    ));
    assert_eq!(
        eng_www.evaluate(&mut ctx).try_get_location().as_deref(),
        Some("https://www.a.b/")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/about",
        &[(HOST, ":8080"), (X_FORWARDED_PROTO, "https")],
        &[],
    ));
    assert_eq!(
        eng_www.evaluate(&mut ctx).get_reason(),
        RedirectReason::None
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/about",
        &[(FORWARDED, "for=1.2.3.4;host=x")],
        &[],
    ));
    assert_eq!(
        eng_www.evaluate(&mut ctx).get_reason(),
        RedirectReason::None
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/about/",
        &[(HOST, "www.example.com"), (X_FORWARDED_PROTO, "https")],
        &[("bad", "x\r\ny")],
    ));
    assert_eq!(
        eng_www.evaluate(&mut ctx).get_reason(),
        RedirectReason::None
    );
    let cfg_apex: RedirectConfig = RedirectConfig::default()
        .with_host_canonicalization(HostCanonicalization::ForceApex)
        .with_trailing_slash(TrailingSlashPolicy::Enforce)
        .with_preserve_query_on_canonical(false);
    let eng_apex: RedirectEngine = RedirectEngine::compile(cfg_apex).expect("compile");
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/docs",
        &[(HOST, "WWW.EXAMPLE.COM")],
        &[("drop", "1")],
    ));
    let apex_dec: RedirectDecision = eng_apex.evaluate(&mut ctx);
    assert_eq!(apex_dec.get_reason(), RedirectReason::HostCanonical);
    assert_eq!(
        apex_dec.try_get_location().as_deref(),
        Some("http://example.com/docs/")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/docs/",
        &[(HOST, "example.com")],
        &[],
    ));
    assert_eq!(
        eng_apex.evaluate(&mut ctx).get_reason(),
        RedirectReason::None
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/docs/",
        &[(HOST, "www.")],
        &[],
    ));
    assert_eq!(
        eng_apex.evaluate(&mut ctx).get_reason(),
        RedirectReason::None
    );
    let cfg_fixed: RedirectConfig = RedirectConfig::default()
        .with_force_https(true)
        .with_trust_forwarded_proto(false)
        .with_host_canonicalization(HostCanonicalization::Fixed("app.example.com".to_owned()));
    let eng_fixed: RedirectEngine = RedirectEngine::compile(cfg_fixed).expect("compile");
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/home",
        &[(HOST, "old.example.com"), (X_FORWARDED_PROTO, "https")],
        &[],
    ));
    assert_eq!(
        eng_fixed.evaluate(&mut ctx).try_get_location().as_deref(),
        Some("https://app.example.com/home")
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/home",
        &[(HOST, "app.example.com")],
        &[],
    ));
    assert_eq!(
        eng_fixed.evaluate(&mut ctx).try_get_location().as_deref(),
        Some("https://app.example.com/home")
    );
    assert_eq!(canonicalize_host("", &HostCanonicalization::ForceWww), None);
    let snap: RedirectMetricsSnapshot = eng_www.metrics();
    assert!(snap.get_redirected_https() >= 1);
    assert!(snap.get_redirected_host() >= 1);
    assert!(snap.get_redirected_slash() >= 1);
    assert!(snap.get_skipped() >= 1);
}

#[test]
fn test_exclusions_monitor_and_loop_prevention() {
    let mut cfg: RedirectConfig = RedirectConfig::default()
        .with_mode(RedirectMode::Monitor)
        .with_allow_external_targets(true)
        .with_exact_rule(RedirectRule::permanent(
            "/self-abs",
            "https://loop.example.com/self-abs",
        ))
        .with_exact_rule(RedirectRule::permanent("/ex", "/target"))
        .with_prefix_rule(RedirectRule::found("/p", "/p"))
        .with_excluded_method(Method::Options)
        .with_excluded_method(Method::Post)
        .with_excluded_method(Method::Put)
        .with_excluded_method(Method::Delete)
        .with_excluded_method(Method::Patch)
        .with_excluded_method(Method::Connect)
        .with_excluded_method(Method::Trace)
        .with_excluded_method(Method::Unknown("PURGE".to_owned()))
        .with_excluded_path("/skip1")
        .with_excluded_path("/skip2")
        .with_excluded_path("/skip3")
        .with_excluded_path("/skip4")
        .with_excluded_path("/skip5")
        .with_excluded_prefix("/health")
        .with_excluded_host("h1.com")
        .with_excluded_host("h2.com")
        .with_excluded_host("h3.com")
        .with_excluded_host("h4.com")
        .with_excluded_host("h5.com");
    let engine: RedirectEngine = RedirectEngine::compile(cfg.clone()).expect("compile");
    let mut ctx: Context = Context::default();
    for m in [
        Method::Options,
        Method::Post,
        Method::Put,
        Method::Delete,
        Method::Patch,
        Method::Connect,
        Method::Trace,
        Method::Unknown("PURGE".to_owned()),
    ] {
        ctx.set_request(make_request(m, HttpVersion::Http1_1, "/ex", &[], &[]));
        assert_eq!(
            engine.evaluate(&mut ctx).get_reason(),
            RedirectReason::Skipped
        );
    }
    ctx.set_request(make_request(
        Method::Head,
        HttpVersion::Http1_1,
        "/ex",
        &[],
        &[],
    ));
    let mon: RedirectDecision = engine.evaluate(&mut ctx);
    assert_eq!(mon.get_reason(), RedirectReason::ExactRule);
    assert!(!mon.get_enforced());
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/skip3",
        &[],
        &[],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).get_reason(),
        RedirectReason::Skipped
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/health/live",
        &[],
        &[],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).get_reason(),
        RedirectReason::Skipped
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/health",
        &[],
        &[],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).get_reason(),
        RedirectReason::Skipped
    );
    let only_pfx_set: RedirectEngine =
        RedirectEngine::compile(RedirectConfig::default().with_excluded_prefix("/only-pfx"))
            .expect("compile");
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/only-pfx",
        &[],
        &[],
    ));
    assert_eq!(
        only_pfx_set.evaluate(&mut ctx).get_reason(),
        RedirectReason::Skipped
    );
    let only_paths_set: RedirectEngine = RedirectEngine::compile(
        RedirectConfig::default()
            .with_excluded_path("/p1")
            .with_excluded_path("/p2")
            .with_excluded_path("/p3")
            .with_excluded_path("/p4")
            .with_excluded_path("/p5"),
    )
    .expect("compile");
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/p1",
        &[],
        &[],
    ));
    assert_eq!(
        only_paths_set.evaluate(&mut ctx).get_reason(),
        RedirectReason::Skipped
    );
    let only_hosts_set: RedirectEngine = RedirectEngine::compile(
        RedirectConfig::default()
            .with_excluded_host("a1.com")
            .with_excluded_host("a2.com")
            .with_excluded_host("a3.com")
            .with_excluded_host("a4.com")
            .with_excluded_host("a5.com"),
    )
    .expect("compile");
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/x",
        &[(HOST, "a1.com")],
        &[],
    ));
    assert_eq!(
        only_hosts_set.evaluate(&mut ctx).get_reason(),
        RedirectReason::Skipped
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/ex",
        &[(HOST, "H3.COM")],
        &[],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).get_reason(),
        RedirectReason::Skipped
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/ex",
        &[(HEADER_REDIRECT_HOPS, "8")],
        &[],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).get_reason(),
        RedirectReason::LoopPrevented
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/ex",
        &[(HEADER_REDIRECT_HOPS, "not-a-num")],
        &[],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).get_reason(),
        RedirectReason::ExactRule
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/self-abs",
        &[(HOST, "loop.example.com"), (X_FORWARDED_PROTO, "https")],
        &[],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).get_reason(),
        RedirectReason::LoopPrevented
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/self-abs",
        &[],
        &[],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).get_reason(),
        RedirectReason::ExactRule
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/p/sub",
        &[],
        &[("k", "v")],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).get_reason(),
        RedirectReason::LoopPrevented
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/p/sub",
        &[],
        &[],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).get_reason(),
        RedirectReason::LoopPrevented
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/ex",
        &[],
        &[("evil", "1\r\n2")],
    ));
    assert_eq!(
        engine.evaluate(&mut ctx).get_reason(),
        RedirectReason::LoopPrevented
    );
    cfg = RedirectConfig::default()
        .with_mode(RedirectMode::Monitor)
        .with_prefix_rule(RedirectRule::found("/go", "/dest"))
        .with_force_https(true)
        .with_excluded_path("/small")
        .with_excluded_host("small.com")
        .with_excluded_prefix("/");
    let small_eng: RedirectEngine = RedirectEngine::compile(cfg).expect("compile");
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/small",
        &[],
        &[],
    ));
    assert_eq!(
        small_eng.evaluate(&mut ctx).get_reason(),
        RedirectReason::Skipped
    );
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/any",
        &[(HOST, "SMALL.COM")],
        &[],
    ));
    assert_eq!(
        small_eng.evaluate(&mut ctx).get_reason(),
        RedirectReason::Skipped
    );
    assert!(path_matches_prefix("/x", "/"));
    let mon_cfg: RedirectConfig = RedirectConfig::default()
        .with_mode(RedirectMode::Monitor)
        .with_prefix_rule(RedirectRule::found("/go", "/dest"))
        .with_force_https(true)
        .with_excluded_host("only.com");
    let mon_eng: RedirectEngine = RedirectEngine::compile(mon_cfg).expect("compile");
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/go/1",
        &[(HOST, "other.com")],
        &[],
    ));
    let m1: RedirectDecision = mon_eng.evaluate(&mut ctx);
    assert_eq!(m1.get_reason(), RedirectReason::PrefixRule);
    assert!(!m1.get_enforced());
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/plain",
        &[(HOST, "other.com")],
        &[],
    ));
    let m2: RedirectDecision = mon_eng.evaluate(&mut ctx);
    assert_eq!(m2.get_reason(), RedirectReason::HttpsUpgrade);
    assert!(!m2.get_enforced());
    ctx.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/plain",
        &[(HOST, "ONLY.COM")],
        &[],
    ));
    assert_eq!(
        mon_eng.evaluate(&mut ctx).get_reason(),
        RedirectReason::Skipped
    );
}

#[tokio::test]
async fn test_wire_delivery_h1_h2_head_and_global_hook() {
    let mut ctx: Context = Context::default();
    let (mut stream0, _client0): (Stream, TcpStream) = make_connected_stream().await;
    assert!(RedirectPlugin::engine().is_none());
    assert_eq!(
        RedirectPlugin::metrics(),
        RedirectMetricsSnapshot::default()
    );
    assert_eq!(
        RedirectRequestHook::try_handle_sync(&mut stream0, &mut ctx),
        Some(Status::Continue)
    );
    let hook0: RedirectRequestHook = RedirectRequestHook::new(&mut stream0, &mut ctx).await;
    assert_eq!(hook0.handle(&mut stream0, &mut ctx).await, Status::Continue);
    let long_target: String = format!("/{}", "a".repeat(600));
    let cfg: RedirectConfig = RedirectConfig::default()
        .with_exact_rule(RedirectRule::moved_permanently("/static-hit", "/target"))
        .with_exact_rule(RedirectRule::permanent("/long-hit", long_target.clone()))
        .with_prefix_rule(RedirectRule::temporary("/old", "/new"));
    let engine: RedirectEngine = RedirectPlugin::init(cfg.clone()).expect("init");
    assert_eq!(
        RedirectPlugin::init(cfg).err(),
        Some(RedirectError::AlreadyInitialized)
    );
    assert!(RedirectPlugin::engine().is_some());
    let (mut s1, mut c1): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx1: Context = Context::default();
    ctx1.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/static-hit",
        &[],
        &[],
    ));
    assert_eq!(
        RedirectRequestHook::try_handle_sync(&mut s1, &mut ctx1),
        None
    );
    let hook1: RedirectRequestHook = RedirectRequestHook::new(&mut s1, &mut ctx1).await;
    assert_eq!(hook1.handle(&mut s1, &mut ctx1).await, Status::Reject);
    drop(s1);
    let mut buf1: Vec<u8> = Vec::new();
    let _: usize = c1.read_to_end(&mut buf1).await.expect("read");
    assert_eq!(
        buf1,
        b"HTTP/1.1 301 Moved Permanently\r\nconnection:keep-alive\r\ncontent-length:0\r\nlocation:/target\r\n\r\n"
    );
    let (mut s2, mut c2): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx2: Context = Context::default();
    ctx2.set_request(make_request(
        Method::Head,
        HttpVersion::Http1_1,
        "/old/item",
        &[],
        &[("q", "1")],
    ));
    assert_eq!(
        engine.handle_request(&mut s2, &mut ctx2).await,
        Status::Reject
    );
    drop(s2);
    let mut buf2: Vec<u8> = Vec::new();
    let _: usize = c2.read_to_end(&mut buf2).await.expect("read");
    assert_eq!(
        buf2,
        b"HTTP/1.1 307 Temporary Redirect\r\nconnection:keep-alive\r\ncontent-length:0\r\nlocation:/new/item?q=1\r\n\r\n"
    );
    let (mut s3, mut c3): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx3: Context = Context::default();
    ctx3.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/long-hit",
        &[],
        &[("x", "1")],
    ));
    assert_eq!(
        engine.handle_request(&mut s3, &mut ctx3).await,
        Status::Reject
    );
    drop(s3);
    let mut buf3: Vec<u8> = Vec::new();
    let _: usize = c3.read_to_end(&mut buf3).await.expect("read");
    let wire3: String = String::from_utf8(buf3).expect("utf8");
    assert!(wire3.starts_with("HTTP/1.1 308 Permanent Redirect\r\n"));
    assert!(wire3.contains(&format!("location:{long_target}?x=1\r\n\r\n")));
    let (mut s4, _c4): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx4: Context = Context::default();
    ctx4.set_request(make_request(
        Method::Get,
        HttpVersion::Http2,
        "/static-hit",
        &[],
        &[],
    ));
    assert_eq!(
        engine.handle_request(&mut s4, &mut ctx4).await,
        Status::Reject
    );
    assert_eq!(ctx4.get_response().get_status_code(), 301);
    let (mut s5, _c5): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx5: Context = Context::default();
    ctx5.set_request(make_request(
        Method::Get,
        HttpVersion::Http2,
        "/old/sub",
        &[],
        &[],
    ));
    assert_eq!(
        engine.handle_request(&mut s5, &mut ctx5).await,
        Status::Reject
    );
    assert_eq!(ctx5.get_response().get_status_code(), 307);
    let (mut s6, _c6): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx6: Context = Context::default();
    ctx6.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/unmatched",
        &[],
        &[],
    ));
    assert_eq!(
        RedirectRequestHook::try_handle_sync(&mut s6, &mut ctx6),
        Some(Status::Continue)
    );
    let hook6: RedirectRequestHook = RedirectRequestHook::new(&mut s6, &mut ctx6).await;
    assert_eq!(hook6.handle(&mut s6, &mut ctx6).await, Status::Continue);
    assert!(RedirectPlugin::metrics().get_redirected_exact() >= 3);
}

#[test]
fn test_multithreaded_telemetry_stripes() {
    let cfg: RedirectConfig =
        RedirectConfig::default().with_exact_rule(RedirectRule::moved_permanently("/a", "/b"));
    let engine: RedirectEngine = RedirectEngine::compile(cfg).expect("compile");
    let threads: usize = 4;
    let per_thread: usize = 64;
    scope(|s: &Scope<'_, '_>| {
        let mut handles: Vec<ScopedJoinHandle<'_, ()>> = Vec::with_capacity(threads);
        for _ in 0..threads {
            let eng: RedirectEngine = engine.clone();
            handles.push(s.spawn(move || {
                let mut ctx: Context = Context::default();
                ctx.set_request(make_request(
                    Method::Get,
                    HttpVersion::Http1_1,
                    "/a",
                    &[],
                    &[],
                ));
                for _ in 0..per_thread {
                    let _: RedirectDecision = eng.evaluate(&mut ctx);
                }
            }));
        }
        for handle in handles {
            handle.join().expect("join");
        }
    });
    assert_eq!(
        engine.metrics().get_redirected_exact(),
        (threads * per_thread) as u64
    );
}

#[test]
fn test_redirect_large_maps_and_hop_parser_coverage() {
    let mut ctx: Context = Context::default();
    assert!(RedirectPlugin::get_decision(&ctx).is_none());
    for i in 0..20usize {
        ctx.set_attribute(format!("attr-{i}"), i);
        let _: Option<VecDeque<String>> = ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-hdr-{i}"), VecDeque::from(["v".to_owned()]));
    }
    assert!(header_back_ref(ctx.get_request().get_headers(), "x-missing").is_none());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["example.com".to_owned()]));
    assert_eq!(
        header_back_ref(ctx.get_request().get_headers(), HOST),
        Some("example.com")
    );
    assert!(RedirectPlugin::get_decision(&ctx).is_none());
    store_decision_attr(&mut ctx, RedirectDecision::default());
    store_decision_attr(
        &mut ctx,
        RedirectDecision {
            reason: RedirectReason::Skipped,
            status: None,
            location: None,
            enforced: false,
        },
    );
    assert_eq!(
        RedirectPlugin::get_decision(&ctx).unwrap().get_reason(),
        RedirectReason::Skipped
    );

    let req_empty_hops: Request = make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[(HEADER_REDIRECT_HOPS, "   ")],
        &[],
    );
    assert_eq!(parse_redirect_hops(req_empty_hops.get_headers()), 0);
    let req_overflow_hops: Request = make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[(HEADER_REDIRECT_HOPS, "99999999999999999999999999999999")],
        &[],
    );
    assert_eq!(parse_redirect_hops(req_overflow_hops.get_headers()), 0);

    let mut small_other: Context = Context::default();
    small_other.set_attribute("other", 1u8);
    assert!(RedirectPlugin::get_decision(&small_other).is_none());

    let mut req_2_hdr: Request = make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[("x-ab", "1"), ("x-other", "2")],
        &[],
    );
    let sc_no_fwd: ScannedRedirectHeaders<'_> =
        scan_redirect_headers(req_2_hdr.get_headers(), false);
    assert!(sc_no_fwd.host.is_none());
    let req_2_fwd: Request = make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[(FORWARDED, "proto=https"), (X_FORWARDED_PROTO, "https")],
        &[],
    );
    let sc_fwd: ScannedRedirectHeaders<'_> = scan_redirect_headers(req_2_fwd.get_headers(), true);
    assert_eq!(sc_fwd.forwarded, Some("proto=https"));
    assert_eq!(sc_fwd.x_forwarded_proto, Some("https"));
    let req_2_nofwd: Request = make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[(FORWARDED, "proto=https"), (X_FORWARDED_PROTO, "https")],
        &[],
    );
    let sc_nf: ScannedRedirectHeaders<'_> = scan_redirect_headers(req_2_nofwd.get_headers(), false);
    assert!(sc_nf.forwarded.is_none());
    assert!(sc_nf.x_forwarded_proto.is_none());
    let req_2_hops: Request = make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[(HEADER_REDIRECT_HOPS, "1"), ("x-redirect-foo1", "2")],
        &[],
    );
    assert_eq!(
        scan_redirect_headers(req_2_hops.get_headers(), false).hops,
        Some("1")
    );
    let req_3_hdr: Request = make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[
            (HOST, "example.com"),
            (HEADER_REDIRECT_HOPS, "2"),
            (FORWARDED, "proto=https"),
        ],
        &[],
    );
    let sc_3_true: ScannedRedirectHeaders<'_> =
        scan_redirect_headers(req_3_hdr.get_headers(), true);
    assert_eq!(sc_3_true.forwarded, Some("proto=https"));
    let sc_3_false: ScannedRedirectHeaders<'_> =
        scan_redirect_headers(req_3_hdr.get_headers(), false);
    assert!(sc_3_false.forwarded.is_none());
    let req_3_xfp: Request = make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[
            (HOST, "example.com"),
            (X_FORWARDED_PROTO, "https"),
            ("x-other", "1"),
        ],
        &[],
    );
    assert_eq!(
        scan_redirect_headers(req_3_xfp.get_headers(), true).x_forwarded_proto,
        Some("https")
    );
    req_2_hdr.set_path("/".to_owned());

    let empty_hdrs: RequestHeaders = RequestHeaders::default();
    assert!(header_back_ref(&empty_hdrs, HOST).is_none());
    let mut small_hdrs: RequestHeaders = RequestHeaders::default();
    small_hdrs.insert("x-other".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(header_back_ref(&small_hdrs, HOST).is_none());
    let mut big_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        big_hdrs.insert(format!("x-h-{i}"), VecDeque::from(["v".to_owned()]));
    }
    assert!(header_back_ref(&big_hdrs, HOST).is_none());
    big_hdrs.insert(
        HOST.to_owned(),
        VecDeque::from(["big.example.com".to_owned()]),
    );
    assert_eq!(header_back_ref(&big_hdrs, HOST), Some("big.example.com"));

    let req_2_same_len: Request = make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[("x-forward", "1"), ("x-forwarded-prot1", "2")],
        &[],
    );
    let sc_sl: ScannedRedirectHeaders<'_> =
        scan_redirect_headers(req_2_same_len.get_headers(), true);
    assert!(sc_sl.forwarded.is_none());
    assert!(sc_sl.x_forwarded_proto.is_none());

    let eng_root_exact: RedirectEngine = RedirectEngine::compile(
        RedirectConfig::default().with_exact_rule(RedirectRule::found("/", "/home")),
    )
    .unwrap();
    let mut ctx_re2: Context = Context::default();
    ctx_re2.get_mut_request().set_path("/".to_owned());
    assert_eq!(
        eng_root_exact.evaluate(&mut ctx_re2).get_reason(),
        RedirectReason::ExactRule
    );

    let eng_root_excl: RedirectEngine = RedirectEngine::compile(
        RedirectConfig::default()
            .with_excluded_path("/")
            .with_exact_rule(RedirectRule::found("/", "/home"))
            .with_prefix_rule(RedirectRule::found("/", "/all")),
    )
    .unwrap();
    let mut ctx_re: Context = Context::default();
    ctx_re.set_request(req_2_hdr);
    assert_eq!(
        eng_root_excl.evaluate(&mut ctx_re).get_reason(),
        RedirectReason::Skipped
    );

    let eng_non_root: RedirectEngine = RedirectEngine::compile(
        RedirectConfig::default()
            .with_excluded_path("/healthz")
            .with_exact_rule(RedirectRule::found("/old", "/new"))
            .with_prefix_rule(RedirectRule::found("/legacy", "/v2")),
    )
    .unwrap();
    for p in ["/", "/other", "/open", "/list"] {
        let mut ctx_p: Context = Context::default();
        ctx_p.get_mut_request().set_path(p.to_owned());
        assert_eq!(
            eng_non_root.evaluate(&mut ctx_p).get_reason(),
            RedirectReason::None
        );
    }
    let mut attr_sl_ctx: Context = Context::default();
    attr_sl_ctx.set_attribute("s", 1u8);
    let sl_dec_key: String = "z".repeat(ATTR_REDIRECT_DECISION_MAP_KEY.len());
    attr_sl_ctx
        .get_mut_attributes()
        .insert(sl_dec_key, Arc::new(1u8));
    assert!(find_attr_ref(attr_sl_ctx.get_attributes(), ATTR_REDIRECT_DECISION_MAP_KEY).is_none());
    let miss_same_len_key: String = "y".repeat(ATTR_REDIRECT_DECISION_MAP_KEY.len());
    set_attr_reuse(&mut attr_sl_ctx, &miss_same_len_key, Arc::new(1u8));
    let dyn_dec: RedirectDecision = RedirectDecision {
        reason: RedirectReason::ExactRule,
        status: Some(RedirectStatus::Found302),
        location: Some("/new".to_owned()),
        enforced: true,
    };
    store_decision_attr(&mut attr_sl_ctx, dyn_dec.clone());
    set_attr_reuse(
        &mut attr_sl_ctx,
        ATTR_REDIRECT_DECISION_MAP_KEY,
        Arc::new(1u8),
    );
    store_decision_attr(&mut attr_sl_ctx, dyn_dec.clone());
    store_decision_attr(&mut attr_sl_ctx, dyn_dec.clone());
    for i in 0..20usize {
        attr_sl_ctx.set_attribute(format!("rd-{i}"), i);
    }
    store_decision_attr(&mut attr_sl_ctx, dyn_dec.clone());
    let mut big_scan_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        big_scan_hdrs.insert(format!("x-bh-{i}"), VecDeque::from(["v".to_owned()]));
    }
    big_scan_hdrs.insert(HOST.to_owned(), VecDeque::from(["big.io".to_owned()]));
    big_scan_hdrs.insert(
        HEADER_REDIRECT_HOPS.to_owned(),
        VecDeque::from(["2".to_owned()]),
    );
    assert!(
        scan_redirect_headers(&big_scan_hdrs, false)
            .x_forwarded_proto
            .is_none()
    );
    big_scan_hdrs.insert(
        FORWARDED.to_owned(),
        VecDeque::from(["proto=https".to_owned()]),
    );
    assert_eq!(
        scan_redirect_headers(&big_scan_hdrs, true).forwarded,
        Some("proto=https")
    );
    big_scan_hdrs.insert(
        X_FORWARDED_PROTO.to_owned(),
        VecDeque::from(["https".to_owned()]),
    );
    assert_eq!(
        scan_redirect_headers(&big_scan_hdrs, true).x_forwarded_proto,
        Some("https")
    );
    let mut cfg_big_exact: RedirectConfig = RedirectConfig::default()
        .with_mode(RedirectMode::Monitor)
        .with_allow_external_targets(true)
        .with_exact_rule(RedirectRule::found("/with-q", "/dst?fixed=1").with_preserve_query(true))
        .with_exact_rule(RedirectRule::found("/no-q", "/dst2").with_preserve_query(false))
        .with_exact_rule(
            RedirectRule::found("/host-only", "/h-dst").with_host("scoped.example.com"),
        );
    for i in 0..20usize {
        cfg_big_exact = cfg_big_exact.with_exact_rule(RedirectRule::found(
            format!("/r{i:02}"),
            format!("/t{i:02}"),
        ));
    }
    for i in 0..10usize {
        cfg_big_exact = cfg_big_exact.with_excluded_host(format!("ex{i}.example.com"));
    }
    let eng_big_exact: RedirectEngine = RedirectEngine::compile(cfg_big_exact).unwrap();
    let mut ctx_be: Context = Context::default();
    ctx_be.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/r05",
        &[(HOST, "EX0.EXAMPLE.COM")],
        &[],
    ));
    assert_eq!(
        eng_big_exact.evaluate(&mut ctx_be).get_reason(),
        RedirectReason::Skipped
    );
    ctx_be.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/r05",
        &[(HOST, "NOTEX.EXAMPLE.COM")],
        &[],
    ));
    assert_eq!(
        eng_big_exact.evaluate(&mut ctx_be).get_reason(),
        RedirectReason::ExactRule
    );
    ctx_be.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/host-only",
        &[(HOST, "SCOPED.EXAMPLE.COM")],
        &[],
    ));
    assert_eq!(
        eng_big_exact.evaluate(&mut ctx_be).get_reason(),
        RedirectReason::ExactRule
    );
    ctx_be.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/r05",
        &[(HOST, "scoped.example.com")],
        &[],
    ));
    assert_eq!(
        eng_big_exact.evaluate(&mut ctx_be).get_reason(),
        RedirectReason::ExactRule
    );
    ctx_be.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/r05",
        &[(HOST, "SCOPED.EXAMPLE.COM")],
        &[],
    ));
    assert_eq!(
        eng_big_exact.evaluate(&mut ctx_be).get_reason(),
        RedirectReason::ExactRule
    );
    let eng_gap_exact: RedirectEngine = RedirectEngine::compile(
        RedirectConfig::default()
            .with_allow_external_targets(true)
            .with_exact_rule(RedirectRule::found("/aa", "/bb"))
            .with_exact_rule(RedirectRule::found("/bx", "/bb2"))
            .with_exact_rule(RedirectRule::found("/aaaaaaaaa", "/cc"))
            .with_exact_rule(
                RedirectRule::found("/self-q", "http://example.com/self-q?a=1")
                    .with_preserve_query(true),
            )
            .with_exact_rule(RedirectRule::found("/plain", "/dst").with_preserve_query(true)),
    )
    .unwrap();
    let mut ctx_ge: Context = Context::default();
    for path_case in ["/a", "/aaaa", "/ax", "/ab", "/ba"] {
        ctx_ge.get_mut_request().set_path(path_case.to_owned());
        assert_eq!(
            eng_gap_exact.evaluate(&mut ctx_ge).get_reason(),
            RedirectReason::None
        );
    }
    let req_self: Request = make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/self-q",
        &[(HOST, "example.com")],
        &[("a", "1")],
    );
    assert!(!is_self_redirect(
        &req_self,
        "http://ex",
        false,
        Some("example.com")
    ));
    assert!(!is_self_redirect(
        &req_self,
        "ftp://example.com/self-q?a=1",
        false,
        Some("example.com")
    ));
    assert!(!is_self_redirect(
        &req_self,
        "https://example.com/self-q?a=1",
        false,
        Some("example.com")
    ));
    assert!(!is_self_redirect(
        &req_self,
        "http://other.com/self-q?a=1",
        false,
        Some("example.com")
    ));
    assert!(is_self_redirect(
        &req_self,
        "http://example.com/self-q?a=1",
        false,
        Some("example.com")
    ));
    let req_plain: Request = make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/plain",
        &[(HOST, "example.com")],
        &[],
    );
    assert_eq!(
        build_exact_location(&eng_gap_exact.inner.rules[4], req_plain.get_querys()),
        "/dst"
    );
    assert_eq!(
        build_exact_location(&eng_big_exact.inner.rules[0], req_self.get_querys()),
        "/dst?fixed=1"
    );
    assert_eq!(
        build_exact_location(&eng_big_exact.inner.rules[1], req_self.get_querys()),
        "/dst2"
    );
    ctx_be.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/r05",
        &[(HOST, "example.com")],
        &[("k", "1")],
    ));
    assert_eq!(
        eng_big_exact.evaluate(&mut ctx_be).get_reason(),
        RedirectReason::ExactRule
    );
    let eng_canon_loop: RedirectEngine = RedirectEngine::compile(
        RedirectConfig::default()
            .with_allow_external_targets(true)
            .with_exact_rule(
                RedirectRule::found("/loop-q", "http://example.com/loop-q")
                    .with_preserve_query(true),
            ),
    )
    .unwrap();
    let mut ctx_cl: Context = Context::default();
    ctx_cl.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/loop-q",
        &[(HOST, "example.com")],
        &[("k", "1")],
    ));
    assert_eq!(
        eng_canon_loop.evaluate(&mut ctx_cl).get_reason(),
        RedirectReason::LoopPrevented
    );
    let eng_many_pfx: RedirectEngine = RedirectEngine::compile(
        RedirectConfig::default()
            .with_exact_rule(RedirectRule::moved_permanently("/ex1", "/tx1"))
            .with_prefix_rule(RedirectRule::moved_permanently("/p1/x", "/t1"))
            .with_prefix_rule(RedirectRule::moved_permanently("/p2/x", "/t2"))
            .with_prefix_rule(RedirectRule::moved_permanently("/p3/x", "/t3"))
            .with_prefix_rule(RedirectRule::moved_permanently("/p4/x", "/t4"))
            .with_prefix_rule(RedirectRule::moved_permanently("/p5/x", "/t5"))
            .with_prefix_rule(RedirectRule::moved_permanently("/p6/x", "/t6"))
            .with_prefix_rule(RedirectRule::moved_permanently("/p5/y", "/t5y")),
    )
    .unwrap();
    let mut ctx_mp: Context = Context::default();
    ctx_mp.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/ex1",
        &[(HOST, "bad\r\nhost")],
        &[],
    ));
    assert_eq!(
        eng_many_pfx.evaluate(&mut ctx_mp).get_reason(),
        RedirectReason::ExactRule
    );
    ctx_mp.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/p5/x/1",
        &[(HOST, "bad\r\nhost")],
        &[],
    ));
    assert_eq!(
        eng_many_pfx.evaluate(&mut ctx_mp).get_reason(),
        RedirectReason::PrefixRule
    );
    ctx_mp.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/ex1",
        &[(HOST, "")],
        &[],
    ));
    assert_eq!(
        eng_many_pfx.evaluate(&mut ctx_mp).get_reason(),
        RedirectReason::ExactRule
    );
    ctx_mp.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/p5/x/1",
        &[(HOST, "")],
        &[],
    ));
    assert_eq!(
        eng_many_pfx.evaluate(&mut ctx_mp).get_reason(),
        RedirectReason::PrefixRule
    );
    ctx_mp.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/p5/x/1",
        &[(HOST, "ok.example")],
        &[],
    ));
    assert_eq!(
        eng_many_pfx.evaluate(&mut ctx_mp).get_reason(),
        RedirectReason::PrefixRule
    );
    ctx_mp.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/p9/x",
        &[],
        &[],
    ));
    assert_eq!(
        eng_many_pfx.evaluate(&mut ctx_mp).get_reason(),
        RedirectReason::None
    );
    let eng_host_pfx: RedirectEngine = RedirectEngine::compile(
        RedirectConfig::default()
            .with_prefix_rule(RedirectRule::moved_permanently("/hp", "/t").with_host("a.example")),
    )
    .unwrap();
    ctx_mp.set_request(make_request(
        Method::Get,
        HttpVersion::Http1_1,
        "/hp/1",
        &[(HOST, "a.example")],
        &[],
    ));
    assert_eq!(
        eng_host_pfx.evaluate(&mut ctx_mp).get_reason(),
        RedirectReason::PrefixRule
    );
    assert_eq!(parse_hops_str(None), 0);
}
