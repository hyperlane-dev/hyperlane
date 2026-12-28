use super::*;

struct OkRoute;

impl ServerHook for OkRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Ok.code())
            .set_body(b"ok");
        Status::Continue
    }
}

struct SendRespMiddleware;

impl ServerHook for SendRespMiddleware {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let wire: Vec<u8> = ctx.build_response();
        let _: Result<(), ResponseError> = stream.try_send(wire).await;
        Status::Continue
    }
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

fn make_ctx(version: HttpVersion, host: &str, path: &str) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_version(version)
        .set_method(Method::Get)
        .set_host(host.to_owned())
        .set_path(path.to_owned());
    ctx
}

fn set_req_header(ctx: &mut Context, key: &str, val: &str) {
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), VecDeque::from([val.to_owned()]));
}

fn add_req_query(ctx: &mut Context, key: &str, val: &str) {
    ctx.get_mut_request()
        .get_mut_querys()
        .entry(key.to_owned())
        .or_default()
        .push_back(val.to_owned());
}

#[test]
fn simd_sanitization_and_host_path_validators_full_coverage() {
    assert!(!has_control_or_whitespace_bytes(b"example.com"));
    assert!(has_control_or_whitespace_bytes(b"bad\r\nhost"));
    assert!(has_control_or_whitespace_bytes(b"bad host"));
    assert!(has_control_or_whitespace_bytes(b"bad\x7fhost"));
    assert!(!has_control_or_whitespace_bytes(
        b"sub.domain.example.com/path/to/resource"
    ));
    assert!(has_control_or_whitespace_bytes(
        b"0123456789\r\n4567890123456789"
    ));
    assert!(has_control_or_whitespace_bytes(
        b"0123456789012345678901234567\x7f"
    ));
    assert!(has_control_or_whitespace_bytes(b"0123456789012345\n6789"));
    assert!(!has_control_bytes(b"h3=\":443\"; ma=86400"));
    assert!(has_control_bytes(b"h3=\":443\"\r\n"));
    assert!(has_control_bytes(b"h3=\":443\"\x7f"));
    assert_eq!(extract_safe_host(""), None);
    let long_host: String = "a".repeat(MAX_HOST_LEN + 1);
    assert_eq!(extract_safe_host(&long_host), None);
    assert_eq!(extract_safe_host("bad\r\nhost"), None);
    assert_eq!(extract_safe_host("a/b"), None);
    assert_eq!(extract_safe_host("a\\b"), None);
    assert_eq!(extract_safe_host("user@host"), None);
    assert_eq!(extract_safe_host("host?q"), None);
    assert_eq!(extract_safe_host("host#f"), None);
    assert_eq!(extract_safe_host("[::1"), None);
    assert_eq!(extract_safe_host("[]"), None);
    assert_eq!(extract_safe_host("[::1]"), Some("[::1]"));
    assert_eq!(extract_safe_host("[::1]extra"), None);
    assert_eq!(extract_safe_host("[::1]:0"), None);
    assert_eq!(extract_safe_host("[::1]:abc"), None);
    assert_eq!(extract_safe_host("[::1]:99999"), None);
    assert_eq!(extract_safe_host("[::1]:"), None);
    assert_eq!(extract_safe_host("[::1]:8443"), Some("[::1]"));
    assert_eq!(extract_safe_host(":443"), None);
    assert_eq!(extract_safe_host("a:b:c"), None);
    assert_eq!(extract_safe_host("example.com:0"), None);
    assert_eq!(extract_safe_host("example.com:8443"), Some("example.com"));
    assert_eq!(extract_safe_host("Example.COM"), Some("Example.COM"));
    assert_eq!(
        normalize_config_host("Example.COM:8080"),
        Some("example.com".to_owned())
    );
    assert_eq!(normalize_config_host("bad/host"), None);
    assert_eq!(normalize_config_path(""), None);
    let long_path: String = format!("/{}", "a".repeat(MAX_PATH_LEN));
    assert_eq!(normalize_config_path(&long_path), None);
    assert_eq!(normalize_config_path("no-slash"), None);
    assert_eq!(normalize_config_path("/bad path"), None);
    assert_eq!(normalize_config_path("/"), Some("/".to_owned()));
    assert_eq!(normalize_config_path("///"), Some("/".to_owned()));
    assert_eq!(normalize_config_path("/api/"), Some("/api".to_owned()));
    assert_eq!(normalize_config_path("/health"), Some("/health".to_owned()));
    assert!(!is_safe_redirect_target(""));
    let long_target: String = format!("/{}", "a".repeat(MAX_REDIRECT_LOCATION_LEN));
    assert!(!is_safe_redirect_target(&long_target));
    assert!(!is_safe_redirect_target("relative"));
    assert!(!is_safe_redirect_target("/bad\r\n"));
    assert!(!is_safe_redirect_target("//evil.com"));
    assert!(!is_safe_redirect_target("/\\evil.com"));
    assert!(is_safe_redirect_target("/"));
    assert!(is_safe_redirect_target("/a/b?x=1"));
    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/acme", "/acme"));
    assert!(path_matches_prefix("/acme/tok", "/acme"));
    assert!(path_matches_prefix("/acme?x=1", "/acme"));
    assert!(!path_matches_prefix("/acme2", "/acme"));
    assert!(!path_matches_prefix("/other", "/acme"));
    assert!(!is_valid_alt_svc(""));
    let long_alt: String = "a".repeat(MAX_ALT_SVC_LEN + 1);
    assert!(!is_valid_alt_svc(&long_alt));
    assert!(!is_valid_alt_svc("h3=\":443\"\n"));
    assert!(is_valid_alt_svc("h3=\":443\"; ma=86400"));
    assert_eq!(
        compile_hsts_header(DEFAULT_HSTS_MAX_AGE_SECS, false, false),
        "max-age=31536000"
    );
    assert_eq!(
        compile_hsts_header(PRELOAD_HSTS_MAX_AGE_SECS, true, true),
        "max-age=63072000; includeSubDomains; preload"
    );
    assert_eq!(compile_hsts_header(0, false, false), "max-age=0");
    assert_eq!(
        build_redirect_location("example.com", 443, "/x"),
        Some("https://example.com/x".to_owned())
    );
    assert_eq!(
        build_redirect_location("example.com", 8443, "/x"),
        Some("https://example.com:8443/x".to_owned())
    );
    let max_target: String = format!("/{}", "a".repeat(MAX_REDIRECT_LOCATION_LEN - 1));
    assert_eq!(
        build_redirect_location("example.com", 443, &max_target),
        None
    );
}

#[test]
fn config_presets_errors_and_threshold_sets_full_coverage() {
    let errors: [HstsConfigError; 6] = [
        HstsConfigError::InvalidHost,
        HstsConfigError::InvalidPath,
        HstsConfigError::InvalidPort,
        HstsConfigError::InvalidAltSvc,
        HstsConfigError::PreloadRequirementsNotMet,
        HstsConfigError::AlreadyInitialized,
    ];
    for err in errors {
        let rendered: String = err.to_string();
        assert!(!rendered.is_empty());
    }
    assert_eq!(HstsRedirectStatus::MovedPermanently.status_code(), 301);
    assert_eq!(HstsRedirectStatus::PermanentRedirect.status_code(), 308);
    let std_cfg: HstsConfig = HstsConfig::from_preset(HstsPreset::Standard);
    let std_eng: HstsEngine = HstsEngine::compile(std_cfg).unwrap();
    assert_eq!(std_eng.hsts_header_value(), "max-age=31536000");
    assert_eq!(std_eng.alt_svc_header_value(), None);
    assert_eq!(std_eng.mode(), HstsMode::Enforce);
    assert_eq!(
        std_eng.redirect_status(),
        HstsRedirectStatus::MovedPermanently
    );
    assert!(format!("{std_eng:?}").contains("HstsEngine"));
    let preload_cfg: HstsConfig = HstsConfig::from_preset(HstsPreset::PreloadReady)
        .with_alt_svc_h3(443, DEFAULT_ALT_SVC_MAX_AGE_SECS);
    let preload_eng: HstsEngine = HstsEngine::compile(preload_cfg).unwrap();
    assert_eq!(
        preload_eng.hsts_header_value(),
        "max-age=63072000; includeSubDomains; preload"
    );
    assert_eq!(
        preload_eng.alt_svc_header_value(),
        Some("h3=\":443\"; ma=86400")
    );
    let disable_cfg: HstsConfig = HstsConfig::from_preset(HstsPreset::Disable);
    let disable_eng: HstsEngine = HstsEngine::compile(disable_cfg).unwrap();
    assert_eq!(disable_eng.hsts_header_value(), "max-age=0");
    assert_eq!(
        HstsEngine::compile(HstsConfig::default().with_https_port(0)).unwrap_err(),
        HstsConfigError::InvalidPort
    );
    assert_eq!(
        HstsEngine::compile(
            HstsConfig::default()
                .with_preload(true)
                .with_include_sub_domains(false)
        )
        .unwrap_err(),
        HstsConfigError::PreloadRequirementsNotMet
    );
    assert_eq!(
        HstsEngine::compile(
            HstsConfig::default()
                .with_max_age(3600)
                .with_include_sub_domains(true)
                .with_preload(true)
        )
        .unwrap_err(),
        HstsConfigError::PreloadRequirementsNotMet
    );
    assert_eq!(
        HstsEngine::compile(HstsConfig::default().with_alt_svc(String::new())).unwrap_err(),
        HstsConfigError::InvalidAltSvc
    );
    assert_eq!(
        HstsEngine::compile(HstsConfig::default().with_allowed_host("bad/host".to_owned()))
            .unwrap_err(),
        HstsConfigError::InvalidHost
    );
    assert_eq!(
        HstsEngine::compile(HstsConfig::default().with_excluded_host("bad/host".to_owned()))
            .unwrap_err(),
        HstsConfigError::InvalidHost
    );
    assert_eq!(
        HstsEngine::compile(HstsConfig::default().with_excluded_path("bad".to_owned()))
            .unwrap_err(),
        HstsConfigError::InvalidPath
    );
    assert_eq!(
        HstsEngine::compile(HstsConfig::default().with_excluded_prefix("bad".to_owned()))
            .unwrap_err(),
        HstsConfigError::InvalidPath
    );
    let mut big_cfg: HstsConfig = HstsConfig::default()
        .with_redirect_http_to_https(true)
        .with_default_dev_exclusions()
        .with_acme_challenge_exclusion();
    big_cfg = big_cfg
        .with_excluded_host("localhost".to_owned())
        .with_excluded_path("/dup".to_owned())
        .with_excluded_path("/dup".to_owned())
        .with_excluded_prefix("/.well-known/acme-challenge".to_owned());
    for i in 0..10usize {
        big_cfg = big_cfg
            .with_allowed_host(format!("allow{i}.example.com"))
            .with_excluded_host(format!("deny{i}.example.com"))
            .with_excluded_path(format!("/skip/{i}"));
    }
    let big_eng: HstsEngine = HstsEngine::compile(big_cfg).unwrap();
    let mut ctx_path: Context = make_ctx(HttpVersion::Http1_1, "allow0.example.com", "/skip/3");
    assert_eq!(
        big_eng.evaluate_request(&mut ctx_path),
        HstsDecision::ExcludedPath
    );
    let mut ctx_miss_path: Context = make_ctx(HttpVersion::Http1_1, "allow0.example.com", "/live");
    assert_eq!(
        big_eng.evaluate_request(&mut ctx_miss_path),
        HstsDecision::Redirected
    );
    let mut ctx_deny: Context = make_ctx(HttpVersion::Http1_1, "DENY2.example.com", "/live");
    assert_eq!(
        big_eng.evaluate_request(&mut ctx_deny),
        HstsDecision::ExcludedHost
    );
    let mut ctx_unallowed: Context = make_ctx(HttpVersion::Http1_1, "other.example.com", "/live");
    assert_eq!(
        big_eng.evaluate_request(&mut ctx_unallowed),
        HstsDecision::ExcludedHost
    );
}

#[test]
fn scheme_detection_request_and_response_evaluation_full_coverage() {
    let mut h3_ctx: Context = make_ctx(HttpVersion::Http3, "example.com", "/");
    assert!(is_request_https(&h3_ctx, false));
    let mut attr_ctx: Context = make_ctx(HttpVersion::Http1_1, "example.com", "/");
    attr_ctx.set_attribute(HSTS_TLS_CONTEXT_ATTR, true);
    assert!(is_request_https(&attr_ctx, false));
    let mut xfp_ctx: Context = make_ctx(HttpVersion::Http1_1, "example.com", "/");
    set_req_header(&mut xfp_ctx, X_FORWARDED_PROTO_HEADER, "HTTPS, http");
    assert!(!is_request_https(&xfp_ctx, false));
    assert!(is_request_https(&xfp_ctx, true));
    let mut xfp_http: Context = make_ctx(HttpVersion::Http1_1, "example.com", "/");
    set_req_header(&mut xfp_http, X_FORWARDED_PROTO_HEADER, "http");
    assert!(!is_request_https(&xfp_http, true));
    let mut fwd_https: Context = make_ctx(HttpVersion::Http1_1, "example.com", "/");
    set_req_header(
        &mut fwd_https,
        FORWARDED_HEADER,
        "for=1.2.3.4; proto=\"https\"",
    );
    assert!(is_request_https(&fwd_https, true));
    let mut fwd_http: Context = make_ctx(HttpVersion::Http1_1, "example.com", "/");
    set_req_header(&mut fwd_http, FORWARDED_HEADER, "for=1.2.3.4; proto=http");
    assert!(!is_request_https(&fwd_http, true));
    let mut fwd_none: Context = make_ctx(HttpVersion::Http1_1, "example.com", "/");
    set_req_header(&mut fwd_none, FORWARDED_HEADER, "by=1; host=example.com");
    assert!(!is_request_https(&fwd_none, true));
    let mut q_ctx: Context = make_ctx(HttpVersion::Http1_1, "example.com", "/search");
    add_req_query(&mut q_ctx, "a", "1");
    add_req_query(&mut q_ctx, "flag", "");
    let resolved_q: String = resolve_request_target(&q_ctx);
    assert!(resolved_q.starts_with("/search?"));
    assert!(resolved_q.contains("a=1"));
    assert!(resolved_q.contains("flag"));
    let no_redir_eng: HstsEngine = HstsEngine::compile(HstsConfig::default()).unwrap();
    let mut plain_ctx: Context = make_ctx(HttpVersion::Http1_1, "example.com", "/");
    assert_eq!(
        no_redir_eng.evaluate_request(&mut plain_ctx),
        HstsDecision::Continue
    );
    assert!(!no_redir_eng.apply_response(&mut plain_ctx));
    assert_eq!(no_redir_eng.metrics().get_skipped(), 1);
    let eng: HstsEngine = HstsEngine::compile(
        HstsConfig::from_preset(HstsPreset::PreloadReady)
            .with_redirect_http_to_https(true)
            .with_redirect_status(HstsRedirectStatus::PermanentRedirect)
            .with_https_port(8443)
            .with_trust_proxy_headers(true)
            .with_skip_if_present(true)
            .with_alt_svc_h3(8443, 3600)
            .with_allowed_host("example.com".to_owned())
            .with_excluded_host("localhost".to_owned())
            .with_excluded_path("/health".to_owned())
            .with_acme_challenge_exclusion(),
    )
    .unwrap();
    assert_eq!(eng.evaluate_request(&mut h3_ctx), HstsDecision::Continue);
    let mut ex_path_ctx: Context = make_ctx(HttpVersion::Http1_1, "example.com", "/health");
    assert_eq!(
        eng.evaluate_request(&mut ex_path_ctx),
        HstsDecision::ExcludedPath
    );
    let mut acme_ctx: Context = make_ctx(
        HttpVersion::Http1_1,
        "example.com",
        "/.well-known/acme-challenge/tok",
    );
    assert_eq!(
        eng.evaluate_request(&mut acme_ctx),
        HstsDecision::ExcludedPath
    );
    let mut bad_host_ctx: Context = make_ctx(HttpVersion::Http1_1, "bad\r\nhost", "/");
    assert_eq!(
        eng.evaluate_request(&mut bad_host_ctx),
        HstsDecision::Skipped
    );
    let mut ex_host_ctx: Context = make_ctx(HttpVersion::Http1_1, "localhost:8080", "/");
    assert_eq!(
        eng.evaluate_request(&mut ex_host_ctx),
        HstsDecision::ExcludedHost
    );
    let mut unallowed_ctx: Context = make_ctx(HttpVersion::Http1_1, "evil.test", "/");
    assert_eq!(
        eng.evaluate_request(&mut unallowed_ctx),
        HstsDecision::ExcludedHost
    );
    let mut bad_target_ctx: Context = make_ctx(HttpVersion::Http1_1, "example.com", "//evil.com");
    assert_eq!(
        eng.evaluate_request(&mut bad_target_ctx),
        HstsDecision::Skipped
    );
    let near_max_path: String = format!("/{}", "x".repeat(MAX_REDIRECT_LOCATION_LEN - 4));
    let mut over_loc_ctx: Context = make_ctx(HttpVersion::Http1_1, "example.com", &near_max_path);
    assert_eq!(
        eng.evaluate_request(&mut over_loc_ctx),
        HstsDecision::Skipped
    );
    let mut ok_redir_ctx: Context = make_ctx(HttpVersion::Http1_1, "example.com:80", "/app");
    assert_eq!(
        eng.evaluate_request(&mut ok_redir_ctx),
        HstsDecision::Redirected
    );
    assert_eq!(
        ok_redir_ctx.try_get_attribute::<String, _>(HSTS_REDIRECT_TARGET_ATTR),
        Some("https://example.com:8443/app".to_owned())
    );
    let mut resp_ex_path: Context = make_ctx(HttpVersion::Http3, "example.com", "/health");
    assert!(!eng.apply_response(&mut resp_ex_path));
    let mut resp_bad_host: Context = make_ctx(HttpVersion::Http3, "bad/host", "/ok");
    assert!(!eng.apply_response(&mut resp_bad_host));
    let mut resp_ex_host: Context = make_ctx(HttpVersion::Http3, "localhost", "/ok");
    assert!(!eng.apply_response(&mut resp_ex_host));
    let mut resp_present: Context = make_ctx(HttpVersion::Http3, "example.com", "/ok");
    resp_present
        .get_mut_response()
        .set_header(HSTS_HEADER, "max-age=60");
    assert!(!eng.apply_response(&mut resp_present));
    let mut resp_ok: Context = make_ctx(HttpVersion::Http3, "example.com", "/ok");
    assert!(eng.apply_response(&mut resp_ok));
    assert_eq!(
        resp_ok.get_response().try_get_header_back(HSTS_HEADER),
        Some("max-age=63072000; includeSubDomains; preload".to_owned())
    );
    assert_eq!(
        resp_ok.get_response().try_get_header_back(ALT_SVC_HEADER),
        Some("h3=\":8443\"; ma=3600".to_owned())
    );
    let mut resp_alt_present: Context = make_ctx(HttpVersion::Http3, "example.com", "/ok");
    resp_alt_present
        .get_mut_response()
        .set_header(ALT_SVC_HEADER, "h3=\":443\"; ma=10");
    assert!(eng.apply_response(&mut resp_alt_present));
    assert_eq!(
        resp_alt_present
            .get_response()
            .try_get_header_back(ALT_SVC_HEADER),
        Some("h3=\":443\"; ma=10".to_owned())
    );
    let snap: HstsMetricsSnapshot = eng.metrics();
    assert_eq!(snap.get_hsts_applied(), 2);
    assert_eq!(snap.get_alt_svc_applied(), 1);
    assert_eq!(snap.get_redirected(), 1);
    assert_eq!(snap.get_excluded_host(), 3);
    assert_eq!(snap.get_excluded_path(), 3);
    assert_eq!(snap.get_skipped(), 5);
    let mon_eng: HstsEngine = HstsEngine::compile(
        HstsConfig::default()
            .with_mode(HstsMode::Monitor)
            .with_redirect_http_to_https(true)
            .with_only_on_https(false),
    )
    .unwrap();
    let mut mon_ctx: Context = make_ctx(HttpVersion::Http1_1, "example.com", "/");
    assert_eq!(
        mon_eng.evaluate_request(&mut mon_ctx),
        HstsDecision::MonitoredPlaintext
    );
    assert!(!mon_eng.apply_response(&mut mon_ctx));
    assert_eq!(mon_eng.metrics().get_monitored_plaintext(), 1);
    assert_eq!(mon_eng.metrics().get_skipped(), 1);
    let allow_plain_eng: HstsEngine =
        HstsEngine::compile(HstsConfig::default().with_only_on_https(false)).unwrap();
    let mut allow_plain_ctx: Context = make_ctx(HttpVersion::Http1_1, "example.com", "/");
    assert!(allow_plain_eng.apply_response(&mut allow_plain_ctx));
    assert_eq!(allow_plain_eng.metrics().get_hsts_applied(), 1);
}

#[tokio::test]
async fn send_redirect_wire_paths_full_coverage() {
    let (mut s1, mut c1): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx1: Context = make_ctx(HttpVersion::Http1_1, "example.com", "/short");
    send_redirect_response(
        HstsRedirectStatus::MovedPermanently,
        "https://example.com/short",
        &mut s1,
        &mut ctx1,
    )
    .await;
    drop(s1);
    let mut buf1: Vec<u8> = Vec::new();
    let _: usize = c1.read_to_end(&mut buf1).await.unwrap();
    let wire1: String = String::from_utf8(buf1).unwrap();
    assert!(
        wire1.starts_with(
            "HTTP/1.1 301 Moved Permanently\r\nlocation: https://example.com/short\r\n"
        )
    );
    let (mut s2, mut c2): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx2: Context = make_ctx(HttpVersion::Http1_1, "example.com", "/long");
    let long_loc: String = format!("https://example.com/{}", "a".repeat(STACK_WIRE_CAP));
    send_redirect_response(
        HstsRedirectStatus::PermanentRedirect,
        &long_loc,
        &mut s2,
        &mut ctx2,
    )
    .await;
    drop(s2);
    let mut buf2: Vec<u8> = Vec::new();
    let _: usize = c2.read_to_end(&mut buf2).await.unwrap();
    let wire2: String = String::from_utf8(buf2).unwrap();
    assert!(wire2.starts_with("HTTP/1.1 308 Permanent Redirect\r\nlocation: https://example.com/"));
    let (mut s3, mut c3): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx3: Context = make_ctx(HttpVersion::Http2, "example.com", "/h2");
    send_redirect_response(
        HstsRedirectStatus::PermanentRedirect,
        "https://example.com/h2",
        &mut s3,
        &mut ctx3,
    )
    .await;
    drop(s3);
    let mut buf3: Vec<u8> = Vec::new();
    let _: usize = c3.read_to_end(&mut buf3).await.unwrap();
    let wire3: String = String::from_utf8(buf3).unwrap();
    assert!(wire3.contains("308"));
    assert!(wire3.contains("https://example.com/h2"));
}

#[tokio::test]
async fn global_plugin_hooks_and_end_to_end_server_full_coverage() {
    let (mut stream, _client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx: Context = make_ctx(HttpVersion::Http1_1, "example.com", "/");
    if !HstsPlugin::is_initialized() {
        assert!(HstsPlugin::engine().is_none());
        assert_eq!(HstsPlugin::metrics(), HstsMetricsSnapshot::default());
        assert_eq!(
            HstsRequestHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        let req_hook: HstsRequestHook = HstsRequestHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            req_hook.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        assert_eq!(
            HstsResponseHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        let resp_hook: HstsResponseHook = HstsResponseHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        HstsPlugin::init(
            HstsConfig::from_preset(HstsPreset::PreloadReady)
                .with_redirect_http_to_https(true)
                .with_trust_proxy_headers(true)
                .with_alt_svc_h3(443, DEFAULT_ALT_SVC_MAX_AGE_SECS)
                .with_default_dev_exclusions()
                .with_acme_challenge_exclusion(),
        )
        .unwrap();
    }
    assert!(HstsPlugin::is_initialized());
    assert!(HstsPlugin::engine().is_some());
    assert_eq!(
        HstsPlugin::init(HstsConfig::default()).unwrap_err(),
        HstsConfigError::AlreadyInitialized
    );
    let mut no_attr_ctx: Context = make_ctx(HttpVersion::Http1_1, "example.com", "/");
    let req_hook_noop: HstsRequestHook = HstsRequestHook::new(&mut stream, &mut no_attr_ctx).await;
    assert_eq!(
        req_hook_noop.handle(&mut stream, &mut no_attr_ctx).await,
        Status::Continue
    );
    let mut https_ctx: Context = make_ctx(HttpVersion::Http3, "example.com", "/");
    assert_eq!(
        HstsRequestHook::try_handle_sync(&mut stream, &mut https_ctx),
        Some(Status::Continue)
    );
    let resp_hook_direct: HstsResponseHook =
        HstsResponseHook::new(&mut stream, &mut https_ctx).await;
    assert_eq!(
        resp_hook_direct.handle(&mut stream, &mut https_ctx).await,
        Status::Continue
    );
    assert_eq!(
        https_ctx.get_response().try_get_header_back(HSTS_HEADER),
        Some("max-age=63072000; includeSubDomains; preload".to_owned())
    );
    let (mut long_stream, mut long_client): (Stream, TcpStream) = make_stream_pair().await;
    let long_redir_path: String = format!("/{}", "q".repeat(STACK_WIRE_CAP + 32));
    let mut long_redir_ctx: Context =
        make_ctx(HttpVersion::Http1_1, "example.com", &long_redir_path);
    assert_eq!(
        HstsRequestHook::try_handle_sync(&mut long_stream, &mut long_redir_ctx),
        None
    );
    let req_hook_long: HstsRequestHook =
        HstsRequestHook::new(&mut long_stream, &mut long_redir_ctx).await;
    assert_eq!(
        req_hook_long
            .handle(&mut long_stream, &mut long_redir_ctx)
            .await,
        Status::Reject
    );
    drop(long_stream);
    let mut long_wire: Vec<u8> = Vec::new();
    let _: Result<io::Result<usize>, Elapsed> = timeout(
        Duration::from_secs(2),
        long_client.read_to_end(&mut long_wire),
    )
    .await;
    assert!(String::from_utf8_lossy(&long_wire).contains(&long_redir_path));
    let probe: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = probe.local_addr().unwrap();
    drop(probe);
    let mut server_config: ServerConfig = ServerConfig::default();
    server_config
        .set_address(addr.to_string())
        .set_protocol(ServerProtocol::Http1);
    let mut server: Server = Server::default();
    server
        .server_config(server_config)
        .request_middleware::<HstsRequestHook>()
        .route::<OkRoute>("/")
        .route::<OkRoute>("/.well-known/acme-challenge/token")
        .response_middleware::<HstsResponseHook>()
        .response_middleware::<SendRespMiddleware>();
    let control: ServerControlHook = server.run().await.unwrap();
    let mut c1: TcpStream = TcpStream::connect(addr).await.unwrap();
    c1.write_all(b"GET /?k=1 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut r1: Vec<u8> = Vec::new();
    let _: Result<io::Result<usize>, Elapsed> =
        timeout(Duration::from_secs(3), c1.read_to_end(&mut r1)).await;
    let s1: String = String::from_utf8_lossy(&r1).into_owned();
    assert!(s1.starts_with("HTTP/1.1 301 Moved Permanently"));
    assert!(s1.contains("location: https://example.com/?k=1"));
    let mut c2: TcpStream = TcpStream::connect(addr).await.unwrap();
    c2.write_all(
        b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut r2: Vec<u8> = Vec::new();
    let _: Result<io::Result<usize>, Elapsed> =
        timeout(Duration::from_secs(3), c2.read_to_end(&mut r2)).await;
    let s2: String = String::from_utf8_lossy(&r2).into_owned();
    assert!(s2.contains("strict-transport-security:max-age=63072000; includeSubDomains; preload"));
    assert!(s2.contains("alt-svc:h3=\":443\"; ma=86400"));
    let mut c3: TcpStream = TcpStream::connect(addr).await.unwrap();
    c3.write_all(
        b"GET /.well-known/acme-challenge/token HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut r3: Vec<u8> = Vec::new();
    let _: Result<io::Result<usize>, Elapsed> =
        timeout(Duration::from_secs(3), c3.read_to_end(&mut r3)).await;
    let s3: String = String::from_utf8_lossy(&r3).into_owned();
    assert!(s3.starts_with("HTTP/1.1 200 OK"));
    let metrics: HstsMetricsSnapshot = HstsPlugin::metrics();
    assert!(metrics.get_redirected() >= 1);
    assert!(metrics.get_hsts_applied() >= 1);
    assert!(metrics.get_excluded_path() >= 1);
    control.shutdown().await;
    control.wait().await;
}

#[test]
fn large_map_paths_and_non_empty_response_hsts_coverage() {
    let mut ctx: Context = make_ctx(HttpVersion::Http1_1, "api.example.com", "/v1/orders");
    for i in 0..20usize {
        set_req_header(&mut ctx, &format!("x-hdr-{i}"), "v");
        ctx.set_attribute(format!("attr-{i}"), i);
        ctx.get_mut_response()
            .set_header(format!("x-resp-{i}"), "v");
    }
    set_req_header(&mut ctx, X_FORWARDED_PROTO_HEADER, "https");
    assert!(is_request_https(&ctx, true));
    assert!(find_attr_ref(ctx.get_attributes(), HSTS_TLS_ATTR_MAP_KEY).is_none());
    set_attr_reuse(&mut ctx, HSTS_TLS_ATTR_MAP_KEY, Arc::new(true));
    set_attr_reuse(&mut ctx, HSTS_TLS_ATTR_MAP_KEY, Arc::new(false));
    assert!(find_attr_ref(ctx.get_attributes(), HSTS_TLS_ATTR_MAP_KEY).is_some());

    assert!(!response_has_header_ci(
        ctx.get_response().get_headers(),
        HSTS_HEADER
    ));
    ctx.get_mut_response()
        .set_header("Strict-Transport-Security", "max-age=60");
    assert!(response_has_header_ci(
        ctx.get_response().get_headers(),
        HSTS_HEADER
    ));
    ctx.get_mut_response()
        .set_header(ALT_SVC_HEADER, "h3=\":443\"; ma=60");
    assert!(response_has_header_ci(
        ctx.get_response().get_headers(),
        ALT_SVC_HEADER
    ));

    let engine: HstsEngine = HstsEngine::compile(
        HstsConfig::default()
            .with_only_on_https(false)
            .with_alt_svc("h3=\":443\"; ma=3600".to_owned()),
    )
    .unwrap();
    let mut non_empty_ctx: Context = make_ctx(HttpVersion::Http1_1, "api.example.com", "/");
    non_empty_ctx.get_mut_response().set_header("x-pre", "1");
    assert!(engine.apply_response(&mut non_empty_ctx));
    assert!(non_empty_ctx.get_response().has_header(HSTS_HEADER));
    assert!(non_empty_ctx.get_response().has_header(ALT_SVC_HEADER));

    let mut existing_alt_ctx: Context = make_ctx(HttpVersion::Http1_1, "api.example.com", "/");
    existing_alt_ctx
        .get_mut_response()
        .set_header(ALT_SVC_HEADER, "h3=\":8443\"");
    assert!(engine.apply_response(&mut existing_alt_ctx));
    assert_eq!(
        existing_alt_ctx
            .get_response()
            .try_get_header_back(ALT_SVC_HEADER)
            .as_deref(),
        Some("h3=\":8443\"")
    );

    let mut small_attr_ctx: Context = make_ctx(HttpVersion::Http1_1, "api.example.com", "/");
    small_attr_ctx.set_attribute("other", 1u8);
    set_attr_reuse(
        &mut small_attr_ctx,
        HSTS_REDIRECT_TARGET_MAP_KEY,
        Arc::new("a".to_owned()),
    );
    set_attr_reuse(
        &mut small_attr_ctx,
        HSTS_REDIRECT_TARGET_MAP_KEY,
        Arc::new("b".to_owned()),
    );
    assert!(find_attr_ref(small_attr_ctx.get_attributes(), HSTS_TLS_ATTR_MAP_KEY).is_none());
    small_attr_ctx
        .get_mut_response()
        .set_header("x-01234567890123456789012", "1");
    assert!(!response_has_header_ci(
        small_attr_ctx.get_response().get_headers(),
        HSTS_HEADER
    ));
    let no_alt_engine: HstsEngine =
        HstsEngine::compile(HstsConfig::default().with_only_on_https(false)).unwrap();
    assert!(no_alt_engine.apply_response(&mut small_attr_ctx));
    assert!(small_attr_ctx.get_response().has_header(HSTS_HEADER));
    assert!(extract_safe_host("[::1\r]").is_none());
    assert!(extract_safe_host("[::1]]").is_none());
    assert!(validate_port_str("").is_none());
    assert!(validate_port_str("123456").is_none());
    assert!(!path_matches_prefix("/a", "/api"));
    assert!(!path_matches_prefix("/apx", "/api"));
    assert_eq!(redirect_location_len("a.io", 8, "/"), 15);
    assert_eq!(redirect_location_len("a.io", 80, "/"), 16);
    assert_eq!(redirect_location_len("a.io", 844, "/"), 17);
    assert_eq!(redirect_location_len("a.io", 8443, "/"), 18);
    assert_eq!(redirect_location_len("a.io", 18443, "/"), 19);
    assert_eq!(redirect_location_len("a.io", 443, "/"), 13);
    let mut small_hdrs_ctx: Context = make_ctx(HttpVersion::Http1_1, "api.example.com", "/");
    let same_len_xfp: String = "z".repeat(X_FORWARDED_PROTO_HEADER.len());
    let same_len_fwd: String = "z".repeat(FORWARDED_HEADER.len());
    set_req_header(&mut small_hdrs_ctx, &same_len_xfp, "https");
    set_req_header(&mut small_hdrs_ctx, &same_len_fwd, "proto=https");
    assert!(!is_request_https(&small_hdrs_ctx, true));
    set_req_header(&mut small_hdrs_ctx, X_FORWARDED_PROTO_HEADER, "https");
    assert!(is_request_https(&small_hdrs_ctx, true));
    let mut large_https_ctx: Context = make_ctx(HttpVersion::Http1_1, "api.example.com", "/");
    for i in 0..20usize {
        set_req_header(&mut large_https_ctx, &format!("x-h-{i}"), "1");
    }
    assert!(!is_request_https(&large_https_ctx, true));
    set_req_header(&mut large_https_ctx, FORWARDED_HEADER, "proto=https");
    assert!(is_request_https(&large_https_ctx, true));
    set_req_header(&mut large_https_ctx, X_FORWARDED_PROTO_HEADER, "https");
    assert!(is_request_https(&large_https_ctx, true));
    let redir_eng: HstsEngine = HstsEngine::compile(
        HstsConfig::default()
            .with_redirect_http_to_https(true)
            .with_https_port(8443),
    )
    .unwrap();
    let mut ka_ctx: Context = make_ctx(HttpVersion::Http1_1, "api.example.com", "/v1");
    ka_ctx.set_attribute("short", 1u8);
    let same_len_attr: String = "z".repeat(HSTS_REDIRECT_TARGET_MAP_KEY.len());
    ka_ctx
        .get_mut_attributes()
        .insert(same_len_attr, Arc::new(1u8));
    assert!(find_attr_ref(ka_ctx.get_attributes(), HSTS_REDIRECT_TARGET_MAP_KEY).is_none());
    assert_eq!(
        redir_eng.evaluate_request(&mut ka_ctx),
        HstsDecision::Redirected
    );
    assert_eq!(
        redir_eng.evaluate_request(&mut ka_ctx),
        HstsDecision::Redirected
    );
    let shared_slot: ArcAnySendSync = Arc::clone(
        ka_ctx
            .get_attributes()
            .get(HSTS_REDIRECT_TARGET_MAP_KEY)
            .unwrap(),
    );
    assert_eq!(
        redir_eng.evaluate_request(&mut ka_ctx),
        HstsDecision::Redirected
    );
    drop(shared_slot);
    ka_ctx
        .get_mut_attributes()
        .insert(HSTS_REDIRECT_TARGET_MAP_KEY.to_owned(), Arc::new(1u8));
    assert_eq!(
        redir_eng.evaluate_request(&mut ka_ctx),
        HstsDecision::Redirected
    );
    for i in 0..20usize {
        ka_ctx.set_attribute(format!("ka-{i}"), i);
    }
    assert_eq!(
        redir_eng.evaluate_request(&mut ka_ctx),
        HstsDecision::Redirected
    );
    let long_path: String = format!("/{}", "a".repeat(STACK_WIRE_CAP + 32));
    let mut long_ctx: Context = make_ctx(HttpVersion::Http1_1, "api.example.com", &long_path);
    assert_eq!(
        redir_eng.evaluate_request(&mut long_ctx),
        HstsDecision::Redirected
    );
    let host_gap_eng: HstsEngine = HstsEngine::compile(
        HstsConfig::default()
            .with_only_on_https(false)
            .with_excluded_host("aa.io".to_owned())
            .with_excluded_host("bbbbbbbb.io".to_owned())
            .with_excluded_path("/".to_owned())
            .with_excluded_path("/healthz".to_owned())
            .with_excluded_prefix("/api".to_owned())
            .with_excluded_prefix("/metrics".to_owned()),
    )
    .unwrap();
    let mut h_gap: Context = make_ctx(HttpVersion::Http1_1, "cccc.io", "/other");
    assert!(host_gap_eng.apply_response(&mut h_gap));
    let mut h_same_len: Context = make_ctx(HttpVersion::Http1_1, "az.io", "/healthx");
    assert!(host_gap_eng.apply_response(&mut h_same_len));
    let mut h_miss_byte: Context = make_ctx(HttpVersion::Http1_1, "cccc.io", "/zzzzzzz");
    assert!(host_gap_eng.apply_response(&mut h_miss_byte));
    let mut h_root_p: Context = make_ctx(HttpVersion::Http1_1, "cccc.io", "/");
    assert!(!host_gap_eng.apply_response(&mut h_root_p));
    let allow_only_eng: HstsEngine = HstsEngine::compile(
        HstsConfig::default()
            .with_only_on_https(false)
            .with_allowed_host("ok.io".to_owned()),
    )
    .unwrap();
    let mut ao_ctx: Context = make_ctx(HttpVersion::Http1_1, "ok.io", "/");
    assert_eq!(resolve_request_target(&ao_ctx), "/");
    assert!(allow_only_eng.apply_response(&mut ao_ctx));
    let mut big_excl_cfg: HstsConfig = HstsConfig::default().with_only_on_https(false);
    for i in 0..18usize {
        big_excl_cfg = big_excl_cfg.with_excluded_path(format!("/skip-{i:02}"));
    }
    let big_excl_eng: HstsEngine = HstsEngine::compile(big_excl_cfg).unwrap();
    let mut be_root: Context = make_ctx(HttpVersion::Http1_1, "api.example.com", "/");
    assert!(big_excl_eng.apply_response(&mut be_root));
    let mut be_miss: Context = make_ctx(HttpVersion::Http1_1, "api.example.com", "/skip-99");
    assert!(big_excl_eng.apply_response(&mut be_miss));
    let root_pref_eng: HstsEngine = HstsEngine::compile(
        HstsConfig::default()
            .with_only_on_https(false)
            .with_excluded_prefix("/".to_owned()),
    )
    .unwrap();
    let mut rp_ctx: Context = make_ctx(HttpVersion::Http1_1, "api.example.com", "/any");
    assert!(!root_pref_eng.apply_response(&mut rp_ctx));

    let mut resp_exact_same: Response = Response::default();
    resp_exact_same.set_header(HSTS_HEADER, "max-age=300");
    assert_eq!(
        upsert_hsts_response_headers(&mut resp_exact_same, "max-age=300", None, false),
        (true, false)
    );
    let mut resp_exact_diff: Response = Response::default();
    resp_exact_diff.set_header(HSTS_HEADER, "max-age=60");
    assert_eq!(
        upsert_hsts_response_headers(
            &mut resp_exact_diff,
            "max-age=300",
            Some("h3=\":443\""),
            false
        ),
        (true, true)
    );
    let mut resp_exact_empty: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_exact_empty
        .get_mut_headers()
        .insert(HSTS_HEADER.to_owned(), VecDeque::new());
    assert_eq!(
        upsert_hsts_response_headers(&mut resp_exact_empty, "max-age=300", None, false),
        (true, false)
    );
    let mut resp_mixed_case: Response = Response::default();
    resp_mixed_case.set_header("Strict-Transport-Security", "max-age=60");
    assert_eq!(
        upsert_hsts_response_headers(&mut resp_mixed_case, "max-age=300", None, true),
        (false, false)
    );
    assert_eq!(
        upsert_hsts_response_headers(&mut resp_mixed_case, "max-age=300", None, false),
        (true, false)
    );
    let mut resp_large_skip: Response = Response::default();
    for i in 0..20usize {
        resp_large_skip.set_header(format!("x-lh-{i}"), "1");
    }
    assert_eq!(
        upsert_hsts_response_headers(
            &mut resp_large_skip,
            "max-age=300",
            Some("h3=\":443\""),
            true
        ),
        (true, true)
    );
    assert_eq!(
        upsert_hsts_response_headers(
            &mut resp_large_skip,
            "max-age=300",
            Some("h3=\":443\""),
            true
        ),
        (false, false)
    );
    assert_eq!(
        upsert_hsts_response_headers(
            &mut resp_large_skip,
            "max-age=300",
            Some("h3=\":443\""),
            false
        ),
        (true, false)
    );
    let mut resp_large_no_alt: Response = Response::default();
    for i in 0..20usize {
        resp_large_no_alt.set_header(format!("x-la-{i}"), "1");
    }
    assert_eq!(
        upsert_hsts_response_headers(&mut resp_large_no_alt, "max-age=300", None, false),
        (true, false)
    );
    let mut small_ci_resp: Response = Response::default();
    small_ci_resp.set_header("X-Other", "1");
    assert!(!response_has_header_ci(
        small_ci_resp.get_headers(),
        HSTS_HEADER
    ));
    small_ci_resp.set_header("Strict-Transport-Security", "max-age=60");
    assert!(response_has_header_ci(
        small_ci_resp.get_headers(),
        HSTS_HEADER
    ));
}
