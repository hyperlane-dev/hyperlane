use super::*;

#[derive(Debug)]
struct DirectMockTransport {
    written: Vec<u8>,
}

impl AsyncRead for DirectMockTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut task::Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for DirectMockTransport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Transport for DirectMockTransport {
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        Ok("127.0.0.1:40000".parse::<SocketAddr>().unwrap())
    }

    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        Ok("127.0.0.1:8080".parse::<SocketAddr>().unwrap())
    }

    fn supports_direct_response(&self) -> bool {
        true
    }
}

async fn make_connected_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener =
        TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

fn make_ctx(method: Method, path: &str, host: &str, referer: Option<&str>) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(method)
        .set_path(path.to_owned())
        .set_host(host.to_owned());
    if let Some(ref_val) = referer {
        let mut values: VecDeque<String> = VecDeque::new();
        values.push_back(ref_val.to_owned());
        let _: Option<VecDeque<String>> = ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(REFERER_REQUEST_HEADER_NAME.to_owned(), values);
    }
    ctx
}

#[test]
fn directives_presets_errors_and_pure_helpers_full_coverage() {
    let all_directives: [ReferrerPolicyDirective; 8] = [
        ReferrerPolicyDirective::NoReferrer,
        ReferrerPolicyDirective::NoReferrerWhenDowngrade,
        ReferrerPolicyDirective::Origin,
        ReferrerPolicyDirective::OriginWhenCrossOrigin,
        ReferrerPolicyDirective::SameOrigin,
        ReferrerPolicyDirective::StrictOrigin,
        ReferrerPolicyDirective::StrictOriginWhenCrossOrigin,
        ReferrerPolicyDirective::UnsafeUrl,
    ];
    for dir in all_directives {
        let token: &str = dir.as_str();
        assert_eq!(dir.to_string(), token);
        assert_eq!(ReferrerPolicyDirective::parse(token), Some(dir));
        let upper: String = format!("  {}  ", token.to_ascii_uppercase());
        assert_eq!(ReferrerPolicyDirective::parse(&upper), Some(dir));
    }
    assert_eq!(ReferrerPolicyDirective::parse("invalid-token"), None);
    assert_eq!(
        ReferrerPolicyPreset::StrictPrivacy.directives(),
        vec![ReferrerPolicyDirective::NoReferrer]
    );
    assert_eq!(
        ReferrerPolicyPreset::BalancedDefault.directives(),
        vec![ReferrerPolicyDirective::StrictOriginWhenCrossOrigin]
    );
    assert_eq!(
        ReferrerPolicyPreset::SameOriginOnly.directives(),
        vec![ReferrerPolicyDirective::SameOrigin]
    );
    assert_eq!(
        ReferrerPolicyPreset::LegacyFallback.directives(),
        vec![
            ReferrerPolicyDirective::NoReferrerWhenDowngrade,
            ReferrerPolicyDirective::StrictOriginWhenCrossOrigin,
        ]
    );
    let errors: [ReferrerPolicyError; 7] = [
        ReferrerPolicyError::EmptyDirectives,
        ReferrerPolicyError::InvalidPathRule("bad".to_owned()),
        ReferrerPolicyError::InvalidOrigin("ftp://a".to_owned()),
        ReferrerPolicyError::InvalidRejectStatus(200),
        ReferrerPolicyError::InvalidHeaderValue("\r\n".to_owned()),
        ReferrerPolicyError::EmptyMethodMask,
        ReferrerPolicyError::AlreadyInitialized,
    ];
    for err in errors {
        assert!(!err.to_string().is_empty());
    }
    assert!(is_safe_header_value(b"text/plain\tcharset=utf-8"));
    assert!(!is_safe_header_value(b""));
    assert!(!is_safe_header_value(b"bad\r\nvalue"));
    assert!(!is_safe_header_value(b"bad\x7fvalue"));
    assert_eq!(&*normalize_path_pattern("/").unwrap(), "/");
    assert_eq!(&*normalize_path_pattern("///").unwrap(), "/");
    assert_eq!(&*normalize_path_pattern("/api/v1/").unwrap(), "/api/v1");
    assert!(normalize_path_pattern("no-slash").is_err());
    assert!(normalize_path_pattern("/a?b=1").is_err());
    assert!(normalize_path_pattern("/a#frag").is_err());
    assert!(normalize_path_pattern("/a b").is_err());
    assert!(normalize_path_pattern("/a\x7fb").is_err());
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(matches_segment_prefix("/api/v1", "/api"));
    assert!(!matches_segment_prefix("/apiv1", "/api"));
    assert!(!matches_segment_prefix("/a", "/api"));
    assert_eq!(method_to_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_to_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_to_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_to_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(method_to_bit(&Method::Trace), METHOD_BIT_TRACE);
    assert_eq!(method_to_bit(&Method::Connect), METHOD_BIT_CONNECT);
    assert_eq!(
        method_to_bit(&Method::Unknown("PURGE".to_owned())),
        METHOD_BIT_OTHER
    );
    assert!(compile_directives(&[]).is_err());
    assert_eq!(
        &*compile_directives(&[ReferrerPolicyDirective::Origin]).unwrap(),
        "origin"
    );
    assert_eq!(
        &*compile_directives(&[
            ReferrerPolicyDirective::NoReferrer,
            ReferrerPolicyDirective::Origin,
        ])
        .unwrap(),
        "no-referrer, origin"
    );
}

#[test]
fn simd_origin_extraction_and_host_matching_full_coverage() {
    assert_eq!(
        extract_normalized_origin("https://Example.COM:443/path/to/page?q=1#top", false),
        Some("https://example.com".to_owned())
    );
    assert_eq!(
        extract_normalized_origin("http://Example.COM:80/index.html", false),
        Some("http://example.com".to_owned())
    );
    assert_eq!(
        extract_normalized_origin("https://sub.example.com:8443/a?x=1", false),
        Some("https://sub.example.com:8443".to_owned())
    );
    assert_eq!(
        extract_normalized_origin("http://[2001:DB8::1]:8080/x", false),
        Some("http://[2001:db8::1]:8080".to_owned())
    );
    assert_eq!(
        extract_normalized_origin("https://[2001:DB8::1]/x", false),
        Some("https://[2001:db8::1]".to_owned())
    );
    assert_eq!(
        extract_normalized_origin("https://[2001:DB8::1]:443/x", false),
        Some("https://[2001:db8::1]".to_owned())
    );
    assert_eq!(
        extract_normalized_origin("https://very-long-subdomain-host.example.com/path", false),
        Some("https://very-long-subdomain-host.example.com".to_owned())
    );
    assert_eq!(
        extract_normalized_origin("https://very-long-subdomain-host.example.com?q=1", false),
        Some("https://very-long-subdomain-host.example.com".to_owned())
    );
    assert_eq!(
        extract_normalized_origin("https://very-long-subdomain-host.example.com#frag", false),
        Some("https://very-long-subdomain-host.example.com".to_owned())
    );
    assert_eq!(
        extract_normalized_origin("https://longhost0123456/path", false),
        Some("https://longhost0123456".to_owned())
    );
    assert_eq!(
        extract_normalized_origin("https://longhost0123456?query", false),
        Some("https://longhost0123456".to_owned())
    );
    assert_eq!(
        extract_normalized_origin("https://longhost0123456#hash", false),
        Some("https://longhost0123456".to_owned())
    );
    assert_eq!(
        extract_normalized_origin("https://user@very-long-subdomain.example.com/a", false),
        None
    );
    assert_eq!(
        extract_normalized_origin("https://very-long-sub\\domain.example.com/a", false),
        None
    );
    assert_eq!(
        extract_normalized_origin("https://very-long-sub domain.example.com/a", false),
        None
    );
    assert_eq!(
        extract_normalized_origin("https://very-long-sub\x7fdomain.example.com/a", false),
        None
    );
    assert_eq!(extract_normalized_origin("https://a@b.com/x", false), None);
    assert_eq!(extract_normalized_origin("https://a\\b.com/x", false), None);
    assert_eq!(extract_normalized_origin("https://a b.com/x", false), None);
    assert_eq!(
        extract_normalized_origin("https://a\x7fb.com/x", false),
        None
    );
    assert_eq!(extract_normalized_origin("ftp://example.com", false), None);
    assert_eq!(extract_normalized_origin("short", false), None);
    assert_eq!(extract_normalized_origin("https:example.com", false), None);
    assert_eq!(extract_normalized_origin("http:example.com", false), None);
    assert_eq!(extract_normalized_origin("http://", false), None);
    assert_eq!(extract_normalized_origin("https://:8080", false), None);
    assert_eq!(extract_normalized_origin("https://a.com:0", false), None);
    assert_eq!(
        extract_normalized_origin("https://a.com:70000", false),
        None
    );
    assert_eq!(
        extract_normalized_origin("https://a.com:123456", false),
        None
    );
    assert_eq!(extract_normalized_origin("https://a.com:abc", false), None);
    assert_eq!(extract_normalized_origin("https://a.com:", false), None);
    assert_eq!(extract_normalized_origin("https://[]", false), None);
    assert_eq!(extract_normalized_origin("https://[::1", false), None);
    assert_eq!(extract_normalized_origin("https://[::1]x", false), None);
    assert_eq!(extract_normalized_origin("https://[::1]:bad", false), None);
    assert_eq!(
        extract_normalized_origin("https://example.com/path", true),
        None
    );
    assert_eq!(
        extract_normalized_origin("https://Example.COM:443", true),
        Some("https://example.com".to_owned())
    );
    let long_host: String = "a".repeat(260);
    let long_url_no_port: String = format!("https://{long_host}/p");
    assert_eq!(
        extract_normalized_origin(&long_url_no_port, false),
        Some(format!("https://{long_host}"))
    );
    let long_url_with_port: String = format!("https://{long_host}:8443/p");
    assert_eq!(
        extract_normalized_origin(&long_url_with_port, false),
        Some(format!("https://{long_host}:8443"))
    );
    assert!(!origin_matches_request_host("https://example.com", ""));
    assert!(!origin_matches_request_host("bad-origin", "example.com"));
    assert!(origin_matches_request_host(
        "https://example.com",
        "EXAMPLE.COM"
    ));
    assert!(origin_matches_request_host(
        "https://example.com",
        "example.com:443"
    ));
    assert!(origin_matches_request_host(
        "http://example.com",
        "example.com:80"
    ));
    assert!(!origin_matches_request_host(
        "https://example.com",
        "example.com:8443"
    ));
    assert!(!origin_matches_request_host(
        "https://example.com",
        ":invalid"
    ));
}

#[test]
fn config_compilation_validation_and_path_resolution_full_coverage() {
    let mut bad_empty: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    bad_empty.set_directives(Vec::new());
    assert_eq!(
        ReferrerPolicyEngine::compile(bad_empty).unwrap_err(),
        ReferrerPolicyError::EmptyDirectives
    );
    let mut bad_status_low: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    bad_status_low.set_reject_status(399);
    assert_eq!(
        ReferrerPolicyEngine::compile(bad_status_low).unwrap_err(),
        ReferrerPolicyError::InvalidRejectStatus(399)
    );
    let mut bad_status_high: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    bad_status_high.set_reject_status(600);
    assert_eq!(
        ReferrerPolicyEngine::compile(bad_status_high).unwrap_err(),
        ReferrerPolicyError::InvalidRejectStatus(600)
    );
    let mut bad_ct: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    bad_ct.set_reject_content_type("text/plain\r\nX-Inject: 1".to_owned());
    assert!(matches!(
        ReferrerPolicyEngine::compile(bad_ct).unwrap_err(),
        ReferrerPolicyError::InvalidHeaderValue(_)
    ));
    let mut bad_rule_path: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    bad_rule_path.add_path_rule(ReferrerPolicyPathRule::exact(
        "relative",
        vec![ReferrerPolicyDirective::NoReferrer],
    ));
    assert!(matches!(
        ReferrerPolicyEngine::compile(bad_rule_path).unwrap_err(),
        ReferrerPolicyError::InvalidPathRule(_)
    ));
    let mut bad_rule_empty_dirs: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    bad_rule_empty_dirs.add_path_rule(ReferrerPolicyPathRule::exact("/x", Vec::new()));
    assert_eq!(
        ReferrerPolicyEngine::compile(bad_rule_empty_dirs).unwrap_err(),
        ReferrerPolicyError::EmptyDirectives
    );
    let mut bad_origin: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    bad_origin.add_allowed_origin("https://bad.com/with-path");
    assert!(matches!(
        ReferrerPolicyEngine::compile(bad_origin).unwrap_err(),
        ReferrerPolicyError::InvalidOrigin(_)
    ));
    let mut bad_guard_mask: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    bad_guard_mask.add_guard_path(ReferrerGuardPathRule::exact("/media", 0));
    assert_eq!(
        ReferrerPolicyEngine::compile(bad_guard_mask).unwrap_err(),
        ReferrerPolicyError::EmptyMethodMask
    );
    let mut bad_guard_path: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    bad_guard_path.add_guard_path(ReferrerGuardPathRule::prefix("bad", METHOD_BIT_GET));
    assert!(matches!(
        ReferrerPolicyEngine::compile(bad_guard_path).unwrap_err(),
        ReferrerPolicyError::InvalidPathRule(_)
    ));
    let mut cfg: ReferrerPolicyConfig =
        ReferrerPolicyConfig::from_preset(ReferrerPolicyPreset::LegacyFallback);
    cfg.add_path_rule(ReferrerPolicyPathRule::exact(
        "/login",
        vec![ReferrerPolicyDirective::NoReferrer],
    ))
    .add_path_rule(ReferrerPolicyPathRule::skip_exact("/health"))
    .add_path_rule(ReferrerPolicyPathRule::prefix(
        "/api",
        vec![ReferrerPolicyDirective::SameOrigin],
    ))
    .add_path_rule(ReferrerPolicyPathRule::prefix(
        "/api/",
        vec![ReferrerPolicyDirective::Origin],
    ))
    .add_path_rule(ReferrerPolicyPathRule::prefix(
        "/api/public",
        vec![ReferrerPolicyDirective::StrictOrigin],
    ))
    .add_path_rule(ReferrerPolicyPathRule::skip_prefix("/raw"))
    .add_guard_path(ReferrerGuardPathRule::exact(
        "/assets/logo.png",
        METHOD_BIT_GET,
    ))
    .add_guard_path(ReferrerGuardPathRule::exact(
        "/assets/logo.png",
        METHOD_BIT_HEAD,
    ))
    .add_guard_path(ReferrerGuardPathRule::prefix("/media", METHOD_BIT_GET))
    .add_guard_path(ReferrerGuardPathRule::prefix("/media/", METHOD_BIT_POST))
    .add_guard_path(ReferrerGuardPathRule::prefix("/media/vip", METHOD_BIT_GET))
    .add_allowed_origin("https://Trusted.Example.COM:443");
    let engine: ReferrerPolicyEngine = ReferrerPolicyEngine::compile(cfg).unwrap();
    assert_eq!(
        engine.default_header(),
        "no-referrer-when-downgrade, strict-origin-when-cross-origin"
    );
    assert!(format!("{engine:?}").contains("ReferrerPolicyEngine"));
    assert_eq!(
        engine.resolve_policy_for_path("/login"),
        Some("no-referrer")
    );
    assert_eq!(engine.resolve_policy_for_path("/health"), None);
    assert_eq!(engine.resolve_policy_for_path("/api/v1"), Some("origin"));
    assert_eq!(
        engine.resolve_policy_for_path("/api/public/doc"),
        Some("strict-origin")
    );
    assert_eq!(engine.resolve_policy_for_path("/raw/file"), None);
    assert_eq!(
        engine.resolve_policy_for_path("/"),
        Some("no-referrer-when-downgrade, strict-origin-when-cross-origin")
    );
    assert!(engine.is_guard_scoped("/assets/logo.png", &Method::Get));
    assert!(engine.is_guard_scoped("/assets/logo.png", &Method::Head));
    assert!(!engine.is_guard_scoped("/assets/logo.png", &Method::Post));
    assert!(engine.is_guard_scoped("/media/a.jpg", &Method::Post));
    assert!(engine.is_guard_scoped("/media/vip/b.jpg", &Method::Get));
    assert!(!engine.is_guard_scoped("/", &Method::Get));
}

#[test]
fn engine_request_response_guard_overrides_and_telemetry_full_coverage() {
    let simple_engine: ReferrerPolicyEngine =
        ReferrerPolicyEngine::compile(ReferrerPolicyConfig::default()).unwrap();
    let mut ctx_disabled: Context = make_ctx(Method::Get, "/", "app.example.com", None);
    assert!(simple_engine.evaluate_request(&mut ctx_disabled));
    assert_eq!(
        ReferrerPolicyPlugin::get_inbound_referer_origin(&ctx_disabled),
        None
    );
    let mut ctx_with_ref: Context = make_ctx(
        Method::Get,
        "/",
        "app.example.com",
        Some("https://Partner.IO:443/landing"),
    );
    assert!(simple_engine.evaluate_request(&mut ctx_with_ref));
    assert_eq!(
        ReferrerPolicyPlugin::get_inbound_referer_origin(&ctx_with_ref),
        Some("https://partner.io".to_owned())
    );
    assert_eq!(
        ReferrerPolicyPlugin::get_guard_decision(&ctx_with_ref),
        Some(ReferrerGuardDecision::GuardDisabled)
    );
    ctx_with_ref.get_mut_request().get_mut_headers().clear();
    assert!(simple_engine.evaluate_request(&mut ctx_with_ref));
    assert_eq!(
        ReferrerPolicyPlugin::get_inbound_referer_origin(&ctx_with_ref),
        None
    );
    assert!(simple_engine.apply_response(&mut ctx_with_ref));
    assert_eq!(
        ctx_with_ref
            .get_response()
            .try_get_header_back(REFERRER_POLICY_HEADER_NAME),
        Some("strict-origin-when-cross-origin".to_owned())
    );
    let mut ctx_headers: Context = make_ctx(Method::Get, "/", "app.example.com", None);
    ctx_headers
        .get_mut_response()
        .set_header("X-Short", "1")
        .set_header("X-Custom-Header", "1");
    let _: Option<VecDeque<String>> = ctx_headers
        .get_mut_response()
        .get_mut_headers()
        .insert(REFERRER_POLICY_HEADER_NAME.to_owned(), VecDeque::new());
    assert!(!has_referrer_policy_header(
        ctx_headers.get_response().get_headers()
    ));
    let _: Option<VecDeque<String>> = ctx_headers
        .get_mut_response()
        .get_mut_headers()
        .remove(REFERRER_POLICY_HEADER_NAME);
    write_referrer_policy_header(ctx_headers.get_mut_response(), "same-origin");
    let _: Option<VecDeque<String>> = ctx_headers
        .get_mut_response()
        .get_mut_headers()
        .remove(REFERRER_POLICY_HEADER_NAME);
    ctx_headers
        .get_mut_response()
        .set_header("referrer-policy", "unsafe-url");
    assert!(has_referrer_policy_header(
        ctx_headers.get_response().get_headers()
    ));
    write_referrer_policy_header(ctx_headers.get_mut_response(), "no-referrer");
    assert_eq!(
        ctx_headers
            .get_response()
            .try_get_header_back(REFERRER_POLICY_HEADER_NAME),
        Some("no-referrer".to_owned())
    );
    write_referrer_policy_header(ctx_headers.get_mut_response(), "no-referrer");
    write_referrer_policy_header(ctx_headers.get_mut_response(), "origin");
    assert_eq!(
        ctx_headers
            .get_response()
            .try_get_header_back(REFERRER_POLICY_HEADER_NAME),
        Some("origin".to_owned())
    );
    ctx_headers
        .get_mut_response()
        .add_header(REFERRER_POLICY_HEADER_NAME, "same-origin");
    write_referrer_policy_header(ctx_headers.get_mut_response(), "strict-origin");
    assert_eq!(
        ctx_headers
            .get_response()
            .try_get_header_back(REFERRER_POLICY_HEADER_NAME),
        Some("strict-origin".to_owned())
    );
    let mut cfg_resp: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    cfg_resp
        .set_skip_if_present(true)
        .set_only_on_html_or_redirect(true)
        .add_path_rule(ReferrerPolicyPathRule::skip_exact("/skip"));
    let resp_engine: ReferrerPolicyEngine = ReferrerPolicyEngine::compile(cfg_resp).unwrap();
    let mut ctx_existing: Context = make_ctx(Method::Get, "/page", "app.example.com", None);
    ctx_existing
        .get_mut_response()
        .set_header(REFERRER_POLICY_HEADER_NAME, "origin");
    assert!(!resp_engine.apply_response(&mut ctx_existing));
    let mut ctx_json: Context = make_ctx(Method::Get, "/data", "app.example.com", None);
    ctx_json
        .get_mut_response()
        .set_status_code(200)
        .set_header("X-Foo", "1")
        .set_header("X-Other-Name", "1")
        .set_header(CONTENT_TYPE, "application/json");
    assert!(!resp_engine.apply_response(&mut ctx_json));
    let mut ctx_html: Context = make_ctx(Method::Get, "/page", "app.example.com", None);
    ctx_html
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_TYPE, "text/html; charset=utf-8");
    assert!(resp_engine.apply_response(&mut ctx_html));
    let mut ctx_xhtml: Context = make_ctx(Method::Get, "/skip", "app.example.com", None);
    ctx_xhtml
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_TYPE, "application/xhtml+xml");
    assert!(!resp_engine.apply_response(&mut ctx_xhtml));
    let mut ctx_redir: Context = make_ctx(Method::Get, "/old", "app.example.com", None);
    ctx_redir.get_mut_response().set_status_code(302);
    assert!(ReferrerPolicyPlugin::override_referrer_policy(&mut ctx_redir, &[]).is_err());
    ReferrerPolicyPlugin::override_referrer_policy(
        &mut ctx_redir,
        &[ReferrerPolicyDirective::NoReferrer],
    )
    .unwrap();
    assert!(resp_engine.apply_response(&mut ctx_redir));
    assert_eq!(
        ctx_redir
            .get_response()
            .try_get_header_back(REFERRER_POLICY_HEADER_NAME),
        Some("no-referrer".to_owned())
    );
    let resp_snap: ReferrerPolicyMetricsSnapshot = resp_engine.metrics();
    assert_eq!(resp_snap.get_skipped_existing(), 1);
    assert_eq!(resp_snap.get_skipped_content_type(), 1);
    assert_eq!(resp_snap.get_skipped_path_rule(), 1);
    assert_eq!(resp_snap.get_override_applied(), 1);
    assert_eq!(resp_snap.get_headers_written(), 2);
    resp_engine.reset_metrics();
    assert_eq!(resp_engine.metrics().get_headers_written(), 0);
    let mut cfg_enforce: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    cfg_enforce
        .set_guard_mode(ReferrerGuardMode::Enforce)
        .set_allow_missing_referer(true)
        .set_allow_same_host(true)
        .add_allowed_origin("https://allowed.example.com")
        .add_guard_path(ReferrerGuardPathRule::prefix("/protected", METHOD_BIT_GET));
    let enf_engine: ReferrerPolicyEngine = ReferrerPolicyEngine::compile(cfg_enforce).unwrap();
    let mut c_exempt: Context = make_ctx(Method::Get, "/public", "app.example.com", None);
    assert!(enf_engine.evaluate_request(&mut c_exempt));
    assert_eq!(
        ReferrerPolicyPlugin::get_guard_decision(&c_exempt),
        Some(ReferrerGuardDecision::AllowedExempt)
    );
    let mut c_missing: Context = make_ctx(Method::Get, "/protected/1", "app.example.com", None);
    assert!(enf_engine.evaluate_request(&mut c_missing));
    assert_eq!(
        ReferrerPolicyPlugin::get_guard_decision(&c_missing),
        Some(ReferrerGuardDecision::AllowedMissing)
    );
    let mut c_same: Context = make_ctx(
        Method::Get,
        "/protected/2",
        "app.example.com",
        Some("https://app.example.com/home"),
    );
    assert!(enf_engine.evaluate_request(&mut c_same));
    assert_eq!(
        ReferrerPolicyPlugin::get_guard_decision(&c_same),
        Some(ReferrerGuardDecision::AllowedSameHost)
    );
    let mut c_allow: Context = make_ctx(
        Method::Get,
        "/protected/3",
        "app.example.com",
        Some("https://allowed.example.com/page"),
    );
    assert!(enf_engine.evaluate_request(&mut c_allow));
    assert_eq!(
        ReferrerPolicyPlugin::get_guard_decision(&c_allow),
        Some(ReferrerGuardDecision::AllowedOrigin)
    );
    let mut c_block_origin: Context = make_ctx(
        Method::Get,
        "/protected/4",
        "app.example.com",
        Some("https://evil.example.net/hotlink"),
    );
    assert!(!enf_engine.evaluate_request(&mut c_block_origin));
    assert_eq!(
        ReferrerPolicyPlugin::get_guard_decision(&c_block_origin),
        Some(ReferrerGuardDecision::BlockedEnforced)
    );
    let mut c_block_invalid: Context = make_ctx(
        Method::Get,
        "/protected/5",
        "app.example.com",
        Some("javascript:alert(1)"),
    );
    assert!(!enf_engine.evaluate_request(&mut c_block_invalid));
    let mut cfg_strict_missing: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    cfg_strict_missing
        .set_guard_mode(ReferrerGuardMode::Enforce)
        .set_allow_missing_referer(false)
        .set_allow_same_host(false);
    let strict_engine: ReferrerPolicyEngine =
        ReferrerPolicyEngine::compile(cfg_strict_missing).unwrap();
    let mut c_no_ref: Context = make_ctx(Method::Get, "/img.png", "app.example.com", None);
    assert!(!strict_engine.evaluate_request(&mut c_no_ref));
    let mut c_blank_ref: Context =
        make_ctx(Method::Get, "/img.png", "app.example.com", Some("   "));
    assert!(!strict_engine.evaluate_request(&mut c_blank_ref));
    let mut c_same_disabled: Context = make_ctx(
        Method::Get,
        "/img.png",
        "app.example.com",
        Some("https://app.example.com/page"),
    );
    assert!(!strict_engine.evaluate_request(&mut c_same_disabled));
    let mut cfg_report: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    cfg_report
        .set_guard_mode(ReferrerGuardMode::ReportOnly)
        .set_allow_missing_referer(false);
    let rep_engine: ReferrerPolicyEngine = ReferrerPolicyEngine::compile(cfg_report).unwrap();
    let mut c_rep_missing: Context = make_ctx(Method::Get, "/a", "app.example.com", None);
    assert!(rep_engine.evaluate_request(&mut c_rep_missing));
    assert_eq!(
        ReferrerPolicyPlugin::get_guard_decision(&c_rep_missing),
        Some(ReferrerGuardDecision::BlockedReportOnly)
    );
    let mut c_rep_bad_origin: Context = make_ctx(
        Method::Get,
        "/a",
        "app.example.com",
        Some("https://evil.example.net/x"),
    );
    assert!(rep_engine.evaluate_request(&mut c_rep_bad_origin));
    let mut c_rep_invalid: Context = make_ctx(
        Method::Get,
        "/a",
        "app.example.com",
        Some("not-a-valid-url"),
    );
    assert!(rep_engine.evaluate_request(&mut c_rep_invalid));
    let rep_snap: ReferrerPolicyMetricsSnapshot = rep_engine.metrics();
    assert_eq!(rep_snap.get_guard_blocked_report_only(), 3);
    assert_eq!(rep_snap.get_referer_missing(), 1);
    assert_eq!(rep_snap.get_referer_parsed(), 1);
    assert_eq!(rep_snap.get_referer_invalid(), 1);
}

#[tokio::test]
async fn hooks_global_lifecycle_and_frozen_wire_rejections_full_coverage() {
    assert!(!ReferrerPolicyPlugin::is_initialized());
    assert!(ReferrerPolicyPlugin::engine().is_none());
    assert!(ReferrerPolicyPlugin::metrics().is_none());
    let (mut uninit_stream, _uninit_client): (Stream, TcpStream) =
        make_connected_stream_pair().await;
    let mut uninit_ctx: Context = make_ctx(Method::Get, "/", "app.example.com", None);
    assert_eq!(
        ReferrerPolicyRequestHook::try_handle_sync(&mut uninit_stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_hook_u: ReferrerPolicyRequestHook =
        ReferrerPolicyRequestHook::new(&mut uninit_stream, &mut uninit_ctx).await;
    assert_eq!(
        req_hook_u.handle(&mut uninit_stream, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        ReferrerPolicyResponseHook::try_handle_sync(&mut uninit_stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let resp_hook_u: ReferrerPolicyResponseHook =
        ReferrerPolicyResponseHook::new(&mut uninit_stream, &mut uninit_ctx).await;
    assert_eq!(
        resp_hook_u
            .handle(&mut uninit_stream, &mut uninit_ctx)
            .await,
        Status::Continue
    );
    let mut cfg: ReferrerPolicyConfig =
        ReferrerPolicyConfig::from_preset(ReferrerPolicyPreset::StrictPrivacy);
    cfg.set_guard_mode(ReferrerGuardMode::Enforce)
        .set_allow_missing_referer(true)
        .set_allow_same_host(true)
        .add_allowed_origin("https://partner.example.com");
    let installed: ReferrerPolicyEngine = ReferrerPolicyPlugin::init(cfg.clone()).unwrap();
    assert!(ReferrerPolicyPlugin::is_initialized());
    assert!(ReferrerPolicyPlugin::engine().is_some());
    assert_eq!(
        ReferrerPolicyPlugin::init(cfg).unwrap_err(),
        ReferrerPolicyError::AlreadyInitialized
    );
    let (mut ok_stream, _ok_client): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ok_ctx: Context = make_ctx(
        Method::Get,
        "/app",
        "app.example.com",
        Some("https://partner.example.com/start"),
    );
    assert_eq!(
        ReferrerPolicyRequestHook::try_handle_sync(&mut ok_stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    let req_hook_ok: ReferrerPolicyRequestHook =
        ReferrerPolicyRequestHook::new(&mut ok_stream, &mut ok_ctx).await;
    assert_eq!(
        req_hook_ok.handle(&mut ok_stream, &mut ok_ctx).await,
        Status::Continue
    );
    assert_eq!(
        ReferrerPolicyResponseHook::try_handle_sync(&mut ok_stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ok_ctx
            .get_response()
            .try_get_header_back(REFERRER_POLICY_HEADER_NAME),
        Some("no-referrer".to_owned())
    );
    let resp_hook_ok: ReferrerPolicyResponseHook =
        ReferrerPolicyResponseHook::new(&mut ok_stream, &mut ok_ctx).await;
    assert_eq!(
        resp_hook_ok.handle(&mut ok_stream, &mut ok_ctx).await,
        Status::Continue
    );
    let (mut h1_stream, mut h1_client): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut h1_ctx: Context = make_ctx(
        Method::Get,
        "/secret",
        "app.example.com",
        Some("https://hotlinker.example.org/steal"),
    );
    assert_eq!(
        ReferrerPolicyRequestHook::try_handle_sync(&mut h1_stream, &mut h1_ctx),
        None
    );
    let req_hook_h1: ReferrerPolicyRequestHook =
        ReferrerPolicyRequestHook::new(&mut h1_stream, &mut h1_ctx).await;
    assert_eq!(
        req_hook_h1.handle(&mut h1_stream, &mut h1_ctx).await,
        Status::Reject
    );
    drop(h1_stream);
    let mut raw_h1: Vec<u8> = Vec::new();
    let _: usize = h1_client.read_to_end(&mut raw_h1).await.unwrap();
    let raw_h1_str: String = String::from_utf8(raw_h1).unwrap();
    assert!(raw_h1_str.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(raw_h1_str.contains("Referrer-Policy: no-referrer"));
    assert!(raw_h1_str.ends_with(DEFAULT_GUARD_REJECT_BODY));
    let (mut head_stream, mut head_client): (Stream, TcpStream) =
        make_connected_stream_pair().await;
    let mut head_ctx: Context = make_ctx(
        Method::Head,
        "/secret",
        "app.example.com",
        Some("https://hotlinker.example.org/steal"),
    );
    let req_hook_head: ReferrerPolicyRequestHook =
        ReferrerPolicyRequestHook::new(&mut head_stream, &mut head_ctx).await;
    assert_eq!(
        req_hook_head.handle(&mut head_stream, &mut head_ctx).await,
        Status::Reject
    );
    drop(head_stream);
    let mut raw_head: Vec<u8> = Vec::new();
    let _: usize = head_client.read_to_end(&mut raw_head).await.unwrap();
    let raw_head_str: String = String::from_utf8(raw_head).unwrap();
    assert!(raw_head_str.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(!raw_head_str.ends_with(DEFAULT_GUARD_REJECT_BODY));
    let mut h2_stream: Stream = Stream::from_transport(
        DirectMockTransport {
            written: Vec::new(),
        },
        RequestConfig::default(),
        false,
    );
    let mut h2_ctx: Context = make_ctx(
        Method::Get,
        "/secret",
        "app.example.com",
        Some("https://hotlinker.example.org/steal"),
    );
    h2_ctx.get_mut_request().set_version(HttpVersion::Http2);
    let req_hook_h2: ReferrerPolicyRequestHook =
        ReferrerPolicyRequestHook::new(&mut h2_stream, &mut h2_ctx).await;
    assert_eq!(
        req_hook_h2.handle(&mut h2_stream, &mut h2_ctx).await,
        Status::Reject
    );
    assert_eq!(h2_ctx.get_response().get_status_code(), 403);
    let snap: ReferrerPolicyMetricsSnapshot = ReferrerPolicyPlugin::metrics().unwrap();
    assert!(snap.get_total_requests() >= 5);
    assert!(snap.get_guard_blocked_enforced() >= 3);
    assert_eq!(installed.metrics(), snap);
    assert_eq!(normalize_lookup_path(""), "/");
    assert_eq!(normalize_lookup_path("/"), "/");
    assert_eq!(normalize_lookup_path("/abc/"), "/abc");
    assert_eq!(normalize_lookup_path("///"), "/");
    let mut ctx_rp_small: Context = make_ctx(Method::Get, "/a", "app.example.com", None);
    ctx_rp_small.set_attribute("unrelated", 1u8);
    assert!(
        find_attr_ref::<ReferrerPolicyContext>(&ctx_rp_small, ATTR_REFERRER_POLICY_MAP_KEY)
            .is_none()
    );
    assert!(find_attr_slot_mut(&mut ctx_rp_small, ATTR_REFERRER_POLICY_MAP_KEY).is_none());
    store_request_context_str(
        &mut ctx_rp_small,
        Some("https://a.example.com"),
        ReferrerGuardDecision::AllowedOrigin,
    );
    store_request_context_str(
        &mut ctx_rp_small,
        Some("https://a.example.com"),
        ReferrerGuardDecision::AllowedOrigin,
    );
    store_request_context_str(
        &mut ctx_rp_small,
        Some("https://b.example.com"),
        ReferrerGuardDecision::AllowedOrigin,
    );
    store_request_context_str(
        &mut ctx_rp_small,
        None,
        ReferrerGuardDecision::AllowedMissing,
    );
    store_request_context_str(
        &mut ctx_rp_small,
        Some("https://c.example.com"),
        ReferrerGuardDecision::AllowedOrigin,
    );
    let shared_rp: ArcAnySendSync = Arc::clone(
        ctx_rp_small
            .get_attributes()
            .get(ATTR_REFERRER_POLICY_MAP_KEY)
            .unwrap(),
    );
    store_request_context_str(
        &mut ctx_rp_small,
        Some("https://d.example.com"),
        ReferrerGuardDecision::AllowedOrigin,
    );
    assert!(
        ReferrerPolicyPlugin::override_referrer_policy(
            &mut ctx_rp_small,
            &[ReferrerPolicyDirective::Origin]
        )
        .is_ok()
    );
    let shared_rp2: ArcAnySendSync = Arc::clone(
        ctx_rp_small
            .get_attributes()
            .get(ATTR_REFERRER_POLICY_MAP_KEY)
            .unwrap(),
    );
    assert!(
        ReferrerPolicyPlugin::override_referrer_policy(
            &mut ctx_rp_small,
            &[ReferrerPolicyDirective::SameOrigin]
        )
        .is_ok()
    );
    drop(shared_rp);
    drop(shared_rp2);
    ctx_rp_small
        .get_mut_attributes()
        .insert(ATTR_REFERRER_POLICY_MAP_KEY.to_owned(), Arc::new(1u8));
    assert!(
        ReferrerPolicyPlugin::override_referrer_policy(
            &mut ctx_rp_small,
            &[ReferrerPolicyDirective::NoReferrer]
        )
        .is_ok()
    );
    let mut ctx_rp_big: Context = make_ctx(Method::Get, "/a", "app.example.com", None);
    for i in 0..20usize {
        ctx_rp_big.set_attribute(format!("a-{i}"), i);
        ctx_rp_big
            .get_mut_response()
            .set_header(format!("x-r-{i}"), "v");
    }
    assert!(
        find_attr_ref::<ReferrerPolicyContext>(&ctx_rp_big, ATTR_REFERRER_POLICY_MAP_KEY).is_none()
    );
    assert!(find_attr_slot_mut(&mut ctx_rp_big, ATTR_REFERRER_POLICY_MAP_KEY).is_none());
    store_request_context_str(
        &mut ctx_rp_big,
        Some("https://big.example.com"),
        ReferrerGuardDecision::AllowedOrigin,
    );
    assert!(
        find_attr_ref::<ReferrerPolicyContext>(&ctx_rp_big, ATTR_REFERRER_POLICY_MAP_KEY).is_some()
    );
    assert!(
        find_attr_ref::<ReferrerGuardRejectMarker>(&ctx_rp_big, ATTR_REFERRER_REJECT_MAP_KEY)
            .is_none()
    );
    assert!(find_attr_slot_mut(&mut ctx_rp_big, ATTR_REFERRER_POLICY_MAP_KEY).is_some());
    ctx_rp_small
        .get_mut_attributes()
        .insert(ATTR_REFERRER_POLICY_MAP_KEY.to_owned(), Arc::new(9u8));
    store_request_context_str(
        &mut ctx_rp_small,
        Some("https://e.example.com"),
        ReferrerGuardDecision::AllowedOrigin,
    );
    ctx_rp_big
        .get_mut_response()
        .set_header("X-Fifteen-Len!!", "v");
    write_referrer_policy_header(ctx_rp_big.get_mut_response(), "no-referrer");
    write_referrer_policy_header(ctx_rp_big.get_mut_response(), "no-referrer");
    write_referrer_policy_header(ctx_rp_big.get_mut_response(), "same-origin");
    ctx_rp_big.get_mut_response().get_mut_headers().insert(
        REFERRER_POLICY_HEADER_NAME.to_owned(),
        VecDeque::from(["a".to_owned(), "b".to_owned()]),
    );
    write_referrer_policy_header(ctx_rp_big.get_mut_response(), "origin");
    let _: Option<VecDeque<String>> = ctx_rp_big
        .get_mut_response()
        .get_mut_headers()
        .remove(REFERRER_POLICY_HEADER_NAME);
    ctx_rp_big
        .get_mut_response()
        .set_header("referrer-policy", "unsafe-url");
    write_referrer_policy_header(ctx_rp_big.get_mut_response(), "no-referrer");
    let mut cfg_big_rp: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    cfg_big_rp.set_guard_mode(ReferrerGuardMode::Enforce);
    let long_rp_path: String = format!("/{}", "p".repeat(70));
    cfg_big_rp.add_path_rule(ReferrerPolicyPathRule::exact(
        long_rp_path.clone(),
        vec![ReferrerPolicyDirective::Origin],
    ));
    cfg_big_rp.add_path_rule(ReferrerPolicyPathRule::prefix(
        "/",
        vec![ReferrerPolicyDirective::SameOrigin],
    ));
    cfg_big_rp.add_guard_path(ReferrerGuardPathRule::exact(
        long_rp_path.clone(),
        METHOD_BIT_GET,
    ));
    cfg_big_rp.add_guard_path(ReferrerGuardPathRule::prefix("/", METHOD_BIT_GET));
    for i in 0..9usize {
        cfg_big_rp.add_path_rule(ReferrerPolicyPathRule::exact(
            format!("/ex-{i}"),
            vec![ReferrerPolicyDirective::NoReferrer],
        ));
        cfg_big_rp.add_guard_path(ReferrerGuardPathRule::exact(
            format!("/gx-{i}"),
            METHOD_BIT_GET,
        ));
        cfg_big_rp.add_allowed_origin(format!("https://o{i}.example.com"));
    }
    let eng_big_rp: ReferrerPolicyEngine = ReferrerPolicyEngine::compile(cfg_big_rp).unwrap();
    assert_eq!(
        eng_big_rp.resolve_policy_for_path(&long_rp_path),
        Some("origin")
    );
    assert_eq!(
        eng_big_rp.resolve_policy_for_path("/ex-0"),
        Some("no-referrer")
    );
    assert_eq!(
        eng_big_rp.resolve_policy_for_path("/ex-z"),
        Some("same-origin")
    );
    assert!(eng_big_rp.is_guard_scoped(&long_rp_path, &Method::Get));
    assert!(eng_big_rp.is_guard_scoped("/gx-0", &Method::Get));
    assert!(eng_big_rp.is_guard_scoped("/gx-z", &Method::Get));
    let mut ctx_big_orig: Context = make_ctx(
        Method::Get,
        "/gx-0",
        "other.example.com",
        Some("https://o0.example.com/p"),
    );
    assert!(eng_big_rp.evaluate_request(&mut ctx_big_orig));
    let mut ctx_big_orig_miss: Context = make_ctx(
        Method::Get,
        "/gx-0",
        "other.example.com",
        Some("https://nope.example.com/p"),
    );
    assert!(!eng_big_rp.evaluate_request(&mut ctx_big_orig_miss));
    let mut cfg_small_rp: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    cfg_small_rp
        .set_guard_mode(ReferrerGuardMode::Enforce)
        .add_path_rule(ReferrerPolicyPathRule::exact(
            "/hello",
            vec![ReferrerPolicyDirective::Origin],
        ))
        .add_path_rule(ReferrerPolicyPathRule::prefix(
            "/api",
            vec![ReferrerPolicyDirective::SameOrigin],
        ))
        .add_guard_path(ReferrerGuardPathRule::exact("/hello", METHOD_BIT_GET))
        .add_guard_path(ReferrerGuardPathRule::exact("/hi", METHOD_BIT_GET))
        .add_guard_path(ReferrerGuardPathRule::prefix("/api", METHOD_BIT_GET))
        .add_allowed_origin("https://allow.example.com");
    let eng_small_rp: ReferrerPolicyEngine = ReferrerPolicyEngine::compile(cfg_small_rp).unwrap();
    assert_eq!(
        eng_small_rp.resolve_policy_for_path("/hxxxx"),
        Some(DIRECTIVE_STRICT_ORIGIN_WHEN_CROSS_ORIGIN)
    );
    assert_eq!(
        eng_small_rp.resolve_policy_for_path("/apix"),
        Some(DIRECTIVE_STRICT_ORIGIN_WHEN_CROSS_ORIGIN)
    );
    assert!(!eng_small_rp.is_guard_scoped("/hxxxx", &Method::Get));
    assert!(eng_small_rp.is_guard_scoped("/hi", &Method::Get));
    assert!(!eng_small_rp.is_guard_scoped("/apix", &Method::Get));
    let mut cfg_exact_guard_only: ReferrerPolicyConfig = ReferrerPolicyConfig::default();
    cfg_exact_guard_only
        .set_guard_mode(ReferrerGuardMode::Enforce)
        .add_guard_path(ReferrerGuardPathRule::exact("/only", METHOD_BIT_GET));
    let eng_exact_guard_only: ReferrerPolicyEngine =
        ReferrerPolicyEngine::compile(cfg_exact_guard_only).unwrap();
    assert!(!eng_exact_guard_only.is_guard_scoped("/other", &Method::Get));
    let mut ctx_small_orig_miss: Context = make_ctx(
        Method::Get,
        "/hello",
        "other.example.com",
        Some("https://xxxxx.example.com/p"),
    );
    assert!(!eng_small_rp.evaluate_request(&mut ctx_small_orig_miss));
    let eng_dis_ws: ReferrerPolicyEngine =
        ReferrerPolicyEngine::compile(ReferrerPolicyConfig::default()).unwrap();
    let mut ctx_ws_ref: Context = make_ctx(Method::Get, "/p", "app.example.com", Some("   "));
    store_request_context_str(
        &mut ctx_ws_ref,
        Some("https://old.example.com"),
        ReferrerGuardDecision::GuardDisabled,
    );
    assert!(eng_dis_ws.evaluate_request(&mut ctx_ws_ref));
    let mut ctx_ws_ref_clean: Context = make_ctx(Method::Get, "/p", "app.example.com", Some("   "));
    assert!(eng_dis_ws.evaluate_request(&mut ctx_ws_ref_clean));
}
