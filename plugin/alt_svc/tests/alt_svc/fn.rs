use super::*;

#[derive(Debug)]
struct MockCaptureTransport {
    written: Vec<u8>,
    direct: bool,
}

impl MockCaptureTransport {
    fn create() -> Self {
        Self {
            written: Vec::new(),
            direct: false,
        }
    }

    fn create_direct() -> Self {
        Self {
            written: Vec::new(),
            direct: true,
        }
    }
}

impl AsyncRead for MockCaptureTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut task::Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MockCaptureTransport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Transport for MockCaptureTransport {
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080))
    }

    fn supports_direct_response(&self) -> bool {
        self.direct
    }
}

async fn make_tcp_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

fn set_req_header(ctx: &mut Context, name: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::new();
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(name.to_owned(), vals);
}

fn make_ctx(path: &str, version: HttpVersion, method: Method, host: &str) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_path(path.to_owned())
        .set_version(version)
        .set_method(method)
        .set_host(host.to_owned());
    ctx.get_mut_response().set_status_code(200);
    ctx
}

fn get_alt_svc_header(ctx: &Context) -> Option<String> {
    ctx.get_response()
        .get_headers()
        .get(ALT_SVC_HEADER_NAME)
        .and_then(|vals: &VecDeque<String>| vals.front().cloned())
}

#[test]
fn test_validators_and_simd_authority_scanner() {
    assert!(is_safe_header_value(b"text/plain; charset=utf-8"));
    assert!(is_safe_header_value(b"a\tb"));
    assert!(!is_safe_header_value(b""));
    assert!(!is_safe_header_value(b"bad\r\nval"));
    assert!(!is_safe_header_value(b"bad\x7fval"));

    assert!(is_valid_protocol_id(b"h3"));
    assert!(is_valid_protocol_id(b"h3-29"));
    assert!(is_valid_protocol_id(b"h3%2F1!#$&'*+.^_`|~"));
    assert!(!is_valid_protocol_id(b""));
    assert!(!is_valid_protocol_id(b"h3/bad"));
    assert!(!is_valid_protocol_id(b"h3 bad"));

    assert_eq!(normalize_path_pattern("/").unwrap().as_ref(), "/");
    assert_eq!(normalize_path_pattern("///").unwrap().as_ref(), "/");
    assert_eq!(
        normalize_path_pattern("/api/v1/").unwrap().as_ref(),
        "/api/v1"
    );
    assert!(matches!(
        normalize_path_pattern("api"),
        Err(AltSvcError::InvalidPathRule(_))
    ));
    assert!(matches!(
        normalize_path_pattern("/api?x=1"),
        Err(AltSvcError::InvalidPathRule(_))
    ));
    assert!(matches!(
        normalize_path_pattern("/api#frag"),
        Err(AltSvcError::InvalidPathRule(_))
    ));
    assert!(matches!(
        normalize_path_pattern("/api\x1f"),
        Err(AltSvcError::InvalidPathRule(_))
    ));
    assert!(matches!(
        normalize_path_pattern("/api\x7f"),
        Err(AltSvcError::InvalidPathRule(_))
    ));

    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(matches_segment_prefix("/api/users", "/api"));
    assert!(!matches_segment_prefix("/ap", "/api"));
    assert!(!matches_segment_prefix("/api2", "/api"));
    assert!(!matches_segment_prefix("/other/path", "/api"));

    assert!(scan_authority_bytes(b"edge.example.com:443"));
    assert!(scan_authority_bytes(b"short.io:443"));
    assert!(scan_authority_bytes(b"edge-node-01.cdn.example.com:8443"));
    assert!(!scan_authority_bytes(b"edge-node-01.cdn.example.com/path"));
    assert!(!scan_authority_bytes(b"edge-node-01.cdn?query=1"));
    assert!(!scan_authority_bytes(b"edge-node-01.cdn#frag"));
    assert!(!scan_authority_bytes(b"user@edge-node-01.example.com"));
    assert!(!scan_authority_bytes(b"edge-node-01.cdn\\evil"));
    assert!(!scan_authority_bytes(b"edge-node-01.cdn\"quote"));
    assert!(!scan_authority_bytes(b"edge-node-01.cdn space"));
    assert!(!scan_authority_bytes(b"edge-node-01.cdn\x7fdel"));
    assert!(!scan_authority_bytes(
        "edge-node-01.cdn\u{00e9}nonascii".as_bytes()
    ));
    assert!(!scan_authority_bytes(b"bad/tail"));
    assert!(!scan_authority_bytes(b"bad?tail"));
    assert!(!scan_authority_bytes(b"bad#tail"));
    assert!(!scan_authority_bytes(b"bad@tail"));
    assert!(!scan_authority_bytes(b"bad\\tail"));
    assert!(!scan_authority_bytes(b"bad\"tail"));
    assert!(!scan_authority_bytes(b"bad tail"));
    assert!(!scan_authority_bytes(b"bad\x7f"));
    assert!(!scan_authority_bytes("bad\u{00e9}".as_bytes()));

    assert!(is_valid_port(b"1"));
    assert!(is_valid_port(b"443"));
    assert!(is_valid_port(b"65535"));
    assert!(!is_valid_port(b""));
    assert!(!is_valid_port(b"0"));
    assert!(!is_valid_port(b"65536"));
    assert!(!is_valid_port(b"100000"));
    assert!(!is_valid_port(b"44a"));

    assert!(!validate_authority_syntax("", true, false));
    assert!(!validate_authority_syntax("bad/host:443", true, true));
    assert!(validate_authority_syntax(":443", true, true));
    assert!(!validate_authority_syntax(":443", false, true));
    assert!(!validate_authority_syntax(":0", true, true));
    assert!(validate_authority_syntax(
        "edge.example.com:443",
        false,
        true
    ));
    assert!(validate_authority_syntax("edge.example.com", false, false));
    assert!(!validate_authority_syntax("edge.example.com", false, true));
    assert!(!validate_authority_syntax(
        "edge.example.com:99999",
        false,
        true
    ));
    assert!(!validate_authority_syntax("bad[host:443", false, true));
    assert!(!validate_authority_syntax("bad]host:443", false, true));
    assert!(validate_authority_syntax("[2001:db8::1]:443", false, true));
    assert!(validate_authority_syntax(
        "[::ffff:127.0.0.1]:8443",
        false,
        true
    ));
    assert!(validate_authority_syntax("[2001:db8::1]", false, false));
    assert!(!validate_authority_syntax("[2001:db8::1]", false, true));
    assert!(!validate_authority_syntax("[]", false, false));
    assert!(!validate_authority_syntax("[::1", false, false));
    assert!(!validate_authority_syntax("[::1!]:443", false, true));
    assert!(!validate_authority_syntax("[::1]extra", false, false));
    assert!(!validate_authority_syntax("[::1]:0", false, true));

    assert_eq!(
        normalize_alt_used_host("  Edge.Example.COM:443 ")
            .unwrap()
            .as_ref(),
        "edge.example.com:443"
    );
    assert!(matches!(
        normalize_alt_used_host(":443"),
        Err(AltSvcError::InvalidAllowedHost(_))
    ));
}

#[test]
fn test_presets_builders_compile_and_errors() {
    let default_cfg: AltSvcConfig = AltSvcConfig::default();
    let std_engine: AltSvcEngine = AltSvcEngine::compile(default_cfg).unwrap();
    assert_eq!(std_engine.default_header(), Some("h3=\":443\"; ma=86400"));
    assert!(format!("{std_engine:?}").contains("AltSvcEngine"));

    let persist_cfg: AltSvcConfig = AltSvcConfig::from_preset(AltSvcPreset::Http3Persistent);
    let persist_engine: AltSvcEngine = AltSvcEngine::compile(persist_cfg).unwrap();
    assert_eq!(
        persist_engine.default_header(),
        Some("h3=\":443\"; ma=2592000; persist=1")
    );

    let clear_cfg: AltSvcConfig = AltSvcConfig::from_preset(AltSvcPreset::ClearAltSvc);
    let clear_engine: AltSvcEngine = AltSvcEngine::compile(clear_cfg).unwrap();
    assert_eq!(clear_engine.default_header(), Some("clear"));

    let disabled_cfg: AltSvcConfig = AltSvcConfig::from_preset(AltSvcPreset::Disabled);
    let disabled_engine: AltSvcEngine = AltSvcEngine::compile(disabled_cfg).unwrap();
    assert_eq!(disabled_engine.default_header(), None);

    let mut multi_cfg: AltSvcConfig = AltSvcConfig::default();
    multi_cfg.set_directive(AltSvcDirective::Services(vec![
        AltSvcEntry::h3(443, 86_400),
        AltSvcEntry::h3_persistent(8443, 3600),
        AltSvcEntry::custom("h3-29", "alt.example.com:443", None, false),
    ]));
    multi_cfg
        .add_path_rule(AltSvcPathRule::exact("/legacy", AltSvcDirective::Clear))
        .add_path_rule(AltSvcPathRule::exact("/no-h3", AltSvcDirective::Disabled))
        .add_path_rule(AltSvcPathRule::prefix(
            "/api",
            AltSvcDirective::Services(vec![AltSvcEntry::h3(8443, 600)]),
        ))
        .add_path_rule(AltSvcPathRule::prefix(
            "/api/v2",
            AltSvcDirective::Services(vec![AltSvcEntry::h3(9443, 300)]),
        ))
        .add_path_rule(AltSvcPathRule::prefix("/cdn", AltSvcDirective::Clear))
        .add_allowed_alt_used_host("Edge.Example.com:443");
    let multi_engine: AltSvcEngine = AltSvcEngine::compile(multi_cfg).unwrap();
    assert_eq!(
        multi_engine.default_header(),
        Some(
            "h3=\":443\"; ma=86400, h3=\":8443\"; ma=3600; persist=1, h3-29=\"alt.example.com:443\""
        )
    );
    assert_eq!(
        multi_engine.resolve_header_for_path("/"),
        multi_engine.default_header()
    );
    assert_eq!(
        multi_engine.resolve_header_for_path("/legacy/"),
        Some("clear")
    );
    assert_eq!(multi_engine.resolve_header_for_path("/no-h3"), None);
    assert_eq!(
        multi_engine.resolve_header_for_path("/api/users"),
        Some("h3=\":8443\"; ma=600")
    );
    assert_eq!(
        multi_engine.resolve_header_for_path("/api/v2/items"),
        Some("h3=\":9443\"; ma=300")
    );
    assert_eq!(
        multi_engine.resolve_header_for_path("/cdn/a.js"),
        Some("clear")
    );
    assert_eq!(
        multi_engine.resolve_header_for_path("/api2"),
        multi_engine.default_header()
    );

    let mut bad_empty: AltSvcConfig = AltSvcConfig::default();
    bad_empty.set_directive(AltSvcDirective::Services(Vec::new()));
    let err_empty: AltSvcError = AltSvcEngine::compile(bad_empty).unwrap_err();
    assert_eq!(err_empty, AltSvcError::EmptyServices);
    assert!(!err_empty.to_string().is_empty());

    let mut bad_proto: AltSvcConfig = AltSvcConfig::default();
    bad_proto.set_directive(AltSvcDirective::Services(vec![AltSvcEntry::custom(
        "bad proto",
        ":443",
        None,
        false,
    )]));
    let err_proto: AltSvcError = AltSvcEngine::compile(bad_proto).unwrap_err();
    assert!(matches!(err_proto, AltSvcError::InvalidProtocolId(_)));
    assert!(err_proto.to_string().contains("bad proto"));

    let mut bad_auth: AltSvcConfig = AltSvcConfig::default();
    bad_auth.set_directive(AltSvcDirective::Services(vec![AltSvcEntry::custom(
        "h3",
        "no-port.example.com",
        None,
        false,
    )]));
    let err_auth: AltSvcError = AltSvcEngine::compile(bad_auth).unwrap_err();
    assert!(matches!(err_auth, AltSvcError::InvalidAuthority(_)));
    assert!(err_auth.to_string().contains("no-port.example.com"));

    let mut bad_rule: AltSvcConfig = AltSvcConfig::default();
    bad_rule.add_path_rule(AltSvcPathRule::exact("relative", AltSvcDirective::Clear));
    let err_rule: AltSvcError = AltSvcEngine::compile(bad_rule).unwrap_err();
    assert!(matches!(err_rule, AltSvcError::InvalidPathRule(_)));
    assert!(err_rule.to_string().contains("relative"));

    let mut bad_rule_dir: AltSvcConfig = AltSvcConfig::default();
    bad_rule_dir.add_path_rule(AltSvcPathRule::prefix(
        "/x",
        AltSvcDirective::Services(Vec::new()),
    ));
    assert_eq!(
        AltSvcEngine::compile(bad_rule_dir).unwrap_err(),
        AltSvcError::EmptyServices
    );

    let mut bad_host: AltSvcConfig = AltSvcConfig::default();
    bad_host.add_allowed_alt_used_host("bad host");
    let err_host: AltSvcError = AltSvcEngine::compile(bad_host).unwrap_err();
    assert!(matches!(err_host, AltSvcError::InvalidAllowedHost(_)));
    assert!(err_host.to_string().contains("bad host"));

    let mut bad_status_low: AltSvcConfig = AltSvcConfig::default();
    bad_status_low.set_reject_status(200);
    let err_status: AltSvcError = AltSvcEngine::compile(bad_status_low).unwrap_err();
    assert_eq!(err_status, AltSvcError::InvalidRejectStatus(200));
    assert!(err_status.to_string().contains("200"));

    let mut bad_status_high: AltSvcConfig = AltSvcConfig::default();
    bad_status_high.set_reject_status(600);
    assert_eq!(
        AltSvcEngine::compile(bad_status_high).unwrap_err(),
        AltSvcError::InvalidRejectStatus(600)
    );

    let mut bad_ct: AltSvcConfig = AltSvcConfig::default();
    bad_ct.set_reject_content_type("text/plain\r\nX: y".to_owned());
    let err_ct: AltSvcError = AltSvcEngine::compile(bad_ct).unwrap_err();
    assert!(matches!(err_ct, AltSvcError::InvalidHeaderValue(_)));
    assert!(!err_ct.to_string().is_empty());

    assert!(!AltSvcError::AlreadyInitialized.to_string().is_empty());
}

#[test]
fn test_request_evaluation_and_response_filtering_branches() {
    let mut cfg: AltSvcConfig = AltSvcConfig::default();
    cfg.set_skip_if_present(true)
        .set_skip_on_h3(true)
        .set_only_on_tls(true)
        .set_only_on_success(true)
        .add_path_rule(AltSvcPathRule::exact(
            "/suppress",
            AltSvcDirective::Disabled,
        ))
        .add_path_rule(AltSvcPathRule::exact("/clear-path", AltSvcDirective::Clear));
    let engine: AltSvcEngine = AltSvcEngine::compile(cfg).unwrap();

    let mut ctx_fast: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    assert!(engine.evaluate_request(&mut ctx_fast));
    assert!(!AltSvcPlugin::is_h3_request(&ctx_fast));
    assert_eq!(AltSvcPlugin::get_alt_used(&ctx_fast), None);
    assert_eq!(AltSvcPlugin::get_guard_decision(&ctx_fast), None);
    assert!(!engine.apply_response(&mut ctx_fast));

    let mut ctx_xfp: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(&mut ctx_xfp, HEADER_X_FORWARDED_PROTO, "https, http");
    assert!(engine.evaluate_request(&mut ctx_xfp));
    assert!(engine.apply_response(&mut ctx_xfp));
    assert_eq!(
        get_alt_svc_header(&ctx_xfp).as_deref(),
        Some("h3=\":443\"; ma=86400")
    );

    let mut ctx_xfp_http: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(&mut ctx_xfp_http, HEADER_X_FORWARDED_PROTO, "http");
    assert!(!engine.apply_response(&mut ctx_xfp_http));

    let mut ctx_empty_tls_hdrs: Context =
        make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    let _: Option<VecDeque<String>> = ctx_empty_tls_hdrs
        .get_mut_request()
        .get_mut_headers()
        .insert(HEADER_X_FORWARDED_PROTO.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = ctx_empty_tls_hdrs
        .get_mut_request()
        .get_mut_headers()
        .insert(HEADER_FORWARDED.to_owned(), VecDeque::new());
    assert!(!is_tls_request(&ctx_empty_tls_hdrs));

    let mut ctx_fwd: Context = make_ctx(
        "/clear-path",
        HttpVersion::Http2,
        Method::Get,
        "example.com",
    );
    set_req_header(&mut ctx_fwd, HEADER_FORWARDED, "for=192.0.2.1;proto=https");
    assert!(engine.apply_response(&mut ctx_fwd));
    assert_eq!(get_alt_svc_header(&ctx_fwd).as_deref(), Some("clear"));

    let mut ctx_fwd_http: Context = make_ctx("/", HttpVersion::Http2, Method::Get, "example.com");
    set_req_header(
        &mut ctx_fwd_http,
        HEADER_FORWARDED,
        "for=192.0.2.1;proto=http",
    );
    assert!(!engine.apply_response(&mut ctx_fwd_http));

    let mut ctx_existing: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    ctx_existing
        .get_mut_response()
        .set_header("X-Custom-Len", "1")
        .set_header("X-Other", "1")
        .set_header("X-Seven", "1")
        .set_header("alt-svc", "h3=\":8443\"");
    assert!(!engine.apply_response(&mut ctx_existing));

    let mut ctx_empty_existing: Context =
        make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(&mut ctx_empty_existing, HEADER_X_FORWARDED_PROTO, "https");
    ctx_empty_existing
        .get_mut_response()
        .get_mut_headers()
        .insert(ALT_SVC_HEADER_NAME.to_owned(), VecDeque::new());
    assert!(engine.apply_response(&mut ctx_empty_existing));

    let mut ctx_h3: Context = make_ctx("/", HttpVersion::Http3, Method::Get, "example.com");
    assert!(engine.evaluate_request(&mut ctx_h3));
    assert!(AltSvcPlugin::is_h3_request(&ctx_h3));
    assert!(!engine.apply_response(&mut ctx_h3));
    assert!(is_tls_request(&ctx_h3));

    let mut ctx_500: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(&mut ctx_500, HEADER_X_FORWARDED_PROTO, "https");
    ctx_500.get_mut_response().set_status_code(500);
    assert!(!engine.apply_response(&mut ctx_500));

    let mut ctx_path_skip: Context = make_ctx(
        "/suppress",
        HttpVersion::Http1_1,
        Method::Get,
        "example.com",
    );
    set_req_header(&mut ctx_path_skip, HEADER_X_FORWARDED_PROTO, "https");
    assert!(!engine.apply_response(&mut ctx_path_skip));

    let mut ctx_override: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(&mut ctx_override, HEADER_X_FORWARDED_PROTO, "https");
    AltSvcPlugin::override_alt_svc(
        &mut ctx_override,
        &AltSvcDirective::Services(vec![AltSvcEntry::h3(9443, 120)]),
    )
    .unwrap();
    assert!(engine.apply_response(&mut ctx_override));
    assert_eq!(
        get_alt_svc_header(&ctx_override).as_deref(),
        Some("h3=\":9443\"; ma=120")
    );

    let mut ctx_clear_ovr: Context =
        make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(&mut ctx_clear_ovr, HEADER_X_FORWARDED_PROTO, "https");
    AltSvcPlugin::clear_alt_svc(&mut ctx_clear_ovr);
    assert!(engine.apply_response(&mut ctx_clear_ovr));
    assert_eq!(get_alt_svc_header(&ctx_clear_ovr).as_deref(), Some("clear"));

    let mut ctx_sup_ovr: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(&mut ctx_sup_ovr, HEADER_X_FORWARDED_PROTO, "https");
    AltSvcPlugin::override_alt_svc(&mut ctx_sup_ovr, &AltSvcDirective::Disabled).unwrap();
    assert!(!engine.apply_response(&mut ctx_sup_ovr));

    let mut ctx_sup_fn: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(&mut ctx_sup_fn, HEADER_X_FORWARDED_PROTO, "https");
    AltSvcPlugin::suppress_alt_svc(&mut ctx_sup_fn);
    assert!(!engine.apply_response(&mut ctx_sup_fn));

    let mut ctx_alt_ok: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(
        &mut ctx_alt_ok,
        ALT_USED_REQUEST_HEADER_NAME,
        "Edge.Example.COM:443",
    );
    assert!(engine.evaluate_request(&mut ctx_alt_ok));
    assert_eq!(
        AltSvcPlugin::get_alt_used(&ctx_alt_ok).as_deref(),
        Some("edge.example.com:443")
    );
    assert_eq!(
        AltSvcPlugin::get_guard_decision(&ctx_alt_ok),
        Some(AltUsedDecision::GuardDisabled)
    );

    let mut ctx_alt_bad: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(
        &mut ctx_alt_bad,
        ALT_USED_REQUEST_HEADER_NAME,
        "bad host/path",
    );
    assert!(engine.evaluate_request(&mut ctx_alt_bad));
    assert_eq!(AltSvcPlugin::get_alt_used(&ctx_alt_bad), None);

    let snap: AltSvcMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_total_requests(), 5);
    assert_eq!(snap.get_fast_path_hits(), 2);
    assert_eq!(snap.get_alt_used_parsed(), 1);
    assert_eq!(snap.get_alt_used_invalid(), 1);
    assert_eq!(snap.get_alt_used_missing(), 3);
    assert_eq!(snap.get_headers_written(), 5);
    assert_eq!(snap.get_clear_headers_written(), 2);
    assert_eq!(snap.get_override_applied(), 2);
    assert_eq!(snap.get_skipped_existing(), 1);
    assert_eq!(snap.get_skipped_h3(), 1);
    assert_eq!(snap.get_skipped_non_tls(), 3);
    assert_eq!(snap.get_skipped_status(), 1);
    assert_eq!(snap.get_skipped_path_rule(), 3);

    let mut disabled_with_rule_cfg: AltSvcConfig =
        AltSvcConfig::from_preset(AltSvcPreset::Disabled);
    disabled_with_rule_cfg.add_path_rule(AltSvcPathRule::exact("/on", AltSvcDirective::Clear));
    let disabled_engine: AltSvcEngine = AltSvcEngine::compile(disabled_with_rule_cfg).unwrap();
    let mut ctx_dis: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    assert!(!disabled_engine.apply_response(&mut ctx_dis));
    let disabled_plain: AltSvcEngine =
        AltSvcEngine::compile(AltSvcConfig::from_preset(AltSvcPreset::Disabled)).unwrap();
    let mut ctx_dis_plain: Context =
        make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    assert!(!disabled_plain.apply_response(&mut ctx_dis_plain));
    assert_eq!(disabled_engine.metrics().get_skipped_disabled(), 1);

    let clear_engine: AltSvcEngine =
        AltSvcEngine::compile(AltSvcConfig::from_preset(AltSvcPreset::ClearAltSvc)).unwrap();
    let mut ctx_clear_h3: Context = make_ctx("/", HttpVersion::Http3, Method::Get, "example.com");
    ctx_clear_h3
        .get_mut_response()
        .set_header(ALT_SVC_HEADER_NAME, "h3=\":443\"");
    assert!(clear_engine.apply_response(&mut ctx_clear_h3));
    assert_eq!(get_alt_svc_header(&ctx_clear_h3).as_deref(), Some("clear"));
}

#[test]
fn test_alt_used_guard_modes_and_long_host_fallback() {
    let long_host: String = format!("{}.example.com:443", "a".repeat(260));
    let mut empty_set: HashSetXxHash3_64<Box<str>> =
        HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
    assert!(!matches_allowed_alt_used_fast(
        "edge.example.com:443",
        &[],
        None
    ));
    empty_set.insert(long_host.clone().into_boxed_str());
    assert!(matches_allowed_alt_used_fast(
        &long_host.to_ascii_uppercase(),
        &[],
        Some(&empty_set)
    ));
    assert!(!matches_allowed_alt_used_fast(
        &format!("b{}", &long_host[1..]),
        &[],
        Some(&empty_set)
    ));

    let mut report_cfg: AltSvcConfig = AltSvcConfig::default();
    report_cfg
        .set_alt_used_guard_mode(AltUsedGuardMode::ReportOnly)
        .set_allow_missing_alt_used(false)
        .set_allow_same_host_alt_used(true)
        .add_allowed_alt_used_host("alt.example.com:443");
    let report_engine: AltSvcEngine = AltSvcEngine::compile(report_cfg).unwrap();

    let mut ctx_missing: Context = make_ctx("/", HttpVersion::Http2, Method::Get, "example.com");
    assert!(report_engine.evaluate_request(&mut ctx_missing));
    assert_eq!(
        AltSvcPlugin::get_guard_decision(&ctx_missing),
        Some(AltUsedDecision::BlockedReportOnly)
    );

    let mut ctx_bad: Context = make_ctx("/", HttpVersion::Http2, Method::Get, "example.com");
    set_req_header(&mut ctx_bad, ALT_USED_REQUEST_HEADER_NAME, "bad/authority");
    assert!(report_engine.evaluate_request(&mut ctx_bad));
    assert_eq!(
        AltSvcPlugin::get_guard_decision(&ctx_bad),
        Some(AltUsedDecision::BlockedReportOnly)
    );

    let mut ctx_same: Context = make_ctx("/", HttpVersion::Http2, Method::Get, "example.com:443");
    set_req_header(
        &mut ctx_same,
        ALT_USED_REQUEST_HEADER_NAME,
        "EXAMPLE.COM:443",
    );
    assert!(report_engine.evaluate_request(&mut ctx_same));
    assert_eq!(
        AltSvcPlugin::get_guard_decision(&ctx_same),
        Some(AltUsedDecision::AllowedSameHost)
    );

    let mut ctx_listed: Context = make_ctx("/", HttpVersion::Http2, Method::Get, "example.com");
    set_req_header(
        &mut ctx_listed,
        ALT_USED_REQUEST_HEADER_NAME,
        "ALT.EXAMPLE.COM:443",
    );
    assert!(report_engine.evaluate_request(&mut ctx_listed));
    assert_eq!(
        AltSvcPlugin::get_guard_decision(&ctx_listed),
        Some(AltUsedDecision::AllowedListed)
    );

    let mut ctx_unlisted: Context = make_ctx("/", HttpVersion::Http2, Method::Get, "example.com");
    set_req_header(
        &mut ctx_unlisted,
        ALT_USED_REQUEST_HEADER_NAME,
        "evil.example.com:443",
    );
    assert!(report_engine.evaluate_request(&mut ctx_unlisted));
    assert_eq!(
        AltSvcPlugin::get_guard_decision(&ctx_unlisted),
        Some(AltUsedDecision::BlockedReportOnly)
    );

    let mut ctx_empty_host: Context = make_ctx("/", HttpVersion::Http2, Method::Get, "");
    set_req_header(
        &mut ctx_empty_host,
        ALT_USED_REQUEST_HEADER_NAME,
        "evil.example.com:443",
    );
    assert!(report_engine.evaluate_request(&mut ctx_empty_host));
    assert_eq!(
        AltSvcPlugin::get_guard_decision(&ctx_empty_host),
        Some(AltUsedDecision::BlockedReportOnly)
    );

    let rsnap: AltSvcMetricsSnapshot = report_engine.metrics();
    assert_eq!(rsnap.get_guard_allowed(), 2);
    assert_eq!(rsnap.get_guard_blocked_report_only(), 4);

    let mut enforce_cfg: AltSvcConfig = AltSvcConfig::default();
    enforce_cfg
        .set_alt_used_guard_mode(AltUsedGuardMode::Enforce)
        .set_allow_missing_alt_used(true)
        .set_allow_same_host_alt_used(false)
        .add_allowed_alt_used_host("alt.example.com:443");
    let enforce_engine: AltSvcEngine = AltSvcEngine::compile(enforce_cfg).unwrap();

    let mut ctx_e_miss_ok: Context =
        make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    assert!(enforce_engine.evaluate_request(&mut ctx_e_miss_ok));
    assert_eq!(
        AltSvcPlugin::get_guard_decision(&ctx_e_miss_ok),
        Some(AltUsedDecision::AllowedMissing)
    );

    let mut ctx_e_bad: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(&mut ctx_e_bad, ALT_USED_REQUEST_HEADER_NAME, "invalid/alt");
    assert!(!enforce_engine.evaluate_request(&mut ctx_e_bad));
    assert_eq!(
        AltSvcPlugin::get_guard_decision(&ctx_e_bad),
        Some(AltUsedDecision::BlockedEnforced)
    );

    let mut ctx_e_unlisted: Context =
        make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(
        &mut ctx_e_unlisted,
        ALT_USED_REQUEST_HEADER_NAME,
        "example.com",
    );
    assert!(!enforce_engine.evaluate_request(&mut ctx_e_unlisted));
    assert_eq!(
        AltSvcPlugin::get_guard_decision(&ctx_e_unlisted),
        Some(AltUsedDecision::BlockedEnforced)
    );

    let mut enforce_no_miss_cfg: AltSvcConfig = AltSvcConfig::default();
    enforce_no_miss_cfg
        .set_alt_used_guard_mode(AltUsedGuardMode::Enforce)
        .set_allow_missing_alt_used(false);
    let enforce_no_miss: AltSvcEngine = AltSvcEngine::compile(enforce_no_miss_cfg).unwrap();
    let mut ctx_e_miss_blk: Context =
        make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    assert!(!enforce_no_miss.evaluate_request(&mut ctx_e_miss_blk));
    assert_eq!(
        AltSvcPlugin::get_guard_decision(&ctx_e_miss_blk),
        Some(AltUsedDecision::BlockedEnforced)
    );

    assert_eq!(enforce_engine.metrics().get_guard_blocked_enforced(), 2);
}

#[tokio::test]
async fn test_hooks_frozen_421_wire_and_global_lifecycle() {
    let mut mock_stream: Stream = Stream::from_transport(
        MockCaptureTransport::create(),
        RequestConfig::default(),
        false,
    );
    let mut uninit_ctx: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    assert!(!AltSvcPlugin::is_initialized());
    assert!(AltSvcPlugin::engine().is_none());
    assert!(AltSvcPlugin::metrics().is_none());
    assert_eq!(
        AltSvcRequestHook::try_handle_sync(&mut mock_stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_hook_u: AltSvcRequestHook =
        AltSvcRequestHook::new(&mut mock_stream, &mut uninit_ctx).await;
    assert_eq!(
        req_hook_u.handle(&mut mock_stream, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        AltSvcResponseHook::try_handle_sync(&mut mock_stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let resp_hook_u: AltSvcResponseHook =
        AltSvcResponseHook::new(&mut mock_stream, &mut uninit_ctx).await;
    assert_eq!(
        resp_hook_u.handle(&mut mock_stream, &mut uninit_ctx).await,
        Status::Continue
    );

    let mut cfg: AltSvcConfig = AltSvcConfig::default();
    cfg.set_alt_used_guard_mode(AltUsedGuardMode::Enforce)
        .set_allow_missing_alt_used(true)
        .set_allow_same_host_alt_used(true)
        .add_allowed_alt_used_host("edge.example.com:443");
    let installed: AltSvcEngine = AltSvcPlugin::init(cfg.clone()).unwrap();
    assert!(AltSvcPlugin::is_initialized());
    assert!(AltSvcPlugin::engine().is_some());
    assert!(AltSvcPlugin::metrics().is_some());
    assert_eq!(
        AltSvcPlugin::init(cfg).unwrap_err(),
        AltSvcError::AlreadyInitialized
    );

    let mut ok_ctx: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    assert_eq!(
        AltSvcRequestHook::try_handle_sync(&mut mock_stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    let req_hook_ok: AltSvcRequestHook =
        AltSvcRequestHook::new(&mut mock_stream, &mut ok_ctx).await;
    assert_eq!(
        req_hook_ok.handle(&mut mock_stream, &mut ok_ctx).await,
        Status::Continue
    );
    assert_eq!(
        AltSvcResponseHook::try_handle_sync(&mut mock_stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        get_alt_svc_header(&ok_ctx).as_deref(),
        Some("h3=\":443\"; ma=86400")
    );
    let resp_hook_ok: AltSvcResponseHook =
        AltSvcResponseHook::new(&mut mock_stream, &mut ok_ctx).await;
    assert_eq!(
        resp_hook_ok.handle(&mut mock_stream, &mut ok_ctx).await,
        Status::Continue
    );

    let (mut srv_h1_get, mut cl_h1_get): (Stream, TcpStream) = make_tcp_pair().await;
    let mut ctx_h1_get: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(
        &mut ctx_h1_get,
        ALT_USED_REQUEST_HEADER_NAME,
        "rogue.example.com:443",
    );
    assert_eq!(
        AltSvcRequestHook::try_handle_sync(&mut srv_h1_get, &mut ctx_h1_get),
        None
    );
    let req_hook_rej: AltSvcRequestHook =
        AltSvcRequestHook::new(&mut srv_h1_get, &mut ctx_h1_get).await;
    assert_eq!(
        req_hook_rej.handle(&mut srv_h1_get, &mut ctx_h1_get).await,
        Status::Reject
    );
    drop(srv_h1_get);
    let mut raw_h1_get: Vec<u8> = Vec::new();
    let _: usize = cl_h1_get.read_to_end(&mut raw_h1_get).await.unwrap();
    let text_h1_get: String = String::from_utf8(raw_h1_get).unwrap();
    assert!(text_h1_get.starts_with("HTTP/1.1 421 Misdirected Request\r\n"));
    assert!(text_h1_get.ends_with(DEFAULT_REJECT_BODY));

    let (mut srv_h1_head, mut cl_h1_head): (Stream, TcpStream) = make_tcp_pair().await;
    let mut ctx_h1_head: Context = make_ctx("/", HttpVersion::Http1_0, Method::Head, "example.com");
    set_req_header(
        &mut ctx_h1_head,
        ALT_USED_REQUEST_HEADER_NAME,
        "rogue.example.com:443",
    );
    let req_hook_direct_rej: AltSvcRequestHook =
        AltSvcRequestHook::new(&mut srv_h1_head, &mut ctx_h1_head).await;
    assert_eq!(
        req_hook_direct_rej
            .handle(&mut srv_h1_head, &mut ctx_h1_head)
            .await,
        Status::Reject
    );
    drop(srv_h1_head);
    let mut raw_h1_head: Vec<u8> = Vec::new();
    let _: usize = cl_h1_head.read_to_end(&mut raw_h1_head).await.unwrap();
    let text_h1_head: String = String::from_utf8(raw_h1_head).unwrap();
    assert!(text_h1_head.starts_with("HTTP/1.1 421 Misdirected Request\r\n"));
    assert!(text_h1_head.ends_with("\r\n\r\n"));

    let mut h2_get_ctx: Context = make_ctx("/", HttpVersion::Http2, Method::Get, "example.com");
    send_guard_rejection(&installed.inner, &mut mock_stream, &mut h2_get_ctx).await;
    assert_eq!(h2_get_ctx.get_response().get_status_code(), 421);
    assert_eq!(
        h2_get_ctx.get_response().get_body().as_slice(),
        DEFAULT_REJECT_BODY.as_bytes()
    );

    let mut direct_stream: Stream = Stream::from_transport(
        MockCaptureTransport::create_direct(),
        RequestConfig::default(),
        false,
    );
    let mut h1_direct_ctx: Context =
        make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    send_guard_rejection(&installed.inner, &mut direct_stream, &mut h1_direct_ctx).await;
    assert_eq!(h1_direct_ctx.get_response().get_status_code(), 421);

    let mut h3_head_ctx: Context = make_ctx("/", HttpVersion::Http3, Method::Head, "example.com");
    send_guard_rejection(&installed.inner, &mut mock_stream, &mut h3_head_ctx).await;
    assert_eq!(h3_head_ctx.get_response().get_status_code(), 421);
    assert!(h3_head_ctx.get_response().get_body().is_empty());
}

#[test]
fn test_alt_svc_r80_coverage_edges() {
    let mut root_cfg: AltSvcConfig = AltSvcConfig::default();
    root_cfg
        .add_path_rule(AltSvcPathRule::exact("/", AltSvcDirective::Clear))
        .add_path_rule(AltSvcPathRule::exact("/longer-ex", AltSvcDirective::Clear))
        .add_path_rule(AltSvcPathRule::exact("/a", AltSvcDirective::Clear))
        .add_path_rule(AltSvcPathRule::prefix("/", AltSvcDirective::Clear))
        .add_path_rule(AltSvcPathRule::prefix("/longer-pr", AltSvcDirective::Clear))
        .add_path_rule(AltSvcPathRule::prefix("/p", AltSvcDirective::Clear));
    let root_eng: AltSvcEngine = AltSvcEngine::compile(root_cfg).unwrap();
    let mut ctx_r1: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    assert!(root_eng.apply_response(&mut ctx_r1));
    let mut ctx_r2: Context = make_ctx("/zzz", HttpVersion::Http1_1, Method::Get, "example.com");
    assert!(root_eng.apply_response(&mut ctx_r2));
    let mut sm_hdrs: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> =
        sm_hdrs.insert("x-same-8".to_owned(), VecDeque::from(["v".to_owned()]));
    assert_eq!(
        find_request_header_front(&sm_hdrs, ALT_USED_REQUEST_HEADER_NAME),
        None
    );
    let mut big_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        let mut dq: VecDeque<String> = VecDeque::new();
        dq.push_back("v".to_owned());
        let _: Option<VecDeque<String>> = big_hdrs.insert(format!("x-h-{i}"), dq);
    }
    let mut au: VecDeque<String> = VecDeque::new();
    au.push_back("edge.example.com:443".to_owned());
    let _: Option<VecDeque<String>> = big_hdrs.insert(ALT_USED_REQUEST_HEADER_NAME.to_owned(), au);
    assert_eq!(
        find_request_header_front(&big_hdrs, ALT_USED_REQUEST_HEADER_NAME),
        Some("edge.example.com:443")
    );
    let mut empty_rej_ctx: Context =
        make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_alt_used_reject_slot(&mut empty_rej_ctx);
    assert!(take_alt_used_reject_slot(&mut empty_rej_ctx));
    let mut pref_only_cfg: AltSvcConfig = AltSvcConfig::default();
    pref_only_cfg.add_path_rule(AltSvcPathRule::prefix("/cdn", AltSvcDirective::Clear));
    let pref_only_eng: AltSvcEngine = AltSvcEngine::compile(pref_only_cfg).unwrap();
    let mut ctx_po: Context = make_ctx("/cdn/a", HttpVersion::Http1_1, Method::Get, "example.com");
    assert!(pref_only_eng.apply_response(&mut ctx_po));
    let mut ctx_slot: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    ctx_slot.set_attribute("unrelated", 1usize);
    assert!(find_alt_svc_ctx_ref(&ctx_slot).is_none());
    assert!(!take_alt_used_reject_slot(&mut ctx_slot));
    set_alt_used_reject_slot(&mut ctx_slot);
    set_alt_used_reject_slot(&mut ctx_slot);
    let shared_rej: ArcAnySendSync = Arc::clone(
        ctx_slot
            .get_attributes()
            .get(ALT_USED_REJECT_MAP_KEY)
            .unwrap(),
    );
    assert!(!take_alt_used_reject_slot(&mut ctx_slot));
    set_alt_used_reject_slot(&mut ctx_slot);
    drop(shared_rej);
    assert!(take_alt_used_reject_slot(&mut ctx_slot));
    assert!(!take_alt_used_reject_slot(&mut ctx_slot));
    let _: Option<ArcAnySendSync> = ctx_slot
        .get_mut_attributes()
        .insert(ALT_USED_REJECT_MAP_KEY.to_owned(), Arc::new(7u8));
    assert!(!take_alt_used_reject_slot(&mut ctx_slot));
    set_alt_used_reject_slot(&mut ctx_slot);
    let _: Option<ArcAnySendSync> = ctx_slot
        .get_mut_attributes()
        .insert(ALT_SVC_ATTR_MAP_KEY.to_owned(), Arc::new(7u8));
    mutate_alt_svc_ctx_slot(&mut ctx_slot, &mut |s: &mut AltSvcContext| {
        set_opt_ascii_lower_reuse(&mut s.alt_used, "EDGE.EXAMPLE.COM:443");
        set_opt_ascii_lower_reuse(&mut s.alt_used, "NEXT.EXAMPLE.COM:443");
    });
    assert_eq!(
        find_alt_svc_ctx_ref(&ctx_slot)
            .unwrap()
            .try_get_alt_used()
            .as_deref(),
        Some("next.example.com:443")
    );
    let shared_ctx_arc: ArcAnySendSync =
        Arc::clone(ctx_slot.get_attributes().get(ALT_SVC_ATTR_MAP_KEY).unwrap());
    mutate_alt_svc_ctx_slot(&mut ctx_slot, &mut |s: &mut AltSvcContext| {
        s.set_is_h3_request(true);
    });
    drop(shared_ctx_arc);
    let mut ctx_big: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    for i in 0..20usize {
        ctx_big.set_attribute(format!("as-pad-{i}"), i);
    }
    assert!(find_alt_svc_ctx_ref(&ctx_big).is_none());
    assert!(!take_alt_used_reject_slot(&mut ctx_big));
    mutate_alt_svc_ctx_slot(&mut ctx_big, &mut |s: &mut AltSvcContext| {
        s.set_is_h3_request(true);
    });
    assert!(find_alt_svc_ctx_ref(&ctx_big).is_some());
    set_alt_used_reject_slot(&mut ctx_big);
    assert!(take_alt_used_reject_slot(&mut ctx_big));
    let mut ctx_tls_other: Context =
        make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(&mut ctx_tls_other, "x-seventeen-bytes", "https");
    set_req_header(&mut ctx_tls_other, "x-9-bytes", "proto=https");
    set_req_header(&mut ctx_tls_other, "x-unrelated", "1");
    set_req_header(&mut ctx_tls_other, "forwarded", "proto=http");
    assert!(!is_tls_request(&ctx_tls_other));
    let mut resp_sm: Response = Response::default();
    resp_sm.set_header("x-one", "1");
    write_alt_svc_header(&mut resp_sm, "h3=\":443\"");
    write_alt_svc_header(&mut resp_sm, "h3=\":443\"");
    write_alt_svc_header(&mut resp_sm, "h3=\":8443\"");
    let _: Option<VecDeque<String>> = resp_sm
        .get_mut_headers()
        .insert(ALT_SVC_HEADER_NAME.to_owned(), VecDeque::new());
    write_alt_svc_header(&mut resp_sm, "h3=\":443\"");
    let mut resp_big: Response = Response::default();
    for i in 0..20usize {
        resp_big.set_header(format!("x-r-{i}"), "v");
    }
    write_alt_svc_header(&mut resp_big, "h3=\":443\"");
    let mut small_allowed_cfg: AltSvcConfig = AltSvcConfig::default();
    small_allowed_cfg
        .set_alt_used_guard_mode(AltUsedGuardMode::Enforce)
        .add_allowed_alt_used_host("edge1.example.com:443");
    let small_allowed_eng: AltSvcEngine = AltSvcEngine::compile(small_allowed_cfg).unwrap();
    let mut ctx_same_len_miss: Context =
        make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(
        &mut ctx_same_len_miss,
        ALT_USED_REQUEST_HEADER_NAME,
        "other.example.com:443",
    );
    assert!(!small_allowed_eng.evaluate_request(&mut ctx_same_len_miss));
    let mut large_cfg: AltSvcConfig = AltSvcConfig::default();
    large_cfg.set_alt_used_guard_mode(AltUsedGuardMode::Enforce);
    for i in 0..12usize {
        large_cfg
            .add_path_rule(AltSvcPathRule::exact(
                format!("/ex-{i}"),
                AltSvcDirective::Clear,
            ))
            .add_allowed_alt_used_host(format!("edge-{i}.example.com:443"));
    }
    let long_host: String = format!("{}.example.com:443", "a".repeat(260));
    let large_eng: AltSvcEngine = AltSvcEngine::compile(large_cfg).unwrap();
    let mut ctx_ex: Context = make_ctx("/ex-5", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(
        &mut ctx_ex,
        ALT_USED_REQUEST_HEADER_NAME,
        "EDGE-3.EXAMPLE.COM:443",
    );
    assert!(large_eng.evaluate_request(&mut ctx_ex));
    assert!(large_eng.apply_response(&mut ctx_ex));
    let mut ctx_ex_miss: Context =
        make_ctx("/ex-99", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(&mut ctx_ex_miss, ALT_USED_REQUEST_HEADER_NAME, &long_host);
    assert!(!large_eng.evaluate_request(&mut ctx_ex_miss));
    assert!(large_eng.apply_response(&mut ctx_ex_miss));
    let mut ctx_ex_filter_miss: Context =
        make_ctx("/zzz", HttpVersion::Http1_1, Method::Get, "example.com");
    assert!(large_eng.apply_response(&mut ctx_ex_filter_miss));
    let mut dis_cfg: AltSvcConfig = AltSvcConfig::default();
    dis_cfg.set_alt_used_guard_mode(AltUsedGuardMode::Disabled);
    let dis_eng: AltSvcEngine = AltSvcEngine::compile(dis_cfg).unwrap();
    let mut ctx_long_dis: Context = make_ctx("/", HttpVersion::Http1_1, Method::Get, "example.com");
    set_req_header(&mut ctx_long_dis, ALT_USED_REQUEST_HEADER_NAME, &long_host);
    assert!(dis_eng.evaluate_request(&mut ctx_long_dis));
}
