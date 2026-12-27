use super::*;

struct CollectorSink {
    captured: Mutex<Vec<BrowserReport>>,
}

impl CollectorSink {
    fn new() -> Self {
        Self {
            captured: Mutex::new(Vec::new()),
        }
    }

    fn count(&self) -> usize {
        let Self { captured } = self;
        captured.lock().unwrap().len()
    }
}

impl ReportSink for CollectorSink {
    fn on_reports(&self, reports: &[BrowserReport]) {
        let Self { captured } = self;
        captured.lock().unwrap().extend_from_slice(reports);
    }
}

async fn make_tcp_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_sock, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server_sock, RequestConfig::default(), false);
    (stream, client)
}

fn make_request_ctx(
    version: HttpVersion,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_version(version)
        .set_method(method)
        .set_path(path.to_owned())
        .set_body(body.to_vec());
    for &(name, value) in headers {
        req.get_mut_headers()
            .insert(name.to_owned(), VecDeque::from([value.to_owned()]));
    }
    ctx
}

#[test]
fn test_validation_simd_swar_and_errors() {
    assert!(!is_valid_sf_key(""));
    assert!(!is_valid_sf_key("1abc"));
    assert!(!is_valid_sf_key("Upper"));
    assert!(is_valid_sf_key("*"));
    assert!(is_valid_sf_key("default"));
    assert!(is_valid_sf_key("csp-endpoint_1.2*"));
    assert!(!is_valid_sf_key("bad!key"));
    assert!(is_valid_sf_key("exact16_chars_ok"));
    assert!(!is_valid_sf_key("exact16_chars!no"));
    assert!(is_valid_sf_key("twenty_four_char_key_123"));
    assert!(!is_valid_sf_key("twenty_four_char_key_!23"));
    assert!(is_valid_sf_key("very_long_thirty_five_char_key_0123"));
    assert!(!is_valid_sf_key("very_long_thirty_five_char_key_012!"));
    assert!(is_safe_url_bytes_swar(b"https://a.co/r"));
    assert!(is_safe_url_bytes_swar(b"short"));
    assert!(!is_safe_url_bytes_swar(b"https://a.co/r\r\n"));
    assert!(!is_safe_url_bytes_swar(b"https://a.co/\"x"));
    assert!(!is_safe_url_bytes_swar(b"https://a.co/\\x"));
    assert!(!is_safe_url_bytes_swar(b"https://a.co/\x7fx"));
    assert!(!is_safe_url_bytes_swar(b"https://a.co/\x80x"));
    assert!(!is_safe_url_bytes_swar(b"bad\x01"));
    assert!(!is_safe_url_bytes_swar(b"bad\""));
    assert!(!is_safe_url_bytes_swar(b"bad\\"));
    assert!(!is_safe_url_bytes_swar(b"bad\x7f"));
    assert!(is_valid_https_endpoint_url("https://a.co"));
    assert!(is_valid_https_endpoint_url("https://a.co/123"));
    assert!(is_valid_https_endpoint_url(
        "https://reports.example.com/v1/collect"
    ));
    assert!(is_valid_https_endpoint_url(
        "https://reports.example.com/v1/collect/longer/path/segment"
    ));
    assert!(!is_valid_https_endpoint_url("http://reports.example.com"));
    assert!(!is_valid_https_endpoint_url("https://"));
    assert!(!is_valid_https_endpoint_url("https:///path"));
    assert!(!is_valid_https_endpoint_url("https://:443"));
    assert!(!is_valid_https_endpoint_url(
        "https://reports.example.com/bad\r\n"
    ));
    assert!(!is_valid_https_endpoint_url(
        "https://reports.example.com/\"quoted\""
    ));
    assert!(!is_valid_https_endpoint_url(
        "https://reports.example.com/\\slash"
    ));
    assert!(!is_valid_https_endpoint_url(
        "https://reports.example.com/has space"
    ));
    assert!(!is_valid_https_endpoint_url(
        "https://reports.example.com/\x7fdel"
    ));
    assert!(!is_valid_https_endpoint_url(
        "https://reports.example.com/utf8-\u{00e9}-end"
    ));
    assert!(!is_valid_http_token(""));
    assert!(is_valid_http_token("X-Request-Id"));
    assert!(!is_valid_http_token("Bad Header"));
    assert!(normalize_path_prefix("/").unwrap().as_ref() == "/");
    assert!(normalize_path_prefix("/api/v1/").unwrap().as_ref() == "/api/v1");
    assert!(normalize_path_prefix("").is_err());
    assert!(normalize_path_prefix("no-slash").is_err());
    assert!(normalize_path_prefix("/bad\x01path").is_err());
    assert!(normalize_path_prefix("/bad\x7fpath").is_err());
    assert!(normalize_ingest_path("/_reports/").unwrap().as_ref() == "/_reports");
    assert!(normalize_ingest_path("/").is_err());
    assert!(normalize_ingest_path("reports").is_err());
    assert!(normalize_ingest_path("/bad path").is_err());
    assert!(normalize_ingest_path("/bad\x7fpath").is_err());
    assert!(normalize_ingest_path("///").is_err());
    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/api", "/api"));
    assert!(path_matches_prefix("/api/v1", "/api"));
    assert!(!path_matches_prefix("/apiv2", "/api"));
    assert!(!path_matches_prefix("/a", "/api"));
    assert!(!path_matches_prefix("/other", "/api"));
    let errs: Vec<ReportingApiError> = vec![
        ReportingApiError::InvalidEndpointName("BAD".to_owned()),
        ReportingApiError::InvalidEndpointUrl("http://x".to_owned()),
        ReportingApiError::DuplicateEndpointName("default".to_owned()),
        ReportingApiError::InvalidNelReportTo("BAD".to_owned()),
        ReportingApiError::InvalidNelFraction("success_fraction".to_owned()),
        ReportingApiError::InvalidNelHeaderName("bad hdr".to_owned()),
        ReportingApiError::InvalidPathPrefix("bad".to_owned()),
        ReportingApiError::InvalidIngestPath("/".to_owned()),
        ReportingApiError::InvalidMaxBodyBytes,
        ReportingApiError::AlreadyInitialized,
    ];
    for err in errs {
        let msg: String = err.to_string();
        assert!(!msg.is_empty());
    }
}

#[test]
fn test_presets_nel_compilation_and_config_errors() {
    let std_cfg: ReportingApiConfig = ReportingApiConfig::from_preset(
        ReportingApiPreset::Standard,
        "https://reports.example.com/ingest",
    );
    let std_eng: ReportingApiEngine = ReportingApiEngine::compile(std_cfg).unwrap();
    assert_eq!(
        std_eng.reporting_endpoints_header(),
        Some("default=\"https://reports.example.com/ingest\"")
    );
    assert_eq!(
        std_eng.nel_header(),
        Some("{\"report_to\":\"default\",\"max_age\":86400}")
    );
    assert_eq!(std_eng.ingest_path(), None);

    let strict_cfg: ReportingApiConfig = ReportingApiConfig::from_preset(
        ReportingApiPreset::StrictSecurity,
        "https://sec.example.com/reports",
    );
    let strict_eng: ReportingApiEngine = ReportingApiEngine::compile(strict_cfg).unwrap();
    assert_eq!(
        strict_eng.reporting_endpoints_header(),
        Some(
            "default=\"https://sec.example.com/reports\", csp-endpoint=\"https://sec.example.com/reports\", nel-endpoint=\"https://sec.example.com/reports\""
        )
    );
    assert_eq!(
        strict_eng.nel_header(),
        Some(
            "{\"report_to\":\"nel-endpoint\",\"max_age\":2592000,\"include_subdomains\":true,\"success_fraction\":0.01}"
        )
    );

    let disabled_cfg: ReportingApiConfig = ReportingApiConfig::from_preset(
        ReportingApiPreset::Disabled,
        "https://ignored.example.com",
    );
    let disabled_eng: ReportingApiEngine = ReportingApiEngine::compile(disabled_cfg).unwrap();
    assert_eq!(disabled_eng.reporting_endpoints_header(), None);
    assert_eq!(disabled_eng.nel_header(), Some("{\"max_age\":0}"));
    let mut dis_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/clear",
        &[("x-forwarded-proto", "https")],
        b"",
    );
    disabled_eng.apply_response(&mut dis_ctx);
    assert!(
        !dis_ctx
            .get_response()
            .get_headers()
            .contains_key(HEADER_REPORTING_ENDPOINTS)
    );
    assert!(
        dis_ctx
            .get_response()
            .get_headers()
            .contains_key(HEADER_NEL)
    );

    let full_nel: NelConfig = NelConfig::default()
        .with_include_subdomains(true)
        .with_success_fraction(0.25)
        .with_failure_fraction(0.5)
        .with_request_header("X-Req-1")
        .with_request_header("X-Req-2")
        .with_response_header("X-Resp-1")
        .with_response_header("X-Resp-2");
    let full_cfg: ReportingApiConfig = ReportingApiConfig::default().with_nel(full_nel);
    let full_eng: ReportingApiEngine = ReportingApiEngine::compile(full_cfg).unwrap();
    assert_eq!(
        full_eng.nel_header(),
        Some(
            "{\"report_to\":\"default\",\"max_age\":86400,\"include_subdomains\":true,\"success_fraction\":0.25,\"failure_fraction\":0.5,\"request_headers\":[\"X-Req-1\",\"X-Req-2\"],\"response_headers\":[\"X-Resp-1\",\"X-Resp-2\"]}"
        )
    );

    let zero_with_group: NelConfig = NelConfig::new("default", 0);
    let zero_eng: ReportingApiEngine =
        ReportingApiEngine::compile(ReportingApiConfig::default().with_nel(zero_with_group))
            .unwrap();
    assert_eq!(
        zero_eng.nel_header(),
        Some("{\"report_to\":\"default\",\"max_age\":0}")
    );

    assert_eq!(
        ReportingApiEngine::compile(ReportingApiConfig::default().with_max_body_bytes(0)).err(),
        Some(ReportingApiError::InvalidMaxBodyBytes)
    );
    assert!(
        ReportingApiEngine::compile(ReportingApiConfig::default().with_ingest_path("bad")).is_err()
    );
    assert!(
        ReportingApiEngine::compile(
            ReportingApiConfig::default()
                .with_endpoint(ReportingEndpoint::new("BAD", "https://a.co/r"))
        )
        .is_err()
    );
    assert!(
        ReportingApiEngine::compile(
            ReportingApiConfig::default()
                .with_endpoint(ReportingEndpoint::new("ok", "http://a.co/r"))
        )
        .is_err()
    );
    assert!(
        ReportingApiEngine::compile(
            ReportingApiConfig::default()
                .with_endpoint(ReportingEndpoint::new("dup", "https://a.co/1"))
                .with_endpoint(ReportingEndpoint::new("dup", "https://a.co/2"))
        )
        .is_err()
    );
    assert!(
        ReportingApiEngine::compile(
            ReportingApiConfig::default().with_nel(NelConfig::new("BAD", 60))
        )
        .is_err()
    );
    assert!(
        ReportingApiEngine::compile(
            ReportingApiConfig::default().with_nel(NelConfig::new("BAD", 0))
        )
        .is_err()
    );
    assert!(
        ReportingApiEngine::compile(
            ReportingApiConfig::default()
                .with_nel(NelConfig::default().with_success_fraction(-0.1))
        )
        .is_err()
    );
    assert!(
        ReportingApiEngine::compile(
            ReportingApiConfig::default()
                .with_nel(NelConfig::default().with_success_fraction(f64::NAN))
        )
        .is_err()
    );
    assert!(
        ReportingApiEngine::compile(
            ReportingApiConfig::default().with_nel(NelConfig::default().with_failure_fraction(1.5))
        )
        .is_err()
    );
    assert!(
        ReportingApiEngine::compile(
            ReportingApiConfig::default()
                .with_nel(NelConfig::default().with_failure_fraction(f64::INFINITY))
        )
        .is_err()
    );
    assert!(
        ReportingApiEngine::compile(
            ReportingApiConfig::default()
                .with_nel(NelConfig::default().with_request_header("bad "))
        )
        .is_err()
    );
    assert!(
        ReportingApiEngine::compile(
            ReportingApiConfig::default()
                .with_nel(NelConfig::default().with_response_header("bad "))
        )
        .is_err()
    );
    assert!(
        ReportingApiEngine::compile(
            ReportingApiConfig::default().with_path_rule(ReportingPathRule::new("invalid"))
        )
        .is_err()
    );
    assert!(
        ReportingApiEngine::compile(
            ReportingApiConfig::default().with_path_rule(
                ReportingPathRule::new("/bad-ep")
                    .with_endpoint(ReportingEndpoint::new("BAD", "https://a.co/r"))
            )
        )
        .is_err()
    );
}

#[test]
fn test_https_detection_path_rules_and_skip_if_present() {
    let cfg: ReportingApiConfig =
        ReportingApiConfig::from_preset(
            ReportingApiPreset::Standard,
            "https://reports.example.com/default",
        )
        .with_path_rule(ReportingPathRule::bypass("/healthz"))
        .with_path_rule(
            ReportingPathRule::new("/checkout")
                .with_endpoint(ReportingEndpoint::new(
                    "pay",
                    "https://pay.example.com/reports",
                ))
                .with_nel(NelConfig::new("pay", 300)),
        )
        .with_path_rule(ReportingPathRule::new("/checkout/vip").with_endpoint(
            ReportingEndpoint::new("vip", "https://vip.example.com/reports"),
        ));
    let eng: ReportingApiEngine = ReportingApiEngine::compile(cfg).unwrap();

    let mut plain_ctx: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/page", &[], b"");
    eng.apply_response(&mut plain_ctx);
    assert!(
        !plain_ctx
            .get_response()
            .get_headers()
            .contains_key(HEADER_REPORTING_ENDPOINTS)
    );
    assert_eq!(eng.metrics().get_skipped_insecure(), 1);

    let mut h3_ctx: Context = make_request_ctx(HttpVersion::Http3, Method::Get, "/page", &[], b"");
    eng.apply_response(&mut h3_ctx);
    assert_eq!(
        h3_ctx
            .get_response()
            .get_headers()
            .get(HEADER_REPORTING_ENDPOINTS)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("default=\"https://reports.example.com/default\"")
    );

    let mut xfp_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/checkout",
        &[("x-forwarded-proto", "https, http")],
        b"",
    );
    eng.apply_response(&mut xfp_ctx);
    assert_eq!(
        xfp_ctx
            .get_response()
            .get_headers()
            .get(HEADER_REPORTING_ENDPOINTS)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("pay=\"https://pay.example.com/reports\"")
    );

    let mut vip_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/checkout/vip/cart",
        &[("forwarded", "for=1.2.3.4;proto=\"https\"")],
        b"",
    );
    eng.apply_response(&mut vip_ctx);
    assert_eq!(
        vip_ctx
            .get_response()
            .get_headers()
            .get(HEADER_REPORTING_ENDPOINTS)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("vip=\"https://vip.example.com/reports\"")
    );
    assert!(
        !vip_ctx
            .get_response()
            .get_headers()
            .contains_key(HEADER_NEL)
    );

    let mut fe_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/healthz",
        &[("front-end-https", "on")],
        b"",
    );
    eng.apply_response(&mut fe_ctx);
    assert!(
        !fe_ctx
            .get_response()
            .get_headers()
            .contains_key(HEADER_REPORTING_ENDPOINTS)
    );

    let mut scheme_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/page",
        &[("x-url-scheme", "https")],
        b"",
    );
    scheme_ctx
        .get_mut_response()
        .set_header(HEADER_REPORTING_ENDPOINTS, "custom=\"https://c.co\"");
    scheme_ctx
        .get_mut_response()
        .set_header(HEADER_NEL, "{\"max_age\":0}");
    eng.apply_response(&mut scheme_ctx);
    assert_eq!(
        scheme_ctx
            .get_response()
            .get_headers()
            .get(HEADER_REPORTING_ENDPOINTS)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("custom=\"https://c.co\"")
    );

    let mut bad_headers_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/page",
        &[
            ("x-forwarded-proto", "http"),
            ("forwarded", "for=1.2.3.4;proto=http"),
            ("front-end-https", "off"),
            ("x-url-scheme", "http"),
        ],
        b"",
    );
    assert!(!is_https_request(bad_headers_ctx.get_request(), true));
    assert!(!is_https_request(bad_headers_ctx.get_request(), false));
    bad_headers_ctx.get_mut_request().get_mut_headers().insert(
        "forwarded".to_owned(),
        VecDeque::from(["a=1;for=1.2.3.4".to_owned()]),
    );
    assert!(!is_https_request(bad_headers_ctx.get_request(), true));

    let no_https_cfg: ReportingApiConfig = ReportingApiConfig::from_preset(
        ReportingApiPreset::Standard,
        "https://reports.example.com/default",
    )
    .with_only_on_https(false)
    .with_trust_forwarded_proto(false)
    .with_skip_if_present(false);
    let no_https_eng: ReportingApiEngine = ReportingApiEngine::compile(no_https_cfg).unwrap();
    let mut overwrite_ctx: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/page", &[], b"");
    overwrite_ctx
        .get_mut_response()
        .set_header(HEADER_REPORTING_ENDPOINTS, "old=\"https://old.co\"")
        .set_header(HEADER_NEL, "{\"max_age\":0}");
    no_https_eng.apply_response(&mut overwrite_ctx);
    assert_eq!(
        overwrite_ctx
            .get_response()
            .get_headers()
            .get(HEADER_REPORTING_ENDPOINTS)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("default=\"https://reports.example.com/default\"")
    );
    no_https_eng.reset_metrics();
    assert_eq!(no_https_eng.metrics().get_endpoints_injected(), 0);
}

#[test]
fn test_report_parsing_kinds_truncation_and_ring_buffer() {
    let all_types: Vec<(&str, BrowserReportKind)> = vec![
        ("csp-violation", BrowserReportKind::CspViolation),
        ("network-error", BrowserReportKind::Nel),
        ("deprecation", BrowserReportKind::Deprecation),
        ("intervention", BrowserReportKind::Intervention),
        ("crash", BrowserReportKind::Crash),
        ("coop", BrowserReportKind::Coop),
        ("coep", BrowserReportKind::Coep),
        (
            "permissions-policy-violation",
            BrowserReportKind::PermissionsPolicyViolation,
        ),
        (
            "document-policy-violation",
            BrowserReportKind::DocumentPolicyViolation,
        ),
        ("integrity-violation", BrowserReportKind::IntegrityViolation),
        (
            "custom-kind",
            BrowserReportKind::Custom("custom-kind".to_owned()),
        ),
    ];
    for (raw, expected) in all_types {
        let parsed: BrowserReportKind = BrowserReportKind::from_report_type(raw);
        assert_eq!(parsed, expected);
        assert_eq!(parsed.as_str(), raw);
    }

    let mut long_utf8: String = "a".repeat(511);
    long_utf8.push('\u{00e9}');
    long_utf8.push_str("tail");
    let truncated: String = truncate_summary(long_utf8);
    assert!(truncated.len() <= 512);
    assert_eq!(truncated.len(), 511);

    assert_eq!(
        media_type_essence("application/reports+json; charset=utf-8"),
        CONTENT_TYPE_REPORTS_JSON
    );
    assert_eq!(
        media_type_essence("application/csp-report"),
        CONTENT_TYPE_CSP_REPORT
    );

    assert!(parse_reports_json_batch(b"not-json", 1).is_none());
    assert!(parse_reports_json_batch(b"{}", 1).is_none());
    assert!(parse_reports_json_batch(b"[]", 1).is_none());
    assert!(parse_reports_json_batch(b"[123]", 1).is_none());
    assert!(parse_reports_json_batch(b"[{}]", 1).is_none());
    assert!(parse_reports_json_batch(b"[{\"type\":123}]", 1).is_none());
    assert!(parse_reports_json_batch(b"[{\"type\":\"\"}]", 1).is_none());
    let minimal: Vec<BrowserReport> =
        parse_reports_json_batch(b"[{\"type\":\"crash\"}]", 42).unwrap();
    assert_eq!(minimal.len(), 1);
    assert_eq!(minimal[0].get_age_ms(), 0);
    assert_eq!(minimal[0].get_body_summary(), "");
    assert_eq!(minimal[0].get_received_at_unix_ms(), 42);

    assert!(parse_legacy_csp_report(b"not-json", 1).is_none());
    assert!(parse_legacy_csp_report(b"[]", 1).is_none());
    assert!(parse_legacy_csp_report(b"{}", 1).is_none());
    assert!(parse_legacy_csp_report(b"{\"csp-report\":123}", 1).is_none());

    let sink: Arc<CollectorSink> = Arc::new(CollectorSink::new());
    let cfg: ReportingApiConfig = ReportingApiConfig::default()
        .with_ingest_path(DEFAULT_INGEST_PATH)
        .with_max_body_bytes(256)
        .with_max_stored_reports(2);
    let eng: ReportingApiEngine =
        ReportingApiEngine::compile_with_sink(cfg, Some(sink.clone())).unwrap();
    assert_eq!(eng.ingest_path(), Some(DEFAULT_INGEST_PATH));

    let mut non_match: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/other", &[], b"");
    assert_eq!(
        eng.evaluate_request_sync(&mut non_match),
        Some(Status::Continue)
    );

    let no_ingest_eng: ReportingApiEngine =
        ReportingApiEngine::compile(ReportingApiConfig::default()).unwrap();
    assert_eq!(
        no_ingest_eng.evaluate_request_sync(&mut non_match),
        Some(Status::Continue)
    );

    let batch_payload: String = concat!(
        "[{\"age\":12,\"type\":\"csp-violation\",\"url\":\"https:",
        "/",
        "/app.example.com/\",\"user_agent\":\"TestBot\",\"body\":{\"blockedURL\":\"https:",
        "/",
        "/evil.test\"}},{\"age\":5,\"type\":\"network-error\",\"url\":\"https:",
        "/",
        "/app.example.com/api\",\"body\":{\"type\":\"dns.unreachable\"}}]"
    )
    .to_owned();
    let mut batch_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Post,
        DEFAULT_INGEST_PATH,
        &[
            (CONTENT_TYPE, "application/reports+json; charset=utf-8"),
            (CONTENT_LENGTH, "120"),
        ],
        batch_payload.as_bytes(),
    );
    assert_eq!(eng.evaluate_request_sync(&mut batch_ctx), None);
    assert_eq!(
        take_pending_ingest(&mut batch_ctx),
        Some(IngestResponseKind::Accepted204)
    );
    assert_eq!(take_pending_ingest(&mut batch_ctx), None);

    let csp_payload: String = concat!(
        "{\"csp-report\":{\"document-uri\":\"https:",
        "/",
        "/app.example.com/login\",\"violated-directive\":\"script-src\"}}"
    )
    .to_owned();
    let mut csp_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Post,
        DEFAULT_INGEST_PATH,
        &[
            (CONTENT_TYPE, CONTENT_TYPE_CSP_REPORT),
            (CONTENT_LENGTH, "not-a-number"),
        ],
        csp_payload.as_bytes(),
    );
    assert_eq!(eng.evaluate_request_sync(&mut csp_ctx), None);
    assert_eq!(
        take_pending_ingest(&mut csp_ctx),
        Some(IngestResponseKind::Accepted204)
    );

    assert_eq!(sink.count(), 3);
    let stored: Vec<BrowserReport> = eng.recent_reports();
    assert_eq!(stored.len(), 2);
    assert_eq!(stored[0].get_kind(), &BrowserReportKind::Nel);
    assert_eq!(stored[1].get_kind(), &BrowserReportKind::CspViolation);
    assert_eq!(
        stored[1].get_url(),
        concat!("https:", "/", "/app.example.com/login")
    );
    eng.clear_reports();
    assert!(eng.recent_reports().is_empty());

    let no_store_eng: ReportingApiEngine = ReportingApiEngine::compile(
        ReportingApiConfig::default()
            .with_ingest_path(DEFAULT_INGEST_PATH)
            .with_max_stored_reports(0),
    )
    .unwrap();
    let mut ns_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Post,
        DEFAULT_INGEST_PATH,
        &[(CONTENT_TYPE, CONTENT_TYPE_CSP_REPORT)],
        csp_payload.as_bytes(),
    );
    assert_eq!(no_store_eng.evaluate_request_sync(&mut ns_ctx), None);
    assert!(no_store_eng.recent_reports().is_empty());

    let mut wrong_method: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        DEFAULT_INGEST_PATH,
        &[],
        b"",
    );
    assert_eq!(eng.evaluate_request_sync(&mut wrong_method), None);
    assert_eq!(
        take_pending_ingest(&mut wrong_method),
        Some(IngestResponseKind::MethodNotAllowed405)
    );

    let big_body: Vec<u8> = vec![b'a'; 300];
    let mut big_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Post,
        DEFAULT_INGEST_PATH,
        &[(CONTENT_TYPE, CONTENT_TYPE_REPORTS_JSON)],
        &big_body,
    );
    assert_eq!(eng.evaluate_request_sync(&mut big_ctx), None);
    assert_eq!(
        take_pending_ingest(&mut big_ctx),
        Some(IngestResponseKind::PayloadTooLarge413)
    );

    let mut big_cl_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Post,
        DEFAULT_INGEST_PATH,
        &[
            (CONTENT_TYPE, CONTENT_TYPE_REPORTS_JSON),
            (CONTENT_LENGTH, "1024"),
        ],
        b"[]",
    );
    assert_eq!(eng.evaluate_request_sync(&mut big_cl_ctx), None);
    assert_eq!(
        take_pending_ingest(&mut big_cl_ctx),
        Some(IngestResponseKind::PayloadTooLarge413)
    );

    let mut no_ct_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Post,
        DEFAULT_INGEST_PATH,
        &[],
        b"[]",
    );
    assert_eq!(eng.evaluate_request_sync(&mut no_ct_ctx), None);
    assert_eq!(
        take_pending_ingest(&mut no_ct_ctx),
        Some(IngestResponseKind::UnsupportedMediaType415)
    );

    let mut bad_ct_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Post,
        DEFAULT_INGEST_PATH,
        &[(CONTENT_TYPE, "text/plain")],
        b"[]",
    );
    assert_eq!(eng.evaluate_request_sync(&mut bad_ct_ctx), None);
    assert_eq!(
        take_pending_ingest(&mut bad_ct_ctx),
        Some(IngestResponseKind::UnsupportedMediaType415)
    );

    let mut bad_json_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Post,
        DEFAULT_INGEST_PATH,
        &[(CONTENT_TYPE, CONTENT_TYPE_REPORTS_JSON)],
        b"bad",
    );
    assert_eq!(eng.evaluate_request_sync(&mut bad_json_ctx), None);
    assert_eq!(
        take_pending_ingest(&mut bad_json_ctx),
        Some(IngestResponseKind::BadRequest400)
    );

    let mut reuse_ctx: Context = Context::default();
    assert_eq!(take_pending_ingest(&mut reuse_ctx), None);
    store_pending_ingest(&mut reuse_ctx, IngestResponseKind::Accepted204);
    store_pending_ingest(&mut reuse_ctx, IngestResponseKind::BadRequest400);
    assert_eq!(
        take_pending_ingest(&mut reuse_ctx),
        Some(IngestResponseKind::BadRequest400)
    );
    let shared_clone: ArcAnySendSync = Arc::clone(
        reuse_ctx
            .get_attributes()
            .get(ATTR_PENDING_INGEST_KEY)
            .unwrap(),
    );
    assert_eq!(take_pending_ingest(&mut reuse_ctx), None);
    store_pending_ingest(&mut reuse_ctx, IngestResponseKind::PayloadTooLarge413);
    drop(shared_clone);
    assert_eq!(
        take_pending_ingest(&mut reuse_ctx),
        Some(IngestResponseKind::PayloadTooLarge413)
    );
    reuse_ctx
        .get_mut_attributes()
        .insert(ATTR_PENDING_INGEST_KEY.to_owned(), Arc::new(123u32));
    assert_eq!(take_pending_ingest(&mut reuse_ctx), None);
    store_pending_ingest(&mut reuse_ctx, IngestResponseKind::Accepted204);
    assert_eq!(
        take_pending_ingest(&mut reuse_ctx),
        Some(IngestResponseKind::Accepted204)
    );

    let snap: ReportingApiMetricsSnapshot = eng.metrics();
    assert_eq!(snap.get_reports_ingested(), 3);
    assert_eq!(snap.get_reports_rejected_size(), 2);
    assert_eq!(snap.get_reports_rejected_type(), 2);
    assert_eq!(snap.get_reports_rejected_parse(), 1);
}

#[tokio::test]
async fn test_global_plugin_hooks_h11_and_h2_wire_delivery() {
    assert!(!ReportingApiPlugin::is_initialized());
    assert!(ReportingApiPlugin::engine().is_none());
    assert!(ReportingApiPlugin::recent_reports().is_empty());
    assert_eq!(ReportingApiPlugin::metrics().get_total_requests(), 0);
    ReportingApiPlugin::reset_metrics();

    let (mut stream0, _client0): (Stream, TcpStream) = make_tcp_pair().await;
    let mut uninit_ctx: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/home", &[], b"");
    assert_eq!(
        ReportingApiRequestHook::try_handle_sync(&mut stream0, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_hook0: ReportingApiRequestHook =
        ReportingApiRequestHook::new(&mut stream0, &mut uninit_ctx).await;
    assert_eq!(
        req_hook0.handle(&mut stream0, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        ReportingApiResponseHook::try_handle_sync(&mut stream0, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let resp_hook0: ReportingApiResponseHook =
        ReportingApiResponseHook::new(&mut stream0, &mut uninit_ctx).await;
    assert_eq!(
        resp_hook0.handle(&mut stream0, &mut uninit_ctx).await,
        Status::Continue
    );

    let cfg: ReportingApiConfig = ReportingApiConfig::from_preset(
        ReportingApiPreset::Standard,
        "https://reports.example.com/ingest",
    )
    .with_ingest_path(DEFAULT_INGEST_PATH)
    .with_max_body_bytes(256);
    let _eng: ReportingApiEngine = ReportingApiPlugin::init(cfg.clone()).unwrap();
    assert_eq!(
        ReportingApiPlugin::init(cfg).err(),
        Some(ReportingApiError::AlreadyInitialized)
    );
    assert!(ReportingApiPlugin::is_initialized());
    assert!(ReportingApiPlugin::engine().is_some());

    let (mut s_norm, _c_norm): (Stream, TcpStream) = make_tcp_pair().await;
    let mut norm_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/dashboard",
        &[("x-forwarded-proto", "https")],
        b"",
    );
    assert_eq!(
        ReportingApiRequestHook::try_handle_sync(&mut s_norm, &mut norm_ctx),
        Some(Status::Continue)
    );
    let direct_norm: ReportingApiRequestHook =
        ReportingApiRequestHook::new(&mut s_norm, &mut norm_ctx).await;
    assert_eq!(
        direct_norm.handle(&mut s_norm, &mut norm_ctx).await,
        Status::Continue
    );
    assert_eq!(
        ReportingApiResponseHook::try_handle_sync(&mut s_norm, &mut norm_ctx),
        Some(Status::Continue)
    );
    assert!(
        norm_ctx
            .get_response()
            .get_headers()
            .contains_key(HEADER_REPORTING_ENDPOINTS)
    );
    let resp_hook1: ReportingApiResponseHook =
        ReportingApiResponseHook::new(&mut s_norm, &mut norm_ctx).await;
    assert_eq!(
        resp_hook1.handle(&mut s_norm, &mut norm_ctx).await,
        Status::Continue
    );

    struct H11Case {
        method: Method,
        hdrs: Vec<(&'static str, &'static str)>,
        body: Vec<u8>,
        expected_prefix: &'static str,
    }

    let h11_cases: Vec<H11Case> = vec![
        H11Case {
            method: Method::Post,
            hdrs: vec![(CONTENT_TYPE, CONTENT_TYPE_REPORTS_JSON)],
            body: concat!(
                "[{\"type\":\"deprecation\",\"url\":\"https:",
                "/",
                "/app.example.com\"}]"
            )
            .as_bytes()
            .to_vec(),
            expected_prefix: "HTTP/1.1 204 No Content",
        },
        H11Case {
            method: Method::Post,
            hdrs: vec![(CONTENT_TYPE, CONTENT_TYPE_REPORTS_JSON)],
            body: b"bad".to_vec(),
            expected_prefix: "HTTP/1.1 400 Bad Request",
        },
        H11Case {
            method: Method::Get,
            hdrs: vec![],
            body: Vec::new(),
            expected_prefix: "HTTP/1.1 405 Method Not Allowed",
        },
        H11Case {
            method: Method::Post,
            hdrs: vec![(CONTENT_TYPE, CONTENT_TYPE_REPORTS_JSON)],
            body: vec![b'x'; 300],
            expected_prefix: "HTTP/1.1 413 Payload Too Large",
        },
        H11Case {
            method: Method::Post,
            hdrs: vec![(CONTENT_TYPE, "text/plain")],
            body: b"[]".to_vec(),
            expected_prefix: "HTTP/1.1 415 Unsupported Media Type",
        },
    ];

    for case in h11_cases {
        let (mut srv, mut cli): (Stream, TcpStream) = make_tcp_pair().await;
        let mut ctx: Context = make_request_ctx(
            HttpVersion::Http1_1,
            case.method,
            DEFAULT_INGEST_PATH,
            &case.hdrs,
            &case.body,
        );
        assert_eq!(
            ReportingApiRequestHook::try_handle_sync(&mut srv, &mut ctx),
            None
        );
        let hook: ReportingApiRequestHook = ReportingApiRequestHook::new(&mut srv, &mut ctx).await;
        assert_eq!(hook.handle(&mut srv, &mut ctx).await, Status::Reject);
        drop(srv);
        let mut wire: Vec<u8> = Vec::new();
        let _: usize = cli.read_to_end(&mut wire).await.unwrap();
        let text: String = String::from_utf8_lossy(&wire).into_owned();
        assert!(text.starts_with(case.expected_prefix));
    }

    let (mut srv_direct, mut cli_direct): (Stream, TcpStream) = make_tcp_pair().await;
    let direct_payload: String = concat!(
        "[{\"type\":\"intervention\",\"url\":\"https:",
        "/",
        "/app.example.com\"}]"
    )
    .to_owned();
    let mut direct_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Post,
        DEFAULT_INGEST_PATH,
        &[(CONTENT_TYPE, CONTENT_TYPE_REPORTS_JSON)],
        direct_payload.as_bytes(),
    );
    let hook_direct: ReportingApiRequestHook =
        ReportingApiRequestHook::new(&mut srv_direct, &mut direct_ctx).await;
    assert_eq!(
        hook_direct.handle(&mut srv_direct, &mut direct_ctx).await,
        Status::Reject
    );
    drop(srv_direct);
    let mut direct_wire: Vec<u8> = Vec::new();
    let _: usize = cli_direct.read_to_end(&mut direct_wire).await.unwrap();
    assert!(String::from_utf8_lossy(&direct_wire).starts_with("HTTP/1.1 204 No Content"));

    let h2_kinds: Vec<(IngestResponseKind, usize)> = vec![
        (
            IngestResponseKind::Accepted204,
            HttpStatus::NoContent.code(),
        ),
        (
            IngestResponseKind::BadRequest400,
            HttpStatus::BadRequest.code(),
        ),
        (
            IngestResponseKind::MethodNotAllowed405,
            HttpStatus::MethodNotAllowed.code(),
        ),
        (
            IngestResponseKind::PayloadTooLarge413,
            HttpStatus::PayloadTooLarge.code(),
        ),
        (
            IngestResponseKind::UnsupportedMediaType415,
            HttpStatus::UnsupportedMediaType.code(),
        ),
    ];
    for (kind, expected_code) in h2_kinds {
        let (mut srv_h2, _cli_h2): (Stream, TcpStream) = make_tcp_pair().await;
        let mut h2_ctx: Context = make_request_ctx(
            HttpVersion::Http2,
            Method::Post,
            DEFAULT_INGEST_PATH,
            &[],
            b"",
        );
        ReportingApiEngine::emit_ingest_response(&mut srv_h2, &mut h2_ctx, kind).await;
        assert_eq!(h2_ctx.get_response().get_status_code(), expected_code);
    }

    assert!(!ReportingApiPlugin::recent_reports().is_empty());
    assert!(ReportingApiPlugin::metrics().get_reports_ingested() >= 2);
    ReportingApiPlugin::reset_metrics();
    assert_eq!(ReportingApiPlugin::metrics().get_total_requests(), 0);
}

#[test]
fn test_reporting_api_fast_path_and_slot_edges() {
    let mut req_edge: Request = Request::default();
    let _: Option<VecDeque<String>> = req_edge
        .get_mut_headers()
        .insert(HEADER_X_FORWARDED_PROTO.to_owned(), VecDeque::new());
    let mut http_dq: VecDeque<String> = VecDeque::new();
    http_dq.push_back("http".to_owned());
    let _: Option<VecDeque<String>> = req_edge
        .get_mut_headers()
        .insert(HEADER_X_URL_SCHEME.to_owned(), http_dq.clone());
    let _: Option<VecDeque<String>> = req_edge
        .get_mut_headers()
        .insert("x-unrelated".to_owned(), http_dq);
    assert!(!is_https_request(&req_edge, true));
    assert!(
        ReportingApiPlugin::init_with_sink(
            ReportingApiConfig::default().with_endpoint(ReportingEndpoint::new(
                "Bad!",
                concat!("http:", "/", "/bad"),
            )),
            None,
        )
        .is_err()
    );

    let mut ctx_slot: Context = Context::default();
    assert!(take_pending_ingest(&mut ctx_slot).is_none());
    ctx_slot.set_attribute("p0", 1u8);
    assert!(take_pending_ingest(&mut ctx_slot).is_none());
    store_pending_ingest(&mut ctx_slot, IngestResponseKind::Accepted204);
    assert_eq!(
        take_pending_ingest(&mut ctx_slot),
        Some(IngestResponseKind::Accepted204)
    );
    assert!(take_pending_ingest(&mut ctx_slot).is_none());
    store_pending_ingest(&mut ctx_slot, IngestResponseKind::BadRequest400);
    let shared: ArcAnySendSync = Arc::clone(
        ctx_slot
            .get_attributes()
            .get(ATTR_PENDING_INGEST_KEY)
            .unwrap(),
    );
    store_pending_ingest(&mut ctx_slot, IngestResponseKind::MethodNotAllowed405);
    drop(shared);
    assert_eq!(
        take_pending_ingest(&mut ctx_slot),
        Some(IngestResponseKind::MethodNotAllowed405)
    );
    let _: Option<ArcAnySendSync> = ctx_slot
        .get_mut_attributes()
        .insert(ATTR_PENDING_INGEST_KEY.to_owned(), Arc::new(9u8));
    assert!(take_pending_ingest(&mut ctx_slot).is_none());
    store_pending_ingest(&mut ctx_slot, IngestResponseKind::Accepted204);
    for i in 1..7usize {
        ctx_slot.set_attribute(format!("pad_{i}"), i);
    }
    assert_eq!(
        take_pending_ingest(&mut ctx_slot),
        Some(IngestResponseKind::Accepted204)
    );
    store_pending_ingest(&mut ctx_slot, IngestResponseKind::Accepted204);
    let mut big_miss: Context = Context::default();
    for i in 0..7usize {
        big_miss.set_attribute(format!("bm_{i}"), i);
    }
    assert!(take_pending_ingest(&mut big_miss).is_none());
    store_pending_ingest(&mut big_miss, IngestResponseKind::Accepted204);

    let ep_url: String = concat!("https:", "/", "/reports.example.com/ingest").to_owned();
    let empty_policy_eng: ReportingApiEngine = ReportingApiEngine::compile(
        ReportingApiConfig::default()
            .with_only_on_https(false)
            .with_skip_if_present(false),
    )
    .unwrap();
    let mut ctx_empty_p: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/page", &[], b"");
    empty_policy_eng.apply_response(&mut ctx_empty_p);
    assert!(ctx_empty_p.get_response().get_headers().is_empty());
    let mut ctx_empty_p_nonempty: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/page", &[], b"");
    let _: &mut Response = ctx_empty_p_nonempty
        .get_mut_response()
        .set_header("x-pre", "1");
    empty_policy_eng.apply_response(&mut ctx_empty_p_nonempty);
    assert!(
        ctx_empty_p_nonempty
            .get_response()
            .try_get_header_front(HEADER_NEL)
            .is_none()
    );

    let no_skip_eng: ReportingApiEngine = ReportingApiEngine::compile(
        ReportingApiConfig::default()
            .with_only_on_https(false)
            .with_skip_if_present(false)
            .with_endpoint(ReportingEndpoint::new("default", ep_url))
            .with_nel(NelConfig::new("default", 3600)),
    )
    .unwrap();
    let mut ctx_pre: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/page", &[], b"");
    let _: &mut Response = ctx_pre
        .get_mut_response()
        .set_header(HEADER_REPORTING_ENDPOINTS, "old")
        .set_header(HEADER_NEL, "old");
    no_skip_eng.apply_response(&mut ctx_pre);
    assert_ne!(
        ctx_pre
            .get_response()
            .try_get_header_front(HEADER_REPORTING_ENDPOINTS)
            .as_deref(),
        Some("old")
    );
    let mut ctx_other_pre: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/page", &[], b"");
    let _: &mut Response = ctx_other_pre.get_mut_response().set_header("x-other", "1");
    let skip_eng: ReportingApiEngine = ReportingApiEngine::compile(
        ReportingApiConfig::default()
            .with_only_on_https(false)
            .with_skip_if_present(true)
            .with_endpoint(ReportingEndpoint::new(
                "default",
                concat!("https:", "/", "/reports.example.com/ingest"),
            ))
            .with_nel(NelConfig::new("default", 3600)),
    )
    .unwrap();
    skip_eng.apply_response(&mut ctx_other_pre);
    assert!(
        ctx_other_pre
            .get_response()
            .try_get_header_front(HEADER_NEL)
            .is_some()
    );
}

#[test]
fn reporting_api_w15_simd_prefilter_and_large_map_edges() {
    assert!(is_valid_http_token("endpoint-0123456"));
    assert!(is_valid_http_token("endpoint-0123456789a"));
    assert!(is_valid_http_token("endpoint-0123456789abcdefghijklmnopq"));
    assert!(!is_valid_http_token("endpoint-012345678 a"));
    assert_eq!(parse_usize_ascii(""), None);
    assert_eq!(parse_usize_ascii("   "), None);

    let mut sm_req_hdrs: RequestHeaders = RequestHeaders::default();
    let mut sm_dq: VecDeque<String> = VecDeque::new();
    sm_dq.push_back("1".to_owned());
    let _: Option<VecDeque<String>> = sm_req_hdrs.insert("x-other".to_owned(), sm_dq);
    assert_eq!(extract_ingest_headers(&sm_req_hdrs), (None, None));

    let mut big_req_hdrs: RequestHeaders = RequestHeaders::default();
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back("123".to_owned());
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = big_req_hdrs.insert(format!("x-rp-{i}"), dq.clone());
    }
    let _: Option<VecDeque<String>> = big_req_hdrs.insert(CONTENT_LENGTH.to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = big_req_hdrs.insert(CONTENT_TYPE.to_owned(), dq);
    let (cl, ct): IngestHeaderPair<'_> = extract_ingest_headers(&big_req_hdrs);
    assert_eq!(cl, Some("123"));
    assert_eq!(ct, Some("123"));

    let mut big_resp: Response = Response::default();
    for i in 0..20usize {
        let _: &mut Response = big_resp.set_header(format!("x-rr-{i}"), "v");
    }
    assert!(set_response_header_in_place(
        &mut big_resp,
        HEADER_NEL,
        "v1",
        false
    ));
    assert!(set_response_header_in_place(
        &mut big_resp,
        HEADER_NEL,
        "v1",
        false
    ));
    assert!(set_response_header_in_place(
        &mut big_resp,
        HEADER_NEL,
        "v2",
        false
    ));
    big_resp
        .get_mut_headers()
        .get_mut(HEADER_NEL)
        .unwrap()
        .clear();
    assert!(set_response_header_in_place(
        &mut big_resp,
        HEADER_NEL,
        "v3",
        false
    ));

    let mut big_ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Post, "/r", &[], b"");
    for i in 0..20usize {
        big_ctx.set_attribute(format!("ra-{i}"), i);
    }
    assert!(take_pending_ingest(&mut big_ctx).is_none());
    store_pending_ingest(&mut big_ctx, IngestResponseKind::Accepted204);
    store_pending_ingest(&mut big_ctx, IngestResponseKind::BadRequest400);
    assert_eq!(
        take_pending_ingest(&mut big_ctx),
        Some(IngestResponseKind::BadRequest400)
    );

    let root_eng: ReportingApiEngine = ReportingApiEngine::compile(
        ReportingApiConfig::default()
            .with_only_on_https(false)
            .with_endpoint(ReportingEndpoint::new(
                "default",
                concat!("https:", "/", "/reports.example.com/ingest"),
            ))
            .with_path_rule(ReportingPathRule::new("/assets/static").with_endpoint(
                ReportingEndpoint::new(
                    "static",
                    concat!("https:", "/", "/reports.example.com/static"),
                ),
            ))
            .with_path_rule(
                ReportingPathRule::new("/api").with_endpoint(ReportingEndpoint::new(
                    "api",
                    concat!("https:", "/", "/reports.example.com/api"),
                )),
            )
            .with_path_rule(
                ReportingPathRule::new("/").with_endpoint(ReportingEndpoint::new(
                    "root",
                    concat!("https:", "/", "/reports.example.com/root"),
                )),
            ),
    )
    .unwrap();
    let mut ctx_root: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/other", &[], b"");
    root_eng.apply_response(&mut ctx_root);

    let non_root_eng: ReportingApiEngine = ReportingApiEngine::compile(
        ReportingApiConfig::default()
            .with_only_on_https(false)
            .with_endpoint(ReportingEndpoint::new(
                "default",
                concat!("https:", "/", "/reports.example.com/ingest"),
            ))
            .with_path_rule(
                ReportingPathRule::new("/api").with_endpoint(ReportingEndpoint::new(
                    "api",
                    concat!("https:", "/", "/reports.example.com/api"),
                )),
            )
            .with_path_rule(
                ReportingPathRule::new("/app").with_endpoint(ReportingEndpoint::new(
                    "app",
                    concat!("https:", "/", "/reports.example.com/app"),
                )),
            )
            .with_path_rule(ReportingPathRule::new("/assets/static").with_endpoint(
                ReportingEndpoint::new(
                    "static",
                    concat!("https:", "/", "/reports.example.com/static"),
                ),
            )),
    )
    .unwrap();
    let mut ctx_short: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/", &[], b"");
    non_root_eng.apply_response(&mut ctx_short);
    let mut ctx_miss: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/zzz/item", &[], b"");
    non_root_eng.apply_response(&mut ctx_miss);
    let mut ctx_loop_miss: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/apx/item", &[], b"");
    non_root_eng.apply_response(&mut ctx_loop_miss);

    let mut req_len_miss: Request = Request::default();
    let mut d: VecDeque<String> = VecDeque::new();
    d.push_back("http".to_owned());
    let _: Option<VecDeque<String>> = req_len_miss
        .get_mut_headers()
        .insert("x-9-chars".to_owned(), d.clone());
    let _: Option<VecDeque<String>> = req_len_miss
        .get_mut_headers()
        .insert("x-12-char-xx".to_owned(), d.clone());
    let _: Option<VecDeque<String>> = req_len_miss
        .get_mut_headers()
        .insert("x-15-char-xxxxx".to_owned(), d.clone());
    let _: Option<VecDeque<String>> = req_len_miss
        .get_mut_headers()
        .insert("x-17-char-xxxxxxx".to_owned(), d.clone());
    let _: Option<VecDeque<String>> = req_len_miss
        .get_mut_headers()
        .insert(HEADER_FORWARDED.to_owned(), d.clone());
    let _: Option<VecDeque<String>> = req_len_miss
        .get_mut_headers()
        .insert(HEADER_FRONT_END_HTTPS.to_owned(), d);
    assert!(!is_https_request(&req_len_miss, true));

    let short_pref_eng: ReportingApiEngine = ReportingApiEngine::compile(
        ReportingApiConfig::default()
            .with_only_on_https(false)
            .with_skip_if_present(false)
            .with_ingest_path("/_rep")
            .with_endpoint(ReportingEndpoint::new(
                "default",
                concat!("https:", "/", "/reports.example.com/ingest"),
            ))
            .with_nel(NelConfig::new("default", 3600))
            .with_path_rule(ReportingPathRule::new("/a").with_nel(NelConfig::disabled())),
    )
    .unwrap();
    let mut ctx_ing_miss: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Post, "/_rex", &[], b"");
    assert_eq!(
        short_pref_eng.evaluate_request_sync(&mut ctx_ing_miss),
        Some(Status::Continue)
    );
    let mut ctx_hdrs: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/z", &[], b"");
    ctx_hdrs
        .get_mut_response()
        .set_header("x-19-char-header-xx", "1");
    ctx_hdrs.get_mut_response().set_header("x-3", "1");
    let _: Option<VecDeque<String>> = ctx_hdrs
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_REPORTING_ENDPOINTS.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = ctx_hdrs
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_NEL.to_owned(), VecDeque::new());
    short_pref_eng.apply_response(&mut ctx_hdrs);
    short_pref_eng.apply_response(&mut ctx_hdrs);
    ctx_hdrs
        .get_mut_response()
        .set_header(HEADER_REPORTING_ENDPOINTS, "old");
    ctx_hdrs.get_mut_response().set_header(HEADER_NEL, "old");
    short_pref_eng.apply_response(&mut ctx_hdrs);

    let skip_eng: ReportingApiEngine = ReportingApiEngine::compile(
        ReportingApiConfig::default()
            .with_only_on_https(false)
            .with_skip_if_present(true)
            .with_endpoint(ReportingEndpoint::new(
                "default",
                concat!("https:", "/", "/reports.example.com/ingest"),
            ))
            .with_nel(NelConfig::new("default", 3600)),
    )
    .unwrap();
    skip_eng.apply_response(&mut ctx_hdrs);
    for i in 0..24 {
        ctx_hdrs
            .get_mut_response()
            .set_header(format!("x-bulk-{i}"), "1");
    }
    skip_eng.apply_response(&mut ctx_hdrs);
    short_pref_eng.apply_response(&mut ctx_hdrs);
    let _: bool =
        set_response_header_in_place(ctx_hdrs.get_mut_response(), "x-small-only", "v", true);
    let mut small_resp: Response = Response::default();
    small_resp.set_header("x-k", "1");
    assert!(!set_response_header_in_place(
        &mut small_resp,
        "x-k",
        "2",
        true
    ));
    assert!(set_response_header_in_place(
        &mut small_resp,
        "x-k",
        "2",
        false
    ));

    let nel_only_eng: ReportingApiEngine = ReportingApiEngine::compile(
        ReportingApiConfig::default()
            .with_only_on_https(false)
            .with_nel(NelConfig::disabled()),
    )
    .unwrap();
    let mut ctx_nel_only: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/z", &[], b"");
    ctx_nel_only.get_mut_response().set_header("x-a", "1");
    nel_only_eng.apply_response(&mut ctx_nel_only);
    for i in 0..24 {
        ctx_nel_only
            .get_mut_response()
            .set_header(format!("x-b-{i}"), "1");
    }
    nel_only_eng.apply_response(&mut ctx_nel_only);

    let ep_only_eng: ReportingApiEngine = ReportingApiEngine::compile(
        ReportingApiConfig::default()
            .with_only_on_https(false)
            .with_endpoint(ReportingEndpoint::new(
                "default",
                concat!("https:", "/", "/reports.example.com/ingest"),
            )),
    )
    .unwrap();
    let mut ctx_ep_only: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/z", &[], b"");
    ctx_ep_only.get_mut_response().set_header("x-a", "1");
    ep_only_eng.apply_response(&mut ctx_ep_only);
    for i in 0..24 {
        ctx_ep_only
            .get_mut_response()
            .set_header(format!("x-b-{i}"), "1");
    }
    ep_only_eng.apply_response(&mut ctx_ep_only);

    let mut req_empty_https: Request = Request::default();
    let _: Option<VecDeque<String>> = req_empty_https
        .get_mut_headers()
        .insert(HEADER_FORWARDED.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = req_empty_https
        .get_mut_headers()
        .insert(HEADER_FRONT_END_HTTPS.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = req_empty_https
        .get_mut_headers()
        .insert(HEADER_X_URL_SCHEME.to_owned(), VecDeque::new());
    assert!(!is_https_request(&req_empty_https, true));

    let mut ctx_nel_19: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/z", &[], b"");
    ctx_nel_19
        .get_mut_response()
        .set_header("x-19-char-header-xx", "1");
    nel_only_eng.apply_response(&mut ctx_nel_19);
}
