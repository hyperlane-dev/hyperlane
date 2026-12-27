use super::*;

struct NullTransport;

impl Debug for NullTransport {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("NullTransport")
    }
}

impl AsyncRead for NullTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut task::Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for NullTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Transport for NullTransport {
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080))
    }
}

fn make_stream() -> Stream {
    Stream::from_transport(NullTransport, RequestConfig::default(), false)
}

fn make_context(host: &str, path: &str, status: usize) -> Context {
    let mut ctx: Context = Context::default();
    let _: &mut _ = ctx
        .get_mut_request()
        .set_host(host.to_owned())
        .set_path(path.to_owned());
    let _: &mut _ = ctx.get_mut_response().set_status_code(status);
    ctx
}

fn add_query(ctx: &mut Context, key: &str, val: Option<&str>) {
    let querys: &mut _ = ctx.get_mut_request().get_mut_querys();
    let entry: &mut VecDeque<String> = querys.entry(key.to_owned()).or_default();
    if let Some(v) = val {
        entry.push_back(v.to_owned());
    }
}

fn set_req_header(ctx: &mut Context, name: &str, val: &str) {
    let mut deque: VecDeque<String> = VecDeque::new();
    deque.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(name.to_owned(), deque);
}

fn set_resp_header(ctx: &mut Context, name: &str, val: &str) {
    let mut deque: VecDeque<String> = VecDeque::new();
    deque.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_response()
        .get_mut_headers()
        .insert(name.to_owned(), deque);
}

fn get_resp_header(ctx: &Context, name: &str) -> Option<String> {
    ctx.get_response()
        .get_headers()
        .get(name)
        .and_then(|vals: &VecDeque<String>| vals.back().cloned())
}

#[test]
fn error_display_and_source_as_str_cover_all_variants() {
    let e1: LinkCanonicalError = LinkCanonicalError::InvalidBaseOrigin("bad".to_owned());
    let e2: LinkCanonicalError = LinkCanonicalError::InvalidCanonicalHost("bad".to_owned());
    let e3: LinkCanonicalError = LinkCanonicalError::InvalidPathRule("bad".to_owned());
    let e4: LinkCanonicalError = LinkCanonicalError::InvalidExplicitUrl("bad".to_owned());
    let e5: LinkCanonicalError = LinkCanonicalError::InvalidQueryParam("bad".to_owned());
    let e6: LinkCanonicalError = LinkCanonicalError::InvalidStatusRange(400, 200);
    let e7: LinkCanonicalError = LinkCanonicalError::AlreadyInitialized;
    assert!(e1.to_string().contains(ERR_INVALID_BASE_ORIGIN));
    assert!(e2.to_string().contains(ERR_INVALID_CANONICAL_HOST));
    assert!(e3.to_string().contains(ERR_INVALID_PATH_RULE));
    assert!(e4.to_string().contains(ERR_INVALID_EXPLICIT_URL));
    assert!(e5.to_string().contains(ERR_INVALID_QUERY_PARAM));
    assert!(e6.to_string().contains(ERR_INVALID_STATUS_RANGE));
    assert_eq!(e7.to_string(), ERR_ALREADY_INITIALIZED);
    let err_ref: &dyn Error = &e7;
    assert!(err_ref.source().is_none());
    assert_eq!(LinkCanonicalSource::Default.as_str(), SOURCE_DEFAULT);
    assert_eq!(LinkCanonicalSource::PathRule.as_str(), SOURCE_PATH_RULE);
    assert_eq!(
        LinkCanonicalSource::ExplicitUrl.as_str(),
        SOURCE_EXPLICIT_URL
    );
    assert_eq!(
        LinkCanonicalSource::ManualOverride.as_str(),
        SOURCE_MANUAL_OVERRIDE
    );
    assert_eq!(LinkCanonicalSource::AuditOnly.as_str(), SOURCE_AUDIT_ONLY);
    assert_eq!(LinkCanonicalSource::Bypassed.as_str(), SOURCE_BYPASSED);
}

#[test]
fn simd_and_scalar_unsafe_link_byte_scanner() {
    assert!(!has_unsafe_link_bytes(b""));
    assert!(!has_unsafe_link_bytes(b"/short/path"));
    assert!(has_unsafe_link_bytes(b"/short<bad"));
    assert!(has_unsafe_link_bytes(b"/short>bad"));
    assert!(has_unsafe_link_bytes(b"/short\"bad"));
    assert!(has_unsafe_link_bytes(b"/short\\bad"));
    assert!(has_unsafe_link_bytes(b"/short bad"));
    assert!(has_unsafe_link_bytes(b"/short\x7fbad"));
    assert!(has_unsafe_link_bytes(b"/short\x80bad"));
    let clean_long: &[u8] = b"/a/very/long/clean/canonical/path/segment/0123456789/tail";
    assert!(!has_unsafe_link_bytes(clean_long));
    let long_lt: &[u8] = b"/0123456789abcdef<inject/tail";
    assert!(has_unsafe_link_bytes(long_lt));
    let long_gt: &[u8] = b"/0123456789abcde>inject/tail";
    assert!(has_unsafe_link_bytes(long_gt));
    let long_quote: &[u8] = b"/0123456789abcde\"inject/tail";
    assert!(has_unsafe_link_bytes(long_quote));
    let long_bslash: &[u8] = b"/0123456789abcde\\inject/tail";
    assert!(has_unsafe_link_bytes(long_bslash));
    let long_space: &[u8] = b"/0123456789abcde inject/tail";
    assert!(has_unsafe_link_bytes(long_space));
    let long_del: &[u8] = b"/0123456789abcde\x7finject/tail";
    assert!(has_unsafe_link_bytes(long_del));
    let long_non_ascii: &[u8] = b"/0123456789abcde\xc3\xa9/tail";
    assert!(has_unsafe_link_bytes(long_non_ascii));
    let tail_bad: &[u8] = b"/0123456789abcdef/0123456789abcdef/<";
    assert!(has_unsafe_link_bytes(tail_bad));
    assert!(has_header_injection_bytes(b"abc\rdef"));
    assert!(has_header_injection_bytes(b"abc\ndef"));
    assert!(has_header_injection_bytes(b"abc\0def"));
    assert!(!has_header_injection_bytes(b"abcdef"));
}

#[test]
fn validation_helpers_and_config_errors() {
    assert!(!is_valid_host_authority(""));
    assert!(!is_valid_host_authority("bad host"));
    assert!(!is_valid_host_authority("bad/host"));
    assert!(!is_valid_host_authority("bad?host"));
    assert!(!is_valid_host_authority("bad#host"));
    assert!(!is_valid_host_authority("user@host"));
    assert!(is_valid_host_authority("example.com:8443"));
    let origin_https: String = concat!("HTTPS:", "//", "Example.COM/").to_owned();
    assert_eq!(
        normalize_base_origin(&origin_https).unwrap().as_ref(),
        concat!("https:", "//", "example.com")
    );
    let origin_http: String = concat!("http:", "//", "LocalHost:8080").to_owned();
    assert_eq!(
        normalize_base_origin(&origin_http).unwrap().as_ref(),
        concat!("http:", "//", "localhost:8080")
    );
    assert!(normalize_base_origin("example.com").is_err());
    let origin_ftp: String = concat!("ftp:", "//", "example.com").to_owned();
    assert!(normalize_base_origin(&origin_ftp).is_err());
    let origin_bad_host: String = concat!("https:", "//", "bad/host").to_owned();
    assert!(normalize_base_origin(&origin_bad_host).is_err());
    assert_eq!(
        normalize_canonical_host("WWW.Example.COM")
            .unwrap()
            .as_ref(),
        "www.example.com"
    );
    assert!(normalize_canonical_host("bad@host").is_err());
    assert!(validate_explicit_canonical_url("").is_err());
    let huge_url: String = format!(
        "{}{}",
        concat!("https:", "//", "example.com/"),
        "a".repeat(MAX_CANONICAL_URL_LEN + 10)
    );
    assert!(validate_explicit_canonical_url(&huge_url).is_err());
    let unsafe_url: String = concat!("https:", "//", "example.com/<bad>").to_owned();
    assert!(validate_explicit_canonical_url(&unsafe_url).is_err());
    assert!(validate_explicit_canonical_url("example.com/page").is_err());
    let ftp_url: String = concat!("ftp:", "//", "example.com/page").to_owned();
    assert!(validate_explicit_canonical_url(&ftp_url).is_err());
    let bad_host_url: String = concat!("https:", "//", "user@example.com/page").to_owned();
    assert!(validate_explicit_canonical_url(&bad_host_url).is_err());
    let ok_http_url: String = concat!("http:", "//", "example.com").to_owned();
    let (u, h): (Arc<str>, Arc<str>) = validate_explicit_canonical_url(&ok_http_url).unwrap();
    assert_eq!(u.as_ref(), ok_http_url.as_str());
    assert_eq!(
        h.as_ref(),
        format!("<{ok_http_url}{LINK_REL_CANONICAL_SUFFIX}")
    );
    let ok_query_url: String = concat!("https:", "//", "example.com?a=1").to_owned();
    assert!(validate_explicit_canonical_url(&ok_query_url).is_ok());
    let ok_hash_url: String = concat!("https:", "//", "example.com#sec").to_owned();
    assert!(validate_explicit_canonical_url(&ok_hash_url).is_ok());
    assert!(normalize_path_pattern("").is_err());
    assert!(normalize_path_pattern("no-slash").is_err());
    assert!(normalize_path_pattern("/bad<path").is_err());
    assert!(normalize_path_pattern("/bad?query").is_err());
    assert!(normalize_path_pattern("/bad#frag").is_err());
    assert_eq!(normalize_path_pattern("/").unwrap().as_ref(), "/");
    assert_eq!(normalize_path_pattern("/blog/").unwrap().as_ref(), "/blog");
    assert!(compile_param_filter(&["".to_owned()]).is_err());
    assert!(compile_param_filter(&["bad<".to_owned()]).is_err());
    assert!(compile_param_filter(&["*".to_owned()]).is_err());
    assert!(compile_param_filter(&["a**".to_owned()]).is_err());
    assert!(compile_param_filter(&["a*b".to_owned()]).is_err());
    let filter: CompiledParamFilter =
        compile_param_filter(&["page".to_owned(), "utm_*".to_owned()]).unwrap();
    assert!(filter.matches("page"));
    assert!(filter.matches("PAGE"));
    assert!(filter.matches("utm_source"));
    assert!(filter.matches("UTM_CAMPAIGN"));
    assert!(!filter.matches("sort"));
    assert!(!filter.matches("SORT"));
    let mut cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    cfg.get_mut_default_policy().set_min_status(99);
    assert!(LinkCanonicalEngine::new(cfg.clone()).is_err());
    cfg.get_mut_default_policy().set_min_status(200);
    cfg.get_mut_default_policy().set_max_status(600);
    assert!(LinkCanonicalEngine::new(cfg.clone()).is_err());
    cfg.get_mut_default_policy().set_min_status(300);
    cfg.get_mut_default_policy().set_max_status(200);
    assert!(LinkCanonicalEngine::new(cfg.clone()).is_err());
    let mut cfg_origin: LinkCanonicalConfig = LinkCanonicalConfig::default();
    cfg_origin
        .get_mut_default_policy()
        .set_base_origin(Some("invalid".to_owned()));
    assert!(LinkCanonicalEngine::new(cfg_origin).is_err());
    let mut cfg_host: LinkCanonicalConfig = LinkCanonicalConfig::default();
    cfg_host
        .get_mut_default_policy()
        .set_canonical_host(Some("bad/host".to_owned()));
    assert!(LinkCanonicalEngine::new(cfg_host).is_err());
    let mut cfg_exp: LinkCanonicalConfig = LinkCanonicalConfig::default();
    cfg_exp
        .get_mut_default_policy()
        .set_explicit_canonical_url(Some("not-a-url".to_owned()));
    assert!(LinkCanonicalEngine::new(cfg_exp).is_err());
    let mut cfg_q1: LinkCanonicalConfig = LinkCanonicalConfig::default();
    cfg_q1
        .get_mut_default_policy()
        .set_query_param_mode(QueryParamMode::KeepAllowlist(vec!["*".to_owned()]));
    assert!(LinkCanonicalEngine::new(cfg_q1).is_err());
    let mut cfg_q2: LinkCanonicalConfig = LinkCanonicalConfig::default();
    cfg_q2
        .get_mut_default_policy()
        .set_query_param_mode(QueryParamMode::StripDenylist(vec!["a*b".to_owned()]));
    assert!(LinkCanonicalEngine::new(cfg_q2).is_err());
    let mut cfg_ep: LinkCanonicalConfig = LinkCanonicalConfig::default();
    cfg_ep.set_excluded_paths(vec!["invalid".to_owned()]);
    assert!(LinkCanonicalEngine::new(cfg_ep).is_err());
    let mut cfg_epref: LinkCanonicalConfig = LinkCanonicalConfig::default();
    cfg_epref.set_excluded_prefixes(vec!["invalid".to_owned()]);
    assert!(LinkCanonicalEngine::new(cfg_epref).is_err());
    let mut cfg_rule: LinkCanonicalConfig = LinkCanonicalConfig::default();
    cfg_rule.set_path_rules(vec![LinkCanonicalPathRule::exact(
        "invalid",
        LinkCanonicalPolicy::default(),
    )]);
    assert!(LinkCanonicalEngine::new(cfg_rule).is_err());
    let mut bad_policy: LinkCanonicalPolicy = LinkCanonicalPolicy::default();
    bad_policy.set_min_status(50);
    let mut cfg_rule_pol: LinkCanonicalConfig = LinkCanonicalConfig::default();
    cfg_rule_pol.set_path_rules(vec![LinkCanonicalPathRule::prefix("/docs", bad_policy)]);
    assert!(LinkCanonicalEngine::new(cfg_rule_pol).is_err());
}

#[test]
fn presets_and_strict_seo_stamping() {
    let disabled_cfg: LinkCanonicalConfig =
        LinkCanonicalConfig::from_preset(LinkCanonicalPreset::Disabled);
    let disabled_engine: LinkCanonicalEngine = LinkCanonicalEngine::new(disabled_cfg).unwrap();
    assert!(!disabled_engine.is_enabled());
    let mut ctx_dis: Context = make_context("example.com", "/home", 200);
    assert_eq!(
        disabled_engine.evaluate_request(&mut ctx_dis),
        Status::Continue
    );
    assert!(!disabled_engine.apply_response(&mut ctx_dis));
    assert!(format!("{disabled_engine:?}").contains(ENGINE_DEBUG_NAME));
    let mut strict_cfg: LinkCanonicalConfig =
        LinkCanonicalConfig::from_preset(LinkCanonicalPreset::StrictSeoHttps);
    strict_cfg.set_emit_source_header(true);
    strict_cfg.get_mut_default_policy().set_base_origin(Some(
        concat!("https:", "//", "canonical.example.com/").to_owned(),
    ));
    strict_cfg.get_mut_default_policy().set_lowercase_path(true);
    let engine: LinkCanonicalEngine = LinkCanonicalEngine::new(strict_cfg).unwrap();
    assert!(engine.is_enabled());
    let mut ctx: Context = make_context("old.example.com", "/Products/Widget/", 200);
    add_query(&mut ctx, "utm_source", Some("ad"));
    assert_eq!(engine.evaluate_request(&mut ctx), Status::Continue);
    assert!(engine.apply_response(&mut ctx));
    let expected_url: String =
        concat!("https:", "//", "canonical.example.com/products/widget").to_owned();
    let expected_link: String = format!("<{expected_url}{LINK_REL_CANONICAL_SUFFIX}");
    assert_eq!(
        get_resp_header(&ctx, HEADER_LINK).as_deref(),
        Some(expected_link.as_str())
    );
    assert_eq!(
        get_resp_header(&ctx, HEADER_X_CANONICAL_SOURCE).as_deref(),
        Some(SOURCE_DEFAULT)
    );
    let summary: LinkCanonicalSummary = LinkCanonicalPlugin::get_summary(&ctx).unwrap();
    assert_eq!(
        summary.try_get_canonical_url().as_deref(),
        Some(expected_url.as_str())
    );
    assert!(summary.get_stamped());
    assert!(!summary.get_merged_existing_link());
    let snap: LinkCanonicalMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_total_requests(), 1);
    assert_eq!(snap.get_responses_checked(), 1);
    assert_eq!(snap.get_responses_stamped(), 1);
    assert_eq!(snap.get_source_headers_written(), 1);
    engine.reset_metrics();
    assert_eq!(engine.metrics().get_total_requests(), 0);
}

#[test]
fn query_modes_trailing_slash_host_scheme_and_long_urls() {
    let mut strip_cfg: LinkCanonicalConfig =
        LinkCanonicalConfig::from_preset(LinkCanonicalPreset::StripTrackingParams);
    strip_cfg.get_mut_default_policy().set_force_https(false);
    let strip_engine: LinkCanonicalEngine = LinkCanonicalEngine::new(strip_cfg).unwrap();
    let mut ctx1: Context = make_context("Shop.Example.COM", "/items/", 200);
    set_req_header(&mut ctx1, HEADER_X_FORWARDED_PROTO, "https");
    add_query(&mut ctx1, "utm_source", Some("newsletter"));
    add_query(&mut ctx1, "fbclid", Some("123"));
    add_query(&mut ctx1, "page", Some("2"));
    add_query(&mut ctx1, "flag", None);
    add_query(&mut ctx1, "tag", Some("a"));
    add_query(&mut ctx1, "tag", Some("b"));
    let _: Status = strip_engine.evaluate_request(&mut ctx1);
    assert!(strip_engine.apply_response(&mut ctx1));
    let expected1: String = format!(
        "<{}{LINK_REL_CANONICAL_SUFFIX}",
        concat!(
            "https:",
            "//",
            "shop.example.com/items/?flag&page=2&tag=a&tag=b"
        )
    );
    assert_eq!(
        get_resp_header(&ctx1, HEADER_LINK).as_deref(),
        Some(expected1.as_str())
    );
    let mut ctx_http: Context = make_context("plain.example.com", "", 200);
    let _: Status = strip_engine.evaluate_request(&mut ctx_http);
    assert!(strip_engine.apply_response(&mut ctx_http));
    let expected_http: String = format!(
        "<{}{LINK_REL_CANONICAL_SUFFIX}",
        concat!("http:", "//", "plain.example.com/")
    );
    assert_eq!(
        get_resp_header(&ctx_http, HEADER_LINK).as_deref(),
        Some(expected_http.as_str())
    );
    let mut allow_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    allow_cfg
        .get_mut_default_policy()
        .set_canonical_host(Some("cdn.example.com".to_owned()));
    allow_cfg
        .get_mut_default_policy()
        .set_trailing_slash_mode(TrailingSlashMode::Append);
    allow_cfg
        .get_mut_default_policy()
        .set_query_param_mode(QueryParamMode::KeepAllowlist(vec!["page".to_owned()]));
    let allow_engine: LinkCanonicalEngine = LinkCanonicalEngine::new(allow_cfg).unwrap();
    let mut ctx2: Context = make_context("ignored.host", "/blog", 200);
    add_query(&mut ctx2, "page", Some("3"));
    add_query(&mut ctx2, "ref", Some("home"));
    let _: Status = allow_engine.evaluate_request(&mut ctx2);
    assert!(allow_engine.apply_response(&mut ctx2));
    let expected2: String = format!(
        "<{}{LINK_REL_CANONICAL_SUFFIX}",
        concat!("https:", "//", "cdn.example.com/blog/?page=3")
    );
    assert_eq!(
        get_resp_header(&ctx2, HEADER_LINK).as_deref(),
        Some(expected2.as_str())
    );
    let mut ctx2_trailing: Context = make_context("ignored.host", "/blog/", 200);
    let _: Status = allow_engine.evaluate_request(&mut ctx2_trailing);
    assert!(allow_engine.apply_response(&mut ctx2_trailing));
    let expected2_t: String = format!(
        "<{}{LINK_REL_CANONICAL_SUFFIX}",
        concat!("https:", "//", "cdn.example.com/blog/")
    );
    assert_eq!(
        get_resp_header(&ctx2_trailing, HEADER_LINK).as_deref(),
        Some(expected2_t.as_str())
    );
    let mut preserve_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    preserve_cfg
        .get_mut_default_policy()
        .set_query_param_mode(QueryParamMode::PreserveAll);
    preserve_cfg
        .get_mut_default_policy()
        .set_trailing_slash_mode(TrailingSlashMode::Append);
    let preserve_engine: LinkCanonicalEngine = LinkCanonicalEngine::new(preserve_cfg).unwrap();
    let long_path: String = format!("/{}", "segment/".repeat(40));
    let mut ctx_long: Context = make_context("example.com", &long_path, 200);
    let _: Status = preserve_engine.evaluate_request(&mut ctx_long);
    assert!(preserve_engine.apply_response(&mut ctx_long));
    assert!(get_resp_header(&ctx_long, HEADER_LINK).is_some());
    let mut ctx_long_q: Context = make_context("example.com", "/search", 200);
    add_query(&mut ctx_long_q, "b", Some("2"));
    add_query(&mut ctx_long_q, "a", Some("1"));
    let _: Status = preserve_engine.evaluate_request(&mut ctx_long_q);
    assert!(preserve_engine.apply_response(&mut ctx_long_q));
    let expected_pres: String = format!(
        "<{}{LINK_REL_CANONICAL_SUFFIX}",
        concat!("https:", "//", "example.com/search/?a=1&b=2")
    );
    assert_eq!(
        get_resp_header(&ctx_long_q, HEADER_LINK).as_deref(),
        Some(expected_pres.as_str())
    );
}

#[test]
fn unsafe_sanitization_and_injection_rejection() {
    let mut cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    cfg.set_emit_source_header(true);
    cfg.get_mut_default_policy()
        .set_query_param_mode(QueryParamMode::PreserveAll);
    cfg.get_mut_default_policy().set_lowercase_path(true);
    let engine: LinkCanonicalEngine = LinkCanonicalEngine::new(cfg).unwrap();
    let mut ctx_enc: Context = make_context("example.com", "/Docs/<Bad>\"File", 200);
    add_query(&mut ctx_enc, "k>", Some("v<1"));
    let _: Status = engine.evaluate_request(&mut ctx_enc);
    assert!(engine.apply_response(&mut ctx_enc));
    let expected_enc: String = format!(
        "<{}{LINK_REL_CANONICAL_SUFFIX}",
        concat!(
            "https:",
            "//",
            "example.com/docs/%3Cbad%3E%22file?k%3E=v%3C1"
        )
    );
    assert_eq!(
        get_resp_header(&ctx_enc, HEADER_LINK).as_deref(),
        Some(expected_enc.as_str())
    );
    assert_eq!(engine.metrics().get_unsafe_inputs_sanitized(), 1);
    let mut ctx_crlf_path: Context = make_context("example.com", "/bad\r\nLink: <evil>", 200);
    let _: Status = engine.evaluate_request(&mut ctx_crlf_path);
    assert!(!engine.apply_response(&mut ctx_crlf_path));
    assert!(get_resp_header(&ctx_crlf_path, HEADER_LINK).is_none());
    assert_eq!(
        get_resp_header(&ctx_crlf_path, HEADER_X_CANONICAL_SOURCE).as_deref(),
        Some(SOURCE_BYPASSED)
    );
    assert!(
        LinkCanonicalPlugin::get_summary(&ctx_crlf_path)
            .unwrap()
            .get_rejected_unsafe_input()
    );
    let mut ctx_crlf_qkey: Context = make_context("example.com", "/ok", 200);
    add_query(&mut ctx_crlf_qkey, "bad\nkey", Some("1"));
    let _: Status = engine.evaluate_request(&mut ctx_crlf_qkey);
    assert!(!engine.apply_response(&mut ctx_crlf_qkey));
    let mut ctx_crlf_qval: Context = make_context("example.com", "/ok", 200);
    add_query(&mut ctx_crlf_qval, "k", Some("bad\0val"));
    let _: Status = engine.evaluate_request(&mut ctx_crlf_qval);
    assert!(!engine.apply_response(&mut ctx_crlf_qval));
    let mut ctx_empty_host: Context = make_context("", "/ok", 200);
    let _: Status = engine.evaluate_request(&mut ctx_empty_host);
    assert!(!engine.apply_response(&mut ctx_empty_host));
    let mut ctx_unsafe_host: Context = make_context("bad<host", "/ok", 200);
    let _: Status = engine.evaluate_request(&mut ctx_unsafe_host);
    assert!(!engine.apply_response(&mut ctx_unsafe_host));
    let huge_clean_path: String = format!("/{}", "a".repeat(MAX_CANONICAL_URL_LEN + 20));
    let mut ctx_huge_clean: Context = make_context("example.com", &huge_clean_path, 200);
    let _: Status = engine.evaluate_request(&mut ctx_huge_clean);
    assert!(!engine.apply_response(&mut ctx_huge_clean));
    let huge_dirty_path: String = format!("/<>{}", "a".repeat(MAX_CANONICAL_URL_LEN + 20));
    let mut ctx_huge_dirty: Context = make_context("example.com", &huge_dirty_path, 200);
    let _: Status = engine.evaluate_request(&mut ctx_huge_dirty);
    assert!(!engine.apply_response(&mut ctx_huge_dirty));
    let no_lower_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    let no_lower_engine: LinkCanonicalEngine = LinkCanonicalEngine::new(no_lower_cfg).unwrap();
    let mut ctx_nl: Context = make_context("example.com", "/Path<X>", 200);
    let _: Status = no_lower_engine.evaluate_request(&mut ctx_nl);
    assert!(no_lower_engine.apply_response(&mut ctx_nl));
    let expected_nl: String = format!(
        "<{}{LINK_REL_CANONICAL_SUFFIX}",
        concat!("https:", "//", "example.com/Path%3CX%3E")
    );
    assert_eq!(
        get_resp_header(&ctx_nl, HEADER_LINK).as_deref(),
        Some(expected_nl.as_str())
    );
}

#[test]
fn exclusions_path_rules_and_explicit_urls() {
    let mut docs_policy: LinkCanonicalPolicy = LinkCanonicalPolicy::default();
    docs_policy.set_explicit_canonical_url(Some(
        concat!("https:", "//", "docs.example.com/latest").to_owned(),
    ));
    let mut blog_policy: LinkCanonicalPolicy = LinkCanonicalPolicy::default();
    blog_policy.set_base_origin(Some(concat!("https:", "//", "blog.example.com").to_owned()));
    blog_policy.set_query_param_mode(QueryParamMode::KeepAllowlist(vec!["page".to_owned()]));
    let mut root_policy: LinkCanonicalPolicy = LinkCanonicalPolicy::default();
    root_policy
        .set_explicit_canonical_url(Some(concat!("https:", "//", "www.example.com/").to_owned()));
    let mut audit_explicit: LinkCanonicalPolicy = LinkCanonicalPolicy::default();
    audit_explicit.set_explicit_canonical_url(Some(
        concat!("https:", "//", "audit.example.com/pin").to_owned(),
    ));
    audit_explicit.set_audit_only(true);
    let mut cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    cfg.set_emit_source_header(true);
    cfg.set_excluded_paths(vec!["/health".to_owned()]);
    cfg.set_excluded_prefixes(vec!["/internal".to_owned()]);
    cfg.set_path_rules(vec![
        LinkCanonicalPathRule::exact("/", root_policy),
        LinkCanonicalPathRule::prefix("/docs", docs_policy),
        LinkCanonicalPathRule::prefix("/blog", blog_policy),
        LinkCanonicalPathRule::exact("/audit-pin", audit_explicit),
        LinkCanonicalPathRule::exact("/skip-me", LinkCanonicalPolicy::bypassed()),
    ]);
    let engine: LinkCanonicalEngine = LinkCanonicalEngine::new(cfg).unwrap();
    let mut ctx_root: Context = make_context("example.com", "/", 200);
    let _: Status = engine.evaluate_request(&mut ctx_root);
    assert!(engine.apply_response(&mut ctx_root));
    assert_eq!(
        get_resp_header(&ctx_root, HEADER_X_CANONICAL_SOURCE).as_deref(),
        Some(SOURCE_EXPLICIT_URL)
    );
    let mut ctx_health: Context = make_context("example.com", "/health", 200);
    let _: Status = engine.evaluate_request(&mut ctx_health);
    assert!(!engine.apply_response(&mut ctx_health));
    let mut ctx_int: Context = make_context("example.com", "/internal/metrics", 200);
    let _: Status = engine.evaluate_request(&mut ctx_int);
    assert!(!engine.apply_response(&mut ctx_int));
    let mut ctx_int_nomatch: Context = make_context("example.com", "/internally", 200);
    let _: Status = engine.evaluate_request(&mut ctx_int_nomatch);
    assert!(engine.apply_response(&mut ctx_int_nomatch));
    let mut ctx_docs: Context = make_context("example.com", "/docs/v1/guide", 200);
    let _: Status = engine.evaluate_request(&mut ctx_docs);
    assert!(engine.apply_response(&mut ctx_docs));
    let expected_docs: String = format!(
        "<{}{LINK_REL_CANONICAL_SUFFIX}",
        concat!("https:", "//", "docs.example.com/latest")
    );
    assert_eq!(
        get_resp_header(&ctx_docs, HEADER_LINK).as_deref(),
        Some(expected_docs.as_str())
    );
    let mut ctx_blog: Context = make_context("example.com", "/blog/post-1", 200);
    add_query(&mut ctx_blog, "page", Some("4"));
    add_query(&mut ctx_blog, "utm_medium", Some("email"));
    let _: Status = engine.evaluate_request(&mut ctx_blog);
    assert!(engine.apply_response(&mut ctx_blog));
    assert_eq!(
        get_resp_header(&ctx_blog, HEADER_X_CANONICAL_SOURCE).as_deref(),
        Some(SOURCE_PATH_RULE)
    );
    let mut ctx_blogger: Context = make_context("example.com", "/blogger/post", 200);
    let _: Status = engine.evaluate_request(&mut ctx_blogger);
    assert!(engine.apply_response(&mut ctx_blogger));
    assert_eq!(
        get_resp_header(&ctx_blogger, HEADER_X_CANONICAL_SOURCE).as_deref(),
        Some(SOURCE_DEFAULT)
    );
    let mut ctx_audit: Context = make_context("example.com", "/audit-pin", 200);
    let _: Status = engine.evaluate_request(&mut ctx_audit);
    assert!(!engine.apply_response(&mut ctx_audit));
    assert!(get_resp_header(&ctx_audit, HEADER_LINK).is_none());
    assert_eq!(
        get_resp_header(&ctx_audit, HEADER_X_CANONICAL_SOURCE).as_deref(),
        Some(SOURCE_AUDIT_ONLY)
    );
    let mut ctx_skip: Context = make_context("example.com", "/skip-me", 200);
    let _: Status = engine.evaluate_request(&mut ctx_skip);
    assert!(!engine.apply_response(&mut ctx_skip));
    assert!(engine.metrics().get_path_rule_matches() >= 4);
    let mut root_excl_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    root_excl_cfg.set_excluded_paths(vec!["/".to_owned()]);
    let root_excl_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(root_excl_cfg).unwrap();
    let mut ctx_re: Context = make_context("example.com", "/", 200);
    let _: Status = root_excl_eng.evaluate_request(&mut ctx_re);
    assert!(!root_excl_eng.apply_response(&mut ctx_re));
    let mut root_pref_excl_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    root_pref_excl_cfg.set_excluded_prefixes(vec!["/".to_owned()]);
    let root_pref_excl_eng: LinkCanonicalEngine =
        LinkCanonicalEngine::new(root_pref_excl_cfg).unwrap();
    let mut ctx_rpe: Context = make_context("example.com", "/any", 200);
    let _: Status = root_pref_excl_eng.evaluate_request(&mut ctx_rpe);
    assert!(!root_pref_excl_eng.apply_response(&mut ctx_rpe));
    let mut root_pref_rule_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    let mut catch_all_pol: LinkCanonicalPolicy = LinkCanonicalPolicy::default();
    catch_all_pol.set_canonical_host(Some("catch.example.com".to_owned()));
    root_pref_rule_cfg.set_path_rules(vec![LinkCanonicalPathRule::prefix("/", catch_all_pol)]);
    let root_pref_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(root_pref_rule_cfg).unwrap();
    let mut ctx_rpr_root: Context = make_context("example.com", "/", 200);
    let _: Status = root_pref_eng.evaluate_request(&mut ctx_rpr_root);
    assert!(root_pref_eng.apply_response(&mut ctx_rpr_root));
    let mut ctx_rpr_sub: Context = make_context("example.com", "/anything", 200);
    let _: Status = root_pref_eng.evaluate_request(&mut ctx_rpr_sub);
    assert!(root_pref_eng.apply_response(&mut ctx_rpr_sub));
    let mut root_default_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    root_default_cfg.set_excluded_paths(vec!["/other".to_owned()]);
    let root_default_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(root_default_cfg).unwrap();
    let mut ctx_rd: Context = make_context("example.com", "/", 200);
    let _: Status = root_default_eng.evaluate_request(&mut ctx_rd);
    assert!(root_default_eng.apply_response(&mut ctx_rd));
}

#[test]
fn status_content_type_and_link_merging_and_large_headers() {
    assert_eq!(classify_content_type(b"text/html"), 1);
    assert_eq!(classify_content_type(b"  TEXT/HTML; charset=utf-8"), 1);
    assert_eq!(classify_content_type(b"text/html "), 1);
    assert_eq!(classify_content_type(b"text/html\t"), 1);
    assert_eq!(classify_content_type(b"text/htmlx"), 0);
    assert_eq!(classify_content_type(b"application/xhtml+xml"), 1);
    assert_eq!(
        classify_content_type(b"application/xhtml+xml; charset=utf-8"),
        1
    );
    assert_eq!(classify_content_type(b"application/xhtml+xmlx"), 0);
    assert_eq!(classify_content_type(b"application/pdf"), 2);
    assert_eq!(classify_content_type(b"application/msword"), 2);
    assert_eq!(
        classify_content_type(
            b"application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        ),
        2
    );
    assert_eq!(classify_content_type(b"application/json"), 0);
    assert_eq!(classify_content_type(b"short"), 0);
    assert!(!link_header_has_canonical_rel(""));
    assert!(!link_header_has_canonical_rel(" ,  "));
    assert!(link_header_has_canonical_rel(concat!(
        "<https:",
        "//",
        "a.example/x>; rel=\"canonical\""
    )));
    assert!(link_header_has_canonical_rel(concat!(
        "<https:",
        "//",
        "a.example/x>; rel=canonical"
    )));
    assert!(link_header_has_canonical_rel(concat!(
        "<https:",
        "//",
        "a.example/x>; title=\"a;b,c\"; rel=\"alternate canonical\""
    )));
    assert!(!link_header_has_canonical_rel(concat!(
        "<https:",
        "//",
        "a.example/x>; rel=\"preload\"; as=script, <https:",
        "//",
        "a.example/y>; flag"
    )));
    assert!(!link_header_has_canonical_rel(concat!(
        "<https:",
        "//",
        "a.example/unclosed"
    )));
    assert!(link_header_has_canonical_rel(concat!(
        "<https:",
        "//",
        "a.example/x>; rel=\"canonical"
    )));
    let non_html_cfg: LinkCanonicalConfig =
        LinkCanonicalConfig::from_preset(LinkCanonicalPreset::NonHtmlAssetsOnly);
    let non_html_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(non_html_cfg).unwrap();
    let mut ctx_html: Context = make_context("example.com", "/page", 200);
    set_resp_header(
        &mut ctx_html,
        HEADER_CONTENT_TYPE,
        "text/html; charset=utf-8",
    );
    let _: Status = non_html_eng.evaluate_request(&mut ctx_html);
    assert!(!non_html_eng.apply_response(&mut ctx_html));
    assert!(
        LinkCanonicalPlugin::get_summary(&ctx_html)
            .unwrap()
            .get_skipped_content_type()
    );
    let mut ctx_pdf: Context = make_context("example.com", "/whitepaper.pdf", 200);
    set_resp_header(&mut ctx_pdf, HEADER_CONTENT_TYPE, "application/pdf");
    let _: Status = non_html_eng.evaluate_request(&mut ctx_pdf);
    assert!(non_html_eng.apply_response(&mut ctx_pdf));
    let mut docs_only_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    docs_only_cfg
        .get_mut_default_policy()
        .set_content_type_filter(LinkCanonicalContentTypeFilter::HtmlAndDocs);
    let docs_only_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(docs_only_cfg).unwrap();
    let mut ctx_json: Context = make_context("example.com", "/api", 200);
    set_resp_header(&mut ctx_json, HEADER_CONTENT_TYPE, "application/json");
    let _: Status = docs_only_eng.evaluate_request(&mut ctx_json);
    assert!(!docs_only_eng.apply_response(&mut ctx_json));
    let mut ctx_doc: Context = make_context("example.com", "/doc.pdf", 200);
    set_resp_header(&mut ctx_doc, HEADER_CONTENT_TYPE, "application/pdf");
    let _: Status = docs_only_eng.evaluate_request(&mut ctx_doc);
    assert!(docs_only_eng.apply_response(&mut ctx_doc));
    let mut ctx_404: Context = make_context("example.com", "/missing", 404);
    let _: Status = docs_only_eng.evaluate_request(&mut ctx_404);
    assert!(!docs_only_eng.apply_response(&mut ctx_404));
    assert!(
        LinkCanonicalPlugin::get_summary(&ctx_404)
            .unwrap()
            .get_skipped_status()
    );
    let mut ctx_100: Context = make_context("example.com", "/early", 103);
    let _: Status = docs_only_eng.evaluate_request(&mut ctx_100);
    assert!(!docs_only_eng.apply_response(&mut ctx_100));
    let merge_eng: LinkCanonicalEngine =
        LinkCanonicalEngine::new(LinkCanonicalConfig::default()).unwrap();
    let mut ctx_merge: Context = make_context("example.com", "/app", 200);
    set_resp_header(
        &mut ctx_merge,
        HEADER_LINK,
        "</app.css>; rel=preload; as=style",
    );
    let _: Option<VecDeque<String>> = ctx_merge
        .get_mut_response()
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    let _: Status = merge_eng.evaluate_request(&mut ctx_merge);
    assert!(merge_eng.apply_response(&mut ctx_merge));
    let merged_val: String = get_resp_header(&ctx_merge, HEADER_LINK).unwrap();
    assert!(merged_val.contains("</app.css>; rel=preload; as=style, "));
    assert!(merged_val.contains(LINK_REL_CANONICAL_SUFFIX));
    assert!(
        LinkCanonicalPlugin::get_summary(&ctx_merge)
            .unwrap()
            .get_merged_existing_link()
    );
    assert_eq!(merge_eng.metrics().get_existing_links_merged(), 1);
    let mut ctx_existing_can: Context = make_context("example.com", "/app", 200);
    let existing_can: String = format!(
        "<{}{LINK_REL_CANONICAL_SUFFIX}",
        concat!("https:", "//", "custom.example.com/override")
    );
    set_resp_header(&mut ctx_existing_can, HEADER_LINK, &existing_can);
    let _: Status = merge_eng.evaluate_request(&mut ctx_existing_can);
    assert!(!merge_eng.apply_response(&mut ctx_existing_can));
    assert!(
        LinkCanonicalPlugin::get_summary(&ctx_existing_can)
            .unwrap()
            .get_skipped_existing_canonical()
    );
    let mut overwrite_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    overwrite_cfg
        .get_mut_default_policy()
        .set_overwrite_existing(true);
    let overwrite_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(overwrite_cfg).unwrap();
    let mut ctx_ow: Context = make_context("example.com", "/app", 200);
    set_resp_header(&mut ctx_ow, HEADER_LINK, &existing_can);
    let _: Status = overwrite_eng.evaluate_request(&mut ctx_ow);
    assert!(overwrite_eng.apply_response(&mut ctx_ow));
    assert_eq!(overwrite_eng.metrics().get_existing_links_overwritten(), 1);
    let mut ctx_same: Context = make_context("example.com", "/app", 200);
    let same_link: String = format!(
        "<{}{LINK_REL_CANONICAL_SUFFIX}",
        concat!("https:", "//", "example.com/app")
    );
    set_resp_header(&mut ctx_same, HEADER_LINK, &same_link);
    let _: Status = overwrite_eng.evaluate_request(&mut ctx_same);
    assert!(overwrite_eng.apply_response(&mut ctx_same));
    let mut ctx_large: Context = make_context("example.com", "/large", 200);
    for idx in 0..20usize {
        set_resp_header(&mut ctx_large, &format!("x-extra-{idx}"), "1");
    }
    set_resp_header(&mut ctx_large, HEADER_CONTENT_TYPE, "text/html");
    set_resp_header(&mut ctx_large, HEADER_LINK, "</a.js>; rel=preload");
    let _: Status = docs_only_eng.evaluate_request(&mut ctx_large);
    assert!(docs_only_eng.apply_response(&mut ctx_large));
    let mut headers_fallback: ResponseHeaders = ResponseHeaders::default();
    merge_link_header_in_place(&mut headers_fallback, &same_link);
    assert_eq!(
        headers_fallback
            .get(HEADER_LINK)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some(same_link.as_str())
    );
    let mut ctx_large_can: Context = make_context("example.com", "/large2", 200);
    for idx in 0..20usize {
        set_resp_header(&mut ctx_large_can, &format!("x-extra-{idx}"), "1");
    }
    set_resp_header(&mut ctx_large_can, HEADER_CONTENT_TYPE, "text/html");
    set_resp_header(&mut ctx_large_can, HEADER_LINK, &existing_can);
    let _: Status = docs_only_eng.evaluate_request(&mut ctx_large_can);
    assert!(!docs_only_eng.apply_response(&mut ctx_large_can));
}

#[test]
fn response_without_request_hook_and_audit_only_preset() {
    let audit_cfg: LinkCanonicalConfig =
        LinkCanonicalConfig::from_preset(LinkCanonicalPreset::AuditOnly);
    let audit_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(audit_cfg).unwrap();
    let mut ctx_a: Context = make_context("example.com", "/page", 200);
    assert!(!audit_eng.apply_response(&mut ctx_a));
    assert!(get_resp_header(&ctx_a, HEADER_LINK).is_none());
    assert_eq!(
        get_resp_header(&ctx_a, HEADER_X_CANONICAL_SOURCE).as_deref(),
        Some(SOURCE_AUDIT_ONLY)
    );
    assert_eq!(audit_eng.metrics().get_responses_audit_only(), 1);
    let mut audit_no_src_cfg: LinkCanonicalConfig =
        LinkCanonicalConfig::from_preset(LinkCanonicalPreset::AuditOnly);
    audit_no_src_cfg.set_emit_source_header(false);
    let audit_no_src_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(audit_no_src_cfg).unwrap();
    let mut ctx_ans: Context = make_context("example.com", "/page", 200);
    let _: Status = audit_no_src_eng.evaluate_request(&mut ctx_ans);
    assert!(!audit_no_src_eng.apply_response(&mut ctx_ans));
    assert!(get_resp_header(&ctx_ans, HEADER_X_CANONICAL_SOURCE).is_none());
    let mut rule_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    let mut exp_pol: LinkCanonicalPolicy = LinkCanonicalPolicy::default();
    exp_pol.set_explicit_canonical_url(Some(
        concat!("https:", "//", "pin.example.com/x").to_owned(),
    ));
    let mut exp_audit_pol: LinkCanonicalPolicy = exp_pol.clone();
    exp_audit_pol.set_audit_only(true);
    let mut host_pol: LinkCanonicalPolicy = LinkCanonicalPolicy::default();
    host_pol.set_canonical_host(Some("rule.example.com".to_owned()));
    rule_cfg.set_path_rules(vec![
        LinkCanonicalPathRule::exact("/pin", exp_pol),
        LinkCanonicalPathRule::exact("/pin-audit", exp_audit_pol),
        LinkCanonicalPathRule::exact("/rule", host_pol),
        LinkCanonicalPathRule::exact("/bypass", LinkCanonicalPolicy::bypassed()),
    ]);
    let rule_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(rule_cfg).unwrap();
    let mut ctx_pin: Context = make_context("example.com", "/pin", 200);
    assert!(rule_eng.apply_response(&mut ctx_pin));
    let mut ctx_pin_a: Context = make_context("example.com", "/pin-audit", 200);
    assert!(!rule_eng.apply_response(&mut ctx_pin_a));
    let mut ctx_rule: Context = make_context("example.com", "/rule", 200);
    assert!(rule_eng.apply_response(&mut ctx_rule));
    let mut ctx_byp: Context = make_context("example.com", "/bypass", 200);
    assert!(!rule_eng.apply_response(&mut ctx_byp));
    let mut ctx_def: Context = make_context("example.com", "/default", 200);
    assert!(rule_eng.apply_response(&mut ctx_def));
    let mut ctx_bad: Context = make_context("example.com", "/bad\r\n", 200);
    assert!(!rule_eng.apply_response(&mut ctx_bad));
    let mut ctx_404_nosum: Context = make_context("example.com", "/default", 404);
    assert!(!rule_eng.apply_response(&mut ctx_404_nosum));
    let non_html_nosum_cfg: LinkCanonicalConfig =
        LinkCanonicalConfig::from_preset(LinkCanonicalPreset::NonHtmlAssetsOnly);
    let non_html_nosum_eng: LinkCanonicalEngine =
        LinkCanonicalEngine::new(non_html_nosum_cfg).unwrap();
    let mut ctx_html_nosum: Context = make_context("example.com", "/default", 200);
    set_resp_header(&mut ctx_html_nosum, HEADER_CONTENT_TYPE, "text/html");
    assert!(!non_html_nosum_eng.apply_response(&mut ctx_html_nosum));
    let mut ctx_exist_nosum: Context = make_context("example.com", "/default", 200);
    set_resp_header(
        &mut ctx_exist_nosum,
        HEADER_LINK,
        concat!("<https:", "//", "other.example/x>; rel=\"canonical\""),
    );
    assert!(!rule_eng.apply_response(&mut ctx_exist_nosum));
}

#[tokio::test]
async fn global_plugin_lifecycle_hooks_and_manual_overrides() {
    let mut stream: Stream = make_stream();
    let mut ctx_before: Context = make_context("example.com", "/pre", 200);
    assert!(LinkCanonicalPlugin::engine().is_none());
    assert_eq!(
        LinkCanonicalRequestHook::try_handle_sync(&mut stream, &mut ctx_before),
        Some(Status::Continue)
    );
    assert_eq!(
        LinkCanonicalResponseHook::try_handle_sync(&mut stream, &mut ctx_before),
        Some(Status::Continue)
    );
    let req_hook_pre: LinkCanonicalRequestHook =
        LinkCanonicalRequestHook::new(&mut stream, &mut ctx_before).await;
    assert_eq!(
        req_hook_pre.handle(&mut stream, &mut ctx_before).await,
        Status::Continue
    );
    let resp_hook_pre: LinkCanonicalResponseHook =
        LinkCanonicalResponseHook::new(&mut stream, &mut ctx_before).await;
    assert_eq!(
        resp_hook_pre.handle(&mut stream, &mut ctx_before).await,
        Status::Continue
    );
    assert!(get_resp_header(&ctx_before, HEADER_LINK).is_none());
    let mut cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    cfg.set_emit_source_header(true);
    let engine: LinkCanonicalEngine = LinkCanonicalPlugin::init(cfg.clone()).unwrap();
    assert!(LinkCanonicalPlugin::engine().is_some());
    assert_eq!(
        LinkCanonicalPlugin::init(cfg).unwrap_err(),
        LinkCanonicalError::AlreadyInitialized
    );
    let mut ctx: Context = make_context("example.com", "/article/", 200);
    assert_eq!(
        LinkCanonicalRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        LinkCanonicalResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let expected: String = format!(
        "<{}{LINK_REL_CANONICAL_SUFFIX}",
        concat!("https:", "//", "example.com/article")
    );
    assert_eq!(
        get_resp_header(&ctx, HEADER_LINK).as_deref(),
        Some(expected.as_str())
    );
    let manual_url: String = concat!("https:", "//", "canonical.example.com/manual").to_owned();
    assert!(LinkCanonicalPlugin::override_url_for_request(&mut ctx, "bad-url").is_err());
    LinkCanonicalPlugin::override_url_for_request(&mut ctx, &manual_url).unwrap();
    let _: Option<VecDeque<String>> = ctx.get_mut_response().get_mut_headers().remove(HEADER_LINK);
    let resp_hook: LinkCanonicalResponseHook =
        LinkCanonicalResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let expected_manual: String = format!("<{manual_url}{LINK_REL_CANONICAL_SUFFIX}");
    assert_eq!(
        get_resp_header(&ctx, HEADER_LINK).as_deref(),
        Some(expected_manual.as_str())
    );
    assert_eq!(
        get_resp_header(&ctx, HEADER_X_CANONICAL_SOURCE).as_deref(),
        Some(SOURCE_MANUAL_OVERRIDE)
    );
    LinkCanonicalPlugin::bypass_for_request(&mut ctx);
    let _: Option<VecDeque<String>> = ctx.get_mut_response().get_mut_headers().remove(HEADER_LINK);
    assert_eq!(
        LinkCanonicalResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert!(get_resp_header(&ctx, HEADER_LINK).is_none());
    let req_hook: LinkCanonicalRequestHook =
        LinkCanonicalRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    assert!(engine.metrics().get_total_requests() >= 2);
}

#[test]
fn branch_coverage_edge_cases() {
    let mut only_excl_pref_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    only_excl_pref_cfg.set_excluded_prefixes(vec!["/only-excl-pref".to_owned()]);
    let only_excl_pref_eng: LinkCanonicalEngine =
        LinkCanonicalEngine::new(only_excl_pref_cfg).unwrap();
    let mut ctx_oep: Context = make_context("example.com", "/home", 200);
    let _: Status = only_excl_pref_eng.evaluate_request(&mut ctx_oep);
    assert!(only_excl_pref_eng.apply_response(&mut ctx_oep));
    let mut only_root_exact_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    only_root_exact_cfg.set_path_rules(vec![LinkCanonicalPathRule::exact(
        "/",
        LinkCanonicalPolicy::default(),
    )]);
    let only_root_exact_eng: LinkCanonicalEngine =
        LinkCanonicalEngine::new(only_root_exact_cfg).unwrap();
    let mut ctx_ore: Context = make_context("example.com", "/", 200);
    let _: Status = only_root_exact_eng.evaluate_request(&mut ctx_ore);
    assert!(only_root_exact_eng.apply_response(&mut ctx_ore));
    let mut only_exact_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    only_exact_cfg.set_path_rules(vec![LinkCanonicalPathRule::exact(
        "/only-exact",
        LinkCanonicalPolicy::default(),
    )]);
    let only_exact_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(only_exact_cfg).unwrap();
    let mut ctx_oe_miss: Context = make_context("example.com", "/other-exact", 200);
    let _: Status = only_exact_eng.evaluate_request(&mut ctx_oe_miss);
    assert!(only_exact_eng.apply_response(&mut ctx_oe_miss));
    let mut only_pref_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    only_pref_cfg.set_path_rules(vec![LinkCanonicalPathRule::prefix(
        "/only-prefix",
        LinkCanonicalPolicy::default(),
    )]);
    let only_pref_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(only_pref_cfg).unwrap();
    let mut ctx_op: Context = make_context("example.com", "/only-prefix/item", 200);
    let _: Status = only_pref_eng.evaluate_request(&mut ctx_op);
    assert!(only_pref_eng.apply_response(&mut ctx_op));
    let mut excl_mask_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    excl_mask_cfg.set_excluded_paths(vec!["/health".to_owned()]);
    let excl_mask_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(excl_mask_cfg).unwrap();
    let mut ctx_em_miss: Context = make_context("example.com", "/home", 200);
    let _: Status = excl_mask_eng.evaluate_request(&mut ctx_em_miss);
    assert!(excl_mask_eng.apply_response(&mut ctx_em_miss));
    let mut ctx_empty_sum: Context = make_context("example.com", "/empty-sum", 200);
    set_context_attr_reusing_slot(
        &mut ctx_empty_sum,
        ATTR_MAP_KEY_SUMMARY,
        Arc::new(LinkCanonicalSummary::default()),
    );
    assert!(!excl_mask_eng.apply_response(&mut ctx_empty_sum));
    assert!(!segment_prefix_matches("/b", "/blog"));
    assert!(segment_prefix_matches("/blog", "/blog"));
    assert!(segment_prefix_matches("/blog/1", "/blog"));
    assert!(!segment_prefix_matches("/blogx", "/blog"));
    let mut base_heap_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    base_heap_cfg.get_mut_default_policy().set_base_origin(Some(
        concat!("https:", "//", "origin.example.com").to_owned(),
    ));
    base_heap_cfg
        .get_mut_default_policy()
        .set_query_param_mode(QueryParamMode::PreserveAll);
    let base_heap_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(base_heap_cfg).unwrap();
    let mut ctx_bh: Context = make_context("ignored.example.com", "/search", 200);
    add_query(&mut ctx_bh, "a", Some("1"));
    add_query(&mut ctx_bh, "zflag", None);
    let _: Status = base_heap_eng.evaluate_request(&mut ctx_bh);
    assert!(base_heap_eng.apply_response(&mut ctx_bh));
    let mut append_short_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    append_short_cfg
        .get_mut_default_policy()
        .set_trailing_slash_mode(TrailingSlashMode::Append);
    let append_short_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(append_short_cfg).unwrap();
    let mut ctx_as: Context = make_context("example.com", "/short", 200);
    let _: Status = append_short_eng.evaluate_request(&mut ctx_as);
    assert!(append_short_eng.apply_response(&mut ctx_as));
    let expected_as: String = format!(
        "<{}{LINK_REL_CANONICAL_SUFFIX}",
        concat!("https:", "//", "example.com/short/")
    );
    assert_eq!(
        get_resp_header(&ctx_as, HEADER_LINK).as_deref(),
        Some(expected_as.as_str())
    );
    let expected_bh: String = format!(
        "<{}{LINK_REL_CANONICAL_SUFFIX}",
        concat!("https:", "//", "origin.example.com/search?a=1&zflag")
    );
    assert_eq!(
        get_resp_header(&ctx_bh, HEADER_LINK).as_deref(),
        Some(expected_bh.as_str())
    );
    assert_eq!(classify_content_type(b"text/htmx"), 0);
    assert_eq!(classify_content_type(b"application/pdf "), 2);
    assert_eq!(classify_content_type(b"application/pdf\t"), 2);
    assert_eq!(classify_content_type(b"application/pdf; version=1"), 2);
    assert_eq!(classify_content_type(b"application/pdfx"), 0);
    assert_eq!(
        classify_content_type(b"application/vnd.custom-long-vendor-media-type-value"),
        0
    );
    assert!(link_header_has_canonical_rel("rel=canonical"));
    assert!(!link_header_has_canonical_rel("foo=bar"));
    assert!(!link_header_has_canonical_rel(concat!(
        "<https:",
        "//",
        "a.example/x>; rel=alternate"
    )));
    assert!(!link_header_has_canonical_rel("<unclosed,still-inside"));
    let mut small_hdrs: ResponseHeaders = ResponseHeaders::default();
    let mut d1: VecDeque<String> = VecDeque::new();
    d1.push_back("1".to_owned());
    let _: Option<VecDeque<String>> = small_hdrs.insert("x-id".to_owned(), d1);
    let mut d2: VecDeque<String> = VecDeque::new();
    d2.push_back("v".to_owned());
    let _: Option<VecDeque<String>> = small_hdrs.insert("x-custom-hdr".to_owned(), d2);
    assert_eq!(
        inspect_response_link_headers(&small_hdrs, true, true),
        (false, false, 0)
    );
    assert_eq!(
        inspect_response_link_headers(&small_hdrs, false, false),
        (false, false, 0)
    );
    let mut large_hdrs: ResponseHeaders = ResponseHeaders::default();
    for idx in 0..20usize {
        let mut d: VecDeque<String> = VecDeque::new();
        d.push_back("1".to_owned());
        let _: Option<VecDeque<String>> = large_hdrs.insert(format!("x-extra-{idx}"), d);
    }
    assert_eq!(
        inspect_response_link_headers(&large_hdrs, true, true),
        (false, false, 0)
    );
    let _: Option<VecDeque<String>> = large_hdrs.insert(HEADER_LINK.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> =
        large_hdrs.insert(HEADER_CONTENT_TYPE.to_owned(), VecDeque::new());
    assert_eq!(
        inspect_response_link_headers(&large_hdrs, true, true),
        (false, false, 0)
    );
    let mut d_link: VecDeque<String> = VecDeque::new();
    d_link.push_back(concat!("<https:", "//", "a.example/x>; rel=\"canonical\"").to_owned());
    let _: Option<VecDeque<String>> = large_hdrs.insert(HEADER_LINK.to_owned(), d_link);
    assert_eq!(
        inspect_response_link_headers(&large_hdrs, false, false),
        (true, false, 0)
    );
    let mut multi_hdrs: ResponseHeaders = ResponseHeaders::default();
    let mut d_multi: VecDeque<String> = VecDeque::new();
    d_multi.push_back("first".to_owned());
    d_multi.push_back("second".to_owned());
    let _: Option<VecDeque<String>> = multi_hdrs.insert(HEADER_LINK.to_owned(), d_multi);
    set_response_header_in_place(&mut multi_hdrs, HEADER_LINK, "replaced");
    assert_eq!(
        multi_hdrs
            .get(HEADER_LINK)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("replaced")
    );
    let mut empty_link_hdrs: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> =
        empty_link_hdrs.insert(HEADER_LINK.to_owned(), VecDeque::new());
    merge_link_header_in_place(&mut empty_link_hdrs, "fresh-entry");
    assert_eq!(
        empty_link_hdrs
            .get(HEADER_LINK)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("fresh-entry")
    );

    assert_eq!(normalize_request_path(""), ROOT_PATH);
    let param_filter: CompiledParamFilter =
        compile_param_filter(&["id".to_owned(), "utm_*".to_owned()]).unwrap();
    assert!(!param_filter.matches(""));
    assert!(!param_filter.matches("ix"));
    assert!(!param_filter.matches("uother"));
    assert!(param_filter.matches("ID"));
    assert!(!param_filter.matches("IX"));
    assert!(param_filter.matches("UTM_SOURCE"));
    assert!(!param_filter.matches("UOTHER"));
    let long_upper_match: String = format!("UTM_{}", "A".repeat(140));
    assert!(param_filter.matches(&long_upper_match));
    let long_upper_miss: String = format!("UOTHER_{}", "A".repeat(140));
    assert!(!param_filter.matches(&long_upper_miss));

    let mut excl_and_rule_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    excl_and_rule_cfg.set_excluded_paths(vec!["/healthz".to_owned()]);
    excl_and_rule_cfg.set_path_rules(vec![LinkCanonicalPathRule::exact(
        "/product",
        LinkCanonicalPolicy::default(),
    )]);
    let ear_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(excl_and_rule_cfg).unwrap();
    let mut ctx_m1: Context = make_context("example.com", "/otherxx", 200);
    let _: Status = ear_eng.evaluate_request(&mut ctx_m1);
    let mut ctx_m2: Context = make_context("example.com", "/headers", 200);
    let _: Status = ear_eng.evaluate_request(&mut ctx_m2);
    let mut ctx_m3: Context = make_context("example.com", "/profile", 200);
    let _: Status = ear_eng.evaluate_request(&mut ctx_m3);

    let long_path: String = format!("/{}", "a".repeat(600));
    let mut long_ctx: Context = make_context("example.com", &long_path, 200);
    let def_eng: LinkCanonicalEngine =
        LinkCanonicalEngine::new(LinkCanonicalConfig::default()).unwrap();
    let _: Status = def_eng.evaluate_request(&mut long_ctx);
    assert!(def_eng.apply_response(&mut long_ctx));
    let mut long_nosum_ctx: Context = make_context("example.com", &long_path, 200);
    assert!(def_eng.apply_response(&mut long_nosum_ctx));

    let mut long_exp_pol: LinkCanonicalPolicy = LinkCanonicalPolicy::default();
    long_exp_pol.set_explicit_canonical_url(Some(format!(
        "{}{}",
        concat!("https:", "//", "example.com/"),
        "b".repeat(600)
    )));
    let mut long_exp_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    long_exp_cfg.set_default_policy(long_exp_pol);
    let long_exp_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(long_exp_cfg).unwrap();
    let mut long_exp_ctx: Context = make_context("example.com", "/x", 200);
    assert!(long_exp_eng.apply_response(&mut long_exp_ctx));

    let mut q_overflow_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    q_overflow_cfg
        .get_mut_default_policy()
        .set_query_param_mode(QueryParamMode::StripDenylist(vec!["utm_*".to_owned()]));
    let q_ov_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(q_overflow_cfg).unwrap();
    let mut ctx_bad_drop_q: Context = make_context("example.com", "/ok", 200);
    add_query(&mut ctx_bad_drop_q, "utm_\r\nbad", Some("1"));
    let _: Status = q_ov_eng.evaluate_request(&mut ctx_bad_drop_q);
    assert!(!q_ov_eng.apply_response(&mut ctx_bad_drop_q));
    let mut ctx_bad_key_q: Context = make_context("example.com", "/ok", 200);
    add_query(&mut ctx_bad_key_q, "k bad", Some("1"));
    let _: Status = q_ov_eng.evaluate_request(&mut ctx_bad_key_q);
    assert!(q_ov_eng.apply_response(&mut ctx_bad_key_q));
    let mut ctx_bad_val_q: Context = make_context("example.com", "/ok", 200);
    add_query(&mut ctx_bad_val_q, "k", Some("v bad"));
    let _: Status = q_ov_eng.evaluate_request(&mut ctx_bad_val_q);
    assert!(q_ov_eng.apply_response(&mut ctx_bad_val_q));
    let mut ctx_q_long: Context = make_context("example.com", "/ok", 200);
    add_query(&mut ctx_q_long, "k", Some(&"v".repeat(520)));
    let _: Status = q_ov_eng.evaluate_request(&mut ctx_q_long);
    assert!(q_ov_eng.apply_response(&mut ctx_q_long));
    let mut ctx_q_many: Context = make_context("example.com", "/ok", 200);
    for i in 0..18usize {
        add_query(&mut ctx_q_many, &format!("p{i:02}"), Some("1"));
    }
    let _: Status = q_ov_eng.evaluate_request(&mut ctx_q_many);
    assert!(q_ov_eng.apply_response(&mut ctx_q_many));

    let mut shared_sum_ctx: Context = make_context("example.com", "/ka", 200);
    shared_sum_ctx.set_attribute("unrelated_key", 1u8);
    let _: Status = def_eng.evaluate_request(&mut shared_sum_ctx);
    let shared_arc: ArcAnySendSync = Arc::clone(
        shared_sum_ctx
            .get_attributes()
            .get(ATTR_MAP_KEY_SUMMARY)
            .unwrap(),
    );
    let _: Status = def_eng.evaluate_request(&mut shared_sum_ctx);
    drop(shared_arc);
    let mut large_attr_ctx: Context = make_context("example.com", "/ka2", 200);
    for i in 0..20usize {
        large_attr_ctx.set_attribute(format!("la_{i}"), i);
    }
    assert!(get_summary_ref(&large_attr_ctx).is_none());
    let _: Status = def_eng.evaluate_request(&mut large_attr_ctx);
    assert!(get_summary_ref(&large_attr_ctx).is_some());
    let _: Status = def_eng.evaluate_request(&mut large_attr_ctx);
    set_context_attr_reusing_slot(
        &mut large_attr_ctx,
        ATTR_MAP_KEY_SUMMARY,
        Arc::new(LinkCanonicalSummary::default()),
    );
    set_context_attr_reusing_slot(
        &mut large_attr_ctx,
        "External(\"other_fresh_key\")",
        Arc::new(1u8),
    );
    let mut small_attr_other: Context = Context::default();
    small_attr_other.set_attribute("unrelated", 1u8);
    set_context_attr_reusing_slot(
        &mut small_attr_other,
        ATTR_MAP_KEY_SUMMARY,
        Arc::new(LinkCanonicalSummary::default()),
    );
    let mut push_buf: Vec<u8> = Vec::new();
    let mut san: bool = false;
    push_sanitized_url_bytes(&mut push_buf, b"clean", false, &mut san);
    assert!(!san);
    assert_eq!(push_buf, b"clean");

    let mut slow_cold_cfg: LinkCanonicalConfig = LinkCanonicalConfig::default();
    slow_cold_cfg.set_excluded_prefixes(vec!["/ex1".to_owned(), "/ex-longer".to_owned()]);
    slow_cold_cfg
        .get_mut_default_policy()
        .set_base_origin(Some(concat!("https:", "//", "slow.example.com").to_owned()));
    slow_cold_cfg
        .get_mut_default_policy()
        .set_trailing_slash_mode(TrailingSlashMode::Append);
    slow_cold_cfg
        .get_mut_default_policy()
        .set_query_param_mode(QueryParamMode::KeepAllowlist(vec![
            "a".to_owned(),
            "b".to_owned(),
        ]));
    let slow_cold_eng: LinkCanonicalEngine = LinkCanonicalEngine::new(slow_cold_cfg).unwrap();
    let mut slow_ctx: Context = make_context("ignored.example.com", "/bad path", 200);
    add_query(&mut slow_ctx, "a", None);
    add_query(&mut slow_ctx, "b", None);
    add_query(&mut slow_ctx, "drop_me", Some("1"));
    let _: Status = slow_cold_eng.evaluate_request(&mut slow_ctx);
    assert!(slow_cold_eng.apply_response(&mut slow_ctx));

    let mut big_set_hdrs: ResponseHeaders = ResponseHeaders::default();
    for i in 0..20usize {
        big_set_hdrs.insert(format!("x-s-{i}"), VecDeque::from(["1".to_owned()]));
    }
    set_response_header_in_place(&mut big_set_hdrs, HEADER_LINK, "v1");
    set_response_header_in_place(&mut big_set_hdrs, HEADER_LINK, "v2");
    let mut small_merge_other: ResponseHeaders = ResponseHeaders::default();
    small_merge_other.insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    merge_link_header_in_place(&mut small_merge_other, "v1");
    let mut small_get_other: Context = Context::default();
    small_get_other.set_attribute("unrelated", 1u8);
    assert!(get_summary_ref(&small_get_other).is_none());
}
