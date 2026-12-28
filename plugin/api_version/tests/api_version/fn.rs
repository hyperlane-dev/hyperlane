use super::*;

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

async fn read_all_response(mut client: TcpStream, stream: Stream) -> String {
    drop(stream);
    let mut buf: Vec<u8> = Vec::new();
    let _: usize = client.read_to_end(&mut buf).await.unwrap();
    String::from_utf8(buf).unwrap()
}

fn make_ctx(method: Method, path: &str, version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method);
    req.set_path(path.to_owned());
    req.set_version(version);
    ctx
}

fn add_req_header(ctx: &mut Context, name: &str, value: &str) {
    ctx.get_mut_request()
        .get_mut_headers()
        .entry(name.to_owned())
        .or_default()
        .push_back(value.to_owned());
}

fn add_req_query(ctx: &mut Context, name: &str, value: &str) {
    ctx.get_mut_request()
        .get_mut_querys()
        .entry(name.to_owned())
        .or_default()
        .push_back(value.to_owned());
}

fn first_resp_header(ctx: &Context, name: &str) -> Option<String> {
    ctx.get_response()
        .get_headers()
        .get(name)
        .and_then(|vals: &VecDeque<String>| vals.front().cloned())
}

fn sample_config() -> ApiVersionConfig {
    ApiVersionConfig::default()
        .with_mode(ApiVersionMode::Enforce)
        .with_strategies(vec![
            VersionSource::PathPrefix,
            VersionSource::Header,
            VersionSource::AcceptMediaType,
            VersionSource::QueryParam,
            VersionSource::DefaultFallback,
        ])
        .with_vendor_prefix("application/vnd.acme.")
        .with_strip_version_prefix(true)
        .with_policy(
            ApiVersionPolicy::new(
                "v1",
                VersionLifecycle::Deprecated {
                    deprecation_ts: Some(1_735_689_600),
                    sunset_http_date: Some("Wed, 31 Dec 2026 23:59:59 GMT".to_owned()),
                    successor_link: Some("https://api.example.com/v2".to_owned()),
                },
            )
            .with_alias("1")
            .with_aliases(["1.0"]),
        )
        .with_policy(ApiVersionPolicy::new("v2", VersionLifecycle::Active).with_alias("2"))
        .with_policy(ApiVersionPolicy::new(
            "v0",
            VersionLifecycle::Sunset {
                sunset_http_date: Some("Mon, 01 Jan 2024 00:00:00 GMT".to_owned()),
                successor_link: Some("https://api.example.com/v2".to_owned()),
            },
        ))
        .with_exempt_path("/healthz")
        .with_exempt_prefix("/internal")
}

#[test]
fn helpers_simd_swar_methods_paths_and_errors_full_coverage() {
    assert_eq!(method_to_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_to_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_to_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_to_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(method_to_bit(&Method::Connect), METHOD_BIT_CONNECT);
    assert_eq!(method_to_bit(&Method::Trace), METHOD_BIT_TRACE);
    assert_eq!(
        method_to_bit(&Method::Unknown("PURGE".to_owned())),
        METHOD_BIT_OTHER
    );
    assert!(!is_valid_token(b"", 16));
    assert!(!is_valid_token(b"too-long-token-value", 4));
    assert!(!is_valid_token(b"bad token", 16));
    assert!(is_valid_token(b"v2.1-beta_1", 16));
    assert!(!has_invalid_header_bytes(b"short"));
    assert!(!has_invalid_header_bytes(b"a\tb"));
    assert!(has_invalid_header_bytes(b"a\nb"));
    assert!(has_invalid_header_bytes(b"a\x7fb"));
    assert!(!has_invalid_header_bytes(b"eightbyt"));
    assert!(!has_invalid_header_bytes(b"1234\t67890"));
    assert!(has_invalid_header_bytes(b"1234\r67890"));
    assert!(has_invalid_header_bytes(b"1234\x7f67890"));
    assert!(!has_invalid_header_bytes(
        b"application/vnd.acme.v2+json; version=2\t; q=0.9"
    ));
    assert!(has_invalid_header_bytes(
        b"application/vnd.\nacme.v2+json; version=2"
    ));
    assert!(has_invalid_header_bytes(
        b"application/vnd.\x7facme.v2+json; version=2"
    ));
    assert_eq!(find_accept_delim_validated(b"text/html"), Some(9));
    assert_eq!(find_accept_delim_validated(b"a;b"), Some(1));
    assert_eq!(find_accept_delim_validated(b"a,b"), Some(1));
    assert_eq!(
        find_accept_delim_validated(b"application/json;version=2"),
        Some(16)
    );
    assert_eq!(
        find_accept_delim_validated(b"text/plain,application/json"),
        Some(10)
    );
    assert_eq!(
        find_accept_delim_validated(b"application/vnd.acme.v2+json;version=2"),
        Some(28)
    );
    assert_eq!(
        find_accept_delim_validated(b"application/vnd.acme.v2+json"),
        Some(28)
    );
    assert_eq!(find_accept_delim_validated(b"text/\rhtml"), None);
    assert_eq!(
        find_accept_delim_validated(b"application/vnd.\x7facme.v2+json;version=2"),
        None
    );
    assert_eq!(
        find_accept_delim_validated(b"application/vnd.acme.v2+json\r\n"),
        None
    );
    assert_eq!(
        normalize_path("no-slash"),
        Err(ApiVersionConfigError::InvalidPath)
    );
    assert_eq!(
        normalize_path("/bad\r\npath"),
        Err(ApiVersionConfigError::InvalidPath)
    );
    assert_eq!(normalize_path("/").unwrap(), "/");
    assert_eq!(normalize_path("///").unwrap(), "/");
    assert_eq!(normalize_path("/api/").unwrap(), "/api");
    assert_eq!(normalize_path("/api").unwrap(), "/api");
    assert!(path_matches_segment_prefix("/anything", "/"));
    assert!(path_matches_segment_prefix("/internal", "/internal"));
    assert!(path_matches_segment_prefix("/internal/status", "/internal"));
    assert!(!path_matches_segment_prefix("/internalize", "/internal"));
    assert!(!path_matches_segment_prefix("/other", "/internal"));
    let all_errors: [ApiVersionConfigError; 12] = [
        ApiVersionConfigError::EmptyPolicies,
        ApiVersionConfigError::TooManyPolicies,
        ApiVersionConfigError::EmptyStrategies,
        ApiVersionConfigError::InvalidVersion,
        ApiVersionConfigError::DuplicateVersion,
        ApiVersionConfigError::UnknownDefaultVersion,
        ApiVersionConfigError::InvalidHeaderName,
        ApiVersionConfigError::InvalidParamName,
        ApiVersionConfigError::InvalidHeaderValue,
        ApiVersionConfigError::InvalidVendorPrefix,
        ApiVersionConfigError::InvalidPath,
        ApiVersionConfigError::AlreadyInitialized,
    ];
    for err in all_errors {
        assert!(!err.to_string().is_empty());
    }
    assert_eq!(
        extract_accept_version("bad\nheader", Some("application/vnd.acme."), "version"),
        None
    );
    assert_eq!(
        extract_accept_version(
            "application/vnd.acme.v2+json",
            Some("application/vnd.acme."),
            "version"
        ),
        Some("v2")
    );
    assert_eq!(
        extract_accept_version(
            "application/vnd.acme.v2",
            Some("application/vnd.acme."),
            "version"
        ),
        Some("v2")
    );
    assert_eq!(
        extract_accept_version(
            "application/vnd.acme.bad token+json; version=\"v1\"",
            Some("application/vnd.acme."),
            "version"
        ),
        Some("v1")
    );
    assert_eq!(
        extract_accept_version(
            "text/html; q=0.5, application/json; noparam; version=bad val; version=v2",
            Some("application/vnd.acme."),
            "version"
        ),
        Some("v2")
    );
    assert_eq!(
        extract_accept_version(
            "application/vnd.other.v2+json",
            Some("application/vnd.acme."),
            "version"
        ),
        None
    );
    assert_eq!(
        extract_accept_version("application/json; q=0.8", None, "version"),
        None
    );
}

#[test]
fn config_compile_validation_and_edge_cases() {
    assert_eq!(
        ApiVersionEngine::compile(ApiVersionConfig::default()).err(),
        Some(ApiVersionConfigError::EmptyPolicies)
    );
    let mut too_many: ApiVersionConfig = ApiVersionConfig::default();
    for i in 0..=MAX_POLICY_COUNT {
        too_many = too_many.with_policy(ApiVersionPolicy::new(
            format!("v{i}"),
            VersionLifecycle::Active,
        ));
    }
    assert_eq!(
        ApiVersionEngine::compile(too_many).err(),
        Some(ApiVersionConfigError::TooManyPolicies)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_strategies(Vec::new())
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
        )
        .err(),
        Some(ApiVersionConfigError::EmptyStrategies)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_path_prefix_base("bad")
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
        )
        .err(),
        Some(ApiVersionConfigError::InvalidPath)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_header_names(vec!["bad header".to_owned()])
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
        )
        .err(),
        Some(ApiVersionConfigError::InvalidHeaderName)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_vendor_prefix("")
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
        )
        .err(),
        Some(ApiVersionConfigError::InvalidVendorPrefix)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_vendor_prefix("a".repeat(MAX_NAME_LEN + 1))
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
        )
        .err(),
        Some(ApiVersionConfigError::InvalidVendorPrefix)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_vendor_prefix("vnd.\r\nbad.")
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
        )
        .err(),
        Some(ApiVersionConfigError::InvalidVendorPrefix)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_accept_param_name("bad param")
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
        )
        .err(),
        Some(ApiVersionConfigError::InvalidParamName)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_query_param_name("bad param")
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
        )
        .err(),
        Some(ApiVersionConfigError::InvalidParamName)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_response_version_header(Some("bad header".to_owned()))
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
        )
        .err(),
        Some(ApiVersionConfigError::InvalidHeaderName)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_resolved_request_header(Some("bad header".to_owned()))
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
        )
        .err(),
        Some(ApiVersionConfigError::InvalidHeaderName)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_policy(ApiVersionPolicy::new("bad ver", VersionLifecycle::Active))
        )
        .err(),
        Some(ApiVersionConfigError::InvalidVersion)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
        )
        .err(),
        Some(ApiVersionConfigError::DuplicateVersion)
    );
    assert_eq!(
        ApiVersionEngine::compile(ApiVersionConfig::default().with_policy(
            ApiVersionPolicy::new("v1", VersionLifecycle::Active).with_alias("bad alias")
        ))
        .err(),
        Some(ApiVersionConfigError::InvalidVersion)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
                .with_policy(
                    ApiVersionPolicy::new("v2", VersionLifecycle::Active).with_alias("v1")
                )
        )
        .err(),
        Some(ApiVersionConfigError::DuplicateVersion)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default().with_policy(ApiVersionPolicy::new(
                "v1",
                VersionLifecycle::Deprecated {
                    deprecation_ts: None,
                    sunset_http_date: Some(String::new()),
                    successor_link: None,
                }
            ))
        )
        .err(),
        Some(ApiVersionConfigError::InvalidHeaderValue)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default().with_policy(ApiVersionPolicy::new(
                "v1",
                VersionLifecycle::Deprecated {
                    deprecation_ts: None,
                    sunset_http_date: Some("a".repeat(MAX_HEADER_VALUE_LEN + 1)),
                    successor_link: None,
                }
            ))
        )
        .err(),
        Some(ApiVersionConfigError::InvalidHeaderValue)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default().with_policy(ApiVersionPolicy::new(
                "v1",
                VersionLifecycle::Deprecated {
                    deprecation_ts: None,
                    sunset_http_date: Some("bad\r\ndate".to_owned()),
                    successor_link: None,
                }
            ))
        )
        .err(),
        Some(ApiVersionConfigError::InvalidHeaderValue)
    );
    for bad_link in [
        String::new(),
        "a".repeat(MAX_HEADER_VALUE_LEN + 1),
        "https://a\nb".to_owned(),
        "https://a<b".to_owned(),
        "https://a>b".to_owned(),
    ] {
        assert_eq!(
            ApiVersionEngine::compile(ApiVersionConfig::default().with_policy(
                ApiVersionPolicy::new(
                    "v1",
                    VersionLifecycle::Deprecated {
                        deprecation_ts: None,
                        sunset_http_date: None,
                        successor_link: Some(bad_link.clone()),
                    }
                )
            ))
            .err(),
            Some(ApiVersionConfigError::InvalidHeaderValue)
        );
        assert_eq!(
            ApiVersionEngine::compile(ApiVersionConfig::default().with_policy(
                ApiVersionPolicy::new(
                    "v1",
                    VersionLifecycle::Sunset {
                        sunset_http_date: None,
                        successor_link: Some(bad_link),
                    }
                )
            ))
            .err(),
            Some(ApiVersionConfigError::InvalidHeaderValue)
        );
    }
    for bad_date in [
        String::new(),
        "a".repeat(MAX_HEADER_VALUE_LEN + 1),
        "bad\ndate".to_owned(),
    ] {
        assert_eq!(
            ApiVersionEngine::compile(ApiVersionConfig::default().with_policy(
                ApiVersionPolicy::new(
                    "v1",
                    VersionLifecycle::Sunset {
                        sunset_http_date: Some(bad_date),
                        successor_link: None,
                    }
                )
            ))
            .err(),
            Some(ApiVersionConfigError::InvalidHeaderValue)
        );
    }
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
                .with_default_version("v99")
        )
        .err(),
        Some(ApiVersionConfigError::UnknownDefaultVersion)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
                .with_exempt_path("bad")
        )
        .err(),
        Some(ApiVersionConfigError::InvalidPath)
    );
    assert_eq!(
        ApiVersionEngine::compile(
            ApiVersionConfig::default()
                .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
                .with_exempt_prefix("bad")
        )
        .err(),
        Some(ApiVersionConfigError::InvalidPath)
    );
    let dup_vary_engine: ApiVersionEngine = ApiVersionEngine::compile(
        ApiVersionConfig::default()
            .with_strategies(vec![
                VersionSource::AcceptMediaType,
                VersionSource::AcceptMediaType,
                VersionSource::Header,
            ])
            .with_header_names(vec!["API-Version".to_owned(), "api-version".to_owned()])
            .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active))
            .with_emit_vary(true),
    )
    .unwrap();
    let mut active_ctx: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    add_req_header(&mut active_ctx, "api-version", "v1");
    assert!(matches!(
        dup_vary_engine.evaluate_request(&mut active_ctx),
        ApiVersionDecision::Allowed(_)
    ));
    assert!(dup_vary_engine.apply_response(&mut active_ctx));
    assert!(first_resp_header(&active_ctx, DEPRECATION_HEADER).is_none());
    assert_eq!(
        first_resp_header(&active_ctx, VARY).as_deref(),
        Some("Accept, API-Version")
    );
    let mut many_exempts: ApiVersionConfig = ApiVersionConfig::default()
        .with_path_prefix_base("/")
        .with_strategies(vec![
            VersionSource::AcceptMediaType,
            VersionSource::AcceptMediaType,
            VersionSource::Header,
            VersionSource::Header,
        ])
        .with_header_names(vec!["API-Version".to_owned(), "api-version".to_owned()])
        .with_policy(ApiVersionPolicy::new(
            "v1",
            VersionLifecycle::Deprecated {
                deprecation_ts: None,
                sunset_http_date: None,
                successor_link: None,
            },
        ))
        .with_response_version_header(None)
        .with_resolved_request_header(None)
        .with_emit_vary(false);
    for i in 0..=EXACT_SET_THRESHOLD {
        many_exempts = many_exempts.with_exempt_path(format!("/exempt-{i}"));
    }
    let engine: ApiVersionEngine = ApiVersionEngine::compile(many_exempts).unwrap();
    let mut exempt_ctx: Context = make_ctx(Method::Get, "/exempt-0", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_request(&mut exempt_ctx),
        ApiVersionDecision::Skipped
    );
    let mut non_exempt_ctx: Context = make_ctx(Method::Get, "/other", HttpVersion::Http1_1);
    add_req_header(&mut non_exempt_ctx, "api-version", "v1");
    let dec: ApiVersionDecision = engine.evaluate_request(&mut non_exempt_ctx);
    assert!(matches!(dec, ApiVersionDecision::Allowed(_)));
    assert!(
        non_exempt_ctx
            .get_request()
            .get_headers()
            .get(DEFAULT_RESOLVED_REQUEST_HEADER)
            .is_none()
    );
    assert!(engine.apply_response(&mut non_exempt_ctx));
    assert_eq!(
        first_resp_header(&non_exempt_ctx, DEPRECATION_HEADER).as_deref(),
        Some("true")
    );
    assert!(first_resp_header(&non_exempt_ctx, DEFAULT_RESPONSE_VERSION_HEADER).is_none());
    assert!(first_resp_header(&non_exempt_ctx, VARY).is_none());
}

#[test]
fn extraction_strategies_precedence_path_stripping_and_response_headers() {
    let engine: ApiVersionEngine =
        ApiVersionEngine::compile(sample_config().with_default_version("2")).unwrap();

    let mut ctx_path: Context = make_ctx(Method::Get, "/v1/orders", HttpVersion::Http1_1);
    add_req_header(&mut ctx_path, DEFAULT_API_VERSION_HEADER, "v2");
    let dec_path: ApiVersionDecision = engine.evaluate_request(&mut ctx_path);
    match dec_path {
        ApiVersionDecision::Allowed(ref resolved) => {
            assert_eq!(resolved.get_canonical_version(), "v1");
            assert_eq!(resolved.get_matched_token(), "v1");
            assert_eq!(resolved.get_source(), VersionSource::PathPrefix);
            assert!(resolved.get_is_deprecated());
            assert!(!resolved.get_is_sunset());
        }
        other => panic!("unexpected decision: {other:?}"),
    }
    assert_eq!(ctx_path.get_request().get_path(), "/orders");
    assert_eq!(
        ctx_path
            .get_request()
            .get_headers()
            .get(DEFAULT_RESOLVED_REQUEST_HEADER)
            .and_then(|v: &VecDeque<String>| v.front().map(String::as_str)),
        Some("v1")
    );
    assert!(engine.apply_response(&mut ctx_path));
    assert_eq!(
        first_resp_header(&ctx_path, DEFAULT_RESPONSE_VERSION_HEADER).as_deref(),
        Some("v1")
    );
    assert_eq!(
        first_resp_header(&ctx_path, DEPRECATION_HEADER).as_deref(),
        Some("@1735689600")
    );
    assert_eq!(
        first_resp_header(&ctx_path, SUNSET_HEADER).as_deref(),
        Some("Wed, 31 Dec 2026 23:59:59 GMT")
    );
    assert_eq!(
        first_resp_header(&ctx_path, LINK_HEADER).as_deref(),
        Some("<https://api.example.com/v2>; rel=\"successor-version\"")
    );
    assert_eq!(
        first_resp_header(&ctx_path, VARY).as_deref(),
        Some("api-version, x-api-version, Accept")
    );

    assert!(engine.apply_response(&mut ctx_path));
    assert_eq!(
        ctx_path
            .get_response()
            .get_headers()
            .get(LINK_HEADER)
            .map(VecDeque::len),
        Some(1)
    );
    set_response_header(
        ctx_path.get_mut_response().get_mut_headers(),
        LINK_HEADER,
        "<https://other.example.com>; rel=\"alternate\"",
    );
    set_response_header(
        ctx_path.get_mut_response().get_mut_headers(),
        VARY,
        "Origin",
    );
    assert!(engine.apply_response(&mut ctx_path));
    assert_eq!(
        ctx_path
            .get_response()
            .get_headers()
            .get(LINK_HEADER)
            .map(VecDeque::len),
        Some(2)
    );
    assert_eq!(
        first_resp_header(&ctx_path, VARY).as_deref(),
        Some("Origin, api-version, x-api-version, Accept")
    );
    set_response_header(ctx_path.get_mut_response().get_mut_headers(), VARY, "*");
    assert!(engine.apply_response(&mut ctx_path));
    assert_eq!(first_resp_header(&ctx_path, VARY).as_deref(), Some("*"));
    set_response_header(ctx_path.get_mut_response().get_mut_headers(), VARY, "");
    assert!(engine.apply_response(&mut ctx_path));
    assert_eq!(
        first_resp_header(&ctx_path, VARY).as_deref(),
        Some("api-version, x-api-version, Accept")
    );
    ctx_path
        .get_mut_response()
        .get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    assert!(engine.apply_response(&mut ctx_path));
    assert_eq!(
        first_resp_header(&ctx_path, VARY).as_deref(),
        Some("api-version, x-api-version, Accept")
    );

    let mut ctx_root_ver: Context = make_ctx(Method::Get, "/v2", HttpVersion::Http1_1);
    assert!(matches!(
        engine.evaluate_request(&mut ctx_root_ver),
        ApiVersionDecision::Allowed(_)
    ));
    assert_eq!(ctx_root_ver.get_request().get_path(), "/");

    let mut ctx_no_strip_path: Context = make_ctx(Method::Get, "/orders", HttpVersion::Http1_1);
    add_req_header(&mut ctx_no_strip_path, DEFAULT_API_VERSION_HEADER, "   ");
    add_req_header(&mut ctx_no_strip_path, DEFAULT_X_API_VERSION_HEADER, "1");
    let dec_hdr: ApiVersionDecision = engine.evaluate_request(&mut ctx_no_strip_path);
    match dec_hdr {
        ApiVersionDecision::Allowed(ref r) => {
            assert_eq!(r.get_canonical_version(), "v1");
            assert_eq!(r.get_source(), VersionSource::Header);
        }
        other => panic!("unexpected: {other:?}"),
    }

    let mut ctx_accept: Context = make_ctx(Method::Get, "/orders", HttpVersion::Http1_1);
    add_req_header(&mut ctx_accept, ACCEPT, "text/html");
    add_req_header(&mut ctx_accept, ACCEPT, "application/vnd.acme.v2+json");
    let dec_accept: ApiVersionDecision = engine.evaluate_request(&mut ctx_accept);
    match dec_accept {
        ApiVersionDecision::Allowed(ref r) => {
            assert_eq!(r.get_canonical_version(), "v2");
            assert_eq!(r.get_source(), VersionSource::AcceptMediaType);
        }
        other => panic!("unexpected: {other:?}"),
    }

    let mut ctx_query: Context = make_ctx(Method::Get, "/orders", HttpVersion::Http1_1);
    add_req_query(&mut ctx_query, DEFAULT_QUERY_PARAM_NAME, "1.0");
    let dec_query: ApiVersionDecision = engine.evaluate_request(&mut ctx_query);
    match dec_query {
        ApiVersionDecision::Allowed(ref r) => {
            assert_eq!(r.get_canonical_version(), "v1");
            assert_eq!(r.get_source(), VersionSource::QueryParam);
        }
        other => panic!("unexpected: {other:?}"),
    }

    let mut ctx_empty_deques: Context = make_ctx(Method::Get, "/orders", HttpVersion::Http1_1);
    ctx_empty_deques
        .get_mut_request()
        .get_mut_headers()
        .insert(DEFAULT_API_VERSION_HEADER.to_owned(), VecDeque::new());
    ctx_empty_deques
        .get_mut_request()
        .get_mut_querys()
        .insert(DEFAULT_QUERY_PARAM_NAME.to_owned(), VecDeque::new());
    assert!(matches!(
        engine.evaluate_request(&mut ctx_empty_deques),
        ApiVersionDecision::Allowed(_)
    ));

    let mut ctx_blank_query: Context = make_ctx(Method::Get, "/orders", HttpVersion::Http1_1);
    add_req_query(&mut ctx_blank_query, DEFAULT_QUERY_PARAM_NAME, "   ");
    let dec_default: ApiVersionDecision = engine.evaluate_request(&mut ctx_blank_query);
    match dec_default {
        ApiVersionDecision::Allowed(ref r) => {
            assert_eq!(r.get_canonical_version(), "v2");
            assert_eq!(r.get_source(), VersionSource::DefaultFallback);
        }
        other => panic!("unexpected: {other:?}"),
    }

    let mut ctx_exempt: Context = make_ctx(Method::Get, "/healthz", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_request(&mut ctx_exempt),
        ApiVersionDecision::Skipped
    );
    assert!(!engine.apply_response(&mut ctx_exempt));

    let mut ctx_exempt_prefix: Context =
        make_ctx(Method::Get, "/internal/metrics", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_request(&mut ctx_exempt_prefix),
        ApiVersionDecision::Skipped
    );

    let mut ctx_no_leading_slash: Context = make_ctx(Method::Get, "relative", HttpVersion::Http1_1);
    assert!(matches!(
        engine.evaluate_request(&mut ctx_no_leading_slash),
        ApiVersionDecision::Allowed(_)
    ));

    let mut ctx_slash_only: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
    assert!(matches!(
        engine.evaluate_request(&mut ctx_slash_only),
        ApiVersionDecision::Allowed(_)
    ));

    let snap: ApiVersionMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_resolved(), 9);
    assert_eq!(snap.get_deprecated_served(), 3);
    assert_eq!(snap.get_defaulted(), 4);
    assert_eq!(snap.get_skipped(), 2);
}

#[test]
fn base_path_prefix_no_strip_and_monitor_mode() {
    let base_engine: ApiVersionEngine = ApiVersionEngine::compile(
        sample_config()
            .with_path_prefix_base("/api")
            .with_strip_version_prefix(false)
            .with_methods_mask(METHOD_BIT_GET),
    )
    .unwrap();
    let mut ctx_post: Context = make_ctx(Method::Post, "/api/v2/items", HttpVersion::Http1_1);
    assert_eq!(
        base_engine.evaluate_request(&mut ctx_post),
        ApiVersionDecision::Skipped
    );
    let mut ctx_keep: Context = make_ctx(Method::Get, "/api/v2/items", HttpVersion::Http1_1);
    assert!(matches!(
        base_engine.evaluate_request(&mut ctx_keep),
        ApiVersionDecision::Allowed(_)
    ));
    assert_eq!(ctx_keep.get_request().get_path(), "/api/v2/items");

    let strip_base_engine: ApiVersionEngine = ApiVersionEngine::compile(
        sample_config()
            .with_path_prefix_base("/api")
            .with_strip_version_prefix(true),
    )
    .unwrap();
    let mut ctx_strip: Context = make_ctx(Method::Get, "/api/v2/items", HttpVersion::Http1_1);
    assert!(matches!(
        strip_base_engine.evaluate_request(&mut ctx_strip),
        ApiVersionDecision::Allowed(_)
    ));
    assert_eq!(ctx_strip.get_request().get_path(), "/api/items");

    let mut ctx_base_only: Context = make_ctx(Method::Get, "/api", HttpVersion::Http1_1);
    assert_eq!(
        strip_base_engine.evaluate_request(&mut ctx_base_only),
        ApiVersionDecision::RejectUnsupported(None)
    );
    let mut ctx_other_base: Context = make_ctx(Method::Get, "/other/v2", HttpVersion::Http1_1);
    assert_eq!(
        strip_base_engine.evaluate_request(&mut ctx_other_base),
        ApiVersionDecision::RejectUnsupported(None)
    );
    let mut ctx_unknown_seg: Context =
        make_ctx(Method::Get, "/api/v99/items", HttpVersion::Http1_1);
    assert_eq!(
        strip_base_engine.evaluate_request(&mut ctx_unknown_seg),
        ApiVersionDecision::RejectUnsupported(None)
    );

    let monitor_engine: ApiVersionEngine =
        ApiVersionEngine::compile(sample_config().with_mode(ApiVersionMode::Monitor)).unwrap();
    let mut ctx_mon_unknown: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    add_req_header(&mut ctx_mon_unknown, DEFAULT_API_VERSION_HEADER, "v999");
    assert_eq!(
        monitor_engine.evaluate_request(&mut ctx_mon_unknown),
        ApiVersionDecision::Skipped
    );
    let mut ctx_mon_missing: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    assert_eq!(
        monitor_engine.evaluate_request(&mut ctx_mon_missing),
        ApiVersionDecision::Skipped
    );
    let mut ctx_mon_sunset: Context = make_ctx(Method::Get, "/v0/items", HttpVersion::Http1_1);
    assert!(matches!(
        monitor_engine.evaluate_request(&mut ctx_mon_sunset),
        ApiVersionDecision::Allowed(_)
    ));
    let m: ApiVersionMetricsSnapshot = monitor_engine.metrics();
    assert_eq!(m.get_unsupported_rejected(), 2);
    assert_eq!(m.get_sunset_rejected(), 1);
    assert_eq!(m.get_resolved(), 1);
}

#[tokio::test]
async fn wire_rejections_h1_frozen_h2_h3_head_and_minimal_policies() {
    let engine_400: ApiVersionEngine = ApiVersionEngine::compile(sample_config()).unwrap();

    let (mut stream, client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_ok: Context = make_ctx(Method::Get, "/v2/items", HttpVersion::Http1_1);
    assert_eq!(
        engine_400.handle_request(&mut stream, &mut ctx_ok).await,
        Status::Continue
    );
    drop((stream, client));

    let (mut stream, client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_sunset_h1: Context = make_ctx(Method::Get, "/v0/items", HttpVersion::Http1_1);
    assert_eq!(
        engine_400
            .handle_request(&mut stream, &mut ctx_sunset_h1)
            .await,
        Status::Reject
    );
    let wire_410: String = read_all_response(client, stream).await;
    assert!(wire_410.starts_with("HTTP/1.1 410 Gone\r\n"));
    assert!(wire_410.contains("deprecation: true\r\n"));
    assert!(wire_410.contains("sunset: Mon, 01 Jan 2024 00:00:00 GMT\r\n"));
    assert!(wire_410.contains("link: <https://api.example.com/v2>; rel=\"successor-version\"\r\n"));
    assert!(wire_410.contains("x-api-version: v0\r\n"));
    assert!(wire_410.contains("api_version_sunset"));

    let (mut stream, client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_sunset_head: Context = make_ctx(Method::Head, "/v0/items", HttpVersion::Http1_1);
    assert_eq!(
        engine_400
            .handle_request(&mut stream, &mut ctx_sunset_head)
            .await,
        Status::Reject
    );
    let wire_410_head: String = read_all_response(client, stream).await;
    assert!(wire_410_head.contains("410"));
    assert!(!wire_410_head.contains("api_version_sunset"));

    let (mut stream, client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_sunset_h2: Context = make_ctx(Method::Get, "/v0/items", HttpVersion::Http2);
    assert_eq!(
        engine_400
            .handle_request(&mut stream, &mut ctx_sunset_h2)
            .await,
        Status::Reject
    );
    assert_eq!(ctx_sunset_h2.get_response().get_status_code(), 410);
    assert_eq!(
        first_resp_header(&ctx_sunset_h2, SUNSET_HEADER).as_deref(),
        Some("Mon, 01 Jan 2024 00:00:00 GMT")
    );
    drop((stream, client));

    let (mut stream, client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_bad_h1: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    add_req_header(&mut ctx_bad_h1, DEFAULT_API_VERSION_HEADER, "v999");
    assert_eq!(
        engine_400
            .handle_request(&mut stream, &mut ctx_bad_h1)
            .await,
        Status::Reject
    );
    let wire_400: String = read_all_response(client, stream).await;
    assert!(wire_400.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(wire_400.contains("x-api-supported-versions: v1, v2\r\n"));
    assert!(wire_400.contains("vary: api-version, x-api-version, Accept\r\n"));
    assert!(wire_400.contains("unsupported_api_version"));

    let (mut stream, client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_bad_head: Context = make_ctx(Method::Head, "/items", HttpVersion::Http1_1);
    assert_eq!(
        engine_400
            .handle_request(&mut stream, &mut ctx_bad_head)
            .await,
        Status::Reject
    );
    let wire_400_head: String = read_all_response(client, stream).await;
    assert!(wire_400_head.contains("400"));
    assert!(!wire_400_head.contains("unsupported_api_version"));

    let minimal_406: ApiVersionEngine = ApiVersionEngine::compile(
        ApiVersionConfig::default()
            .with_unknown_status(UnsupportedVersionStatus::NotAcceptable)
            .with_emit_vary(false)
            .with_response_version_header(None)
            .with_policy(ApiVersionPolicy::new(
                "v0",
                VersionLifecycle::Sunset {
                    sunset_http_date: None,
                    successor_link: None,
                },
            )),
    )
    .unwrap();

    let (mut stream, client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_406_h1: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    assert_eq!(
        minimal_406
            .handle_request(&mut stream, &mut ctx_406_h1)
            .await,
        Status::Reject
    );
    let wire_406: String = read_all_response(client, stream).await;
    assert!(wire_406.starts_with("HTTP/1.1 406 Not Acceptable\r\n"));
    assert!(!wire_406.contains("x-api-supported-versions"));
    assert!(!wire_406.contains("vary:"));

    let (mut stream, client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_406_h3: Context = make_ctx(Method::Get, "/items", HttpVersion::Http3);
    assert_eq!(
        minimal_406
            .handle_request(&mut stream, &mut ctx_406_h3)
            .await,
        Status::Reject
    );
    assert_eq!(ctx_406_h3.get_response().get_status_code(), 406);
    assert!(first_resp_header(&ctx_406_h3, SUPPORTED_VERSIONS_HEADER).is_none());
    assert!(first_resp_header(&ctx_406_h3, VARY).is_none());
    drop((stream, client));

    let (mut stream, client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_min_sunset_h3: Context = make_ctx(Method::Get, "/v0/items", HttpVersion::Http3);
    assert_eq!(
        minimal_406
            .handle_request(&mut stream, &mut ctx_min_sunset_h3)
            .await,
        Status::Reject
    );
    assert_eq!(ctx_min_sunset_h3.get_response().get_status_code(), 410);
    assert!(first_resp_header(&ctx_min_sunset_h3, SUNSET_HEADER).is_none());
    assert!(first_resp_header(&ctx_min_sunset_h3, LINK_HEADER).is_none());
    assert!(first_resp_header(&ctx_min_sunset_h3, DEFAULT_RESPONSE_VERSION_HEADER).is_none());
    assert_eq!(
        first_resp_header(&ctx_min_sunset_h3, CONTENT_TYPE).as_deref(),
        Some(JSON_CONTENT_TYPE)
    );
    assert!(first_resp_header(&ctx_min_sunset_h3, CONTENT_LENGTH).is_none());
    drop((stream, client));
}

#[tokio::test]
async fn global_plugin_lifecycle_and_hooks_full_coverage() {
    assert!(ApiVersionPlugin::engine().is_none());
    assert_eq!(
        ApiVersionPlugin::metrics(),
        ApiVersionMetricsSnapshot::default()
    );
    let (mut stream, client): (Stream, TcpStream) = make_stream_pair().await;
    let mut uninit_ctx: Context = make_ctx(Method::Get, "/v1/ping", HttpVersion::Http1_1);
    assert_eq!(
        ApiVersionRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_hook: ApiVersionRequestHook =
        ApiVersionRequestHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        ApiVersionResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let resp_hook: ApiVersionResponseHook =
        ApiVersionResponseHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    assert!(ApiVersionPlugin::resolved(&uninit_ctx).is_none());
    drop((stream, client));

    let installed: ApiVersionEngine = ApiVersionPlugin::init(sample_config()).unwrap();
    assert!(ApiVersionPlugin::engine().is_some());
    assert_eq!(
        ApiVersionPlugin::init(sample_config()).err(),
        Some(ApiVersionConfigError::AlreadyInitialized)
    );

    let (mut stream, client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ok_ctx: Context = make_ctx(Method::Get, "/v1/items", HttpVersion::Http1_1);
    assert_eq!(
        ApiVersionRequestHook::try_handle_sync(&mut stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    let resolved: ResolvedApiVersion = ApiVersionPlugin::resolved(&ok_ctx).unwrap();
    assert_eq!(resolved.get_canonical_version(), "v1");
    assert_eq!(
        ApiVersionResponseHook::try_handle_sync(&mut stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        first_resp_header(&ok_ctx, DEPRECATION_HEADER).as_deref(),
        Some("@1735689600")
    );
    let resp_hook_async: ApiVersionResponseHook =
        ApiVersionResponseHook::new(&mut stream, &mut ok_ctx).await;
    assert_eq!(
        resp_hook_async.handle(&mut stream, &mut ok_ctx).await,
        Status::Continue
    );
    drop((stream, client));

    let (mut stream, client): (Stream, TcpStream) = make_stream_pair().await;
    let mut sunset_ctx: Context = make_ctx(Method::Get, "/v0/items", HttpVersion::Http1_1);
    assert_eq!(
        ApiVersionRequestHook::try_handle_sync(&mut stream, &mut sunset_ctx),
        None
    );
    let hook_sunset: ApiVersionRequestHook =
        ApiVersionRequestHook::new(&mut stream, &mut sunset_ctx).await;
    assert_eq!(
        hook_sunset.handle(&mut stream, &mut sunset_ctx).await,
        Status::Reject
    );
    let wire_sunset: String = read_all_response(client, stream).await;
    assert!(wire_sunset.starts_with("HTTP/1.1 410 Gone\r\n"));

    let (mut stream, client): (Stream, TcpStream) = make_stream_pair().await;
    let mut bad_ctx: Context = make_ctx(Method::Get, "/unknown", HttpVersion::Http1_1);
    assert_eq!(
        ApiVersionRequestHook::try_handle_sync(&mut stream, &mut bad_ctx),
        None
    );
    let hook_bad: ApiVersionRequestHook =
        ApiVersionRequestHook::new(&mut stream, &mut bad_ctx).await;
    assert_eq!(
        hook_bad.handle(&mut stream, &mut bad_ctx).await,
        Status::Reject
    );
    let wire_bad: String = read_all_response(client, stream).await;
    assert!(wire_bad.starts_with("HTTP/1.1 400 Bad Request\r\n"));

    let (mut stream, client): (Stream, TcpStream) = make_stream_pair().await;
    let mut non_sunset_attr_ctx: Context = make_ctx(Method::Get, "/v2/items", HttpVersion::Http1_1);
    assert_eq!(
        ApiVersionRequestHook::try_handle_sync(&mut stream, &mut non_sunset_attr_ctx),
        Some(Status::Continue)
    );
    let hook_fallback: ApiVersionRequestHook =
        ApiVersionRequestHook::new(&mut stream, &mut non_sunset_attr_ctx).await;
    assert_eq!(
        hook_fallback
            .handle(&mut stream, &mut non_sunset_attr_ctx)
            .await,
        Status::Reject
    );
    let wire_fallback: String = read_all_response(client, stream).await;
    assert!(wire_fallback.starts_with("HTTP/1.1 400 Bad Request\r\n"));

    let metrics: ApiVersionMetricsSnapshot = ApiVersionPlugin::metrics();
    assert_eq!(metrics.get_resolved(), 2);
    assert_eq!(metrics.get_sunset_rejected(), 1);
    assert_eq!(metrics.get_unsupported_rejected(), 1);
    assert_eq!(installed.metrics(), metrics);
    let _: Arc<ApiVersionEngine> = Arc::new(installed);
    let mut many_cfg: ApiVersionConfig = ApiVersionConfig::default();
    for idx in 0..=EXACT_SET_THRESHOLD {
        many_cfg = many_cfg.with_policy(ApiVersionPolicy::new(
            format!("v{idx}"),
            VersionLifecycle::Active,
        ));
    }
    let many_eng: ApiVersionEngine = ApiVersionEngine::compile(many_cfg).unwrap();
    let mut ctx_many: Context = make_ctx(Method::Get, "/v0/data", HttpVersion::Http1_1);
    assert!(matches!(
        many_eng.evaluate_request(&mut ctx_many),
        ApiVersionDecision::Allowed(_)
    ));
    let mut ctx_empty_hdr: Context = make_ctx(Method::Get, "/v0/data", HttpVersion::Http1_1);
    assert!(matches!(
        many_eng.evaluate_request(&mut ctx_empty_hdr),
        ApiVersionDecision::Allowed(_)
    ));
    ctx_empty_hdr
        .get_mut_response()
        .get_mut_headers()
        .insert(DEFAULT_RESPONSE_VERSION_HEADER.to_owned(), VecDeque::new());
    assert!(many_eng.apply_response(&mut ctx_empty_hdr));
    let vary_cfg: ApiVersionConfig = ApiVersionConfig::default()
        .with_strategies(vec![VersionSource::AcceptMediaType, VersionSource::Header])
        .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active));
    let vary_eng: ApiVersionEngine = ApiVersionEngine::compile(vary_cfg).unwrap();
    let mut ctx_vary: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1);
    ctx_vary.get_mut_request().get_mut_headers().insert(
        DEFAULT_API_VERSION_HEADER.to_owned(),
        VecDeque::from(["v1".to_owned()]),
    );
    assert!(matches!(
        vary_eng.evaluate_request(&mut ctx_vary),
        ApiVersionDecision::Allowed(_)
    ));
    ctx_vary
        .get_mut_response()
        .set_header(VARY, "Accept, X-Custom");
    assert!(vary_eng.apply_response(&mut ctx_vary));
}

#[test]
fn api_version_simd_and_slot_reuse_branch_coverage() {
    assert_eq!(version_source_slot(VersionSource::PathPrefix), 0);
    assert_eq!(version_source_slot(VersionSource::Header), 1);
    assert_eq!(version_source_slot(VersionSource::AcceptMediaType), 2);
    assert_eq!(version_source_slot(VersionSource::QueryParam), 3);
    assert_eq!(version_source_slot(VersionSource::DefaultFallback), 4);
    assert_eq!(
        extract_accept_version("application/json; bad\rparam=1", None, "version"),
        None
    );
    assert!(is_valid_token(b"x-custom+api!v123", 64));
    assert!(!is_valid_token(b"x-custom@api!v123", 64));
    assert_eq!(
        find_accept_delim_validated(b"application/vnd.acme.v2+json;version=2"),
        Some(28)
    );
    assert_eq!(
        find_accept_delim_validated(b"application/vnd.acme.v2+json,text/html"),
        Some(28)
    );
    assert_eq!(
        find_accept_delim_validated(b"01234567890123456789,x"),
        Some(20)
    );
    assert_eq!(find_accept_delim_validated(b"text/plain\t;q=0.8"), Some(11));
    assert_eq!(find_accept_delim_validated(b"text/\tplain"), Some(11));
    assert_eq!(find_accept_delim_validated(b"text/\x7fplain"), None);
    assert_eq!(find_accept_delim_validated(b"text/\x01plain"), None);
    assert_eq!(trim_ascii_ows(" \tfoo\t "), "foo");
    assert_eq!(trim_ascii_ows(" \t "), "");
    assert_eq!(
        extract_accept_version(
            "application/vnd.acme.v2+json, text/html",
            Some("application/vnd.acme."),
            "version"
        ),
        Some("v2")
    );
    assert_eq!(
        extract_accept_version("application/json; version=v2, text/plain", None, "version"),
        Some("v2")
    );
    assert_eq!(
        extract_accept_version(
            "application/vnd.acme.v2+json, text/\rhtml",
            Some("application/vnd.acme."),
            "version"
        ),
        None
    );
    assert_eq!(
        extract_accept_version("application/json; version=v2, text/\rhtml", None, "version"),
        None
    );
    let mut req_headers: RequestHeaders = RequestHeaders::default();
    req_headers.insert("x-api-version".to_owned(), VecDeque::new());
    set_request_header_reusing_slot(&mut req_headers, "x-api-version", "v1");
    assert_eq!(
        req_headers
            .get("x-api-version")
            .unwrap()
            .front()
            .map(String::as_str),
        Some("v1")
    );
    set_request_header_reusing_slot(&mut req_headers, "x-api-version", "v2");
    assert_eq!(
        req_headers
            .get("x-api-version")
            .unwrap()
            .front()
            .map(String::as_str),
        Some("v2")
    );
    let cfg: ApiVersionConfig = ApiVersionConfig::default()
        .with_strategies(vec![VersionSource::PathPrefix])
        .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active));
    let eng: ApiVersionEngine = ApiVersionEngine::compile(cfg).unwrap();
    let mut ctx: Context = make_ctx(Method::Get, "/v1/items", HttpVersion::Http1_1);
    assert!(matches!(
        eng.evaluate_request(&mut ctx),
        ApiVersionDecision::Allowed(_)
    ));
    assert!(matches!(
        eng.evaluate_request(&mut ctx),
        ApiVersionDecision::Allowed(_)
    ));
}

#[test]
fn api_version_wave14_large_maps_prefix_mask_and_sync_hook_coverage() {
    let mut ctx_big: Context = make_ctx(Method::Get, "/v1/items", HttpVersion::Http2);
    for i in 0..24usize {
        ctx_big
            .get_mut_attributes()
            .insert(format!("pad-{i}"), Arc::new(i));
        add_req_header(&mut ctx_big, &format!("x-pad-{i}"), "1");
        let mut rq: VecDeque<String> = VecDeque::new();
        rq.push_back("1".to_owned());
        ctx_big
            .get_mut_response()
            .get_mut_headers()
            .insert(format!("x-rpad-{i}"), rq);
    }
    assert!(find_resolved_attr_ref(&ctx_big).is_none());
    assert!(
        find_request_header_values(ctx_big.get_request().get_headers(), "x-api-version").is_none()
    );
    set_request_header_reusing_slot(
        ctx_big.get_mut_request().get_mut_headers(),
        "x-api-version",
        "v1",
    );
    set_request_header_reusing_slot(
        ctx_big.get_mut_request().get_mut_headers(),
        "x-api-version",
        "v2",
    );
    assert!(
        find_request_header_values(ctx_big.get_request().get_headers(), "x-api-version").is_some()
    );
    set_response_header(
        ctx_big.get_mut_response().get_mut_headers(),
        "x-api-version",
        "v1",
    );
    set_response_header(
        ctx_big.get_mut_response().get_mut_headers(),
        "x-api-version",
        "v2",
    );
    set_context_attr_reusing_slot(
        &mut ctx_big,
        ATTR_API_VERSION_MAP_KEY,
        Arc::new(ResolvedApiVersion {
            canonical_version: "v1".to_owned(),
            matched_token: "v1".to_owned(),
            source: VersionSource::Header,
            is_deprecated: false,
            is_sunset: false,
            policy_index: 0,
        }),
    );
    assert!(find_resolved_attr_ref(&ctx_big).is_some());
    set_context_attr_reusing_slot(
        &mut ctx_big,
        ATTR_API_VERSION_MAP_KEY,
        Arc::new(ResolvedApiVersion {
            canonical_version: "v2".to_owned(),
            matched_token: "v2".to_owned(),
            source: VersionSource::Header,
            is_deprecated: false,
            is_sunset: false,
            policy_index: 0,
        }),
    );

    let root_ex_eng: ApiVersionEngine = ApiVersionEngine::compile(
        ApiVersionConfig::default()
            .with_exempt_prefix("/")
            .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active)),
    )
    .unwrap();
    let mut ctx_rx: Context = make_ctx(Method::Get, "/anything", HttpVersion::Http2);
    assert_eq!(
        root_ex_eng.inner.evaluate_hook_sync(&mut ctx_rx),
        Some(Status::Continue)
    );

    let mut ctx_small_miss: Context = make_ctx(Method::Get, "/v1/items", HttpVersion::Http2);
    ctx_small_miss
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1usize));
    assert!(find_resolved_attr_ref(&ctx_small_miss).is_none());

    let sync_eng: ApiVersionEngine = ApiVersionEngine::compile(
        ApiVersionConfig::default()
            .with_mode(ApiVersionMode::Enforce)
            .with_strategies(vec![VersionSource::PathPrefix, VersionSource::Header])
            .with_strip_version_prefix(true)
            .with_resolved_request_header(Some("x-resolved-ver".to_owned()))
            .with_methods_mask(METHOD_BIT_GET)
            .with_exempt_prefix("/pub")
            .with_exempt_prefix("/health/live")
            .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active).with_alias("1"))
            .with_policy(ApiVersionPolicy::new(
                "v2",
                VersionLifecycle::Deprecated {
                    deprecation_ts: None,
                    sunset_http_date: None,
                    successor_link: None,
                },
            ))
            .with_policy(
                ApiVersionPolicy::new(
                    "v0",
                    VersionLifecycle::Sunset {
                        sunset_http_date: None,
                        successor_link: None,
                    },
                )
                .with_alias("legacy"),
            ),
    )
    .unwrap();

    let mut ctx_meth: Context = make_ctx(Method::Post, "/v1/items", HttpVersion::Http2);
    assert_eq!(
        sync_eng.inner.evaluate_hook_sync(&mut ctx_meth),
        Some(Status::Continue)
    );
    let mut ctx_short: Context = make_ctx(Method::Get, "/", HttpVersion::Http2);
    assert_eq!(sync_eng.inner.evaluate_hook_sync(&mut ctx_short), None);
    let mut ctx_ex_miss: Context = make_ctx(Method::Get, "/zzz", HttpVersion::Http2);
    assert_eq!(sync_eng.inner.evaluate_hook_sync(&mut ctx_ex_miss), None);
    let mut ctx_ex_hit: Context = make_ctx(Method::Get, "/pub/ok", HttpVersion::Http2);
    assert_eq!(
        sync_eng.inner.evaluate_hook_sync(&mut ctx_ex_hit),
        Some(Status::Continue)
    );
    let mut ctx_canon: Context = make_ctx(Method::Get, "/v1/orders", HttpVersion::Http2);
    assert_eq!(
        sync_eng.inner.evaluate_hook_sync(&mut ctx_canon),
        Some(Status::Continue)
    );
    assert_eq!(ctx_canon.get_request().get_path(), "/orders");
    let mut ctx_alias: Context = make_ctx(Method::Get, "/1/orders", HttpVersion::Http2);
    assert_eq!(
        sync_eng.inner.evaluate_hook_sync(&mut ctx_alias),
        Some(Status::Continue)
    );
    let mut ctx_dep: Context = make_ctx(Method::Get, "/v2/orders", HttpVersion::Http2);
    assert_eq!(
        sync_eng.inner.evaluate_hook_sync(&mut ctx_dep),
        Some(Status::Continue)
    );
    let mut ctx_sun_c: Context = make_ctx(Method::Get, "/v0/orders", HttpVersion::Http2);
    assert_eq!(sync_eng.inner.evaluate_hook_sync(&mut ctx_sun_c), None);
    let mut ctx_sun_a: Context = make_ctx(Method::Get, "/legacy/orders", HttpVersion::Http2);
    assert_eq!(sync_eng.inner.evaluate_hook_sync(&mut ctx_sun_a), None);
    let mut ctx_unk: Context = make_ctx(Method::Get, "/items", HttpVersion::Http2);
    add_req_header(&mut ctx_unk, "x-api-version", "v999");
    assert_eq!(sync_eng.inner.evaluate_hook_sync(&mut ctx_unk), None);

    let mon_eng: ApiVersionEngine = ApiVersionEngine::compile(
        ApiVersionConfig::default()
            .with_mode(ApiVersionMode::Monitor)
            .with_strategies(vec![VersionSource::Header])
            .with_policy(ApiVersionPolicy::new(
                "v0",
                VersionLifecycle::Sunset {
                    sunset_http_date: None,
                    successor_link: None,
                },
            )),
    )
    .unwrap();
    let mut ctx_mon_miss: Context = make_ctx(Method::Get, "/items", HttpVersion::Http2);
    assert_eq!(
        mon_eng.inner.evaluate_hook_sync(&mut ctx_mon_miss),
        Some(Status::Continue)
    );
    let mut ctx_mon_unk: Context = make_ctx(Method::Get, "/items", HttpVersion::Http2);
    add_req_header(&mut ctx_mon_unk, "x-api-version", "v999");
    assert_eq!(
        mon_eng.inner.evaluate_hook_sync(&mut ctx_mon_unk),
        Some(Status::Continue)
    );
    let mut ctx_mon_sun: Context = make_ctx(Method::Get, "/items", HttpVersion::Http2);
    add_req_header(&mut ctx_mon_sun, "x-api-version", "v0");
    assert_eq!(
        mon_eng.inner.evaluate_hook_sync(&mut ctx_mon_sun),
        Some(Status::Continue)
    );

    let def_eng: ApiVersionEngine = ApiVersionEngine::compile(
        ApiVersionConfig::default()
            .with_strategies(vec![VersionSource::Header])
            .with_resolved_request_header(None)
            .with_default_version("v1")
            .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active)),
    )
    .unwrap();
    let mut ctx_def: Context = make_ctx(Method::Get, "/items", HttpVersion::Http2);
    assert_eq!(
        def_eng.inner.evaluate_hook_sync(&mut ctx_def),
        Some(Status::Continue)
    );
}

#[test]
fn test_api_version_r80_coverage_edges() {
    assert_eq!(path_filter_bit(b"/a", 2), usize::from(b'a'));
    let mut big_q: RequestQuerys = RequestQuerys::default();
    for i in 0..20usize {
        let mut dq: VecDeque<String> = VecDeque::new();
        dq.push_back(format!("v{i}"));
        let _: Option<VecDeque<String>> = big_q.insert(format!("q{i}"), dq);
    }
    assert_eq!(find_query_param_front(&big_q, "q5"), Some("v5"));
    assert_eq!(find_query_param_front(&big_q, "missing"), None);
    let mut small_q: RequestQuerys = RequestQuerys::default();
    let mut sq: VecDeque<String> = VecDeque::new();
    sq.push_back("1".to_owned());
    let _: Option<VecDeque<String>> = small_q.insert("other".to_owned(), sq);
    assert_eq!(find_query_param_front(&small_q, "version"), None);
    let mut ctx_attr: Context = make_ctx(Method::Get, "/v1/a", HttpVersion::Http1_1);
    ctx_attr.set_attribute("unrelated", 1usize);
    let arc1: ArcAnySendSync = Arc::new(1usize);
    let arc2: ArcAnySendSync = Arc::new(2usize);
    set_context_attr_reusing_slot(&mut ctx_attr, "k.slot", Arc::clone(&arc1));
    set_context_attr_ref_reusing_slot(&mut ctx_attr, "k.ref", &arc1);
    set_context_attr_ref_reusing_slot(&mut ctx_attr, "k.ref", &arc2);
    for i in 0..20usize {
        ctx_attr.set_attribute(format!("av-pad-{i}"), i);
    }
    set_context_attr_ref_reusing_slot(&mut ctx_attr, "k.ref", &arc1);
    let mut empty_rh: ResponseHeaders = ResponseHeaders::default();
    append_response_header_unique(
        &mut empty_rh,
        LINK_HEADER,
        "<https://a>; rel=successor-version",
    );
    let mut empty_rh2: ResponseHeaders = ResponseHeaders::default();
    let accept_toks: [String; 1] = ["Accept".to_owned()];
    merge_vary_header(&mut empty_rh2, &accept_toks, "Accept");
    let mut big_rh: ResponseHeaders = ResponseHeaders::default();
    for i in 0..20usize {
        let mut dq: VecDeque<String> = VecDeque::new();
        dq.push_back("v".to_owned());
        let _: Option<VecDeque<String>> = big_rh.insert(format!("x-r-{i}"), dq);
    }
    append_response_header_unique(
        &mut big_rh,
        LINK_HEADER,
        "<https://a>; rel=successor-version",
    );
    merge_vary_header(&mut big_rh, &accept_toks, "Accept");
    let mut ex_cfg: ApiVersionConfig = ApiVersionConfig::default()
        .with_exempt_path("/")
        .with_exempt_path("/a")
        .with_exempt_path("/health")
        .with_resolved_request_header(None)
        .with_response_version_header(None)
        .with_strategies(vec![VersionSource::Header])
        .with_policy(ApiVersionPolicy::new(
            "v1",
            VersionLifecycle::Deprecated {
                deprecation_ts: Some(1_700_000_000),
                sunset_http_date: Some("Wed, 11 Nov 2026 11:11:11 GMT".to_owned()),
                successor_link: Some("https://docs.example.com/v2".to_owned()),
            },
        ));
    let ex_eng: ApiVersionEngine = ApiVersionEngine::compile(ex_cfg.clone()).unwrap();
    let mut ctx_r: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
    assert!(matches!(
        ex_eng.evaluate_request(&mut ctx_r),
        ApiVersionDecision::Skipped
    ));
    let mut ctx_non_ex: Context = make_ctx(Method::Get, "/hxxxxx", HttpVersion::Http1_1);
    add_req_header(&mut ctx_non_ex, DEFAULT_API_VERSION_HEADER, "v1");
    assert!(matches!(
        ex_eng.evaluate_request(&mut ctx_non_ex),
        ApiVersionDecision::Allowed(_)
    ));
    ctx_non_ex.get_mut_response().set_header("x-existing", "1");
    assert!(ex_eng.apply_response(&mut ctx_non_ex));
    let no_vary_eng: ApiVersionEngine =
        ApiVersionEngine::compile(ex_cfg.clone().with_emit_vary(false)).unwrap();
    let mut ctx_nv: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    add_req_header(&mut ctx_nv, DEFAULT_API_VERSION_HEADER, "v1");
    assert!(matches!(
        no_vary_eng.evaluate_request(&mut ctx_nv),
        ApiVersionDecision::Allowed(_)
    ));
    ctx_nv.get_mut_response().set_header("x-existing", "1");
    assert!(no_vary_eng.apply_response(&mut ctx_nv));
    for i in 0..12usize {
        ex_cfg = ex_cfg.with_exempt_path(format!("/skip-{i}"));
    }
    let many_ex_eng: ApiVersionEngine = ApiVersionEngine::compile(ex_cfg).unwrap();
    let mut ctx_hit_set: Context = make_ctx(Method::Get, "/skip-5", HttpVersion::Http1_1);
    assert!(matches!(
        many_ex_eng.evaluate_request(&mut ctx_hit_set),
        ApiVersionDecision::Skipped
    ));
    let mut ctx_miss_set: Context = make_ctx(Method::Get, "/skip-x", HttpVersion::Http1_1);
    add_req_header(&mut ctx_miss_set, DEFAULT_API_VERSION_HEADER, "v1");
    assert!(matches!(
        many_ex_eng.evaluate_request(&mut ctx_miss_set),
        ApiVersionDecision::Allowed(_)
    ));

    let empty_batch_eng: ApiVersionEngine = ApiVersionEngine::compile(
        ApiVersionConfig::default()
            .with_response_version_header(None)
            .with_emit_vary(false)
            .with_strategies(vec![VersionSource::Header])
            .with_policy(ApiVersionPolicy::new("v1", VersionLifecycle::Active)),
    )
    .unwrap();
    let mut ctx_eb: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    add_req_header(&mut ctx_eb, DEFAULT_API_VERSION_HEADER, "v1");
    assert!(matches!(
        empty_batch_eng.evaluate_request(&mut ctx_eb),
        ApiVersionDecision::Allowed(_)
    ));
    assert!(empty_batch_eng.apply_response(&mut ctx_eb));
    ctx_eb.get_mut_response().set_header(VARY, "Origin");
    ctx_eb
        .get_mut_response()
        .set_header(LINK_HEADER, "<https://a>; rel=\"successor-version\"");
    ctx_eb.get_mut_response().set_header(SUNSET_HEADER, "old");
    ctx_eb
        .get_mut_response()
        .set_header(DEPRECATION_HEADER, "old");
    assert!(empty_batch_eng.apply_response(&mut ctx_eb));

    let dep_eng: ApiVersionEngine = ApiVersionEngine::compile(
        ApiVersionConfig::default()
            .with_strategies(vec![VersionSource::Header])
            .with_emit_vary(true)
            .with_policy(ApiVersionPolicy::new(
                "v1",
                VersionLifecycle::Deprecated {
                    deprecation_ts: Some(1_700_000_000),
                    sunset_http_date: Some("Wed, 11 Nov 2026 11:11:11 GMT".to_owned()),
                    successor_link: Some("https://docs.example.com/v2".to_owned()),
                },
            )),
    )
    .unwrap();
    let mut ctx_sm_upd: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    add_req_header(&mut ctx_sm_upd, DEFAULT_API_VERSION_HEADER, "v1");
    assert!(matches!(
        dep_eng.evaluate_request(&mut ctx_sm_upd),
        ApiVersionDecision::Allowed(_)
    ));
    let _: Option<VecDeque<String>> = ctx_sm_upd
        .get_mut_response()
        .get_mut_headers()
        .insert(DEFAULT_RESPONSE_VERSION_HEADER.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = ctx_sm_upd
        .get_mut_response()
        .get_mut_headers()
        .insert(SUNSET_HEADER.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = ctx_sm_upd
        .get_mut_response()
        .get_mut_headers()
        .insert(DEPRECATION_HEADER.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = ctx_sm_upd
        .get_mut_response()
        .get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    ctx_sm_upd.get_mut_response().set_header(
        LINK_HEADER,
        "<https://docs.example.com/v2>; rel=\"successor-version\"",
    );
    assert!(dep_eng.apply_response(&mut ctx_sm_upd));
    assert!(dep_eng.apply_response(&mut ctx_sm_upd));
    ctx_sm_upd
        .get_mut_response()
        .set_header(DEFAULT_RESPONSE_VERSION_HEADER, "v0")
        .set_header(SUNSET_HEADER, "old")
        .set_header(DEPRECATION_HEADER, "old")
        .set_header(LINK_HEADER, "<https://other>; rel=\"alternate\"")
        .set_header(VARY, "Origin")
        .set_header("x-other-headr", "1")
        .set_header("host", "example.com")
        .set_header("server", "hyperlane")
        .set_header("x-eleven-ch", "1");
    assert!(dep_eng.apply_response(&mut ctx_sm_upd));

    let mut ctx_lg_all: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    add_req_header(&mut ctx_lg_all, DEFAULT_API_VERSION_HEADER, "v1");
    assert!(matches!(
        dep_eng.evaluate_request(&mut ctx_lg_all),
        ApiVersionDecision::Allowed(_)
    ));
    ctx_lg_all.get_mut_response().set_header("x-seed", "1");
    ctx_lg_all.get_mut_response().get_mut_headers().reserve(32);
    assert!(dep_eng.apply_response(&mut ctx_lg_all));

    let mut ctx_lg_none: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    add_req_header(&mut ctx_lg_none, DEFAULT_API_VERSION_HEADER, "v1");
    assert!(matches!(
        empty_batch_eng.evaluate_request(&mut ctx_lg_none),
        ApiVersionDecision::Allowed(_)
    ));
    ctx_lg_none.get_mut_response().set_header("x-seed", "1");
    ctx_lg_none.get_mut_response().get_mut_headers().reserve(32);
    assert!(empty_batch_eng.apply_response(&mut ctx_lg_none));

    let mut hdrs_fn: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> = hdrs_fn.insert("x-t".to_owned(), VecDeque::new());
    set_response_header(&mut hdrs_fn, "x-t", "a");
    set_response_header(&mut hdrs_fn, "x-t", "a");
    let mut hdrs_empty_app: ResponseHeaders = ResponseHeaders::default();
    append_response_header_unique(&mut hdrs_empty_app, LINK_HEADER, "l1");
    append_response_header_unique(&mut hdrs_empty_app, LINK_HEADER, "l1");
    append_response_header_unique(&mut hdrs_empty_app, LINK_HEADER, "l2");
    let mut hdrs_big_app: ResponseHeaders = ResponseHeaders::default();
    hdrs_big_app.reserve(32);
    hdrs_big_app.insert("x-seed".to_owned(), VecDeque::from(["1".to_owned()]));
    append_response_header_unique(&mut hdrs_big_app, LINK_HEADER, "l1");
    append_response_header_unique(&mut hdrs_big_app, LINK_HEADER, "l1");

    let mut hdrs_v_empty: ResponseHeaders = ResponseHeaders::default();
    let vtoks: Vec<String> = vec!["Api-Version".to_owned(), "Accept".to_owned()];
    merge_vary_header(&mut hdrs_v_empty, &vtoks, "Api-Version, Accept");
    let mut hdrs_v_sm: ResponseHeaders = ResponseHeaders::default();
    hdrs_v_sm.insert(VARY.to_owned(), VecDeque::from(["Accept".to_owned()]));
    merge_vary_header(&mut hdrs_v_sm, &vtoks, "Api-Version, Accept");
    let mut hdrs_v_sm_miss: ResponseHeaders = ResponseHeaders::default();
    hdrs_v_sm_miss.insert("x-seed".to_owned(), VecDeque::from(["1".to_owned()]));
    merge_vary_header(&mut hdrs_v_sm_miss, &vtoks, "Api-Version, Accept");
    let mut hdrs_v_lg: ResponseHeaders = ResponseHeaders::default();
    hdrs_v_lg.reserve(32);
    hdrs_v_lg.insert("x-seed".to_owned(), VecDeque::from(["1".to_owned()]));
    merge_vary_header(&mut hdrs_v_lg, &vtoks, "Api-Version, Accept");
    merge_vary_header(&mut hdrs_v_lg, &vtoks, "Api-Version, Accept");

    let toks_64: Vec<String> = (0..64usize).map(|i: usize| format!("X-V-{i}")).collect();
    let mut dq_64: VecDeque<String> = VecDeque::from(["X-V-0".to_owned()]);
    merge_vary_values_in_place(&mut dq_64, &toks_64, "J");
    let mut dq_star: VecDeque<String> = VecDeque::from(["Origin, *".to_owned()]);
    merge_vary_values_in_place(&mut dq_star, &vtoks, "Api-Version, Accept");
    let toks_65: Vec<String> = (0..65usize).map(|i: usize| format!("X-V-{i}")).collect();
    let mut dq_65: VecDeque<String> = VecDeque::from(["X-V-0".to_owned()]);
    merge_vary_values_in_place(&mut dq_65, &toks_65, "J");
    let mut dq_all: VecDeque<String> = VecDeque::from(["Accept, Api-Version".to_owned()]);
    merge_vary_values_in_place(&mut dq_all, &vtoks, "Api-Version, Accept");
}
