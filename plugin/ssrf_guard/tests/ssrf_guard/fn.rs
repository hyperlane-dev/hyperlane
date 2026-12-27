use super::*;

fn test_runtime() -> Runtime {
    Builder::new_current_thread().enable_all().build().unwrap()
}

fn build_url(scheme: &str, rest: &str) -> String {
    let mut out: String = String::with_capacity(scheme.len() + 3 + rest.len());
    out.push_str(scheme);
    out.push(':');
    out.push('/');
    out.push('/');
    out.push_str(rest);
    out
}

fn make_ctx(method: Method, path: &str, version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method);
    req.set_path(path.to_owned());
    req.set_version(version);
    ctx
}

fn add_query(ctx: &mut Context, key: &str, val: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_querys()
        .insert(key.to_owned(), dq);
}

fn add_header(ctx: &mut Context, key: &str, val: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), dq);
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

#[test]
fn test_presets_builders_validation_and_error_display() {
    let strict: SsrfGuardPolicy = SsrfGuardPolicy::from_preset(SsrfGuardPreset::StrictCloudEdge);
    assert!(strict.get_enabled());
    assert!(!strict.get_monitor_only());
    assert!(!strict.get_allow_http());
    assert_eq!(
        strict.get_reject_status(),
        SsrfGuardRejectStatus::Forbidden403
    );
    assert_eq!(strict.get_allowed_ports().as_slice(), &[443]);
    assert!(strict.get_emit_guard_header());

    let webhook: SsrfGuardPolicy = SsrfGuardPolicy::from_preset(SsrfGuardPreset::WebhookStandard);
    assert!(webhook.get_allow_http());
    assert_eq!(
        webhook.get_reject_status(),
        SsrfGuardRejectStatus::BadRequest400
    );
    assert_eq!(webhook.get_allowed_ports().as_slice(), &[80, 443]);
    assert!(!webhook.get_emit_guard_header());

    let mesh: SsrfGuardPolicy = SsrfGuardPolicy::from_preset(SsrfGuardPreset::InternalMesh);
    assert!(mesh.get_allow_private_ips());
    assert!(!mesh.get_allow_loopback());
    assert!(mesh.get_block_cloud_metadata());

    let audit: SsrfGuardPolicy = SsrfGuardPolicy::from_preset(SsrfGuardPreset::AuditOnly);
    assert!(audit.get_monitor_only());
    assert!(audit.get_emit_guard_header());

    let disabled: SsrfGuardPolicy = SsrfGuardPolicy::from_preset(SsrfGuardPreset::Disabled);
    assert!(!disabled.get_enabled());

    let custom: SsrfGuardPolicy = SsrfGuardPolicy::default()
        .with_enabled(true)
        .with_monitor_only(false)
        .with_reject_status(SsrfGuardRejectStatus::BadRequest400)
        .with_enforced_methods(METHOD_BIT_GET | METHOD_BIT_POST)
        .with_allow_http(true)
        .with_allow_private_ips(true)
        .with_allow_loopback(true)
        .with_block_cloud_metadata(false)
        .with_block_userinfo(false)
        .with_max_url_length(1024)
        .with_allowed_ports(vec![80, 443, 8443])
        .with_allowed_host("api.example.com")
        .with_blocked_host("*.evil.test")
        .with_query_params(vec!["url".to_owned()])
        .with_header_names(vec!["X-Callback-Url".to_owned()])
        .with_emit_guard_header(false);
    assert_eq!(custom.get_max_url_length(), 1024);
    assert_eq!(
        custom.get_enforced_methods(),
        METHOD_BIT_GET | METHOD_BIT_POST
    );
    assert_eq!(SsrfGuardRejectStatus::BadRequest400.as_u16(), 400);
    assert_eq!(SsrfGuardRejectStatus::Forbidden403.as_u16(), 403);
    assert_eq!(
        SsrfGuardRejectStatus::BadRequest400.to_http_status(),
        HttpStatus::BadRequest
    );
    assert_eq!(
        SsrfGuardRejectStatus::Forbidden403.to_http_status(),
        HttpStatus::Forbidden
    );
    assert_eq!(
        SsrfGuardOutcome::Allowed.as_header_value(),
        VALUE_SSRF_GUARD_ALLOW
    );
    assert_eq!(
        SsrfGuardOutcome::Monitored.as_header_value(),
        VALUE_SSRF_GUARD_MONITOR
    );
    assert_eq!(
        SsrfGuardOutcome::Blocked.as_header_value(),
        VALUE_SSRF_GUARD_BLOCK
    );
    assert_eq!(
        SsrfGuardOutcome::Bypassed.as_header_value(),
        VALUE_SSRF_GUARD_BYPASS
    );

    let err_path: SsrfGuardError = SsrfGuardEngine::compile(
        SsrfGuardConfig::default().with_exact_rule("no-slash", SsrfGuardPolicy::default()),
    )
    .err()
    .unwrap();
    assert!(format!("{err_path}").contains("must start with '/'"));

    let err_empty_path: SsrfGuardError =
        SsrfGuardEngine::compile(SsrfGuardConfig::default().with_excluded_path(""))
            .err()
            .unwrap();
    assert!(matches!(err_empty_path, SsrfGuardError::InvalidPath(_)));

    let err_ctl_path: SsrfGuardError =
        SsrfGuardEngine::compile(SsrfGuardConfig::default().with_excluded_prefix("/bad path"))
            .err()
            .unwrap();
    assert!(matches!(err_ctl_path, SsrfGuardError::InvalidPath(_)));

    let err_max_zero: SsrfGuardError = SsrfGuardEngine::compile(
        SsrfGuardConfig::default()
            .with_default_policy(SsrfGuardPolicy::default().with_max_url_length(0)),
    )
    .err()
    .unwrap();
    assert!(format!("{err_max_zero}").contains("1..=65536"));

    let err_max_over: SsrfGuardError =
        SsrfGuardEngine::compile(SsrfGuardConfig::default().with_default_policy(
            SsrfGuardPolicy::default().with_max_url_length(MAX_CONFIGURABLE_URL_LENGTH + 1),
        ))
        .err()
        .unwrap();
    assert!(matches!(
        err_max_over,
        SsrfGuardError::InvalidMaxUrlLength(_)
    ));

    let err_host_empty: SsrfGuardError = SsrfGuardEngine::compile(
        SsrfGuardConfig::default()
            .with_default_policy(SsrfGuardPolicy::default().with_allowed_host("   ")),
    )
    .err()
    .unwrap();
    assert!(format!("{err_host_empty}").contains("invalid host pattern"));

    let err_host_wild: SsrfGuardError = SsrfGuardEngine::compile(
        SsrfGuardConfig::default()
            .with_default_policy(SsrfGuardPolicy::default().with_allowed_host("*.bad*host")),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_host_wild,
        SsrfGuardError::InvalidHostPattern(_)
    ));

    let err_host_slash: SsrfGuardError = SsrfGuardEngine::compile(
        SsrfGuardConfig::default()
            .with_default_policy(SsrfGuardPolicy::default().with_blocked_host("a/b")),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_host_slash,
        SsrfGuardError::InvalidHostPattern(_)
    ));

    let err_host_dot: SsrfGuardError = SsrfGuardEngine::compile(
        SsrfGuardConfig::default()
            .with_default_policy(SsrfGuardPolicy::default().with_blocked_host("*.")),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_host_dot,
        SsrfGuardError::InvalidHostPattern(_)
    ));

    let err_host_only_dot: SsrfGuardError = SsrfGuardEngine::compile(
        SsrfGuardConfig::default()
            .with_default_policy(SsrfGuardPolicy::default().with_blocked_host(".")),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_host_only_dot,
        SsrfGuardError::InvalidHostPattern(_)
    ));

    let err_host_ctl: SsrfGuardError = SsrfGuardEngine::compile(
        SsrfGuardConfig::default()
            .with_default_policy(SsrfGuardPolicy::default().with_blocked_host("bad host")),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_host_ctl,
        SsrfGuardError::InvalidHostPattern(_)
    ));

    let err_param: SsrfGuardError = SsrfGuardEngine::compile(
        SsrfGuardConfig::default()
            .with_default_policy(SsrfGuardPolicy::default().with_query_params(vec!["".to_owned()])),
    )
    .err()
    .unwrap();
    assert!(format!("{err_param}").contains("invalid query parameter"));

    let err_param_ctl: SsrfGuardError =
        SsrfGuardEngine::compile(SsrfGuardConfig::default().with_default_policy(
            SsrfGuardPolicy::default().with_query_params(vec!["bad param".to_owned()]),
        ))
        .err()
        .unwrap();
    assert!(matches!(err_param_ctl, SsrfGuardError::InvalidParamName(_)));

    let err_hdr: SsrfGuardError = SsrfGuardEngine::compile(
        SsrfGuardConfig::default()
            .with_default_policy(SsrfGuardPolicy::default().with_header_names(vec!["".to_owned()])),
    )
    .err()
    .unwrap();
    assert!(format!("{err_hdr}").contains("invalid request header"));

    let err_hdr_ctl: SsrfGuardError =
        SsrfGuardEngine::compile(SsrfGuardConfig::default().with_default_policy(
            SsrfGuardPolicy::default().with_header_names(vec!["bad hdr".to_owned()]),
        ))
        .err()
        .unwrap();
    assert!(matches!(err_hdr_ctl, SsrfGuardError::InvalidHeaderName(_)));

    let err_dup_exact: SsrfGuardError = SsrfGuardEngine::compile(
        SsrfGuardConfig::default()
            .with_exact_rule("/hook", SsrfGuardPolicy::default())
            .with_exact_rule("/hook/", SsrfGuardPolicy::default()),
    )
    .err()
    .unwrap();
    assert!(format!("{err_dup_exact}").contains("duplicate ssrf-guard path rule"));

    let err_dup_prefix: SsrfGuardError = SsrfGuardEngine::compile(
        SsrfGuardConfig::default()
            .with_prefix_rule("/api", SsrfGuardPolicy::default())
            .with_prefix_rule("/api/", SsrfGuardPolicy::default()),
    )
    .err()
    .unwrap();
    assert!(matches!(err_dup_prefix, SsrfGuardError::DuplicateRule(_)));

    let err_already: String = format!("{}", SsrfGuardError::AlreadyInitialized);
    assert!(err_already.contains("already initialized"));

    let root_norm: Box<str> = normalize_rule_path("/").unwrap();
    assert_eq!(root_norm.as_ref(), "/");
    assert_eq!(normalize_lookup_path("/"), "/");
    assert_eq!(normalize_lookup_path("/a/b/"), "/a/b");
    assert_eq!(normalize_lookup_path("///"), "/");
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/api/v1", "/api"));
    assert!(!matches_segment_prefix("/apiv2", "/api"));

    assert_eq!(method_to_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_to_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_to_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_to_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(method_to_bit(&Method::Trace), METHOD_BIT_OTHER);
}

#[test]
fn test_simd_prefilter_and_url_parser_and_obfuscated_ips() {
    assert!(!has_unsafe_url_bytes_simd(b"abc"));
    assert!(has_unsafe_url_bytes_simd(b"ab\nc"));
    assert!(has_unsafe_url_bytes_simd(b"ab\x7fc"));
    assert!(has_unsafe_url_bytes_simd(b"ab\\c"));
    assert!(has_unsafe_url_bytes_simd(b"ab c"));
    assert!(!has_unsafe_url_bytes_simd(
        b"https:abcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!$&'()*+,;="
    ));
    assert!(has_unsafe_url_bytes_simd(
        b"0123456789abcdef\r\n0123456789abcdef"
    ));
    assert!(has_unsafe_url_bytes_simd(
        b"0123456789abcdef0123456789abcde\\"
    ));
    assert!(has_unsafe_url_bytes_simd(
        b"0123456789abcdef0123456789abcde\x7f"
    ));
    assert!(has_unsafe_url_bytes_simd(
        b"0123456789abcdef0123456789abcde\x00"
    ));

    let webhook_cfg: SsrfGuardConfig =
        SsrfGuardConfig::from_preset(SsrfGuardPreset::WebhookStandard).with_default_policy(
            SsrfGuardPolicy::from_preset(SsrfGuardPreset::WebhookStandard)
                .with_allowed_ports(Vec::new()),
        );
    let ok_https: SsrfGuardInspection = webhook_cfg
        .validate_target_url(&build_url("https", "api.example.com/v1/notify?ok=1#frag"))
        .unwrap();
    assert!(ok_https.get_allowed());
    assert!(ok_https.get_is_https());
    assert_eq!(ok_https.get_port(), Some(443));
    assert_eq!(ok_https.get_threat(), None);

    let ok_http: SsrfGuardInspection = webhook_cfg
        .inspect_url(&build_url("HTTP", "API.EXAMPLE.COM:8080/hook"))
        .unwrap();
    assert!(ok_http.get_allowed());
    assert!(!ok_http.get_is_https());
    assert_eq!(ok_http.get_port(), Some(8080));

    let long_upper_host: String = format!("{}.EXAMPLE.COM", "A".repeat(260));
    let ok_long_host: SsrfGuardInspection = webhook_cfg
        .validate_target_url(&build_url("https", &long_upper_host))
        .unwrap();
    assert!(ok_long_host.get_allowed());

    let strict_cfg: SsrfGuardConfig = SsrfGuardConfig::default();
    assert_eq!(
        strict_cfg
            .validate_target_url(&build_url("http", "api.example.com/hook"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::DisallowedScheme)
    );
    assert_eq!(
        strict_cfg
            .validate_target_url("short")
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::DisallowedScheme)
    );
    assert_eq!(
        strict_cfg
            .validate_target_url("http:missing-slashes")
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::DisallowedScheme)
    );
    for scheme in ["file", "gopher", "dict", "ftp", "ldap"] {
        assert_eq!(
            webhook_cfg
                .validate_target_url(&build_url(scheme, "127.0.0.1/etc/passwd"))
                .unwrap()
                .get_threat(),
            Some(SsrfGuardThreat::DisallowedScheme)
        );
    }
    assert_eq!(
        webhook_cfg
            .validate_target_url("javascript:alert(1)")
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::DisallowedScheme)
    );
    assert_eq!(
        webhook_cfg
            .validate_target_url("data:text/html,hi")
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::DisallowedScheme)
    );

    assert_eq!(
        webhook_cfg
            .validate_target_url(&build_url("http", "allowed.com@169.254.169.254/latest"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::UserinfoSpoofing)
    );
    let allow_userinfo_cfg: SsrfGuardConfig = SsrfGuardConfig::default().with_default_policy(
        SsrfGuardPolicy::from_preset(SsrfGuardPreset::WebhookStandard)
            .with_block_userinfo(false)
            .with_allowed_ports(Vec::new()),
    );
    assert_eq!(
        allow_userinfo_cfg
            .validate_target_url(&build_url("http", "allowed.com@169.254.169.254/latest"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::CloudMetadataHost)
    );
    assert_eq!(
        allow_userinfo_cfg
            .validate_target_url(&build_url("http", "user@"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::MalformedUrl)
    );

    assert_eq!(
        webhook_cfg
            .validate_target_url(&build_url("http", ""))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::MalformedUrl)
    );
    assert_eq!(
        webhook_cfg
            .validate_target_url(&build_url("http", ":80/path"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::MalformedUrl)
    );
    assert_eq!(
        webhook_cfg
            .validate_target_url(&build_url("http", "example.com:0/path"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::MalformedUrl)
    );
    assert_eq!(
        webhook_cfg
            .validate_target_url(&build_url("http", "example.com:99999/path"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::MalformedUrl)
    );
    assert_eq!(
        webhook_cfg
            .validate_target_url(&build_url("http", "example.com:123456/path"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::MalformedUrl)
    );
    assert_eq!(
        webhook_cfg
            .validate_target_url(&build_url("http", "example.com:abc/path"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::MalformedUrl)
    );
    assert_eq!(
        webhook_cfg
            .validate_target_url(&build_url("http", "[::1/path"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::MalformedUrl)
    );
    assert_eq!(
        webhook_cfg
            .validate_target_url(&build_url("http", "[::1]bad/path"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::MalformedUrl)
    );
    assert_eq!(
        webhook_cfg
            .validate_target_url(&build_url("http", "[not-an-ipv6]/path"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::MalformedUrl)
    );
    assert_eq!(
        webhook_cfg
            .validate_target_url(&build_url("http", ".../path"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::MalformedUrl)
    );

    let short_max_cfg: SsrfGuardConfig = SsrfGuardConfig::default().with_default_policy(
        SsrfGuardPolicy::from_preset(SsrfGuardPreset::WebhookStandard).with_max_url_length(16),
    );
    assert_eq!(
        short_max_cfg
            .validate_target_url(&build_url("https", "api.example.com/very/long"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::UrlTooLong)
    );
    assert_eq!(
        webhook_cfg
            .validate_target_url(&build_url("https", "api.example.com/\r\nX-Injected:1"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::ControlOrInjection)
    );

    let port_cfg: SsrfGuardConfig = SsrfGuardConfig::from_preset(SsrfGuardPreset::WebhookStandard);
    assert_eq!(
        port_cfg
            .validate_target_url(&build_url("https", "api.example.com:8443/hook"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::DisallowedPort)
    );

    for meta_host in [
        "169.254.169.254",
        "169.254.170.2",
        "169.254.169.253",
        "100.100.100.200",
        "[fd00:ec2::254]",
        "metadata.google.internal",
        "metadata.google.internal.",
        "metadata.goog",
        "instance-data",
        "metadata.azure.internal",
        "metadata.tencentyun.com",
        "[::ffff:169.254.169.254]",
        "[::ffff:a9fe:a9fe]",
        "[64:ff9b::169.254.169.254]",
        "[2002:a9fe:a9fe::1]",
    ] {
        assert_eq!(
            webhook_cfg
                .validate_target_url(&build_url(
                    "http",
                    &format!("{meta_host}/latest/meta-data/")
                ))
                .unwrap()
                .get_threat(),
            Some(SsrfGuardThreat::CloudMetadataHost),
            "expected CloudMetadataHost for {meta_host}"
        );
    }

    for loopback_host in [
        "127.0.0.1",
        "2130706433",
        "0x7f000001",
        "0X7F000001",
        "0177.0.0.1",
        "017700000001",
        "127.1",
        "127.0.1",
        "[::1]",
        "[::1]:8080",
        "[::ffff:127.0.0.1]",
        "[::ffff:7f00:1]",
        "[::127.0.0.1]",
        "localhost",
        "sub.localhost",
    ] {
        assert_eq!(
            webhook_cfg
                .validate_target_url(&build_url("http", loopback_host))
                .unwrap()
                .get_threat(),
            Some(SsrfGuardThreat::LoopbackAddress),
            "expected LoopbackAddress for {loopback_host}"
        );
    }

    for link_local_host in [
        "169.254.1.2",
        "[fe80::1]",
        "[fe80::1%25eth0]",
        "printer.local",
    ] {
        assert_eq!(
            webhook_cfg
                .validate_target_url(&build_url("http", link_local_host))
                .unwrap()
                .get_threat(),
            Some(SsrfGuardThreat::LinkLocalAddress),
            "expected LinkLocalAddress for {link_local_host}"
        );
    }

    for private_host in [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "[fc00::1]",
        "[fd12:3456::1]",
        "db.service.internal",
    ] {
        assert_eq!(
            webhook_cfg
                .validate_target_url(&build_url("http", private_host))
                .unwrap()
                .get_threat(),
            Some(SsrfGuardThreat::PrivateNetworkAddress),
            "expected PrivateNetworkAddress for {private_host}"
        );
    }

    for reserved_host in [
        "0.0.0.0",
        "[::]",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "192.0.0.1",
        "192.0.2.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "[ff02::1]",
        "[2001:db8::1]",
    ] {
        assert_eq!(
            webhook_cfg
                .validate_target_url(&build_url("http", reserved_host))
                .unwrap()
                .get_threat(),
            Some(SsrfGuardThreat::UnspecifiedOrReservedAddress),
            "expected UnspecifiedOrReservedAddress for {reserved_host}"
        );
    }

    assert!(
        webhook_cfg
            .validate_target_url(&build_url("https", "[2606:4700:4700::1111]/dns"))
            .unwrap()
            .get_allowed()
    );
    assert!(
        webhook_cfg
            .validate_target_url(&build_url("https", "1.1.1.1/dns"))
            .unwrap()
            .get_allowed()
    );

    assert_eq!(parse_obfuscated_ipv4(""), None);
    assert_eq!(parse_obfuscated_ipv4("1.2.3.4.5"), None);
    assert_eq!(parse_obfuscated_ipv4("1..2"), None);
    assert_eq!(parse_obfuscated_ipv4("0x"), None);
    assert_eq!(parse_obfuscated_ipv4("0x100000000"), None);
    assert_eq!(parse_obfuscated_ipv4("0xzz"), None);
    assert_eq!(parse_obfuscated_ipv4("08"), None);
    assert_eq!(parse_obfuscated_ipv4("040000000000"), None);
    assert_eq!(parse_obfuscated_ipv4("4294967296"), None);
    assert_eq!(parse_obfuscated_ipv4("1a.example.com"), None);
    assert_eq!(parse_obfuscated_ipv4("256.1"), None);
    assert_eq!(parse_obfuscated_ipv4("1.16777216"), None);
    assert_eq!(parse_obfuscated_ipv4("256.1.1"), None);
    assert_eq!(parse_obfuscated_ipv4("1.256.1"), None);
    assert_eq!(parse_obfuscated_ipv4("1.1.65536"), None);
    assert_eq!(parse_obfuscated_ipv4("256.1.1.1"), None);
    assert_eq!(parse_obfuscated_ipv4("1.256.1.1"), None);
    assert_eq!(parse_obfuscated_ipv4("1.1.256.1"), None);
    assert_eq!(parse_obfuscated_ipv4("1.1.1.256"), None);

    let mesh_cfg: SsrfGuardConfig = SsrfGuardConfig::from_preset(SsrfGuardPreset::InternalMesh);
    assert!(
        mesh_cfg
            .validate_target_url(&build_url("http", "10.1.2.3:8080/internal"))
            .unwrap()
            .get_allowed()
    );
    assert!(
        mesh_cfg
            .validate_target_url(&build_url("http", "[fd12::1]/internal"))
            .unwrap()
            .get_allowed()
    );
    assert!(
        mesh_cfg
            .validate_target_url(&build_url("http", "svc.cluster.internal/health"))
            .unwrap()
            .get_allowed()
    );

    let loopback_ok: SsrfGuardConfig = SsrfGuardConfig::default().with_default_policy(
        SsrfGuardPolicy::from_preset(SsrfGuardPreset::InternalMesh).with_allow_loopback(true),
    );
    assert!(
        loopback_ok
            .validate_target_url(&build_url("http", "127.0.0.1:8080/test"))
            .unwrap()
            .get_allowed()
    );
    assert!(
        loopback_ok
            .validate_target_url(&build_url("http", "[::1]:8080/test"))
            .unwrap()
            .get_allowed()
    );
    assert!(
        loopback_ok
            .validate_target_url(&build_url("http", "localhost:8080/test"))
            .unwrap()
            .get_allowed()
    );

    let host_policy_cfg: SsrfGuardConfig = SsrfGuardConfig::default().with_default_policy(
        SsrfGuardPolicy::from_preset(SsrfGuardPreset::WebhookStandard)
            .with_allowed_ports(Vec::new())
            .with_allowed_host("api.trusted.com")
            .with_allowed_host("*.partner.org")
            .with_allowed_host("2606:4700:4700::1111")
            .with_blocked_host("bad.partner.org")
            .with_blocked_host("*.blocked.partner.org")
            .with_blocked_host("2606:4700:4700::1001"),
    );
    assert!(
        host_policy_cfg
            .validate_target_url(&build_url("https", "api.trusted.com/v1"))
            .unwrap()
            .get_allowed()
    );
    assert!(
        host_policy_cfg
            .validate_target_url(&build_url("https", "hook.partner.org/v1"))
            .unwrap()
            .get_allowed()
    );
    assert!(
        host_policy_cfg
            .validate_target_url(&build_url("https", "[2606:4700:4700::1111]/v1"))
            .unwrap()
            .get_allowed()
    );
    assert_eq!(
        host_policy_cfg
            .validate_target_url(&build_url("https", "bad.partner.org/v1"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::BlockedHost)
    );
    assert_eq!(
        host_policy_cfg
            .validate_target_url(&build_url("https", "x.blocked.partner.org/v1"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::BlockedHost)
    );
    assert_eq!(
        host_policy_cfg
            .validate_target_url(&build_url("https", "unlisted.example.com/v1"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::BlockedHost)
    );
    assert_eq!(
        host_policy_cfg
            .validate_target_url(&build_url("https", "[2606:4700:4700::1001]/v1"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::BlockedHost)
    );
    assert_eq!(
        host_policy_cfg
            .validate_target_url(&build_url("https", "[2001:4860:4860::8888]/v1"))
            .unwrap()
            .get_threat(),
        Some(SsrfGuardThreat::BlockedHost)
    );

    let disabled_cfg: SsrfGuardConfig = SsrfGuardConfig::from_preset(SsrfGuardPreset::Disabled);
    assert!(
        disabled_cfg
            .validate_target_url(&build_url("http", "169.254.169.254/latest"))
            .unwrap()
            .get_allowed()
    );
    let disabled_engine: SsrfGuardEngine = SsrfGuardEngine::compile(disabled_cfg).unwrap();
    assert!(
        disabled_engine
            .inspect_url(&build_url("http", "169.254.169.254/latest"))
            .get_allowed()
    );
}

#[test]
fn test_engine_middleware_rules_wire_frames_and_telemetry() {
    let rt: Runtime = test_runtime();
    let cfg: SsrfGuardConfig = SsrfGuardConfig::from_preset(SsrfGuardPreset::WebhookStandard)
        .with_default_policy(
            SsrfGuardPolicy::from_preset(SsrfGuardPreset::WebhookStandard)
                .with_allowed_ports(Vec::new())
                .with_emit_guard_header(true),
        )
        .with_exact_rule(
            "/audit",
            SsrfGuardPolicy::from_preset(SsrfGuardPreset::AuditOnly),
        )
        .with_prefix_rule(
            "/strict",
            SsrfGuardPolicy::from_preset(SsrfGuardPreset::StrictCloudEdge),
        )
        .with_prefix_rule(
            "/disabled",
            SsrfGuardPolicy::from_preset(SsrfGuardPreset::Disabled),
        )
        .with_prefix_rule(
            "/post-only",
            SsrfGuardPolicy::from_preset(SsrfGuardPreset::WebhookStandard)
                .with_enforced_methods(METHOD_BIT_POST),
        )
        .with_excluded_path("/healthz")
        .with_excluded_prefix("/static")
        .with_skip_if_present(true);

    let engine: SsrfGuardEngine = SsrfGuardEngine::compile(cfg).unwrap();

    let mut ctx_excl_exact: Context = make_ctx(Method::Get, "/healthz", HttpVersion::Http1_1);
    add_query(
        &mut ctx_excl_exact,
        "url",
        &build_url("http", "169.254.169.254"),
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_excl_exact),
        Ok(Status::Continue)
    );
    assert_eq!(
        SsrfGuardPlugin::get_summary(&ctx_excl_exact)
            .unwrap()
            .get_outcome(),
        SsrfGuardOutcome::Bypassed
    );

    let mut ctx_excl_pref: Context = make_ctx(Method::Get, "/static/app.js", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_request(&mut ctx_excl_pref),
        Ok(Status::Continue)
    );
    assert_eq!(
        SsrfGuardPlugin::get_summary(&ctx_excl_pref)
            .unwrap()
            .get_outcome(),
        SsrfGuardOutcome::Bypassed
    );

    let mut ctx_short_path: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_request(&mut ctx_short_path),
        Ok(Status::Continue)
    );

    let mut ctx_disabled: Context = make_ctx(Method::Get, "/disabled/test", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_request(&mut ctx_disabled),
        Ok(Status::Continue)
    );
    assert_eq!(engine.apply_response_headers(&mut ctx_disabled), 0);

    let mut ctx_method_bypass: Context =
        make_ctx(Method::Get, "/post-only/item", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_request(&mut ctx_method_bypass),
        Ok(Status::Continue)
    );

    let mut ctx_clean: Context = make_ctx(Method::Post, "/webhooks", HttpVersion::Http1_1);
    add_query(
        &mut ctx_clean,
        "url",
        &build_url("https", "api.example.com/ok"),
    );
    add_query(&mut ctx_clean, "callback", "   ");
    add_header(
        &mut ctx_clean,
        "x-callback-url",
        &build_url("https", "cb.example.com/ok"),
    );
    add_header(&mut ctx_clean, "x-webhook-url", "   ");
    assert_eq!(
        engine.evaluate_request(&mut ctx_clean),
        Ok(Status::Continue)
    );
    assert_eq!(
        SsrfGuardPlugin::get_summary(&ctx_clean)
            .unwrap()
            .get_inspected_targets(),
        2
    );
    assert_eq!(engine.apply_response_headers(&mut ctx_clean), 1);
    assert_eq!(engine.apply_response_headers(&mut ctx_clean), 0);

    let mut ctx_many: Context = make_ctx(Method::Post, "/webhooks", HttpVersion::Http1_1);
    for (idx, param) in ["url", "callback", "webhook", "endpoint", "target", "dest"]
        .iter()
        .enumerate()
    {
        add_query(
            &mut ctx_many,
            param,
            &build_url("https", &format!("ok{idx}.example.com/a")),
        );
    }
    assert_eq!(engine.evaluate_request(&mut ctx_many), Ok(Status::Continue));
    assert_eq!(
        SsrfGuardPlugin::get_summary(&ctx_many)
            .unwrap()
            .get_inspected_targets(),
        6
    );

    let mut ctx_large_maps: Context = make_ctx(Method::Post, "/webhooks", HttpVersion::Http1_1);
    for idx in 0..20usize {
        add_query(&mut ctx_large_maps, &format!("q{idx}"), "plain");
        add_header(&mut ctx_large_maps, &format!("x-extra-{idx}"), "plain");
        ctx_large_maps.set_attribute(format!("attr_{idx}"), idx);
    }
    add_query(
        &mut ctx_large_maps,
        "url",
        &build_url("https", "api.example.com/large"),
    );
    add_header(
        &mut ctx_large_maps,
        "x-callback-url",
        &build_url("https", "cb.example.com/large"),
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_large_maps),
        Ok(Status::Continue)
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_large_maps),
        Ok(Status::Continue)
    );
    assert_eq!(engine.apply_response_headers(&mut ctx_large_maps), 1);
    assert_eq!(
        SsrfGuardPlugin::get_summary(&ctx_large_maps)
            .unwrap()
            .get_outcome(),
        SsrfGuardOutcome::Allowed
    );

    let mut ctx_large_bad_q: Context = make_ctx(Method::Post, "/webhooks", HttpVersion::Http1_1);
    for idx in 0..20usize {
        add_query(&mut ctx_large_bad_q, &format!("q{idx}"), "plain");
    }
    add_query(
        &mut ctx_large_bad_q,
        "url",
        &build_url("http", "127.0.0.1/admin"),
    );
    let wire_400: Vec<u8> = engine.evaluate_request(&mut ctx_large_bad_q).err().unwrap();
    let wire_400_str: String = String::from_utf8(wire_400).unwrap();
    assert!(wire_400_str.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(wire_400_str.contains("x-ssrf-guard: block"));
    assert!(wire_400_str.ends_with(r#"{"error":"ssrf_blocked","status":400}"#));

    let mut ctx_large_bad_h: Context = make_ctx(Method::Post, "/webhooks", HttpVersion::Http1_1);
    for idx in 0..20usize {
        add_header(&mut ctx_large_bad_h, &format!("x-h-{idx}"), "plain");
    }
    add_header(
        &mut ctx_large_bad_h,
        "x-webhook-url",
        &build_url("http", "169.254.169.254/latest"),
    );
    assert!(engine.evaluate_request(&mut ctx_large_bad_h).is_err());

    let mut ctx_small_bad_h: Context = make_ctx(Method::Post, "/webhooks", HttpVersion::Http1_1);
    add_header(
        &mut ctx_small_bad_h,
        "x-webhook-url",
        &build_url("http", "10.0.0.1/secret"),
    );
    assert!(engine.evaluate_request(&mut ctx_small_bad_h).is_err());

    let mut ctx_audit: Context = make_ctx(Method::Get, "/audit", HttpVersion::Http1_1);
    add_query(
        &mut ctx_audit,
        "url",
        &build_url("http", "169.254.169.254/latest"),
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_audit),
        Ok(Status::Continue)
    );
    let audit_sum: SsrfGuardSummary = SsrfGuardPlugin::get_summary(&ctx_audit).unwrap();
    assert_eq!(audit_sum.get_outcome(), SsrfGuardOutcome::Monitored);
    assert!(audit_sum.get_matched_override());
    assert_eq!(engine.apply_response_headers(&mut ctx_audit), 1);

    let mut ctx_strict_head: Context =
        make_ctx(Method::Head, "/strict/fetch", HttpVersion::Http1_1);
    add_query(
        &mut ctx_strict_head,
        "url",
        &build_url("http", "api.example.com/plain"),
    );
    let wire_403_head: Vec<u8> = engine.evaluate_request(&mut ctx_strict_head).err().unwrap();
    let wire_403_head_str: String = String::from_utf8(wire_403_head).unwrap();
    assert!(wire_403_head_str.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(wire_403_head_str.ends_with("\r\n\r\n"));

    let mut ctx_h2_get: Context = make_ctx(Method::Get, "/strict/fetch", HttpVersion::Http2);
    add_query(
        &mut ctx_h2_get,
        "url",
        &build_url("https", "192.168.1.10/x"),
    );
    assert_eq!(engine.evaluate_request(&mut ctx_h2_get), Ok(Status::Reject));
    assert_eq!(ctx_h2_get.get_response().get_status_code(), 403);
    assert_eq!(ctx_h2_get.get_response().get_body(), REJECT_403_BODY);

    let mut ctx_h2_head: Context = make_ctx(Method::Head, "/webhooks", HttpVersion::Http2);
    add_query(
        &mut ctx_h2_head,
        "url",
        &build_url("http", "user@example.com"),
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_h2_head),
        Ok(Status::Reject)
    );
    assert_eq!(ctx_h2_head.get_response().get_status_code(), 400);
    assert!(ctx_h2_head.get_response().get_body().is_empty());

    let mut ctx_no_attr: Context = make_ctx(Method::Get, "/no-attr", HttpVersion::Http1_1);
    assert_eq!(engine.apply_response_headers(&mut ctx_no_attr), 0);

    let overwrite_engine: SsrfGuardEngine = SsrfGuardEngine::compile(
        SsrfGuardConfig::default()
            .with_skip_if_present(false)
            .with_prefix_rule(
                "/",
                SsrfGuardPolicy::from_preset(SsrfGuardPreset::StrictCloudEdge),
            )
            .with_excluded_prefix("/"),
    )
    .unwrap();
    let mut ctx_ow: Context = make_ctx(Method::Get, "/x", HttpVersion::Http1_1);
    assert_eq!(
        overwrite_engine.evaluate_request(&mut ctx_ow),
        Ok(Status::Continue)
    );
    assert_eq!(overwrite_engine.apply_response_headers(&mut ctx_ow), 1);
    let empty_dq: VecDeque<String> = VecDeque::new();
    let _: Option<VecDeque<String>> = ctx_ow
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_X_SSRF_GUARD.to_owned(), empty_dq);
    assert_eq!(overwrite_engine.apply_response_headers(&mut ctx_ow), 1);
    ctx_ow
        .get_mut_response()
        .set_header(HEADER_X_SSRF_GUARD, "other");
    assert_eq!(overwrite_engine.apply_response_headers(&mut ctx_ow), 1);
    assert_eq!(overwrite_engine.apply_response_headers(&mut ctx_ow), 1);

    let plain_400_403_engine: SsrfGuardEngine = SsrfGuardEngine::compile(
        SsrfGuardConfig::from_preset(SsrfGuardPreset::WebhookStandard).with_exact_rule(
            "/f403",
            SsrfGuardPolicy::from_preset(SsrfGuardPreset::StrictCloudEdge)
                .with_emit_guard_header(false),
        ),
    )
    .unwrap();
    let mut ctx_plain400: Context = make_ctx(Method::Get, "/p", HttpVersion::Http1_1);
    add_query(&mut ctx_plain400, "url", &build_url("http", "0.0.0.0"));
    assert!(
        plain_400_403_engine
            .evaluate_request(&mut ctx_plain400)
            .is_err()
    );
    let mut ctx_plain403: Context = make_ctx(Method::Get, "/f403", HttpVersion::Http2);
    add_query(
        &mut ctx_plain403,
        "url",
        &build_url("https", "example.com:8443"),
    );
    assert_eq!(
        plain_400_403_engine.evaluate_request(&mut ctx_plain403),
        Ok(Status::Reject)
    );
    let mut ctx_plain_all_threats: Context = make_ctx(Method::Get, "/p", HttpVersion::Http1_1);
    add_query(
        &mut ctx_plain_all_threats,
        "url",
        &build_url("http", "169.254.1.1"),
    );
    assert!(
        plain_400_403_engine
            .evaluate_request(&mut ctx_plain_all_threats)
            .is_err()
    );
    let mut ctx_inj: Context = make_ctx(Method::Get, "/p", HttpVersion::Http1_1);
    add_query(&mut ctx_inj, "url", &build_url("http", "example.com/\n"));
    assert!(plain_400_403_engine.evaluate_request(&mut ctx_inj).is_err());
    let mut ctx_mal: Context = make_ctx(Method::Get, "/p", HttpVersion::Http1_1);
    add_query(&mut ctx_mal, "url", &build_url("http", ""));
    assert!(plain_400_403_engine.evaluate_request(&mut ctx_mal).is_err());

    let snap: SsrfGuardMetricsSnapshot = engine.metrics();
    assert!(snap.get_requests_evaluated() > 0);
    assert!(snap.get_targets_inspected() > 0);
    assert!(snap.get_allowed() > 0);
    assert!(snap.get_monitored() > 0);
    assert!(snap.get_blocked_total() > 0);
    assert!(snap.get_bypassed() > 0);
    assert!(snap.get_guard_header_injected() > 0);
    engine.reset_metrics();
    assert_eq!(engine.metrics().get_requests_evaluated(), 0);

    rt.block_on(async {
        let (mut stream1, mut client1): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_h1: Context = make_ctx(Method::Get, "/strict/fetch", HttpVersion::Http1_1);
        add_query(&mut ctx_h1, "url", &build_url("https", "127.0.0.1"));
        assert_eq!(
            engine.handle_request(&mut stream1, &mut ctx_h1).await,
            Status::Reject
        );
        drop(stream1);
        let mut buf: Vec<u8> = Vec::new();
        let _: usize = client1.read_to_end(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 403 Forbidden\r\n"));

        let (mut stream2, _client2): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_h2: Context = make_ctx(Method::Get, "/strict/fetch", HttpVersion::Http2);
        add_query(&mut ctx_h2, "url", &build_url("https", "127.0.0.1"));
        assert_eq!(
            engine.handle_request(&mut stream2, &mut ctx_h2).await,
            Status::Reject
        );

        let (mut stream3, _client3): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_h2_h: Context = make_ctx(Method::Head, "/strict/fetch", HttpVersion::Http2);
        add_query(&mut ctx_h2_h, "url", &build_url("https", "127.0.0.1"));
        assert_eq!(
            engine.handle_request(&mut stream3, &mut ctx_h2_h).await,
            Status::Reject
        );

        let (mut stream4, _client4): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_ok: Context = make_ctx(Method::Get, "/strict/fetch", HttpVersion::Http1_1);
        add_query(
            &mut ctx_ok,
            "url",
            &build_url("https", "api.example.com/ok"),
        );
        assert_eq!(
            engine.handle_request(&mut stream4, &mut ctx_ok).await,
            Status::Continue
        );
    });
}

#[test]
fn test_global_plugin_lifecycle_and_hooks() {
    let rt: Runtime = test_runtime();
    assert!(!SsrfGuardPlugin::is_initialized());
    assert!(SsrfGuardPlugin::engine().is_none());
    assert_eq!(SsrfGuardPlugin::metrics().get_requests_evaluated(), 0);
    SsrfGuardPlugin::reset_metrics();
    assert!(
        SsrfGuardPlugin::validate_target_url(&build_url("http", "169.254.169.254")).get_allowed()
    );

    rt.block_on(async {
        let (mut stream, _client): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx: Context = make_ctx(Method::Get, "/uninit", HttpVersion::Http1_1);
        assert_eq!(
            SsrfGuardRequestHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        let req_hook: SsrfGuardRequestHook = SsrfGuardRequestHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            req_hook.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );

        assert_eq!(
            SsrfGuardResponseHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        let resp_hook: SsrfGuardResponseHook =
            SsrfGuardResponseHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
    });

    let installed: SsrfGuardEngine = SsrfGuardPlugin::init(SsrfGuardConfig::from_preset(
        SsrfGuardPreset::StrictCloudEdge,
    ))
    .unwrap();
    assert!(SsrfGuardPlugin::is_initialized());
    assert!(SsrfGuardPlugin::engine().is_some());
    assert_eq!(
        SsrfGuardPlugin::init(SsrfGuardConfig::default()).err(),
        Some(SsrfGuardError::AlreadyInitialized)
    );
    assert!(
        !SsrfGuardPlugin::validate_target_url(&build_url("https", "169.254.169.254")).get_allowed()
    );
    assert!(
        installed
            .validate_target_url(&build_url("https", "api.example.com/ok"))
            .get_allowed()
    );

    rt.block_on(async {
        let (mut stream1, mut client1): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_bad: Context = make_ctx(Method::Get, "/proxy", HttpVersion::Http1_1);
        add_query(
            &mut ctx_bad,
            "url",
            &build_url("https", "169.254.169.254/latest"),
        );
        assert_eq!(
            SsrfGuardRequestHook::try_handle_sync(&mut stream1, &mut ctx_bad),
            None
        );
        let hook1: SsrfGuardRequestHook =
            SsrfGuardRequestHook::new(&mut stream1, &mut ctx_bad).await;
        assert_eq!(
            hook1.handle(&mut stream1, &mut ctx_bad).await,
            Status::Reject
        );
        drop(stream1);
        let mut buf: Vec<u8> = Vec::new();
        let _: usize = client1.read_to_end(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 403 Forbidden\r\n"));

        let (mut stream2, _client2): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_direct: Context = make_ctx(Method::Get, "/proxy", HttpVersion::Http1_1);
        add_query(
            &mut ctx_direct,
            "url",
            &build_url("https", "api.example.com/ok"),
        );
        let hook2: SsrfGuardRequestHook =
            SsrfGuardRequestHook::new(&mut stream2, &mut ctx_direct).await;
        assert_eq!(
            hook2.handle(&mut stream2, &mut ctx_direct).await,
            Status::Continue
        );
        assert_eq!(
            SsrfGuardResponseHook::try_handle_sync(&mut stream2, &mut ctx_direct),
            Some(Status::Continue)
        );
        let resp_hook: SsrfGuardResponseHook =
            SsrfGuardResponseHook::new(&mut stream2, &mut ctx_direct).await;
        assert_eq!(
            resp_hook.handle(&mut stream2, &mut ctx_direct).await,
            Status::Continue
        );

        let (mut stream3, _client3): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_sync_ok: Context = make_ctx(Method::Get, "/proxy", HttpVersion::Http1_1);
        add_query(
            &mut ctx_sync_ok,
            "url",
            &build_url("https", "api.example.com/ok"),
        );
        assert_eq!(
            SsrfGuardRequestHook::try_handle_sync(&mut stream3, &mut ctx_sync_ok),
            Some(Status::Continue)
        );
    });

    assert!(SsrfGuardPlugin::metrics().get_requests_evaluated() >= 3);
    SsrfGuardPlugin::reset_metrics();
    assert_eq!(SsrfGuardPlugin::metrics().get_requests_evaluated(), 0);
}

#[test]
fn ssrf_guard_wave14_full_branch_coverage() {
    let eng: SsrfGuardEngine =
        SsrfGuardEngine::compile(SsrfGuardConfig::default().with_default_policy(
            SsrfGuardPolicy::from_preset(SsrfGuardPreset::WebhookStandard).with_allow_http(true),
        ))
        .unwrap();
    assert_eq!(
        eng.inspect_url(&build_url("https", "example.com:/"))
            .get_threat(),
        Some(SsrfGuardThreat::MalformedUrl)
    );
    assert_eq!(
        eng.inspect_url("httpX:abc").get_threat(),
        Some(SsrfGuardThreat::DisallowedScheme)
    );
    assert_eq!(
        eng.inspect_url("httpsXabc").get_threat(),
        Some(SsrfGuardThreat::DisallowedScheme)
    );
    assert_eq!(
        eng.inspect_url("http123").get_threat(),
        Some(SsrfGuardThreat::DisallowedScheme)
    );
    assert_eq!(parse_obfuscated_ipv4("0x7F000001"), Some(0x7F00_0001));
    assert!(
        eng.inspect_url(&build_url("https", "169.253.0.1/ok"))
            .get_allowed()
    );
    assert!(
        eng.inspect_url(&build_url("https", "example.com#frag"))
            .get_allowed()
    );
    assert!(
        eng.inspect_url(&build_url("https", "example.com?q=1"))
            .get_allowed()
    );
    assert_eq!(
        eng.inspect_url(&build_url("http", "0x7F000001/a"))
            .get_threat(),
        Some(SsrfGuardThreat::LoopbackAddress)
    );
    assert!(
        eng.inspect_url(&build_url("https", "172.15.0.1/ok"))
            .get_allowed()
    );
    assert!(
        eng.inspect_url(&build_url("https", "192.167.0.1/ok"))
            .get_allowed()
    );
    assert!(
        eng.inspect_url(&build_url("https", "100.63.0.1/ok"))
            .get_allowed()
    );
    assert_eq!(
        eng.inspect_url(&build_url("https", "192.0.0.1/doc"))
            .get_threat(),
        Some(SsrfGuardThreat::UnspecifiedOrReservedAddress)
    );
    assert!(
        eng.inspect_url(&build_url("https", "192.0.1.1/ok"))
            .get_allowed()
    );
    assert!(
        eng.inspect_url(&build_url("https", "192.1.0.1/ok"))
            .get_allowed()
    );
    assert_eq!(
        eng.inspect_url(&build_url("https", "198.18.0.1/bench"))
            .get_threat(),
        Some(SsrfGuardThreat::UnspecifiedOrReservedAddress)
    );
    assert_eq!(
        eng.inspect_url(&build_url("https", "198.19.0.1/bench"))
            .get_threat(),
        Some(SsrfGuardThreat::UnspecifiedOrReservedAddress)
    );
    assert!(
        eng.inspect_url(&build_url("https", "198.20.0.1/ok"))
            .get_allowed()
    );
    assert_eq!(
        eng.inspect_url(&build_url("https", "198.51.100.1/doc"))
            .get_threat(),
        Some(SsrfGuardThreat::UnspecifiedOrReservedAddress)
    );
    assert!(
        eng.inspect_url(&build_url("https", "198.51.99.1/ok"))
            .get_allowed()
    );
    assert_eq!(
        eng.inspect_url(&build_url("https", "203.0.113.1/doc"))
            .get_threat(),
        Some(SsrfGuardThreat::UnspecifiedOrReservedAddress)
    );
    assert!(
        eng.inspect_url(&build_url("https", "203.0.112.1/ok"))
            .get_allowed()
    );
    assert!(
        eng.inspect_url(&build_url("https", "203.1.0.1/ok"))
            .get_allowed()
    );

    assert_eq!(
        eng.inspect_url(&build_url("https", "[::127.0.0.1]/compat"))
            .get_threat(),
        Some(SsrfGuardThreat::LoopbackAddress)
    );
    assert_eq!(
        eng.inspect_url(&build_url("https", "[64:ff9b::10.0.0.1]/nat64"))
            .get_threat(),
        Some(SsrfGuardThreat::PrivateNetworkAddress)
    );
    assert!(
        eng.inspect_url(&build_url("https", "[64:ff9b:1::1]/ok"))
            .get_allowed()
    );
    assert!(
        eng.inspect_url(&build_url("https", "[64:0::1]/ok"))
            .get_allowed()
    );
    assert!(
        eng.inspect_url(&build_url("https", "[64:ff00::1]/ok"))
            .get_allowed()
    );
    assert!(
        eng.inspect_url(&build_url("https", "[2003::1]/ok"))
            .get_allowed()
    );
    assert!(
        eng.inspect_url(&build_url("https", "[2002:0808:0808::1]/ok"))
            .get_allowed()
    );
    assert!(
        eng.inspect_url(&build_url("https", "[fe00::1]/ok"))
            .get_allowed()
    );
    assert_eq!(
        eng.inspect_url(&build_url("https", "[2001:db8::1]/doc"))
            .get_threat(),
        Some(SsrfGuardThreat::UnspecifiedOrReservedAddress)
    );
    assert!(
        eng.inspect_url(&build_url("https", "[2001:db9::1]/ok"))
            .get_allowed()
    );
    assert!(
        eng.inspect_url(&build_url("https", "[2001:4860:4860::8888]/ok"))
            .get_allowed()
    );

    let no_meta_eng: SsrfGuardEngine = SsrfGuardEngine::compile(
        SsrfGuardConfig::default().with_default_policy(
            SsrfGuardPolicy::from_preset(SsrfGuardPreset::WebhookStandard)
                .with_block_cloud_metadata(false),
        ),
    )
    .unwrap();
    assert_eq!(
        no_meta_eng
            .inspect_url(&build_url("https", "169.254.169.254/latest"))
            .get_threat(),
        Some(SsrfGuardThreat::LinkLocalAddress)
    );
    assert_eq!(
        no_meta_eng
            .inspect_url(&build_url("https", "[fd00:ec2::254]/latest"))
            .get_threat(),
        Some(SsrfGuardThreat::PrivateNetworkAddress)
    );
    assert_eq!(
        no_meta_eng
            .inspect_url(&build_url("https", "metadata.google.internal/x"))
            .get_threat(),
        Some(SsrfGuardThreat::PrivateNetworkAddress)
    );

    let suffix_allow_eng: SsrfGuardEngine = SsrfGuardEngine::compile(
        SsrfGuardConfig::default().with_default_policy(
            SsrfGuardPolicy::from_preset(SsrfGuardPreset::WebhookStandard)
                .with_allowed_host("*.trusted.example"),
        ),
    )
    .unwrap();
    assert_eq!(
        suffix_allow_eng
            .inspect_url(&build_url("https", "[2001:4860:4860::8888]/x"))
            .get_threat(),
        Some(SsrfGuardThreat::BlockedHost)
    );
    assert!(
        suffix_allow_eng
            .inspect_url(&build_url("https", "sub.trusted.example/ok"))
            .get_allowed()
    );
    assert_eq!(
        suffix_allow_eng
            .inspect_url(&build_url("https", "evil.other/no"))
            .get_threat(),
        Some(SsrfGuardThreat::BlockedHost)
    );

    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/abc", "/abc"));
    assert!(!matches_segment_prefix("/a", "/abc"));
    assert!(!matches_segment_prefix("/xyz", "/ab"));
    assert!(compile_host_patterns(&["*.a*b.com".to_owned()]).is_err());
    assert!(compile_host_patterns(&["*.a/b.com".to_owned()]).is_err());
    assert!(compile_host_patterns(&["a/b.com".to_owned()]).is_err());
    assert!(compile_host_patterns(&["...".to_owned()]).is_err());
    assert!(compile_host_patterns(&["a*b.com".to_owned()]).is_err());

    let no_targets_eng: SsrfGuardEngine = SsrfGuardEngine::compile(
        SsrfGuardConfig::default().with_default_policy(
            SsrfGuardPolicy::from_preset(SsrfGuardPreset::WebhookStandard)
                .with_query_params(Vec::new())
                .with_header_names(Vec::new()),
        ),
    )
    .unwrap();
    let mut ctx_no_targets: Context = make_ctx(Method::Post, "/hook", HttpVersion::Http2);
    add_query(
        &mut ctx_no_targets,
        "url",
        &build_url("http", "127.0.0.1/x"),
    );
    add_header(
        &mut ctx_no_targets,
        "x-webhook-url",
        &build_url("http", "127.0.0.1/x"),
    );
    assert_eq!(
        no_targets_eng.evaluate_request(&mut ctx_no_targets),
        Ok(Status::Continue)
    );

    let mut ctx_empty_vals: Context = make_ctx(Method::Post, "/hook", HttpVersion::Http2);
    add_query(&mut ctx_empty_vals, "other", "1");
    add_query(&mut ctx_empty_vals, "url", "   ");
    add_header(&mut ctx_empty_vals, "x-other", "1");
    add_header(&mut ctx_empty_vals, "x-webhook-url", "   ");
    ctx_empty_vals
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1usize));
    assert!(find_context_attr_ref(&ctx_empty_vals, ATTR_MAP_KEY_SUMMARY).is_none());
    let hdr_eng: SsrfGuardEngine = SsrfGuardEngine::compile(
        SsrfGuardConfig::default().with_default_policy(
            SsrfGuardPolicy::from_preset(SsrfGuardPreset::WebhookStandard)
                .with_header_names(vec!["x-webhook-url".to_owned()])
                .with_emit_guard_header(true),
        ),
    )
    .unwrap();
    assert_eq!(
        hdr_eng.evaluate_request(&mut ctx_empty_vals),
        Ok(Status::Continue)
    );
    assert_eq!(
        SsrfGuardPlugin::get_summary(&ctx_empty_vals)
            .unwrap()
            .get_inspected_targets(),
        0
    );

    let mut ctx_big: Context = make_ctx(Method::Post, "/hook", HttpVersion::Http2);
    for i in 0..24usize {
        add_query(&mut ctx_big, &format!("q{i}"), "1");
        add_header(&mut ctx_big, &format!("x-h-{i}"), "1");
        ctx_big
            .get_mut_attributes()
            .insert(format!("pad-{i}"), Arc::new(i));
    }
    add_query(
        &mut ctx_big,
        "url",
        &build_url("https", "api.example.com/ok"),
    );
    add_header(
        &mut ctx_big,
        "x-webhook-url",
        &build_url("https", "api.example.com/ok"),
    );
    assert!(find_context_attr_ref(&ctx_big, ATTR_MAP_KEY_SUMMARY).is_none());
    assert_eq!(hdr_eng.evaluate_request(&mut ctx_big), Ok(Status::Continue));
    assert_eq!(
        SsrfGuardPlugin::get_summary(&ctx_big)
            .unwrap()
            .get_outcome(),
        SsrfGuardOutcome::Allowed
    );
    assert!(find_context_attr_ref(&ctx_big, ATTR_MAP_KEY_SUMMARY).is_some());
    assert_eq!(hdr_eng.apply_response_headers(&mut ctx_big), 1);
    assert!(write_response_header(
        ctx_big.get_mut_response().get_mut_headers(),
        HEADER_X_SSRF_GUARD,
        VALUE_SSRF_GUARD_ALLOW,
        false
    ));
    let mut empty_resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    empty_resp_hdrs.insert(HEADER_X_SSRF_GUARD.to_owned(), VecDeque::new());
    assert!(write_response_header(
        &mut empty_resp_hdrs,
        HEADER_X_SSRF_GUARD,
        VALUE_SSRF_GUARD_ALLOW,
        true
    ));

    let mut ctx_big_empty: Context = make_ctx(Method::Post, "/hook", HttpVersion::Http2);
    for i in 0..24usize {
        add_query(&mut ctx_big_empty, &format!("q{i}"), "1");
        add_header(&mut ctx_big_empty, &format!("x-h-{i}"), "1");
    }
    add_query(&mut ctx_big_empty, "url", "   ");
    add_header(&mut ctx_big_empty, "x-webhook-url", "   ");
    assert_eq!(
        hdr_eng.evaluate_request(&mut ctx_big_empty),
        Ok(Status::Continue)
    );

    let mut ctx_big_bad_q: Context = make_ctx(Method::Post, "/hook", HttpVersion::Http2);
    for i in 0..24usize {
        add_query(&mut ctx_big_bad_q, &format!("q{i}"), "1");
    }
    add_query(&mut ctx_big_bad_q, "url", &build_url("http", "127.0.0.1/x"));
    assert_eq!(
        hdr_eng.evaluate_request(&mut ctx_big_bad_q),
        Ok(Status::Reject)
    );
    assert_eq!(
        SsrfGuardPlugin::get_summary(&ctx_big_bad_q)
            .unwrap()
            .get_outcome(),
        SsrfGuardOutcome::Blocked
    );

    let mut ctx_big_bad_h: Context = make_ctx(Method::Post, "/hook", HttpVersion::Http2);
    for i in 0..24usize {
        add_header(&mut ctx_big_bad_h, &format!("x-h-{i}"), "1");
    }
    add_header(
        &mut ctx_big_bad_h,
        "x-webhook-url",
        &build_url("http", "127.0.0.1/x"),
    );
    assert_eq!(
        hdr_eng.evaluate_request(&mut ctx_big_bad_h),
        Ok(Status::Reject)
    );
    assert_eq!(
        SsrfGuardPlugin::get_summary(&ctx_big_bad_h)
            .unwrap()
            .get_outcome(),
        SsrfGuardOutcome::Blocked
    );

    let root_rule_eng: SsrfGuardEngine = SsrfGuardEngine::compile(
        SsrfGuardConfig::default().with_rule(SsrfGuardPathRule::prefix(
            "/",
            SsrfGuardPolicy::from_preset(SsrfGuardPreset::AuditOnly),
        )),
    )
    .unwrap();
    let mut ctx_rr: Context = make_ctx(Method::Get, "/anything", HttpVersion::Http2);
    assert_eq!(
        root_rule_eng.evaluate_request(&mut ctx_rr),
        Ok(Status::Continue)
    );
    assert!(
        SsrfGuardPlugin::get_summary(&ctx_rr)
            .unwrap()
            .get_matched_override()
    );

    let multi_rule_eng: SsrfGuardEngine = SsrfGuardEngine::compile(
        SsrfGuardConfig::default()
            .with_excluded_prefix("/pub")
            .with_excluded_prefix("/health/live")
            .with_rule(SsrfGuardPathRule::prefix(
                "/api",
                SsrfGuardPolicy::from_preset(SsrfGuardPreset::AuditOnly),
            ))
            .with_rule(SsrfGuardPathRule::prefix(
                "/webhooks/stripe",
                SsrfGuardPolicy::from_preset(SsrfGuardPreset::AuditOnly),
            )),
    )
    .unwrap();
    let mut ctx_short_ex: Context = make_ctx(Method::Get, "/", HttpVersion::Http2);
    assert_eq!(
        multi_rule_eng.evaluate_request(&mut ctx_short_ex),
        Ok(Status::Continue)
    );
    assert_eq!(
        SsrfGuardPlugin::get_summary(&ctx_short_ex)
            .unwrap()
            .get_outcome(),
        SsrfGuardOutcome::Allowed
    );
    let mut ctx_mask_miss: Context = make_ctx(Method::Get, "/zzz/test", HttpVersion::Http2);
    assert_eq!(
        multi_rule_eng.evaluate_request(&mut ctx_mask_miss),
        Ok(Status::Continue)
    );
    assert_eq!(
        SsrfGuardPlugin::get_summary(&ctx_mask_miss)
            .unwrap()
            .get_outcome(),
        SsrfGuardOutcome::Allowed
    );

    assert!(
        multi_rule_eng
            .inspect_url(&build_url("https", "not-metadata-host.example/ok"))
            .get_allowed()
    );
    let mut ctx_q_h: Context = make_ctx(Method::Post, "/hook", HttpVersion::Http2);
    add_query(&mut ctx_q_h, "", "1");
    add_query(&mut ctx_q_h, "u", "1");
    add_query(&mut ctx_q_h, "urx", "1");
    add_header(&mut ctx_q_h, "", "1");
    add_header(&mut ctx_q_h, "z-hdr", "1");
    add_header(&mut ctx_q_h, "x-webhook-urx", "1");
    assert_eq!(
        multi_rule_eng.evaluate_request(&mut ctx_q_h),
        Ok(Status::Continue)
    );

    let val_arc: ArcAnySendSync = Arc::new(77usize);
    set_context_attr_reusing_slot_ref(&mut ctx_q_h, "k-same", &val_arc);
    set_context_attr_reusing_slot_ref(&mut ctx_q_h, "k-same", &val_arc);
    for i in 0..24 {
        set_context_attr_reusing_slot_ref(&mut ctx_q_h, &format!("k-pad-{i}"), &val_arc);
    }
    set_context_attr_reusing_slot_ref(&mut ctx_q_h, "k-same", &val_arc);
    for i in 0..24 {
        ctx_q_h
            .get_mut_response()
            .set_header(format!("x-r-{i}"), "1");
    }
    write_response_header(
        ctx_q_h.get_mut_response().get_mut_headers(),
        "x-ssrf-guard",
        "allowed",
        false,
    );
    write_response_header(
        ctx_q_h.get_mut_response().get_mut_headers(),
        "x-ssrf-guard",
        "allowed",
        true,
    );

    assert!(
        SsrfGuardEngine::compile(
            SsrfGuardConfig::default()
                .with_rule(SsrfGuardPathRule::exact(
                    "/",
                    SsrfGuardPolicy::from_preset(SsrfGuardPreset::AuditOnly),
                ))
                .with_rule(SsrfGuardPathRule::exact(
                    "/",
                    SsrfGuardPolicy::from_preset(SsrfGuardPreset::AuditOnly),
                )),
        )
        .is_err()
    );
    let root_ex_eng: SsrfGuardEngine = SsrfGuardEngine::compile(
        SsrfGuardConfig::default()
            .with_excluded_path("/")
            .with_excluded_path("/ping")
            .with_rule(SsrfGuardPathRule::exact(
                "/",
                SsrfGuardPolicy::from_preset(SsrfGuardPreset::AuditOnly),
            ))
            .with_rule(SsrfGuardPathRule::exact(
                "/hook",
                SsrfGuardPolicy::from_preset(SsrfGuardPreset::AuditOnly),
            )),
    )
    .unwrap();
    let mut ctx_re: Context = make_ctx(Method::Get, "/", HttpVersion::Http2);
    assert_eq!(
        root_ex_eng.evaluate_request(&mut ctx_re),
        Ok(Status::Continue)
    );
    let mut ctx_re_miss: Context = make_ctx(Method::Get, "/pinx", HttpVersion::Http2);
    assert_eq!(
        root_ex_eng.evaluate_request(&mut ctx_re_miss),
        Ok(Status::Continue)
    );
    let mut ctx_hook_miss: Context = make_ctx(Method::Get, "/hoox", HttpVersion::Http2);
    assert_eq!(
        root_ex_eng.evaluate_request(&mut ctx_hook_miss),
        Ok(Status::Continue)
    );
    let root_rule_only: SsrfGuardEngine = SsrfGuardEngine::compile(
        SsrfGuardConfig::default().with_rule(SsrfGuardPathRule::exact(
            "/",
            SsrfGuardPolicy::from_preset(SsrfGuardPreset::AuditOnly),
        )),
    )
    .unwrap();
    let mut ctx_rro: Context = make_ctx(Method::Get, "/", HttpVersion::Http2);
    assert_eq!(
        root_rule_only.evaluate_request(&mut ctx_rro),
        Ok(Status::Continue)
    );

    assert!(
        multi_rule_eng
            .inspect_url(&build_url("https", "m.co/ok"))
            .get_allowed()
    );
    assert!(
        multi_rule_eng
            .inspect_url(&build_url("https", "m1234567890123.com/ok"))
            .get_allowed()
    );
    let mut ctx_z_hdr: Context = make_ctx(Method::Post, "/hook", HttpVersion::Http2);
    add_header(&mut ctx_z_hdr, "z-webhook-url", "https://example.com");
    assert_eq!(
        multi_rule_eng.evaluate_request(&mut ctx_z_hdr),
        Ok(Status::Continue)
    );
    let val_arc2: ArcAnySendSync = Arc::new(88usize);
    set_context_attr_reusing_slot_ref(&mut ctx_q_h, "k-same", &val_arc2);
    set_context_attr_reusing_slot(&mut ctx_q_h, "k-owned-big", Arc::new(123usize));
    set_context_attr_reusing_slot(&mut ctx_q_h, "k-owned-big", Arc::new(456usize));
}
