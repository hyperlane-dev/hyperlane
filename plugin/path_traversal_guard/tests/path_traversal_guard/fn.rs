use super::*;

fn test_runtime() -> Runtime {
    Builder::new_current_thread().enable_all().build().unwrap()
}

fn make_ctx(method: Method, path: &str, version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method);
    req.set_path(path.to_owned());
    req.set_version(version);
    ctx
}

fn double_slash_path(prefix: &str, suffix: &str) -> String {
    let mut out: String = String::with_capacity(prefix.len() + 2 + suffix.len());
    out.push_str(prefix);
    out.push('/');
    out.push('/');
    out.push_str(suffix);
    out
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
    let strict: PathTraversalGuardPolicy =
        PathTraversalGuardPolicy::from_preset(PathTraversalPreset::StrictEdge);
    assert!(strict.get_enabled());
    assert!(!strict.get_monitor_only());
    assert_eq!(
        strict.get_reject_status(),
        PathTraversalRejectStatus::BadRequest400
    );
    assert!(strict.get_block_double_slashes());
    assert!(strict.get_emit_guard_header());

    let api: PathTraversalGuardPolicy =
        PathTraversalGuardPolicy::from_preset(PathTraversalPreset::ApiStandard);
    assert_eq!(
        api.get_reject_status(),
        PathTraversalRejectStatus::Forbidden403
    );
    assert!(!api.get_block_double_slashes());
    assert!(!api.get_emit_guard_header());

    let audit: PathTraversalGuardPolicy =
        PathTraversalGuardPolicy::from_preset(PathTraversalPreset::AuditOnly);
    assert!(audit.get_monitor_only());
    assert!(audit.get_emit_guard_header());

    let disabled: PathTraversalGuardPolicy =
        PathTraversalGuardPolicy::from_preset(PathTraversalPreset::Disabled);
    assert!(!disabled.get_enabled());

    let custom: PathTraversalGuardPolicy = PathTraversalGuardPolicy::default()
        .with_enabled(true)
        .with_monitor_only(false)
        .with_reject_status(PathTraversalRejectStatus::Forbidden403)
        .with_enforced_methods(METHOD_BIT_GET | METHOD_BIT_POST)
        .with_block_encoded_traversal(false)
        .with_block_backslash(false)
        .with_block_overlong_utf8(false)
        .with_block_null_and_control(false)
        .with_block_semicolon_segments(false)
        .with_block_double_slashes(false)
        .with_max_segment_depth(12)
        .with_emit_guard_header(false);
    assert_eq!(custom.get_max_segment_depth(), 12);
    assert_eq!(
        custom.get_enforced_methods(),
        METHOD_BIT_GET | METHOD_BIT_POST
    );
    assert_eq!(PathTraversalRejectStatus::BadRequest400.as_u16(), 400);
    assert_eq!(PathTraversalRejectStatus::Forbidden403.as_u16(), 403);
    assert_eq!(
        PathTraversalOutcome::Allowed.as_header_value(),
        VALUE_PATH_GUARD_ALLOW
    );
    assert_eq!(
        PathTraversalOutcome::Monitored.as_header_value(),
        VALUE_PATH_GUARD_MONITOR
    );
    assert_eq!(
        PathTraversalOutcome::Blocked.as_header_value(),
        VALUE_PATH_GUARD_BLOCK
    );
    assert_eq!(
        PathTraversalOutcome::Bypassed.as_header_value(),
        VALUE_PATH_GUARD_BYPASS
    );

    let err_empty: PathTraversalGuardError = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default()
            .with_exact_rule("", PathTraversalGuardPolicy::default()),
    )
    .err()
    .unwrap();
    assert!(format!("{err_empty}").contains("must start with '/'"));

    let err_noslash: PathTraversalGuardError = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default()
            .with_prefix_rule("api/v1", PathTraversalGuardPolicy::default()),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_noslash,
        PathTraversalGuardError::InvalidPath(_)
    ));

    let err_space: PathTraversalGuardError = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default()
            .with_exact_rule("/api bad", PathTraversalGuardPolicy::default()),
    )
    .err()
    .unwrap();
    assert!(matches!(err_space, PathTraversalGuardError::InvalidPath(_)));

    let err_del: PathTraversalGuardError = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default()
            .with_exact_rule("/api\x7f", PathTraversalGuardPolicy::default()),
    )
    .err()
    .unwrap();
    assert!(matches!(err_del, PathTraversalGuardError::InvalidPath(_)));

    let err_bs: PathTraversalGuardError = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default()
            .with_exact_rule("/api\\bad", PathTraversalGuardPolicy::default()),
    )
    .err()
    .unwrap();
    assert!(matches!(err_bs, PathTraversalGuardError::InvalidPath(_)));

    let err_zero_depth: PathTraversalGuardError = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default()
            .with_default_policy(PathTraversalGuardPolicy::default().with_max_segment_depth(0)),
    )
    .err()
    .unwrap();
    assert!(format!("{err_zero_depth}").contains("1..=256"));

    let err_huge_depth: PathTraversalGuardError = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default().with_default_policy(
            PathTraversalGuardPolicy::default()
                .with_max_segment_depth(MAX_CONFIGURABLE_SEGMENT_DEPTH + 1),
        ),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_huge_depth,
        PathTraversalGuardError::InvalidMaxSegmentDepth(_)
    ));

    let err_dup_exact: PathTraversalGuardError = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default()
            .with_exact_rule("/health/", PathTraversalGuardPolicy::default())
            .with_exact_rule("/health", PathTraversalGuardPolicy::default()),
    )
    .err()
    .unwrap();
    assert!(format!("{err_dup_exact}").contains("duplicate"));

    let err_dup_prefix: PathTraversalGuardError = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default()
            .with_prefix_rule("/api/", PathTraversalGuardPolicy::default())
            .with_prefix_rule("/api", PathTraversalGuardPolicy::default()),
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_dup_prefix,
        PathTraversalGuardError::DuplicateRule(_)
    ));

    let err_bad_exact_policy: PathTraversalGuardError =
        PathTraversalGuardEngine::compile(PathTraversalGuardConfig::default().with_exact_rule(
            "/bad",
            PathTraversalGuardPolicy::default().with_max_segment_depth(0),
        ))
        .err()
        .unwrap();
    assert!(matches!(
        err_bad_exact_policy,
        PathTraversalGuardError::InvalidMaxSegmentDepth(0)
    ));

    let err_bad_prefix_policy: PathTraversalGuardError =
        PathTraversalGuardEngine::compile(PathTraversalGuardConfig::default().with_prefix_rule(
            "/bad",
            PathTraversalGuardPolicy::default().with_max_segment_depth(0),
        ))
        .err()
        .unwrap();
    assert!(matches!(
        err_bad_prefix_policy,
        PathTraversalGuardError::InvalidMaxSegmentDepth(0)
    ));

    assert!(format!("{}", PathTraversalGuardError::AlreadyInitialized).contains("already"));
}

#[test]
fn test_simd_prefilter_clean_and_suspect_paths() {
    assert_eq!(prefilter_clean_path_simd(b""), Some(0));
    assert_eq!(prefilter_clean_path_simd(b"/"), Some(0));
    assert_eq!(prefilter_clean_path_simd(b"/api"), Some(1));
    assert_eq!(prefilter_clean_path_simd(b"/api/"), Some(1));
    assert_eq!(prefilter_clean_path_simd(b"api/v1"), Some(2));
    assert_eq!(prefilter_clean_path_simd(b"api/v1/"), Some(2));
    assert_eq!(
        prefilter_clean_path_simd(b"/api/v1/organizations/acme/projects/hyperlane/builds/99"),
        Some(8)
    );
    assert_eq!(
        prefilter_clean_path_simd(b"/segment-one/segment-two/segment-three/"),
        Some(3)
    );
    assert_eq!(prefilter_clean_path_simd(b"/a/b/c/d/e/f/g/h/i"), Some(9));
    assert_eq!(prefilter_clean_path_simd(b"/short/dot.txt"), None);
    assert_eq!(prefilter_clean_path_simd(b"/short/%20pct"), None);
    assert_eq!(prefilter_clean_path_simd(b"/short/bs\\x"), None);
    assert_eq!(prefilter_clean_path_simd(b"/short/a;b"), None);
    assert_eq!(prefilter_clean_path_simd(b"/short/\x01ctl"), None);
    assert_eq!(prefilter_clean_path_simd(b"/short/\x7fdel"), None);
    let short_dbl: String = double_slash_path("/a", "b");
    assert_eq!(prefilter_clean_path_simd(short_dbl.as_bytes()), None);

    assert_eq!(
        prefilter_clean_path_simd(b"/very-long-clean-segment/with-dot.json"),
        None
    );
    assert_eq!(
        prefilter_clean_path_simd(b"/very-long-clean-segment/with-%2e-pct"),
        None
    );
    assert_eq!(
        prefilter_clean_path_simd(b"/very-long-clean-segment/with\\bslash"),
        None
    );
    assert_eq!(
        prefilter_clean_path_simd(b"/very-long-clean-segment/with;matrix"),
        None
    );
    assert_eq!(
        prefilter_clean_path_simd(b"/very-long-clean-segment/with\x00nul"),
        None
    );
    assert_eq!(
        prefilter_clean_path_simd(b"/very-long-clean-segment/with\x7fdel"),
        None
    );
    let long_dbl_inside: String = double_slash_path("/long-clean-prefix-segment", "tail");
    assert_eq!(prefilter_clean_path_simd(long_dbl_inside.as_bytes()), None);
    let long_dbl_boundary: String = double_slash_path("/0123456789abcde", "next-chunk-tail");
    assert_eq!(
        prefilter_clean_path_simd(long_dbl_boundary.as_bytes()),
        None
    );
    let long_dbl_tail: String = double_slash_path("/0123456789abcdef/xy", "z");
    assert_eq!(prefilter_clean_path_simd(long_dbl_tail.as_bytes()), None);

    assert_eq!(decode_percent_byte(b"%2e", 0), Some(b'.'));
    assert_eq!(decode_percent_byte(b"%2E", 0), Some(b'.'));
    assert_eq!(decode_percent_byte(b"%aF", 0), Some(0xAF));
    assert_eq!(decode_percent_byte(b"%2", 0), None);
    assert_eq!(decode_percent_byte(b"%zz", 0), None);
    assert_eq!(decode_percent_byte(b"%2g", 0), None);
}

#[test]
fn test_all_owasp_threats_and_policy_toggles() {
    let strict: PathTraversalGuardEngine = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::from_preset(PathTraversalPreset::StrictEdge),
    )
    .unwrap();

    let clean: PathTraversalDecision =
        strict.inspect_path(&Method::Get, "/api/v1/users/profile/avatar.v2.png");
    assert_eq!(clean.get_outcome(), PathTraversalOutcome::Allowed);
    assert_eq!(clean.get_threat(), None);
    assert_eq!(clean.get_segment_depth(), 5);

    let clean_pct: PathTraversalDecision =
        strict.inspect_path(&Method::Get, "/files/hello%20world/100%off/doc%25ok");
    assert_eq!(clean_pct.get_outcome(), PathTraversalOutcome::Allowed);
    assert_eq!(clean_pct.get_segment_depth(), 4);

    let dot_mid: PathTraversalDecision = strict.inspect_path(&Method::Get, "/api/v1/../etc/passwd");
    assert_eq!(dot_mid.get_outcome(), PathTraversalOutcome::Blocked);
    assert_eq!(
        dot_mid.get_threat(),
        Some(PathTraversalThreat::DotDotSegment)
    );
    assert_eq!(dot_mid.get_reject_status(), Some(400));

    let dot_eof: PathTraversalDecision = strict.inspect_path(&Method::Get, "/api/..");
    assert_eq!(
        dot_eof.get_threat(),
        Some(PathTraversalThreat::DotDotSegment)
    );

    let dot_rel: PathTraversalDecision = strict.inspect_path(&Method::Get, "../secret");
    assert_eq!(
        dot_rel.get_threat(),
        Some(PathTraversalThreat::DotDotSegment)
    );

    for payload in [
        "/a/%2e%2e/b",
        "/a/%2E./b",
        "/a/.%2e/b",
        "/a/%252e%252e/b",
        "/a/..%2fb",
        "/a%2f../b",
        "/a/%2e%2e",
    ] {
        let dec: PathTraversalDecision = strict.inspect_path(&Method::Get, payload);
        assert_eq!(dec.get_outcome(), PathTraversalOutcome::Blocked);
        assert_eq!(dec.get_threat(), Some(PathTraversalThreat::EncodedDotDot));
    }

    for payload in ["/a\\..\\b", "/a/%5c/b", "/a/%5C../b", "/a/%255c../b"] {
        let dec: PathTraversalDecision = strict.inspect_path(&Method::Get, payload);
        assert_eq!(
            dec.get_threat(),
            Some(PathTraversalThreat::BackslashTraversal)
        );
    }

    for payload in [
        "/a/%c0%af../b",
        "/a/%c1%9c../b",
        "/a/%c0%ae%c0%ae/b",
        "/a/%e0%80%af../b",
        "/a/%f0%80%80%af../b",
    ] {
        let dec: PathTraversalDecision = strict.inspect_path(&Method::Get, payload);
        assert_eq!(
            dec.get_threat(),
            Some(PathTraversalThreat::OverlongUtf8Encoding)
        );
    }

    for payload in [
        "/a/file\0.png",
        "/a/file\x0a.png",
        "/a/file\x7f.png",
        "/a/file%00.png",
        "/a/file%0d%0a.png",
        "/a/file%7f.png",
        "/a/file%2500.png",
    ] {
        let dec: PathTraversalDecision = strict.inspect_path(&Method::Get, payload);
        assert_eq!(
            dec.get_threat(),
            Some(PathTraversalThreat::NullOrControlByte)
        );
    }

    for payload in ["/api/..;/admin", "/api/users;jsessionid=1", "/api/a%3bb"] {
        let dec: PathTraversalDecision = strict.inspect_path(&Method::Get, payload);
        assert_eq!(
            dec.get_threat(),
            Some(PathTraversalThreat::SemicolonPathParameter)
        );
    }

    let dbl_payload: String = double_slash_path("/api", "admin");
    let dbl_dec: PathTraversalDecision = strict.inspect_path(&Method::Get, dbl_payload.as_str());
    assert_eq!(dbl_dec.get_threat(), Some(PathTraversalThreat::DoubleSlash));

    let shallow: PathTraversalGuardEngine = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default()
            .with_default_policy(PathTraversalGuardPolicy::default().with_max_segment_depth(3)),
    )
    .unwrap();
    let deep_clean: PathTraversalDecision = shallow.inspect_path(&Method::Get, "/a/b/c/d");
    assert_eq!(
        deep_clean.get_threat(),
        Some(PathTraversalThreat::ExcessiveDepth)
    );
    let deep_slow: PathTraversalDecision = shallow.inspect_path(&Method::Get, "/a.1/b.2/c.3/d.4");
    assert_eq!(
        deep_slow.get_threat(),
        Some(PathTraversalThreat::ExcessiveDepth)
    );
    let deep_pct_slash: PathTraversalDecision =
        shallow.inspect_path(&Method::Get, "/a/b/c%2fd%2fe");
    assert_eq!(
        deep_pct_slash.get_threat(),
        Some(PathTraversalThreat::ExcessiveDepth)
    );

    let relaxed: PathTraversalGuardEngine = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default().with_default_policy(
            PathTraversalGuardPolicy::default()
                .with_block_encoded_traversal(false)
                .with_block_backslash(false)
                .with_block_overlong_utf8(false)
                .with_block_null_and_control(false)
                .with_block_semicolon_segments(false)
                .with_block_double_slashes(false)
                .with_max_segment_depth(4),
        ),
    )
    .unwrap();
    assert_eq!(
        relaxed
            .inspect_path(&Method::Get, "/a/%2e%2e/b")
            .get_outcome(),
        PathTraversalOutcome::Allowed
    );
    assert_eq!(
        relaxed.inspect_path(&Method::Get, "/a\\b").get_outcome(),
        PathTraversalOutcome::Allowed
    );
    assert_eq!(
        relaxed.inspect_path(&Method::Get, "/a\\..\\b").get_threat(),
        Some(PathTraversalThreat::DotDotSegment)
    );
    assert_eq!(
        relaxed
            .inspect_path(&Method::Get, "/a/%c0%af/b")
            .get_outcome(),
        PathTraversalOutcome::Allowed
    );
    assert_eq!(
        relaxed
            .inspect_path(&Method::Get, "/a/\x01;x\x02/b")
            .get_outcome(),
        PathTraversalOutcome::Allowed
    );
    assert_eq!(
        relaxed
            .inspect_path(&Method::Get, "/a/%00%7f%5c/b")
            .get_outcome(),
        PathTraversalOutcome::Allowed
    );
    assert_eq!(
        relaxed
            .inspect_path(&Method::Get, "/a/b;v=1%3b2%20%zz/c")
            .get_outcome(),
        PathTraversalOutcome::Allowed
    );
    assert_eq!(
        relaxed.inspect_path(&Method::Get, "/a/..;/b").get_threat(),
        Some(PathTraversalThreat::DotDotSegment)
    );
    assert_eq!(
        relaxed
            .inspect_path(&Method::Get, "/a/..%3b/b")
            .get_threat(),
        Some(PathTraversalThreat::DotDotSegment)
    );
    assert_eq!(
        relaxed
            .inspect_path(&Method::Get, dbl_payload.as_str())
            .get_outcome(),
        PathTraversalOutcome::Allowed
    );
    assert_eq!(
        relaxed
            .inspect_path(&Method::Get, "/a/b%c0x/%e0%20%80/%f0%80%20%80")
            .get_outcome(),
        PathTraversalOutcome::Allowed
    );
    assert_eq!(
        relaxed.inspect_path(&Method::Get, "/;param").get_outcome(),
        PathTraversalOutcome::Allowed
    );
    assert_eq!(
        relaxed
            .inspect_path(&Method::Get, "/a;x.y%20%zz%3bz/b")
            .get_outcome(),
        PathTraversalOutcome::Allowed
    );
    for ok_utf8 in [
        "/u/%c0",
        "/u/%c0x",
        "/u/%c0%zz",
        "/u/%e0%a4%a8",
        "/u/%e0%80x",
        "/u/%e0x",
        "/u/%f0%9f%98%80",
        "/u/%f0%80%80x",
        "/u/%f0%80x",
        "/u/%f0x",
    ] {
        assert_eq!(
            strict.inspect_path(&Method::Get, ok_utf8).get_outcome(),
            PathTraversalOutcome::Allowed
        );
    }

    let exact_only: PathTraversalGuardEngine =
        PathTraversalGuardEngine::compile(PathTraversalGuardConfig::default().with_exact_rule(
            "/health",
            PathTraversalGuardPolicy::from_preset(PathTraversalPreset::Disabled),
        ))
        .unwrap();
    assert!(
        !exact_only
            .inspect_path(&Method::Get, "/other")
            .get_matched_override()
    );

    let prefix_only: PathTraversalGuardEngine = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default()
            .with_default_policy(PathTraversalGuardPolicy::default().with_max_segment_depth(32))
            .with_prefix_rule(
                "/api",
                PathTraversalGuardPolicy::from_preset(PathTraversalPreset::AuditOnly),
            ),
    )
    .unwrap();
    assert!(
        !prefix_only
            .inspect_path(&Method::Get, "/api2")
            .get_matched_override()
    );
    assert!(
        !prefix_only
            .inspect_path(&Method::Get, "/a")
            .get_matched_override()
    );
    assert!(
        prefix_only
            .inspect_path(&Method::Get, "/api")
            .get_matched_override()
    );
    let mut deep_ctx: Context = make_ctx(
        Method::Get,
        "/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t",
        HttpVersion::Http1_1,
    );
    assert_eq!(
        prefix_only.evaluate_request(&mut deep_ctx),
        Ok(Status::Continue)
    );
    assert_eq!(
        PathTraversalGuardPlugin::get_decision(&deep_ctx)
            .unwrap()
            .get_segment_depth(),
        20
    );

    let skip_eng: PathTraversalGuardEngine = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default().with_skip_if_present(true),
    )
    .unwrap();
    let mut empty_hdr_ctx: Context = make_ctx(Method::Get, "/ok", HttpVersion::Http1_1);
    assert_eq!(
        skip_eng.evaluate_request(&mut empty_hdr_ctx),
        Ok(Status::Continue)
    );
    empty_hdr_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_X_PATH_GUARD.to_owned(), VecDeque::new());
    assert_eq!(skip_eng.apply_response_headers(&mut empty_hdr_ctx), 1);
}

#[test]
fn test_path_rules_method_filtering_monitor_mode_and_telemetry() {
    let config: PathTraversalGuardConfig =
        PathTraversalGuardConfig::from_preset(PathTraversalPreset::StrictEdge)
            .with_exact_rule(
                "/health",
                PathTraversalGuardPolicy::from_preset(PathTraversalPreset::Disabled),
            )
            .with_prefix_rule(
                "/audit",
                PathTraversalGuardPolicy::from_preset(PathTraversalPreset::AuditOnly),
            )
            .with_prefix_rule(
                "/api/v2",
                PathTraversalGuardPolicy::from_preset(PathTraversalPreset::ApiStandard)
                    .with_enforced_methods(METHOD_BIT_GET | METHOD_BIT_POST),
            )
            .with_prefix_rule(
                "/",
                PathTraversalGuardPolicy::from_preset(PathTraversalPreset::StrictEdge)
                    .with_reject_status(PathTraversalRejectStatus::Forbidden403),
            )
            .with_skip_if_present(true);

    let engine: PathTraversalGuardEngine = PathTraversalGuardEngine::compile(config).unwrap();

    for m in [
        Method::Get,
        Method::Head,
        Method::Post,
        Method::Put,
        Method::Patch,
        Method::Delete,
        Method::Options,
        Method::Unknown("PURGE".to_owned()),
    ] {
        let _: u16 = method_to_bit(&m);
    }

    let health_dec: PathTraversalDecision = engine.inspect_path(&Method::Get, "/health/");
    assert_eq!(health_dec.get_outcome(), PathTraversalOutcome::Bypassed);
    assert!(health_dec.get_matched_override());

    let api_put: PathTraversalDecision = engine.inspect_path(&Method::Put, "/api/v2/items");
    assert_eq!(api_put.get_outcome(), PathTraversalOutcome::Bypassed);
    assert!(api_put.get_matched_override());

    let api_get_bad: PathTraversalDecision = engine.inspect_path(&Method::Get, "/api/v2/../secret");
    assert_eq!(api_get_bad.get_outcome(), PathTraversalOutcome::Blocked);
    assert_eq!(api_get_bad.get_reject_status(), Some(403));

    let audit_bad: PathTraversalDecision = engine.inspect_path(&Method::Get, "/audit/../probe");
    assert_eq!(audit_bad.get_outcome(), PathTraversalOutcome::Monitored);
    assert_eq!(
        audit_bad.get_threat(),
        Some(PathTraversalThreat::DotDotSegment)
    );

    let dbl_root: String = double_slash_path("", "");
    let root_norm: &str = normalize_lookup_path(dbl_root.as_str());
    assert_eq!(root_norm, "/");
    assert_eq!(normalize_lookup_path("/"), "/");

    let mut ctx: Context = make_ctx(Method::Get, "/health", HttpVersion::Http1_1);
    assert_eq!(engine.evaluate_request(&mut ctx), Ok(Status::Continue));
    assert_eq!(
        PathTraversalGuardPlugin::get_decision(&ctx)
            .unwrap()
            .get_outcome(),
        PathTraversalOutcome::Bypassed
    );
    let mut ctx_put_bypass: Context = make_ctx(Method::Put, "/api/v2/items", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_request(&mut ctx_put_bypass),
        Ok(Status::Continue)
    );
    assert_eq!(
        PathTraversalGuardPlugin::get_decision(&ctx_put_bypass)
            .unwrap()
            .get_outcome(),
        PathTraversalOutcome::Bypassed
    );

    ctx.get_mut_request()
        .set_path("/a/b/c/d/e/f/g/h/i/j".to_owned());
    assert_eq!(engine.evaluate_request(&mut ctx), Ok(Status::Continue));
    assert_eq!(
        PathTraversalGuardPlugin::get_decision(&ctx)
            .unwrap()
            .get_segment_depth(),
        10
    );

    ctx.get_mut_request().set_path("/audit/../probe".to_owned());
    assert_eq!(engine.evaluate_request(&mut ctx), Ok(Status::Continue));
    assert_eq!(engine.apply_response_headers(&mut ctx), 1);
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(HEADER_X_PATH_GUARD)
            .as_deref(),
        Some(VALUE_PATH_GUARD_MONITOR)
    );
    assert_eq!(engine.apply_response_headers(&mut ctx), 0);

    let overwrite_engine: PathTraversalGuardEngine = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default().with_skip_if_present(false),
    )
    .unwrap();
    let mut ctx_ow: Context = make_ctx(Method::Get, "/clean/path", HttpVersion::Http1_1);
    assert_eq!(
        overwrite_engine.evaluate_request(&mut ctx_ow),
        Ok(Status::Continue)
    );
    ctx_ow
        .get_mut_response()
        .set_header(HEADER_X_PATH_GUARD, "old");
    assert_eq!(overwrite_engine.apply_response_headers(&mut ctx_ow), 1);
    assert_eq!(
        ctx_ow
            .get_response()
            .try_get_header_back(HEADER_X_PATH_GUARD)
            .as_deref(),
        Some(VALUE_PATH_GUARD_ALLOW)
    );
    let mut empty_deque: VecDeque<String> = VecDeque::new();
    ctx_ow
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_X_PATH_GUARD.to_owned(), empty_deque.clone());
    assert_eq!(overwrite_engine.apply_response_headers(&mut ctx_ow), 1);
    empty_deque.push_back("keep".to_owned());
    let mut no_decision_ctx: Context = Context::default();
    assert_eq!(
        overwrite_engine.apply_response_headers(&mut no_decision_ctx),
        0
    );

    let no_hdr_engine: PathTraversalGuardEngine = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::from_preset(PathTraversalPreset::ApiStandard),
    )
    .unwrap();
    let mut ctx_no_hdr: Context = make_ctx(Method::Get, "/clean", HttpVersion::Http1_1);
    assert_eq!(
        no_hdr_engine.evaluate_request(&mut ctx_no_hdr),
        Ok(Status::Continue)
    );
    assert_eq!(no_hdr_engine.apply_response_headers(&mut ctx_no_hdr), 0);

    let plain_400_engine: PathTraversalGuardEngine = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default()
            .with_default_policy(PathTraversalGuardPolicy::default().with_emit_guard_header(false)),
    )
    .unwrap();
    let mut ctx_400_plain: Context = make_ctx(Method::Get, "/a/../b", HttpVersion::Http1_1);
    let wire_400_plain: Vec<u8> = plain_400_engine
        .evaluate_request(&mut ctx_400_plain)
        .unwrap_err();
    assert!(wire_400_plain.starts_with(b"HTTP/1.1 400 Bad Request"));
    assert!(!String::from_utf8_lossy(&wire_400_plain).contains("x-path-guard"));

    let mut ctx_400_head: Context = make_ctx(Method::Head, "/a/../b", HttpVersion::Http1_1);
    let wire_400_head: Vec<u8> = overwrite_engine
        .evaluate_request(&mut ctx_400_head)
        .unwrap_err();
    assert!(wire_400_head.starts_with(b"HTTP/1.1 400 Bad Request"));
    assert!(wire_400_head.ends_with(b"\r\n\r\n"));

    let mut ctx_h2_400: Context = make_ctx(Method::Get, "/a/../b", HttpVersion::Http2);
    assert_eq!(
        overwrite_engine.evaluate_request(&mut ctx_h2_400),
        Ok(Status::Reject)
    );
    assert_eq!(ctx_h2_400.get_response().get_status_code(), 400);
    assert_eq!(
        ctx_h2_400
            .get_response()
            .try_get_header_back(CONTENT_TYPE)
            .as_deref(),
        Some(REJECT_CONTENT_TYPE)
    );
    assert_eq!(
        ctx_h2_400
            .get_response()
            .try_get_header_back(HEADER_X_PATH_GUARD)
            .as_deref(),
        Some(VALUE_PATH_GUARD_BLOCK)
    );
    assert_eq!(ctx_h2_400.get_response().get_body(), REJECT_400_BODY);

    let mut ctx_h2_403_head: Context = make_ctx(Method::Head, "/a/../b", HttpVersion::Http2);
    assert_eq!(
        no_hdr_engine.evaluate_request(&mut ctx_h2_403_head),
        Ok(Status::Reject)
    );
    assert_eq!(ctx_h2_403_head.get_response().get_status_code(), 403);
    assert!(ctx_h2_403_head.get_response().get_body().is_empty());

    let metric_engine: PathTraversalGuardEngine = PathTraversalGuardEngine::compile(
        PathTraversalGuardConfig::default()
            .with_default_policy(PathTraversalGuardPolicy::default().with_max_segment_depth(2)),
    )
    .unwrap();
    let dbl: String = double_slash_path("/a", "b");
    for path in [
        "/ok",
        "/a/../b",
        "/a/%2e%2e/b",
        "/a\\b",
        "/a/%c0%af/b",
        "/a/%00/b",
        "/a/b;c",
        dbl.as_str(),
        "/a/b/c",
    ] {
        let mut c: Context = make_ctx(Method::Get, path, HttpVersion::Http1_1);
        let _: Result<Status, Vec<u8>> = metric_engine.evaluate_request(&mut c);
    }
    let snap: PathTraversalMetricsSnapshot = metric_engine.metrics();
    assert_eq!(snap.get_requests_evaluated(), 9);
    assert_eq!(snap.get_allowed(), 1);
    assert_eq!(snap.get_blocked_total(), 8);
    assert_eq!(snap.get_threat_dot_dot(), 1);
    assert_eq!(snap.get_threat_encoded_dot_dot(), 1);
    assert_eq!(snap.get_threat_backslash(), 1);
    assert_eq!(snap.get_threat_overlong_utf8(), 1);
    assert_eq!(snap.get_threat_null_or_control(), 1);
    assert_eq!(snap.get_threat_semicolon(), 1);
    assert_eq!(snap.get_threat_double_slash(), 1);
    assert_eq!(snap.get_threat_excessive_depth(), 1);
    metric_engine.reset_metrics();
    assert_eq!(metric_engine.metrics().get_requests_evaluated(), 0);
}

#[test]
fn test_global_plugin_hooks_and_async_stream_flushing() {
    let rt: Runtime = test_runtime();
    rt.block_on(async {
        assert!(!PathTraversalGuardPlugin::is_initialized());
        assert!(PathTraversalGuardPlugin::engine().is_none());
        assert_eq!(
            PathTraversalGuardPlugin::metrics().get_requests_evaluated(),
            0
        );
        PathTraversalGuardPlugin::reset_metrics();

        let (mut stream0, _client0): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx0: Context = make_ctx(Method::Get, "/a/../b", HttpVersion::Http1_1);
        assert_eq!(
            PathTraversalGuardRequestHook::try_handle_sync(&mut stream0, &mut ctx0),
            Some(Status::Continue)
        );
        let hook0: PathTraversalGuardRequestHook =
            PathTraversalGuardRequestHook::new(&mut stream0, &mut ctx0).await;
        assert_eq!(
            hook0.handle(&mut stream0, &mut ctx0).await,
            Status::Continue
        );
        assert_eq!(
            PathTraversalGuardResponseHook::try_handle_sync(&mut stream0, &mut ctx0),
            Some(Status::Continue)
        );
        let rhook0: PathTraversalGuardResponseHook =
            PathTraversalGuardResponseHook::new(&mut stream0, &mut ctx0).await;
        assert_eq!(
            rhook0.handle(&mut stream0, &mut ctx0).await,
            Status::Continue
        );

        let engine: PathTraversalGuardEngine = PathTraversalGuardPlugin::init(
            PathTraversalGuardConfig::from_preset(PathTraversalPreset::StrictEdge)
                .with_prefix_rule(
                    "/api",
                    PathTraversalGuardPolicy::from_preset(PathTraversalPreset::StrictEdge),
                ),
        )
        .unwrap();
        assert!(PathTraversalGuardPlugin::is_initialized());
        assert!(PathTraversalGuardPlugin::engine().is_some());
        assert_eq!(
            PathTraversalGuardPlugin::init(PathTraversalGuardConfig::default()).err(),
            Some(PathTraversalGuardError::AlreadyInitialized)
        );

        let (mut stream1, mut client1): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx1: Context = make_ctx(Method::Get, "/api/v1/items", HttpVersion::Http1_1);
        assert_eq!(
            PathTraversalGuardRequestHook::try_handle_sync(&mut stream1, &mut ctx1),
            Some(Status::Continue)
        );
        assert_eq!(
            PathTraversalGuardResponseHook::try_handle_sync(&mut stream1, &mut ctx1),
            Some(Status::Continue)
        );
        assert_eq!(
            ctx1.get_response()
                .try_get_header_back(HEADER_X_PATH_GUARD)
                .as_deref(),
            Some(VALUE_PATH_GUARD_ALLOW)
        );
        let rhook1: PathTraversalGuardResponseHook =
            PathTraversalGuardResponseHook::new(&mut stream1, &mut ctx1).await;
        assert_eq!(
            rhook1.handle(&mut stream1, &mut ctx1).await,
            Status::Continue
        );

        let mut ctx_block: Context =
            make_ctx(Method::Get, "/api/%2e%2e/etc/passwd", HttpVersion::Http1_1);
        assert_eq!(
            PathTraversalGuardRequestHook::try_handle_sync(&mut stream1, &mut ctx_block),
            None
        );
        let hook_block: PathTraversalGuardRequestHook =
            PathTraversalGuardRequestHook::new(&mut stream1, &mut ctx_block).await;
        assert_eq!(
            hook_block.handle(&mut stream1, &mut ctx_block).await,
            Status::Reject
        );
        let mut wire_buf: Vec<u8> = vec![0u8; 512];
        let n: usize = client1.read(&mut wire_buf).await.unwrap();
        let wire_str: String = String::from_utf8_lossy(&wire_buf[..n]).into_owned();
        assert!(wire_str.starts_with("HTTP/1.1 400 Bad Request"));
        assert!(wire_str.contains("x-path-guard: block"));
        assert!(wire_str.contains("path_traversal_blocked"));

        let (mut stream2, mut client2): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_async_h1: Context =
            make_ctx(Method::Get, "/api/../direct", HttpVersion::Http1_1);
        let hook_direct: PathTraversalGuardRequestHook =
            PathTraversalGuardRequestHook::new(&mut stream2, &mut ctx_async_h1).await;
        assert_eq!(
            hook_direct.handle(&mut stream2, &mut ctx_async_h1).await,
            Status::Reject
        );
        let mut buf2: Vec<u8> = vec![0u8; 512];
        let n2: usize = client2.read(&mut buf2).await.unwrap();
        assert!(String::from_utf8_lossy(&buf2[..n2]).starts_with("HTTP/1.1 400 Bad Request"));

        let (mut stream3, mut client3): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_h2_get: Context = make_ctx(Method::Get, "/api/../h2", HttpVersion::Http2);
        assert_eq!(
            engine.handle_request(&mut stream3, &mut ctx_h2_get).await,
            Status::Reject
        );
        let mut buf3: Vec<u8> = vec![0u8; 512];
        let n3: usize = client3.read(&mut buf3).await.unwrap();
        assert!(n3 > 0);

        let (mut stream4, mut client4): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_h2_head: Context = make_ctx(Method::Head, "/api/../h2head", HttpVersion::Http2);
        assert_eq!(
            engine.handle_request(&mut stream4, &mut ctx_h2_head).await,
            Status::Reject
        );
        let mut buf4: Vec<u8> = vec![0u8; 512];
        let n4: usize = client4.read(&mut buf4).await.unwrap();
        assert!(n4 > 0);

        let (mut stream5, _client5): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_ok: Context = make_ctx(Method::Get, "/other/path", HttpVersion::Http1_1);
        assert_eq!(
            engine.handle_request(&mut stream5, &mut ctx_ok).await,
            Status::Continue
        );

        assert!(PathTraversalGuardPlugin::metrics().get_requests_evaluated() >= 5);
        PathTraversalGuardPlugin::reset_metrics();
        assert_eq!(
            PathTraversalGuardPlugin::metrics().get_requests_evaluated(),
            0
        );
        assert!(prefilter_clean_path_simd(b"/aaaaaaa/bbbbbbbbbbbbbbb").is_some());
        assert!(prefilter_clean_path_simd(b"/aaaaaaaaaaaaaaa/").is_some());
        assert!(prefilter_clean_path_simd(b"/aaaaaaaaaaaaaa//bbbbbbb").is_none());
        assert!(prefilter_clean_path_simd(b"/aaaaaaa/b\x01").is_none());
        assert!(prefilter_clean_path_simd(b"/aaaaaaa/b\x7f").is_none());
        assert!(prefilter_clean_path_simd(b"/aaaaaaa/b.").is_none());
        assert!(prefilter_clean_path_simd(b"/aaaaaaa/b%").is_none());
        assert!(prefilter_clean_path_simd(b"/aaaaaaa/b\\").is_none());
        assert!(prefilter_clean_path_simd(b"/aaaaaaa/b;").is_none());
        assert!(matches_segment_prefix("/any", "/"));
        let mut ctx_pt_small: Context = make_ctx(Method::Get, "/a", HttpVersion::Http1_1);
        ctx_pt_small.set_attribute("unrelated", 1u8);
        assert!(find_attr_ref(ctx_pt_small.get_attributes(), ATTR_MAP_KEY_DECISION).is_none());
        let arc_a: ArcAnySendSync = Arc::new(1u8);
        let arc_b: ArcAnySendSync = Arc::new(2u8);
        set_context_attr_shared(&mut ctx_pt_small, ATTR_MAP_KEY_DECISION, &arc_a);
        set_context_attr_shared(&mut ctx_pt_small, ATTR_MAP_KEY_DECISION, &arc_a);
        set_context_attr_shared(&mut ctx_pt_small, ATTR_MAP_KEY_DECISION, &arc_b);
        set_context_attr_reusing_slot(
            &mut ctx_pt_small,
            ATTR_MAP_KEY_PENDING_WIRE,
            Arc::clone(&arc_a),
        );
        set_context_attr_reusing_slot(
            &mut ctx_pt_small,
            ATTR_MAP_KEY_PENDING_WIRE,
            Arc::clone(&arc_b),
        );
        let mut ctx_pt_big: Context = make_ctx(Method::Get, "/a", HttpVersion::Http1_1);
        for i in 0..20usize {
            ctx_pt_big.set_attribute(format!("k-{i}"), i);
            ctx_pt_big
                .get_mut_response()
                .set_header(format!("x-r-{i}"), "v");
        }
        assert!(find_attr_ref(ctx_pt_big.get_attributes(), ATTR_MAP_KEY_DECISION).is_none());
        set_context_attr_shared(&mut ctx_pt_big, ATTR_MAP_KEY_DECISION, &arc_a);
        set_context_attr_shared(&mut ctx_pt_big, ATTR_MAP_KEY_DECISION, &arc_a);
        set_context_attr_shared(&mut ctx_pt_big, ATTR_MAP_KEY_DECISION, &arc_b);
        assert!(find_attr_ref(ctx_pt_big.get_attributes(), ATTR_MAP_KEY_DECISION).is_some());
        set_context_attr_reusing_slot(
            &mut ctx_pt_big,
            ATTR_MAP_KEY_PENDING_WIRE,
            Arc::clone(&arc_a),
        );
        set_context_attr_reusing_slot(
            &mut ctx_pt_big,
            ATTR_MAP_KEY_PENDING_WIRE,
            Arc::clone(&arc_b),
        );
        assert!(write_response_header(
            ctx_pt_big.get_mut_response().get_mut_headers(),
            HEADER_X_PATH_GUARD,
            VALUE_PATH_GUARD_ALLOW,
            false
        ));
        assert!(!write_response_header(
            ctx_pt_big.get_mut_response().get_mut_headers(),
            HEADER_X_PATH_GUARD,
            VALUE_PATH_GUARD_ALLOW,
            true
        ));
        let mut small_hdrs_pt: ResponseHeaders = ResponseHeaders::default();
        let _: Option<VecDeque<String>> =
            small_hdrs_pt.insert("a".to_owned(), VecDeque::from(["v".to_owned()]));
        let _: Option<VecDeque<String>> =
            small_hdrs_pt.insert("x-same-len!!".to_owned(), VecDeque::from(["v".to_owned()]));
        assert!(write_response_header(
            &mut small_hdrs_pt,
            HEADER_X_PATH_GUARD,
            VALUE_PATH_GUARD_ALLOW,
            false
        ));
        assert!(write_response_header(
            &mut small_hdrs_pt,
            HEADER_X_PATH_GUARD,
            VALUE_PATH_GUARD_ALLOW,
            false
        ));
        assert!(write_response_header(
            &mut small_hdrs_pt,
            HEADER_X_PATH_GUARD,
            VALUE_PATH_GUARD_BLOCK,
            false
        ));
        let _: Option<VecDeque<String>> =
            small_hdrs_pt.insert(HEADER_X_PATH_GUARD.to_owned(), VecDeque::new());
        assert!(write_response_header(
            &mut small_hdrs_pt,
            HEADER_X_PATH_GUARD,
            VALUE_PATH_GUARD_ALLOW,
            true
        ));
        let pol_emit: PathTraversalGuardPolicy =
            PathTraversalGuardPolicy::default().with_emit_guard_header(true);
        let pol_no_emit: PathTraversalGuardPolicy =
            PathTraversalGuardPolicy::default().with_emit_guard_header(false);
        let mut cfg_many_pt: PathTraversalGuardConfig = PathTraversalGuardConfig::default()
            .with_default_policy(pol_no_emit.clone())
            .with_rule(PathTraversalPathRule::exact("/", pol_emit.clone()))
            .with_rule(PathTraversalPathRule::prefix("/", pol_no_emit.clone()))
            .with_rule(PathTraversalPathRule::prefix("/aa", pol_no_emit.clone()))
            .with_rule(PathTraversalPathRule::prefix("/bb", pol_no_emit.clone()))
            .with_rule(PathTraversalPathRule::prefix(
                "/longer-pfx",
                pol_no_emit.clone(),
            ));
        for i in 0..9usize {
            cfg_many_pt = cfg_many_pt.with_rule(PathTraversalPathRule::exact(
                format!("/ex-{i}"),
                pol_emit.clone(),
            ));
        }
        let eng_many_pt: PathTraversalGuardEngine =
            PathTraversalGuardEngine::compile(cfg_many_pt).unwrap();
        let mut ctx_m_hit: Context = make_ctx(Method::Get, "/ex-0", HttpVersion::Http1_1);
        assert!(eng_many_pt.evaluate_request(&mut ctx_m_hit).is_ok());
        assert_eq!(eng_many_pt.apply_response_headers(&mut ctx_m_hit), 1);
        let mut ctx_m_miss: Context = make_ctx(Method::Get, "/ex-z", HttpVersion::Http1_1);
        assert!(eng_many_pt.evaluate_request(&mut ctx_m_miss).is_ok());
        assert_eq!(eng_many_pt.apply_response_headers(&mut ctx_m_miss), 0);
        let mut ctx_root_pt: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
        assert!(eng_many_pt.evaluate_request(&mut ctx_root_pt).is_ok());
        assert_eq!(eng_many_pt.apply_response_headers(&mut ctx_root_pt), 1);
        let eng_small_exact_pt: PathTraversalGuardEngine = PathTraversalGuardEngine::compile(
            PathTraversalGuardConfig::default()
                .with_rule(PathTraversalPathRule::exact("/hello", pol_emit)),
        )
        .unwrap();
        let mut ctx_se_miss: Context = make_ctx(Method::Get, "/hxxxx", HttpVersion::Http1_1);
        assert!(
            eng_small_exact_pt
                .evaluate_request(&mut ctx_se_miss)
                .is_ok()
        );
        let mut ctx_se_first_miss: Context = make_ctx(Method::Get, "/zxxxx", HttpVersion::Http1_1);
        assert!(
            eng_small_exact_pt
                .evaluate_request(&mut ctx_se_first_miss)
                .is_ok()
        );
        let mut ctx_se_root: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
        assert!(
            eng_small_exact_pt
                .evaluate_request(&mut ctx_se_root)
                .is_ok()
        );
    });
}
