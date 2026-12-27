use super::*;

fn make_ctx(path: &str, headers: &[(&str, &str)]) -> Context {
    let mut req: Request = Request::default();
    req.set_method(Method::Get).set_path(path.to_owned());
    for &(k, v) in headers {
        let entry: &mut VecDeque<String> = req.get_mut_headers().entry(k.to_owned()).or_default();
        entry.push_back(v.to_owned());
    }
    let mut ctx: Context = Context::default();
    ctx.set_request(req);
    ctx
}

fn set_resp_header(ctx: &mut Context, name: &str, value: &str) {
    let entry: &mut VecDeque<String> = ctx
        .get_mut_response()
        .get_mut_headers()
        .entry(name.to_owned())
        .or_default();
    entry.push_back(value.to_owned());
}

fn get_resp_header(ctx: &Context, name: &str) -> Option<String> {
    ctx.get_response()
        .get_headers()
        .get(name)
        .and_then(|vals: &VecDeque<String>| vals.front())
        .cloned()
}

async fn make_connected_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    (Stream::new(server, RequestConfig::default(), false), client)
}

#[test]
fn test_priority_types_canonical_table_and_parser() {
    let def: HttpPriority = HttpPriority::default();
    assert_eq!(def.get_urgency(), 3);
    assert!(!def.get_incremental());
    assert_eq!(def.as_header_value(), "u=3");
    assert_eq!(format!("{def}"), "u=3");
    assert_eq!(def.class(), PriorityClass::Normal);

    for u in 0u8..=7u8 {
        let non_inc: HttpPriority = HttpPriority::new(u, false).unwrap();
        let inc: HttpPriority = HttpPriority::new(u, true).unwrap();
        assert_eq!(
            non_inc.as_header_value(),
            CANONICAL_PRIORITY_HEADERS[usize::from(u) * 2]
        );
        assert_eq!(
            inc.as_header_value(),
            CANONICAL_PRIORITY_HEADERS[usize::from(u) * 2 + 1]
        );
        assert_eq!(
            HttpPriority::parse(non_inc.as_header_value()),
            Some(non_inc)
        );
        assert_eq!(HttpPriority::parse(inc.as_header_value()), Some(inc));
    }
    assert_eq!(
        HttpPriority::new(8, false),
        Err(PriorityHintsError::InvalidUrgency(8))
    );

    let classes: [(u8, PriorityClass, &str); 8] = [
        (0, PriorityClass::Critical, "critical"),
        (1, PriorityClass::Critical, "critical"),
        (2, PriorityClass::High, "high"),
        (3, PriorityClass::Normal, "normal"),
        (4, PriorityClass::Low, "low"),
        (5, PriorityClass::Low, "low"),
        (6, PriorityClass::Background, "background"),
        (7, PriorityClass::Background, "background"),
    ];
    for (u, expected_class, expected_label) in classes {
        let c: PriorityClass = PriorityClass::from_urgency(u);
        assert_eq!(c, expected_class);
        assert_eq!(c.as_str(), expected_label);
        let dp: HttpPriority = c.default_priority();
        assert_eq!(dp.class(), expected_class);
    }

    let clamped: HttpPriority = HttpPriority::new(0, true).unwrap().clamp_urgency(2, 5);
    assert_eq!(clamped, HttpPriority::new(2, true).unwrap());
    let clamped_hi: HttpPriority = HttpPriority::new(7, false).unwrap().clamp_urgency(2, 5);
    assert_eq!(clamped_hi, HttpPriority::new(5, false).unwrap());

    assert_eq!(
        HttpPriority::parse("i"),
        Some(HttpPriority::new(3, true).unwrap())
    );
    assert_eq!(
        HttpPriority::parse("i=?1"),
        Some(HttpPriority::new(3, true).unwrap())
    );
    assert_eq!(
        HttpPriority::parse("i=?0"),
        Some(HttpPriority::new(3, false).unwrap())
    );
    assert_eq!(
        HttpPriority::parse(" \ti, u=1;foo=bar, ext=val, bareext\t "),
        Some(HttpPriority::new(1, true).unwrap())
    );
    assert_eq!(
        HttpPriority::parse("u=6, u=2, i=?1, i=?0"),
        Some(HttpPriority::new(2, false).unwrap())
    );
    assert_eq!(
        HttpPriority::parse("extension-member-one=abcdef0123456789, u=4, i"),
        Some(HttpPriority::new(4, true).unwrap())
    );
    assert_eq!(HttpPriority::parse(""), None);
    assert_eq!(HttpPriority::parse("   \t  "), None);
    assert_eq!(HttpPriority::parse("u=8"), None);
    assert_eq!(HttpPriority::parse("u=-1"), None);
    assert_eq!(HttpPriority::parse("u=12"), None);
    assert_eq!(HttpPriority::parse("u"), None);
    assert_eq!(HttpPriority::parse("u="), None);
    assert_eq!(HttpPriority::parse("=1"), None);
    assert_eq!(HttpPriority::parse("i=1"), None);
    assert_eq!(HttpPriority::parse("i=?2"), None);
    assert_eq!(HttpPriority::parse(", u=1"), None);
    assert_eq!(HttpPriority::parse("u=1,"), None);
    assert_eq!(HttpPriority::parse(";foo=1"), None);
    assert_eq!(HttpPriority::parse("u=1\r\n"), None);
    assert_eq!(HttpPriority::parse("0123456789abcdef\x01"), None);
    assert_eq!(HttpPriority::parse("01234567\x7f"), None);
    assert_eq!(HttpPriority::parse("0123456789abcdef0123\x00"), None);
    assert_eq!(HttpPriority::parse("u=1, \x000123456789abcdef"), None);
}

#[test]
fn test_simd_helpers_validators_and_vary_merge() {
    assert!(!is_valid_header_name_simd(""));
    assert!(is_valid_header_name_simd("x-prio"));
    assert!(is_valid_header_name_simd("x-priority-class"));
    assert!(is_valid_header_name_simd(
        "X-Custom_Priority-Header-0123456789"
    ));
    assert!(is_valid_header_name_simd("x-custom!#$%&'*+.^`|~"));
    assert!(!is_valid_header_name_simd("x-bad header"));
    assert!(!is_valid_header_name_simd(
        "x-very-long-invalid-header-name\n"
    ));
    assert!(!is_valid_header_name_simd("0123456789abcdef0123456789 "));

    assert!(!is_valid_ascii_field_simd(b""));
    assert!(is_valid_ascii_field_simd(b"u=3"));
    assert!(is_valid_ascii_field_simd(b"u=3,\ti=?1"));
    assert!(is_valid_ascii_field_simd(b"0123456789abcdef"));
    assert!(is_valid_ascii_field_simd(
        b"0123456789abcdef0123456789abcdef"
    ));
    assert!(is_valid_ascii_field_simd(b"0123456789abcdef\t1234"));
    assert!(!is_valid_ascii_field_simd(b"0123456789\x01abcdef"));
    assert!(!is_valid_ascii_field_simd(b"0123456789abcdef01234\x7f"));
    assert!(!is_valid_ascii_field_simd(b"abc\x01def"));
    assert!(!is_valid_ascii_field_simd(b"abc\x7fdef"));
    assert!(!is_valid_ascii_field_simd(b"12345678\x01"));
    assert!(!is_valid_ascii_field_simd(&[0x80u8; 8]));
    assert!(!is_valid_ascii_field_simd(&[
        b'a', b'b', b'c', 0x80, b'd', b'e', b'f', b'g'
    ]));
    assert!(!is_valid_ascii_field_simd(b"0123456789\x00"));
    assert!(is_valid_ascii_field_swar(b"01234567\t"));

    assert_eq!(find_byte_simd(b"short,tail", b','), Some(5));
    assert_eq!(find_byte_simd(b"0123456789abcdef,tail", b','), Some(16));
    assert_eq!(find_byte_simd(b"0123456789,abcdef", b','), Some(10));
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef", b','),
        None
    );

    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(matches_segment_prefix("/api/v1", "/api"));
    assert!(!matches_segment_prefix("/apiv2", "/api"));
    assert!(!matches_segment_prefix("/a", "/api"));
    assert!(!matches_segment_prefix("/apx", "/api"));
    assert!(!matches_segment_prefix("/xbz", "/xaz"));

    assert_eq!(extract_path_extension("/index.html"), Some("html"));
    assert_eq!(extract_path_extension("/dir.v1/file"), None);
    assert_eq!(extract_path_extension("/trailing."), None);
    assert_eq!(extract_path_extension("/noext"), None);

    let mut resp: Response = Response::default();
    assert!(merge_vary_priority(&mut resp));
    assert_eq!(
        resp.get_headers().get(VARY).unwrap().front().unwrap(),
        "Priority"
    );
    assert!(!merge_vary_priority(&mut resp));

    let mut resp_empty_vary: Response = Response::default();
    let mut empty_dq: VecDeque<String> = VecDeque::new();
    empty_dq.push_back(String::new());
    let _: Option<VecDeque<String>> = resp_empty_vary
        .get_mut_headers()
        .insert(VARY.to_owned(), empty_dq);
    assert!(merge_vary_priority(&mut resp_empty_vary));
    assert_eq!(
        resp_empty_vary
            .get_headers()
            .get(VARY)
            .unwrap()
            .front()
            .unwrap(),
        "Priority"
    );

    let mut resp_star: Response = Response::default();
    set_response_header_in_place(&mut resp_star, VARY, "*");
    assert!(!merge_vary_priority(&mut resp_star));

    let mut resp_merge: Response = Response::default();
    set_response_header_in_place(&mut resp_merge, VARY, "Accept-Encoding, Accept-Language");
    assert!(merge_vary_priority(&mut resp_merge));
    assert_eq!(
        resp_merge.get_headers().get(VARY).unwrap().front().unwrap(),
        "Accept-Encoding, Accept-Language, Priority"
    );
    assert!(!merge_vary_priority(&mut resp_merge));

    let mut resp_long: Response = Response::default();
    let long_vary: String = "X-Long-Header-Token, ".repeat(30);
    set_response_header_in_place(&mut resp_long, VARY, &long_vary);
    assert!(merge_vary_priority(&mut resp_long));
    assert!(
        resp_long
            .get_headers()
            .get(VARY)
            .unwrap()
            .front()
            .unwrap()
            .ends_with(", Priority")
    );

    let mut resp_multi: Response = Response::default();
    let mut multi_dq: VecDeque<String> = VecDeque::new();
    multi_dq.push_back("a".to_owned());
    multi_dq.push_back("b".to_owned());
    let _: Option<VecDeque<String>> = resp_multi
        .get_mut_headers()
        .insert(PRIORITY_HEADER_NAME.to_owned(), multi_dq);
    set_response_header_in_place(&mut resp_multi, PRIORITY_HEADER_NAME, "u=1");
    set_response_header_in_place(&mut resp_multi, PRIORITY_HEADER_NAME, "u=1");
    set_response_header_in_place(&mut resp_multi, PRIORITY_HEADER_NAME, "u=2");
    assert_eq!(
        resp_multi
            .get_headers()
            .get(PRIORITY_HEADER_NAME)
            .unwrap()
            .front()
            .unwrap(),
        "u=2"
    );
}

#[test]
fn test_config_validation_and_error_display() {
    let errors: [PriorityHintsError; 7] = [
        PriorityHintsError::InvalidUrgency(9),
        PriorityHintsError::InvalidUrgencyRange,
        PriorityHintsError::InvalidPath("no-slash".to_owned()),
        PriorityHintsError::InvalidHeaderName("bad hdr".to_owned()),
        PriorityHintsError::InvalidContentType("bad ct".to_owned()),
        PriorityHintsError::InvalidExtension("bad ext".to_owned()),
        PriorityHintsError::AlreadyInitialized,
    ];
    for err in &errors {
        assert!(!err.to_string().is_empty());
    }

    let mut bad_def: PriorityHintsConfig = PriorityHintsConfig::default();
    bad_def.set_default_priority(HttpPriority {
        urgency: 9,
        incremental: false,
    });
    assert!(matches!(
        PriorityHintsEngine::compile(bad_def),
        Err(PriorityHintsError::InvalidUrgency(9))
    ));

    let bad_min: PriorityHintsConfig = PriorityHintsConfig::default().with_urgency_bounds(9, 7);
    assert!(matches!(
        PriorityHintsEngine::compile(bad_min),
        Err(PriorityHintsError::InvalidUrgency(9))
    ));

    let bad_max: PriorityHintsConfig = PriorityHintsConfig::default().with_urgency_bounds(1, 9);
    assert!(matches!(
        PriorityHintsEngine::compile(bad_max),
        Err(PriorityHintsError::InvalidUrgency(9))
    ));

    let bad_range: PriorityHintsConfig = PriorityHintsConfig::default().with_urgency_bounds(5, 2);
    assert!(matches!(
        PriorityHintsEngine::compile(bad_range),
        Err(PriorityHintsError::InvalidUrgencyRange)
    ));

    let bad_hdr: PriorityHintsConfig = PriorityHintsConfig::default().with_class_header("bad hdr");
    assert!(matches!(
        PriorityHintsEngine::compile(bad_hdr),
        Err(PriorityHintsError::InvalidHeaderName(_))
    ));

    let bad_path: PriorityHintsConfig = PriorityHintsConfig::default()
        .with_path_rule(PriorityPathRule::new("no-slash", HttpPriority::default()));
    assert!(matches!(
        PriorityHintsEngine::compile(bad_path),
        Err(PriorityHintsError::InvalidPath(_))
    ));

    let bad_path_ctl: PriorityHintsConfig = PriorityHintsConfig::default()
        .with_path_rule(PriorityPathRule::new("/bad path", HttpPriority::default()));
    assert!(matches!(
        PriorityHintsEngine::compile(bad_path_ctl),
        Err(PriorityHintsError::InvalidPath(_))
    ));

    let bad_path_u: PriorityHintsConfig =
        PriorityHintsConfig::default().with_path_rule(PriorityPathRule::new(
            "/ok",
            HttpPriority {
                urgency: 8,
                incremental: false,
            },
        ));
    assert!(matches!(
        PriorityHintsEngine::compile(bad_path_u),
        Err(PriorityHintsError::InvalidUrgency(8))
    ));

    let bad_ct: PriorityHintsConfig = PriorityHintsConfig::default()
        .with_content_type_rule("text /html", HttpPriority::default());
    assert!(matches!(
        PriorityHintsEngine::compile(bad_ct),
        Err(PriorityHintsError::InvalidContentType(_))
    ));

    let bad_ct_empty: PriorityHintsConfig =
        PriorityHintsConfig::default().with_content_type_rule("  ", HttpPriority::default());
    assert!(matches!(
        PriorityHintsEngine::compile(bad_ct_empty),
        Err(PriorityHintsError::InvalidContentType(_))
    ));

    let bad_ct_u: PriorityHintsConfig = PriorityHintsConfig::default().with_content_type_rule(
        "application/grpc",
        HttpPriority {
            urgency: 8,
            incremental: false,
        },
    );
    assert!(matches!(
        PriorityHintsEngine::compile(bad_ct_u),
        Err(PriorityHintsError::InvalidUrgency(8))
    ));

    let bad_ext: PriorityHintsConfig =
        PriorityHintsConfig::default().with_extension_rule("bad ext!", HttpPriority::default());
    assert!(matches!(
        PriorityHintsEngine::compile(bad_ext),
        Err(PriorityHintsError::InvalidExtension(_))
    ));

    let bad_ext_empty: PriorityHintsConfig =
        PriorityHintsConfig::default().with_extension_rule("...", HttpPriority::default());
    assert!(matches!(
        PriorityHintsEngine::compile(bad_ext_empty),
        Err(PriorityHintsError::InvalidExtension(_))
    ));

    let bad_ext_u: PriorityHintsConfig = PriorityHintsConfig::default().with_extension_rule(
        "bin",
        HttpPriority {
            urgency: 8,
            incremental: false,
        },
    );
    assert!(matches!(
        PriorityHintsEngine::compile(bad_ext_u),
        Err(PriorityHintsError::InvalidUrgency(8))
    ));
}

#[test]
fn test_engine_merge_policies_classification_context_reuse_and_telemetry() {
    let cfg: PriorityHintsConfig = PriorityHintsConfig::default()
        .with_default_priority(HttpPriority::new(3, false).unwrap())
        .with_merge_policy(PriorityMergePolicy::ClientPreferred)
        .with_urgency_bounds(1, 5)
        .with_emit_response_header(true)
        .with_skip_if_present(true)
        .with_merge_vary(true)
        .with_class_header(DEFAULT_CLASS_HEADER)
        .with_auto_classify(true, true)
        .with_path_rule(
            PriorityPathRule::new("/api/checkout", HttpPriority::new(0, false).unwrap())
                .with_merge_policy(PriorityMergePolicy::ServerOverride),
        )
        .with_path_rule(
            PriorityPathRule::new("/api/clamped", HttpPriority::new(3, false).unwrap())
                .with_merge_policy(PriorityMergePolicy::ClampUrgency),
        )
        .with_path_rule(PriorityPathRule::bypass("/internal/bypass"))
        .with_path_rule(PriorityPathRule::new(
            "/trailing/",
            HttpPriority::new(2, true).unwrap(),
        ))
        .with_path_rule(PriorityPathRule::new(
            "/",
            HttpPriority::new(3, false).unwrap(),
        ))
        .with_content_type_rule("application/grpc", HttpPriority::new(1, false).unwrap())
        .with_extension_rule(".parquet", HttpPriority::new(7, true).unwrap());
    let engine: PriorityHintsEngine = PriorityHintsEngine::compile(cfg).unwrap();

    let mut ctx_override: Context = make_ctx("/api/checkout/pay", &[("priority", "u=6, i")]);
    let dec1: PriorityDecision = engine.apply_request(&mut ctx_override);
    assert_eq!(dec1.get_priority(), HttpPriority::new(0, false).unwrap());
    assert_eq!(dec1.get_source(), PrioritySource::PathRule);
    assert_eq!(
        dec1.try_get_client_priority(),
        Some(HttpPriority::new(6, true).unwrap())
    );
    assert!(engine.apply_response(&mut ctx_override));
    assert_eq!(
        get_resp_header(&ctx_override, PRIORITY_HEADER_NAME).as_deref(),
        Some("u=0")
    );
    assert_eq!(
        get_resp_header(&ctx_override, DEFAULT_CLASS_HEADER).as_deref(),
        Some("critical")
    );
    assert_eq!(
        get_resp_header(&ctx_override, VARY).as_deref(),
        Some("Priority")
    );

    let mut ctx_clamp: Context = make_ctx("/api/clamped/item", &[("Priority", "u=7, i")]);
    let dec2: PriorityDecision = engine.apply_request(&mut ctx_clamp);
    assert_eq!(dec2.get_priority(), HttpPriority::new(5, true).unwrap());
    assert_eq!(dec2.get_source(), PrioritySource::ClientHeader);
    assert!(engine.apply_response(&mut ctx_clamp));
    assert_eq!(
        get_resp_header(&ctx_clamp, PRIORITY_HEADER_NAME).as_deref(),
        Some("u=5, i")
    );

    let mut ctx_bypass: Context = make_ctx("/internal/bypass/health", &[]);
    let _: PriorityDecision = engine.apply_request(&mut ctx_bypass);
    assert!(!engine.apply_response(&mut ctx_bypass));
    assert_eq!(get_resp_header(&ctx_bypass, PRIORITY_HEADER_NAME), None);

    let mut ctx_keepalive: Context = make_ctx("/trailing/page", &[("priority", "u=1, i")]);
    let _: PriorityDecision = engine.apply_request(&mut ctx_keepalive);
    assert_eq!(
        PriorityHintsPlugin::get_priority(&ctx_keepalive),
        Some(HttpPriority::new(1, true).unwrap())
    );
    let _: PriorityDecision = engine.apply_request(&mut ctx_keepalive);
    PriorityHintsPlugin::set_priority(&mut ctx_keepalive, HttpPriority::new(0, true).unwrap());
    assert_eq!(
        PriorityHintsPlugin::decision(&ctx_keepalive)
            .unwrap()
            .get_source(),
        PrioritySource::ManualOverride
    );
    assert!(engine.apply_response(&mut ctx_keepalive));
    assert_eq!(
        get_resp_header(&ctx_keepalive, PRIORITY_HEADER_NAME).as_deref(),
        Some("u=0, i")
    );

    let mut ctx_shared_slot: Context = make_ctx("/trailing/shared", &[]);
    let shared_arc: ArcAnySendSync = Arc::new(PriorityDecision::default());
    let _: Option<ArcAnySendSync> = ctx_shared_slot.get_mut_attributes().insert(
        ATTR_HTTP_PRIORITY_MAP_KEY.to_owned(),
        Arc::clone(&shared_arc),
    );
    PriorityHintsPlugin::set_priority(&mut ctx_shared_slot, HttpPriority::new(2, false).unwrap());
    assert_eq!(
        PriorityHintsPlugin::get_priority(&ctx_shared_slot),
        Some(HttpPriority::new(2, false).unwrap())
    );
    drop(shared_arc);

    let mut ctx_big_attrs: Context = make_ctx("/trailing/big", &[]);
    ctx_big_attrs.set_attribute("k1", "v1".to_owned());
    ctx_big_attrs.set_attribute("k2", "v2".to_owned());
    ctx_big_attrs.set_attribute("k3", "v3".to_owned());
    PriorityHintsPlugin::set_priority(&mut ctx_big_attrs, HttpPriority::new(4, false).unwrap());
    PriorityHintsPlugin::set_priority(&mut ctx_big_attrs, HttpPriority::new(5, false).unwrap());
    assert_eq!(
        PriorityHintsPlugin::get_priority(&ctx_big_attrs),
        Some(HttpPriority::new(5, false).unwrap())
    );

    let mut ctx_big_headers: Context = make_ctx(
        "/trailing/hdrs",
        &[
            ("host", "example.com"),
            ("accept", "*/*"),
            ("user-agent", "bench"),
            ("Priority", "u=2"),
        ],
    );
    let dec_hdrs: PriorityDecision = engine.apply_request(&mut ctx_big_headers);
    assert_eq!(
        dec_hdrs.get_priority(),
        HttpPriority::new(2, false).unwrap()
    );

    let mut ctx_big_headers_lc: Context = make_ctx(
        "/trailing/hdrs2",
        &[
            ("host", "example.com"),
            ("accept", "*/*"),
            ("user-agent", "bench"),
            ("priority", "u=1"),
        ],
    );
    let dec_hdrs_lc: PriorityDecision = engine.apply_request(&mut ctx_big_headers_lc);
    assert_eq!(
        dec_hdrs_lc.get_priority(),
        HttpPriority::new(1, false).unwrap()
    );

    let mut ctx_big_headers_miss: Context = make_ctx(
        "/trailing/hdrs3",
        &[
            ("host", "example.com"),
            ("accept", "*/*"),
            ("user-agent", "bench"),
        ],
    );
    let _: PriorityDecision = engine.apply_request(&mut ctx_big_headers_miss);

    let mut ctx_small_miss: Context = make_ctx("/trailing/hdrs4", &[("host", "example.com")]);
    let _: PriorityDecision = engine.apply_request(&mut ctx_small_miss);

    let mut ctx_invalid_hdr: Context = make_ctx("/trailing/inv", &[("priority", "u=9")]);
    let _: PriorityDecision = engine.apply_request(&mut ctx_invalid_hdr);

    let mut ctx_skip_present: Context = make_ctx("/trailing/skip", &[]);
    set_resp_header(&mut ctx_skip_present, "Priority", "u=7");
    let _: PriorityDecision = engine.apply_request(&mut ctx_skip_present);
    let _: bool = engine.apply_response(&mut ctx_skip_present);
    assert_eq!(
        get_resp_header(&ctx_skip_present, "Priority").as_deref(),
        Some("u=7")
    );

    let mut ctx_skip_present_lc: Context = make_ctx("/trailing/skip2", &[]);
    set_resp_header(&mut ctx_skip_present_lc, PRIORITY_HEADER_NAME, "u=6");
    let _: PriorityDecision = engine.apply_request(&mut ctx_skip_present_lc);
    let _: bool = engine.apply_response(&mut ctx_skip_present_lc);
    assert_eq!(
        get_resp_header(&ctx_skip_present_lc, PRIORITY_HEADER_NAME).as_deref(),
        Some("u=6")
    );

    let snap: PriorityHintsMetricsSnapshot = engine.metrics();
    assert!(snap.get_total_requests() >= 9);
    assert!(snap.get_client_header_parsed() >= 5);
    assert_eq!(snap.get_client_header_invalid(), 1);
    assert!(snap.get_response_header_emitted() >= 3);
    assert!(snap.get_vary_merged() >= 3);
    assert!(snap.get_class_header_emitted() >= 3);
    assert!(snap.get_path_overridden() >= 9);
    assert!(snap.get_manual_overridden() >= 1);
    assert!(snap.get_urgency_counts().iter().sum::<u64>() >= 5);
    engine.reset_metrics();
    assert_eq!(engine.metrics(), PriorityHintsMetricsSnapshot::default());
}

#[test]
fn test_auto_classification_extensions_and_content_types() {
    let cfg: PriorityHintsConfig = PriorityHintsConfig::default()
        .with_auto_classify(true, true)
        .with_content_type_rule("application/grpc", HttpPriority::new(1, false).unwrap())
        .with_extension_rule("parquet", HttpPriority::new(7, true).unwrap());
    let engine: PriorityHintsEngine = PriorityHintsEngine::compile(cfg).unwrap();

    let ext_cases: [(&str, u8, bool); 15] = [
        ("/index.html", 0, true),
        ("/index.HTM", 0, true),
        ("/app.css", 1, false),
        ("/app.js", 2, false),
        ("/mod.mjs", 2, false),
        ("/font.woff2", 2, false),
        ("/font.woff", 2, false),
        ("/code.wasm", 2, false),
        ("/data.json", 3, false),
        ("/a.png", 4, true),
        ("/a.jpg", 4, true),
        ("/a.jpeg", 4, true),
        ("/a.webp", 4, true),
        ("/a.avif", 4, true),
        ("/a.svg", 4, true),
    ];
    for (path, u, inc) in ext_cases {
        let mut ctx: Context = make_ctx(path, &[]);
        let dec: PriorityDecision = engine.apply_request(&mut ctx);
        assert_eq!(dec.get_priority(), HttpPriority::new(u, inc).unwrap());
        assert_eq!(dec.get_source(), PrioritySource::FileExtension);
    }
    for path in ["/v.mp4", "/v.webm", "/v.zip"] {
        let mut ctx: Context = make_ctx(path, &[]);
        let dec: PriorityDecision = engine.apply_request(&mut ctx);
        assert_eq!(dec.get_priority(), HttpPriority::new(6, true).unwrap());
    }
    let mut ctx_custom_ext: Context = make_ctx("/dump.PARQUET", &[]);
    assert_eq!(
        engine.apply_request(&mut ctx_custom_ext).get_priority(),
        HttpPriority::new(7, true).unwrap()
    );
    let mut ctx_unknown_ext: Context = make_ctx("/file.unknownext", &[]);
    assert_eq!(
        engine.apply_request(&mut ctx_unknown_ext).get_source(),
        PrioritySource::Default
    );

    let ct_cases: [(&str, &str, u8, bool); 13] = [
        (CONTENT_TYPE, "application/grpc+proto", 1, false),
        (CONTENT_TYPE, "text/html; charset=utf-8", 0, true),
        (CONTENT_TYPE, "text/css", 1, false),
        (CONTENT_TYPE, "application/javascript", 2, false),
        (CONTENT_TYPE, "text/javascript; charset=utf-8", 2, false),
        (CONTENT_TYPE, "font/woff2", 2, false),
        (CONTENT_TYPE, "application/json; charset=utf-8", 3, false),
        (CONTENT_TYPE, "application/xml", 3, false),
        (CONTENT_TYPE, "text/plain", 3, false),
        (CONTENT_TYPE, "image/webp", 4, true),
        (CONTENT_TYPE, "video/mp4", 6, true),
        (CONTENT_TYPE, "audio/mpeg", 6, true),
        ("Content-Type", "application/octet-stream", 6, true),
    ];
    for (hdr, val, u, inc) in ct_cases {
        let mut ctx: Context = make_ctx("/dynamic", &[]);
        set_resp_header(&mut ctx, hdr, val);
        assert!(engine.apply_response(&mut ctx));
        assert_eq!(
            PriorityHintsPlugin::get_priority(&ctx),
            Some(HttpPriority::new(u, inc).unwrap())
        );
    }

    let mut ctx_empty_ct: Context = make_ctx("/dynamic", &[]);
    set_resp_header(&mut ctx_empty_ct, CONTENT_TYPE, "; charset=utf-8");
    assert!(engine.apply_response(&mut ctx_empty_ct));

    let mut ctx_unknown_ct: Context = make_ctx("/dynamic", &[]);
    set_resp_header(&mut ctx_unknown_ct, CONTENT_TYPE, "application/x-custom");
    assert!(engine.apply_response(&mut ctx_unknown_ct));

    let mut ctx_no_ct_hdr: Context = make_ctx("/dynamic", &[]);
    set_resp_header(&mut ctx_no_ct_hdr, "x-other", "1");
    assert!(engine.apply_response(&mut ctx_no_ct_hdr));

    let no_auto_cfg: PriorityHintsConfig = PriorityHintsConfig::default()
        .with_auto_classify(false, false)
        .with_emit_response_header(false)
        .with_extension_rule("dat", HttpPriority::new(5, false).unwrap())
        .with_content_type_rule(
            "application/x-special",
            HttpPriority::new(2, false).unwrap(),
        );
    let no_auto_engine: PriorityHintsEngine = PriorityHintsEngine::compile(no_auto_cfg).unwrap();
    let mut ctx_na1: Context = make_ctx("/index.html", &[]);
    assert_eq!(
        no_auto_engine.apply_request(&mut ctx_na1).get_source(),
        PrioritySource::Default
    );
    set_resp_header(&mut ctx_na1, CONTENT_TYPE, "text/html");
    assert!(!no_auto_engine.apply_response(&mut ctx_na1));

    let mut ctx_na2: Context = make_ctx("/blob.dat", &[]);
    assert_eq!(
        no_auto_engine.apply_request(&mut ctx_na2).get_priority(),
        HttpPriority::new(5, false).unwrap()
    );

    let minimal_cfg: PriorityHintsConfig = PriorityHintsConfig::default()
        .with_auto_classify(false, false)
        .with_skip_if_present(false);
    let minimal_engine: PriorityHintsEngine = PriorityHintsEngine::compile(minimal_cfg).unwrap();
    let mut ctx_min: Context = make_ctx("/index.html", &[]);
    set_resp_header(&mut ctx_min, PRIORITY_HEADER_NAME, "u=7");
    let _: PriorityDecision = minimal_engine.apply_request(&mut ctx_min);
    assert!(minimal_engine.apply_response(&mut ctx_min));
    assert_eq!(
        get_resp_header(&ctx_min, PRIORITY_HEADER_NAME).as_deref(),
        Some("u=3")
    );
}

#[tokio::test]
async fn test_global_plugin_and_hooks_sync_and_async() {
    let (mut stream, _client): (Stream, TcpStream) = make_connected_stream_pair().await;
    let mut ctx_uninit: Context = make_ctx("/uninit", &[]);
    assert!(PriorityHintsPlugin::get().is_none());
    assert!(PriorityHintsPlugin::metrics().is_none());
    PriorityHintsPlugin::reset_metrics();
    assert_eq!(
        PriorityHintsRequestHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert_eq!(
        PriorityHintsResponseHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let req_h0: PriorityHintsRequestHook =
        PriorityHintsRequestHook::new(&mut stream, &mut ctx_uninit).await;
    assert_eq!(
        req_h0.handle(&mut stream, &mut ctx_uninit).await,
        Status::Continue
    );
    let resp_h0: PriorityHintsResponseHook =
        PriorityHintsResponseHook::new(&mut stream, &mut ctx_uninit).await;
    assert_eq!(
        resp_h0.handle(&mut stream, &mut ctx_uninit).await,
        Status::Continue
    );
    assert_eq!(PriorityHintsPlugin::get_priority(&ctx_uninit), None);

    let cfg: PriorityHintsConfig = PriorityHintsConfig::default()
        .with_merge_vary(true)
        .with_class_header(DEFAULT_CLASS_HEADER);
    let engine: PriorityHintsEngine = PriorityHintsPlugin::init(cfg.clone()).unwrap();
    assert!(PriorityHintsPlugin::get().is_some());
    assert!(matches!(
        PriorityHintsPlugin::init(cfg),
        Err(PriorityHintsError::AlreadyInitialized)
    ));

    let mut ctx: Context = make_ctx("/hero.html", &[("priority", "u=1, i")]);
    assert_eq!(
        PriorityHintsRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        PriorityHintsResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        get_resp_header(&ctx, PRIORITY_HEADER_NAME).as_deref(),
        Some("u=1, i")
    );

    let mut ctx_async: Context = make_ctx("/app.css", &[]);
    let req_h: PriorityHintsRequestHook =
        PriorityHintsRequestHook::new(&mut stream, &mut ctx_async).await;
    assert_eq!(
        req_h.handle(&mut stream, &mut ctx_async).await,
        Status::Continue
    );
    let resp_h: PriorityHintsResponseHook =
        PriorityHintsResponseHook::new(&mut stream, &mut ctx_async).await;
    assert_eq!(
        resp_h.handle(&mut stream, &mut ctx_async).await,
        Status::Continue
    );
    assert_eq!(
        get_resp_header(&ctx_async, PRIORITY_HEADER_NAME).as_deref(),
        Some("u=1")
    );

    assert_eq!(
        PriorityHintsPlugin::metrics().unwrap().get_total_requests(),
        2
    );
    assert_eq!(engine.metrics().get_response_header_emitted(), 2);
    PriorityHintsPlugin::reset_metrics();
    assert_eq!(
        PriorityHintsPlugin::metrics().unwrap(),
        PriorityHintsMetricsSnapshot::default()
    );
}

#[test]
fn test_priority_hints_remaining_branch_coverage() {
    assert!(normalize_path_prefix("").is_err());
    assert_eq!(extract_path_extension("plain"), None);

    for short_media in [
        "t",
        "text/",
        "app",
        "image",
        "vid",
        "aud",
        "application/x-custom-long-media-type",
    ] {
        assert_eq!(classify_builtin_content_type(short_media), None);
    }

    let empty_resp: Response = Response::default();
    assert_eq!(
        extract_response_content_type(empty_resp.get_headers()),
        None
    );

    let mut resp_empty_dq: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_empty_dq
        .get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    assert!(merge_vary_priority(&mut resp_empty_dq));

    let mut ctx_wrong_type: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_wrong_type
        .get_mut_attributes()
        .insert(ATTR_HTTP_PRIORITY_MAP_KEY.to_owned(), Arc::new(42u32));
    PriorityHintsPlugin::set_priority(&mut ctx_wrong_type, HttpPriority::new(2, true).unwrap());
    assert_eq!(
        PriorityHintsPlugin::get_priority(&ctx_wrong_type),
        Some(HttpPriority::new(2, true).unwrap())
    );

    let bad_ct_ctl: PriorityHintsConfig = PriorityHintsConfig::default()
        .with_content_type_rule("text/\x01html", HttpPriority::default());
    assert!(matches!(
        PriorityHintsEngine::compile(bad_ct_ctl),
        Err(PriorityHintsError::InvalidContentType(_))
    ));

    let ok_ext_cfg: PriorityHintsConfig = PriorityHintsConfig::default()
        .with_extension_rule("my-ext_1", HttpPriority::new(4, false).unwrap())
        .with_content_type_rule("application/grpc", HttpPriority::new(1, false).unwrap())
        .with_content_type_rule("application/protobuf", HttpPriority::new(2, false).unwrap())
        .with_auto_classify(false, false)
        .with_emit_response_header(false)
        .with_merge_vary(true);
    let ok_ext_engine: PriorityHintsEngine = PriorityHintsEngine::compile(ok_ext_cfg).unwrap();
    let mut ctx_ext: Context = make_ctx("/file.my-ext_1", &[]);
    assert_eq!(
        ok_ext_engine.apply_request(&mut ctx_ext).get_priority(),
        HttpPriority::new(4, false).unwrap()
    );
    let mut ctx_no_ct_auto: Context = make_ctx("/plain", &[]);
    set_resp_header(&mut ctx_no_ct_auto, CONTENT_TYPE, "text/html");
    assert!(ok_ext_engine.apply_response(&mut ctx_no_ct_auto));
    assert!(!ok_ext_engine.apply_response(&mut ctx_no_ct_auto));

    let default_engine: PriorityHintsEngine =
        PriorityHintsEngine::compile(PriorityHintsConfig::default()).unwrap();
    let mut ctx_def: Context = make_ctx("/plain", &[]);
    set_resp_header(&mut ctx_def, CONTENT_TYPE, "text/html");
    assert!(default_engine.apply_response(&mut ctx_def));
    assert_eq!(
        PriorityHintsPlugin::get_priority(&ctx_def),
        Some(HttpPriority::new(0, true).unwrap())
    );
    for raw in [
        "u!1", "u=/", "u=a", "u=9", "u!1, i", "u=/, i", "u=a, i", "u=9, i", "u=1; i", "u=1,xi",
        "u=1, x",
    ] {
        let _: Option<HttpPriority> = parse_priority_header(raw);
    }
    for ext in ["xx", "xxx", "xxxx", "xxxxx", "x"] {
        assert_eq!(classify_builtin_extension(ext), None);
    }
    for ct in [
        "text/xyz",
        "text/htm",
        "text/cs",
        "text/jav",
        "text/xxxxx",
        "text/xxxxxxxxxx",
        "text/plain",
        "aaaaa",
        "application/xyz",
        "application/js",
        "application/xml",
        "application/was",
        "image/bmp",
        "image",
        "image/svg+xml",
        "imagx",
        "imagxx",
        "fontx",
        "font/xyz",
        "video",
        "videox",
        "video/xyz",
        "audio/xyz",
        "model/gltf",
    ] {
        let _: Option<HttpPriority> = classify_builtin_content_type(ct);
    }
    let mut big_req_h: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        let _: Option<VecDeque<String>> =
            big_req_h.insert(format!("x-bh-{i}"), VecDeque::from(["v".to_owned()]));
    }
    let _: Option<VecDeque<String>> =
        big_req_h.insert("x-same-8".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(find_request_header_back(&big_req_h, PRIORITY_HEADER_NAME).is_none());
    let _: Option<VecDeque<String>> =
        big_req_h.insert("Priority".to_owned(), VecDeque::from(["u=1".to_owned()]));
    assert_eq!(
        find_request_header_back(&big_req_h, PRIORITY_HEADER_NAME),
        Some("u=1")
    );
    let _: Option<VecDeque<String>> = big_req_h.insert(
        PRIORITY_HEADER_NAME.to_owned(),
        VecDeque::from(["u=2".to_owned()]),
    );
    assert_eq!(
        find_request_header_back(&big_req_h, PRIORITY_HEADER_NAME),
        Some("u=2")
    );
    let mut small_req_h: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> =
        small_req_h.insert("x-same-8".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(find_request_header_back(&small_req_h, PRIORITY_HEADER_NAME).is_none());
    let mut big_resp_ph: Response = Response::default();
    for i in 0..20usize {
        big_resp_ph.set_header(format!("x-br-{i}"), "v");
    }
    big_resp_ph.set_header("x-twelve-len", "v");
    assert_eq!(
        extract_response_content_type(big_resp_ph.get_headers()),
        None
    );
    assert!(!has_response_header_ci(
        big_resp_ph.get_headers(),
        PRIORITY_HEADER_NAME
    ));
    big_resp_ph.set_header("Content-Type", "text/html; charset=utf-8");
    assert_eq!(
        extract_response_content_type(big_resp_ph.get_headers()),
        Some("text/html")
    );
    big_resp_ph.set_header(CONTENT_TYPE, "application/json");
    assert_eq!(
        extract_response_content_type(big_resp_ph.get_headers()),
        Some("application/json")
    );
    big_resp_ph.set_header("Priority", "u=1");
    assert!(has_response_header_ci(
        big_resp_ph.get_headers(),
        PRIORITY_HEADER_NAME
    ));
    big_resp_ph.set_header(PRIORITY_HEADER_NAME, "u=2");
    assert!(has_response_header_ci(
        big_resp_ph.get_headers(),
        PRIORITY_HEADER_NAME
    ));
    set_response_header_in_place(&mut big_resp_ph, PRIORITY_HEADER_NAME, "u=3");
    assert!(merge_vary_priority(&mut big_resp_ph));
    assert!(!merge_vary_priority(&mut big_resp_ph));
    let mut small_resp_ph: Response = Response::default();
    small_resp_ph.set_header("x-twelve-len", "v");
    small_resp_ph.set_header("x-same-8", "v");
    small_resp_ph.set_header("x-ab", "v");
    assert_eq!(
        extract_response_content_type(small_resp_ph.get_headers()),
        None
    );
    assert!(!has_response_header_ci(
        small_resp_ph.get_headers(),
        PRIORITY_HEADER_NAME
    ));
    set_response_header_in_place(&mut small_resp_ph, PRIORITY_HEADER_NAME, "u=1");
    assert!(merge_vary_priority(&mut small_resp_ph));
    let mut big_ctx_ph: Context = Context::default();
    for i in 0..20usize {
        big_ctx_ph.set_attribute(format!("a-{i}"), i);
    }
    assert!(find_attr_ref(big_ctx_ph.get_attributes(), ATTR_HTTP_PRIORITY_MAP_KEY).is_none());
    assert!(
        find_attr_slot_mut(big_ctx_ph.get_mut_attributes(), ATTR_HTTP_PRIORITY_MAP_KEY).is_none()
    );
    PriorityHintsPlugin::set_priority(&mut big_ctx_ph, HttpPriority::new(1, false).unwrap());
    assert!(find_attr_ref(big_ctx_ph.get_attributes(), ATTR_HTTP_PRIORITY_MAP_KEY).is_some());
    assert!(
        find_attr_slot_mut(big_ctx_ph.get_mut_attributes(), ATTR_HTTP_PRIORITY_MAP_KEY).is_some()
    );
    let bypass_eng: PriorityHintsEngine = PriorityHintsEngine::compile(
        PriorityHintsConfig::default()
            .with_path_rule(PriorityPathRule::new(
                "/aa",
                HttpPriority::new(1, false).unwrap(),
            ))
            .with_path_rule(PriorityPathRule::new(
                "/bb",
                HttpPriority::new(1, false).unwrap(),
            ))
            .with_path_rule(PriorityPathRule::new(
                "/longer-rule",
                HttpPriority::new(2, false).unwrap(),
            ))
            .with_path_rule(PriorityPathRule::bypass("/health")),
    )
    .unwrap();
    let mut ctx_short_p: Context = make_ctx("/", &[]);
    let _: PriorityDecision = bypass_eng.apply_request(&mut ctx_short_p);
    assert!(bypass_eng.apply_response(&mut ctx_short_p));
    let mut ctx_miss_p: Context = make_ctx("/zzz/item", &[]);
    let _: PriorityDecision = bypass_eng.apply_request(&mut ctx_miss_p);
    assert!(bypass_eng.apply_response(&mut ctx_miss_p));
    let mut ctx_nonbyp_p: Context = make_ctx("/aa/item", &[]);
    let _: PriorityDecision = bypass_eng.apply_request(&mut ctx_nonbyp_p);
    assert!(bypass_eng.apply_response(&mut ctx_nonbyp_p));
}
