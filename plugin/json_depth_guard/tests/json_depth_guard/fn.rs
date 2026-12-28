use super::*;

fn make_ctx(path: &str, ct: Option<&str>, body: &[u8]) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(Method::Post);
    req.set_version(HttpVersion::Http1_1);
    req.set_path(path.to_owned());
    if let Some(val) = ct {
        let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
        dq.push_back(val.to_owned());
        let _: Option<VecDeque<String>> = req.get_mut_headers().insert(CONTENT_TYPE.to_owned(), dq);
    }
    req.set_body(body.to_vec());
    ctx
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (accept_res, client_res) = tokio::join!(listener.accept(), TcpStream::connect(addr));
    let (server, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let client: TcpStream = client_res.unwrap();
    (Stream::new(server, RequestConfig::default(), false), client)
}

#[test]
fn test_presets_config_and_validation_errors() {
    let presets: [JsonDepthGuardPreset; 5] = [
        JsonDepthGuardPreset::StrictApi,
        JsonDepthGuardPreset::GraphqlJsonPayload,
        JsonDepthGuardPreset::WebhookLenient,
        JsonDepthGuardPreset::PciZeroDupKeys,
        JsonDepthGuardPreset::MonitorAudit,
    ];
    for preset in presets {
        let cfg: JsonDepthGuardConfig = JsonDepthGuardConfig::from_preset(preset);
        let engine: JsonDepthGuardEngine = JsonDepthGuardEngine::compile(cfg).unwrap();
        let dbg: String = format!("{engine:?}");
        assert!(dbg.contains("JsonDepthGuardEngine"));
    }
    let err_zero: JsonDepthGuardError = JsonDepthGuardEngine::compile(
        JsonDepthGuardConfig::default().with_limits(JsonDepthLimits::default().with_max_depth(0)),
    )
    .unwrap_err();
    assert!(err_zero.to_string().contains("invalid max_depth"));
    let err_high: JsonDepthGuardError = JsonDepthGuardEngine::compile(
        JsonDepthGuardConfig::default()
            .with_limits(JsonDepthLimits::default().with_max_depth(MAX_SUPPORTED_JSON_DEPTH + 1)),
    )
    .unwrap_err();
    assert_eq!(
        err_high,
        JsonDepthGuardError::InvalidMaxDepth(MAX_SUPPORTED_JSON_DEPTH + 1)
    );
    let err_payload: JsonDepthGuardError = JsonDepthGuardEngine::compile(
        JsonDepthGuardConfig::default()
            .with_limits(JsonDepthLimits::default().with_max_payload_bytes(1)),
    )
    .unwrap_err();
    assert!(
        err_payload
            .to_string()
            .contains("invalid max_payload_bytes")
    );
    let err_rej: JsonDepthGuardError =
        JsonDepthGuardEngine::compile(JsonDepthGuardConfig::default().with_reject_status_code(500))
            .unwrap_err();
    assert!(err_rej.to_string().contains("invalid reject status code"));
    let err_large: JsonDepthGuardError = JsonDepthGuardEngine::compile(
        JsonDepthGuardConfig::default().with_too_large_status_code(418),
    )
    .unwrap_err();
    assert_eq!(err_large, JsonDepthGuardError::InvalidRejectStatus(418));
    let err_malf: JsonDepthGuardError = JsonDepthGuardEngine::compile(
        JsonDepthGuardConfig::default().with_malformed_status_code(404),
    )
    .unwrap_err();
    assert_eq!(err_malf, JsonDepthGuardError::InvalidRejectStatus(404));
    let err_path: JsonDepthGuardError = JsonDepthGuardEngine::compile(
        JsonDepthGuardConfig::default().with_excluded_path("no-leading-slash"),
    )
    .unwrap_err();
    assert!(err_path.to_string().contains("invalid path rule"));
    let err_ctl: JsonDepthGuardError = JsonDepthGuardEngine::compile(
        JsonDepthGuardConfig::default().with_excluded_prefix("/bad\x01path"),
    )
    .unwrap_err();
    assert!(matches!(err_ctl, JsonDepthGuardError::InvalidPath(_)));
    let err_empty_path: JsonDepthGuardError =
        JsonDepthGuardEngine::compile(JsonDepthGuardConfig::default().with_excluded_path(""))
            .unwrap_err();
    assert!(matches!(
        err_empty_path,
        JsonDepthGuardError::InvalidPath(_)
    ));
    let err_dup_exact: JsonDepthGuardError = JsonDepthGuardEngine::compile(
        JsonDepthGuardConfig::default()
            .with_path_rule(JsonDepthPathRule::exact("/api/v1"))
            .with_path_rule(JsonDepthPathRule::exact("/api/v1/")),
    )
    .unwrap_err();
    assert!(err_dup_exact.to_string().contains("duplicate path rule"));
    let err_dup_prefix: JsonDepthGuardError = JsonDepthGuardEngine::compile(
        JsonDepthGuardConfig::default()
            .with_path_rule(JsonDepthPathRule::prefix("/api"))
            .with_path_rule(JsonDepthPathRule::prefix("/api/")),
    )
    .unwrap_err();
    assert!(matches!(
        err_dup_prefix,
        JsonDepthGuardError::DuplicatePathRule(_)
    ));
    let err_rule_limits: JsonDepthGuardError = JsonDepthGuardEngine::compile(
        JsonDepthGuardConfig::default().with_path_rule(
            JsonDepthPathRule::prefix("/bad")
                .with_limits(JsonDepthLimits::default().with_max_depth(0)),
        ),
    )
    .unwrap_err();
    assert_eq!(err_rule_limits, JsonDepthGuardError::InvalidMaxDepth(0));
    assert!(
        JsonDepthGuardError::AlreadyInitialized
            .to_string()
            .contains("already initialized")
    );
}

#[test]
fn test_simd_and_swar_scanners_and_content_type() {
    assert_eq!(find_byte_simd(b"short;semi", b';'), Some(5));
    assert_eq!(find_byte_simd(b"short", b';'), None);
    assert_eq!(find_byte_simd(b"0123456789abcdef;tail", b';'), Some(16));
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcde;tail", b';'),
        Some(31)
    );
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef", b';'),
        None
    );
    assert_eq!(find_byte_swar(b"abcdefgh;ijk", b';'), Some(8));
    assert_eq!(find_byte_swar(b"abc;def", b';'), Some(3));
    assert_eq!(find_byte_swar(b"abcdefghijk", b';'), None);

    assert_eq!(scan_string_special_simd(b"0123456789abcdef\"end", 0), 16);
    assert_eq!(scan_string_special_simd(b"0123456789abcdef\\n", 0), 16);
    assert_eq!(scan_string_special_simd(b"0123456789abcdef\x05x", 0), 16);
    assert_eq!(
        scan_string_special_simd(b"0123456789abcdef0123456789abcdef", 0),
        32
    );
    assert_eq!(scan_string_special_swar(b"01234567\"x", 0), 8);
    assert_eq!(scan_string_special_swar(b"01234567\\x", 0), 8);
    assert_eq!(scan_string_special_swar(b"01234567\x01x", 0), 8);
    assert_eq!(scan_string_special_swar(b"0123456789ab\"x", 0), 12);
    assert_eq!(scan_string_special_swar(b"0123456789ab", 0), 12);

    assert_eq!(skip_json_ws(b"                  x", 0), 18);
    assert_eq!(skip_json_ws(b" \t\r\n \t\r\n \t\r\n \t\r\n \t\r\n{", 0), 20);
    assert_eq!(skip_json_ws(b"    ", 0), 4);

    assert!(is_json_content_type("application/json"));
    assert!(is_json_content_type("Application/JSON; charset=utf-8"));
    assert!(is_json_content_type("text/json"));
    assert!(is_json_content_type(
        "application/problem+json; charset=utf-8"
    ));
    assert!(is_json_content_type("application/vnd.api+json"));
    assert!(!is_json_content_type("text/plain"));
    assert!(!is_json_content_type("/+json"));
    assert!(!is_json_content_type("a/+json"));
    assert!(!is_json_content_type("application+json"));
}

#[test]
fn test_rfc8259_scanner_valid_and_all_violations() {
    let lim: JsonDepthLimits = JsonDepthLimits::default();
    let rich: &[u8] = br#"  {
        "str": "hello \"world\" \\ \/ \b \f \n \r \t \u0041 0123456789abcdef long string",
        "num_int": 0,
        "num_neg": -42,
        "num_frac": 3.14159,
        "num_exp": 1.25e+10,
        "num_exp2": 9E-3,
        "bool_t": true,
        "bool_f": false,
        "nil": null,
        "empty_obj": {},
        "empty_arr": [],
        "nested": [1, [2, {"k": "v"}]]
    }  "#;
    let m: JsonScanMetrics = JsonDepthGuardPlugin::scan_bytes(rich, lim);
    assert_eq!(m.get_violation(), None);
    assert_eq!(m.get_max_depth_seen(), 4);
    assert_eq!(m.get_total_keys(), 13);
    assert_eq!(m.get_max_object_keys_seen(), 12);
    assert_eq!(m.get_max_array_items_seen(), 2);

    let depth_lim: JsonDepthLimits = JsonDepthLimits::default().with_max_depth(2);
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"{\"a\":{\"b\":{\"c\":1}}}", depth_lim).get_violation(),
        Some(JsonDepthViolation::MaxDepthExceeded)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"[[[1]]]", depth_lim).get_violation(),
        Some(JsonDepthViolation::MaxDepthExceeded)
    );

    let max256_lim: JsonDepthLimits =
        JsonDepthLimits::default().with_max_depth(MAX_SUPPORTED_JSON_DEPTH);
    let mut deep_ok: Vec<u8> = vec![b'['; 256];
    deep_ok.extend(vec![b']'; 256]);
    let m256: JsonScanMetrics = JsonDepthGuardPlugin::scan_bytes(&deep_ok, max256_lim);
    assert_eq!(m256.get_violation(), None);
    assert_eq!(m256.get_max_depth_seen(), 256);

    let kobj_lim: JsonDepthLimits = JsonDepthLimits::default().with_max_keys_per_object(2);
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"{\"a\":1,\"b\":2,\"c\":3}", kobj_lim).get_violation(),
        Some(JsonDepthViolation::MaxKeysPerObjectExceeded)
    );

    let ktot_lim: JsonDepthLimits = JsonDepthLimits::default()
        .with_max_keys_per_object(10)
        .with_max_total_keys(3);
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"{\"a\":{\"b\":1},\"c\":{\"d\":2}}", ktot_lim)
            .get_violation(),
        Some(JsonDepthViolation::MaxTotalKeysExceeded)
    );

    let arr_lim: JsonDepthLimits = JsonDepthLimits::default().with_max_array_items(2);
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"[1,2,3]", arr_lim).get_violation(),
        Some(JsonDepthViolation::MaxArrayItemsExceeded)
    );

    let str_lim: JsonDepthLimits = JsonDepthLimits::default().with_max_string_bytes(4);
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"\"12345\"", str_lim).get_violation(),
        Some(JsonDepthViolation::MaxStringBytesExceeded)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"{\"12345\":1}", str_lim).get_violation(),
        Some(JsonDepthViolation::MaxStringBytesExceeded)
    );

    let pay_lim: JsonDepthLimits = JsonDepthLimits::default().with_max_payload_bytes(4);
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"{\"a\":1}", pay_lim).get_violation(),
        Some(JsonDepthViolation::MaxPayloadBytesExceeded)
    );

    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"\"bad\x01ctl\"", lim).get_violation(),
        Some(JsonDepthViolation::InvalidControlChar)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"\"bad\\x\"", lim).get_violation(),
        Some(JsonDepthViolation::InvalidEscapeSequence)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"\"bad\\", lim).get_violation(),
        Some(JsonDepthViolation::InvalidEscapeSequence)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"\"\\u12G4\"", lim).get_violation(),
        Some(JsonDepthViolation::InvalidEscapeSequence)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"\"\\u12\"", lim).get_violation(),
        Some(JsonDepthViolation::InvalidEscapeSequence)
    );

    let lenient_lim: JsonDepthLimits = JsonDepthLimits::default().with_strict_syntax(false);
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"\"ok\x01\\x\\u1234\"", lenient_lim).get_violation(),
        None
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"\"\\u12\"", lenient_lim).get_violation(),
        Some(JsonDepthViolation::InvalidEscapeSequence)
    );

    let malformed_cases: [&[u8]; 18] = [
        b"",
        b"   ",
        b"\"unterminated",
        b"tru",
        b"trux",
        b"fals",
        b"falxx",
        b"nul",
        b"nulx",
        b"-",
        b"-a",
        b"01",
        b"1.",
        b"1.a",
        b"1e",
        b"1e+",
        b"{\"a\":1,}",
        b"[1,2,]",
    ];
    for case in malformed_cases {
        assert_eq!(
            JsonDepthGuardPlugin::scan_bytes(case, lim).get_violation(),
            Some(JsonDepthViolation::MalformedSyntax),
            "case={}",
            String::from_utf8_lossy(case)
        );
    }
    let more_malformed: [&[u8]; 8] = [
        b"{1:2}",
        b"{\"a\" 1}",
        b"{\"a\":1 \"b\":2}",
        b"[1 2]",
        b"{} {}",
        b"{",
        b"[",
        b"@",
    ];
    for case in more_malformed {
        assert_eq!(
            JsonDepthGuardPlugin::scan_bytes(case, lim).get_violation(),
            Some(JsonDepthViolation::MalformedSyntax)
        );
    }
}

#[test]
fn test_duplicate_key_detection_stack_escaped_and_overflow() {
    let lim: JsonDepthLimits = JsonDepthLimits::default()
        .with_reject_duplicate_keys(true)
        .with_max_keys_per_object(0)
        .with_max_total_keys(0);
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"{\"a\":1,\"b\":2,\"a\":3}", lim).get_violation(),
        Some(JsonDepthViolation::DuplicateKeyDetected)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"{\"a\":{\"a\":1},\"b\":{\"a\":2}}", lim).get_violation(),
        None
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"{\"a\":{},\"b\":1}", lim).get_violation(),
        None
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"{\"\\u0061\":1,\"a\":2}", lim).get_violation(),
        Some(JsonDepthViolation::DuplicateKeyDetected)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"{\"a\":1,\"\\u0061\":2}", lim).get_violation(),
        Some(JsonDepthViolation::DuplicateKeyDetected)
    );
    let escaped_all: &[u8] = br#"{"\"\\\/\b\f\n\r\t\u0041":1,"\"\\\/\b\f\n\r\tA":2}"#;
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(escaped_all, lim).get_violation(),
        Some(JsonDepthViolation::DuplicateKeyDetected)
    );
    let long_esc_key: String = format!(
        "{{\"\\u0041{}\":1,\"A{}\":2}}",
        "x".repeat(140),
        "x".repeat(140)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(long_esc_key.as_bytes(), lim).get_violation(),
        Some(JsonDepthViolation::DuplicateKeyDetected)
    );

    let mut big_obj: String = String::from("{");
    for i in 0..270 {
        if i > 0 {
            big_obj.push(',');
        }
        big_obj.push_str(&format!("\"k{i}\":{i}"));
    }
    big_obj.push('}');
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(big_obj.as_bytes(), lim).get_violation(),
        None
    );

    let mut big_dup: String = String::from("{");
    for i in 0..265 {
        if i > 0 {
            big_dup.push(',');
        }
        big_dup.push_str(&format!("\"k{i}\":{i}"));
    }
    big_dup.push_str(",\"k260\":999}");
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(big_dup.as_bytes(), lim).get_violation(),
        Some(JsonDepthViolation::DuplicateKeyDetected)
    );

    let mut two_big: String = String::from("{\"first\":{");
    for i in 0..260 {
        if i > 0 {
            two_big.push(',');
        }
        two_big.push_str(&format!("\"a{i}\":1"));
    }
    two_big.push_str("},\"second\":{");
    for i in 0..260 {
        if i > 0 {
            two_big.push(',');
        }
        two_big.push_str(&format!("\"b{i}\":1"));
    }
    two_big.push_str("}}");
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(two_big.as_bytes(), lim).get_violation(),
        None
    );
}

#[test]
fn test_engine_routing_exclusions_headers_and_keep_alive_reuse() {
    let mut cfg: JsonDepthGuardConfig = JsonDepthGuardConfig::default()
        .with_emit_headers(true)
        .with_limits(JsonDepthLimits::default().with_max_depth(3))
        .with_excluded_path("/healthz")
        .with_excluded_path("/")
        .with_excluded_prefix("/static")
        .with_path_rule(
            JsonDepthPathRule::exact("/strict")
                .with_limits(JsonDepthLimits::default().with_max_depth(1)),
        )
        .with_path_rule(JsonDepthPathRule::exact("/").with_monitor_only(true))
        .with_path_rule(
            JsonDepthPathRule::prefix("/webhooks")
                .with_limits(JsonDepthLimits::default().with_max_depth(10)),
        )
        .with_path_rule(JsonDepthPathRule::prefix("/disabled").with_enabled(false));
    cfg = cfg.with_path_rule(JsonDepthPathRule::prefix("/monitor").with_monitor_only(true));
    let engine: JsonDepthGuardEngine = JsonDepthGuardEngine::compile(cfg).unwrap();

    let mut ctx: Context = make_ctx("/api/items", Some("application/json"), b"{\"a\":{\"b\":1}}");
    let ok: JsonDepthGuardSummary = engine.evaluate_request(&mut ctx).unwrap();
    assert_eq!(ok.get_decision(), JsonDepthDecision::Allow);
    assert_eq!(ok.get_max_depth_seen(), 2);
    assert!(engine.apply_response(&mut ctx));
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_X_JSON_GUARD_DEPTH)
            .unwrap()
            .front()
            .unwrap(),
        "2"
    );
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_X_JSON_GUARD_DECISION)
            .unwrap()
            .front()
            .unwrap(),
        "allow"
    );

    ctx.get_mut_request().set_body(b"{\"x\":1}".to_vec());
    let ok2: JsonDepthGuardSummary = engine.evaluate_request(&mut ctx).unwrap();
    assert_eq!(ok2.get_max_depth_seen(), 1);
    assert!(engine.apply_response(&mut ctx));
    assert!(engine.apply_response(&mut ctx));

    let mut large_hdr_ctx: Context = make_ctx("/api/items", Some("application/json"), b"{\"x\":1}");
    for i in 0..20 {
        let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
        dq.push_back("v".to_owned());
        let _: Option<VecDeque<String>> = large_hdr_ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-extra-{i}"), dq);
        let _: &mut Response = large_hdr_ctx
            .get_mut_response()
            .set_header(format!("x-resp-{i}"), "v");
        let _: &mut Context = large_hdr_ctx.set_attribute(format!("k-{i}"), i);
    }
    assert!(engine.evaluate_request(&mut large_hdr_ctx).is_ok());
    assert!(engine.apply_response(&mut large_hdr_ctx));
    assert!(JsonDepthGuardPlugin::summary(&large_hdr_ctx).is_some());

    let mut excl_ctx: Context = make_ctx("/healthz/", Some("application/json"), b"[[[[1]]]]");
    assert_eq!(
        engine
            .evaluate_request(&mut excl_ctx)
            .unwrap()
            .get_decision(),
        JsonDepthDecision::Bypassed
    );
    let mut root_ctx: Context = make_ctx("///", Some("application/json"), b"[[[[1]]]]");
    assert_eq!(
        engine
            .evaluate_request(&mut root_ctx)
            .unwrap()
            .get_decision(),
        JsonDepthDecision::Bypassed
    );
    let mut pref_excl: Context =
        make_ctx("/static/app.json", Some("application/json"), b"[[[[1]]]]");
    assert_eq!(
        engine
            .evaluate_request(&mut pref_excl)
            .unwrap()
            .get_decision(),
        JsonDepthDecision::Bypassed
    );
    let mut dis_rule: Context = make_ctx("/disabled/op", Some("application/json"), b"[[[[1]]]]");
    assert_eq!(
        engine
            .evaluate_request(&mut dis_rule)
            .unwrap()
            .get_decision(),
        JsonDepthDecision::Bypassed
    );
    let mut strict_ctx: Context = make_ctx("/strict", Some("application/json"), b"[[1]]");
    assert_eq!(
        engine
            .evaluate_request(&mut strict_ctx)
            .unwrap_err()
            .get_decision(),
        JsonDepthDecision::Blocked
    );
    assert!(engine.apply_response(&mut strict_ctx));
    let mut hook_ctx: Context =
        make_ctx("/webhooks/stripe", Some("application/json"), b"[[[[[1]]]]]");
    assert!(engine.evaluate_request(&mut hook_ctx).is_ok());
    let mut mon_ctx: Context = make_ctx("/monitor/test", Some("application/json"), b"[[[[1]]]]");
    assert_eq!(
        engine
            .evaluate_request(&mut mon_ctx)
            .unwrap()
            .get_decision(),
        JsonDepthDecision::Monitored
    );
    assert!(engine.apply_response(&mut mon_ctx));

    let mut skip_ct: Context = make_ctx("/api/items", Some("text/plain"), b"plain");
    assert_eq!(
        engine
            .evaluate_request(&mut skip_ct)
            .unwrap()
            .get_decision(),
        JsonDepthDecision::Skipped
    );
    assert!(engine.apply_response(&mut skip_ct));
    let mut skip_empty: Context = make_ctx("/api/items", Some("application/json"), b"");
    assert_eq!(
        engine
            .evaluate_request(&mut skip_empty)
            .unwrap()
            .get_decision(),
        JsonDepthDecision::Skipped
    );
    let mut skip_no_ct: Context = make_ctx("/api/items", None, b"{}");
    assert_eq!(
        engine
            .evaluate_request(&mut skip_no_ct)
            .unwrap()
            .get_decision(),
        JsonDepthDecision::Skipped
    );

    let mut manual_bypass: Context = make_ctx("/strict", Some("application/json"), b"[[[[1]]]]");
    JsonDepthGuardPlugin::bypass_request(&mut manual_bypass);
    assert_eq!(
        engine
            .evaluate_request(&mut manual_bypass)
            .unwrap()
            .get_decision(),
        JsonDepthDecision::Bypassed
    );

    let mut no_summary_ctx: Context = Context::default();
    assert!(!engine.apply_response(&mut no_summary_ctx));
    assert_eq!(JsonDepthGuardPlugin::summary(&no_summary_ctx), None);

    let stats: JsonDepthGuardStats = engine.stats();
    assert!(stats.get_total_requests() >= 12);
    assert!(stats.get_allowed() >= 3);
    assert!(stats.get_skipped() >= 3);
    assert!(stats.get_bypassed() >= 5);
    assert_eq!(stats.get_blocked(), 1);
    assert_eq!(stats.get_monitored(), 1);
    assert_eq!(stats.get_violations_depth(), 2);
}

#[test]
fn test_large_rule_sets_disabled_and_non_ct_mode() {
    let mut cfg: JsonDepthGuardConfig = JsonDepthGuardConfig::default()
        .with_require_json_content_type(false)
        .with_excluded_prefix("/");
    for i in 0..10 {
        cfg = cfg.with_excluded_path(format!("/ex{i}")).with_path_rule(
            JsonDepthPathRule::exact(format!("/r{i}"))
                .with_limits(JsonDepthLimits::default().with_max_depth(2)),
        );
    }
    let engine_excl_root: JsonDepthGuardEngine = JsonDepthGuardEngine::compile(cfg).unwrap();
    let mut c1: Context = make_ctx("/anything", None, b"[[[1]]]");
    assert_eq!(
        engine_excl_root
            .evaluate_request(&mut c1)
            .unwrap()
            .get_decision(),
        JsonDepthDecision::Bypassed
    );

    let mut cfg2: JsonDepthGuardConfig = JsonDepthGuardConfig::default()
        .with_require_json_content_type(false)
        .with_path_rule(JsonDepthPathRule::prefix("/"))
        .with_path_rule(
            JsonDepthPathRule::exact("/").with_limits(JsonDepthLimits::default().with_max_depth(1)),
        );
    for i in 0..10 {
        cfg2 = cfg2.with_excluded_path(format!("/ex{i}")).with_path_rule(
            JsonDepthPathRule::exact(format!("/r{i}"))
                .with_limits(JsonDepthLimits::default().with_max_depth(2)),
        );
    }
    let engine2: JsonDepthGuardEngine = JsonDepthGuardEngine::compile(cfg2).unwrap();
    let mut c_ex: Context = make_ctx("/ex5", None, b"[[[1]]]");
    assert_eq!(
        engine2.evaluate_request(&mut c_ex).unwrap().get_decision(),
        JsonDepthDecision::Bypassed
    );
    let mut c_r: Context = make_ctx("/r5", None, b"[[[1]]]");
    assert!(engine2.evaluate_request(&mut c_r).is_err());
    let mut c_root: Context = make_ctx("/", None, b"[[1]]");
    assert!(engine2.evaluate_request(&mut c_root).is_err());
    let mut c_empty: Context = make_ctx("/other", None, b"");
    assert_eq!(
        engine2
            .evaluate_request(&mut c_empty)
            .unwrap()
            .get_decision(),
        JsonDepthDecision::Skipped
    );
    let mut c_miss: Context = make_ctx("/z", None, b"{\"ok\":true}");
    assert!(engine2.evaluate_request(&mut c_miss).is_ok());

    let dis_engine: JsonDepthGuardEngine =
        JsonDepthGuardEngine::compile(JsonDepthGuardConfig::default().with_enabled(false)).unwrap();
    let mut c_dis: Context = make_ctx("/api", Some("application/json"), b"[[[[1]]]]");
    assert_eq!(
        dis_engine
            .evaluate_request(&mut c_dis)
            .unwrap()
            .get_decision(),
        JsonDepthDecision::Skipped
    );
    assert!(!dis_engine.apply_response(&mut c_dis));
}

#[tokio::test]
async fn test_global_hooks_and_wire_rejections() {
    assert!(JsonDepthGuardPlugin::engine().is_none());
    assert_eq!(JsonDepthGuardPlugin::stats().get_total_requests(), 0);
    let (mut stream0, _client0): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx0: Context = make_ctx("/api", Some("application/json"), b"{}");
    assert_eq!(
        JsonDepthGuardRequestHook::try_handle_sync(&mut stream0, &mut ctx0),
        Some(Status::Continue)
    );
    let req_h0: JsonDepthGuardRequestHook =
        JsonDepthGuardRequestHook::new(&mut stream0, &mut ctx0).await;
    assert_eq!(
        req_h0.handle(&mut stream0, &mut ctx0).await,
        Status::Continue
    );
    assert_eq!(
        JsonDepthGuardResponseHook::try_handle_sync(&mut stream0, &mut ctx0),
        Some(Status::Continue)
    );
    let resp_h0: JsonDepthGuardResponseHook =
        JsonDepthGuardResponseHook::new(&mut stream0, &mut ctx0).await;
    assert_eq!(
        resp_h0.handle(&mut stream0, &mut ctx0).await,
        Status::Continue
    );

    let cfg: JsonDepthGuardConfig = JsonDepthGuardConfig::default()
        .with_emit_headers(true)
        .with_limits(
            JsonDepthLimits::default()
                .with_max_depth(2)
                .with_max_payload_bytes(32)
                .with_reject_duplicate_keys(true),
        );
    let engine: JsonDepthGuardEngine = JsonDepthGuardPlugin::init(cfg.clone()).unwrap();
    assert_eq!(
        JsonDepthGuardPlugin::init(cfg).unwrap_err(),
        JsonDepthGuardError::AlreadyInitialized
    );
    assert!(JsonDepthGuardPlugin::engine().is_some());

    let (mut s_ok, _c_ok): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_ok: Context = make_ctx("/api", Some("application/json"), b"{\"a\":1}");
    assert_eq!(
        JsonDepthGuardRequestHook::try_handle_sync(&mut s_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert_eq!(
        JsonDepthGuardResponseHook::try_handle_sync(&mut s_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    let rh_ok: JsonDepthGuardResponseHook =
        JsonDepthGuardResponseHook::new(&mut s_ok, &mut ctx_ok).await;
    assert_eq!(rh_ok.handle(&mut s_ok, &mut ctx_ok).await, Status::Continue);

    let (mut s_422, mut c_422): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_422: Context = make_ctx("/api", Some("application/json"), b"[[[1]]]");
    assert_eq!(
        JsonDepthGuardRequestHook::try_handle_sync(&mut s_422, &mut ctx_422),
        None
    );
    let h_422: JsonDepthGuardRequestHook =
        JsonDepthGuardRequestHook::new(&mut s_422, &mut ctx_422).await;
    assert_eq!(h_422.handle(&mut s_422, &mut ctx_422).await, Status::Reject);
    drop(s_422);
    let mut wire_422: Vec<u8> = Vec::new();
    let _: usize = c_422.read_to_end(&mut wire_422).await.unwrap();
    let text_422: String = String::from_utf8(wire_422).unwrap();
    assert!(text_422.starts_with("HTTP/1.1 422 Unprocessable Entity\r\n"));
    assert!(text_422.contains("json_depth_exceeded"));

    let (mut s_head, mut c_head): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_head: Context = make_ctx(
        "/api",
        Some("application/json"),
        b"012345678901234567890123456789012345",
    );
    ctx_head.get_mut_request().set_method(Method::Head);
    let h_head: JsonDepthGuardRequestHook =
        JsonDepthGuardRequestHook::new(&mut s_head, &mut ctx_head).await;
    assert_eq!(
        h_head.handle(&mut s_head, &mut ctx_head).await,
        Status::Reject
    );
    drop(s_head);
    let mut wire_head: Vec<u8> = Vec::new();
    let _: usize = c_head.read_to_end(&mut wire_head).await.unwrap();
    let text_head: String = String::from_utf8(wire_head).unwrap();
    assert!(text_head.starts_with("HTTP/1.1 413 Payload Too Large\r\n"));
    assert!(text_head.ends_with("\r\n\r\n"));

    let (mut s_h2, mut c_h2): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_h2: Context = make_ctx("/api", Some("application/json"), b"{bad");
    ctx_h2.get_mut_request().set_version(HttpVersion::Http2);
    engine
        .send_rejection(JsonDepthViolation::MalformedSyntax, &mut s_h2, &mut ctx_h2)
        .await;
    let _: Result<(), io::Error> = c_h2.shutdown().await;
    assert_eq!(ctx_h2.get_response().get_status_code(), 400);

    let (mut s_h2_head, _c_h2_head): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_h2_head: Context = make_ctx("/api", Some("application/json"), b"{bad");
    ctx_h2_head
        .get_mut_request()
        .set_version(HttpVersion::Http2);
    ctx_h2_head.get_mut_request().set_method(Method::Head);
    engine
        .send_rejection(
            JsonDepthViolation::MalformedSyntax,
            &mut s_h2_head,
            &mut ctx_h2_head,
        )
        .await;
    assert!(ctx_h2_head.get_response().get_body().is_empty());

    let (mut s_direct, _c_direct): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_direct: Context = make_ctx("/api", Some("application/json"), b"{\"ok\":1}");
    let h_direct: JsonDepthGuardRequestHook =
        JsonDepthGuardRequestHook::new(&mut s_direct, &mut ctx_direct).await;
    assert_eq!(
        h_direct.handle(&mut s_direct, &mut ctx_direct).await,
        Status::Continue
    );

    assert!(JsonDepthGuardPlugin::stats().get_blocked() >= 2);

    let (mut s_async_err, mut c_async_err): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_async_err: Context = make_ctx("/api", Some("application/json"), b"[[[1]]]");
    let h_async_err: JsonDepthGuardRequestHook =
        JsonDepthGuardRequestHook::new(&mut s_async_err, &mut ctx_async_err).await;
    assert_eq!(
        h_async_err
            .handle(&mut s_async_err, &mut ctx_async_err)
            .await,
        Status::Reject
    );
    drop(s_async_err);
    let mut wire_err: Vec<u8> = Vec::new();
    let _: usize = c_async_err.read_to_end(&mut wire_err).await.unwrap();
    assert!(!wire_err.is_empty());

    let (mut s_already_ok, _c_already_ok): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_already_ok: Context = make_ctx("/api", Some("application/json"), b"{\"k\":1}");
    assert!(engine.evaluate_request(&mut ctx_already_ok).is_ok());
    let h_already_ok: JsonDepthGuardRequestHook =
        JsonDepthGuardRequestHook::new(&mut s_already_ok, &mut ctx_already_ok).await;
    assert_eq!(
        h_already_ok
            .handle(&mut s_already_ok, &mut ctx_already_ok)
            .await,
        Status::Continue
    );
}

#[test]
fn test_internal_edge_branches_full_coverage() {
    assert_eq!(length_mask_bit(0), 1);
    assert_eq!(length_mask_bit(70), 1);
    assert_eq!(normalize_config_path("///").unwrap(), "/");
    assert!(normalize_config_path("/bad\x7f").is_err());
    assert!(is_allowed_reject_status(STATUS_BAD_REQUEST));
    assert!(is_allowed_reject_status(STATUS_PAYLOAD_TOO_LARGE));
    assert!(is_allowed_reject_status(STATUS_UNPROCESSABLE_ENTITY));
    assert!(!is_allowed_reject_status(500));
    assert_eq!(status_reason_phrase(STATUS_BAD_REQUEST), REASON_BAD_REQUEST);
    assert_eq!(
        status_reason_phrase(STATUS_PAYLOAD_TOO_LARGE),
        REASON_PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        status_reason_phrase(STATUS_UNPROCESSABLE_ENTITY),
        REASON_UNPROCESSABLE_ENTITY
    );
    for idx in 0..VIOLATION_VARIANT_COUNT {
        let v: JsonDepthViolation = violation_from_index(idx);
        assert_eq!(violation_index(v), idx);
    }
    assert_eq!(
        violation_from_index(VIOLATION_VARIANT_COUNT),
        JsonDepthViolation::MalformedSyntax
    );
    assert_eq!(
        decision_label(JsonDepthDecision::Allow),
        DECISION_LABEL_ALLOW
    );
    assert_eq!(
        decision_label(JsonDepthDecision::Skipped),
        DECISION_LABEL_SKIP
    );
    assert_eq!(
        decision_label(JsonDepthDecision::Bypassed),
        DECISION_LABEL_BYPASS
    );
    assert_eq!(
        decision_label(JsonDepthDecision::Blocked),
        DECISION_LABEL_BLOCK
    );
    assert_eq!(
        decision_label(JsonDepthDecision::Monitored),
        DECISION_LABEL_MONITOR
    );

    assert_eq!(find_byte_swar(b"01234567X", b'X'), Some(8));
    assert_eq!(find_byte_swar(b"0123X56789", b'X'), Some(4));
    assert_eq!(find_byte_swar(b"0123456789", b'Z'), None);
    assert_eq!(scan_string_special_swar(b"0123\"56789", 0), 4);
    assert_eq!(scan_string_special_swar(b"0123456789\"z", 0), 10);
    assert_eq!(scan_string_special_swar(b"0123456789", 0), 10);

    assert!(!is_json_content_type("application/+json"));
    assert!(!is_json_content_type("/ab+json"));
    assert!(!is_json_content_type("/+json"));
    assert_eq!(decode_hex_nibble(b'g'), None);
    assert_eq!(decode_hex_nibble(b'9'), Some(9));
    assert_eq!(decode_hex_nibble(b'a'), Some(10));
    assert_eq!(decode_hex_nibble(b'F'), Some(15));

    let mut req_small_miss: Request = Request::default();
    let mut dq_other: VecDeque<String> = VecDeque::with_capacity(1);
    dq_other.push_back("v".to_owned());
    let _: Option<VecDeque<String>> = req_small_miss
        .get_mut_headers()
        .insert("x-other".to_owned(), dq_other.clone());
    let _: Option<VecDeque<String>> = req_small_miss
        .get_mut_headers()
        .insert("x-twelve-chr".to_owned(), dq_other);
    assert_eq!(request_content_type(&req_small_miss), None);

    let mut req_big_miss: Request = Request::default();
    req_big_miss.get_mut_headers().reserve(32);
    let mut dq_other2: VecDeque<String> = VecDeque::with_capacity(1);
    dq_other2.push_back("v".to_owned());
    let _: Option<VecDeque<String>> = req_big_miss
        .get_mut_headers()
        .insert("x-other".to_owned(), dq_other2);
    assert_eq!(request_content_type(&req_big_miss), None);

    let lim_dup: JsonDepthLimits = JsonDepthLimits::default()
        .with_reject_duplicate_keys(true)
        .with_max_string_bytes(0);
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(br#"{"\u0061":1,"\u0061":2}"#, lim_dup).get_violation(),
        Some(JsonDepthViolation::DuplicateKeyDetected)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(br#"{"\u0061":1,"b":2,"a":3}"#, lim_dup).get_violation(),
        Some(JsonDepthViolation::DuplicateKeyDetected)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(br#"{"\u0061":1,"\u0062":2}"#, lim_dup).get_violation(),
        None
    );
    let mut dup_collision_stack: [DupKeyRecord; DUP_KEY_STACK_CAP] =
        [DupKeyRecord::default(); DUP_KEY_STACK_CAP];
    let mut dup_overflow: Option<Vec<DupKeyRecord>> = None;
    let payload_col: &[u8] = br#"a\u0061b"#;
    let h_fake: u64 = XxHash3_64::oneshot(b"b");
    dup_collision_stack[0] = DupKeyRecord {
        hash: h_fake,
        start: 0,
        end: 1,
        has_escape: false,
    };
    dup_collision_stack[1] = DupKeyRecord {
        hash: h_fake,
        start: 1,
        end: 7,
        has_escape: true,
    };
    let mut dup_len: usize = 2;
    assert!(!check_and_record_dup_key(
        payload_col,
        (7, 8, false),
        0,
        &mut dup_collision_stack,
        &mut dup_overflow,
        &mut dup_len,
    ));

    let lim_num: JsonDepthLimits = JsonDepthLimits::default();
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"-", lim_num).get_violation(),
        Some(JsonDepthViolation::MalformedSyntax)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"-x", lim_num).get_violation(),
        Some(JsonDepthViolation::MalformedSyntax)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"01", lim_num).get_violation(),
        Some(JsonDepthViolation::MalformedSyntax)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"1.", lim_num).get_violation(),
        Some(JsonDepthViolation::MalformedSyntax)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"1.a", lim_num).get_violation(),
        Some(JsonDepthViolation::MalformedSyntax)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"1e", lim_num).get_violation(),
        Some(JsonDepthViolation::MalformedSyntax)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"1e+", lim_num).get_violation(),
        Some(JsonDepthViolation::MalformedSyntax)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"1e-", lim_num).get_violation(),
        Some(JsonDepthViolation::MalformedSyntax)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"1e+x", lim_num).get_violation(),
        Some(JsonDepthViolation::MalformedSyntax)
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"0", lim_num).get_violation(),
        None
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"-12.34E-5", lim_num).get_violation(),
        None
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"1234567890", lim_num).get_violation(),
        None
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"1e+2", lim_num).get_violation(),
        None
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"1e2", lim_num).get_violation(),
        None
    );
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"1.5", lim_num).get_violation(),
        None
    );
    assert!(matches_segment_prefix("/pr/one", "/pr/one"));
    let lim_no_arr: JsonDepthLimits = JsonDepthLimits::default().with_max_array_items(0);
    assert_eq!(
        JsonDepthGuardPlugin::scan_bytes(b"[1,2,3]", lim_no_arr).get_violation(),
        None
    );

    let mut attr_ctx: Context = Context::default();
    attr_ctx.set_attribute("other_key", 1u8);
    assert_eq!(load_summary(&attr_ctx), None);
    let shared_arc: ArcAnySendSync = Arc::new(JsonDepthGuardSummary::default());
    let shared_arc2: ArcAnySendSync = Arc::new(JsonDepthGuardSummary {
        decision: JsonDepthDecision::Skipped,
        ..JsonDepthGuardSummary::default()
    });
    store_summary_ref(&mut attr_ctx, &shared_arc);
    store_summary_ref(&mut attr_ctx, &shared_arc);
    store_summary_ref(&mut attr_ctx, &shared_arc2);
    store_summary(&mut attr_ctx, JsonDepthGuardSummary::default());
    store_summary(&mut attr_ctx, JsonDepthGuardSummary::default());

    let mut big_attr_ctx: Context = Context::default();
    for i in 0..20usize {
        big_attr_ctx.set_attribute(format!("pad_{i}"), i);
    }
    assert_eq!(load_summary(&big_attr_ctx), None);
    store_summary_ref(&mut big_attr_ctx, &shared_arc);
    store_summary_ref(&mut big_attr_ctx, &shared_arc2);
    let mut wrong_type_ctx: Context = Context::default();
    let _: Option<ArcAnySendSync> = wrong_type_ctx
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(42u64));
    assert_eq!(load_summary(&wrong_type_ctx), None);
    store_summary(&mut wrong_type_ctx, JsonDepthGuardSummary::default());

    let mut resp_sm: Response = Response::default();
    let _: &mut Response = resp_sm.set_header("x-seed", "1");
    write_guard_response_headers(&mut resp_sm, "2", DECISION_LABEL_ALLOW);
    write_guard_response_headers(&mut resp_sm, "2", DECISION_LABEL_ALLOW);
    write_guard_response_headers(&mut resp_sm, "3", DECISION_LABEL_BLOCK);
    let _: Option<VecDeque<String>> = resp_sm
        .get_mut_headers()
        .insert(HEADER_X_JSON_GUARD_DEPTH.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = resp_sm
        .get_mut_headers()
        .insert(HEADER_X_JSON_GUARD_DECISION.to_owned(), VecDeque::new());
    write_guard_response_headers(&mut resp_sm, "4", DECISION_LABEL_SKIP);

    let mut cfg_multi: JsonDepthGuardConfig = JsonDepthGuardConfig::default()
        .with_excluded_path("/ab")
        .with_excluded_prefix("/pa")
        .with_excluded_prefix("/pb/long")
        .with_path_rule(JsonDepthPathRule::exact("/ra"))
        .with_path_rule(JsonDepthPathRule::prefix("/pr/one"))
        .with_path_rule(JsonDepthPathRule::prefix("/pr/two/longer"));
    let eng_multi: JsonDepthGuardEngine = JsonDepthGuardEngine::compile(cfg_multi.clone()).unwrap();
    let mut c_no_headers: Context = make_ctx("/api", Some("application/json"), b"{}");
    assert!(eng_multi.evaluate_request(&mut c_no_headers).is_ok());
    assert!(!eng_multi.apply_response(&mut c_no_headers));
    let mut c_non_root_miss: Context = make_ctx("/", Some("application/json"), b"{}");
    assert!(eng_multi.evaluate_request(&mut c_non_root_miss).is_ok());
    let mut c_excl_same_2nd_miss: Context = make_ctx("/ac", Some("application/json"), b"{}");
    assert!(
        eng_multi
            .evaluate_request(&mut c_excl_same_2nd_miss)
            .is_ok()
    );
    let mut c_excl_same_len_miss: Context = make_ctx("/bb", Some("application/json"), b"{}");
    assert!(
        eng_multi
            .evaluate_request(&mut c_excl_same_len_miss)
            .is_ok()
    );
    let mut c_excl_pref_miss: Context = make_ctx("/px/sub", Some("application/json"), b"{}");
    assert!(eng_multi.evaluate_request(&mut c_excl_pref_miss).is_ok());
    let mut c_excl_pref_hit: Context = make_ctx("/pb/long/x", Some("application/json"), b"{}");
    assert_eq!(
        eng_multi
            .evaluate_request(&mut c_excl_pref_hit)
            .unwrap()
            .get_decision(),
        JsonDepthDecision::Bypassed
    );
    let mut c_rule_exact_hit: Context = make_ctx("/ra", Some("application/json"), b"{}");
    assert!(eng_multi.evaluate_request(&mut c_rule_exact_hit).is_ok());
    let mut c_rule_exact_miss: Context = make_ctx("/rb", Some("application/json"), b"{}");
    assert!(eng_multi.evaluate_request(&mut c_rule_exact_miss).is_ok());
    let mut c_rule_pref_hit: Context = make_ctx("/pr/one/x", Some("application/json"), b"{}");
    assert!(eng_multi.evaluate_request(&mut c_rule_pref_hit).is_ok());
    let mut c_rule_pref_miss: Context = make_ctx("/pr/three", Some("application/json"), b"{}");
    assert!(eng_multi.evaluate_request(&mut c_rule_pref_miss).is_ok());
    let mut c_rule_pref_short: Context = make_ctx("/p", Some("application/json"), b"{}");
    assert!(eng_multi.evaluate_request(&mut c_rule_pref_short).is_ok());
    let eng_only_pref: JsonDepthGuardEngine = JsonDepthGuardEngine::compile(
        JsonDepthGuardConfig::default().with_path_rule(JsonDepthPathRule::prefix("/only-pref")),
    )
    .unwrap();
    let mut c_op: Context = make_ctx("/only-pref/x", Some("application/json"), b"{}");
    assert!(eng_only_pref.evaluate_request(&mut c_op).is_ok());
    let eng_only_root: JsonDepthGuardEngine = JsonDepthGuardEngine::compile(
        JsonDepthGuardConfig::default().with_path_rule(JsonDepthPathRule::exact("/")),
    )
    .unwrap();
    let mut c_or: Context = make_ctx("/", Some("application/json"), b"{}");
    assert!(eng_only_root.evaluate_request(&mut c_or).is_ok());
    let mut c_or_miss: Context = make_ctx("/miss", Some("application/json"), b"{}");
    assert!(eng_only_root.evaluate_request(&mut c_or_miss).is_ok());
    let eng_only_excl_pref: JsonDepthGuardEngine = JsonDepthGuardEngine::compile(
        JsonDepthGuardConfig::default().with_excluded_prefix("/ex-pref"),
    )
    .unwrap();
    let mut c_oep_miss: Context = make_ctx("/other", Some("application/json"), b"{}");
    assert!(eng_only_excl_pref.evaluate_request(&mut c_oep_miss).is_ok());
    let mut c_oep_hit: Context = make_ctx("/ex-pref", Some("application/json"), b"{}");
    assert_eq!(
        eng_only_excl_pref
            .evaluate_request(&mut c_oep_hit)
            .unwrap()
            .get_decision(),
        JsonDepthDecision::Bypassed
    );
    for i in 0..10usize {
        cfg_multi = cfg_multi
            .with_excluded_path(format!("/ex-big-{i}"))
            .with_path_rule(JsonDepthPathRule::exact(format!("/rb-big-{i}")));
    }
    let eng_big: JsonDepthGuardEngine = JsonDepthGuardEngine::compile(cfg_multi).unwrap();
    let mut c_big_ex_miss: Context = make_ctx("/ex-big-z", Some("application/json"), b"{}");
    assert!(eng_big.evaluate_request(&mut c_big_ex_miss).is_ok());
    let mut c_big_rl_miss: Context = make_ctx("/rb-big-z", Some("application/json"), b"{}");
    assert!(eng_big.evaluate_request(&mut c_big_rl_miss).is_ok());
    let eng_big_excl_only: JsonDepthGuardEngine = {
        let mut c: JsonDepthGuardConfig = JsonDepthGuardConfig::default();
        for i in 0..10usize {
            c = c.with_excluded_path(format!("/only-ex-{i}"));
        }
        JsonDepthGuardEngine::compile(c).unwrap()
    };
    let mut c_beo: Context = make_ctx("/only-ex-3", Some("application/json"), b"{}");
    assert_eq!(
        eng_big_excl_only
            .evaluate_request(&mut c_beo)
            .unwrap()
            .get_decision(),
        JsonDepthDecision::Bypassed
    );
    let mut c_beo_miss: Context = make_ctx("/not-excluded", Some("application/json"), b"{}");
    assert!(eng_big_excl_only.evaluate_request(&mut c_beo_miss).is_ok());
}
