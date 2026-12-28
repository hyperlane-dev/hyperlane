use super::*;

fn make_ctx(method: Method, path: &str, version: HttpVersion, pairs: &[(&str, &str)]) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method);
    req.set_path(path.to_owned());
    req.set_version(version);
    for &(k, v) in pairs {
        req.get_mut_querys()
            .entry(k.to_owned())
            .or_default()
            .push_back(v.to_owned());
    }
    ctx
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    (Stream::new(server, RequestConfig::default(), false), client)
}

#[test]
fn test_presets_builders_validation_and_error_display() {
    let strict: QueryLimitGuardConfig =
        QueryLimitGuardConfig::preset(QueryLimitGuardPreset::StrictApi);
    assert_eq!(strict.get_max_query_bytes(), 2_048);
    assert_eq!(strict.get_max_param_count(), 32);
    assert_eq!(strict.get_max_key_bytes(), 64);
    assert_eq!(strict.get_max_value_bytes(), 512);
    assert_eq!(strict.get_max_nesting_depth(), 3);
    assert_eq!(strict.get_duplicate_policy(), DuplicateKeyPolicy::Reject);
    assert!(strict.get_emit_status_header());

    let hpp: QueryLimitGuardConfig =
        QueryLimitGuardConfig::preset(QueryLimitGuardPreset::HppRejectDuplicates);
    assert_eq!(hpp.get_duplicate_policy(), DuplicateKeyPolicy::Reject);
    assert!(!hpp.get_emit_status_header());

    let lenient: QueryLimitGuardConfig =
        QueryLimitGuardConfig::preset(QueryLimitGuardPreset::SearchLenient);
    assert_eq!(lenient.get_max_query_bytes(), 8_192);
    assert_eq!(lenient.get_max_param_count(), 128);
    assert_eq!(lenient.get_max_nesting_depth(), 6);
    assert_eq!(lenient.get_duplicate_policy(), DuplicateKeyPolicy::Allow);

    let edge: QueryLimitGuardConfig =
        QueryLimitGuardConfig::preset(QueryLimitGuardPreset::GatewayEdge);
    assert_eq!(
        edge.get_duplicate_policy(),
        DuplicateKeyPolicy::AllowListedOnly
    );
    assert!(edge.get_emit_status_header());

    let audit: QueryLimitGuardConfig =
        QueryLimitGuardConfig::preset(QueryLimitGuardPreset::MonitorAudit);
    assert!(audit.get_monitor_only());
    assert!(audit.get_emit_status_header());

    let rule: QueryLimitPathRule = QueryLimitPathRule::new("/api/search/")
        .with_enabled(true)
        .with_monitor_only(false)
        .with_max_query_bytes(1_024)
        .with_max_param_count(16)
        .with_max_key_bytes(32)
        .with_max_value_bytes(256)
        .with_max_nesting_depth(2)
        .with_duplicate_policy(DuplicateKeyPolicy::AllowListedOnly)
        .with_reject_control_chars(true)
        .with_reject_malformed_percent(true);
    assert_eq!(rule.get_prefix(), "/api/search/");

    let disabled_rule: QueryLimitPathRule = QueryLimitPathRule::disabled("/internal/debug");
    assert!(!disabled_rule.get_enabled());

    let built: QueryLimitGuardConfig = QueryLimitGuardConfig::default()
        .with_enabled(true)
        .with_monitor_only(false)
        .with_duplicate_allowlist(["tag", "filter"])
        .with_duplicate_allowlist_key("tag")
        .with_forbidden_keys(["__proto__", "constructor"])
        .with_forbidden_key("prototype")
        .with_required_keys(["api_key"])
        .with_required_key("api_key")
        .with_reject_control_chars(true)
        .with_reject_malformed_percent(true)
        .with_path_rule(rule)
        .with_path_rule(disabled_rule)
        .with_path_rule(QueryLimitPathRule::new("/"))
        .with_excluded_paths(["/healthz", "/"])
        .with_excluded_path("/metrics")
        .with_excluded_prefixes(["/static", "/assets", "/"])
        .with_excluded_prefix("/static");
    let engine: QueryLimitGuardEngine = QueryLimitGuardEngine::compile(built).unwrap();
    let dbg: String = format!("{engine:?}");
    assert!(dbg.contains("QueryLimitGuardEngine"));

    let err_path: QueryLimitGuardError = QueryLimitGuardEngine::compile(
        QueryLimitGuardConfig::default().with_excluded_path("no-leading-slash"),
    )
    .unwrap_err();
    assert!(err_path.to_string().contains("no-leading-slash"));
    assert!(
        QueryLimitGuardEngine::compile(
            QueryLimitGuardConfig::default().with_excluded_path("/bad\x01path")
        )
        .is_err()
    );
    assert!(
        QueryLimitGuardEngine::compile(QueryLimitGuardConfig::default().with_excluded_prefix(""))
            .is_err()
    );
    assert!(
        QueryLimitGuardEngine::compile(
            QueryLimitGuardConfig::default().with_path_rule(QueryLimitPathRule::new("relative"))
        )
        .is_err()
    );

    let err_dup: QueryLimitGuardError = QueryLimitGuardEngine::compile(
        QueryLimitGuardConfig::default()
            .with_path_rule(QueryLimitPathRule::new("/api/v1"))
            .with_path_rule(QueryLimitPathRule::new("/api/v1/")),
    )
    .unwrap_err();
    assert!(err_dup.to_string().contains("/api/v1"));

    let err_key: QueryLimitGuardError =
        QueryLimitGuardEngine::compile(QueryLimitGuardConfig::default().with_forbidden_key(""))
            .unwrap_err();
    assert!(
        err_key
            .to_string()
            .contains("invalid query limit guard key")
    );
    assert!(
        QueryLimitGuardEngine::compile(
            QueryLimitGuardConfig::default().with_duplicate_allowlist_key("bad\r\nkey")
        )
        .is_err()
    );
    assert!(
        QueryLimitGuardEngine::compile(
            QueryLimitGuardConfig::default().with_required_key("bad\x7fkey")
        )
        .is_err()
    );

    let err_init: QueryLimitGuardError = QueryLimitGuardError::AlreadyInitialized;
    assert!(err_init.to_string().contains("already initialized"));

    assert_eq!(QueryLimitGuardViolation::QueryTooLong.status_code(), 414);
    assert_eq!(QueryLimitGuardViolation::KeyTooLong.status_code(), 400);
    assert_eq!(QueryLimitGuardViolation::ValueTooLong.status_code(), 400);
    assert_eq!(
        QueryLimitGuardViolation::ControlCharDetected.status_code(),
        400
    );
    assert_eq!(
        QueryLimitGuardViolation::MalformedPercentEncoding.status_code(),
        400
    );
    assert_eq!(QueryLimitGuardViolation::TooManyParams.status_code(), 422);
    assert_eq!(
        QueryLimitGuardViolation::NestingDepthExceeded.status_code(),
        422
    );
    assert_eq!(
        QueryLimitGuardViolation::DuplicateKeyRejected.status_code(),
        422
    );
    assert_eq!(
        QueryLimitGuardViolation::ForbiddenKeyDetected.status_code(),
        422
    );
    assert_eq!(
        QueryLimitGuardViolation::MissingRequiredKey.status_code(),
        422
    );

    assert_eq!(QueryLimitGuardAction::Allowed.as_header_value(), "allowed");
    assert_eq!(
        QueryLimitGuardAction::Monitored.as_header_value(),
        "monitored"
    );
    assert_eq!(
        QueryLimitGuardAction::Rejected.as_header_value(),
        "rejected"
    );
    assert_eq!(
        QueryLimitGuardAction::Bypassed.as_header_value(),
        "bypassed"
    );
}

#[test]
fn test_simd_swar_scanners_and_stack_dup_table() {
    assert!(!has_ctl_simd(b"clean_query_key_0123456789abcdef_extra"));
    assert!(has_ctl_simd(b"0123456789abcdef\x00tail_0123456789"));
    assert!(has_ctl_simd(b"0123456789abcdef0123456789abcdef\x7f"));
    assert!(has_ctl_simd(b"\x1fshort"));
    assert!(has_ctl_simd(b"utf8_\xc3\xa9_ok_0123456789\r\n"));
    assert!(!has_ctl_simd(b"utf8_\xc3\xa9_0123456789abcdef"));

    assert!(!has_ctl_swar(b"abcdefgh12345678xyz"));
    assert!(has_ctl_swar(b"abcdefgh123\x005678xyz"));
    assert!(has_ctl_swar(b"abcdefgh123\x7f5678xyz"));
    assert!(has_ctl_swar(b"abc\n"));
    assert!(has_ctl_swar(b"abc\x7f"));

    let clean_long: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    assert_eq!(find_query_hazard_simd(clean_long), clean_long.len());
    assert_eq!(find_query_special_simd(clean_long), clean_long.len());

    let pct_long: &[u8] = b"0123456789abcdef%20more_bytes_here";
    assert_eq!(find_query_hazard_simd(pct_long), 16);
    assert_eq!(find_query_special_simd(pct_long), 16);

    let bracket_short: &[u8] = b"a[b]";
    assert_eq!(find_query_hazard_simd(bracket_short), 1);
    let amp_long: &[u8] = b"0123456789abcdef&k=v";
    assert_eq!(find_query_special_simd(amp_long), 16);
    let ctl_long: &[u8] = b"0123456789abcdef\x01tail";
    assert_eq!(find_query_hazard_simd(ctl_long), 16);
    assert_eq!(find_query_special_simd(ctl_long), 16);

    assert_eq!(inspect_key_hazards(b"simple", true, true, 3), Ok(0));
    assert_eq!(inspect_key_hazards(b"a[b][c]", true, true, 3), Ok(2));
    assert_eq!(
        inspect_key_hazards(b"a[b][c][d]", true, true, 2),
        Err(QueryLimitGuardViolation::NestingDepthExceeded)
    );
    assert_eq!(
        inspect_key_hazards(b"bad\x00k", true, true, 3),
        Err(QueryLimitGuardViolation::ControlCharDetected)
    );
    assert_eq!(inspect_key_hazards(b"ok\x01k", false, true, 3), Ok(0));
    assert_eq!(
        inspect_key_hazards(b"k%2G", true, true, 3),
        Err(QueryLimitGuardViolation::MalformedPercentEncoding)
    );
    assert_eq!(
        inspect_key_hazards(b"k%2", true, true, 3),
        Err(QueryLimitGuardViolation::MalformedPercentEncoding)
    );
    assert_eq!(inspect_key_hazards(b"k%20", true, true, 3), Ok(0));
    assert_eq!(inspect_key_hazards(b"k%ZZ", true, false, 3), Ok(0));
    assert_eq!(inspect_key_hazards(b"a]b", true, true, 3), Ok(0));

    assert_eq!(inspect_value_hazards(b"val", false, false), Ok(()));
    assert_eq!(inspect_value_hazards(b"val", true, false), Ok(()));
    assert_eq!(
        inspect_value_hazards(b"val\r\n", true, false),
        Err(QueryLimitGuardViolation::ControlCharDetected)
    );
    assert_eq!(inspect_value_hazards(b"a%20b[0]", true, true), Ok(()));
    assert_eq!(inspect_value_hazards(b"a\x01b", false, true), Ok(()));
    assert_eq!(
        inspect_value_hazards(b"a\x01b", true, true),
        Err(QueryLimitGuardViolation::ControlCharDetected)
    );
    assert_eq!(
        inspect_value_hazards(b"a%ZZ", true, true),
        Err(QueryLimitGuardViolation::MalformedPercentEncoding)
    );
    assert_eq!(
        inspect_value_hazards(b"a%1", true, true),
        Err(QueryLimitGuardViolation::MalformedPercentEncoding)
    );

    let keys: Vec<String> = (0..60).map(|i: usize| format!("param_{i}")).collect();
    let mut table: StackDupKeyTable<'_> = StackDupKeyTable::new();
    for k in &keys {
        assert!(table.insert_is_new(k.as_str()));
    }
    assert!(!table.insert_is_new(keys[0].as_str()));
    assert!(!table.insert_is_new(keys[55].as_str()));
    assert!(table.insert_is_new("brand_new_key"));
}

#[test]
fn test_raw_query_scanner_all_rules_and_edge_cases() {
    let cfg: QueryLimitGuardConfig = QueryLimitGuardConfig::default()
        .with_max_query_bytes(120)
        .with_max_param_count(5)
        .with_max_key_bytes(16)
        .with_max_value_bytes(24)
        .with_max_nesting_depth(2)
        .with_duplicate_policy(DuplicateKeyPolicy::AllowListedOnly)
        .with_duplicate_allowlist(["tag"])
        .with_forbidden_key("__proto__")
        .with_required_key("token")
        .with_excluded_path("/healthz")
        .with_excluded_prefix("/public")
        .with_path_rule(QueryLimitPathRule::disabled("/bypass"))
        .with_path_rule(
            QueryLimitPathRule::new("/relaxed")
                .with_duplicate_policy(DuplicateKeyPolicy::Allow)
                .with_reject_control_chars(false)
                .with_reject_malformed_percent(false),
        )
        .with_path_rule(
            QueryLimitPathRule::new("/monitor")
                .with_monitor_only(true)
                .with_duplicate_policy(DuplicateKeyPolicy::Reject),
        );
    let engine: QueryLimitGuardEngine = QueryLimitGuardEngine::compile(cfg).unwrap();

    assert_eq!(
        engine
            .validate_raw_query("/healthz", "a=1&a=2")
            .get_action(),
        QueryLimitGuardAction::Bypassed
    );
    assert_eq!(
        engine
            .validate_raw_query("/public/docs", "a=1&a=2")
            .get_action(),
        QueryLimitGuardAction::Bypassed
    );
    assert_eq!(
        engine.validate_raw_query("/bypass/me", "a=1").get_action(),
        QueryLimitGuardAction::Bypassed
    );
    assert_eq!(
        engine
            .validate_raw_query("/api/items", "?token=abc&tag=a&tag=b&flag&&x=1=2")
            .get_action(),
        QueryLimitGuardAction::Allowed
    );

    let ok_nested: QueryLimitSummary =
        engine.validate_raw_query("/api/items", "token=abc&f[a][b]=hello%20world");
    assert_eq!(ok_nested.get_action(), QueryLimitGuardAction::Allowed);
    assert_eq!(ok_nested.get_max_observed_depth(), 2);

    assert_eq!(
        engine.validate_raw_query("/api/items", "").get_violation(),
        Some(QueryLimitGuardViolation::MissingRequiredKey)
    );
    assert_eq!(
        engine
            .validate_raw_query("/api/items", "a=1&b=2")
            .get_violation(),
        Some(QueryLimitGuardViolation::MissingRequiredKey)
    );

    let long_q: String = format!("token={}", "a".repeat(130));
    assert_eq!(
        engine
            .validate_raw_query("/api/items", &long_q)
            .get_violation(),
        Some(QueryLimitGuardViolation::QueryTooLong)
    );
    assert_eq!(
        engine
            .validate_raw_query("/api/items", "token=1&a=1&b=2&c=3&d=4&e=5")
            .get_violation(),
        Some(QueryLimitGuardViolation::TooManyParams)
    );
    assert_eq!(
        engine
            .validate_raw_query("/api/items", "token=1&very_long_param_key_name=1")
            .get_violation(),
        Some(QueryLimitGuardViolation::KeyTooLong)
    );
    assert_eq!(
        engine
            .validate_raw_query("/api/items", "token=1&v=012345678901234567890123456789")
            .get_violation(),
        Some(QueryLimitGuardViolation::ValueTooLong)
    );
    assert_eq!(
        engine
            .validate_raw_query("/api/items", "token=1&a[b][c][d]=1")
            .get_violation(),
        Some(QueryLimitGuardViolation::NestingDepthExceeded)
    );
    assert_eq!(
        engine
            .validate_raw_query("/api/items", "token=1&__proto__=x")
            .get_violation(),
        Some(QueryLimitGuardViolation::ForbiddenKeyDetected)
    );
    assert_eq!(
        engine
            .validate_raw_query("/api/items", "token=1&id=1&id=2")
            .get_violation(),
        Some(QueryLimitGuardViolation::DuplicateKeyRejected)
    );
    assert_eq!(
        engine
            .validate_raw_query("/api/items", "token=1&a=\x00b")
            .get_violation(),
        Some(QueryLimitGuardViolation::ControlCharDetected)
    );
    assert_eq!(
        engine
            .validate_raw_query("/api/items", "token=1&a=%2G")
            .get_violation(),
        Some(QueryLimitGuardViolation::MalformedPercentEncoding)
    );

    let relaxed: QueryLimitSummary =
        engine.validate_raw_query("/relaxed/q", "token=1&a=\x01%ZZ&a=2&v=x[0]");
    assert_eq!(relaxed.get_action(), QueryLimitGuardAction::Allowed);

    let monitored: QueryLimitSummary =
        engine.validate_raw_query("/monitor/q", "token=1&tag=a&tag=b");
    assert_eq!(monitored.get_action(), QueryLimitGuardAction::Monitored);
    assert_eq!(
        monitored.get_violation(),
        Some(QueryLimitGuardViolation::DuplicateKeyRejected)
    );

    let simple_engine: QueryLimitGuardEngine =
        QueryLimitGuardEngine::compile(QueryLimitGuardConfig::default()).unwrap();
    assert_eq!(
        simple_engine.validate_raw_query("/", "").get_action(),
        QueryLimitGuardAction::Allowed
    );
    assert_eq!(
        simple_engine
            .validate_raw_query("/items", "a=1&b=2")
            .get_action(),
        QueryLimitGuardAction::Allowed
    );
}

#[test]
fn test_parsed_request_large_sets_required_overflow_and_exclusions() {
    let mut forbidden: Vec<String> = Vec::new();
    let mut dup_allow: Vec<String> = Vec::new();
    let mut excl_paths: Vec<String> = Vec::new();
    for i in 0..16 {
        forbidden.push(format!("forbid_{i}"));
        dup_allow.push(format!("allow_{i}"));
        excl_paths.push(format!("/skip-{i}"));
    }
    let mut req_keys: Vec<String> = Vec::new();
    for i in 0..66 {
        req_keys.push(format!("r{i}"));
    }
    let cfg: QueryLimitGuardConfig = QueryLimitGuardConfig::default()
        .with_max_query_bytes(4_096)
        .with_max_param_count(200)
        .with_max_key_bytes(32)
        .with_max_value_bytes(64)
        .with_max_nesting_depth(2)
        .with_duplicate_policy(DuplicateKeyPolicy::AllowListedOnly)
        .with_duplicate_allowlist(dup_allow)
        .with_forbidden_keys(forbidden)
        .with_required_keys(req_keys.clone())
        .with_excluded_paths(excl_paths)
        .with_excluded_prefix("/exempt");
    let engine: QueryLimitGuardEngine = QueryLimitGuardEngine::compile(cfg).unwrap();

    let ctx_excl: Context = make_ctx(Method::Get, "/skip-5", HttpVersion::Http1_1, &[]);
    assert_eq!(
        engine
            .evaluate_parsed_request(ctx_excl.get_request())
            .get_action(),
        QueryLimitGuardAction::Bypassed
    );
    let ctx_pref: Context = make_ctx(Method::Get, "/exempt/sub", HttpVersion::Http1_1, &[]);
    assert_eq!(
        engine
            .evaluate_parsed_request(ctx_pref.get_request())
            .get_action(),
        QueryLimitGuardAction::Bypassed
    );
    let ctx_miss_excl: Context = make_ctx(Method::Get, "/not-skip", HttpVersion::Http1_1, &[]);
    assert_eq!(
        engine
            .evaluate_parsed_request(ctx_miss_excl.get_request())
            .get_violation(),
        Some(QueryLimitGuardViolation::MissingRequiredKey)
    );
    let ctx_short_path: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1, &[]);
    assert_eq!(
        engine
            .evaluate_parsed_request(ctx_short_path.get_request())
            .get_violation(),
        Some(QueryLimitGuardViolation::MissingRequiredKey)
    );

    let mut ctx_all: Context = make_ctx(Method::Get, "/api/run", HttpVersion::Http1_1, &[]);
    for k in &req_keys {
        ctx_all
            .get_mut_request()
            .get_mut_querys()
            .entry(k.clone())
            .or_default()
            .push_back("1".to_owned());
    }
    ctx_all
        .get_mut_request()
        .get_mut_querys()
        .entry("allow_3".to_owned())
        .or_default()
        .extend(["a".to_owned(), "b".to_owned()]);
    assert_eq!(
        engine
            .evaluate_parsed_request(ctx_all.get_request())
            .get_action(),
        QueryLimitGuardAction::Allowed
    );

    let mut ctx_miss_overflow: Context = ctx_all.clone();
    ctx_miss_overflow
        .get_mut_request()
        .get_mut_querys()
        .remove("r65");
    assert_eq!(
        engine
            .evaluate_parsed_request(ctx_miss_overflow.get_request())
            .get_violation(),
        Some(QueryLimitGuardViolation::MissingRequiredKey)
    );

    let mut ctx_forb: Context = ctx_all.clone();
    ctx_forb
        .get_mut_request()
        .get_mut_querys()
        .entry("forbid_14".to_owned())
        .or_default()
        .push_back("x".to_owned());
    assert_eq!(
        engine
            .evaluate_parsed_request(ctx_forb.get_request())
            .get_violation(),
        Some(QueryLimitGuardViolation::ForbiddenKeyDetected)
    );

    let raw_all: String = req_keys
        .iter()
        .map(|k: &String| format!("{k}=1"))
        .collect::<Vec<String>>()
        .join("&");
    assert_eq!(
        engine.validate_raw_query("/api/run", &raw_all).get_action(),
        QueryLimitGuardAction::Allowed
    );

    let cfg_64_req: QueryLimitGuardConfig = QueryLimitGuardConfig::default()
        .with_max_param_count(100)
        .with_required_keys((0..64).map(|i: usize| format!("k{i}")));
    let eng_64: QueryLimitGuardEngine = QueryLimitGuardEngine::compile(cfg_64_req).unwrap();
    let raw_64: String = (0..64)
        .map(|i: usize| format!("k{i}=1"))
        .collect::<Vec<String>>()
        .join("&");
    assert_eq!(
        eng_64.validate_raw_query("/api", &raw_64).get_action(),
        QueryLimitGuardAction::Allowed
    );

    let cfg_empty_val: QueryLimitGuardConfig = QueryLimitGuardConfig::default()
        .with_max_query_bytes(10)
        .with_max_param_count(2)
        .with_max_key_bytes(8)
        .with_max_value_bytes(8)
        .with_max_nesting_depth(1)
        .with_duplicate_policy(DuplicateKeyPolicy::AllowListedOnly)
        .with_path_rule(QueryLimitPathRule::new("/exact"));
    let eng_ev: QueryLimitGuardEngine = QueryLimitGuardEngine::compile(cfg_empty_val).unwrap();
    assert_eq!(
        eng_ev
            .evaluate_parsed_request(
                make_ctx(Method::Get, "/exact", HttpVersion::Http1_1, &[]).get_request()
            )
            .get_action(),
        QueryLimitGuardAction::Allowed
    );
    assert_eq!(
        eng_ev
            .evaluate_parsed_request(
                make_ctx(Method::Get, "/exactx", HttpVersion::Http1_1, &[]).get_request()
            )
            .get_action(),
        QueryLimitGuardAction::Allowed
    );

    let mut ctx_noval: Context = make_ctx(Method::Get, "/api", HttpVersion::Http1_1, &[]);
    ctx_noval
        .get_mut_request()
        .get_mut_querys()
        .insert("a".to_owned(), VecDeque::new());
    ctx_noval
        .get_mut_request()
        .get_mut_querys()
        .insert("b".to_owned(), VecDeque::new());
    assert_eq!(
        eng_ev
            .evaluate_parsed_request(ctx_noval.get_request())
            .get_action(),
        QueryLimitGuardAction::Allowed
    );

    ctx_noval
        .get_mut_request()
        .get_mut_querys()
        .insert("c".to_owned(), VecDeque::new());
    assert_eq!(
        eng_ev
            .evaluate_parsed_request(ctx_noval.get_request())
            .get_violation(),
        Some(QueryLimitGuardViolation::TooManyParams)
    );

    let mut ctx_long_empty: Context = make_ctx(Method::Get, "/api", HttpVersion::Http1_1, &[]);
    ctx_long_empty
        .get_mut_request()
        .get_mut_querys()
        .insert("abcdef".to_owned(), VecDeque::new());
    ctx_long_empty
        .get_mut_request()
        .get_mut_querys()
        .insert("ghijkl".to_owned(), VecDeque::new());
    assert_eq!(
        eng_ev
            .evaluate_parsed_request(ctx_long_empty.get_request())
            .get_violation(),
        Some(QueryLimitGuardViolation::QueryTooLong)
    );

    assert_eq!(
        eng_ev
            .evaluate_parsed_request(
                make_ctx(
                    Method::Get,
                    "/api",
                    HttpVersion::Http1_1,
                    &[("123456789", "v")]
                )
                .get_request()
            )
            .get_violation(),
        Some(QueryLimitGuardViolation::KeyTooLong)
    );
    assert_eq!(
        eng_ev
            .evaluate_parsed_request(
                make_ctx(
                    Method::Get,
                    "/api",
                    HttpVersion::Http1_1,
                    &[("k", "123456789")]
                )
                .get_request()
            )
            .get_violation(),
        Some(QueryLimitGuardViolation::ValueTooLong)
    );
    assert_eq!(
        eng_ev
            .evaluate_parsed_request(
                make_ctx(
                    Method::Get,
                    "/api",
                    HttpVersion::Http1_1,
                    &[("a[b][c]", "1")]
                )
                .get_request()
            )
            .get_violation(),
        Some(QueryLimitGuardViolation::NestingDepthExceeded)
    );
    assert_eq!(
        eng_ev
            .evaluate_parsed_request(
                make_ctx(Method::Get, "/api", HttpVersion::Http1_1, &[("a", "%ZZ")]).get_request()
            )
            .get_violation(),
        Some(QueryLimitGuardViolation::MalformedPercentEncoding)
    );
    assert_eq!(
        eng_ev
            .evaluate_parsed_request(
                make_ctx(
                    Method::Get,
                    "/api",
                    HttpVersion::Http1_1,
                    &[("a", "1"), ("a", "2")]
                )
                .get_request()
            )
            .get_violation(),
        Some(QueryLimitGuardViolation::DuplicateKeyRejected)
    );
    assert_eq!(
        eng_ev
            .evaluate_parsed_request(
                make_ctx(
                    Method::Get,
                    "/api",
                    HttpVersion::Http1_1,
                    &[("a", "1"), ("b", "2"), ("c", "3")]
                )
                .get_request()
            )
            .get_violation(),
        Some(QueryLimitGuardViolation::TooManyParams)
    );
    assert_eq!(
        eng_ev
            .evaluate_parsed_request(
                make_ctx(
                    Method::Get,
                    "/api",
                    HttpVersion::Http1_1,
                    &[("abcd", "1234"), ("efgh", "5678")]
                )
                .get_request()
            )
            .get_violation(),
        Some(QueryLimitGuardViolation::QueryTooLong)
    );
}

#[tokio::test]
async fn test_hooks_frozen_h1_wire_h2_fallback_slot_reuse_and_telemetry() {
    assert!(!QueryLimitGuardPlugin::is_initialized());
    assert_eq!(QueryLimitGuardPlugin::metrics().get_total_requests(), 0);
    QueryLimitGuardPlugin::reset_metrics();

    let (mut stream, _client): (Stream, TcpStream) = make_stream_pair().await;
    let mut uninit_ctx: Context = make_ctx(Method::Get, "/api", HttpVersion::Http1_1, &[]);
    assert_eq!(
        QueryLimitGuardRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let hook_req: QueryLimitGuardRequestHook =
        QueryLimitGuardRequestHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        hook_req.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        QueryLimitGuardResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let hook_resp: QueryLimitGuardResponseHook =
        QueryLimitGuardResponseHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        hook_resp.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );

    let cfg: QueryLimitGuardConfig = QueryLimitGuardConfig::strict_api()
        .with_max_query_bytes(40)
        .with_max_param_count(3)
        .with_excluded_path("/healthz")
        .with_path_rule(QueryLimitPathRule::new("/audit").with_monitor_only(true))
        .with_path_rule(QueryLimitPathRule::disabled("/off"));
    let engine: QueryLimitGuardEngine = QueryLimitGuardPlugin::init(cfg.clone()).unwrap();
    assert!(QueryLimitGuardPlugin::is_initialized());
    assert_eq!(
        QueryLimitGuardPlugin::init(cfg).unwrap_err(),
        QueryLimitGuardError::AlreadyInitialized
    );

    let mut no_summary_ctx: Context = Context::default();
    engine.process_response_sync(&mut no_summary_ctx);
    assert!(QueryLimitGuardPlugin::summary(&no_summary_ctx).is_none());

    let mut ok_ctx: Context = make_ctx(
        Method::Get,
        "/api/items",
        HttpVersion::Http1_1,
        &[("a", "1")],
    );
    assert_eq!(
        QueryLimitGuardRequestHook::try_handle_sync(&mut stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    let s1: QueryLimitSummary = QueryLimitGuardPlugin::summary(&ok_ctx).unwrap();
    assert_eq!(s1.get_action(), QueryLimitGuardAction::Allowed);
    assert_eq!(
        QueryLimitGuardResponseHook::try_handle_sync(&mut stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ok_ctx
            .get_response()
            .get_headers()
            .get(HEADER_X_QUERY_GUARD_STATUS)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("allowed")
    );

    ok_ctx.get_mut_request().set_path("/healthz".to_owned());
    assert_eq!(
        QueryLimitGuardRequestHook::try_handle_sync(&mut stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        QueryLimitGuardResponseHook::try_handle_sync(&mut stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ok_ctx
            .get_response()
            .get_headers()
            .get(HEADER_X_QUERY_GUARD_STATUS)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("bypassed")
    );
    assert_eq!(
        QueryLimitGuardResponseHook::try_handle_sync(&mut stream, &mut ok_ctx),
        Some(Status::Continue)
    );

    ok_ctx.get_mut_request().set_path("/audit/test".to_owned());
    ok_ctx
        .get_mut_request()
        .get_mut_querys()
        .entry("a".to_owned())
        .or_default()
        .push_back("2".to_owned());
    assert_eq!(
        QueryLimitGuardRequestHook::try_handle_sync(&mut stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        QueryLimitGuardPlugin::summary(&ok_ctx)
            .unwrap()
            .get_action(),
        QueryLimitGuardAction::Monitored
    );

    let mut empty_dq_ctx: Context = make_ctx(Method::Get, "/off/x", HttpVersion::Http1_1, &[]);
    empty_dq_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_X_QUERY_GUARD_STATUS.to_owned(), VecDeque::new());
    let _: Option<Status> = engine.process_request_sync(&mut empty_dq_ctx);
    engine.process_response_sync(&mut empty_dq_ctx);
    assert_eq!(
        empty_dq_ctx
            .get_response()
            .get_headers()
            .get(HEADER_X_QUERY_GUARD_STATUS)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("bypassed")
    );

    let mut large_ctx: Context = make_ctx(
        Method::Get,
        "/api/items",
        HttpVersion::Http1_1,
        &[("x", "1")],
    );
    for i in 0..20 {
        large_ctx.set_attribute(format!("extra_{i}"), i);
        large_ctx
            .get_mut_response()
            .set_header(format!("x-extra-{i}"), "v");
    }
    let _: Option<Status> = engine.process_request_sync(&mut large_ctx);
    let held_summary: ArcAnySendSync = large_ctx
        .get_attributes()
        .get(ATTR_MAP_KEY_SUMMARY)
        .cloned()
        .unwrap();
    let _: Option<Status> = engine.process_request_sync(&mut large_ctx);
    drop(held_summary);
    assert!(QueryLimitGuardPlugin::summary(&large_ctx).is_some());
    engine.process_response_sync(&mut large_ctx);
    engine.process_response_sync(&mut large_ctx);

    let mut small_shared: Context = make_ctx(
        Method::Get,
        "/api/items",
        HttpVersion::Http1_1,
        &[("x", "1")],
    );
    let _: Option<Status> = engine.process_request_sync(&mut small_shared);
    let held_small: ArcAnySendSync = small_shared
        .get_attributes()
        .get(ATTR_MAP_KEY_SUMMARY)
        .cloned()
        .unwrap();
    let _: Option<Status> = engine.process_request_sync(&mut small_shared);
    drop(held_small);

    let cases_methods: [Method; 6] = [
        Method::Get,
        Method::Head,
        Method::Get,
        Method::Head,
        Method::Get,
        Method::Head,
    ];
    let cases_pairs: [&[(&str, &str)]; 6] = [
        &[("k", "01234567890123456789012345678901234567890")],
        &[("k", "01234567890123456789012345678901234567890")],
        &[("k", "\x01bad")],
        &[("k", "\x01bad")],
        &[("d", "1"), ("d", "2")],
        &[("d", "1"), ("d", "2")],
    ];
    let cases_expected: [&str; 6] = [
        "HTTP/1.1 414 URI Too Long",
        "HTTP/1.1 414 URI Too Long",
        "HTTP/1.1 400 Bad Request",
        "HTTP/1.1 400 Bad Request",
        "HTTP/1.1 422 Unprocessable Entity",
        "HTTP/1.1 422 Unprocessable Entity",
    ];
    let cases_head: [bool; 6] = [false, true, false, true, false, true];

    for idx in 0..6usize {
        let (mut srv, mut cli): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx: Context = make_ctx(
            cases_methods[idx].clone(),
            "/api",
            HttpVersion::Http1_1,
            cases_pairs[idx],
        );
        assert_eq!(
            QueryLimitGuardRequestHook::try_handle_sync(&mut srv, &mut ctx),
            None
        );
        let h: QueryLimitGuardRequestHook =
            QueryLimitGuardRequestHook::new(&mut srv, &mut ctx).await;
        assert_eq!(h.handle(&mut srv, &mut ctx).await, Status::Reject);
        drop(srv);
        let mut buf: Vec<u8> = Vec::new();
        let _: usize = cli.read_to_end(&mut buf).await.unwrap();
        let wire: &str = from_utf8(&buf).unwrap();
        assert!(wire.starts_with(cases_expected[idx]));
        assert!(wire.contains("x-query-guard-status: rejected"));
        if cases_head[idx] {
            assert!(wire.ends_with("\r\n\r\n"));
        } else {
            assert!(wire.contains("\"error\":"));
        }
    }

    let (mut srv_dir, mut cli_dir): (Stream, TcpStream) = make_stream_pair().await;
    let mut direct_rej: Context = make_ctx(
        Method::Get,
        "/api",
        HttpVersion::Http1_1,
        &[("d", "1"), ("d", "2")],
    );
    let h_dir: QueryLimitGuardRequestHook =
        QueryLimitGuardRequestHook::new(&mut srv_dir, &mut direct_rej).await;
    assert_eq!(
        h_dir.handle(&mut srv_dir, &mut direct_rej).await,
        Status::Reject
    );
    drop(srv_dir);
    let mut dir_buf: Vec<u8> = Vec::new();
    let _: usize = cli_dir.read_to_end(&mut dir_buf).await.unwrap();
    assert!(from_utf8(&dir_buf).unwrap().starts_with("HTTP/1.1 422"));

    let mut direct_ok: Context =
        make_ctx(Method::Get, "/api", HttpVersion::Http1_1, &[("ok", "1")]);
    let h_ok: QueryLimitGuardRequestHook =
        QueryLimitGuardRequestHook::new(&mut stream, &mut direct_ok).await;
    assert_eq!(
        h_ok.handle(&mut stream, &mut direct_ok).await,
        Status::Continue
    );

    let mut h2_get: Context = make_ctx(
        Method::Get,
        "/api",
        HttpVersion::Http2,
        &[("d", "1"), ("d", "2")],
    );
    assert_eq!(
        QueryLimitGuardRequestHook::try_handle_sync(&mut stream, &mut h2_get),
        Some(Status::Reject)
    );
    assert_eq!(h2_get.get_response().get_status_code(), 422);
    assert!(!h2_get.get_response().get_body().is_empty());

    let mut h2_head: Context = make_ctx(
        Method::Head,
        "/api",
        HttpVersion::Http2,
        &[("d", "1"), ("d", "2")],
    );
    assert_eq!(
        QueryLimitGuardRequestHook::try_handle_sync(&mut stream, &mut h2_head),
        Some(Status::Reject)
    );
    assert_eq!(h2_head.get_response().get_status_code(), 422);
    assert!(h2_head.get_response().get_body().is_empty());

    let mut pend_ctx: Context = Context::default();
    assert_eq!(take_reject_pending(&mut pend_ctx), None);
    stash_reject_pending(&mut pend_ctx, QueryLimitGuardViolation::KeyTooLong);
    stash_reject_pending(&mut pend_ctx, QueryLimitGuardViolation::QueryTooLong);
    assert_eq!(
        take_reject_pending(&mut pend_ctx),
        Some(QueryLimitGuardViolation::QueryTooLong)
    );
    assert_eq!(take_reject_pending(&mut pend_ctx), None);

    let mut pend_shared: Context = Context::default();
    stash_reject_pending(&mut pend_shared, QueryLimitGuardViolation::KeyTooLong);
    let held_pend: ArcAnySendSync = pend_shared
        .get_attributes()
        .get(ATTR_MAP_KEY_REJECT_PENDING)
        .cloned()
        .unwrap();
    stash_reject_pending(&mut pend_shared, QueryLimitGuardViolation::ValueTooLong);
    drop(held_pend);
    assert_eq!(
        take_reject_pending(&mut pend_shared),
        Some(QueryLimitGuardViolation::ValueTooLong)
    );

    let mut large_pend: Context = Context::default();
    for i in 0..20 {
        large_pend.set_attribute(format!("p_{i}"), i);
    }
    stash_reject_pending(&mut large_pend, QueryLimitGuardViolation::TooManyParams);
    assert_eq!(
        take_reject_pending(&mut large_pend),
        Some(QueryLimitGuardViolation::TooManyParams)
    );

    let no_hdr_engine: QueryLimitGuardEngine =
        QueryLimitGuardEngine::compile(QueryLimitGuardConfig::default()).unwrap();
    let mut nh_ctx: Context = make_ctx(Method::Get, "/api", HttpVersion::Http2, &[("k", "\x00")]);
    assert_eq!(
        no_hdr_engine.process_request_sync(&mut nh_ctx),
        Some(Status::Reject)
    );
    no_hdr_engine.process_response_sync(&mut nh_ctx);
    assert!(
        !nh_ctx
            .get_response()
            .get_headers()
            .contains_key(HEADER_X_QUERY_GUARD_STATUS)
    );

    let snap: QueryLimitGuardMetricsSnapshot = QueryLimitGuardPlugin::metrics();
    assert!(snap.get_total_requests() > 0);
    assert!(snap.get_allowed_total() > 0);
    assert!(snap.get_monitored_total() > 0);
    assert!(snap.get_rejected_400_total() > 0);
    assert!(snap.get_rejected_414_total() > 0);
    assert!(snap.get_rejected_422_total() > 0);
    assert!(snap.get_bypassed_total() > 0);
    assert!(snap.get_status_headers_emitted() > 0);

    QueryLimitGuardPlugin::reset_metrics();
    assert_eq!(QueryLimitGuardPlugin::metrics().get_total_requests(), 0);
}

#[test]
fn test_query_limit_guard_r99_branch_edges() {
    assert!(has_ctl_simd(b"01234\x016789abcdef012345"));
    assert!(has_ctl_simd(b"0123456789abcdef\x7f"));

    assert_eq!(
        inspect_key_hazards(b"a\x7fb", true, true, 4),
        Err(QueryLimitGuardViolation::ControlCharDetected)
    );
    assert_eq!(inspect_key_hazards(b"a\x7fb", false, false, 4), Ok(0));
    assert_eq!(
        inspect_key_hazards(b"a%", true, true, 4),
        Err(QueryLimitGuardViolation::MalformedPercentEncoding)
    );
    assert_eq!(
        inspect_key_hazards(b"a%Z0", true, true, 4),
        Err(QueryLimitGuardViolation::MalformedPercentEncoding)
    );
    assert_eq!(
        inspect_key_hazards(b"a%0Z", true, true, 4),
        Err(QueryLimitGuardViolation::MalformedPercentEncoding)
    );
    assert_eq!(inspect_key_hazards(b"a%20b", true, true, 0), Ok(0));
    assert_eq!(inspect_key_hazards(b"a[b]", true, true, 0), Ok(1));

    assert_eq!(
        inspect_value_hazards(b"v\x7fw", true, true),
        Err(QueryLimitGuardViolation::ControlCharDetected)
    );
    assert_eq!(
        inspect_value_hazards(b"v%", true, true),
        Err(QueryLimitGuardViolation::MalformedPercentEncoding)
    );
    assert_eq!(
        inspect_value_hazards(b"v%Z0", true, true),
        Err(QueryLimitGuardViolation::MalformedPercentEncoding)
    );
    assert_eq!(
        inspect_value_hazards(b"v%0Z", true, true),
        Err(QueryLimitGuardViolation::MalformedPercentEncoding)
    );
    assert_eq!(inspect_value_hazards(b"v%20w", true, true), Ok(()));

    assert!(path_matches_prefix("/x", "/"));

    let mut sl_ctx: Context = Context::default();
    let sl_sum: String = "z".repeat(ATTR_MAP_KEY_SUMMARY.len());
    let sl_rej: String = "z".repeat(ATTR_MAP_KEY_REJECT_PENDING.len());
    let sl_hdr: String = "z".repeat(HEADER_X_QUERY_GUARD_STATUS.len());
    sl_ctx.get_mut_attributes().insert(sl_sum, Arc::new(1u8));
    sl_ctx.get_mut_attributes().insert(sl_rej, Arc::new(1u8));
    assert!(read_summary(&sl_ctx).is_none());
    assert!(take_reject_pending(&mut sl_ctx).is_none());
    store_summary_reuse(&mut sl_ctx, QueryLimitSummary::default());
    sl_ctx
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(1u8));
    store_summary_reuse(&mut sl_ctx, QueryLimitSummary::default());
    stash_reject_pending(&mut sl_ctx, QueryLimitGuardViolation::KeyTooLong);
    sl_ctx
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_REJECT_PENDING.to_owned(), Arc::new(1u8));
    assert!(take_reject_pending(&mut sl_ctx).is_none());
    stash_reject_pending(&mut sl_ctx, QueryLimitGuardViolation::KeyTooLong);
    let held_rej: ArcAnySendSync = Arc::clone(
        sl_ctx
            .get_attributes()
            .get(ATTR_MAP_KEY_REJECT_PENDING)
            .unwrap(),
    );
    assert!(take_reject_pending(&mut sl_ctx).is_none());
    drop(held_rej);
    sl_ctx.get_mut_response().set_header(sl_hdr, "v");
    set_status_header_reused(sl_ctx.get_mut_response(), "allowed");

    let eng_root: QueryLimitGuardEngine = QueryLimitGuardEngine::compile(
        QueryLimitGuardConfig::default()
            .with_excluded_path("/")
            .with_excluded_prefix("/ex")
            .with_path_rule(QueryLimitPathRule::new("/")),
    )
    .unwrap();
    assert!(eng_root.is_path_excluded("/"));
    assert!(eng_root.is_path_excluded("/ex/sub"));
    assert!(!eng_root.is_path_excluded("/other"));
    assert_eq!(eng_root.resolve_rule("/any").prefix.as_ref(), "/");

    let eng_non_root: QueryLimitGuardEngine = QueryLimitGuardEngine::compile(
        QueryLimitGuardConfig::default()
            .with_excluded_path("/health")
            .with_excluded_prefix("/hpref")
            .with_path_rule(QueryLimitPathRule::new("/api"))
            .with_forbidden_key("admin"),
    )
    .unwrap();
    assert!(!eng_non_root.is_path_excluded("/"));
    assert!(!eng_non_root.is_path_excluded("/hmiss"));
    assert!(!eng_non_root.is_path_excluded("/hother"));
    assert!(!eng_non_root.is_path_excluded("/hother1"));
    assert_eq!(eng_non_root.resolve_rule("/").prefix.as_ref(), "");
    assert!(!eng_non_root.is_forbidden_key("admix"));

    let eng_unlim: QueryLimitGuardEngine = QueryLimitGuardEngine::compile(
        QueryLimitGuardConfig::default()
            .with_max_query_bytes(0)
            .with_max_param_count(0)
            .with_max_key_bytes(0)
            .with_max_value_bytes(0)
            .with_max_nesting_depth(0)
            .with_duplicate_policy(DuplicateKeyPolicy::Allow)
            .with_reject_control_chars(false)
            .with_reject_malformed_percent(false),
    )
    .unwrap();
    assert_eq!(
        eng_unlim
            .validate_raw_query("/u", "a[b][c]=1\x01%ZZ&a[b][c]=2")
            .get_action(),
        QueryLimitGuardAction::Allowed
    );
    let mut ctx_unlim: Context = make_ctx(
        Method::Get,
        "/u",
        HttpVersion::Http1_1,
        &[("a[b]", "1"), ("a[b]", "2")],
    );
    ctx_unlim
        .get_mut_request()
        .get_mut_querys()
        .insert("flag".to_owned(), VecDeque::new());
    let sum_unlim: QueryLimitSummary = eng_unlim.evaluate_parsed_request(ctx_unlim.get_request());
    assert_eq!(sum_unlim.get_action(), QueryLimitGuardAction::Allowed);
    assert_eq!(sum_unlim.get_max_observed_depth(), 1);
    assert_eq!(sum_unlim.get_duplicate_count(), 1);

    let eng_strict: QueryLimitGuardEngine =
        QueryLimitGuardEngine::compile(QueryLimitGuardConfig::strict_api()).unwrap();
    assert_eq!(
        eng_strict
            .validate_raw_query("/s", "a=1\x7f2")
            .get_violation(),
        Some(QueryLimitGuardViolation::ControlCharDetected)
    );
    assert_eq!(
        eng_strict.validate_raw_query("/s", "a=%").get_violation(),
        Some(QueryLimitGuardViolation::MalformedPercentEncoding)
    );
    assert_eq!(
        eng_strict.validate_raw_query("/s", "a=%Z0").get_violation(),
        Some(QueryLimitGuardViolation::MalformedPercentEncoding)
    );
    assert_eq!(
        eng_strict.validate_raw_query("/s", "a=%0Z").get_violation(),
        Some(QueryLimitGuardViolation::MalformedPercentEncoding)
    );
}
