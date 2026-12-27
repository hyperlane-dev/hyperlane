use super::*;

fn make_stream() -> Stream {
    Stream::from_transport(NullTransport, RequestConfig::default(), false)
}

fn make_context(path: &str, status: usize, body: &[u8]) -> Context {
    let mut ctx: Context = Context::default();
    let _: &mut _ = ctx.get_mut_request().set_path(path.to_owned());
    let _: &mut _ = ctx
        .get_mut_response()
        .set_status_code(status)
        .set_body(body);
    ctx
}

fn set_req_header(ctx: &mut Context, name: &str, val: &str) {
    let headers: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
    let entry: &mut VecDeque<String> = headers.entry(name.to_owned()).or_default();
    entry.push_back(val.to_owned());
}

fn set_resp_header(ctx: &mut Context, name: &str, val: &str) {
    let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
    let entry: &mut VecDeque<String> = headers.entry(name.to_owned()).or_default();
    entry.push_back(val.to_owned());
}

fn get_resp_header(ctx: &Context, name: &str) -> Option<String> {
    ctx.get_response()
        .get_headers()
        .get(name)
        .and_then(|vals: &VecDeque<String>| vals.back().cloned())
}

#[test]
fn fips_sha256_and_sha512_standard_vectors() {
    let cases: [(&[u8], &str, &str); 7] = [
        (
            b"",
            "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
            "sha-512=:z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==:",
        ),
        (
            b"abc",
            "sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:",
            "sha-512=:3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==:",
        ),
        (
            b"hello hyperlane",
            "sha-256=:dsijwB+iE6gT3W8ILXZx3gsdGIY9bN1JbRDSOBShHgU=:",
            "sha-512=:ZxjqI7ickFcDok6dnO/EGE0aUqqcR1hEwVPqq1IjSaaPQMyuSNREH7uoXWwF5AtfaL8pHrNeuQk6bP9XIwk/BA==:",
        ),
        (
            &[b'a'; 55],
            "sha-256=:n0OQ+NMMLdkuyfCVtl4rmumwqSWlJY4kHJ8ekQ9zQxg=:",
            "sha-512=:sCIMdyy/bBgi4ss4pDfQ4dWHckF6S7shyWE2T4thQ+BapjFtyo0dexnhZEhBkHY5X2CGy1UQH71tVJexSOF0Xw==:",
        ),
        (
            &[b'a'; 56],
            "sha-256=:s1Q5pKxvCUi21vnjxq8PX1kM4g8b3nCQ73lwaG7Gc4o=:",
            "sha-512=:litkquNX0qT+497YtTm9ydMlCBgisL/FVYMTOqtE8Yuv4R1yp64Wx5ziumIK4iQtUUSAkWGUXxNn9Bs5cuJuBA==:",
        ),
        (
            &[b'a'; 64],
            "sha-256=:/+BU/nrgy23GXDr5th1SCfQ5hR20PQulmXM33xVGaOs=:",
            "sha-512=:AdNcEMbDjC3PSPfuuzI1+1rXSmXsTNAW4jVMY3qPtJtpXvPB1veuTNdNeMycm8rJ1PI6cwGZmKf3MDilybLb3g==:",
        ),
        (
            b"0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789",
            "sha-256=:Qm8m2pKJJ6NSC2Gt5iDcfGntTTFUJZKfoE2amToioPM=:",
            "sha-512=:4RIXSj11eszngOTqNAG6gFmTmIuekIBN3i8DlM3ankJKX8EQifm7n3MVrAuzQfswI8W+q2GTEnRsPhk4ZtndvA==:",
        ),
    ];
    for (payload, expected_256, expected_512) in cases {
        let got_256: String = ResponseDigestPlugin::compute_sha256_field(payload);
        let got_512: String = ResponseDigestPlugin::compute_sha512_field(payload);
        assert_eq!(got_256, expected_256);
        assert_eq!(got_512, expected_512);
    }
}

#[test]
fn simd_find_byte_and_trim_ows_cover_all_lengths() {
    assert_eq!(find_byte_simd(b"", b','), None);
    assert_eq!(find_byte_simd(b"abc,def", b','), Some(3));
    assert_eq!(find_byte_simd(b"abcdef", b','), None);
    let exact16: &[u8] = b"0123456789abcde,";
    assert_eq!(find_byte_simd(exact16, b','), Some(15));
    assert_eq!(find_byte_simd(b"0123456789abcdef", b','), None);
    let long_first: &[u8] = b"01234,6789abcdef0123456789abcdef";
    assert_eq!(find_byte_simd(long_first, b','), Some(5));
    let long_second: &[u8] = b"0123456789abcdef012,456789abcdef";
    assert_eq!(find_byte_simd(long_second, b','), Some(19));
    let long_tail: &[u8] = b"0123456789abcdef0123456789abcde,";
    assert_eq!(find_byte_simd(long_tail, b','), Some(31));
    let long_none: &[u8] = b"0123456789abcdef0123456789abcdef0123";
    assert_eq!(find_byte_simd(long_none, b','), None);
    assert_eq!(trim_ows(b" \t sha-256 \t "), b"sha-256");
    assert_eq!(trim_ows(b"   \t\t"), b"");
    assert_eq!(trim_ows(b"exact"), b"exact");
}

#[test]
fn want_digest_parser_and_negotiation_matrix() {
    let mut pref: WantDigestPreference = WantDigestPreference::default();
    parse_want_digest_into(
        " , sha-256=10;foo=1, sha-512 = 5, md5=9, badtoken, sha-256=11, sha-256=x, sha-512=00, sha-512=3 ",
        &mut pref,
    );
    assert_eq!(pref.get_sha256_weight(), Some(10));
    assert_eq!(pref.get_sha512_weight(), Some(3));

    let mut zero_pref: WantDigestPreference = WantDigestPreference::default();
    parse_want_digest_into("sha-256=0, sha-512=0", &mut zero_pref);
    assert_eq!(zero_pref.get_sha256_weight(), Some(0));
    assert_eq!(zero_pref.get_sha512_weight(), Some(0));

    let mut cfg: ResponseDigestConfig = ResponseDigestConfig::default();
    let policy_256: CompiledDigestPolicy = compile_policy(cfg.get_default_policy()).unwrap();
    assert_eq!(
        resolve_algorithms(&policy_256, zero_pref, true),
        (false, false)
    );

    let mut both_pref: WantDigestPreference = WantDigestPreference::default();
    both_pref.set_sha256_weight(Some(8));
    both_pref.set_sha512_weight(Some(10));
    assert_eq!(
        resolve_algorithms(&policy_256, both_pref, true),
        (false, true)
    );

    both_pref.set_sha256_weight(Some(9));
    both_pref.set_sha512_weight(Some(4));
    assert_eq!(
        resolve_algorithms(&policy_256, both_pref, true),
        (true, false)
    );

    both_pref.set_sha256_weight(Some(7));
    both_pref.set_sha512_weight(Some(7));
    assert_eq!(
        resolve_algorithms(&policy_256, both_pref, true),
        (true, false)
    );

    cfg.get_mut_default_policy()
        .set_algorithm(ResponseDigestAlgorithm::Sha512);
    let policy_512: CompiledDigestPolicy = compile_policy(cfg.get_default_policy()).unwrap();
    assert_eq!(
        resolve_algorithms(&policy_512, both_pref, true),
        (false, true)
    );
    assert_eq!(
        resolve_algorithms(&policy_512, WantDigestPreference::default(), true),
        (false, true)
    );

    cfg.get_mut_default_policy()
        .set_algorithm(ResponseDigestAlgorithm::Both);
    let policy_both: CompiledDigestPolicy = compile_policy(cfg.get_default_policy()).unwrap();
    assert_eq!(
        resolve_algorithms(&policy_both, both_pref, true),
        (true, true)
    );
    assert_eq!(
        resolve_algorithms(&policy_both, WantDigestPreference::default(), true),
        (true, true)
    );

    let mut only_512: WantDigestPreference = WantDigestPreference::default();
    only_512.set_sha512_weight(Some(6));
    assert_eq!(
        resolve_algorithms(&policy_256, only_512, false),
        (false, true)
    );

    let mut no_want_policy: ResponseDigestPolicy = ResponseDigestPolicy::default();
    no_want_policy.set_honor_want_headers(false);
    let compiled_no_want: CompiledDigestPolicy = compile_policy(&no_want_policy).unwrap();
    assert_eq!(
        resolve_algorithms(&compiled_no_want, only_512, true),
        (true, false)
    );
    assert_eq!(
        resolve_algorithms(&compiled_no_want, only_512, false),
        (false, false)
    );
}

#[test]
fn error_display_and_validation_reject_invalid_configs() {
    let e1: ResponseDigestError = ResponseDigestError::InvalidPathRule("bad".to_owned());
    let e2: ResponseDigestError = ResponseDigestError::InvalidContentType("bad".to_owned());
    let e3: ResponseDigestError = ResponseDigestError::InvalidStatusCode(99);
    let e4: ResponseDigestError = ResponseDigestError::InvalidBodyBounds(100, 10);
    let e5: ResponseDigestError = ResponseDigestError::InvalidRuleName("bad".to_owned());
    let e6: ResponseDigestError = ResponseDigestError::AlreadyInitialized;
    assert!(e1.to_string().contains("invalid path rule"));
    assert!(e2.to_string().contains("invalid content-type"));
    assert!(e3.to_string().contains("99"));
    assert!(e4.to_string().contains("100"));
    assert!(e5.to_string().contains("invalid rule name"));
    assert_eq!(e6.to_string(), ERR_ALREADY_INITIALIZED);
    let err_ref: &dyn Error = &e6;
    assert!(err_ref.source().is_none());

    let mut bad_bounds: ResponseDigestConfig = ResponseDigestConfig::default();
    bad_bounds.get_mut_default_policy().set_min_body_bytes(50);
    bad_bounds.get_mut_default_policy().set_max_body_bytes(10);
    assert_eq!(
        ResponseDigestEngine::compile(&bad_bounds).unwrap_err(),
        ResponseDigestError::InvalidBodyBounds(50, 10)
    );

    let mut bad_status: ResponseDigestConfig = ResponseDigestConfig::default();
    bad_status
        .get_mut_default_policy()
        .set_eligible_status_codes(vec![200, 600]);
    assert_eq!(
        ResponseDigestEngine::compile(&bad_status).unwrap_err(),
        ResponseDigestError::InvalidStatusCode(600)
    );

    let mut bad_allowed_ct: ResponseDigestConfig = ResponseDigestConfig::default();
    bad_allowed_ct
        .get_mut_default_policy()
        .set_allowed_content_types(vec!["noslash".to_owned()]);
    assert!(matches!(
        ResponseDigestEngine::compile(&bad_allowed_ct),
        Err(ResponseDigestError::InvalidContentType(_))
    ));

    let mut bad_excluded_ct: ResponseDigestConfig = ResponseDigestConfig::default();
    bad_excluded_ct
        .get_mut_default_policy()
        .set_excluded_content_types(vec!["text/plain;charset=utf-8".to_owned()]);
    assert!(matches!(
        ResponseDigestEngine::compile(&bad_excluded_ct),
        Err(ResponseDigestError::InvalidContentType(_))
    ));

    let mut bad_excl_path: ResponseDigestConfig = ResponseDigestConfig::default();
    bad_excl_path.set_excluded_paths(vec!["relative".to_owned()]);
    assert!(matches!(
        ResponseDigestEngine::compile(&bad_excl_path),
        Err(ResponseDigestError::InvalidPathRule(_))
    ));

    let mut bad_excl_prefix: ResponseDigestConfig = ResponseDigestConfig::default();
    bad_excl_prefix.set_excluded_prefixes(vec!["/bad?query".to_owned()]);
    assert!(matches!(
        ResponseDigestEngine::compile(&bad_excl_prefix),
        Err(ResponseDigestError::InvalidPathRule(_))
    ));

    let mut bad_rule_name: ResponseDigestConfig = ResponseDigestConfig::default();
    bad_rule_name.set_path_rules(vec![ResponseDigestPathRule::exact(
        "bad name",
        "/api",
        ResponseDigestPolicy::default(),
    )]);
    assert!(matches!(
        ResponseDigestEngine::compile(&bad_rule_name),
        Err(ResponseDigestError::InvalidRuleName(_))
    ));

    let mut bad_rule_pattern: ResponseDigestConfig = ResponseDigestConfig::default();
    bad_rule_pattern.set_path_rules(vec![ResponseDigestPathRule::prefix(
        "valid-name",
        "/bad#frag",
        ResponseDigestPolicy::default(),
    )]);
    assert!(matches!(
        ResponseDigestEngine::compile(&bad_rule_pattern),
        Err(ResponseDigestError::InvalidPathRule(_))
    ));

    let mut bad_rule_policy: ResponseDigestConfig = ResponseDigestConfig::default();
    let mut invalid_inner: ResponseDigestPolicy = ResponseDigestPolicy::default();
    invalid_inner.set_eligible_status_codes(vec![50]);
    bad_rule_policy.set_path_rules(vec![ResponseDigestPathRule::exact(
        "bad-status-rule",
        "/v1",
        invalid_inner,
    )]);
    assert_eq!(
        ResponseDigestEngine::compile(&bad_rule_policy).unwrap_err(),
        ResponseDigestError::InvalidStatusCode(50)
    );
}

#[test]
fn all_five_presets_and_debug_format() {
    let p1: ResponseDigestConfig =
        ResponseDigestConfig::from_preset(ResponseDigestPreset::Sha256ReprDigest);
    let p2: ResponseDigestConfig =
        ResponseDigestConfig::from_preset(ResponseDigestPreset::DualContentAndRepr);
    let p3: ResponseDigestConfig =
        ResponseDigestConfig::from_preset(ResponseDigestPreset::Sha512HighAssurance);
    let p4: ResponseDigestConfig =
        ResponseDigestConfig::from_preset(ResponseDigestPreset::NegotiatedOnly);
    let p5: ResponseDigestConfig =
        ResponseDigestConfig::from_preset(ResponseDigestPreset::Disabled);

    let e1: ResponseDigestEngine = ResponseDigestEngine::compile(&p1).unwrap();
    let e2: ResponseDigestEngine = ResponseDigestEngine::compile(&p2).unwrap();
    let e3: ResponseDigestEngine = ResponseDigestEngine::compile(&p3).unwrap();
    let e4: ResponseDigestEngine = ResponseDigestEngine::compile(&p4).unwrap();
    let e5: ResponseDigestEngine = ResponseDigestEngine::compile(&p5).unwrap();
    let dbg: String = format!("{e1:?}");
    assert!(dbg.contains(DEBUG_ENGINE_NAME));

    let mut ctx1: Context = make_context("/item", 200, b"abc");
    assert_eq!(e1.process_request(&mut ctx1), Status::Continue);
    assert_eq!(e1.process_response(&mut ctx1), Status::Continue);
    assert_eq!(
        get_resp_header(&ctx1, HEADER_REPR_DIGEST).as_deref(),
        Some("sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:")
    );
    assert!(get_resp_header(&ctx1, HEADER_CONTENT_DIGEST).is_none());

    let mut ctx2: Context = make_context("/dual", 201, b"abc");
    assert_eq!(e2.process_request(&mut ctx2), Status::Continue);
    assert_eq!(e2.process_response(&mut ctx2), Status::Continue);
    assert_eq!(
        get_resp_header(&ctx2, HEADER_REPR_DIGEST).as_deref(),
        Some("sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:")
    );
    assert_eq!(
        get_resp_header(&ctx2, HEADER_CONTENT_DIGEST).as_deref(),
        Some("sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:")
    );

    let mut ctx3: Context = make_context("/high", 200, b"abc");
    assert_eq!(e3.process_request(&mut ctx3), Status::Continue);
    assert_eq!(e3.process_response(&mut ctx3), Status::Continue);
    assert_eq!(
        get_resp_header(&ctx3, HEADER_REPR_DIGEST).as_deref(),
        Some(
            "sha-512=:3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==:"
        )
    );
    assert_eq!(
        get_resp_header(&ctx3, HEADER_CONTENT_DIGEST).as_deref(),
        Some(
            "sha-512=:3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==:"
        )
    );

    let mut ctx4_none: Context = make_context("/neg", 200, b"abc");
    assert_eq!(e4.process_request(&mut ctx4_none), Status::Continue);
    assert_eq!(e4.process_response(&mut ctx4_none), Status::Continue);
    assert!(get_resp_header(&ctx4_none, HEADER_REPR_DIGEST).is_none());
    assert!(get_resp_header(&ctx4_none, HEADER_CONTENT_DIGEST).is_none());
    assert_eq!(
        ResponseDigestPlugin::summary(&ctx4_none)
            .unwrap()
            .get_skip_reason(),
        ResponseDigestSkipReason::NoNegotiatedAlgorithm
    );

    let mut ctx4_want: Context = make_context("/neg", 200, b"abc");
    set_req_header(&mut ctx4_want, HEADER_WANT_REPR_DIGEST, "sha-512=8");
    set_req_header(&mut ctx4_want, HEADER_WANT_CONTENT_DIGEST, "sha-256=10");
    assert_eq!(e4.process_request(&mut ctx4_want), Status::Continue);
    assert_eq!(e4.process_response(&mut ctx4_want), Status::Continue);
    assert_eq!(
        get_resp_header(&ctx4_want, HEADER_REPR_DIGEST).as_deref(),
        Some(
            "sha-512=:3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==:"
        )
    );
    assert_eq!(
        get_resp_header(&ctx4_want, HEADER_CONTENT_DIGEST).as_deref(),
        Some("sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:")
    );

    let mut ctx5: Context = make_context("/off", 200, b"abc");
    assert_eq!(e5.process_request(&mut ctx5), Status::Continue);
    assert_eq!(e5.process_response(&mut ctx5), Status::Continue);
    assert!(get_resp_header(&ctx5, HEADER_REPR_DIGEST).is_none());
    assert_eq!(
        ResponseDigestPlugin::summary(&ctx5)
            .unwrap()
            .get_skip_reason(),
        ResponseDigestSkipReason::Disabled
    );
}

#[test]
fn path_rules_exclusions_prefilters_and_rule_header() {
    let mut cfg: ResponseDigestConfig = ResponseDigestConfig::default();
    cfg.set_emit_rule_header(true);
    cfg.set_excluded_paths(vec!["/healthz/".to_owned()]);
    cfg.set_excluded_prefixes(vec!["/metrics".to_owned(), "/internal/admin".to_owned()]);
    let mut exact_pol: ResponseDigestPolicy = ResponseDigestPolicy::default();
    exact_pol.set_algorithm(ResponseDigestAlgorithm::Both);
    exact_pol.set_emit_repr_digest(true);
    exact_pol.set_emit_content_digest(true);
    let mut prefix_pol: ResponseDigestPolicy = ResponseDigestPolicy::default();
    prefix_pol.set_algorithm(ResponseDigestAlgorithm::Sha512);
    let mut bypass_pol: ResponseDigestPolicy = ResponseDigestPolicy::default();
    bypass_pol.set_bypass(true);
    let mut monitor_pol: ResponseDigestPolicy = ResponseDigestPolicy::default();
    monitor_pol.set_monitor_only(true);
    cfg.set_path_rules(vec![
        ResponseDigestPathRule::exact("ledger-exact", "/api/ledger/", exact_pol),
        ResponseDigestPathRule::prefix("api-v1", "/api", prefix_pol),
        ResponseDigestPathRule::prefix("stream-bypass", "/streams", bypass_pol),
        ResponseDigestPathRule::prefix("audit-monitor", "/audit", monitor_pol),
    ]);
    let engine: ResponseDigestEngine = ResponseDigestEngine::compile(&cfg).unwrap();

    let mut ctx_excl_exact: Context = make_context("/healthz", 200, b"ok");
    assert_eq!(
        engine.process_request(&mut ctx_excl_exact),
        Status::Continue
    );
    assert_eq!(
        engine.process_response(&mut ctx_excl_exact),
        Status::Continue
    );
    assert!(get_resp_header(&ctx_excl_exact, HEADER_REPR_DIGEST).is_none());
    assert_eq!(
        get_resp_header(&ctx_excl_exact, HEADER_X_RESPONSE_DIGEST_RULE).as_deref(),
        Some(RULE_LABEL_BYPASSED)
    );

    let mut ctx_excl_prefix: Context = make_context("/metrics/prom", 200, b"ok");
    assert_eq!(
        engine.process_request(&mut ctx_excl_prefix),
        Status::Continue
    );
    assert_eq!(
        engine.process_response(&mut ctx_excl_prefix),
        Status::Continue
    );
    assert!(get_resp_header(&ctx_excl_prefix, HEADER_REPR_DIGEST).is_none());

    let mut ctx_non_boundary: Context = make_context("/metrics2", 200, b"abc");
    assert_eq!(
        engine.process_request(&mut ctx_non_boundary),
        Status::Continue
    );
    assert_eq!(
        engine.process_response(&mut ctx_non_boundary),
        Status::Continue
    );
    assert_eq!(
        get_resp_header(&ctx_non_boundary, HEADER_X_RESPONSE_DIGEST_RULE).as_deref(),
        Some(DEFAULT_RULE_LABEL)
    );

    let mut ctx_root: Context = make_context("", 200, b"abc");
    assert_eq!(engine.process_request(&mut ctx_root), Status::Continue);
    assert_eq!(engine.process_response(&mut ctx_root), Status::Continue);
    assert_eq!(
        get_resp_header(&ctx_root, HEADER_X_RESPONSE_DIGEST_RULE).as_deref(),
        Some(DEFAULT_RULE_LABEL)
    );

    let mut ctx_slashes: Context = make_context("///", 200, b"abc");
    assert_eq!(engine.process_request(&mut ctx_slashes), Status::Continue);
    assert_eq!(engine.process_response(&mut ctx_slashes), Status::Continue);
    assert_eq!(
        get_resp_header(&ctx_slashes, HEADER_X_RESPONSE_DIGEST_RULE).as_deref(),
        Some(DEFAULT_RULE_LABEL)
    );

    let mut ctx_exact: Context = make_context("/api/ledger", 200, b"abc");
    assert_eq!(engine.process_request(&mut ctx_exact), Status::Continue);
    assert_eq!(engine.process_response(&mut ctx_exact), Status::Continue);
    let expected_both: &str = "sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:, sha-512=:3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==:";
    assert_eq!(
        get_resp_header(&ctx_exact, HEADER_REPR_DIGEST).as_deref(),
        Some(expected_both)
    );
    assert_eq!(
        get_resp_header(&ctx_exact, HEADER_CONTENT_DIGEST).as_deref(),
        Some(expected_both)
    );
    assert_eq!(
        get_resp_header(&ctx_exact, HEADER_X_RESPONSE_DIGEST_RULE).as_deref(),
        Some("ledger-exact")
    );

    let mut ctx_prefix: Context = make_context("/api/orders", 200, b"abc");
    assert_eq!(engine.process_request(&mut ctx_prefix), Status::Continue);
    assert_eq!(engine.process_response(&mut ctx_prefix), Status::Continue);
    assert_eq!(
        get_resp_header(&ctx_prefix, HEADER_X_RESPONSE_DIGEST_RULE).as_deref(),
        Some("api-v1")
    );
    assert!(
        get_resp_header(&ctx_prefix, HEADER_REPR_DIGEST)
            .unwrap()
            .starts_with("sha-512=:")
    );

    let mut ctx_rule_bypass: Context = make_context("/streams/live", 200, b"abc");
    assert_eq!(
        engine.process_request(&mut ctx_rule_bypass),
        Status::Continue
    );
    assert_eq!(
        engine.process_response(&mut ctx_rule_bypass),
        Status::Continue
    );
    assert!(get_resp_header(&ctx_rule_bypass, HEADER_REPR_DIGEST).is_none());
    assert_eq!(
        get_resp_header(&ctx_rule_bypass, HEADER_X_RESPONSE_DIGEST_RULE).as_deref(),
        Some(RULE_LABEL_BYPASSED)
    );

    let mut ctx_monitor: Context = make_context("/audit/event", 200, b"abc");
    assert_eq!(engine.process_request(&mut ctx_monitor), Status::Continue);
    assert_eq!(engine.process_response(&mut ctx_monitor), Status::Continue);
    assert!(get_resp_header(&ctx_monitor, HEADER_REPR_DIGEST).is_none());
    assert_eq!(
        get_resp_header(&ctx_monitor, HEADER_X_RESPONSE_DIGEST_RULE).as_deref(),
        Some(RULE_LABEL_MONITOR_ONLY)
    );
    let mon_sum: ResponseDigestSummary = ResponseDigestPlugin::summary(&ctx_monitor).unwrap();
    assert!(mon_sum.get_monitor_only());
    assert!(!mon_sum.get_repr_digest_emitted());
    assert!(mon_sum.try_get_repr_digest_value().is_some());
    assert_eq!(
        mon_sum.get_skip_reason(),
        ResponseDigestSkipReason::MonitorOnly
    );

    let mut ctx_resp_only_excl: Context = make_context("/metrics", 200, b"abc");
    assert_eq!(
        engine.process_response(&mut ctx_resp_only_excl),
        Status::Continue
    );
    assert_eq!(
        get_resp_header(&ctx_resp_only_excl, HEADER_X_RESPONSE_DIGEST_RULE).as_deref(),
        Some(RULE_LABEL_BYPASSED)
    );

    let mut ctx_resp_only_bypass: Context = make_context("/streams/x", 200, b"abc");
    assert_eq!(
        engine.process_response(&mut ctx_resp_only_bypass),
        Status::Continue
    );
    assert_eq!(
        get_resp_header(&ctx_resp_only_bypass, HEADER_X_RESPONSE_DIGEST_RULE).as_deref(),
        Some(RULE_LABEL_BYPASSED)
    );

    let mut ctx_resp_only_want: Context = make_context("/plain", 200, b"abc");
    set_req_header(
        &mut ctx_resp_only_want,
        HEADER_WANT_REPR_DIGEST,
        "sha-512=10",
    );
    assert_eq!(
        engine.process_response(&mut ctx_resp_only_want),
        Status::Continue
    );
    assert!(
        get_resp_header(&ctx_resp_only_want, HEADER_REPR_DIGEST)
            .unwrap()
            .starts_with("sha-512=:")
    );

    let mut ctx_manual_bypass: Context = make_context("/plain", 200, b"abc");
    ResponseDigestPlugin::bypass_request(&mut ctx_manual_bypass);
    assert_eq!(
        engine.process_response(&mut ctx_manual_bypass),
        Status::Continue
    );
    assert!(get_resp_header(&ctx_manual_bypass, HEADER_REPR_DIGEST).is_none());

    let mut root_excl_cfg: ResponseDigestConfig = ResponseDigestConfig::default();
    root_excl_cfg.set_excluded_prefixes(vec!["/".to_owned()]);
    let root_excl_eng: ResponseDigestEngine =
        ResponseDigestEngine::compile(&root_excl_cfg).unwrap();
    let mut ctx_re: Context = make_context("/anything", 200, b"abc");
    assert_eq!(root_excl_eng.process_request(&mut ctx_re), Status::Continue);
    assert_eq!(
        root_excl_eng.process_response(&mut ctx_re),
        Status::Continue
    );
    assert!(get_resp_header(&ctx_re, HEADER_REPR_DIGEST).is_none());

    let mut root_rule_cfg: ResponseDigestConfig = ResponseDigestConfig::default();
    root_rule_cfg.set_emit_rule_header(true);
    let mut catch_all_pol: ResponseDigestPolicy = ResponseDigestPolicy::default();
    catch_all_pol.set_honor_want_headers(false);
    root_rule_cfg.set_path_rules(vec![ResponseDigestPathRule::prefix(
        "catch-all",
        "/",
        catch_all_pol,
    )]);
    let root_rule_eng: ResponseDigestEngine =
        ResponseDigestEngine::compile(&root_rule_cfg).unwrap();
    let mut ctx_ca: Context = make_context("/", 200, b"abc");
    assert_eq!(root_rule_eng.process_request(&mut ctx_ca), Status::Continue);
    assert_eq!(
        root_rule_eng.process_response(&mut ctx_ca),
        Status::Continue
    );
    assert_eq!(
        get_resp_header(&ctx_ca, HEADER_X_RESPONSE_DIGEST_RULE).as_deref(),
        Some("catch-all")
    );
    let mut ctx_ca2: Context = make_context("/resp-only", 200, b"abc");
    assert_eq!(
        root_rule_eng.process_response(&mut ctx_ca2),
        Status::Continue
    );
    assert_eq!(
        get_resp_header(&ctx_ca2, HEADER_X_RESPONSE_DIGEST_RULE).as_deref(),
        Some("catch-all")
    );
}

#[test]
fn status_content_type_body_bounds_existing_and_keep_alive_slot_reuse() {
    let mut cfg: ResponseDigestConfig = ResponseDigestConfig::default();
    cfg.get_mut_default_policy().set_emit_content_digest(true);
    cfg.get_mut_default_policy().set_min_body_bytes(2);
    cfg.get_mut_default_policy().set_max_body_bytes(8);
    cfg.get_mut_default_policy()
        .set_allowed_content_types(vec!["application/json".to_owned(), "text/".to_owned()]);
    cfg.get_mut_default_policy()
        .set_excluded_content_types(vec!["text/event-stream".to_owned()]);
    let engine: ResponseDigestEngine = ResponseDigestEngine::compile(&cfg).unwrap();

    let mut ctx: Context = make_context("/data", 204, b"abc");
    set_resp_header(&mut ctx, CONTENT_TYPE, "application/json; charset=utf-8");
    assert_eq!(engine.process_request(&mut ctx), Status::Continue);
    assert_eq!(engine.process_response(&mut ctx), Status::Continue);
    assert_eq!(
        ResponseDigestPlugin::summary(&ctx)
            .unwrap()
            .get_skip_reason(),
        ResponseDigestSkipReason::StatusNotEligible
    );

    let _: &mut _ = ctx.get_mut_response().set_status_code(99);
    assert_eq!(engine.process_response(&mut ctx), Status::Continue);
    assert_eq!(
        ResponseDigestPlugin::summary(&ctx)
            .unwrap()
            .get_skip_reason(),
        ResponseDigestSkipReason::StatusNotEligible
    );

    let _: &mut _ = ctx.get_mut_response().set_status_code(200);
    ctx.get_mut_response().get_mut_headers().clear();
    set_resp_header(&mut ctx, "Content-Type", "text/event-stream");
    assert_eq!(engine.process_response(&mut ctx), Status::Continue);
    assert_eq!(
        ResponseDigestPlugin::summary(&ctx)
            .unwrap()
            .get_skip_reason(),
        ResponseDigestSkipReason::ContentTypeNotEligible
    );

    ctx.get_mut_response().get_mut_headers().clear();
    set_resp_header(&mut ctx, CONTENT_TYPE, "image/png");
    assert_eq!(engine.process_response(&mut ctx), Status::Continue);
    assert_eq!(
        ResponseDigestPlugin::summary(&ctx)
            .unwrap()
            .get_skip_reason(),
        ResponseDigestSkipReason::ContentTypeNotEligible
    );

    ctx.get_mut_response().get_mut_headers().clear();
    set_resp_header(&mut ctx, CONTENT_TYPE, "text/plain; charset=utf-8");
    let _: &mut _ = ctx.get_mut_response().set_body(b"a");
    assert_eq!(engine.process_response(&mut ctx), Status::Continue);
    assert_eq!(
        ResponseDigestPlugin::summary(&ctx)
            .unwrap()
            .get_skip_reason(),
        ResponseDigestSkipReason::BodyTooSmall
    );

    let _: &mut _ = ctx.get_mut_response().set_body(b"123456789");
    assert_eq!(engine.process_response(&mut ctx), Status::Continue);
    assert_eq!(
        ResponseDigestPlugin::summary(&ctx)
            .unwrap()
            .get_skip_reason(),
        ResponseDigestSkipReason::BodyTooLarge
    );

    let _: &mut _ = ctx.get_mut_response().set_body(b"abc");
    set_resp_header(&mut ctx, HEADER_REPR_DIGEST, "sha-256=:existing1:");
    set_resp_header(&mut ctx, HEADER_CONTENT_DIGEST, "sha-256=:existing2:");
    assert_eq!(engine.process_response(&mut ctx), Status::Continue);
    assert_eq!(
        ResponseDigestPlugin::summary(&ctx)
            .unwrap()
            .get_skip_reason(),
        ResponseDigestSkipReason::ExistingHeaderPreserved
    );
    assert_eq!(
        get_resp_header(&ctx, HEADER_REPR_DIGEST).as_deref(),
        Some("sha-256=:existing1:")
    );

    let mut overwrite_cfg: ResponseDigestConfig = cfg.clone();
    overwrite_cfg
        .get_mut_default_policy()
        .set_overwrite_existing(true);
    let overwrite_eng: ResponseDigestEngine =
        ResponseDigestEngine::compile(&overwrite_cfg).unwrap();
    set_resp_header(&mut ctx, "Repr-Digest", "sha-256=:mixedcase:");
    set_resp_header(&mut ctx, HEADER_CONTENT_DIGEST, "sha-256=:secondval:");
    assert_eq!(overwrite_eng.process_request(&mut ctx), Status::Continue);
    assert_eq!(overwrite_eng.process_response(&mut ctx), Status::Continue);
    assert_eq!(
        get_resp_header(&ctx, HEADER_REPR_DIGEST).as_deref(),
        Some("sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:")
    );
    assert_eq!(
        get_resp_header(&ctx, HEADER_CONTENT_DIGEST).as_deref(),
        Some("sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:")
    );

    let mut excl_only_cfg: ResponseDigestConfig = ResponseDigestConfig::default();
    excl_only_cfg
        .get_mut_default_policy()
        .set_excluded_content_types(vec!["video/".to_owned()]);
    let excl_only_eng: ResponseDigestEngine =
        ResponseDigestEngine::compile(&excl_only_cfg).unwrap();
    let mut ctx_ok_ct: Context = make_context("/ok", 200, b"abc");
    set_resp_header(&mut ctx_ok_ct, CONTENT_TYPE, "application/octet-stream");
    assert_eq!(
        excl_only_eng.process_response(&mut ctx_ok_ct),
        Status::Continue
    );
    assert!(get_resp_header(&ctx_ok_ct, HEADER_REPR_DIGEST).is_some());

    let snap: ResponseDigestMetricsSnapshot = engine.metrics();
    assert!(snap.get_total_requests() >= 1);
    assert!(snap.get_responses_checked() >= 6);
    assert!(snap.get_responses_skipped_status() >= 2);
    assert!(snap.get_responses_skipped_content_type() >= 2);
    assert!(snap.get_responses_skipped_body_bounds() >= 2);
    assert!(snap.get_responses_skipped_existing() >= 1);
    let ow_snap: ResponseDigestMetricsSnapshot = overwrite_eng.metrics();
    assert_eq!(ow_snap.get_repr_digests_emitted(), 1);
    assert_eq!(ow_snap.get_content_digests_emitted(), 1);
    assert_eq!(ow_snap.get_sha256_computed(), 1);
}

#[tokio::test]
async fn plugin_global_lifecycle_and_hooks() {
    let mut stream: Stream = make_stream();
    let mut ctx_pre: Context = make_context("/pre", 200, b"abc");
    assert!(ResponseDigestPlugin::engine().is_none());
    let req_hook_pre: ResponseDigestRequestHook =
        ResponseDigestRequestHook::new(&mut stream, &mut ctx_pre).await;
    assert_eq!(
        req_hook_pre.handle(&mut stream, &mut ctx_pre).await,
        Status::Continue
    );
    let resp_hook_pre: ResponseDigestResponseHook =
        ResponseDigestResponseHook::new(&mut stream, &mut ctx_pre).await;
    assert_eq!(
        resp_hook_pre.handle(&mut stream, &mut ctx_pre).await,
        Status::Continue
    );
    assert!(get_resp_header(&ctx_pre, HEADER_REPR_DIGEST).is_none());

    let mut cfg: ResponseDigestConfig =
        ResponseDigestConfig::from_preset(ResponseDigestPreset::DualContentAndRepr);
    cfg.set_emit_rule_header(true);
    let engine: ResponseDigestEngine = ResponseDigestPlugin::init(cfg.clone()).unwrap();
    assert!(ResponseDigestPlugin::engine().is_some());
    assert_eq!(
        ResponseDigestPlugin::init(cfg).unwrap_err(),
        ResponseDigestError::AlreadyInitialized
    );

    let mut ctx_post: Context = make_context("/post", 200, b"hello hyperlane");
    let req_hook: ResponseDigestRequestHook =
        ResponseDigestRequestHook::new(&mut stream, &mut ctx_post).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut ctx_post).await,
        Status::Continue
    );
    let resp_hook: ResponseDigestResponseHook =
        ResponseDigestResponseHook::new(&mut stream, &mut ctx_post).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx_post).await,
        Status::Continue
    );
    assert_eq!(
        get_resp_header(&ctx_post, HEADER_REPR_DIGEST).as_deref(),
        Some("sha-256=:dsijwB+iE6gT3W8ILXZx3gsdGIY9bN1JbRDSOBShHgU=:")
    );
    assert_eq!(
        get_resp_header(&ctx_post, HEADER_CONTENT_DIGEST).as_deref(),
        Some("sha-256=:dsijwB+iE6gT3W8ILXZx3gsdGIY9bN1JbRDSOBShHgU=:")
    );
    assert_eq!(
        get_resp_header(&ctx_post, HEADER_X_RESPONSE_DIGEST_RULE).as_deref(),
        Some(DEFAULT_RULE_LABEL)
    );
    let snap: ResponseDigestMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_total_requests(), 1);
    assert_eq!(snap.get_repr_digests_emitted(), 1);
    assert_eq!(snap.get_content_digests_emitted(), 1);
    assert_eq!(snap.get_rule_headers_written(), 1);
}

#[test]
fn edge_branches_full_coverage() {
    let mut pref: WantDigestPreference = WantDigestPreference::default();
    parse_want_digest_into("sha-256=12, sha-512=19, sha-256=100, sha-512=", &mut pref);
    assert!(pref.try_get_sha256_weight().is_none());
    assert!(pref.try_get_sha512_weight().is_none());

    assert!(matches!(
        normalize_path_pattern("   "),
        Err(ResponseDigestError::InvalidPathRule(_))
    ));
    assert!(matches!(
        normalize_path_pattern("/bad\x01"),
        Err(ResponseDigestError::InvalidPathRule(_))
    ));
    assert!(matches!(
        normalize_path_pattern("/bad\x7f"),
        Err(ResponseDigestError::InvalidPathRule(_))
    ));
    assert!(matches!(
        normalize_path_pattern("/bad#frag"),
        Err(ResponseDigestError::InvalidPathRule(_))
    ));
    assert_eq!(normalize_path_pattern("///").unwrap(), "/");

    assert!(matches!(
        validate_rule_name("   "),
        Err(ResponseDigestError::InvalidRuleName(_))
    ));
    let long_name: String = "a".repeat(MAX_RULE_NAME_LEN + 1);
    assert!(matches!(
        validate_rule_name(long_name.as_str()),
        Err(ResponseDigestError::InvalidRuleName(_))
    ));

    assert!(matches!(
        normalize_content_type_entry("   "),
        Err(ResponseDigestError::InvalidContentType(_))
    ));
    assert!(matches!(
        normalize_content_type_entry("text/plain bad"),
        Err(ResponseDigestError::InvalidContentType(_))
    ));
    assert!(matches!(
        normalize_content_type_entry("text/plain;charset=utf-8"),
        Err(ResponseDigestError::InvalidContentType(_))
    ));

    let mut allow_only_cfg: ResponseDigestConfig = ResponseDigestConfig::default();
    allow_only_cfg
        .get_mut_default_policy()
        .set_allowed_content_types(vec!["application/".to_owned()]);
    let allow_only_eng: ResponseDigestEngine =
        ResponseDigestEngine::compile(&allow_only_cfg).unwrap();
    let mut ctx_short_ct: Context = make_context("/ct", 200, b"abc");
    set_resp_header(&mut ctx_short_ct, CONTENT_TYPE, "a/b");
    assert_eq!(
        allow_only_eng.process_response(&mut ctx_short_ct),
        Status::Continue
    );
    assert!(get_resp_header(&ctx_short_ct, HEADER_REPR_DIGEST).is_none());

    let mut empty_val_headers: ResponseHeaders = ResponseHeaders::default();
    empty_val_headers.insert(HEADER_REPR_DIGEST.to_owned(), VecDeque::new());
    empty_val_headers.insert("Repr-Digest".to_owned(), VecDeque::new());
    assert!(find_response_header_value(&empty_val_headers, HEADER_REPR_DIGEST).is_none());

    let mut quiet_cfg: ResponseDigestConfig = ResponseDigestConfig::default();
    quiet_cfg.set_emit_rule_header(false);
    quiet_cfg.set_excluded_paths(vec!["/healthz".to_owned()]);
    let mut bypass_pol: ResponseDigestPolicy = ResponseDigestPolicy::default();
    bypass_pol.set_bypass(true);
    quiet_cfg.set_path_rules(vec![ResponseDigestPathRule::prefix(
        "skip-stream",
        "/streams",
        bypass_pol,
    )]);
    let quiet_eng: ResponseDigestEngine = ResponseDigestEngine::compile(&quiet_cfg).unwrap();
    let mut ctx_q_excl: Context = make_context("/healthz", 200, b"abc");
    assert_eq!(
        quiet_eng.process_response(&mut ctx_q_excl),
        Status::Continue
    );
    assert!(get_resp_header(&ctx_q_excl, HEADER_X_RESPONSE_DIGEST_RULE).is_none());
    let mut ctx_q_bypass: Context = make_context("/streams/1", 200, b"abc");
    assert_eq!(
        quiet_eng.process_response(&mut ctx_q_bypass),
        Status::Continue
    );
    assert!(get_resp_header(&ctx_q_bypass, HEADER_X_RESPONSE_DIGEST_RULE).is_none());

    let mut content_256_cfg: ResponseDigestConfig = ResponseDigestConfig::default();
    content_256_cfg
        .get_mut_default_policy()
        .set_emit_repr_digest(false);
    content_256_cfg
        .get_mut_default_policy()
        .set_emit_content_digest(true);
    let content_256_eng: ResponseDigestEngine =
        ResponseDigestEngine::compile(&content_256_cfg).unwrap();
    let mut ctx_c256: Context = make_context("/c256", 200, b"abc");
    assert_eq!(
        content_256_eng.process_response(&mut ctx_c256),
        Status::Continue
    );
    assert!(get_resp_header(&ctx_c256, HEADER_REPR_DIGEST).is_none());
    assert_eq!(
        get_resp_header(&ctx_c256, HEADER_CONTENT_DIGEST).as_deref(),
        Some("sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:")
    );
    let c256_sum: ResponseDigestSummary = ResponseDigestPlugin::summary(&ctx_c256).unwrap();
    assert!(c256_sum.try_get_repr_digest_value().is_none());
    assert!(c256_sum.try_get_content_digest_value().is_some());

    let mut content_512_cfg: ResponseDigestConfig = ResponseDigestConfig::default();
    content_512_cfg
        .get_mut_default_policy()
        .set_emit_repr_digest(false);
    content_512_cfg
        .get_mut_default_policy()
        .set_emit_content_digest(true);
    content_512_cfg
        .get_mut_default_policy()
        .set_algorithm(ResponseDigestAlgorithm::Sha512);
    let content_512_eng: ResponseDigestEngine =
        ResponseDigestEngine::compile(&content_512_cfg).unwrap();
    let mut ctx_c512: Context = make_context("/c512", 200, b"abc");
    assert_eq!(
        content_512_eng.process_response(&mut ctx_c512),
        Status::Continue
    );
    assert!(get_resp_header(&ctx_c512, HEADER_REPR_DIGEST).is_none());
    assert!(
        get_resp_header(&ctx_c512, HEADER_CONTENT_DIGEST)
            .unwrap()
            .starts_with("sha-512=:")
    );

    let mut partial_preserve_cfg: ResponseDigestConfig =
        ResponseDigestConfig::from_preset(ResponseDigestPreset::DualContentAndRepr);
    partial_preserve_cfg
        .get_mut_default_policy()
        .set_overwrite_existing(false);
    let partial_preserve_eng: ResponseDigestEngine =
        ResponseDigestEngine::compile(&partial_preserve_cfg).unwrap();
    let mut ctx_pp: Context = make_context("/pp", 200, b"abc");
    set_resp_header(&mut ctx_pp, HEADER_REPR_DIGEST, "sha-256=:kept:");
    assert_eq!(
        partial_preserve_eng.process_response(&mut ctx_pp),
        Status::Continue
    );
    assert_eq!(
        get_resp_header(&ctx_pp, HEADER_REPR_DIGEST).as_deref(),
        Some("sha-256=:kept:")
    );
    assert_eq!(
        get_resp_header(&ctx_pp, HEADER_CONTENT_DIGEST).as_deref(),
        Some("sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:")
    );

    let mut mon_quiet_cfg: ResponseDigestConfig = ResponseDigestConfig::default();
    mon_quiet_cfg.set_emit_rule_header(false);
    mon_quiet_cfg
        .get_mut_default_policy()
        .set_monitor_only(true);
    let mon_quiet_eng: ResponseDigestEngine =
        ResponseDigestEngine::compile(&mon_quiet_cfg).unwrap();
    let mut ctx_mq: Context = make_context("/mq", 200, b"abc");
    assert_eq!(
        mon_quiet_eng.process_response(&mut ctx_mq),
        Status::Continue
    );
    assert!(get_resp_header(&ctx_mq, HEADER_REPR_DIGEST).is_none());
    assert!(get_resp_header(&ctx_mq, HEADER_X_RESPONSE_DIGEST_RULE).is_none());

    assert_eq!(length_mask_bit(100), 1u64);
    let mut ctx_big_rd: Context = make_context("/big", 200, b"payload");
    for i in 0..24 {
        let _: Option<ArcAnySendSync> = ctx_big_rd
            .get_mut_attributes()
            .insert(format!("k-{i}"), Arc::new(i as usize));
        let _: Option<VecDeque<String>> = ctx_big_rd
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-rq-{i}"), VecDeque::from(["1".to_owned()]));
        ctx_big_rd
            .get_mut_response()
            .set_header(format!("x-rs-{i}"), "1");
    }
    let _: Option<VecDeque<String>> = ctx_big_rd.get_mut_request().get_mut_headers().insert(
        HEADER_WANT_REPR_DIGEST.to_owned(),
        VecDeque::from(["sha-256=8".to_owned()]),
    );
    let _: Option<VecDeque<String>> = ctx_big_rd.get_mut_request().get_mut_headers().insert(
        HEADER_WANT_CONTENT_DIGEST.to_owned(),
        VecDeque::from(["sha-256=8".to_owned()]),
    );
    assert!(find_summary_ref(&ctx_big_rd).is_none());
    let _: (ParsedWantPair, bool) =
        parse_request_want_headers(ctx_big_rd.get_request().get_headers());
    set_summary_attr_reusing_slot(&mut ctx_big_rd, ResponseDigestSummary::default());
    assert!(find_summary_ref(&ctx_big_rd).is_some());
    let shared_rd: ArcAnySendSync = Arc::clone(
        ctx_big_rd
            .get_attributes()
            .get(ATTR_MAP_KEY_SUMMARY)
            .unwrap(),
    );
    set_summary_attr_reusing_slot(&mut ctx_big_rd, ResponseDigestSummary::default());
    drop(shared_rd);
    let _: Option<ArcAnySendSync> = ctx_big_rd
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(5usize));
    set_summary_attr_reusing_slot(&mut ctx_big_rd, ResponseDigestSummary::default());

    let mut req_small_rd: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> = req_small_rd.insert(
        "x-16-char-header".to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    let _: Option<VecDeque<String>> = req_small_rd.insert(
        "x-19-char-header-xx".to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    let _: (ParsedWantPair, bool) = parse_request_want_headers(&req_small_rd);

    let mut resp_scan_h: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> =
        resp_scan_h.insert("x-11-char-x".to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> =
        resp_scan_h.insert("x-12-char-xx".to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> = resp_scan_h.insert(
        "x-14-char-xxxx".to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    let _: Option<VecDeque<String>> =
        resp_scan_h.insert(HEADER_REPR_DIGEST.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = resp_scan_h.insert(
        "Content-Type".to_owned(),
        VecDeque::from(["text/plain".to_owned()]),
    );
    let _: Option<VecDeque<String>> = resp_scan_h.insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["application/json".to_owned()]),
    );
    let _: Option<VecDeque<String>> = resp_scan_h.insert(
        "Content-Digest".to_owned(),
        VecDeque::from(["sha-256=:x:".to_owned()]),
    );
    let _: ResponseHeaderScan<'_> = inspect_response_headers_single_pass(&resp_scan_h);
    let mut resp_scan_h2: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> = resp_scan_h2.insert(CONTENT_TYPE.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> =
        resp_scan_h2.insert(HEADER_CONTENT_DIGEST.to_owned(), VecDeque::new());
    let _: ResponseHeaderScan<'_> = inspect_response_headers_single_pass(&resp_scan_h2);

    let mut resp_find_h: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> =
        resp_find_h.insert("Repr-Digest".to_owned(), VecDeque::from(["v".to_owned()]));
    assert_eq!(
        find_response_header_value(&resp_find_h, HEADER_REPR_DIGEST),
        Some("v")
    );
    let _: Option<VecDeque<String>> = resp_find_h.insert(
        HEADER_REPR_DIGEST.to_owned(),
        VecDeque::from(["v2".to_owned()]),
    );
    assert_eq!(
        find_response_header_value(&resp_find_h, HEADER_REPR_DIGEST),
        Some("v2")
    );
    let mut resp_set_h: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> =
        resp_set_h.insert(HEADER_REPR_DIGEST.to_owned(), VecDeque::new());
    set_response_header_case_insensitive(&mut resp_set_h, HEADER_REPR_DIGEST, "val", false);
    for i in 0..24 {
        let _: Option<VecDeque<String>> =
            resp_set_h.insert(format!("x-s-{i}"), VecDeque::from(["1".to_owned()]));
    }
    set_response_header_case_insensitive(&mut resp_set_h, HEADER_REPR_DIGEST, "val2", false);

    let mut big_rd_cfg: ResponseDigestConfig = ResponseDigestConfig::default();
    let mut ex_list: Vec<String> = vec!["/".to_owned(), "/dup".to_owned(), "/dup".to_owned()];
    for i in 0..12 {
        ex_list.push(format!("/ex{i}"));
    }
    big_rd_cfg.set_excluded_paths(ex_list);
    let mut rules: Vec<ResponseDigestPathRule> = vec![ResponseDigestPathRule::exact(
        "root",
        "/",
        ResponseDigestPolicy::default(),
    )];
    for i in 0..12 {
        rules.push(ResponseDigestPathRule::exact(
            format!("r{i}"),
            format!("/rule{i}"),
            ResponseDigestPolicy::default(),
        ));
    }
    big_rd_cfg.set_path_rules(rules);
    let big_rd_eng: ResponseDigestEngine = ResponseDigestEngine::compile(&big_rd_cfg).unwrap();
    let mut c_root: Context = make_context("/", 200, b"abc");
    assert_eq!(big_rd_eng.process_request(&mut c_root), Status::Continue);
    let mut c_ex_hit: Context = make_context("/ex3", 200, b"abc");
    assert_eq!(big_rd_eng.process_request(&mut c_ex_hit), Status::Continue);
    let mut c_ex_miss: Context = make_context("/exZ", 200, b"abc");
    assert_eq!(big_rd_eng.process_request(&mut c_ex_miss), Status::Continue);
    let mut c_r_hit: Context = make_context("/rule3", 200, b"abc");
    assert_eq!(big_rd_eng.process_request(&mut c_r_hit), Status::Continue);
    let mut c_r_miss: Context = make_context("/ruleZ", 200, b"abc");
    assert_eq!(big_rd_eng.process_request(&mut c_r_miss), Status::Continue);

    let mut root_rule_only: ResponseDigestConfig = ResponseDigestConfig::default();
    root_rule_only.set_excluded_paths(vec!["/ex1".to_owned()]);
    root_rule_only.set_path_rules(vec![
        ResponseDigestPathRule::exact("root", "/", ResponseDigestPolicy::default()),
        ResponseDigestPathRule::exact("r1", "/r1", ResponseDigestPolicy::default()),
    ]);
    let rr_eng: ResponseDigestEngine = ResponseDigestEngine::compile(&root_rule_only).unwrap();
    let mut c_rr_root: Context = make_context("/", 200, b"abc");
    assert_eq!(rr_eng.process_request(&mut c_rr_root), Status::Continue);
    let mut c_rr_exm: Context = make_context("/exZ", 200, b"abc");
    assert_eq!(rr_eng.process_request(&mut c_rr_exm), Status::Continue);
    let mut c_rr_rm: Context = make_context("/rZ", 200, b"abc");
    assert_eq!(rr_eng.process_request(&mut c_rr_rm), Status::Continue);

    let mut req_big_empty: RequestHeaders = RequestHeaders::default();
    for i in 0..24 {
        let _: Option<VecDeque<String>> =
            req_big_empty.insert(format!("x-p-{i}"), VecDeque::from(["1".to_owned()]));
    }
    let _: (ParsedWantPair, bool) = parse_request_want_headers(&req_big_empty);

    let mut resp_ct_dup: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> = resp_ct_dup.insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["text/plain".to_owned()]),
    );
    let _: Option<VecDeque<String>> = resp_ct_dup.insert(
        "Content-Type".to_owned(),
        VecDeque::from(["text/html".to_owned()]),
    );
    let _: ResponseHeaderScan<'_> = inspect_response_headers_single_pass(&resp_ct_dup);
    let mut resp_ct_dup2: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> = resp_ct_dup2.insert(
        "Content-Type".to_owned(),
        VecDeque::from(["text/html".to_owned()]),
    );
    let _: Option<VecDeque<String>> = resp_ct_dup2.insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["text/plain".to_owned()]),
    );
    let _: ResponseHeaderScan<'_> = inspect_response_headers_single_pass(&resp_ct_dup2);
    let mut resp_find_miss: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> =
        resp_find_miss.insert("x-other".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(find_response_header_value(&resp_find_miss, HEADER_REPR_DIGEST).is_none());

    let mut cfg_big_noroot: ResponseDigestConfig = ResponseDigestConfig::default();
    cfg_big_noroot.set_excluded_paths((0..10).map(|i: usize| format!("/nx{i}")).collect());
    let _: ResponseDigestEngine = ResponseDigestEngine::compile(&cfg_big_noroot).unwrap();

    let mut cfg_root_pref: ResponseDigestConfig = ResponseDigestConfig::default();
    cfg_root_pref.set_excluded_prefixes(vec!["/".to_owned()]);
    let eng_rp: ResponseDigestEngine = ResponseDigestEngine::compile(&cfg_root_pref).unwrap();
    let mut c_rp_root: Context = make_context("/", 200, b"abc");
    assert_eq!(eng_rp.process_request(&mut c_rp_root), Status::Continue);
    let mut c_rr_mask_miss: Context = make_context("/z1", 200, b"abc");
    assert_eq!(
        rr_eng.process_request(&mut c_rr_mask_miss),
        Status::Continue
    );

    let mut opt_s: Option<String> = Some("first".to_owned());
    assign_opt_str_reusing(&mut opt_s, Some("second"));
    assert_eq!(opt_s.as_deref(), Some("second"));
    let mut c_small_miss: Context = Context::default();
    let _: Option<ArcAnySendSync> = c_small_miss
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1usize));
    assert!(find_summary_ref(&c_small_miss).is_none());
}
