use super::*;

fn set_req_hdr(ctx: &mut Context, name: &str, val: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(name.to_owned(), dq);
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_sock, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server_sock, RequestConfig::default(), false);
    (stream, client)
}

#[test]
fn test_digests_base64_and_constant_time() {
    let payload: &[u8] = b"console.log('hyperlane-sri');";
    let d256: String =
        SubresourceIntegrityPlugin::compute_sri_digest(SriAlgorithm::Sha256, payload);
    let d384: String =
        SubresourceIntegrityPlugin::compute_sri_digest(SriAlgorithm::Sha384, payload);
    let d512: String =
        SubresourceIntegrityPlugin::compute_sri_digest(SriAlgorithm::Sha512, payload);
    assert!(d256.starts_with("sha256-"));
    assert_eq!(d256.len(), 7 + 44);
    assert!(d384.starts_with("sha384-"));
    assert_eq!(d384.len(), 7 + 64);
    assert!(d512.starts_with("sha512-"));
    assert_eq!(d512.len(), 7 + 88);
    assert_eq!(SriAlgorithm::Sha256.digest_len(), 32);
    assert_eq!(SriAlgorithm::Sha384.digest_len(), 48);
    assert_eq!(SriAlgorithm::Sha512.digest_len(), 64);

    let known_empty_256: String =
        SubresourceIntegrityEngine::compute_sri_digest(SriAlgorithm::Sha256, b"");
    assert_eq!(
        known_empty_256,
        "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
    );
    let block56: Vec<u8> = vec![b'a'; 56];
    let block130: Vec<u8> = vec![b'z'; 130];
    let h56: String =
        SubresourceIntegrityEngine::compute_sri_digest(SriAlgorithm::Sha256, &block56);
    let h130: String =
        SubresourceIntegrityEngine::compute_sri_digest(SriAlgorithm::Sha256, &block130);
    assert_eq!(
        SubresourceIntegrityPlugin::verify_sri_header(&h56, &block56, SriAlgorithm::Sha256),
        SriClientHeaderOutcome::Valid
    );
    assert_eq!(
        SubresourceIntegrityPlugin::verify_sri_header(&h130, &block130, SriAlgorithm::Sha256),
        SriClientHeaderOutcome::Valid
    );

    let multi: String = SubresourceIntegrityEngine::compute_sri_multi(
        &[
            SriAlgorithm::Sha256,
            SriAlgorithm::Sha384,
            SriAlgorithm::Sha512,
        ],
        payload,
    );
    assert_eq!(
        SubresourceIntegrityEngine::verify_sri_header(&multi, payload, SriAlgorithm::Sha384),
        SriClientHeaderOutcome::Valid
    );
    assert_eq!(
        SubresourceIntegrityEngine::verify_sri_header(&d256, payload, SriAlgorithm::Sha384),
        SriClientHeaderOutcome::WeakAlgorithm
    );
    assert_eq!(
        SubresourceIntegrityEngine::verify_sri_header(&d384, b"tampered", SriAlgorithm::Sha256),
        SriClientHeaderOutcome::Mismatch
    );
    let with_opt: String = format!("{d384}?ct=application/javascript");
    assert_eq!(
        SubresourceIntegrityEngine::verify_sri_header(&with_opt, payload, SriAlgorithm::Sha384),
        SriClientHeaderOutcome::Valid
    );

    let mut stack: [MaybeUninit<u8>; SRI_TOKEN_STACK_CAP] =
        [const { MaybeUninit::uninit() }; SRI_TOKEN_STACK_CAP];
    let n1: usize = encode_digest_base64_stack(b"a", &mut stack, 0);
    assert_eq!(n1, 4);
    let n2: usize = encode_digest_base64_stack(b"ab", &mut stack, 0);
    assert_eq!(n2, 4);
    let n3: usize = encode_digest_base64_stack(b"abc", &mut stack, 0);
    assert_eq!(n3, 4);

    assert!(ct_eq_bytes(b"short", b"short"));
    assert!(!ct_eq_bytes(b"short", b"shorX"));
    assert!(!ct_eq_bytes(b"short", b"shorter"));
    assert!(ct_eq_bytes(
        b"0123456789abcdef0123",
        b"0123456789abcdef0123"
    ));
    assert!(!ct_eq_bytes(
        b"0123456789abcdef0123",
        b"0123456789abcdeX0123"
    ));
}

#[test]
fn test_parsers_simd_and_policy_validation() {
    assert_eq!(find_byte_simd(b"abc?def", b'?'), Some(3));
    assert_eq!(find_byte_simd(b"abcdef", b'?'), None);
    assert_eq!(find_byte_simd(b"0123456789abcdef?xyz", b'?'), Some(16));
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789?xyz", b'?'),
        Some(26)
    );
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abc?", b'?'),
        Some(29)
    );
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcd", b'?'),
        None
    );
    assert_eq!(
        find_byte_simd(b"012345?789abcdef0123456789abcd", b'?'),
        Some(6)
    );

    assert_eq!(trim_ows(b" \t hello \t "), b"hello");
    assert_eq!(trim_ows(b"   "), b"");
    assert_eq!(length_mask_bit(10), 1u64 << 10);
    assert_eq!(length_mask_bit(100), 1u64);

    assert!(parse_single_sri_token(b"short").is_none());
    assert!(parse_single_sri_token(b"md5-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_none());
    assert!(!is_valid_sri_base64(b"abc", 44));
    let mut bad_char: [u8; 44] = [b'A'; 44];
    bad_char[43] = b'=';
    bad_char[5] = b'!';
    assert!(!is_valid_sri_base64(&bad_char, 44));
    let mut bad_eq_mid: [u8; 44] = [b'A'; 44];
    bad_eq_mid[43] = b'=';
    bad_eq_mid[5] = b'=';
    assert!(!is_valid_sri_base64(&bad_eq_mid, 44));
    let mut bad_pad: [u8; 44] = [b'A'; 44];
    bad_pad[43] = b'B';
    assert!(!is_valid_sri_base64(&bad_pad, 44));
    assert!(!is_valid_sri_token_list("   "));
    assert!(!is_valid_sri_token_list("sha256-invalid"));

    let valid_sha384: String =
        SubresourceIntegrityEngine::compute_sri_digest(SriAlgorithm::Sha384, b"x");
    assert!(is_valid_sri_token_list(&format!("  {valid_sha384}\t ")));

    let nine_tokens: String = [valid_sha384.as_str(); 9].join(" ");
    let (out9, alg9): (SriClientHeaderOutcome, Option<SriAlgorithm>) =
        verify_sri_value(&nine_tokens, Some(b"x"), None, SriAlgorithm::Sha256);
    assert_eq!(out9, SriClientHeaderOutcome::Valid);
    assert_eq!(alg9, Some(SriAlgorithm::Sha384));

    let (empty_out, _): (SriClientHeaderOutcome, Option<SriAlgorithm>) =
        verify_sri_value("  \t ", None, None, SriAlgorithm::Sha256);
    assert_eq!(empty_out, SriClientHeaderOutcome::Malformed);
    let (bad_out, _): (SriClientHeaderOutcome, Option<SriAlgorithm>) =
        verify_sri_value("sha256-bad", None, None, SriAlgorithm::Sha256);
    assert_eq!(bad_out, SriClientHeaderOutcome::Malformed);

    let d256: String = SubresourceIntegrityEngine::compute_sri_digest(SriAlgorithm::Sha256, b"x");
    let mixed_order: String = format!("{valid_sha384} {d256}");
    let (ord_out, ord_alg): (SriClientHeaderOutcome, Option<SriAlgorithm>) =
        verify_sri_value(&mixed_order, Some(b"x"), None, SriAlgorithm::Sha256);
    assert_eq!(ord_out, SriClientHeaderOutcome::Valid);
    assert_eq!(ord_alg, Some(SriAlgorithm::Sha384));

    let bad_pin_list: String = format!("  {d256}  invalid_token  ");
    let (pin_miss, _): (SriClientHeaderOutcome, Option<SriAlgorithm>) = verify_sri_value(
        &valid_sha384,
        None,
        Some(&bad_pin_list),
        SriAlgorithm::Sha256,
    );
    assert_eq!(pin_miss, SriClientHeaderOutcome::Mismatch);
    let pin_match_list: String = format!("  {d256}  {valid_sha384}  ");
    let (pin_ok, _): (SriClientHeaderOutcome, Option<SriAlgorithm>) = verify_sri_value(
        &mixed_order,
        Some(b"x"),
        Some(&pin_match_list),
        SriAlgorithm::Sha256,
    );
    assert_eq!(pin_ok, SriClientHeaderOutcome::Valid);

    assert!(SubresourceIntegrityPlugin::validate_integrity_policy(
        "blocked-destinations=(script style), sources=(inline), endpoints=(sri-reports backup_1.ep)"
    ));
    assert!(validate_integrity_policy_header(
        "blocked-destinations=(script  style), endpoints=(r1  r2)"
    ));
    assert!(!validate_integrity_policy_header(""));
    assert!(!validate_integrity_policy_header("sources=(inline), "));
    assert!(!validate_integrity_policy_header(
        "blocked-destinations=(script"
    ));
    assert!(!validate_integrity_policy_header("blocked-destinations=()"));
    assert!(!validate_integrity_policy_header(
        "blocked-destinations=(image)"
    ));
    assert!(!validate_integrity_policy_header("endpoints=()"));
    assert!(!validate_integrity_policy_header("endpoints=(bad!ep)"));
    assert!(!validate_integrity_policy_header("unknown=(foo)"));
    let non_utf8_dest: String = "blocked-destinations=(script)".to_owned();
    assert!(validate_integrity_policy_header(&non_utf8_dest));

    assert_eq!(build_integrity_policy_wire(&[], false, &[]), None);
    let inline_only: Option<Arc<str>> = build_integrity_policy_wire(&[], true, &[]);
    assert_eq!(inline_only.as_deref(), Some("sources=(inline)"));
    let ep_only: Option<Arc<str>> =
        build_integrity_policy_wire(&[], false, &["ep1".to_owned(), "ep2".to_owned()]);
    assert_eq!(ep_only.as_deref(), Some("endpoints=(ep1 ep2)"));
}

#[test]
fn test_presets_validation_and_path_rules() {
    let p1: SriConfig = SriConfig::from_preset(SriPreset::StrictScripts);
    let p2: SriConfig = SriConfig::from_preset(SriPreset::StrictScriptsAndStyles);
    let p3: SriConfig = SriConfig::from_preset(SriPreset::CdnAssetsSha384);
    let p4: SriConfig = SriConfig::from_preset(SriPreset::ReportOnlyRollout);
    let p5: SriConfig = SriConfig::from_preset(SriPreset::MonitorAudit);
    assert_eq!(SriConfig::default(), p1);
    assert_eq!(p2.get_min_algorithm(), SriAlgorithm::Sha384);
    assert_eq!(p3.get_path_rules().len(), 3);
    assert!(p4.get_emit_report_only_policy());
    assert!(p5.get_monitor_only());

    let e1: SubresourceIntegrityEngine = SubresourceIntegrityPlugin::compile(p1).unwrap();
    assert_eq!(
        e1.integrity_policy_value(),
        Some("blocked-destinations=(script), sources=(inline)")
    );
    assert_eq!(e1.report_only_policy_value(), None);
    assert!(format!("{e1:?}").contains("SubresourceIntegrityEngine"));

    let e4: SubresourceIntegrityEngine = SubresourceIntegrityEngine::compile(p4).unwrap();
    assert_eq!(e4.integrity_policy_value(), None);
    assert_eq!(
        e4.report_only_policy_value(),
        Some("blocked-destinations=(script style), sources=(inline), endpoints=(sri-reports)")
    );

    let err_cap: SriError =
        SubresourceIntegrityEngine::compile(SriConfig::default().with_cache_max_entries(0))
            .unwrap_err();
    assert_eq!(err_cap, SriError::InvalidCacheCapacity);
    assert!(!err_cap.to_string().is_empty());

    let err_rhdr: SriError = SubresourceIntegrityEngine::compile(
        SriConfig::default().with_response_sri_header("bad header"),
    )
    .unwrap_err();
    assert!(matches!(err_rhdr, SriError::InvalidHeaderName(_)));
    assert!(!err_rhdr.to_string().is_empty());

    let err_empty_hdr: SriError =
        SubresourceIntegrityEngine::compile(SriConfig::default().with_response_sri_header(""))
            .unwrap_err();
    assert!(matches!(err_empty_hdr, SriError::InvalidHeaderName(_)));

    let err_chdr: SriError = SubresourceIntegrityEngine::compile(
        SriConfig::default().with_client_sri_headers(vec!["x-bad!".to_owned()]),
    )
    .unwrap_err();
    assert!(matches!(err_chdr, SriError::InvalidHeaderName(_)));

    let err_ep_empty: SriError = SubresourceIntegrityEngine::compile(
        SriConfig::default().with_report_endpoints(vec![String::new()]),
    )
    .unwrap_err();
    assert!(matches!(err_ep_empty, SriError::InvalidEndpoint(_)));
    assert!(!err_ep_empty.to_string().is_empty());

    let err_ep_bad: SriError = SubresourceIntegrityEngine::compile(
        SriConfig::default().with_report_endpoints(vec!["bad/ep".to_owned()]),
    )
    .unwrap_err();
    assert!(matches!(err_ep_bad, SriError::InvalidEndpoint(_)));

    let err_exact: SriError = SubresourceIntegrityEngine::compile(
        SriConfig::default().with_path_rule(SriPathRule::exact("no-slash", SriRuleAction::Exempt)),
    )
    .unwrap_err();
    assert!(matches!(err_exact, SriError::InvalidPathRule(_)));
    assert!(!err_exact.to_string().is_empty());

    let err_prefix_slash: SriError = SubresourceIntegrityEngine::compile(
        SriConfig::default().with_path_rule(SriPathRule::prefix("/assets/", SriRuleAction::Exempt)),
    )
    .unwrap_err();
    assert!(matches!(err_prefix_slash, SriError::InvalidPathRule(_)));

    let err_prefix_noslash: SriError = SubresourceIntegrityEngine::compile(
        SriConfig::default().with_path_rule(SriPathRule::prefix("assets", SriRuleAction::Exempt)),
    )
    .unwrap_err();
    assert!(matches!(err_prefix_noslash, SriError::InvalidPathRule(_)));

    let err_ext: SriError = SubresourceIntegrityEngine::compile(
        SriConfig::default().with_path_rule(SriPathRule::extension("js", SriRuleAction::Exempt)),
    )
    .unwrap_err();
    assert!(matches!(err_ext, SriError::InvalidPathRule(_)));
    let err_ext_dot: SriError = SubresourceIntegrityEngine::compile(
        SriConfig::default().with_path_rule(SriPathRule::extension(".", SriRuleAction::Exempt)),
    )
    .unwrap_err();
    assert!(matches!(err_ext_dot, SriError::InvalidPathRule(_)));

    let err_pin_path: SriError = SubresourceIntegrityEngine::compile(
        SriConfig::default().with_pinned_digest("bad", "sha256-invalid"),
    )
    .unwrap_err();
    assert!(matches!(err_pin_path, SriError::InvalidDigestPin(_)));
    assert!(!err_pin_path.to_string().is_empty());

    let err_pin_dig: SriError = SubresourceIntegrityEngine::compile(
        SriConfig::default().with_pinned_digest("/a.js", "sha256-invalid"),
    )
    .unwrap_err();
    assert!(matches!(err_pin_dig, SriError::InvalidDigestPin(_)));
    assert!(!SriError::AlreadyInitialized.to_string().is_empty());

    let eng_root_pfx: SubresourceIntegrityEngine = SubresourceIntegrityEngine::compile(
        SriConfig::default()
            .with_path_rule(SriPathRule::prefix("/", SriRuleAction::Exempt))
            .with_path_rule(SriPathRule::prefix("/a/b", SriRuleAction::Monitor))
            .with_path_rule(SriPathRule::prefix("/a", SriRuleAction::Enforce))
            .with_path_rule(SriPathRule::exact("/z", SriRuleAction::Exempt))
            .with_path_rule(SriPathRule::exact("/a", SriRuleAction::Enforce)),
    )
    .unwrap();
    let mut ctx_rp: Context = Context::default();
    ctx_rp.get_mut_request().set_path("/".to_owned());
    assert_eq!(
        eng_root_pfx.evaluate_request(&mut ctx_rp),
        SriDecision::Exempt
    );
    ctx_rp.get_mut_request().set_path("/a/b/c".to_owned());
    assert_eq!(
        eng_root_pfx.evaluate_request(&mut ctx_rp),
        SriDecision::Allowed
    );
    ctx_rp.get_mut_request().set_path("/ab".to_owned());
    assert_eq!(
        eng_root_pfx.evaluate_request(&mut ctx_rp),
        SriDecision::Exempt
    );

    let eng_stamp_only: SubresourceIntegrityEngine = SubresourceIntegrityEngine::compile(
        SriConfig::strict_scripts_and_styles()
            .with_stamp_algorithms(vec![
                SriAlgorithm::Sha256,
                SriAlgorithm::Sha384,
                SriAlgorithm::Sha512,
            ])
            .with_emit_integrity_policy(false)
            .with_emit_report_only_policy(false)
            .with_stamp_response_sri(true)
            .with_path_rule(SriPathRule::exact("/a", SriRuleAction::Exempt))
            .with_path_rule(SriPathRule::exact("/ab", SriRuleAction::Enforce))
            .with_path_rule(SriPathRule::prefix("/pfx", SriRuleAction::Enforce)),
    )
    .unwrap();
    let mut ctx_so: Context = Context::default();
    ctx_so.get_mut_request().set_path("/ab".to_owned());
    assert_eq!(
        eng_stamp_only.evaluate_request(&mut ctx_so),
        SriDecision::Allowed
    );
    ctx_so.get_mut_request().set_path("/z".to_owned());
    assert_eq!(
        eng_stamp_only.evaluate_request(&mut ctx_so),
        SriDecision::Allowed
    );
    ctx_so.get_mut_request().set_path("/ac".to_owned());
    assert_eq!(
        eng_stamp_only.evaluate_request(&mut ctx_so),
        SriDecision::Allowed
    );
    ctx_so.get_mut_request().set_path("/".to_owned());
    assert_eq!(
        eng_stamp_only.evaluate_request(&mut ctx_so),
        SriDecision::Allowed
    );
    ctx_so.get_mut_request().set_path("/app.js".to_owned());
    ctx_so.get_mut_response().set_body(b"var x=1;");
    assert!(eng_stamp_only.apply_response(&mut ctx_so));
    let mut ctx_ro: Context = Context::default();
    ctx_ro.get_mut_request().set_path("/ro.js".to_owned());
    assert!(e4.apply_response(&mut ctx_ro));

    assert!(path_matches_prefix_segment(b"/a", b"/"));
    assert!(!path_matches_prefix_segment(b"", b"/"));
    assert!(!path_matches_prefix_segment(b"a", b"/"));
    assert!(path_matches_prefix_segment(b"/assets", b"/assets"));
    assert!(!path_matches_prefix_segment(b"/as", b"/assets"));
    assert!(path_matches_prefix_segment(b"/assets/app.js", b"/assets"));
    assert!(!path_matches_prefix_segment(b"/assets2/app.js", b"/assets"));
    assert!(!path_matches_extension_ci(b".js", b".js"));
    assert!(path_matches_extension_ci(b"/a.JS", b".js"));
}

#[test]
fn test_engine_evaluation_response_cache_and_keepalive_reuse() {
    let body: &[u8] = b"alert('sri-payload');";
    let d384: String = SubresourceIntegrityEngine::compute_sri_digest(SriAlgorithm::Sha384, body);
    let d256: String = SubresourceIntegrityEngine::compute_sri_digest(SriAlgorithm::Sha256, body);
    let wrong384: String =
        SubresourceIntegrityEngine::compute_sri_digest(SriAlgorithm::Sha384, b"other");

    let cfg: SriConfig = SriConfig::strict_scripts()
        .with_default_algorithm(SriAlgorithm::Sha384)
        .with_min_algorithm(SriAlgorithm::Sha384)
        .with_stamp_algorithms(vec![])
        .with_blocked_destinations(vec![SriDestination::Script, SriDestination::Style])
        .with_allow_inline_sources(true)
        .with_report_endpoints(vec!["sri-ep".to_owned()])
        .with_emit_integrity_policy(true)
        .with_emit_report_only_policy(true)
        .with_monitor_only(false)
        .with_require_client_sri_header(false)
        .with_verify_request_body_sri(true)
        .with_stamp_response_sri(true)
        .with_response_sri_header(DEFAULT_RESPONSE_SRI_HEADER)
        .with_client_sri_headers(vec![
            HEADER_CLIENT_SRI_DIGEST.to_owned(),
            HEADER_SEC_SRI_INTEGRITY.to_owned(),
        ])
        .with_pinned_digest("/", d384.clone())
        .with_pinned_digest("/app.js", d384.clone())
        .with_path_rule(SriPathRule::exact("/", SriRuleAction::Enforce))
        .with_path_rule(SriPathRule::exact("/healthz", SriRuleAction::Exempt))
        .with_path_rule(SriPathRule::prefix("/legacy", SriRuleAction::Monitor))
        .with_path_rule(SriPathRule::prefix("/legacy/v2", SriRuleAction::Exempt))
        .with_path_rule(SriPathRule::extension(".map", SriRuleAction::Exempt))
        .with_cache_max_entries(64)
        .with_max_body_bytes(64);
    let engine: SubresourceIntegrityEngine = SubresourceIntegrityEngine::compile(cfg).unwrap();

    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/healthz".to_owned());
    assert_eq!(engine.evaluate_request(&mut ctx), SriDecision::Exempt);
    assert!(!engine.apply_response(&mut ctx));

    ctx.get_mut_request().set_path("/legacy/v2/x".to_owned());
    assert_eq!(engine.evaluate_request(&mut ctx), SriDecision::Exempt);

    ctx.get_mut_request().set_path("/bundle.map".to_owned());
    assert_eq!(engine.evaluate_request(&mut ctx), SriDecision::Exempt);

    ctx.get_mut_request().set_path("".to_owned());
    assert_eq!(engine.evaluate_request(&mut ctx), SriDecision::Allowed);

    ctx.get_mut_request()
        .set_path("/app.js".to_owned())
        .set_body(body.to_vec());
    assert_eq!(
        engine.evaluate_request(&mut ctx),
        SriDecision::BlockedMissingRequired
    );

    set_req_hdr(&mut ctx, "X-SRI-Digest", "bad-token");
    assert_eq!(
        engine.evaluate_request(&mut ctx),
        SriDecision::BlockedMalformed
    );

    set_req_hdr(&mut ctx, "X-SRI-Digest", &d256);
    assert_eq!(
        engine.evaluate_request(&mut ctx),
        SriDecision::BlockedWeakAlgorithm
    );

    set_req_hdr(&mut ctx, "X-SRI-Digest", &wrong384);
    assert_eq!(
        engine.evaluate_request(&mut ctx),
        SriDecision::BlockedMismatch
    );

    ctx.get_mut_request().get_mut_headers().clear();
    set_req_hdr(&mut ctx, HEADER_SEC_SRI_INTEGRITY, &d384);
    assert_eq!(engine.evaluate_request(&mut ctx), SriDecision::Allowed);
    let sum: SriSummary = SubresourceIntegrityPlugin::summary(&ctx).unwrap();
    assert_eq!(sum.get_decision(), SriDecision::Allowed);
    assert_eq!(
        sum.get_client_header_outcome(),
        SriClientHeaderOutcome::Valid
    );
    assert_eq!(sum.get_matched_algorithm(), Some(SriAlgorithm::Sha384));

    ctx.get_mut_request()
        .set_path("/".to_owned())
        .set_body(body.to_vec());
    assert_eq!(engine.evaluate_request(&mut ctx), SriDecision::Allowed);

    ctx.get_mut_request()
        .set_path("/unpinned".to_owned())
        .set_body(vec![b'x'; 128]);
    assert_eq!(engine.evaluate_request(&mut ctx), SriDecision::Allowed);

    ctx.get_mut_request()
        .set_path("/unpinned-same-len".to_owned())
        .set_body(body.to_vec());
    set_req_hdr(&mut ctx, HEADER_SEC_SRI_INTEGRITY, &wrong384);
    assert_eq!(
        engine.evaluate_request(&mut ctx),
        SriDecision::BlockedMismatch
    );

    ctx.get_mut_request()
        .set_path("/legacy/script.js".to_owned());
    set_req_hdr(&mut ctx, HEADER_SEC_SRI_INTEGRITY, "malformed");
    assert_eq!(engine.evaluate_request(&mut ctx), SriDecision::Monitored);
    set_req_hdr(&mut ctx, HEADER_SEC_SRI_INTEGRITY, &d256);
    assert_eq!(engine.evaluate_request(&mut ctx), SriDecision::Monitored);
    set_req_hdr(&mut ctx, HEADER_SEC_SRI_INTEGRITY, &wrong384);
    assert_eq!(engine.evaluate_request(&mut ctx), SriDecision::Monitored);

    ctx.get_mut_request().set_path("/app.js".to_owned());
    ctx.get_mut_response().set_body(body);
    assert!(engine.apply_response(&mut ctx));
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(DEFAULT_RESPONSE_SRI_HEADER)
            .as_deref(),
        Some(d384.as_str())
    );
    assert!(
        ctx.get_response()
            .try_get_header_back(HEADER_INTEGRITY_POLICY)
            .is_some()
    );
    assert!(
        ctx.get_response()
            .try_get_header_back(HEADER_INTEGRITY_POLICY_REPORT_ONLY)
            .is_some()
    );
    assert!(
        !SubresourceIntegrityPlugin::summary(&ctx)
            .unwrap()
            .get_cache_hit()
    );

    assert!(engine.apply_response(&mut ctx));
    assert!(
        SubresourceIntegrityPlugin::summary(&ctx)
            .unwrap()
            .get_cache_hit()
    );

    for i in 0..80usize {
        let b: Vec<u8> = format!("cache-fill-item-{i}").into_bytes();
        ctx.get_mut_response().set_body(b);
        assert!(engine.apply_response(&mut ctx));
    }
    engine.clear_cache();

    ctx.get_mut_response().set_body(Vec::new());
    assert!(engine.apply_response(&mut ctx));
    ctx.get_mut_response().set_body(vec![b'y'; 128]);
    assert!(engine.apply_response(&mut ctx));

    let st: SriStats = engine.stats();
    assert!(st.get_requests_evaluated() >= 10);
    assert!(st.get_cache_hits() >= 1);
    assert!(st.get_cache_misses() >= 1);
    assert!(st.get_responses_stamped() >= 2);
    assert!(st.get_body_digests_verified() >= 1);
    assert!(st.get_body_digests_mismatched() >= 1);
    engine.reset_stats();
    assert_eq!(engine.stats(), SriStats::default());
}

#[test]
fn test_edge_cases_attributes_headers_and_rules() {
    let mut ctx: Context = Context::default();
    assert!(SubresourceIntegrityPlugin::summary(&ctx).is_none());
    let mut opt: Option<String> = None;
    assign_opt_str_reusing(&mut opt, Some("abc"));
    assign_opt_str_reusing(&mut opt, Some("abc"));
    assign_opt_str_reusing(&mut opt, Some("def"));
    assign_opt_str_reusing(&mut opt, None);
    assert!(opt.is_none());

    set_context_attr_reusing_slot(&mut ctx, "k1", Arc::new(1u32));
    set_context_attr_reusing_slot(&mut ctx, "k1", Arc::new(2u32));
    set_context_attr_reusing_slot(&mut ctx, ATTR_SRI_SUMMARY, Arc::new(99u32));
    assert!(SubresourceIntegrityPlugin::summary(&ctx).is_none());
    with_summary_slot_mut_dyn(&mut ctx, &mut |s: &mut SriSummary| {
        s.set_decision(SriDecision::Allowed);
    });
    assert_eq!(
        SubresourceIntegrityPlugin::summary(&ctx)
            .unwrap()
            .get_decision(),
        SriDecision::Allowed
    );

    let shared_clone: ArcAnySendSync =
        Arc::clone(ctx.get_attributes().get(ATTR_SRI_SUMMARY).unwrap());
    with_summary_slot_mut_dyn(&mut ctx, &mut |s: &mut SriSummary| {
        s.set_decision(SriDecision::Exempt);
    });
    drop(shared_clone);
    assert_eq!(
        SubresourceIntegrityPlugin::summary(&ctx)
            .unwrap()
            .get_decision(),
        SriDecision::Exempt
    );

    for i in 0..24usize {
        set_context_attr_reusing_slot(&mut ctx, &format!("extra_{i}"), Arc::new(i));
    }
    assert!(SubresourceIntegrityPlugin::summary(&ctx).is_some());
    with_summary_slot_mut_dyn(&mut ctx, &mut |s: &mut SriSummary| {
        s.set_decision(SriDecision::Monitored);
    });
    assert_eq!(
        SubresourceIntegrityPlugin::summary(&ctx)
            .unwrap()
            .get_decision(),
        SriDecision::Monitored
    );

    let mut ctx_small_no_sum: Context = Context::default();
    set_context_attr_reusing_slot(&mut ctx_small_no_sum, "other_key", Arc::new(1u8));
    assert!(SubresourceIntegrityPlugin::summary(&ctx_small_no_sum).is_none());

    let mut ctx_big_no_sum: Context = Context::default();
    for i in 0..24usize {
        set_context_attr_reusing_slot(&mut ctx_big_no_sum, &format!("nosum_{i}"), Arc::new(i));
    }
    assert!(SubresourceIntegrityPlugin::summary(&ctx_big_no_sum).is_none());

    let mut empty_dq: VecDeque<String> = VecDeque::new();
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert("x-sri-digest".to_owned(), empty_dq.clone());
    let _: Option<VecDeque<String>> = ctx.get_mut_request().get_mut_headers().insert(
        "X-Len-17-Mismatch".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    let two_hdrs: Vec<String> = vec!["x-sri-digest".to_owned(), "sec-sri-integrity".to_owned()];
    let two_mask: u64 = length_mask_bit(12) | length_mask_bit(17);
    assert!(find_client_sri_header(ctx.get_request().get_headers(), &two_hdrs, two_mask).is_none());
    assert!(find_client_sri_header(ctx.get_request().get_headers(), &[], 0).is_none());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .remove("x-sri-digest");
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .remove("X-Len-17-Mismatch");
    let _: Option<VecDeque<String>> = ctx
        .get_mut_response()
        .get_mut_headers()
        .insert("x-empty".to_owned(), empty_dq.clone());
    set_response_header_in_place(&mut ctx, "x-empty", "v1");
    set_response_header_in_place(&mut ctx, "x-empty", "v2");
    assert_eq!(
        ctx.get_response().try_get_header_back("x-empty").as_deref(),
        Some("v2")
    );

    let cfg_hdrs: Vec<String> = vec!["x-sri-digest".to_owned()];
    let lmask: u64 = length_mask_bit(12);
    assert!(find_client_sri_header(ctx.get_request().get_headers(), &cfg_hdrs, lmask).is_none());
    assert!(find_client_sri_header(ctx.get_request().get_headers(), &[], 0).is_none());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert("other".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert("x-other-1234".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert("X-SRI-Digest".to_owned(), empty_dq.clone());
    assert!(find_client_sri_header(ctx.get_request().get_headers(), &cfg_hdrs, lmask).is_none());
    empty_dq.push_back("tok".to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert("X-SRI-Digest".to_owned(), empty_dq);
    assert_eq!(
        find_client_sri_header(ctx.get_request().get_headers(), &cfg_hdrs, lmask),
        Some("tok")
    );

    let eng_silent: SubresourceIntegrityEngine = SubresourceIntegrityEngine::compile(
        SriConfig::default()
            .with_emit_integrity_policy(false)
            .with_emit_report_only_policy(false)
            .with_stamp_response_sri(false)
            .with_require_client_sri_header(true)
            .with_monitor_only(true)
            .with_path_rule(SriPathRule::exact("/exact", SriRuleAction::Enforce))
            .with_path_rule(SriPathRule::prefix("/pfx", SriRuleAction::Enforce))
            .with_path_rule(SriPathRule::extension(".css", SriRuleAction::Enforce)),
    )
    .unwrap();
    let mut ctx2: Context = Context::default();
    ctx2.get_mut_request().set_path("/miss".to_owned());
    assert_eq!(
        eng_silent.evaluate_request(&mut ctx2),
        SriDecision::Monitored
    );
    assert!(!eng_silent.apply_response(&mut ctx2));
    ctx2.get_mut_request().set_path("/other.css".to_owned());
    assert_eq!(
        eng_silent.evaluate_request(&mut ctx2),
        SriDecision::Monitored
    );
    ctx2.get_mut_request().set_path("/other.xcss".to_owned());
    assert_eq!(
        eng_silent.evaluate_request(&mut ctx2),
        SriDecision::Monitored
    );
    ctx2.get_mut_request().set_path("/other.txt".to_owned());
    assert_eq!(
        eng_silent.evaluate_request(&mut ctx2),
        SriDecision::Monitored
    );
    ctx2.get_mut_request().set_path("/e".to_owned());
    assert_eq!(
        eng_silent.evaluate_request(&mut ctx2),
        SriDecision::Monitored
    );
    ctx2.get_mut_request().set_path("/exacX".to_owned());
    assert_eq!(
        eng_silent.evaluate_request(&mut ctx2),
        SriDecision::Monitored
    );
    ctx2.get_mut_request().set_path("/p".to_owned());
    assert_eq!(
        eng_silent.evaluate_request(&mut ctx2),
        SriDecision::Monitored
    );
    ctx2.get_mut_request().set_path("/pxyz".to_owned());
    assert_eq!(
        eng_silent.evaluate_request(&mut ctx2),
        SriDecision::Monitored
    );
    ctx2.get_mut_request().set_path("/pfx/ok".to_owned());
    assert_eq!(
        eng_silent.evaluate_request(&mut ctx2),
        SriDecision::Monitored
    );

    let eng_dedup: SubresourceIntegrityEngine = SubresourceIntegrityEngine::compile(
        SriConfig::default()
            .with_stamp_algorithms(vec![SriAlgorithm::Sha384, SriAlgorithm::Sha384])
            .with_pinned_digest(
                "/p1.js",
                SubresourceIntegrityEngine::compute_sri_digest(SriAlgorithm::Sha384, b"1"),
            )
            .with_verify_request_body_sri(false),
    )
    .unwrap();
    let mut ctx3: Context = Context::default();
    ctx3.get_mut_request().set_path("/p2.js".to_owned());
    set_req_hdr(
        &mut ctx3,
        HEADER_CLIENT_SRI_DIGEST,
        &SubresourceIntegrityEngine::compute_sri_digest(SriAlgorithm::Sha384, b"1"),
    );
    assert_eq!(eng_dedup.evaluate_request(&mut ctx3), SriDecision::Allowed);
    ctx3.get_mut_request().set_path("/q2.js".to_owned());
    assert_eq!(eng_dedup.evaluate_request(&mut ctx3), SriDecision::Allowed);
}

#[tokio::test]
async fn test_global_plugin_and_hooks_wire_frames() {
    let (mut stream, mut client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/assets/app.js".to_owned());

    assert!(SubresourceIntegrityPlugin::get().is_none());
    assert!(SubresourceIntegrityPlugin::stats().is_none());
    SubresourceIntegrityPlugin::reset_stats();
    assert_eq!(
        SubresourceIntegrityRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let uninit_req: SubresourceIntegrityRequestHook =
        SubresourceIntegrityRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        uninit_req.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    assert_eq!(
        SubresourceIntegrityResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );

    let body: &[u8] = b"console.log(42);";
    let d384: String = SubresourceIntegrityPlugin::compute_sri_digest(SriAlgorithm::Sha384, body);
    let d256: String = SubresourceIntegrityPlugin::compute_sri_digest(SriAlgorithm::Sha256, body);
    let cfg: SriConfig = SriConfig::strict_scripts_and_styles()
        .with_require_client_sri_header(true)
        .with_verify_request_body_sri(true);
    let eng: SubresourceIntegrityEngine = SubresourceIntegrityPlugin::init(cfg.clone()).unwrap();
    let eng2: SubresourceIntegrityEngine = SubresourceIntegrityPlugin::init(cfg.clone()).unwrap();
    assert_eq!(eng.get_config(), eng2.get_config());
    assert_eq!(
        SubresourceIntegrityPlugin::try_init(cfg).unwrap_err(),
        SriError::AlreadyInitialized
    );
    let plugin_ref: &SubresourceIntegrityPlugin = SubresourceIntegrityPlugin::get().unwrap();
    assert!(format!("{plugin_ref:?}").contains("SubresourceIntegrityPlugin"));

    ctx.get_mut_request().set_body(body.to_vec());
    set_req_hdr(&mut ctx, HEADER_CLIENT_SRI_DIGEST, &d384);
    assert_eq!(
        SubresourceIntegrityRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    ctx.get_mut_response().set_body(body);
    assert_eq!(
        SubresourceIntegrityResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let resp_hook: SubresourceIntegrityResponseHook =
        SubresourceIntegrityResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    assert!(
        SubresourceIntegrityPlugin::stats()
            .unwrap()
            .get_responses_stamped()
            >= 2
    );
    SubresourceIntegrityPlugin::reset_stats();

    set_req_hdr(&mut ctx, HEADER_CLIENT_SRI_DIGEST, "bad");
    assert_eq!(
        SubresourceIntegrityRequestHook::try_handle_sync(&mut stream, &mut ctx),
        None
    );
    assert!(ctx.get_attributes().contains_key(ATTR_MAP_KEY_PENDING_WIRE));
    let req_400: SubresourceIntegrityRequestHook =
        SubresourceIntegrityRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(req_400.handle(&mut stream, &mut ctx).await, Status::Reject);
    let mut buf: [u8; 512] = [0u8; 512];
    let n400: usize = client.read(&mut buf).await.unwrap();
    assert!(
        from_utf8(&buf[..n400])
            .unwrap()
            .starts_with("HTTP/1.1 400 Bad Request")
    );

    ctx.get_mut_request().set_method(Method::Head);
    let req_400_head: SubresourceIntegrityRequestHook =
        SubresourceIntegrityRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_400_head.handle(&mut stream, &mut ctx).await,
        Status::Reject
    );
    let n400h: usize = client.read(&mut buf).await.unwrap();
    assert!(from_utf8(&buf[..n400h]).unwrap().ends_with("\r\n\r\n"));

    set_req_hdr(&mut ctx, HEADER_CLIENT_SRI_DIGEST, &d256);
    let req_403_head: SubresourceIntegrityRequestHook =
        SubresourceIntegrityRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_403_head.handle(&mut stream, &mut ctx).await,
        Status::Reject
    );
    let n403h: usize = client.read(&mut buf).await.unwrap();
    assert!(
        from_utf8(&buf[..n403h])
            .unwrap()
            .starts_with("HTTP/1.1 403 Forbidden")
    );

    ctx.get_mut_request().set_method(Method::Get);
    ctx.get_mut_request().get_mut_headers().clear();
    let req_403_miss: SubresourceIntegrityRequestHook =
        SubresourceIntegrityRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_403_miss.handle(&mut stream, &mut ctx).await,
        Status::Reject
    );
    let n403m: usize = client.read(&mut buf).await.unwrap();
    assert!(
        from_utf8(&buf[..n403m])
            .unwrap()
            .starts_with("HTTP/1.1 403 Forbidden")
    );

    ctx.get_mut_request().set_method(Method::Head);
    let req_403_miss_h: SubresourceIntegrityRequestHook =
        SubresourceIntegrityRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_403_miss_h.handle(&mut stream, &mut ctx).await,
        Status::Reject
    );
    let _: usize = client.read(&mut buf).await.unwrap();

    let wrong384: String =
        SubresourceIntegrityPlugin::compute_sri_digest(SriAlgorithm::Sha384, b"different");
    set_req_hdr(&mut ctx, HEADER_CLIENT_SRI_DIGEST, &wrong384);
    let req_422_h: SubresourceIntegrityRequestHook =
        SubresourceIntegrityRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_422_h.handle(&mut stream, &mut ctx).await,
        Status::Reject
    );
    let n422h: usize = client.read(&mut buf).await.unwrap();
    assert!(
        from_utf8(&buf[..n422h])
            .unwrap()
            .starts_with("HTTP/1.1 422 Unprocessable Entity")
    );

    ctx.get_mut_request().set_method(Method::Get);
    let req_422: SubresourceIntegrityRequestHook =
        SubresourceIntegrityRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(req_422.handle(&mut stream, &mut ctx).await, Status::Reject);
    let n422: usize = client.read(&mut buf).await.unwrap();
    assert!(
        from_utf8(&buf[..n422])
            .unwrap()
            .ends_with("Subresource Integrity digest mismatch")
    );
}
