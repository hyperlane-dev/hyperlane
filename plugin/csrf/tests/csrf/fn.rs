use super::*;

fn hex_of(bytes: &[u8]) -> String {
    let mut out: String = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

async fn make_test_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

fn req_with_headers(method: Method, path: &str, headers: &[(&str, &str)]) -> Request {
    let mut req: Request = Request::default();
    req.set_method(method);
    req.set_path(path.to_owned());
    for &(k, v) in headers {
        let _: Option<VecDeque<String>> = req
            .get_mut_headers()
            .insert(k.to_owned(), VecDeque::from([v.to_owned()]));
    }
    req
}

#[test]
fn test_csrf_crypto_fips180_rfc4231_rfc5869_and_constant_time() {
    assert_eq!(
        hex_of(&CsrfPlugin::sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex_of(&CsrfPlugin::sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let pad56: [u8; 56] = [b'a'; 56];
    let pad64: [u8; 64] = [b'b'; 64];
    let d56: [u8; 32] = CsrfPlugin::sha256(&pad56);
    let mut scalar_state: [u32; 8] = SHA256_INIT;
    let mut block0: [u8; 64] = [0u8; 64];
    block0[..56].copy_from_slice(&pad56);
    block0[56] = 0x80;
    sha256_compress_scalar(&mut scalar_state, &block0);
    let mut block1: [u8; 64] = [0u8; 64];
    block1[56..64].copy_from_slice(&(56u64 * 8).to_be_bytes());
    sha256_compress_scalar(&mut scalar_state, &block1);
    assert_eq!(d56, sha256_state_to_bytes(&scalar_state));
    let mut scalar_state2: [u32; 8] = SHA256_INIT;
    sha256_compress_scalar(&mut scalar_state2, &pad64);
    let mut simd_state2: [u32; 8] = SHA256_INIT;
    sha256_compress(&mut simd_state2, &pad64);
    assert_eq!(scalar_state2, simd_state2);

    assert_eq!(
        hex_of(&CsrfPlugin::hmac_sha256(&[0x0bu8; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(
        hex_of(&CsrfPlugin::hmac_sha256(
            b"Jefe",
            b"what do ya want for nothing?"
        )),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(
        hex_of(&CsrfPlugin::hmac_sha256(
            &[0xaau8; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );

    let ikm: [u8; 22] = [0x0bu8; 22];
    let salt: [u8; 13] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    assert_eq!(
        hex_of(&CsrfPlugin::hkdf_sha256(&salt, &ikm, &info)),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    );
    let zero_salt_okm: [u8; 32] = CsrfPlugin::hkdf_sha256(&[], &ikm, &info);
    let explicit_zero_okm: [u8; 32] = CsrfPlugin::hkdf_sha256(&[0u8; 32], &ikm, &info);
    assert_eq!(zero_salt_okm, explicit_zero_okm);

    assert!(CsrfPlugin::constant_time_eq(b"secret", b"secret"));
    assert!(!CsrfPlugin::constant_time_eq(b"secret", b"secreT"));
    assert!(!CsrfPlugin::constant_time_eq(b"secret", b"short"));

    let mixed_hex: [u8; 64] = *b"0123456789abcdefABCDEF01234567890123456789abcdefABCDEF0123456789";
    let decoded_mixed: [u8; 32] = decode_hex_32_stack(&mixed_hex).unwrap();
    assert_eq!(
        encode_hex_32_stack(&decoded_mixed),
        *b"0123456789abcdefabcdef01234567890123456789abcdefabcdef0123456789"
    );
    assert!(decode_hex_32_stack(b"short").is_none());
    let mut bad_hex: [u8; 64] = [b'a'; 64];
    bad_hex[0] = b'z';
    assert!(decode_hex_32_stack(&bad_hex).is_none());
    bad_hex[0] = b'a';
    bad_hex[1] = b'g';
    assert!(decode_hex_32_stack(&bad_hex).is_none());
    bad_hex[1] = b'a';
    bad_hex[20] = b'z';
    assert!(decode_hex_32_stack(&bad_hex).is_none());
    bad_hex[20] = b'a';
    bad_hex[40] = b'z';
    assert!(decode_hex_32_stack(&bad_hex).is_none());
    bad_hex[40] = b'a';
    bad_hex[63] = b'z';
    assert!(decode_hex_32_stack(&bad_hex).is_none());
}

#[test]
fn test_csrf_token_issuance_breach_masking_and_verification() {
    let plugin: CsrfPlugin = CsrfPlugin::new(CsrfConfig::new(b"test-master-secret-key"));
    let other_plugin: CsrfPlugin = CsrfPlugin::new(CsrfConfig::new(b"different-secret-key"));
    let token: String = plugin.issue_token("nonce-123");
    assert!(plugin.verify_token(&token));
    assert!(!other_plugin.verify_token(&token));

    let mask_a: [u8; 32] = [0x5au8; 32];
    let mask_b: [u8; 32] = [0xa5u8; 32];
    let masked_a: String = CsrfPlugin::mask_token(&token, &mask_a).unwrap();
    let masked_b: String = plugin.issue_masked_token("nonce-123", &mask_b);
    assert_ne!(masked_a, masked_b);
    assert_ne!(masked_a, token);
    assert_eq!(
        CsrfPlugin::unmask_token(&masked_a).as_deref(),
        Some(token.as_str())
    );
    assert_eq!(
        CsrfPlugin::unmask_token(&masked_b).as_deref(),
        Some(token.as_str())
    );
    assert_eq!(
        CsrfPlugin::unmask_token(&token).as_deref(),
        Some(token.as_str())
    );
    assert!(plugin.verify_token(&masked_a));
    assert!(plugin.verify_token(&masked_b));
    assert!(plugin.tokens_match(&token, &token));
    assert!(plugin.tokens_match(&token, &masked_a));
    assert!(plugin.tokens_match(&masked_a, &masked_b));

    let token_other_nonce: String = plugin.issue_token("nonce-456");
    assert!(!plugin.tokens_match(&token, &token_other_nonce));
    assert!(!plugin.tokens_match(&token, &other_plugin.issue_token("nonce-123")));
    assert!(!plugin.tokens_match("malformed", &token));
    assert!(!plugin.tokens_match(&token, "malformed"));
    assert!(!plugin.verify_token("nodot"));
    assert!(!plugin.verify_token(".abc"));
    assert!(!plugin.verify_token("nonce.short"));
    assert!(CsrfPlugin::mask_token("bad", &mask_a).is_none());
    assert!(CsrfPlugin::unmask_token("bad").is_none());
    let bad_masked_1: String = format!("nonce.{}{}", "z".repeat(64), "0".repeat(64));
    let bad_masked_2: String = format!("nonce.{}{}", "0".repeat(64), "z".repeat(64));
    assert!(!plugin.verify_token(&bad_masked_1));
    assert!(!plugin.verify_token(&bad_masked_2));

    let rnd1: String = plugin.issue_random_token();
    let rnd2: String = plugin.issue_random_token();
    assert_ne!(rnd1, rnd2);
    assert!(plugin.verify_token(&rnd1));
    assert!(plugin.verify_token(&rnd2));
}

#[test]
fn test_csrf_enums_config_builders_and_helpers() {
    assert_eq!(CsrfSameSite::Strict.as_str(), COOKIE_SAME_SITE_STRICT);
    assert_eq!(CsrfSameSite::Lax.as_str(), COOKIE_SAME_SITE_LAX);
    assert_eq!(CsrfSameSite::None.as_str(), COOKIE_SAME_SITE_NONE);

    for (outcome, allowed, label) in [
        (CsrfOutcome::AllowSafe, true, OUTCOME_ALLOW_SAFE),
        (CsrfOutcome::AllowExempt, true, OUTCOME_ALLOW_EXEMPT),
        (CsrfOutcome::AllowToken, true, OUTCOME_ALLOW_TOKEN),
        (CsrfOutcome::BlockedMissing, false, OUTCOME_BLOCKED_MISSING),
        (
            CsrfOutcome::BlockedMismatch,
            false,
            OUTCOME_BLOCKED_MISMATCH,
        ),
        (CsrfOutcome::BlockedOrigin, false, OUTCOME_BLOCKED_ORIGIN),
    ] {
        assert_eq!(outcome.is_allowed(), allowed);
        assert_eq!(outcome.as_str(), label);
        assert_eq!(outcome.to_string(), label);
    }

    for (m, expected) in [
        (Method::Get, METHOD_BIT_GET),
        (Method::Head, METHOD_BIT_HEAD),
        (Method::Options, METHOD_BIT_OPTIONS),
        (Method::Trace, METHOD_BIT_TRACE),
        (Method::Post, METHOD_BIT_POST),
        (Method::Put, METHOD_BIT_PUT),
        (Method::Delete, METHOD_BIT_DELETE),
        (Method::Patch, METHOD_BIT_PATCH),
        (Method::Connect, METHOD_BIT_CONNECT),
        (Method::Unknown("CUSTOM".to_owned()), 0),
    ] {
        assert_eq!(method_bit(&m), expected);
    }

    let cfg: CsrfConfig = CsrfConfig::new(b"builder-secret")
        .with_mode(CsrfMode::Monitor)
        .with_safe_methods([Method::Get, Method::Head])
        .with_trusted_origins(["https://App.Example.Test", "  "])
        .with_exempt_prefixes(["/webhooks", "/health/", "  "])
        .with_cookie_name("csrf_tok")
        .with_header_name("X-Custom-Csrf")
        .with_form_field_name("csrf_field")
        .with_check_fetch_metadata(false)
        .with_allow_same_site(true)
        .with_check_origin(false)
        .with_check_form_body(false)
        .with_auto_issue_cookie(false)
        .with_cookie_attributes(true, true, CsrfSameSite::Strict, "/app")
        .with_cookie_domain(Some("example.test".to_owned()))
        .with_cookie_max_age_secs(Some(3600))
        .with_reject_response(419, "application/json", b"{\"error\":\"csrf\"}".to_vec());
    let plugin: CsrfPlugin = CsrfPlugin::new(cfg.clone());
    assert_eq!(plugin.get_config(), &cfg);
    let set_cookie: String = plugin.build_set_cookie_header("tok.sig");
    assert_eq!(
        set_cookie,
        "csrf_tok=tok.sig; Path=/app; Domain=example.test; Max-Age=3600; Secure; HttpOnly; SameSite=Strict"
    );

    let minimal_cfg: CsrfConfig = CsrfConfig::new(b"min")
        .with_cookie_attributes(false, false, CsrfSameSite::None, "")
        .with_cookie_domain(Some("bad\r\ndomain".to_owned()))
        .with_reject_response(403, "bad\r\ntype", b"no".to_vec());
    let minimal_plugin: CsrfPlugin = CsrfPlugin::new(minimal_cfg);
    assert_eq!(
        minimal_plugin.build_set_cookie_header("t"),
        "__Host-csrf=t; SameSite=None"
    );
    let bad_path_cfg: CsrfConfig = CsrfConfig::new(b"min2")
        .with_cookie_name("")
        .with_cookie_attributes(false, false, CsrfSameSite::Lax, "bad\r\npath")
        .with_cookie_domain(Some(String::new()));
    let bad_path_plugin: CsrfPlugin = CsrfPlugin::new(bad_path_cfg);
    assert_eq!(
        bad_path_plugin.build_set_cookie_header("t"),
        "=t; SameSite=Lax"
    );
    assert!(!is_valid_cookie_name(""));
    assert!(!is_valid_cookie_name("bad name"));
    assert!(is_valid_header_value("ok\tvalue"));
    assert!(!is_valid_header_value("bad\x7fvalue"));

    assert_eq!(find_cookie_value("", "a", true), None);
    assert_eq!(find_cookie_value("a=1", "a", false), None);
    assert_eq!(find_cookie_value("   ", "a", true), None);
    assert_eq!(find_cookie_value("a = 123 ; b=2", "a", true), Some("123"));
    assert_eq!(find_cookie_value("b=2; a=456", "a", true), Some("456"));
    assert_eq!(find_cookie_value("a_other=1; a=ok", "a", true), Some("ok"));
    assert_eq!(find_cookie_value("a   ; b=1", "a", true), None);
    assert_eq!(find_cookie_value("a=   ; b=1", "a", true), Some(""));
    assert_eq!(find_cookie_value("a=\x01bad", "a", true), None);
    assert_eq!(find_cookie_value("a=ok\x7f", "a", true), None);
    assert_eq!(find_cookie_value("other=1", "a", true), None);
    assert_eq!(
        find_cookie_value("caf\u{00e9}=1; a=val", "a", true),
        Some("val")
    );
    assert_eq!(find_cookie_value("caf\u{00e9}=1; a=\x01", "a", true), None);
    assert_eq!(
        find_cookie_value("caf\u{00e9}=1; a=ok\x7f", "a", true),
        None
    );
    assert_eq!(
        find_cookie_value("caf\u{00e9}=1; noequals; b=2", "a", true),
        None
    );

    let req: Request = req_with_headers(Method::Post, "/", &[("x-custom", "v")]);
    assert_eq!(get_request_header_back_ref(&req, "X-Custom"), Some("v"));
    assert_eq!(get_request_header_back_ref(&req, "missing"), None);
    let long_hdr: String = "X-".repeat(40);
    assert_eq!(get_request_header_back_ref(&req, &long_hdr), None);

    assert_eq!(
        extract_origin_from_referer("https://app.example.test:8443/path?x=1#f"),
        Some("https://app.example.test:8443")
    );
    assert_eq!(
        extract_origin_from_referer("https://app.example.test?q=1"),
        Some("https://app.example.test")
    );
    assert_eq!(
        extract_origin_from_referer("https://app.example.test#frag"),
        Some("https://app.example.test")
    );
    assert_eq!(
        extract_origin_from_referer("https://app.example.test"),
        Some("https://app.example.test")
    );
    assert_eq!(extract_origin_from_referer("://no-scheme"), None);
    assert_eq!(extract_origin_from_referer("https:///no-host"), None);
    assert_eq!(extract_origin_from_referer("not-a-url"), None);

    assert!(origin_matches_host(
        "https://APP.example.test:443",
        "app.example.test:443"
    ));
    assert!(!origin_matches_host("no-scheme", "app.example.test"));
    assert!(!origin_matches_host("https://", "app.example.test"));
    assert!(!origin_matches_host(
        "https://evil.test",
        "app.example.test"
    ));

    let long_origin: String = format!("https://{}.example.test", "a".repeat(260));
    let long_origin_upper: String = format!("HTTPS://{}.EXAMPLE.TEST", "A".repeat(260));
    let mut origin_set: HashSetXxHash3_64<String> =
        HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
    let _: bool = origin_set.insert("https://app.example.test".to_owned());
    let _: bool = origin_set.insert(long_origin.clone());
    assert!(is_trusted_origin(&origin_set, "https://app.example.test"));
    assert!(is_trusted_origin(&origin_set, "HTTPS://APP.EXAMPLE.TEST"));
    assert!(is_trusted_origin(&origin_set, &long_origin_upper));
    assert!(!is_trusted_origin(&origin_set, "https://evil.test"));
    assert!(!is_trusted_origin(
        &HashSetXxHash3_64Factory::hash_set_xx_hash3_64(),
        "https://app.example.test"
    ));

    let prefixes: Vec<String> = vec!["/webhooks".to_owned(), "/public/".to_owned()];
    assert!(is_path_exempt("/webhooks", &prefixes));
    assert!(is_path_exempt("/webhooks/stripe", &prefixes));
    assert!(!is_path_exempt("/webhooks-evil", &prefixes));
    assert!(is_path_exempt("/public/index.html", &prefixes));
    assert!(!is_path_exempt("/private", &prefixes));

    assert_eq!(extract_form_csrf_token(b"", "_csrf"), None);
    assert_eq!(extract_form_csrf_token(b"_csrf=abc", ""), None);
    assert_eq!(
        extract_form_csrf_token(&vec![b'a'; MAX_FORM_SCAN_BYTES + 1], "_csrf"),
        None
    );
    assert_eq!(
        extract_form_csrf_token(b"a=1&_csrf=tok.123&b=2", "_csrf"),
        Some("tok.123")
    );
    assert_eq!(extract_form_csrf_token(b"_csrf=", "_csrf"), None);
    assert_eq!(extract_form_csrf_token(b"_csrf=\xff\xfe", "_csrf"), None);
    assert_eq!(extract_form_csrf_token(b"_csrf_extra=1", "_csrf"), None);
    assert_eq!(extract_form_csrf_token(b"foo=bar", "_csrf"), None);

    assert!(is_form_urlencoded_content_type(
        "application/x-www-form-urlencoded; charset=utf-8"
    ));
    assert!(!is_form_urlencoded_content_type("application/json"));
}

#[test]
fn test_csrf_evaluate_matrix_and_metrics() {
    let plugin: CsrfPlugin =
        CsrfPlugin::new(CsrfConfig::new(b"matrix-secret-key").with_exempt_prefixes(["/webhooks"]));
    let token: String = plugin.issue_token("sess-1");
    let masked: String = CsrfPlugin::mask_token(&token, &[0x42u8; 32]).unwrap();
    let cookie_hdr: String = format!("{DEFAULT_CSRF_COOKIE_NAME}={token}");

    let safe_req: Request = req_with_headers(Method::Get, "/items", &[]);
    assert_eq!(plugin.evaluate(&safe_req), CsrfOutcome::AllowSafe);

    let exempt_req: Request = req_with_headers(Method::Post, "/webhooks/github", &[]);
    assert_eq!(plugin.evaluate(&exempt_req), CsrfOutcome::AllowExempt);

    let valid_hdr_req: Request = req_with_headers(
        Method::Post,
        "/items",
        &[
            (HOST, "app.example.test"),
            (SEC_FETCH_SITE, "same-origin"),
            (ORIGIN, "https://app.example.test"),
            (COOKIE, &cookie_hdr),
            (DEFAULT_CSRF_HEADER_NAME, &masked),
        ],
    );
    assert_eq!(plugin.evaluate(&valid_hdr_req), CsrfOutcome::AllowToken);

    let mut form_req: Request = req_with_headers(
        Method::Post,
        "/submit",
        &[
            (HOST, "app.example.test"),
            (SEC_FETCH_SITE, "none"),
            (REFERER, "https://app.example.test/form"),
            (COOKIE, &cookie_hdr),
            (CONTENT_TYPE, "application/x-www-form-urlencoded"),
        ],
    );
    form_req.set_body(format!("x=1&_csrf={token}").into_bytes());
    assert_eq!(plugin.evaluate(&form_req), CsrfOutcome::AllowToken);

    let mut wrong_ct_req: Request = req_with_headers(
        Method::Post,
        "/submit",
        &[(COOKIE, &cookie_hdr), (CONTENT_TYPE, "application/json")],
    );
    wrong_ct_req.set_body(format!("_csrf={token}").into_bytes());
    assert_eq!(plugin.evaluate(&wrong_ct_req), CsrfOutcome::BlockedMissing);

    let no_cookie_req: Request = req_with_headers(
        Method::Post,
        "/items",
        &[(DEFAULT_CSRF_HEADER_NAME, &token)],
    );
    assert_eq!(plugin.evaluate(&no_cookie_req), CsrfOutcome::BlockedMissing);

    let wrong_cookie_name_req: Request = req_with_headers(
        Method::Post,
        "/items",
        &[(COOKIE, "other=val"), (DEFAULT_CSRF_HEADER_NAME, &token)],
    );
    assert_eq!(
        plugin.evaluate(&wrong_cookie_name_req),
        CsrfOutcome::BlockedMissing
    );

    let no_submitted_req: Request =
        req_with_headers(Method::Post, "/items", &[(COOKIE, &cookie_hdr)]);
    assert_eq!(
        plugin.evaluate(&no_submitted_req),
        CsrfOutcome::BlockedMissing
    );

    let mismatch_req: Request = req_with_headers(
        Method::Post,
        "/items",
        &[
            (COOKIE, &cookie_hdr),
            (DEFAULT_CSRF_HEADER_NAME, &plugin.issue_token("sess-2")),
        ],
    );
    assert_eq!(plugin.evaluate(&mismatch_req), CsrfOutcome::BlockedMismatch);

    let cross_site_req: Request = req_with_headers(
        Method::Post,
        "/items",
        &[(SEC_FETCH_SITE, "cross-site"), (COOKIE, &cookie_hdr)],
    );
    assert_eq!(plugin.evaluate(&cross_site_req), CsrfOutcome::BlockedOrigin);

    let same_site_req: Request = req_with_headers(
        Method::Post,
        "/items",
        &[(SEC_FETCH_SITE, "same-site"), (COOKIE, &cookie_hdr)],
    );
    assert_eq!(plugin.evaluate(&same_site_req), CsrfOutcome::BlockedOrigin);

    let unknown_fetch_req: Request = req_with_headers(
        Method::Post,
        "/items",
        &[(SEC_FETCH_SITE, "unknown-val"), (COOKIE, &cookie_hdr)],
    );
    assert_eq!(
        plugin.evaluate(&unknown_fetch_req),
        CsrfOutcome::BlockedOrigin
    );

    let null_origin_req: Request = req_with_headers(
        Method::Post,
        "/items",
        &[(ORIGIN, "null"), (COOKIE, &cookie_hdr)],
    );
    assert_eq!(
        plugin.evaluate(&null_origin_req),
        CsrfOutcome::BlockedOrigin
    );

    let bad_host_origin_req: Request = req_with_headers(
        Method::Post,
        "/items",
        &[
            (HOST, "app.example.test"),
            (ORIGIN, "https://evil.example.test"),
            (COOKIE, &cookie_hdr),
        ],
    );
    assert_eq!(
        plugin.evaluate(&bad_host_origin_req),
        CsrfOutcome::BlockedOrigin
    );

    let snap: CsrfMetricsSnapshot = plugin.metrics_snapshot();
    assert_eq!(snap.get_allowed_safe(), 1);
    assert_eq!(snap.get_allowed_exempt(), 1);
    assert_eq!(snap.get_allowed_token(), 2);
    assert_eq!(snap.get_blocked_missing(), 4);
    assert_eq!(snap.get_blocked_mismatch(), 1);
    assert_eq!(snap.get_blocked_origin(), 5);
    let mut outcome_ctx: Context = Context::default();
    for outcome in [
        CsrfOutcome::AllowSafe,
        CsrfOutcome::AllowExempt,
        CsrfOutcome::AllowToken,
        CsrfOutcome::BlockedOrigin,
        CsrfOutcome::BlockedMissing,
        CsrfOutcome::BlockedMismatch,
    ] {
        CsrfPlugin::put_outcome(&mut outcome_ctx, outcome);
        assert_eq!(CsrfPlugin::get_outcome(&outcome_ctx), Some(outcome));
    }

    let trusted_plugin: CsrfPlugin = CsrfPlugin::new(
        CsrfConfig::new(b"trusted-secret")
            .with_trusted_origins(["https://partner.example.test"])
            .with_allow_same_site(true)
            .with_check_form_body(false),
    );
    let t_tok: String = trusted_plugin.issue_token("t1");
    let t_cookie: String = format!("{DEFAULT_CSRF_COOKIE_NAME}={t_tok}");
    let trusted_cross_req: Request = req_with_headers(
        Method::Post,
        "/api",
        &[
            (SEC_FETCH_SITE, "cross-site"),
            (ORIGIN, "https://partner.example.test"),
            (COOKIE, &t_cookie),
            (DEFAULT_CSRF_HEADER_NAME, &t_tok),
        ],
    );
    assert_eq!(
        trusted_plugin.evaluate(&trusted_cross_req),
        CsrfOutcome::AllowToken
    );
    let trusted_same_site_req: Request = req_with_headers(
        Method::Post,
        "/api",
        &[
            (SEC_FETCH_SITE, "same-site"),
            (ORIGIN, "https://partner.example.test"),
            (COOKIE, &t_cookie),
            (DEFAULT_CSRF_HEADER_NAME, &t_tok),
        ],
    );
    assert_eq!(
        trusted_plugin.evaluate(&trusted_same_site_req),
        CsrfOutcome::AllowToken
    );
    let untrusted_origin_req: Request = req_with_headers(
        Method::Post,
        "/api",
        &[
            (ORIGIN, "https://untrusted.test"),
            (COOKIE, &t_cookie),
            (DEFAULT_CSRF_HEADER_NAME, &t_tok),
        ],
    );
    assert_eq!(
        trusted_plugin.evaluate(&untrusted_origin_req),
        CsrfOutcome::BlockedOrigin
    );
    let mut disabled_form_req: Request = req_with_headers(
        Method::Post,
        "/api",
        &[
            (COOKIE, &t_cookie),
            (CONTENT_TYPE, "application/x-www-form-urlencoded"),
        ],
    );
    disabled_form_req.set_body(format!("_csrf={t_tok}").into_bytes());
    assert_eq!(
        trusted_plugin.evaluate(&disabled_form_req),
        CsrfOutcome::BlockedMissing
    );

    let strict_same_site_trusted: CsrfPlugin = CsrfPlugin::new(
        CsrfConfig::new(b"strict-ss")
            .with_trusted_origins(["https://sub.example.test"])
            .with_allow_same_site(false),
    );
    let ss_tok: String = strict_same_site_trusted.issue_token("ss");
    let ss_req: Request = req_with_headers(
        Method::Post,
        "/api",
        &[
            (SEC_FETCH_SITE, "same-site"),
            (ORIGIN, "https://sub.example.test"),
            (COOKIE, &format!("{DEFAULT_CSRF_COOKIE_NAME}={ss_tok}")),
            (DEFAULT_CSRF_HEADER_NAME, &ss_tok),
        ],
    );
    assert_eq!(
        strict_same_site_trusted.evaluate(&ss_req),
        CsrfOutcome::AllowToken
    );

    let no_origin_plugin: CsrfPlugin = CsrfPlugin::new(
        CsrfConfig::new(b"no-origin-secret")
            .with_check_fetch_metadata(false)
            .with_check_origin(false),
    );
    let n_tok: String = no_origin_plugin.issue_token("n1");
    let n_req: Request = req_with_headers(
        Method::Post,
        "/api",
        &[
            (SEC_FETCH_SITE, "cross-site"),
            (ORIGIN, "https://evil.test"),
            (COOKIE, &format!("{DEFAULT_CSRF_COOKIE_NAME}={n_tok}")),
            (DEFAULT_CSRF_HEADER_NAME, &n_tok),
        ],
    );
    assert_eq!(no_origin_plugin.evaluate(&n_req), CsrfOutcome::AllowToken);
}

#[tokio::test]
async fn test_csrf_hooks_wire_h1_h2_head_monitor_and_auto_cookie() {
    let (mut stream, mut client): (Stream, TcpStream) = make_test_stream().await;
    let mut uninit_ctx: Context = Context::default();
    assert!(CsrfPlugin::get().is_none());
    assert_eq!(
        CsrfRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let uninit_req_hook: CsrfRequestHook = CsrfRequestHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        uninit_req_hook.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        CsrfResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let uninit_resp_hook: CsrfResponseHook =
        CsrfResponseHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        uninit_resp_hook.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );

    let plugin: &'static CsrfPlugin =
        CsrfPlugin::init(CsrfConfig::new(b"hook-e2e-secret").with_exempt_prefixes(["/exempt"]));
    assert!(CsrfPlugin::get().is_some());

    let mut get_ctx: Context = Context::default();
    get_ctx.get_mut_request().set_method(Method::Get);
    get_ctx.get_mut_request().set_path("/home".to_owned());
    assert_eq!(
        CsrfRequestHook::try_handle_sync(&mut stream, &mut get_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CsrfPlugin::get_outcome(&get_ctx),
        Some(CsrfOutcome::AllowSafe)
    );
    assert_eq!(
        CsrfResponseHook::try_handle_sync(&mut stream, &mut get_ctx),
        Some(Status::Continue)
    );
    assert!(
        get_ctx
            .get_response()
            .get_headers()
            .contains_key(SET_COOKIE)
    );

    let tok: String = plugin.issue_token("sync-tok");
    let cookie_val: String = format!("{DEFAULT_CSRF_COOKIE_NAME}={tok}");
    let mut post_ok_ctx: Context = Context::default();
    post_ok_ctx.set_request(req_with_headers(
        Method::Post,
        "/submit",
        &[(COOKIE, &cookie_val), (DEFAULT_CSRF_HEADER_NAME, &tok)],
    ));
    assert_eq!(
        CsrfRequestHook::try_handle_sync(&mut stream, &mut post_ok_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CsrfPlugin::get_outcome(&post_ok_ctx),
        Some(CsrfOutcome::AllowToken)
    );
    let resp_hook_ok: CsrfResponseHook = CsrfResponseHook::new(&mut stream, &mut post_ok_ctx).await;
    assert_eq!(
        resp_hook_ok.handle(&mut stream, &mut post_ok_ctx).await,
        Status::Continue
    );
    assert!(
        !post_ok_ctx
            .get_response()
            .get_headers()
            .contains_key(SET_COOKIE)
    );

    let mut post_direct_ok_ctx: Context = Context::default();
    post_direct_ok_ctx.set_request(req_with_headers(
        Method::Post,
        "/submit",
        &[(COOKIE, &cookie_val), (DEFAULT_CSRF_HEADER_NAME, &tok)],
    ));
    let direct_ok_hook: CsrfRequestHook =
        CsrfRequestHook::new(&mut stream, &mut post_direct_ok_ctx).await;
    assert_eq!(
        direct_ok_hook
            .handle(&mut stream, &mut post_direct_ok_ctx)
            .await,
        Status::Continue
    );

    let mut safe_direct_ctx: Context = Context::default();
    safe_direct_ctx.set_request(req_with_headers(
        Method::Get,
        "/ok",
        &[(COOKIE, &cookie_val)],
    ));
    let safe_direct_hook: CsrfRequestHook =
        CsrfRequestHook::new(&mut stream, &mut safe_direct_ctx).await;
    assert_eq!(
        safe_direct_hook
            .handle(&mut stream, &mut safe_direct_ctx)
            .await,
        Status::Continue
    );
    assert_eq!(
        CsrfResponseHook::try_handle_sync(&mut stream, &mut safe_direct_ctx),
        Some(Status::Continue)
    );
    assert!(
        !safe_direct_ctx
            .get_response()
            .get_headers()
            .contains_key(SET_COOKIE)
    );

    let mut blocked_h1_ctx: Context = Context::default();
    blocked_h1_ctx.set_request(req_with_headers(Method::Post, "/protected", &[]));
    blocked_h1_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1);
    assert_eq!(
        CsrfRequestHook::try_handle_sync(&mut stream, &mut blocked_h1_ctx),
        None
    );
    let blocked_h1_hook: CsrfRequestHook =
        CsrfRequestHook::new(&mut stream, &mut blocked_h1_ctx).await;
    assert_eq!(
        blocked_h1_hook
            .handle(&mut stream, &mut blocked_h1_ctx)
            .await,
        Status::Reject
    );
    let mut wire_buf: [u8; 256] = [0u8; 256];
    let n: usize = client.read(&mut wire_buf).await.unwrap();
    let wire_str: &str = from_utf8(&wire_buf[..n]).unwrap();
    assert!(wire_str.starts_with("HTTP/1.1 403 "));
    assert!(wire_str.contains("CSRF validation failed"));

    let mut blocked_h2_ctx: Context = Context::default();
    blocked_h2_ctx.set_request(req_with_headers(Method::Post, "/protected", &[]));
    blocked_h2_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2);
    let blocked_h2_hook: CsrfRequestHook =
        CsrfRequestHook::new(&mut stream, &mut blocked_h2_ctx).await;
    assert_eq!(
        blocked_h2_hook
            .handle(&mut stream, &mut blocked_h2_ctx)
            .await,
        Status::Reject
    );
    assert_eq!(blocked_h2_ctx.get_response().get_status_code(), 403);

    let mut blocked_head_ctx: Context = Context::default();
    blocked_head_ctx.set_request(req_with_headers(Method::Head, "/protected", &[]));
    blocked_head_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1);
    plugin.send_reject(&mut stream, &mut blocked_head_ctx).await;
    assert_eq!(blocked_head_ctx.get_response().get_status_code(), 403);

    let monitor_plugin: CsrfPlugin = CsrfPlugin::new(
        CsrfConfig::new(b"monitor-secret")
            .with_mode(CsrfMode::Monitor)
            .with_auto_issue_cookie(false),
    );
    let mut mon_ctx: Context = Context::default();
    mon_ctx.set_request(req_with_headers(Method::Post, "/monitor", &[]));
    assert_eq!(
        monitor_plugin.handle_request_sync(&mut mon_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        monitor_plugin
            .handle_request_async(&mut stream, &mut mon_ctx)
            .await,
        Status::Continue
    );
    monitor_plugin.maybe_issue_cookie(&mut mon_ctx);
    assert!(
        !mon_ctx
            .get_response()
            .get_headers()
            .contains_key(SET_COOKIE)
    );

    let invalid_cookie_plugin: CsrfPlugin =
        CsrfPlugin::new(CsrfConfig::new(b"inv").with_cookie_name("bad name"));
    let mut inv_ctx: Context = Context::default();
    invalid_cookie_plugin.maybe_issue_cookie(&mut inv_ctx);
    assert!(
        !inv_ctx
            .get_response()
            .get_headers()
            .contains_key(SET_COOKIE)
    );

    let mut empty_attr_ctx: Context = Context::default();
    assert!(!take_csrf_reject_pending(&mut empty_attr_ctx));
    assert_eq!(
        find_cookie_value(
            "a=1; b=2; csrf_token=tok1234567890abcdef",
            "csrf_token",
            true
        ),
        Some("tok1234567890abcdef")
    );
    assert!(has_ascii_uppercase_simd(b"shortA"));
    assert!(has_ascii_uppercase_simd(b"0123456789abcdefZtail"));
    assert!(!has_ascii_uppercase_simd(b"0123456789abcdeflower"));
    assert_eq!(find_byte_simd(b"0123456789abcdef&k=v", b'&'), 16);
    assert_eq!(find_byte_simd(b"0123456789abcdef0123", b'&'), 20);
    mark_csrf_cookie_valid(&mut empty_attr_ctx);
    mark_csrf_cookie_valid(&mut empty_attr_ctx);
    assert!(has_csrf_cookie_valid(&empty_attr_ctx));
    drop(stream);
    drop(client);
}

#[test]
fn test_csrf_wave15_large_maps_and_prefilter_edges() {
    let mut big_req: Request = Request::default();
    for i in 0..24usize {
        let _: Option<VecDeque<String>> = big_req
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from([format!("v-{i}")]));
    }
    let _: Option<VecDeque<String>> = big_req.get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from([concat!("https:", "/", "/", "app.test").to_owned()]),
    );
    let _: Option<VecDeque<String>> = big_req.get_mut_headers().insert(
        "x-custom-hdr".to_owned(),
        VecDeque::from(["tok".to_owned()]),
    );
    assert_eq!(get_request_header_back_ref(&big_req, "x-h-2"), Some("v-2"));
    assert_eq!(
        get_request_header_back_ref(&big_req, "X-Custom-Hdr"),
        Some("tok")
    );
    assert_eq!(get_request_header_back_ref(&big_req, "x-missing"), None);
    let long_hdr_name: String = format!("X-{}", "A".repeat(70));
    assert_eq!(get_request_header_back_ref(&big_req, &long_hdr_name), None);
    let extracted_big: CsrfRequestHeaders<'_> =
        extract_csrf_request_headers(&big_req, "x-custom-hdr");
    assert_eq!(
        extracted_big.origin,
        Some(concat!("https:", "/", "/", "app.test"))
    );
    assert_eq!(extracted_big.token_header, Some("tok"));

    let mut small_req: Request = Request::default();
    let _: Option<VecDeque<String>> = small_req
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = small_req
        .get_mut_headers()
        .insert("x-unrelated".to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> = small_req
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from(["   ".to_owned()]));
    let _: Option<VecDeque<String>> = small_req.get_mut_headers().insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["text/plain".to_owned()]),
    );
    let extracted_small: CsrfRequestHeaders<'_> =
        extract_csrf_request_headers(&small_req, "x-csrf-token");
    assert!(extracted_small.origin.is_none());
    assert_eq!(extracted_small.content_type, Some("text/plain"));

    let (root_mask, has_root): ([u64; 4], bool) = build_exempt_mask(&["/".to_owned()]);
    assert!(has_root);
    assert!(exempt_mask_may_match("/any", &root_mask, has_root));
    let (mask, no_root): ([u64; 4], bool) = build_exempt_mask(&["/webhooks".to_owned()]);
    assert!(!no_root);
    assert!(!exempt_mask_may_match("/", &mask, no_root));
    assert!(!exempt_mask_may_match("/api", &mask, no_root));

    let mut cfg: CsrfConfig = CsrfConfig::new(b"secret-wave15");
    cfg.set_exempt_prefixes(vec!["/webhooks".to_owned()]);
    let plugin: CsrfPlugin = CsrfPlugin::new(cfg);
    let mut post_req: Request = Request::default();
    post_req.set_method(Method::Post);
    post_req.set_path("/api/items".to_owned());
    assert_eq!(plugin.evaluate(&post_req), CsrfOutcome::BlockedMissing);
    post_req.set_path("/w_other".to_owned());
    assert_eq!(plugin.evaluate(&post_req), CsrfOutcome::BlockedMissing);

    let mut empty_ctx: Context = Context::default();
    assert!(CsrfPlugin::get_outcome(&empty_ctx).is_none());
    empty_ctx.set_attribute("unrelated", 1u8);
    assert!(CsrfPlugin::get_outcome(&empty_ctx).is_none());
    CsrfPlugin::put_outcome(&mut empty_ctx, CsrfOutcome::AllowSafe);
    CsrfPlugin::put_outcome(&mut empty_ctx, CsrfOutcome::AllowToken);
    assert_eq!(
        CsrfPlugin::get_outcome(&empty_ctx),
        Some(CsrfOutcome::AllowToken)
    );

    let mut big_ctx: Context = Context::default();
    for i in 0..24usize {
        big_ctx.set_attribute(format!("k{i}"), i);
    }
    assert!(CsrfPlugin::get_outcome(&big_ctx).is_none());
    CsrfPlugin::put_outcome(&mut big_ctx, CsrfOutcome::BlockedOrigin);
    CsrfPlugin::put_outcome(&mut big_ctx, CsrfOutcome::AllowExempt);
    assert_eq!(
        CsrfPlugin::get_outcome(&big_ctx),
        Some(CsrfOutcome::AllowExempt)
    );

    let pre: HmacSha256Key = precompute_hmac_sha256_key(b"wave16-hmac-secret");
    let long_msg: [u8; 70] = [b'a'; 70];
    let pad_msg: [u8; 60] = [b'b'; 60];
    assert_eq!(
        hmac_sha256_with_key(&pre, &long_msg),
        CsrfPlugin::hmac_sha256(b"wave16-hmac-secret", &long_msg)
    );
    assert_eq!(
        hmac_sha256_with_key(&pre, &pad_msg),
        CsrfPlugin::hmac_sha256(b"wave16-hmac-secret", &pad_msg)
    );

    let bad_second_half: String = format!("n.{}{}", "0".repeat(64), "z".repeat(64));
    assert!(parse_and_unmask_token(&bad_second_half).is_none());

    let mut many_origins: Vec<String> = Vec::new();
    for i in 0..10usize {
        many_origins.push(format!("{}o{i}.example.com", concat!("https:", "/", "/")));
    }
    let big_orig_plugin: CsrfPlugin =
        CsrfPlugin::new(CsrfConfig::new(b"orig-secret").with_trusted_origins(many_origins));
    let mut big_orig_req: Request = req_with_headers(
        Method::Post,
        "/submit",
        &[
            (ORIGIN, concat!("https:", "/", "/", "o5.example.com")),
            (SEC_FETCH_SITE, "cross-site"),
        ],
    );
    assert_eq!(
        big_orig_plugin.evaluate(&big_orig_req),
        CsrfOutcome::BlockedMissing
    );
    let small_orig_plugin: CsrfPlugin =
        CsrfPlugin::new(CsrfConfig::new(b"orig-secret").with_trusted_origins([
            concat!("https:", "/", "/", "a.io"),
            concat!("https:", "/", "/", "app.example.com"),
        ]));
    let _: Option<VecDeque<String>> = big_orig_req.get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from([concat!("https:", "/", "/", "app.example.com").to_owned()]),
    );
    assert_eq!(
        small_orig_plugin.evaluate(&big_orig_req),
        CsrfOutcome::BlockedMissing
    );
    let _: Option<VecDeque<String>> = big_orig_req.get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from([concat!("https:", "/", "/", "bad.example.com").to_owned()]),
    );
    assert_eq!(
        small_orig_plugin.evaluate(&big_orig_req),
        CsrfOutcome::BlockedOrigin
    );
    let _: Option<VecDeque<String>> = big_orig_req.get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from([concat!("https:", "/", "/", "short.io").to_owned()]),
    );
    assert_eq!(
        small_orig_plugin.evaluate(&big_orig_req),
        CsrfOutcome::BlockedOrigin
    );

    assert!(has_ctl_byte_simd(b"0123456789abcdef\x01tail"));
    assert!(has_ctl_byte_simd(b"01234567\x0189abcdef0123456789abcdef"));
    assert!(has_ctl_byte_simd(b"0123456789abcdef\x7f"));
    assert!(!has_ctl_byte_simd(b"0123456789abcdef0123456789abcdef"));
    assert!(CsrfPlugin::constant_time_eq(&[1u8; 32], &[1u8; 32]));
    assert!(!CsrfPlugin::constant_time_eq(&[1u8; 32], &[2u8; 32]));
    let bad_unmasked: String = format!("nonce.{}", "z".repeat(64));
    assert!(parse_and_unmask_token(&bad_unmasked).is_none());
    let no_dot_long: String = "a".repeat(135);
    assert!(parse_and_unmask_token(&no_dot_long).is_none());
    let extra_dot_nonce: String = format!("a.b.{}", "0".repeat(64));
    assert!(parse_and_unmask_token(&extra_dot_nonce).is_none());

    assert_eq!(
        find_cookie_value("\u{00A0}__Host-csrf=tok1", "__Host-csrf", true),
        Some("tok1")
    );
    assert_eq!(
        find_cookie_value("__Host-csrf\u{00A0}=tok2", "__Host-csrf", true),
        Some("tok2")
    );
    assert_eq!(
        find_cookie_value("__Host-csrf=\u{00A0}tok3", "__Host-csrf", true),
        Some("tok3")
    );
    assert_eq!(
        find_cookie_value("__Host-csrf=tok4\u{00A0}", "__Host-csrf", true),
        Some("tok4")
    );
    assert_eq!(
        find_cookie_value(
            "\u{00A0}noeq; other=1; __Host-csrf=\u{00A0}bad\x01val",
            "__Host-csrf",
            true
        ),
        None
    );

    let mut dummy_len_req: Request = req_with_headers(
        Method::Post,
        "/submit",
        &[
            ("x-44", "1"),
            ("x-6666", "1"),
            ("x-77777", "1"),
            ("x-1234567890", "1"),
            ("x-123456789012", "1"),
            (SEC_FETCH_SITE, "xxxx"),
        ],
    );
    assert_eq!(
        small_orig_plugin.evaluate(&dummy_len_req),
        CsrfOutcome::BlockedOrigin
    );
    let _: Option<VecDeque<String>> = dummy_len_req.get_mut_headers().insert(
        SEC_FETCH_SITE.to_owned(),
        VecDeque::from(["xxxxxxxxx".to_owned()]),
    );
    assert_eq!(
        small_orig_plugin.evaluate(&dummy_len_req),
        CsrfOutcome::BlockedOrigin
    );
    let _: Option<VecDeque<String>> = dummy_len_req.get_mut_headers().insert(
        SEC_FETCH_SITE.to_owned(),
        VecDeque::from(["xxxxxxxxxx".to_owned()]),
    );
    assert_eq!(
        small_orig_plugin.evaluate(&dummy_len_req),
        CsrfOutcome::BlockedOrigin
    );
}
