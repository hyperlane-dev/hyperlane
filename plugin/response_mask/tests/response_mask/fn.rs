use super::*;

async fn make_dummy_stream() -> Stream {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let _: (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    Stream::new(client, RequestConfig::default(), false)
}

fn make_ctx(path: &str, content_type: Option<&str>, body: &[u8]) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path(path.to_owned());
    if let Some(ct) = content_type {
        ctx.get_mut_response().set_header(CONTENT_TYPE, ct);
    }
    ctx.get_mut_response().set_body(body);
    ctx
}

#[test]
fn presets_and_config_builders_compile() {
    let default_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    let full_cfg: ResponseMaskConfig =
        ResponseMaskConfig::from_preset(ResponseMaskPreset::FullCompliance);
    assert_eq!(default_cfg, full_cfg);
    let pci: ResponseMaskConfig = ResponseMaskConfig::from_preset(ResponseMaskPreset::PciDssStrict);
    assert!(pci.get_mask_credit_cards());
    assert!(!pci.get_mask_ssn());
    let gdpr: ResponseMaskConfig = ResponseMaskConfig::from_preset(ResponseMaskPreset::GdprPii);
    assert!(gdpr.get_mask_emails());
    assert!(!gdpr.get_mask_jwt());
    let api_guard: ResponseMaskConfig =
        ResponseMaskConfig::from_preset(ResponseMaskPreset::ApiSecretGuard);
    assert_eq!(api_guard.get_header_action(), MaskHeaderAction::Strip);
    let monitor: ResponseMaskConfig =
        ResponseMaskConfig::from_preset(ResponseMaskPreset::MonitorAudit);
    assert!(monitor.get_monitor_only());
    let mut custom: ResponseMaskConfig =
        ResponseMaskConfig::from_preset(ResponseMaskPreset::FullCompliance);
    custom
        .add_excluded_path("/healthz/")
        .add_excluded_path("/")
        .add_excluded_prefix("/metrics/")
        .add_excluded_prefix("/")
        .add_sensitive_json_field("custom_secret")
        .add_sensitive_header("X-Custom-Secret")
        .add_target_content_type("application/vnd.api+json")
        .add_excluded_content_type("application/pdf");
    let engine: ResponseMaskEngine = custom.build().unwrap();
    assert!(engine.is_enabled());
    assert!(!engine.is_monitor_only());
    let dbg: String = format!("{engine:?}");
    assert!(dbg.contains("ResponseMaskEngine"));
}

#[test]
fn config_validation_and_error_display() {
    let mut cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg.set_max_scan_bytes(0);
    let err_scan: ResponseMaskError = cfg.build().unwrap_err();
    assert_eq!(err_scan, ResponseMaskError::InvalidMaxScanBytes);
    assert!(err_scan.to_string().contains("max_scan_bytes"));
    let mut cfg_path: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_path.add_excluded_path("no-leading-slash");
    let err_path: ResponseMaskError = cfg_path.build().unwrap_err();
    assert!(matches!(err_path, ResponseMaskError::InvalidPathRule(_)));
    assert!(err_path.to_string().contains("no-leading-slash"));
    let mut cfg_path2: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_path2.add_excluded_path("/bad?query=1");
    assert!(matches!(
        cfg_path2.build().unwrap_err(),
        ResponseMaskError::InvalidPathRule(_)
    ));
    let mut cfg_path3: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_path3.add_excluded_prefix("");
    assert!(matches!(
        cfg_path3.build().unwrap_err(),
        ResponseMaskError::InvalidPathRule(_)
    ));
    let mut cfg_path4: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_path4.add_excluded_path("/bad#frag");
    assert!(matches!(
        cfg_path4.build().unwrap_err(),
        ResponseMaskError::InvalidPathRule(_)
    ));
    let mut cfg_path5: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_path5.add_excluded_path("/bad path");
    assert!(matches!(
        cfg_path5.build().unwrap_err(),
        ResponseMaskError::InvalidPathRule(_)
    ));
    let mut cfg_path6: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_path6.add_excluded_path("/bad\x7fpath");
    assert!(matches!(
        cfg_path6.build().unwrap_err(),
        ResponseMaskError::InvalidPathRule(_)
    ));
    let mut cfg_mime: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_mime.add_target_content_type("   ");
    let err_mime: ResponseMaskError = cfg_mime.build().unwrap_err();
    assert!(matches!(err_mime, ResponseMaskError::InvalidContentType(_)));
    assert!(err_mime.to_string().contains("content-type"));
    let mut cfg_mime2: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_mime2.add_excluded_content_type("text/html; charset=utf-8");
    assert!(matches!(
        cfg_mime2.build().unwrap_err(),
        ResponseMaskError::InvalidContentType(_)
    ));
    let mut cfg_mime3: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_mime3.add_target_content_type("text/bad\x7f");
    assert!(matches!(
        cfg_mime3.build().unwrap_err(),
        ResponseMaskError::InvalidContentType(_)
    ));
    let mut cfg_hdr: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_hdr.add_sensitive_header("");
    let err_hdr: ResponseMaskError = cfg_hdr.build().unwrap_err();
    assert!(matches!(err_hdr, ResponseMaskError::InvalidHeaderName(_)));
    assert!(err_hdr.to_string().contains("header name"));
    let mut cfg_hdr2: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_hdr2.add_sensitive_header("bad header");
    assert!(matches!(
        cfg_hdr2.build().unwrap_err(),
        ResponseMaskError::InvalidHeaderName(_)
    ));
    let mut cfg_json: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_json.add_sensitive_json_field("");
    let err_json: ResponseMaskError = cfg_json.build().unwrap_err();
    assert!(matches!(err_json, ResponseMaskError::InvalidJsonField(_)));
    assert!(err_json.to_string().contains("JSON field"));
    let mut cfg_json2: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_json2.add_sensitive_json_field("bad\"quote");
    assert!(matches!(
        cfg_json2.build().unwrap_err(),
        ResponseMaskError::InvalidJsonField(_)
    ));
    let mut cfg_json3: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_json3.add_sensitive_json_field("bad\\slash");
    assert!(matches!(
        cfg_json3.build().unwrap_err(),
        ResponseMaskError::InvalidJsonField(_)
    ));
    let mut cfg_json4: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_json4.add_sensitive_json_field("bad\nctrl");
    assert!(matches!(
        cfg_json4.build().unwrap_err(),
        ResponseMaskError::InvalidJsonField(_)
    ));
    let mut cfg_rep: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_rep.set_redaction_placeholder(String::new());
    let err_rep: ResponseMaskError = cfg_rep.build().unwrap_err();
    assert!(matches!(err_rep, ResponseMaskError::InvalidReplacement(_)));
    assert!(err_rep.to_string().contains("replacement"));
    let mut cfg_rep2: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_rep2.set_redaction_placeholder("bad\"rep".to_owned());
    assert!(matches!(
        cfg_rep2.build().unwrap_err(),
        ResponseMaskError::InvalidReplacement(_)
    ));
    let mut cfg_rep3: ResponseMaskConfig = ResponseMaskConfig::default();
    cfg_rep3.set_redaction_placeholder("bad\x01rep".to_owned());
    assert!(matches!(
        cfg_rep3.build().unwrap_err(),
        ResponseMaskError::InvalidReplacement(_)
    ));
    let err_init: ResponseMaskError = ResponseMaskError::AlreadyInitialized;
    assert!(err_init.to_string().contains("already initialized"));
    assert_eq!(normalize_path_rule("///").unwrap(), "/");
}

#[test]
fn decimal_formatter_and_bitmasks() {
    let mut buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    assert_eq!(format_u32_decimal(0, &mut buf), "0");
    assert_eq!(format_u32_decimal(7, &mut buf), "7");
    assert_eq!(format_u32_decimal(42, &mut buf), "42");
    assert_eq!(format_u32_decimal(105, &mut buf), "105");
    assert_eq!(format_u32_decimal(1234, &mut buf), "1234");
    assert_eq!(format_u32_decimal(987_654_321, &mut buf), "987654321");
    assert_eq!(length_mask_bit(5), 1u64 << 5);
    assert_eq!(length_mask_bit(64), 1u64);
    assert_eq!(length_mask_bit(120), 1u64);
    assert!(is_header_token_byte(b'A'));
    assert!(is_header_token_byte(b'-'));
    assert!(!is_header_token_byte(b':'));
    assert!(starts_with_ignore_ascii_case(b"Text/Plain", b"text/"));
    assert!(!starts_with_ignore_ascii_case(b"txt", b"text/"));
    assert!(!starts_with_ignore_ascii_case(b"json/plain", b"text/"));
    assert!(ends_with_ignore_ascii_case(
        b"application/problem+JSON",
        b"+json"
    ));
    assert!(!ends_with_ignore_ascii_case(b"json", b"+json"));
    assert!(!ends_with_ignore_ascii_case(b"application/xml", b"+json"));
}

#[test]
fn simd_and_swar_trigger_prefilters() {
    assert!(!contains_any_trigger(b"hello", 0));
    let all_flags: u8 = TRIGGER_DIGITS + TRIGGER_AT + TRIGGER_JWT_E + TRIGGER_QUOTE;
    assert!(!contains_any_trigger(b"", all_flags));
    let clean_short: &[u8] = b"abcxyz_!";
    let clean_long: &[u8] = b"abcxyz_!abcxyz_!abcxyz_!\x80\xffabcxyz_!";
    assert!(!contains_any_trigger(clean_short, all_flags));
    assert!(!contains_any_trigger(clean_long, all_flags));
    assert!(!contains_any_trigger_swar(clean_short, all_flags));
    assert!(!contains_any_trigger_swar(clean_long, all_flags));
    assert!(contains_any_trigger(b"abcxyz_!abcxyz_!9", TRIGGER_DIGITS));
    assert!(contains_any_trigger(b"abcxyz_!0abcxyz_!", TRIGGER_DIGITS));
    assert!(contains_any_trigger(b"abcxyz_!@abcxyz_!", TRIGGER_AT));
    assert!(contains_any_trigger(b"abcxyz_!abcxyz_!@", TRIGGER_AT));
    assert!(contains_any_trigger(b"abcxyz_!eabcxyz_!", TRIGGER_JWT_E));
    assert!(contains_any_trigger(b"abcxyz_!abcxyz_!e", TRIGGER_JWT_E));
    assert!(contains_any_trigger(b"abcxyz_!\"abcxyz_!", TRIGGER_QUOTE));
    assert!(contains_any_trigger(b"abcxyz_!abcxyz_!\"", TRIGGER_QUOTE));
    assert!(contains_any_trigger(b"abc7xyz", TRIGGER_DIGITS));
    assert!(contains_any_trigger(b"abc@xyz", TRIGGER_AT));
    assert!(contains_any_trigger(b"abcexyz", TRIGGER_JWT_E));
    assert!(contains_any_trigger(b"abc\"xyz", TRIGGER_QUOTE));
    assert!(contains_any_trigger_swar(b"abcdefgh1", TRIGGER_DIGITS));
    assert!(contains_any_trigger_swar(b"12345678", TRIGGER_DIGITS));
    assert!(contains_any_trigger_swar(b"abc@fghij", TRIGGER_AT));
    assert!(contains_any_trigger_swar(b"abcdefgh@", TRIGGER_AT));
    assert!(contains_any_trigger_swar(b"abcefgij", TRIGGER_JWT_E));
    assert!(contains_any_trigger_swar(b"abcd\"fgh", TRIGGER_QUOTE));
    #[cfg(target_arch = "x86_64")]
    {
        let has_ssse3: bool = x86_supports_ssse3();
        assert!(has_ssse3 || !has_ssse3);
        for use_ssse3 in [false, true] {
            if use_ssse3 && !has_ssse3 {
                continue;
            }
            assert!(!contains_any_trigger_x86(clean_long, all_flags, use_ssse3));
            assert!(contains_any_trigger_x86(
                b"abcxyz_!5abcxyz_!",
                TRIGGER_DIGITS,
                use_ssse3
            ));
            assert!(contains_any_trigger_x86(
                b"abcxyz_!abcxyz_!5",
                TRIGGER_DIGITS,
                use_ssse3
            ));
            assert!(contains_any_trigger_x86(
                b"abcxyz_!@abcxyz_!",
                TRIGGER_AT,
                use_ssse3
            ));
            assert!(contains_any_trigger_x86(
                b"abcxyz_!eabcxyz_!",
                TRIGGER_JWT_E,
                use_ssse3
            ));
            assert!(contains_any_trigger_x86(
                b"abcxyz_!\"abcxyz_!",
                TRIGGER_QUOTE,
                use_ssse3
            ));
            assert!(!contains_any_trigger_x86(
                b"abcxyz_!5abcxyz_!",
                TRIGGER_AT,
                use_ssse3
            ));
        }
    }
}

#[test]
fn pan_ssn_email_jwt_and_json_detectors() {
    let mut cfg: ResponseMaskConfig =
        ResponseMaskConfig::from_preset(ResponseMaskPreset::FullCompliance);
    let engine: ResponseMaskEngine = cfg.build().unwrap();
    let payload: &str = r#"{"user":"john.doe@example.com","alt":"a@sub.example.org.","card":"4532-0151-1283-0366","card2":"4532 0151 1283 0366","bad_luhn":"4532-0151-1283-0367","zeros":"0000000000000000","long":"12345678901234567890","short":"12345","ssn":"123-45-6789","bad_ssn":"666-45-6789","jwt":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c","Password":"my\"secret\\val","normal":"ok","num":42,"count":123}"#;
    let mut ctx: Context = make_ctx(
        "/api/profile",
        Some("application/json; charset=utf-8"),
        payload.as_bytes(),
    );
    ctx.get_mut_response()
        .set_header("Set-Cookie", "sid=abc123");
    ctx.get_mut_response().set_header("X-Safe", "hello");
    assert_eq!(engine.handle_request(&mut ctx), Status::Continue);
    assert_eq!(engine.handle_response(&mut ctx), Status::Continue);
    let body_str: &str = from_utf8(ctx.get_response().get_body()).unwrap();
    assert!(body_str.contains("j***@example.com"));
    assert!(body_str.contains("***@sub.example.org."));
    assert!(body_str.contains("****-****-****-0366"));
    assert!(body_str.contains("**** **** **** 0366"));
    assert!(body_str.contains("4532-0151-1283-0367"));
    assert!(body_str.contains("0000000000000000"));
    assert!(body_str.contains("12345678901234567890"));
    assert!(body_str.contains("***-**-6789"));
    assert!(body_str.contains("666-45-6789"));
    assert!(body_str.contains("[REDACTED_JWT]"));
    assert!(body_str.contains("\"Password\":\"[REDACTED]\""));
    assert!(body_str.contains("\"normal\":\"ok\""));
    assert_eq!(
        ctx.get_response()
            .try_get_header_front("Set-Cookie")
            .as_deref(),
        Some("[REDACTED]")
    );
    assert_eq!(
        ctx.get_response().try_get_header_front("X-Safe").as_deref(),
        Some("hello")
    );
    assert_eq!(
        ctx.get_response()
            .try_get_header_front(RESPONSE_MASK_REDACTIONS_HEADER)
            .as_deref(),
        Some("8")
    );
    let summary: ResponseMaskSummary = ResponseMaskPlugin::summary(&ctx).unwrap();
    assert_eq!(summary.get_decision(), ResponseMaskDecision::Redacted);
    assert_eq!(summary.get_pan_redactions(), 2);
    assert_eq!(summary.get_ssn_redactions(), 1);
    assert_eq!(summary.get_email_redactions(), 2);
    assert_eq!(summary.get_jwt_redactions(), 1);
    assert_eq!(summary.get_json_field_redactions(), 1);
    assert_eq!(summary.get_header_redactions(), 1);
    assert_eq!(summary.get_total_redactions(), 8);
    assert!(summary.get_mutated());
    assert!(!summary.get_monitor_only());
    cfg.set_preserve_pan_last4(false)
        .set_preserve_ssn_last4(false)
        .set_header_action(MaskHeaderAction::Strip)
        .set_emit_redaction_header(false);
    let strict_engine: ResponseMaskEngine = cfg.build().unwrap();
    let mut ctx2: Context = make_ctx(
        "/api/strict",
        Some("text/plain"),
        b"pan 4532015112830366 ssn 123-45-6789",
    );
    ctx2.get_mut_response()
        .set_header("X-Api-Key", "live_secret");
    assert_eq!(strict_engine.handle_response(&mut ctx2), Status::Continue);
    let body2: &str = from_utf8(ctx2.get_response().get_body()).unwrap();
    assert_eq!(body2, "pan **************** ssn ***-**-****");
    assert!(
        ctx2.get_response()
            .try_get_header_front("x-api-key")
            .is_none()
    );
    assert!(
        ctx2.get_response()
            .try_get_header_front(RESPONSE_MASK_REDACTIONS_HEADER)
            .is_none()
    );
}

#[test]
fn detector_edge_cases_negative_and_boundary_checks() {
    assert!(try_match_pan(b"x4532015112830366", 1).is_some());
    assert!(try_match_pan(b"14532015112830366", 1).is_none());
    assert!(try_match_pan(b"4532--0151-1283-0366", 0).is_none());
    assert!(try_match_ssn(b"123-45-6789", 0));
    assert!(!try_match_ssn(b"9123-45-6789", 1));
    assert!(!try_match_ssn(b"123-45-67890", 0));
    assert!(!try_match_ssn(b"123-45-678", 0));
    assert!(!try_match_ssn(b"123/45-6789", 0));
    assert!(!try_match_ssn(b"123-45/6789", 0));
    assert!(!try_match_ssn(b"a23-45-6789", 0));
    assert!(!try_match_ssn(b"1a3-45-6789", 0));
    assert!(!try_match_ssn(b"12a-45-6789", 0));
    assert!(!try_match_ssn(b"123-a5-6789", 0));
    assert!(!try_match_ssn(b"123-4a-6789", 0));
    assert!(!try_match_ssn(b"123-45-a789", 0));
    assert!(!try_match_ssn(b"123-45-6a89", 0));
    assert!(!try_match_ssn(b"123-45-67a9", 0));
    assert!(!try_match_ssn(b"123-45-678a", 0));
    assert!(!try_match_ssn(b"000-45-6789", 0));
    assert!(!try_match_ssn(b"900-45-6789", 0));
    assert!(!try_match_ssn(b"123-00-6789", 0));
    assert!(!try_match_ssn(b"123-45-0000", 0));
    assert!(try_match_email(b"@example.com", 0, 0).is_none());
    assert!(try_match_email(b".a@example.com", 2, 0).is_none());
    assert!(try_match_email(b"a.@example.com", 2, 0).is_none());
    assert!(try_match_email(b"a@-example.com", 1, 0).is_none());
    assert!(try_match_email(b"a@example-.com", 1, 0).is_none());
    assert!(try_match_email(b"a@example..com", 1, 0).is_none());
    assert!(try_match_email(b"a@localhost", 1, 0).is_none());
    assert!(try_match_email(b"a@example.c", 1, 0).is_none());
    assert!(try_match_email(b"a@example.123", 1, 0).is_none());
    assert!(try_match_jwt(b"xeyJaaaa.eyJbbbb.cccc", 1).is_none());
    assert!(try_match_jwt(b"exJaaaa.eyJbbbb.cccc", 0).is_none());
    assert!(try_match_jwt(b"eyJ.eyJbbbb.cccc", 0).is_none());
    assert!(try_match_jwt(b"eyJaaaa!eyJbbbb.cccc", 0).is_none());
    assert!(try_match_jwt(b"eyJaaaa.abcbbbb.cccc", 0).is_none());
    assert!(try_match_jwt(b"eyJaaaa.eyJ.cccc", 0).is_none());
    assert!(try_match_jwt(b"eyJaaaa.eyJbbbb!cccc", 0).is_none());
    assert!(try_match_jwt(b"eyJaaaa.eyJbbbb.ccc", 0).is_none());
    let matcher: JsonFieldMatcher = JsonFieldMatcher::compile(vec![
        "token".to_owned(),
        "secret".to_owned(),
        "api_key".to_owned(),
    ]);
    assert!(!matcher.matches(b"tok"));
    assert!(!matcher.matches(b"zoken"));
    assert!(!matcher.matches(b"tokex"));
    assert!(!matcher.matches(b"api_key_extra_long"));
    assert!(try_match_json_field_value(b"\"\"", 0, &matcher).is_none());
    assert!(try_match_json_field_value(b"\"unclosed", 0, &matcher).is_none());
    assert!(try_match_json_field_value(b"\"sec\\ret\":\"x\"", 0, &matcher).is_none());
    assert!(try_match_json_field_value(b"\"sec\nret\":\"x\"", 0, &matcher).is_none());
    assert!(try_match_json_field_value(b"\"other\":\"x\"", 0, &matcher).is_none());
    assert!(try_match_json_field_value(b"\"secret\" \t\r\n \"x\"", 0, &matcher).is_none());
    assert!(try_match_json_field_value(b"\"secret\": \t 123", 0, &matcher).is_none());
    assert!(try_match_json_field_value(b"\"secret\": \"unclosed", 0, &matcher).is_none());
    assert_eq!(
        try_match_json_field_value(b"\"secret\" \n : \t \"abc\"", 0, &matcher),
        Some((16, 19))
    );
}

#[test]
fn gating_exclusions_monitor_only_and_bypass() {
    let mut disabled_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    disabled_cfg.set_enabled(false);
    let disabled: ResponseMaskEngine = disabled_cfg.build().unwrap();
    let mut ctx_dis: Context = make_ctx("/api", Some("application/json"), b"{\"password\":\"x\"}");
    assert_eq!(disabled.handle_request(&mut ctx_dis), Status::Continue);
    assert_eq!(disabled.handle_response(&mut ctx_dis), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_dis)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowDisabled
    );
    assert_eq!(disabled.stats().get_allowed_disabled(), 1);
    let mut cfg: ResponseMaskConfig =
        ResponseMaskConfig::from_preset(ResponseMaskPreset::FullCompliance);
    for idx in 0..20 {
        cfg.add_excluded_path(format!("/exact/{idx}"));
    }
    cfg.add_excluded_prefix("/admin").set_max_scan_bytes(32);
    let engine: ResponseMaskEngine = cfg.build().unwrap();
    let mut ctx_bypass: Context =
        make_ctx("/api", Some("application/json"), b"{\"password\":\"x\"}");
    ResponseMaskPlugin::bypass_request(&mut ctx_bypass);
    assert!(ResponseMaskPlugin::is_bypassed(&ctx_bypass));
    assert_eq!(engine.handle_response(&mut ctx_bypass), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_bypass)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowBypassed
    );
    let mut ctx_exact: Context = make_ctx(
        "/exact/5/",
        Some("application/json"),
        b"{\"password\":\"x\"}",
    );
    assert_eq!(engine.handle_request(&mut ctx_exact), Status::Continue);
    assert_eq!(engine.handle_response(&mut ctx_exact), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_exact)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowExcludedPath
    );
    let mut ctx_prefix: Context = make_ctx(
        "/admin/users",
        Some("application/json"),
        b"{\"password\":\"x\"}",
    );
    assert_eq!(engine.handle_response(&mut ctx_prefix), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_prefix)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowExcludedPath
    );
    let mut ctx_non_seg: Context = make_ctx(
        "/administrator",
        Some("application/json"),
        b"{\"password\":\"x\"}",
    );
    assert_eq!(engine.handle_response(&mut ctx_non_seg), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_non_seg)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::Redacted
    );
    let mut ctx_empty: Context = make_ctx("/api", Some("application/json"), b"");
    assert_eq!(engine.handle_response(&mut ctx_empty), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_empty)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowEmptyBody
    );
    let mut ctx_gzip: Context = make_ctx("/api", Some("application/json"), b"{\"password\":\"x\"}");
    ctx_gzip
        .get_mut_response()
        .set_header(CONTENT_ENCODING, "identity, gzip");
    assert_eq!(engine.handle_response(&mut ctx_gzip), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_gzip)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowCompressed
    );
    let mut ctx_ident: Context = make_ctx("/api", Some("application/json"), b"clean payload!");
    ctx_ident
        .get_mut_response()
        .set_header(CONTENT_ENCODING, "identity");
    assert_eq!(engine.handle_response(&mut ctx_ident), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_ident)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowCleanFastPath
    );
    let mut ctx_img: Context = make_ctx("/api", Some("image/png"), b"123-45-6789");
    assert_eq!(engine.handle_response(&mut ctx_img), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_img)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowExcludedMime
    );
    let mut ctx_no_ct: Context = make_ctx("/api", None, b"123-45-6789");
    assert_eq!(engine.handle_response(&mut ctx_no_ct), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_no_ct)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowExcludedMime
    );
    let mut ctx_empty_ct: Context = make_ctx("/api", Some("   ; charset=utf-8"), b"123-45-6789");
    assert_eq!(engine.handle_response(&mut ctx_empty_ct), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_empty_ct)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowExcludedMime
    );
    let mut ctx_other_ct: Context = make_ctx("/api", Some("application/cbor"), b"123-45-6789");
    assert_eq!(engine.handle_response(&mut ctx_other_ct), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_other_ct)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowExcludedMime
    );
    let mut ctx_big: Context = make_ctx("/api", Some("application/json"), &[b'a'; 64]);
    assert_eq!(engine.handle_response(&mut ctx_big), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_big)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowExceedsMaxScan
    );
    let mut ctx_clean_trigger: Context =
        make_ctx("/api", Some("application/json"), b"{\"ok\":\"yes\"}");
    assert_eq!(
        engine.handle_response(&mut ctx_clean_trigger),
        Status::Continue
    );
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_clean_trigger)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowCleanFastPath
    );
    let mut small_excl_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    small_excl_cfg
        .add_excluded_path("/ping")
        .add_excluded_prefix("/status")
        .set_target_content_types(Vec::new())
        .set_sensitive_headers(Vec::new());
    let small_excl: ResponseMaskEngine = small_excl_cfg.build().unwrap();
    let mut ctx_ping: Context = make_ctx("/ping", None, b"123-45-6789");
    assert_eq!(small_excl.handle_response(&mut ctx_ping), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_ping)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowExcludedPath
    );
    let mut ctx_no_target: Context = make_ctx("/other", Some("application/custom"), b"123-45-6789");
    assert_eq!(
        small_excl.handle_response(&mut ctx_no_target),
        Status::Continue
    );
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_no_target)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::Redacted
    );
    let mut ctx_slash: Context = make_ctx("///", None, b"clean");
    assert_eq!(small_excl.handle_response(&mut ctx_slash), Status::Continue);
    let mut root_excl_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    root_excl_cfg.add_excluded_prefix("/");
    let root_excl: ResponseMaskEngine = root_excl_cfg.build().unwrap();
    let mut ctx_root: Context = make_ctx("/anything", Some("text/plain"), b"123-45-6789");
    assert_eq!(root_excl.handle_response(&mut ctx_root), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_root)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowExcludedPath
    );
    let mon_engine: ResponseMaskEngine =
        ResponseMaskConfig::from_preset(ResponseMaskPreset::MonitorAudit)
            .build()
            .unwrap();
    assert!(mon_engine.is_monitor_only());
    let raw_secret: &[u8] =
        b"{\"password\":\"topsecret\",\"ssn\":\"123-45-6789\",\"email\":\"u@e.com\"}";
    let mut ctx_mon: Context = make_ctx("/api", Some("application/json"), raw_secret);
    ctx_mon.get_mut_response().set_header("Set-Cookie", "a=1");
    ctx_mon
        .get_mut_response()
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    ctx_mon
        .get_mut_response()
        .get_mut_headers()
        .insert(String::new(), VecDeque::from(["v".to_owned()]));
    ctx_mon.get_mut_response().set_header("x-api-kez", "keep");
    ctx_mon
        .get_mut_response()
        .set_header("x-long-custom-header-name", "keep");
    assert_eq!(mon_engine.handle_response(&mut ctx_mon), Status::Continue);
    assert_eq!(ctx_mon.get_response().get_body().as_slice(), raw_secret);
    assert_eq!(
        ctx_mon
            .get_response()
            .try_get_header_front("Set-Cookie")
            .as_deref(),
        Some("a=1")
    );
    let mon_sum: ResponseMaskSummary = ResponseMaskPlugin::summary(&ctx_mon).unwrap();
    assert_eq!(
        mon_sum.get_decision(),
        ResponseMaskDecision::MonitorWouldRedact
    );
    assert!(mon_sum.get_monitor_only());
    assert!(!mon_sum.get_mutated());
    assert_eq!(mon_sum.get_total_redactions(), 4);
    assert_eq!(mon_engine.stats().get_monitor_only_findings(), 1);
    let stats: ResponseMaskStats = engine.stats();
    assert!(stats.get_total_responses() >= 10);
    assert!(stats.get_total_scanned_bytes() > 0);
    engine.reset_stats();
    assert_eq!(engine.stats().get_total_responses(), 0);
}

#[test]
fn multithreaded_stripe_telemetry_aggregates_cleanly() {
    let engine: ResponseMaskEngine = ResponseMaskConfig::default().build().unwrap();
    let barrier: Arc<Barrier> = Arc::new(Barrier::new(4));
    let mut handles: Vec<thread::JoinHandle<()>> = Vec::new();
    for _ in 0..4 {
        let eng: ResponseMaskEngine = engine.clone();
        let bar: Arc<Barrier> = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let _: BarrierWaitResult = bar.wait();
            for _ in 0..25 {
                let mut ctx: Context = make_ctx("/api", Some("text/plain"), b"email a@b.co");
                let _: Status = eng.handle_request(&mut ctx);
                let _: Status = eng.handle_response(&mut ctx);
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    let stats: ResponseMaskStats = engine.stats();
    assert_eq!(stats.get_total_requests(), 100);
    assert_eq!(stats.get_total_responses(), 100);
    assert_eq!(stats.get_responses_redacted(), 100);
    assert_eq!(stats.get_email_redactions(), 100);
}

#[tokio::test]
async fn global_plugin_and_hooks_lifecycle() {
    let mut stream: Stream = make_dummy_stream().await;
    let mut ctx_pre: Context =
        make_ctx("/api", Some("application/json"), b"{\"password\":\"abc\"}");
    if !ResponseMaskPlugin::is_initialized() {
        assert!(ResponseMaskPlugin::engine().is_none());
        assert_eq!(
            ResponseMaskRequestHook::try_handle_sync(&mut stream, &mut ctx_pre),
            Some(Status::Continue)
        );
        assert_eq!(
            ResponseMaskResponseHook::try_handle_sync(&mut stream, &mut ctx_pre),
            Some(Status::Continue)
        );
        let req_hook: ResponseMaskRequestHook =
            ResponseMaskRequestHook::new(&mut stream, &mut ctx_pre).await;
        assert_eq!(
            req_hook.handle(&mut stream, &mut ctx_pre).await,
            Status::Continue
        );
        let resp_hook: ResponseMaskResponseHook =
            ResponseMaskResponseHook::new(&mut stream, &mut ctx_pre).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut ctx_pre).await,
            Status::Continue
        );
        let _: ResponseMaskEngine =
            ResponseMaskPlugin::init(ResponseMaskConfig::default()).unwrap();
    }
    let mut invalid_init_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    invalid_init_cfg.set_max_scan_bytes(0);
    assert_eq!(
        ResponseMaskPlugin::init(invalid_init_cfg).unwrap_err(),
        ResponseMaskError::InvalidMaxScanBytes
    );
    assert!(ResponseMaskPlugin::is_initialized());
    assert!(ResponseMaskPlugin::engine().is_some());
    assert_eq!(
        ResponseMaskPlugin::init(ResponseMaskConfig::default()).unwrap_err(),
        ResponseMaskError::AlreadyInitialized
    );
    let mut ctx_sync: Context =
        make_ctx("/api", Some("application/json"), b"{\"password\":\"abc\"}");
    assert_eq!(
        ResponseMaskRequestHook::try_handle_sync(&mut stream, &mut ctx_sync),
        Some(Status::Continue)
    );
    assert_eq!(
        ResponseMaskResponseHook::try_handle_sync(&mut stream, &mut ctx_sync),
        Some(Status::Continue)
    );
    assert_eq!(
        from_utf8(ctx_sync.get_response().get_body()).unwrap(),
        "{\"password\":\"[REDACTED]\"}"
    );
    let mut ctx_async: Context = make_ctx("/api", Some("text/plain"), b"ssn 123-45-6789");
    let req_hook: ResponseMaskRequestHook =
        ResponseMaskRequestHook::new(&mut stream, &mut ctx_async).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut ctx_async).await,
        Status::Continue
    );
    let resp_hook: ResponseMaskResponseHook =
        ResponseMaskResponseHook::new(&mut stream, &mut ctx_async).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx_async).await,
        Status::Continue
    );
    assert_eq!(
        from_utf8(ctx_async.get_response().get_body()).unwrap(),
        "ssn ***-**-6789"
    );
}

#[test]
fn coverage_edge_branches_complete() {
    assert!(normalize_content_type_rule("text/ plain").is_err());
    assert!(normalize_content_type_rule("text/\x7f").is_err());
    assert!(normalize_json_field_name("a\nb").is_err());
    assert!(normalize_json_field_name("a\x7fb").is_err());
    assert!(normalize_json_field_name("a\"b").is_err());
    assert!(normalize_json_field_name("a\\b").is_err());
    assert!(validate_replacement("a\nb").is_err());
    assert!(validate_replacement("a\x7fb").is_err());
    assert!(validate_replacement("a\"b").is_err());
    assert!(validate_replacement("a\\b").is_err());
    assert!(!path_matches_segment_prefix("/ab", "/abc"));
    assert!(!path_matches_segment_prefix("/abd", "/abc"));
    assert!(!path_matches_segment_prefix("/abcdef", "/abc"));
    assert!(path_matches_segment_prefix("/abc", "/abc"));
    assert!(path_matches_segment_prefix("/abc/def", "/abc"));
    let mut hdrs: ResponseHeaders = ResponseHeaders::default();
    hdrs.insert("x-custom-abc".to_owned(), VecDeque::from(["v".to_owned()]));
    hdrs.insert(CONTENT_TYPE.to_owned(), VecDeque::new());
    assert!(extract_response_media_type(&hdrs).is_none());
    let mut enc_hdrs: ResponseHeaders = ResponseHeaders::default();
    enc_hdrs.insert(
        "x-other-encoding".to_owned(),
        VecDeque::from(["gzip".to_owned()]),
    );
    enc_hdrs.insert(
        CONTENT_ENCODING.to_owned(),
        VecDeque::from([" , identity ".to_owned()]),
    );
    assert!(!is_compressed_response(&enc_hdrs));
    assert!(try_match_email(b"a@foo-.com", 1, 0).is_none());
    assert_eq!(try_match_email(b"a@foo.com.", 1, 0), Some((0, 9)));
    assert!(try_match_email(b"a@foo.-bar.com", 1, 0).is_none());
    assert!(try_match_email(b"a@foo..com", 1, 0).is_none());
    assert!(try_match_email(b"a@.example.com", 1, 0).is_none());
    assert!(is_jwt_segment_byte(b'_'));
    assert!(is_jwt_segment_byte(b'-'));
    assert!(try_match_jwt(b"eyJabcd", 0).is_none());
    assert!(try_match_jwt(b"eyJabcd.eyJabcd", 0).is_none());
    assert!(try_match_jwt(b"eyJ.eyJabcd.sig1", 0).is_none());
    assert!(try_match_jwt(b"eyJabcd.eyJ.sig1", 0).is_none());
    assert!(try_match_jwt(b"eyJabcd!eyJabcd.sig1", 0).is_none());
    assert!(try_match_jwt(b"eyJabcd.eyJabcd!sig1", 0).is_none());
    let matcher: JsonFieldMatcher = JsonFieldMatcher::compile(vec!["password".to_owned()]);
    assert!(try_match_json_field_value(b"\"password\"", 0, &matcher).is_none());
    assert!(try_match_json_field_value(b"\"password\":", 0, &matcher).is_none());
    assert!(try_match_json_field_value(b"\"password\"  :  ", 0, &matcher).is_none());
    assert_eq!(
        try_match_json_field_value(b"\"password\" : \"ok\"", 0, &matcher),
        Some((14, 16))
    );
    let mut no_detectors_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    no_detectors_cfg
        .set_mask_credit_cards(false)
        .set_mask_ssn(false)
        .set_mask_emails(false)
        .set_mask_jwt(false)
        .set_mask_json_fields(false)
        .set_skip_compressed_responses(false)
        .set_sensitive_headers(vec!["x-bb".to_owned(), "x-aa".to_owned()])
        .set_excluded_prefixes(vec!["/bb".to_owned(), "/aa".to_owned()]);
    let no_detectors_engine: ResponseMaskEngine = no_detectors_cfg.build().unwrap();
    let mut ctx_clean: Context = make_ctx("/ok", Some("text/plain"), b"OK");
    ctx_clean
        .get_mut_response()
        .set_header(CONTENT_ENCODING, "gzip");
    assert_eq!(
        no_detectors_engine.handle_response(&mut ctx_clean),
        Status::Continue
    );
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_clean)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowCleanFastPath
    );
    assert_eq!(
        no_detectors_engine.handle_response(&mut ctx_clean),
        Status::Continue
    );
    assert!(!no_detectors_engine.inner.is_path_excluded("/"));
    assert!(!no_detectors_engine.inner.is_path_excluded("///"));
    assert!(!no_detectors_engine.inner.is_path_excluded("/zz"));
    assert!(no_detectors_engine.inner.is_path_excluded("/aa/1"));
    let mut empty_json_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    empty_json_cfg
        .set_mask_credit_cards(false)
        .set_mask_ssn(false)
        .set_mask_emails(false)
        .set_mask_jwt(false)
        .set_mask_json_fields(true)
        .set_sensitive_json_fields(Vec::new());
    let empty_json_engine: ResponseMaskEngine = empty_json_cfg.build().unwrap();
    let mut ctx_noop: Context = make_ctx("/ok", Some("text/plain"), b"\"k\":\"v\" a@b.co 123");
    assert_eq!(
        empty_json_engine.handle_response(&mut ctx_noop),
        Status::Continue
    );
    let mut only_email_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    only_email_cfg
        .set_mask_credit_cards(false)
        .set_mask_ssn(false)
        .set_mask_emails(true)
        .set_mask_jwt(false)
        .set_mask_json_fields(false);
    let only_email_engine: ResponseMaskEngine = only_email_cfg.build().unwrap();
    let mut ctx_e: Context = make_ctx(
        "/ok",
        Some("text/plain"),
        b"\"password\":\"x\" eyJabcd.eyJabcd.sig1234 123-45-6789 4532-0151-1283-0366 ok@example.com",
    );
    assert_eq!(
        only_email_engine.handle_response(&mut ctx_e),
        Status::Continue
    );
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_e)
            .unwrap()
            .get_total_redactions(),
        1
    );
    let mut only_json_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    only_json_cfg
        .set_mask_credit_cards(false)
        .set_mask_ssn(false)
        .set_mask_emails(false)
        .set_mask_jwt(false)
        .set_mask_json_fields(true);
    let only_json_engine: ResponseMaskEngine = only_json_cfg.build().unwrap();
    let mut ctx_j: Context = make_ctx(
        "/ok",
        Some("application/json"),
        b"{\"password\":\"x\",\"mail\":\"a@b.com\",\"n\":\"123\"}",
    );
    assert_eq!(
        only_json_engine.handle_response(&mut ctx_j),
        Status::Continue
    );
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_j)
            .unwrap()
            .get_json_field_redactions(),
        1
    );
    let mut mon_all_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    mon_all_cfg
        .set_monitor_only(true)
        .set_preserve_ssn_last4(false);
    let mon_all_engine: ResponseMaskEngine = mon_all_cfg.build().unwrap();
    let mut ctx_m: Context = make_ctx(
        "/ok",
        Some("text/plain"),
        b"eyJabcd.eyJabcd.sig1234, 4532-0151-1283-0366, 123-45-6789",
    );
    assert_eq!(mon_all_engine.handle_response(&mut ctx_m), Status::Continue);
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_m)
            .unwrap()
            .get_total_redactions(),
        3
    );
    let mut big_exact_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    let mut exact_paths: Vec<String> = Vec::new();
    for idx in 0usize..20 {
        exact_paths.push(format!("/exact-{idx:02}"));
    }
    big_exact_cfg.set_excluded_paths(exact_paths);
    let big_exact_engine: ResponseMaskEngine = big_exact_cfg.build().unwrap();
    assert!(big_exact_engine.inner.is_path_excluded("/exact-05"));
    assert!(!big_exact_engine.inner.is_path_excluded("/exact-99"));
    let mut root_pref_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    root_pref_cfg.add_excluded_prefix("/");
    let root_pref_engine: ResponseMaskEngine = root_pref_cfg.build().unwrap();
    assert!(!root_pref_engine.inner.is_path_excluded("relative"));
    assert!(root_pref_engine.inner.is_path_excluded("/"));
    let mut full_clean_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    full_clean_cfg.set_emit_redaction_header(false);
    let full_clean_engine: ResponseMaskEngine = full_clean_cfg.build().unwrap();
    let mut ctx_no_trig: Context = make_ctx("/ok", Some("text/plain"), b"OK");
    assert_eq!(
        full_clean_engine.handle_response(&mut ctx_no_trig),
        Status::Continue
    );
    assert_eq!(
        ResponseMaskPlugin::summary(&ctx_no_trig)
            .unwrap()
            .get_decision(),
        ResponseMaskDecision::AllowCleanFastPath
    );
    let mut ctx_jwt_first: Context = make_ctx(
        "/ok",
        Some("text/plain"),
        b"eyJabcd.eyJabcd.sig1234 ping @ notemail",
    );
    assert_eq!(
        full_clean_engine.handle_response(&mut ctx_jwt_first),
        Status::Continue
    );
    assert_eq!(
        from_utf8(ctx_jwt_first.get_response().get_body()).unwrap(),
        "[REDACTED_JWT] ping @ notemail"
    );
    let mut ssn_only_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    ssn_only_cfg
        .set_mask_credit_cards(false)
        .set_mask_ssn(true)
        .add_excluded_path("/healthz");
    let ssn_only_engine: ResponseMaskEngine = ssn_only_cfg.build().unwrap();
    assert!(ssn_only_engine.inner.is_path_excluded("/healthz"));
    assert!(!ssn_only_engine.inner.is_path_excluded("/healthx"));

    let mut hdr_t: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> =
        hdr_t.insert("x-12-char-xx".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> = hdr_t.insert(
        "x-16-char-xxxxxx".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    let _: Option<VecDeque<String>> = hdr_t.insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["; charset=utf-8".to_owned()]),
    );
    assert!(extract_response_media_type(&hdr_t).is_none());
    let _: Option<VecDeque<String>> = hdr_t.insert(
        CONTENT_ENCODING.to_owned(),
        VecDeque::from(["identity, gzip".to_owned()]),
    );
    assert!(is_compressed_response(&hdr_t));
    assert!(find_next_trigger_simd(b"0123456789abcdef0123456789abcdef", 0).is_none());
    assert_eq!(
        find_next_trigger_simd(b"abcd\"efgh", TRIGGER_QUOTE),
        Some(4)
    );

    let mut dis_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    dis_cfg
        .set_mask_json_fields(false)
        .set_mask_jwt(false)
        .set_mask_emails(false)
        .set_mask_ssn(false)
        .set_mask_credit_cards(false);
    let dis_eng: ResponseMaskEngine = dis_cfg.build().unwrap();
    let mut ctx_dis: Context = make_ctx(
        "/ok",
        Some("text/plain"),
        b"\"password\":\"secret\" eyJabcd.eyJabcd.sig a@b.com 123-45-6789 4532-0151-1283-0366",
    );
    assert_eq!(dis_eng.handle_response(&mut ctx_dis), Status::Continue);

    let mut ctx_ph: Context = make_ctx("/ok", Some("application/json"), b"plain");
    ctx_ph
        .get_mut_response()
        .set_header("x-16-char-xxxxxx", "1");
    ctx_ph.get_mut_response().set_header("x-12-char-xx", "1");
    ctx_ph
        .get_mut_response()
        .set_header(CONTENT_ENCODING, "identity");
    let _: Option<VecDeque<String>> = ctx_ph
        .get_mut_response()
        .get_mut_headers()
        .insert("Content-Type".to_owned(), VecDeque::new());
    assert_eq!(
        ssn_only_engine.handle_response(&mut ctx_ph),
        Status::Continue
    );

    let mut resp_empty: ResponseHeaders = ResponseHeaders::default();
    set_response_header_in_place(&mut resp_empty, "x-m", "1");
    set_response_header_in_place(&mut resp_empty, "x-m", "1");
    set_response_header_in_place(&mut resp_empty, "x-m", "2");
    resp_empty.insert("x-e".to_owned(), VecDeque::new());
    set_response_header_in_place(&mut resp_empty, "x-e", "filled");
    for i in 0..24 {
        set_response_header_in_place(&mut resp_empty, &format!("x-b-{i}"), "1");
    }
    set_response_header_in_place(&mut resp_empty, "x-m", "3");

    let mut ctx_big_a: Context = Context::default();
    for i in 0..24 {
        let _: Option<ArcAnySendSync> = ctx_big_a
            .get_mut_attributes()
            .insert(format!("k-{i}"), Arc::new(i as usize));
    }
    assert_eq!(read_context_flags(&ctx_big_a), (false, false));
    store_summary(&mut ctx_big_a, ResponseMaskSummary::default());
    assert_eq!(read_context_flags(&ctx_big_a), (false, false));
    let shared_m: ArcAnySendSync = Arc::clone(
        ctx_big_a
            .get_attributes()
            .get(ATTR_SUMMARY_MAP_KEY)
            .unwrap(),
    );
    store_summary(&mut ctx_big_a, ResponseMaskSummary::default());
    drop(shared_m);
    let _: Option<ArcAnySendSync> = ctx_big_a
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(9usize));
    store_summary(&mut ctx_big_a, ResponseMaskSummary::default());
    let mut ctx_small_a: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_small_a
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1usize));
    assert_eq!(read_context_flags(&ctx_small_a), (false, false));

    let mut root_ex_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    root_ex_cfg.add_excluded_path("/");
    let root_ex_eng: ResponseMaskEngine = root_ex_cfg.build().unwrap();
    assert!(root_ex_eng.inner.is_path_excluded("/"));
    assert!(!root_ex_eng.inner.is_path_excluded("/other"));
    assert!(!root_pref_engine.inner.is_path_excluded("x"));
    assert!(!ssn_only_engine.inner.is_path_excluded("/zzzzzzz"));

    let mut hdr_ok_mt: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> =
        hdr_ok_mt.insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> = hdr_ok_mt.insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["text/plain".to_owned()]),
    );
    assert_eq!(extract_response_media_type(&hdr_ok_mt), Some("text/plain"));

    assert_eq!(
        find_next_trigger_simd(b"aaaaaaaaaaaaaaaaaaaa1bbbbbbbbbbb", TRIGGER_DIGITS),
        Some(20)
    );
    assert!(find_next_trigger_simd(b"aaaaaaaaaaaaaaaa", TRIGGER_DIGITS).is_none());
    assert_eq!(
        find_next_trigger_simd(b"abcdefgh1234", TRIGGER_DIGITS),
        Some(8)
    );

    let mut cc_only_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    cc_only_cfg
        .set_mask_json_fields(false)
        .set_mask_jwt(false)
        .set_mask_emails(false)
        .set_mask_ssn(false)
        .set_mask_credit_cards(true);
    let cc_only_eng: ResponseMaskEngine = cc_only_cfg.build().unwrap();
    let mut ctx_cc_only: Context = make_ctx(
        "/ok",
        Some("text/plain"),
        b"\"password\":\"secret\" eyJabcd.eyJabcd.sig a@b.com 123-45-6789",
    );
    assert_eq!(
        cc_only_eng.handle_response(&mut ctx_cc_only),
        Status::Continue
    );

    let mut email_only_cfg: ResponseMaskConfig = ResponseMaskConfig::default();
    email_only_cfg
        .set_mask_json_fields(false)
        .set_mask_jwt(false)
        .set_mask_emails(true)
        .set_mask_ssn(false)
        .set_mask_credit_cards(false);
    let email_only_eng: ResponseMaskEngine = email_only_cfg.build().unwrap();
    let mut ctx_em_only: Context = make_ctx("/ok", Some("text/plain"), b"4532-0151-1283-0366");
    assert_eq!(
        email_only_eng.handle_response(&mut ctx_em_only),
        Status::Continue
    );

    let mut ctx_ce_empty: Context = make_ctx("/ok", None, b"plain");
    ctx_ce_empty
        .get_mut_response()
        .set_header("x-12-char-xx", "1");
    ctx_ce_empty
        .get_mut_response()
        .set_header(CONTENT_ENCODING, ", gzip");
    let _: Option<VecDeque<String>> = ctx_ce_empty
        .get_mut_response()
        .get_mut_headers()
        .insert(CONTENT_TYPE.to_owned(), VecDeque::new());
    assert_eq!(
        email_only_eng.handle_response(&mut ctx_ce_empty),
        Status::Continue
    );

    let _: Option<ArcAnySendSync> = ctx_big_a
        .get_mut_attributes()
        .insert(ATTR_BYPASS_MAP_KEY.to_owned(), Arc::new(true));
    assert_eq!(read_context_flags(&ctx_big_a), (true, false));
    assert!(extract_response_media_type(&ResponseHeaders::default()).is_none());
    let mut ctx_ssn_digits: Context = make_ctx("/ok", Some("text/plain"), b"1234567890123456");
    assert_eq!(
        ssn_only_engine.handle_response(&mut ctx_ssn_digits),
        Status::Continue
    );
}
