use super::*;

#[test]
fn test_chacha20_rfc8439_vector_and_rekeying() {
    let key: [u32; 8] = [
        0x0302_0100,
        0x0706_0504,
        0x0b0a_0908,
        0x0f0e_0d0c,
        0x1312_1110,
        0x1716_1514,
        0x1b1a_1918,
        0x1f1e_1d1c,
    ];
    let nonce: [u32; 3] = [0x0900_0000, 0x4a00_0000, 0x0000_0000];
    let block: [u8; CHACHA_BLOCK_BYTES] = chacha20_block(&key, 1, &nonce);
    assert_eq!(block[0], 0x10);
    assert_eq!(block[1], 0xf1);
    assert_eq!(block[2], 0xe7);
    assert_eq!(block[3], 0xe4);
    assert_eq!(block[60], 0xa2);
    assert_eq!(block[61], 0x50);
    assert_eq!(block[62], 0x3c);
    assert_eq!(block[63], 0x4e);
    let mut rng: ChaChaNonceRng = ChaChaNonceRng {
        key,
        nonce,
        counter: u32::MAX,
        buffer: [0u8; CHACHA_BLOCK_BYTES],
        offset: CHACHA_BLOCK_BYTES,
    };
    let mut out1: [u8; 16] = [0u8; 16];
    let mut out2: [u8; 32] = [0u8; 32];
    let mut out3: [u8; 24] = [0u8; 24];
    rng.fill_bytes(&mut out1);
    assert_eq!(rng.counter, 1);
    assert_ne!(rng.key, key);
    rng.fill_bytes(&mut out2);
    rng.fill_bytes(&mut out3);
    assert_ne!(out1, [0u8; 16]);
    assert_ne!(out2, [0u8; 32]);
    assert_ne!(out3, [0u8; 24]);
}

#[test]
fn test_base64url_simd_and_swar_rfc4648_vectors() {
    let raw16: [u8; 16] = [
        0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8b, 0x30, 0xd3, 0x8f, 0xfb, 0xff, 0xfe,
        0xff,
    ];
    let expected16: &str = "ABCDEFGHIJKLMNOP-__-_w==";
    let n16: ContentSecurityNonce = encode_base64url_stack(&raw16);
    assert_eq!(n16.as_str(), expected16);
    assert_eq!(n16.len(), NONCE_B64_LEN_128);
    assert!(!n16.is_empty());
    assert_eq!(n16.size(), NonceSize::Bits128);
    assert_eq!(format!("{n16}"), expected16);
    let mut swar16: [u8; MAX_NONCE_B64_LEN] = [0u8; MAX_NONCE_B64_LEN];
    let swar16_len: usize = encode_base64url_swar(&raw16, &mut swar16);
    assert_eq!(swar16_len, NONCE_B64_LEN_128);
    assert_eq!(&swar16[..swar16_len], expected16.as_bytes());
    let raw24: [u8; 24] = [
        0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8b, 0x30, 0xd3, 0x8f, 0x41, 0x14, 0x93,
        0x51, 0x55, 0x97, 0x61, 0x96, 0x9b, 0x71, 0xd7, 0x9f,
    ];
    let expected24: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";
    let n24: ContentSecurityNonce = encode_base64url_stack(&raw24);
    assert_eq!(n24.as_str(), expected24);
    assert_eq!(n24.len(), NONCE_B64_LEN_192);
    assert_eq!(n24.size(), NonceSize::Bits192);
    let mut swar24: [u8; MAX_NONCE_B64_LEN] = [0u8; MAX_NONCE_B64_LEN];
    let swar24_len: usize = encode_base64url_swar(&raw24, &mut swar24);
    assert_eq!(&swar24[..swar24_len], expected24.as_bytes());
    let raw32: [u8; 32] = [
        0x82, 0x18, 0xa3, 0x92, 0x59, 0xa7, 0xa2, 0x9a, 0xab, 0xb2, 0xdb, 0xaf, 0xc3, 0x1c, 0xb3,
        0xd3, 0x5d, 0xb7, 0xe3, 0x9e, 0xbb, 0xf3, 0xdf, 0xbf, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        0xfb, 0xff,
    ];
    let n32: ContentSecurityNonce = encode_base64url_stack(&raw32);
    let mut swar32: [u8; MAX_NONCE_B64_LEN] = [0u8; MAX_NONCE_B64_LEN];
    let swar32_len: usize = encode_base64url_swar(&raw32, &mut swar32);
    assert_eq!(n32.len(), NONCE_B64_LEN_256);
    assert_eq!(n32.size(), NonceSize::Bits256);
    assert_eq!(n32.as_bytes(), &swar32[..swar32_len]);
    assert_eq!(&n32.as_str()[..32], "ghijklmnopqrstuvwxyz0123456789-_");
    assert_eq!(n32.as_bytes()[43], BASE64_PAD);
    assert_eq!(NonceSize::Bits128.raw_len(), 16);
    assert_eq!(NonceSize::Bits192.raw_len(), 24);
    assert_eq!(NonceSize::Bits256.raw_len(), 32);
    assert_eq!(NonceSize::Bits128.encoded_len(), 24);
    assert_eq!(NonceSize::Bits192.encoded_len(), 32);
    assert_eq!(NonceSize::Bits256.encoded_len(), 44);
    let g1: ContentSecurityNonce = generate_nonce(NonceSize::Bits128);
    let g2: ContentSecurityNonce = generate_nonce(NonceSize::Bits192);
    let g3: ContentSecurityNonce = generate_nonce(NonceSize::Bits256);
    assert_eq!(g1.len(), 24);
    assert_eq!(g2.len(), 32);
    assert_eq!(g3.len(), 44);
    assert_ne!(g1.as_str(), generate_nonce(NonceSize::Bits128).as_str());
}

#[test]
fn test_simd_html_content_type_and_streaming_rewriter() {
    assert!(is_html_content_type("text/html"));
    assert!(is_html_content_type("  TEXT/HTML ; charset=utf-8"));
    assert!(is_html_content_type("application/xhtml+xml; charset=utf-8"));
    assert!(is_html_content_type("APPLICATION/XHTML+XML"));
    assert!(!is_html_content_type("application/json"));
    assert!(!is_html_content_type("text/plain"));
    assert!(!is_html_content_type("text/htm"));
    assert!(!is_html_content_type("text/htmlx"));
    assert_eq!(find_byte_simd(b"0123456789abcdef<tag>", b'<'), Some(16));
    assert_eq!(find_byte_simd(b"0123456789abcdef0123456789", b'<'), None);
    assert_eq!(find_byte_simd(b"abc<def", b'<'), Some(3));
    assert!(html_attrs_contain_nonce(b" nonce=\"abc\" type=\"module\""));
    assert!(html_attrs_contain_nonce(b" src='/a.js' NONCE = 'xyz' "));
    assert!(html_attrs_contain_nonce(b" data-x=1 nonce=raw "));
    assert!(!html_attrs_contain_nonce(
        b" data-nonce=\"abc\" async defer"
    ));
    assert!(!html_attrs_contain_nonce(b" data-x=\"unterminated"));
    assert!(!html_attrs_contain_nonce(b" / async "));
    let nonce: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWX";
    let html_none: &[u8] = b"<html><body><p>hello</p></body></html>";
    assert!(rewrite_html_body(html_none, nonce, true, b"{{CSP_NONCE}}", true, true).is_none());
    let short_body: &[u8] = b"hi";
    assert!(replace_html_placeholders(short_body, b"{{CSP_NONCE}}", nonce).is_none());
    let miss_prefix: &[u8] = b"{{NOT_IT}} {{CSP_NONC";
    assert!(replace_html_placeholders(miss_prefix, b"{{CSP_NONCE}}", nonce).is_none());
    let mixed_ph: &[u8] = b"a{{X}} {{CSP_NONCE}} {{Y}} {{CSP_NONCE}} {{tail";
    let (rep_bytes, rep_cnt): (Vec<u8>, u32) =
        replace_html_placeholders(mixed_ph, b"{{CSP_NONCE}}", nonce).unwrap();
    assert_eq!(rep_cnt, 2);
    assert_eq!(
        from_utf8(&rep_bytes).unwrap(),
        "a{{X}} ABCDEFGHIJKLMNOPQRSTUVWX {{Y}} ABCDEFGHIJKLMNOPQRSTUVWX {{tail"
    );
    let html_doc: &[u8] = b"<!-- <script>ignored</script> --><!-- - still comment -->\
<SCRIPT type=\"text/javascript\" data-gt=\"a>b\">alert(1)</SCRIPT>\
<script nonce=\"{{CSP_NONCE}}\">ok()</script>\
<style media='screen'>body{}</style>\
<style nonce=\"keep\">p{}</style>\
<scripting>no</scripting>\
<script>x()</script>\
<div data-n=\"{{CSP_NONCE}}\"></div>\
<script unterminated";
    let (rewritten, p_cnt, t_cnt): HtmlRewriteOutput =
        rewrite_html_body(html_doc, nonce, true, b"{{CSP_NONCE}}", true, true).unwrap();
    let rewritten_str: &str = from_utf8(&rewritten).unwrap();
    assert_eq!(p_cnt, 2);
    assert_eq!(t_cnt, 3);
    assert!(rewritten_str.contains("<!-- <script>ignored</script> -->"));
    assert!(rewritten_str.contains(
        "<SCRIPT nonce=\"ABCDEFGHIJKLMNOPQRSTUVWX\" type=\"text/javascript\" data-gt=\"a>b\">"
    ));
    assert!(rewritten_str.contains("<script nonce=\"ABCDEFGHIJKLMNOPQRSTUVWX\">ok()</script>"));
    assert!(rewritten_str.contains("<style nonce=\"ABCDEFGHIJKLMNOPQRSTUVWX\" media='screen'>"));
    assert!(rewritten_str.contains("<style nonce=\"keep\">p{}</style>"));
    assert!(rewritten_str.contains("<scripting>no</scripting>"));
    assert!(rewritten_str.contains("<script nonce=\"ABCDEFGHIJKLMNOPQRSTUVWX\">x()</script>"));
    assert!(rewritten_str.contains("<div data-n=\"ABCDEFGHIJKLMNOPQRSTUVWX\"></div>"));
    let unclosed_comment: &[u8] = b"<!-- <script>x</script>";
    assert!(stamp_html_tags(unclosed_comment, nonce, true, true).is_none());
    let unclosed_comment_dash: &[u8] = b"<!-- -x";
    assert!(stamp_html_tags(unclosed_comment_dash, nonce, true, true).is_none());
    let mut num_buf: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    assert_eq!(format_usize_stack(0, &mut num_buf), "0");
    assert_eq!(format_usize_stack(42, &mut num_buf), "42");
    assert_eq!(format_usize_stack(12345, &mut num_buf), "12345");
}

#[test]
fn test_presets_config_validation_and_error_display() {
    let presets: [ContentSecurityNoncePreset; 5] = [
        ContentSecurityNoncePreset::StrictDynamicSpa,
        ContentSecurityNoncePreset::SsrHtmlRewrite,
        ContentSecurityNoncePreset::ReportOnlyRollout,
        ContentSecurityNoncePreset::ApiHeaderOnly,
        ContentSecurityNoncePreset::MonitorAudit,
    ];
    for preset in presets {
        let cfg: ContentSecurityNonceConfig = ContentSecurityNonceConfig::from_preset(preset);
        let engine: ContentSecurityNonceEngine = ContentSecurityNonceEngine::compile(cfg).unwrap();
        let n: ContentSecurityNonce = engine.next_nonce();
        let header: String = engine.format_policy_header(&n);
        assert!(header.contains(n.as_str()));
        assert!(format!("{engine:?}").contains("ContentSecurityNonceEngine"));
    }
    let actions: [(ContentSecurityNonceAction, &str); 5] = [
        (ContentSecurityNonceAction::Enforced, "enforced"),
        (ContentSecurityNonceAction::ReportOnly, "report-only"),
        (ContentSecurityNonceAction::Monitored, "monitored"),
        (ContentSecurityNonceAction::Skipped, "skipped"),
        (
            ContentSecurityNonceAction::BypassedSizeCap,
            "bypassed-size-cap",
        ),
    ];
    for (act, expected) in actions {
        assert_eq!(act.as_label(), expected);
    }
    let mut bad_ph: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = bad_ph.set_html_placeholder(String::new());
    let e_ph: ContentSecurityNonceError = ContentSecurityNonceEngine::compile(bad_ph).unwrap_err();
    assert_eq!(e_ph, ContentSecurityNonceError::InvalidPlaceholder);
    assert!(format!("{e_ph}").contains("placeholder"));
    let mut bad_ph_ctl: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = bad_ph_ctl.set_html_placeholder("a b".to_owned());
    assert_eq!(
        ContentSecurityNonceEngine::compile(bad_ph_ctl).unwrap_err(),
        ContentSecurityNonceError::InvalidPlaceholder
    );
    let mut bad_cap: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = bad_cap.set_max_html_body_bytes(0);
    let e_cap: ContentSecurityNonceError =
        ContentSecurityNonceEngine::compile(bad_cap).unwrap_err();
    assert_eq!(e_cap, ContentSecurityNonceError::InvalidMaxBodyBytes);
    assert!(format!("{e_cap}").contains("max_html_body_bytes"));
    let mut bad_cap_rule: ContentSecurityNonceConfig =
        ContentSecurityNonceConfig::api_header_only();
    let _: &mut ContentSecurityNonceConfig = bad_cap_rule.set_max_html_body_bytes(0);
    bad_cap_rule =
        bad_cap_rule.add_path_rule(NoncePathRule::new("/ssr").with_tag_injection(true, false));
    assert_eq!(
        ContentSecurityNonceEngine::compile(bad_cap_rule).unwrap_err(),
        ContentSecurityNonceError::InvalidMaxBodyBytes
    );
    let mut bad_hdr: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = bad_hdr.set_diagnostic_header("bad hdr".to_owned());
    let e_hdr: ContentSecurityNonceError =
        ContentSecurityNonceEngine::compile(bad_hdr).unwrap_err();
    assert!(matches!(
        e_hdr,
        ContentSecurityNonceError::InvalidHeaderName(_)
    ));
    assert!(format!("{e_hdr}").contains("header name"));
    let mut bad_dir: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig =
        bad_dir.set_default_src(Some("'self'; evil".to_owned()));
    let e_dir: ContentSecurityNonceError =
        ContentSecurityNonceEngine::compile(bad_dir).unwrap_err();
    assert!(matches!(
        e_dir,
        ContentSecurityNonceError::InvalidDirectiveValue(_)
    ));
    assert!(format!("{e_dir}").contains("directive value"));
    let mut bad_script_extra: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig =
        bad_script_extra.set_script_src_extra(Some("bad\r\n".to_owned()));
    assert!(matches!(
        ContentSecurityNonceEngine::compile(bad_script_extra).unwrap_err(),
        ContentSecurityNonceError::InvalidDirectiveValue(_)
    ));
    let mut bad_style_extra: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig =
        bad_style_extra.set_style_src_extra(Some(String::new()));
    assert!(matches!(
        ContentSecurityNonceEngine::compile(bad_style_extra).unwrap_err(),
        ContentSecurityNonceError::InvalidDirectiveValue(_)
    ));
    let bad_extra_name: ContentSecurityNonceConfig =
        ContentSecurityNonceConfig::default().add_extra_directive("bad name", "'self'");
    assert!(matches!(
        ContentSecurityNonceEngine::compile(bad_extra_name).unwrap_err(),
        ContentSecurityNonceError::InvalidDirectiveValue(_)
    ));
    let bad_extra_val: ContentSecurityNonceConfig =
        ContentSecurityNonceConfig::default().add_extra_directive("worker-src", "'self';x");
    assert!(matches!(
        ContentSecurityNonceEngine::compile(bad_extra_val).unwrap_err(),
        ContentSecurityNonceError::InvalidDirectiveValue(_)
    ));
    let mut bad_group: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig =
        bad_group.set_report_to_group(Some("bad group".to_owned()));
    let e_ep: ContentSecurityNonceError =
        ContentSecurityNonceEngine::compile(bad_group).unwrap_err();
    assert!(matches!(
        e_ep,
        ContentSecurityNonceError::InvalidReportEndpoint(_)
    ));
    assert!(format!("{e_ep}").contains("reporting endpoint"));
    let mut bad_url: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = bad_url
        .set_report_to_group(Some("csp".to_owned()))
        .set_report_to_url(Some("https://a.test/\"bad".to_owned()));
    assert!(matches!(
        ContentSecurityNonceEngine::compile(bad_url).unwrap_err(),
        ContentSecurityNonceError::InvalidReportEndpoint(_)
    ));
    let mut bad_uri: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = bad_uri.set_report_uri(Some(String::new()));
    assert!(matches!(
        ContentSecurityNonceEngine::compile(bad_uri).unwrap_err(),
        ContentSecurityNonceError::InvalidReportEndpoint(_)
    ));
    let bad_path: ContentSecurityNonceConfig =
        ContentSecurityNonceConfig::default().add_excluded_path("no-leading-slash");
    let e_path: ContentSecurityNonceError =
        ContentSecurityNonceEngine::compile(bad_path).unwrap_err();
    assert!(matches!(
        e_path,
        ContentSecurityNonceError::InvalidPathRule(_)
    ));
    assert!(format!("{e_path}").contains("path rule"));
    let bad_pref: ContentSecurityNonceConfig =
        ContentSecurityNonceConfig::default().add_excluded_prefix("/bad\x01path");
    assert!(matches!(
        ContentSecurityNonceEngine::compile(bad_pref).unwrap_err(),
        ContentSecurityNonceError::InvalidPathRule(_)
    ));
    assert!(format!("{}", ContentSecurityNonceError::AlreadyInitialized).contains("already"));
    assert!(!is_valid_http_token("", MAX_TOKEN_LEN));
    assert!(!is_valid_directive_value(""));
    assert!(!is_valid_report_url(""));
}

#[test]
fn test_policy_builder_variants_and_heap_fallback() {
    let mut cfg1: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = cfg1
        .set_script_src_extra(Some("https://cdn.example.com".to_owned()))
        .set_style_src_extra(Some("https://styles.example.com".to_owned()))
        .set_font_src(Some("'self' https://fonts.example.com".to_owned()))
        .set_connect_src(Some("'self' https://api.example.com".to_owned()))
        .set_report_to_group(Some("csp-grp".to_owned()))
        .set_report_to_url(Some("https://reports.example.com/csp".to_owned()))
        .set_report_uri(Some("https://reports.example.com/legacy".to_owned()))
        .set_upgrade_insecure_requests(true);
    cfg1 = cfg1.add_extra_directive("worker-src", "'self'");
    let e1: ContentSecurityNonceEngine = ContentSecurityNonceEngine::compile(cfg1).unwrap();
    let n1: ContentSecurityNonce = e1.next_nonce();
    let hdr1: String = e1.format_policy_header(&n1);
    assert!(hdr1.contains(&format!(
        "script-src 'nonce-{}' 'strict-dynamic' https://cdn.example.com",
        n1.as_str()
    )));
    assert!(hdr1.contains(&format!(
        "style-src 'nonce-{}' https://styles.example.com",
        n1.as_str()
    )));
    assert!(hdr1.contains("worker-src 'self'"));
    assert!(hdr1.contains("report-to csp-grp"));
    assert!(hdr1.contains("report-uri https://reports.example.com/legacy"));
    assert!(hdr1.contains("upgrade-insecure-requests"));
    let mut cfg2: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = cfg2
        .set_default_src(None)
        .set_nonce_in_script_src(false)
        .set_strict_dynamic(true)
        .set_script_src_extra(Some("'self'".to_owned()))
        .set_nonce_in_style_src(false)
        .set_style_src_extra(Some("'self'".to_owned()));
    let e2: ContentSecurityNonceEngine = ContentSecurityNonceEngine::compile(cfg2).unwrap();
    let hdr2: String = e2.format_policy_header(&n1);
    assert!(hdr2.starts_with("script-src 'strict-dynamic' 'self'; style-src 'self'"));
    let mut cfg3: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = cfg3
        .set_default_src(None)
        .set_nonce_in_script_src(false)
        .set_strict_dynamic(false)
        .set_script_src_extra(Some("'self'".to_owned()))
        .set_nonce_in_style_src(false)
        .set_style_src_extra(None);
    let e3: ContentSecurityNonceEngine = ContentSecurityNonceEngine::compile(cfg3).unwrap();
    let hdr3: String = e3.format_policy_header(&n1);
    assert!(hdr3.starts_with("script-src 'self'"));
    let mut cfg_big: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let long_extra: String = "https://cdn.example.com/path/ ".repeat(40);
    let _: &mut ContentSecurityNonceConfig = cfg_big
        .set_script_src_extra(Some(long_extra))
        .set_html_only_header(false);
    let e_big: ContentSecurityNonceEngine = ContentSecurityNonceEngine::compile(cfg_big).unwrap();
    let big_hdr: String = e_big.format_policy_header(&n1);
    assert!(big_hdr.len() > CSP_HEADER_STACK_CAP);
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/big".to_owned());
    let _: Option<ContentSecurityNonce> = e_big.process_request(&mut ctx);
    let sum: ContentSecurityNonceSummary = e_big.process_response(&mut ctx);
    assert!(sum.get_header_applied());
    assert!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_CONTENT_SECURITY_POLICY)
            .unwrap()
            .back()
            .unwrap()
            .len()
            > CSP_HEADER_STACK_CAP
    );
}

#[test]
fn test_engine_lifecycle_rewrites_rules_exclusions_and_slot_reuse() {
    let mut cfg: ContentSecurityNonceConfig = ContentSecurityNonceConfig::ssr_html_rewrite();
    let _: &mut ContentSecurityNonceConfig = cfg
        .set_max_html_body_bytes(256)
        .set_emit_diagnostic_header(true)
        .set_skip_if_present(true)
        .set_report_to_group(Some("csp-ep".to_owned()))
        .set_report_to_url(Some("https://r.example.com/csp".to_owned()));
    cfg = cfg
        .add_excluded_path("/")
        .add_excluded_path("/healthz")
        .add_excluded_prefix("/static")
        .add_path_rule(NoncePathRule::skip_prefix("/skip-me"))
        .add_path_rule(
            NoncePathRule::new("/report")
                .with_mode(NoncePolicyMode::ReportOnly)
                .with_rewrite_html(true)
                .with_tag_injection(true, false),
        )
        .add_path_rule(NoncePathRule::new("/monitor").with_mode(NoncePolicyMode::MonitorOnly));
    let engine: ContentSecurityNonceEngine = ContentSecurityNonceEngine::compile(cfg).unwrap();
    let mut ctx: Context = Context::default();
    ctx.set_attribute("unrelated_a", 1u32);
    ctx.get_mut_request().set_path("/app/home".to_owned());
    let n1: ContentSecurityNonce = engine.process_request(&mut ctx).unwrap();
    assert_eq!(ContentSecurityNoncePlugin::get_nonce(&ctx), Some(n1));
    let mut cl_dq: VecDeque<String> = VecDeque::with_capacity(1);
    cl_dq.push_back("10".to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_response()
        .get_mut_headers()
        .insert(CONTENT_LENGTH.to_owned(), cl_dq);
    ctx.get_mut_response()
        .set_header(CONTENT_TYPE, "text/html; charset=utf-8")
        .set_body(b"<script>a()</script><style>b{}</style>{{CSP_NONCE}}");
    let s1: ContentSecurityNonceSummary = engine.process_response(&mut ctx);
    assert_eq!(s1.get_action(), ContentSecurityNonceAction::Enforced);
    assert!(s1.get_header_applied());
    assert!(s1.get_html_rewritten());
    assert_eq!(s1.get_placeholders_replaced(), 1);
    assert_eq!(s1.get_tags_stamped(), 2);
    assert_eq!(ContentSecurityNoncePlugin::get_summary(&ctx), Some(s1));
    assert!(
        ctx.get_response()
            .get_headers()
            .contains_key(HEADER_REPORTING_ENDPOINTS)
    );
    let body_len_str: String = ctx.get_response().get_body().len().to_string();
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(CONTENT_LENGTH)
            .unwrap()
            .back()
            .unwrap(),
        &body_len_str
    );
    let n2: ContentSecurityNonce = engine.process_request(&mut ctx).unwrap();
    assert_ne!(n1, n2);
    let mut ctx_keep: Context = ctx.clone();
    let shared_nonce_arc: ArcAnySendSync =
        Arc::clone(ctx_keep.get_attributes().get(ATTR_MAP_KEY_NONCE).unwrap());
    let shared_sum_arc: ArcAnySendSync =
        Arc::clone(ctx_keep.get_attributes().get(ATTR_MAP_KEY_SUMMARY).unwrap());
    let n3: ContentSecurityNonce = engine.process_request(&mut ctx_keep).unwrap();
    assert_ne!(n2, n3);
    ctx_keep.get_mut_response().set_body(b"<p>clean</p>");
    let s3: ContentSecurityNonceSummary = engine.process_response(&mut ctx_keep);
    assert_eq!(s3.get_action(), ContentSecurityNonceAction::Skipped);
    drop(shared_nonce_arc);
    drop(shared_sum_arc);
    let mut ctx_ro: Context = Context::default();
    ctx_ro.get_mut_request().set_path("/report/view".to_owned());
    ctx_ro
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/html")
        .set_body(b"<script>1</script><style>2</style>");
    let s_ro: ContentSecurityNonceSummary = engine.process_response(&mut ctx_ro);
    assert_eq!(s_ro.get_action(), ContentSecurityNonceAction::ReportOnly);
    assert_eq!(s_ro.get_tags_stamped(), 1);
    let mut ctx_mon: Context = Context::default();
    ctx_mon
        .get_mut_request()
        .set_path("/monitor/page".to_owned());
    let _: Option<ContentSecurityNonce> = engine.process_request(&mut ctx_mon);
    let s_mon: ContentSecurityNonceSummary = engine.process_response(&mut ctx_mon);
    assert_eq!(s_mon.get_action(), ContentSecurityNonceAction::Monitored);
    let mut ctx_json: Context = Context::default();
    ctx_json.get_mut_request().set_path("/api/data".to_owned());
    ctx_json
        .get_mut_response()
        .set_header(CONTENT_TYPE, "application/json");
    let _: Option<ContentSecurityNonce> = engine.process_request(&mut ctx_json);
    let s_json: ContentSecurityNonceSummary = engine.process_response(&mut ctx_json);
    assert_eq!(s_json.get_action(), ContentSecurityNonceAction::Skipped);
    let mut ctx_cap: Context = Context::default();
    ctx_cap.get_mut_request().set_path("/bigpage".to_owned());
    ctx_cap
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/html")
        .set_body(vec![b'a'; 300]);
    let s_cap: ContentSecurityNonceSummary = engine.process_response(&mut ctx_cap);
    assert_eq!(
        s_cap.get_action(),
        ContentSecurityNonceAction::BypassedSizeCap
    );
    let mut ctx_gz: Context = Context::default();
    ctx_gz.get_mut_request().set_path("/gzipped".to_owned());
    ctx_gz
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/html")
        .set_header(CONTENT_ENCODING, "gzip")
        .set_body(b"<script>a()</script>");
    let s_gz: ContentSecurityNonceSummary = engine.process_response(&mut ctx_gz);
    assert!(!s_gz.get_html_rewritten());
    let mut ctx_excl: Context = Context::default();
    ctx_excl.get_mut_request().set_path("/".to_owned());
    assert!(engine.process_request(&mut ctx_excl).is_none());
    assert_eq!(
        engine.process_response(&mut ctx_excl).get_action(),
        ContentSecurityNonceAction::Skipped
    );
    ctx_excl.get_mut_request().set_path("/healthz".to_owned());
    assert!(engine.process_request(&mut ctx_excl).is_none());
    ctx_excl
        .get_mut_request()
        .set_path("/static/app.js".to_owned());
    assert!(engine.process_request(&mut ctx_excl).is_none());
    ctx_excl
        .get_mut_request()
        .set_path("/skip-me/doc".to_owned());
    assert!(engine.process_request(&mut ctx_excl).is_none());
    assert_eq!(
        engine.process_response(&mut ctx_excl).get_action(),
        ContentSecurityNonceAction::Skipped
    );
    let mut ctx_dis: Context = Context::default();
    let mut dis_cfg: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = dis_cfg.set_enabled(false);
    let dis_engine: ContentSecurityNonceEngine =
        ContentSecurityNonceEngine::compile(dis_cfg).unwrap();
    assert!(dis_engine.process_request(&mut ctx_dis).is_none());
    assert_eq!(
        dis_engine.process_response(&mut ctx_dis).get_action(),
        ContentSecurityNonceAction::Skipped
    );
    let snap: ContentSecurityNonceMetricsSnapshot = engine.metrics();
    assert!(snap.get_total_requests() >= 6);
    assert!(snap.get_nonces_generated() >= 4);
    assert!(snap.get_headers_applied() >= 2);
    assert!(snap.get_report_only_applied() >= 1);
    assert!(snap.get_html_bodies_rewritten() >= 2);
    assert!(snap.get_placeholders_replaced() >= 1);
    assert!(snap.get_tags_stamped() >= 3);
    assert!(snap.get_skipped() >= 4);
    assert!(snap.get_bypassed_size_cap() >= 1);
    assert!(snap.get_monitored() >= 1);
    engine.reset_metrics();
    assert_eq!(
        engine.metrics(),
        ContentSecurityNonceMetricsSnapshot::default()
    );
}

#[test]
fn test_large_maps_mixed_case_headers_and_overflow_exclusions() {
    let mut cfg: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    for idx in 0..12usize {
        cfg = cfg.add_excluded_path(format!("/ex{idx}"));
    }
    cfg = cfg
        .add_excluded_path("/a")
        .add_path_rule(NoncePathRule::new("/").with_mode(NoncePolicyMode::Enforce));
    let engine: ContentSecurityNonceEngine = ContentSecurityNonceEngine::compile(cfg).unwrap();
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/ex5".to_owned());
    assert!(engine.process_request(&mut ctx).is_none());
    ctx.get_mut_request().set_path("/ex_miss".to_owned());
    assert!(engine.process_request(&mut ctx).is_some());
    let mut root_pref_cfg: ContentSecurityNonceConfig =
        ContentSecurityNonceConfig::default().add_excluded_prefix("/");
    let _: &mut ContentSecurityNonceConfig = root_pref_cfg.set_emit_diagnostic_header(false);
    let root_engine: ContentSecurityNonceEngine =
        ContentSecurityNonceEngine::compile(root_pref_cfg).unwrap();
    ctx.get_mut_request().set_path("/anything".to_owned());
    assert!(root_engine.process_request(&mut ctx).is_none());
    let mut resp: Response = Response::default();
    assert!(find_response_header_ci(resp.get_headers(), CONTENT_TYPE).is_none());
    resp.set_header("Content-Type", "text/html");
    assert_eq!(
        find_response_header_ci(resp.get_headers(), CONTENT_TYPE),
        Some("text/html")
    );
    upsert_response_header_fast(&mut resp, "x-custom-len", "12");
    upsert_response_header_fast(&mut resp, "x-custom-len", "12");
    upsert_response_header_fast(&mut resp, "x-custom-len", "24");
    resp.get_mut_headers()
        .insert("x-empty-val".to_owned(), VecDeque::new());
    upsert_response_header_fast(&mut resp, "x-empty-val", "filled");
    for i in 0..24usize {
        resp.set_header(format!("x-extra-{i}"), "v");
    }
    assert_eq!(
        find_response_header_ci(resp.get_headers(), "x-custom-len"),
        Some("24")
    );
    assert_eq!(
        find_response_header_ci(resp.get_headers(), "content-type"),
        Some("text/html")
    );
    assert!(find_response_header_ci(resp.get_headers(), "x-missing").is_none());
    let mut ctx_large: Context = Context::default();
    assert!(find_attr_ref(ctx_large.get_attributes(), ATTR_MAP_KEY_NONCE).is_none());
    assert!(find_attr_slot_mut(ctx_large.get_mut_attributes(), ATTR_MAP_KEY_NONCE).is_none());
    for i in 0..24usize {
        ctx_large.set_attribute(format!("k{i}"), i);
    }
    let n: ContentSecurityNonce = generate_nonce(NonceSize::Bits128);
    store_nonce_reusing_slot(&mut ctx_large, n);
    store_nonce_reusing_slot(&mut ctx_large, generate_nonce(NonceSize::Bits128));
    assert!(ContentSecurityNoncePlugin::get_nonce(&ctx_large).is_some());
    assert!(find_attr_ref(ctx_large.get_attributes(), "missing").is_none());
    assert!(matches_segment_prefix(b"/abc", b"/"));
    assert!(!matches_segment_prefix(b"", b"/"));
    assert!(!matches_segment_prefix(b"/a", b"/ab"));
    assert!(!matches_segment_prefix(b"/abc", b"/ab"));
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server, RequestConfig::default(), false);
    (stream, client)
}

#[tokio::test]
async fn test_global_plugin_and_hooks_sync_and_async() {
    let (mut stream, _client): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/ssr".to_owned());
    ctx.get_mut_response()
        .set_header(CONTENT_TYPE, "text/html")
        .set_body(b"<script>boot()</script>");
    if !ContentSecurityNoncePlugin::is_initialized() {
        assert!(ContentSecurityNoncePlugin::engine().is_none());
        assert!(ContentSecurityNoncePlugin::metrics().is_none());
        ContentSecurityNoncePlugin::reset_metrics();
        assert_eq!(
            ContentSecurityNonceRequestHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            ContentSecurityNonceResponseHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        let req_hook_u: ContentSecurityNonceRequestHook =
            ContentSecurityNonceRequestHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            req_hook_u.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        let resp_hook_u: ContentSecurityNonceResponseHook =
            ContentSecurityNonceResponseHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            resp_hook_u.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        let _: ContentSecurityNonceEngine =
            ContentSecurityNoncePlugin::init(ContentSecurityNonceConfig::ssr_html_rewrite())
                .unwrap();
    }
    assert!(ContentSecurityNoncePlugin::is_initialized());
    assert!(ContentSecurityNoncePlugin::engine().is_some());
    assert_eq!(
        ContentSecurityNoncePlugin::init(ContentSecurityNonceConfig::default()).unwrap_err(),
        ContentSecurityNonceError::AlreadyInitialized
    );
    assert_eq!(
        ContentSecurityNonceRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ContentSecurityNonceResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let n: ContentSecurityNonce = ContentSecurityNoncePlugin::get_nonce(&ctx).unwrap();
    assert_eq!(n.size(), NonceSize::Bits192);
    assert!(
        from_utf8(ctx.get_response().get_body())
            .unwrap()
            .contains(n.as_str())
    );
    let mut ctx_async: Context = Context::default();
    ctx_async.get_mut_request().set_path("/ssr2".to_owned());
    ctx_async
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/html")
        .set_body(b"<style>h1{}</style>");
    let req_hook: ContentSecurityNonceRequestHook =
        ContentSecurityNonceRequestHook::new(&mut stream, &mut ctx_async).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut ctx_async).await,
        Status::Continue
    );
    let resp_hook: ContentSecurityNonceResponseHook =
        ContentSecurityNonceResponseHook::new(&mut stream, &mut ctx_async).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx_async).await,
        Status::Continue
    );
    assert!(
        ContentSecurityNoncePlugin::get_summary(&ctx_async)
            .unwrap()
            .get_html_rewritten()
    );
    assert!(
        ContentSecurityNoncePlugin::metrics()
            .unwrap()
            .get_total_requests()
            >= 2
    );
    ContentSecurityNoncePlugin::reset_metrics();
    assert_eq!(
        ContentSecurityNoncePlugin::metrics()
            .unwrap()
            .get_total_requests(),
        0
    );
}

#[test]
fn test_round96_100_percent_branch_coverage() {
    assert!(!is_html_content_type(""));
    assert!(!is_html_content_type("   ; charset=utf-8"));
    assert!(!is_html_content_type("text/htmx"));
    assert!(!is_valid_http_token(
        &"a".repeat(MAX_TOKEN_LEN + 1),
        MAX_TOKEN_LEN
    ));
    assert!(!is_valid_directive_value(
        &"a".repeat(MAX_DIRECTIVE_VALUE_LEN + 1)
    ));
    assert!(!is_valid_directive_value("ok\x7f"));
    assert!(!is_valid_report_url(
        &"a".repeat(MAX_DIRECTIVE_VALUE_LEN + 1)
    ));
    assert!(!is_valid_report_url("https://a.test/\x7f"));
    assert!(!is_valid_report_url("https://a.test/\"q\""));
    assert!(!is_valid_report_url("https://a.test/;x"));
    assert!(!is_valid_placeholder(&"x".repeat(MAX_PLACEHOLDER_LEN + 1)));
    assert!(matches_segment_prefix(b"/ab", b"/ab"));
    assert!(matches_segment_prefix(b"/ab/c", b"/ab"));
    assert!(!matches_segment_prefix(b"/abc", b"/ab"));
    assert!(!matches_segment_prefix(b"/a", b"/ab"));
    let mut ws_def: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = ws_def.set_default_src(Some("   ".to_owned()));
    assert!(matches!(
        ContentSecurityNonceEngine::compile(ws_def).unwrap_err(),
        ContentSecurityNonceError::InvalidDirectiveValue(_)
    ));
    let mut ws_sc: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = ws_sc.set_script_src_extra(Some("   ".to_owned()));
    assert!(matches!(
        ContentSecurityNonceEngine::compile(ws_sc).unwrap_err(),
        ContentSecurityNonceError::InvalidDirectiveValue(_)
    ));
    let mut ws_st: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = ws_st.set_style_src_extra(Some("   ".to_owned()));
    assert!(matches!(
        ContentSecurityNonceEngine::compile(ws_st).unwrap_err(),
        ContentSecurityNonceError::InvalidDirectiveValue(_)
    ));
    let ws_ex: ContentSecurityNonceConfig =
        ContentSecurityNonceConfig::default().add_extra_directive("worker-src", "   ");
    assert!(matches!(
        ContentSecurityNonceEngine::compile(ws_ex).unwrap_err(),
        ContentSecurityNonceError::InvalidDirectiveValue(_)
    ));
    let mut cfg_no_script: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = cfg_no_script
        .set_nonce_in_script_src(false)
        .set_strict_dynamic(false)
        .set_nonce_in_style_src(false)
        .set_style_src_extra(Some("'self'".to_owned()));
    let eng_no_script: ContentSecurityNonceEngine =
        ContentSecurityNonceEngine::compile(cfg_no_script).unwrap();
    assert!(format!("{eng_no_script:?}").contains("ContentSecurityNonceEngine"));
    let mut cfg_sd_only: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = cfg_sd_only
        .set_nonce_in_script_src(false)
        .set_strict_dynamic(true)
        .set_script_src_extra(None);
    assert!(ContentSecurityNonceEngine::compile(cfg_sd_only).is_ok());
    let mut cfg_sd_extra: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = cfg_sd_extra
        .set_nonce_in_script_src(false)
        .set_strict_dynamic(true)
        .set_script_src_extra(Some("https:".to_owned()));
    assert!(ContentSecurityNonceEngine::compile(cfg_sd_extra).is_ok());
    let mut cfg_sc_extra_only: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = cfg_sc_extra_only
        .set_nonce_in_script_src(false)
        .set_strict_dynamic(false)
        .set_script_src_extra(Some("'self'".to_owned()));
    assert!(ContentSecurityNonceEngine::compile(cfg_sc_extra_only).is_ok());
    let mut cfg_nonce_no_sd: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = cfg_nonce_no_sd
        .set_nonce_in_script_src(true)
        .set_strict_dynamic(false)
        .set_report_to_group(Some("csp-grp".to_owned()))
        .set_report_to_url(None);
    assert!(ContentSecurityNonceEngine::compile(cfg_nonce_no_sd).is_ok());
    let bad_opt_cfgs: [ContentSecurityNonceConfig; 6] = [
        {
            let mut c: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
            let _: &mut ContentSecurityNonceConfig = c.set_base_uri(Some("bad;x".to_owned()));
            c
        },
        {
            let mut c: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
            let _: &mut ContentSecurityNonceConfig = c.set_object_src(Some("bad;x".to_owned()));
            c
        },
        {
            let mut c: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
            let _: &mut ContentSecurityNonceConfig =
                c.set_frame_ancestors(Some("bad;x".to_owned()));
            c
        },
        {
            let mut c: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
            let _: &mut ContentSecurityNonceConfig = c.set_img_src(Some("bad;x".to_owned()));
            c
        },
        {
            let mut c: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
            let _: &mut ContentSecurityNonceConfig = c.set_font_src(Some("bad;x".to_owned()));
            c
        },
        {
            let mut c: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
            let _: &mut ContentSecurityNonceConfig = c.set_connect_src(Some("bad;x".to_owned()));
            c
        },
    ];
    for bad_c in bad_opt_cfgs {
        assert!(matches!(
            ContentSecurityNonceEngine::compile(bad_c).unwrap_err(),
            ContentSecurityNonceError::InvalidDirectiveValue(_)
        ));
    }
    let bad_zero_cfgs: [ContentSecurityNonceConfig; 3] = [
        {
            let mut c: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
            let _: &mut ContentSecurityNonceConfig = c
                .set_rewrite_html_placeholders(false)
                .set_inject_script_tags(true)
                .set_inject_style_tags(false)
                .set_max_html_body_bytes(0);
            c
        },
        {
            let mut c: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
            let _: &mut ContentSecurityNonceConfig = c
                .set_rewrite_html_placeholders(false)
                .set_inject_script_tags(false)
                .set_inject_style_tags(true)
                .set_max_html_body_bytes(0);
            c
        },
        {
            let mut c: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
            let _: &mut ContentSecurityNonceConfig = c
                .set_rewrite_html_placeholders(false)
                .set_inject_script_tags(false)
                .set_inject_style_tags(false)
                .set_max_html_body_bytes(0)
                .set_path_rules(vec![{
                    let mut pr: NoncePathRule = NoncePathRule::new("/s");
                    let _: &mut NoncePathRule = pr.set_inject_style_tags(Some(true));
                    pr
                }]);
            c
        },
    ];
    for bad_z in bad_zero_cfgs {
        assert_eq!(
            ContentSecurityNonceEngine::compile(bad_z).unwrap_err(),
            ContentSecurityNonceError::InvalidMaxBodyBytes
        );
    }
    let mut bad_init_cfg: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = bad_init_cfg.set_html_placeholder(String::new());
    assert_eq!(
        ContentSecurityNoncePlugin::init(bad_init_cfg).unwrap_err(),
        ContentSecurityNonceError::InvalidPlaceholder
    );
    assert!(html_attrs_contain_nonce(b" /async nonce = \"ok\""));
    assert!(html_attrs_contain_nonce(b"type=module nonce='ok'"));
    assert!(!html_attrs_contain_nonce(b"async/>"));
    assert!(!html_attrs_contain_nonce(b"type=text>"));
    assert!(!html_attrs_contain_nonce(b"type=\"unclosed"));
    assert!(!html_attrs_contain_nonce(b"type='unclosed"));
    assert!(replace_html_placeholders(b"{{CSP_NONCE}} tail {", b"{{CSP_NONCE}}", b"NN").is_some());
    assert!(stamp_html_tags(b"<!-- no dash at all", b"NN", true, true).is_none());
    assert!(stamp_html_tags(b"<!-- a - b --><script>1</script>", b"NN", true, false).is_some());
    assert!(stamp_html_tags(b"<!-- trailing -", b"NN", true, true).is_none());
    assert!(stamp_html_tags(b"<script/>", b"NN", true, false).is_some());
    assert!(stamp_html_tags(b"<script", b"NN", true, false).is_none());
    assert!(stamp_html_tags(b"<style", b"NN", false, true).is_none());
    assert!(stamp_html_tags(b"<style>a{}</style>", b"NN", false, true).is_some());
    assert!(
        rewrite_html_body(b"<style>a{}</style>", b"NN", false, b"{{N}}", false, true).is_some()
    );
    assert!(rewrite_html_body(b"{{N}}", b"NN", true, b"{{N}}", false, false).is_some());
    assert!(
        rewrite_html_body(b"<script>a</script>", b"NN", false, b"{{N}}", true, false).is_some()
    );
    let mut r_empty: Response = Response::default();
    update_content_length_if_present(&mut r_empty, "10");
    r_empty.get_mut_headers().insert(
        "x-not-con-len1".to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    r_empty
        .get_mut_headers()
        .insert("Content-Length".to_owned(), VecDeque::new());
    update_content_length_if_present(&mut r_empty, "10");
    update_content_length_if_present(&mut r_empty, "10");
    update_content_length_if_present(&mut r_empty, "20");
    assert_eq!(
        find_response_header_ci(r_empty.get_headers(), CONTENT_LENGTH),
        Some("20")
    );
    let mut r_small_empty: Response = Response::default();
    r_small_empty
        .get_mut_headers()
        .insert(CONTENT_TYPE.to_owned(), VecDeque::new());
    r_small_empty.set_header("x-other-name", "v");
    assert!(find_response_header_ci(r_small_empty.get_headers(), CONTENT_TYPE).is_none());
    upsert_response_header_fast(&mut r_small_empty, "x-custom-len", "5");
    for i in 0..24usize {
        r_small_empty.set_header(format!("x-fill-{i}"), "v");
    }
    r_small_empty
        .get_mut_headers()
        .insert("X-Mixed-Empty".to_owned(), VecDeque::new());
    r_small_empty
        .get_mut_headers()
        .insert("x-lower-empty".to_owned(), VecDeque::new());
    assert!(find_response_header_ci(r_small_empty.get_headers(), "x-mixed-empty").is_none());
    assert!(find_response_header_ci(r_small_empty.get_headers(), "x-lower-empty").is_none());
    let mut ctx_attr: Context = Context::default();
    ctx_attr.set_attribute("unrelated_key", 1u8);
    assert!(find_attr_ref(ctx_attr.get_attributes(), ATTR_MAP_KEY_NONCE).is_none());
    let _: Option<ArcAnySendSync> = ctx_attr
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_NONCE.to_owned(), Arc::new(9u32));
    let _: Option<ArcAnySendSync> = ctx_attr
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(9u32));
    store_nonce_reusing_slot(&mut ctx_attr, generate_nonce(NonceSize::Bits128));
    store_summary_reusing_slot(&mut ctx_attr, ContentSecurityNonceSummary::default());
    assert!(ContentSecurityNoncePlugin::get_nonce(&ctx_attr).is_some());
    assert!(ContentSecurityNoncePlugin::get_summary(&ctx_attr).is_some());
    let mut ex_cfg: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default()
        .add_excluded_path("/")
        .add_excluded_path("/longer-exact")
        .add_excluded_path("/ex")
        .add_excluded_prefix("/pref")
        .add_path_rule(NoncePathRule::new("/rule-a").with_mode(NoncePolicyMode::ReportOnly));
    let _: &mut ContentSecurityNonceConfig = ex_cfg.set_emit_diagnostic_header(false);
    let ex_eng: ContentSecurityNonceEngine = ContentSecurityNonceEngine::compile(ex_cfg).unwrap();
    let mut ctx_ex: Context = Context::default();
    ctx_ex.get_mut_request().set_path("/".to_owned());
    assert!(ex_eng.process_request(&mut ctx_ex).is_none());
    ctx_ex.get_mut_request().set_path("/a".to_owned());
    assert!(ex_eng.process_request(&mut ctx_ex).is_some());
    ctx_ex.get_mut_request().set_path("/pref_other".to_owned());
    assert!(ex_eng.process_request(&mut ctx_ex).is_some());
    ctx_ex.get_mut_request().set_path("/rule-b".to_owned());
    assert!(ex_eng.process_request(&mut ctx_ex).is_some());
    let mut ex_big_cfg: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    for i in 0..20usize {
        ex_big_cfg = ex_big_cfg.add_excluded_path(format!("/item-{i:02}"));
    }
    let ex_big_eng: ContentSecurityNonceEngine =
        ContentSecurityNonceEngine::compile(ex_big_cfg).unwrap();
    ctx_ex.get_mut_request().set_path("/item-99".to_owned());
    assert!(ex_big_eng.process_request(&mut ctx_ex).is_some());
    ctx_ex
        .get_mut_request()
        .set_path("/very-long-not-excluded-path".to_owned());
    assert!(ex_big_eng.process_request(&mut ctx_ex).is_some());
    ctx_ex.get_mut_request().set_path("/item-000".to_owned());
    assert!(ex_big_eng.process_request(&mut ctx_ex).is_some());
    let mut root_rule_cfg: ContentSecurityNonceConfig =
        ContentSecurityNonceConfig::monitor_audit().add_path_rule(NoncePathRule::new("/"));
    let _: &mut ContentSecurityNonceConfig = root_rule_cfg.set_emit_diagnostic_header(false);
    let root_rule_eng: ContentSecurityNonceEngine =
        ContentSecurityNonceEngine::compile(root_rule_cfg).unwrap();
    let mut ctx_mon: Context = Context::default();
    ctx_mon.get_mut_request().set_path("/any".to_owned());
    let _: Option<ContentSecurityNonce> = root_rule_eng.process_request(&mut ctx_mon);
    let sm: ContentSecurityNonceSummary = root_rule_eng.process_response(&mut ctx_mon);
    assert_eq!(sm.get_action(), ContentSecurityNonceAction::Monitored);
    let mut html_only_cfg: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = html_only_cfg
        .set_html_only_header(true)
        .set_emit_diagnostic_header(true)
        .set_rewrite_html_placeholders(false)
        .set_inject_script_tags(false)
        .set_inject_style_tags(true);
    let html_only_eng: ContentSecurityNonceEngine =
        ContentSecurityNonceEngine::compile(html_only_cfg.clone()).unwrap();
    let mut ctx_json: Context = Context::default();
    ctx_json.get_mut_request().set_path("/api".to_owned());
    ctx_json
        .get_mut_response()
        .set_header(CONTENT_TYPE, "application/json")
        .set_body(b"{}");
    let _: Option<ContentSecurityNonce> = html_only_eng.process_request(&mut ctx_json);
    assert_eq!(
        html_only_eng.process_response(&mut ctx_json).get_action(),
        ContentSecurityNonceAction::Skipped
    );
    let mut ctx_empty_html: Context = Context::default();
    ctx_empty_html
        .get_mut_request()
        .set_path("/empty".to_owned());
    ctx_empty_html
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/html")
        .set_body(b"");
    let _: Option<ContentSecurityNonce> = html_only_eng.process_request(&mut ctx_empty_html);
    assert!(
        !html_only_eng
            .process_response(&mut ctx_empty_html)
            .get_html_rewritten()
    );
    let mut ctx_style_only: Context = Context::default();
    ctx_style_only
        .get_mut_request()
        .set_path("/style".to_owned());
    ctx_style_only
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/html")
        .set_body(b"<style>p{}</style>");
    let _: Option<ContentSecurityNonce> = html_only_eng.process_request(&mut ctx_style_only);
    let s_st: ContentSecurityNonceSummary = html_only_eng.process_response(&mut ctx_style_only);
    assert_eq!(s_st.get_tags_stamped(), 1);
    assert_eq!(s_st.get_placeholders_replaced(), 0);
    let _: &mut ContentSecurityNonceConfig = html_only_cfg.set_emit_diagnostic_header(false);
    let html_only_nod: ContentSecurityNonceEngine =
        ContentSecurityNonceEngine::compile(html_only_cfg).unwrap();
    let mut ctx_json2: Context = Context::default();
    ctx_json2.get_mut_request().set_path("/api".to_owned());
    ctx_json2
        .get_mut_response()
        .set_header(CONTENT_TYPE, "application/json");
    let _: Option<ContentSecurityNonce> = html_only_nod.process_request(&mut ctx_json2);
    assert_eq!(
        html_only_nod.process_response(&mut ctx_json2).get_action(),
        ContentSecurityNonceAction::Skipped
    );
    let mut ph_only_cfg: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = ph_only_cfg
        .set_rewrite_html_placeholders(true)
        .set_inject_script_tags(false)
        .set_inject_style_tags(false);
    let ph_only_eng: ContentSecurityNonceEngine =
        ContentSecurityNonceEngine::compile(ph_only_cfg).unwrap();
    let mut ctx_ph: Context = Context::default();
    ctx_ph.get_mut_request().set_path("/ph".to_owned());
    ctx_ph
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/html")
        .set_body(b"{{CSP_NONCE}}");
    let _: Option<ContentSecurityNonce> = ph_only_eng.process_request(&mut ctx_ph);
    let s_ph: ContentSecurityNonceSummary = ph_only_eng.process_response(&mut ctx_ph);
    assert_eq!(s_ph.get_placeholders_replaced(), 1);
    assert_eq!(s_ph.get_tags_stamped(), 0);
    assert!(!is_html_content_type("text/xmlx"));
    assert!(!is_valid_report_url("https://a.test/ "));
    assert!(!html_attrs_contain_nonce(b"type="));
    assert!(!html_attrs_contain_nonce(b"type=  val"));
    assert!(
        replace_html_placeholders(b"{{CSP_NONCE}} 012345678901234 {", b"{{CSP_NONCE}}", b"NN")
            .is_some()
    );
    assert!(stamp_html_tags(b"<!-- -x", b"NN", true, true).is_none());
    assert!(stamp_html_tags(b"<a", b"NN", true, true).is_none());
    assert!(stamp_html_tags(b"<stylex>", b"NN", false, true).is_none());
    assert!(stamp_html_tags(b"<script src=\"x\"", b"NN", true, false).is_none());
    let mut r_diff: Response = Response::default();
    r_diff.set_header("x-a", "1");
    r_diff.set_header("x-not-con-len1", "1");
    update_content_length_if_present(&mut r_diff, "10");
    upsert_response_header_fast(&mut r_diff, "x-custom-len", "5");
    for i in 0..24usize {
        r_diff.set_header(format!("x-big-{i}"), "1");
    }
    upsert_response_header_fast(&mut r_diff, "x-custom-len", "9");
    let mut bad_rule_cfg: ContentSecurityNonceConfig =
        ContentSecurityNonceConfig::default().add_path_rule(NoncePathRule::new("no-slash"));
    assert!(matches!(
        ContentSecurityNonceEngine::compile(bad_rule_cfg).unwrap_err(),
        ContentSecurityNonceError::InvalidPathRule(_)
    ));
    bad_rule_cfg = ContentSecurityNonceConfig::default().add_excluded_prefix("no-slash");
    assert!(matches!(
        ContentSecurityNonceEngine::compile(bad_rule_cfg).unwrap_err(),
        ContentSecurityNonceError::InvalidPathRule(_)
    ));
    let mut rule_rw_zero: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = rule_rw_zero
        .set_rewrite_html_placeholders(false)
        .set_inject_script_tags(false)
        .set_inject_style_tags(false)
        .set_max_html_body_bytes(0)
        .set_path_rules(vec![{
            let mut pr: NoncePathRule = NoncePathRule::new("/rw");
            let _: &mut NoncePathRule = pr.set_rewrite_html(Some(true));
            pr
        }]);
    assert_eq!(
        ContentSecurityNonceEngine::compile(rule_rw_zero).unwrap_err(),
        ContentSecurityNonceError::InvalidMaxBodyBytes
    );
    let ex2_eng: ContentSecurityNonceEngine = ContentSecurityNonceEngine::compile(
        ContentSecurityNonceConfig::default()
            .add_excluded_path("/")
            .add_excluded_path("/a")
            .add_excluded_path("/ex")
            .add_excluded_prefix("/p1")
            .add_excluded_prefix("/p2-longer"),
    )
    .unwrap();
    let mut ctx_ex2: Context = Context::default();
    ctx_ex2.get_mut_request().set_path("x".to_owned());
    assert!(ex2_eng.process_request(&mut ctx_ex2).is_some());
    ctx_ex2.get_mut_request().set_path("/ez".to_owned());
    assert!(ex2_eng.process_request(&mut ctx_ex2).is_some());
    let mut script_only_cfg: ContentSecurityNonceConfig = ContentSecurityNonceConfig::default();
    let _: &mut ContentSecurityNonceConfig = script_only_cfg
        .set_rewrite_html_placeholders(false)
        .set_inject_script_tags(true)
        .set_inject_style_tags(false);
    let script_only_eng: ContentSecurityNonceEngine =
        ContentSecurityNonceEngine::compile(script_only_cfg).unwrap();
    let mut ctx_sc_only: Context = Context::default();
    ctx_sc_only.get_mut_request().set_path("/sc".to_owned());
    ctx_sc_only
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/html")
        .set_body(b"<script>1</script>");
    let _: Option<ContentSecurityNonce> = script_only_eng.process_request(&mut ctx_sc_only);
    assert!(
        script_only_eng
            .process_response(&mut ctx_sc_only)
            .get_html_rewritten()
    );
    let no_rw_eng: ContentSecurityNonceEngine =
        ContentSecurityNonceEngine::compile(ContentSecurityNonceConfig::api_header_only()).unwrap();
    let mut ctx_norw: Context = Context::default();
    ctx_norw.get_mut_request().set_path("/html".to_owned());
    ctx_norw
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/html")
        .set_body(b"<script>1</script>");
    let _: Option<ContentSecurityNonce> = no_rw_eng.process_request(&mut ctx_norw);
    let s_norw: ContentSecurityNonceSummary = no_rw_eng.process_response(&mut ctx_norw);
    assert!(s_norw.get_header_applied());
    assert!(!s_norw.get_html_rewritten());
}
