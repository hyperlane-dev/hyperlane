use super::*;

fn set_req_hdr(ctx: &mut Context, k: &str, v: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(v.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(k.to_owned(), dq);
}

fn set_resp_hdr(ctx: &mut Context, k: &str, v: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(v.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_response()
        .get_mut_headers()
        .insert(k.to_owned(), dq);
}

fn add_unrelated_attr(ctx: &mut Context) {
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert("unrelated_key".to_owned(), Arc::new(42u32));
}

#[test]
fn test_simd_delim_and_hex_decoders() {
    assert_eq!(find_delim_simd(b"abc=def", b'='), Some(3));
    assert_eq!(find_delim_simd(b"abcdefgh=ijkl", b'='), Some(8));
    assert_eq!(find_delim_simd(b"0123456789abcdef=tail", b'='), Some(16));
    assert_eq!(
        find_delim_simd(b"0123456789abcdef0123456789abcdef;end", b';'),
        Some(32)
    );
    assert_eq!(
        find_delim_simd(b"0123456789abcdef0123456789abcdef", b';'),
        None
    );
    assert_eq!(find_delim_simd(b"short", b';'), None);
    assert_eq!(find_delim_simd(b"0123456789ab", b';'), None);

    assert!(!is_all_ascii_hex_64_simd(b"short"));
    assert!(is_all_ascii_hex_64_simd(FP_A.as_bytes()));
    assert!(is_all_ascii_hex_64_simd(
        FP_A.to_ascii_uppercase().as_bytes()
    ));
    let mut bad_hex: [u8; 64] =
        *b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    bad_hex[50] = b'g';
    assert!(!is_all_ascii_hex_64_simd(&bad_hex));
    bad_hex[50] = b'0';
    bad_hex[0] = b'/';
    assert!(!is_all_ascii_hex_64_simd(&bad_hex));

    let fp_raw: [u8; 32] = decode_sha256_hex_simd(FP_A).unwrap();
    assert_eq!(
        decode_sha256_hex_simd(&format!("sha256={FP_A}")),
        Some(fp_raw)
    );
    assert_eq!(
        decode_sha256_hex_simd(&format!("SHA256:{FP_A}")),
        Some(fp_raw)
    );
    assert_eq!(
        decode_sha256_hex_simd(&format!("sha-256={FP_A}")),
        Some(fp_raw)
    );
    assert_eq!(
        decode_sha256_hex_simd(&format!("SHA-256:{FP_A}")),
        Some(fp_raw)
    );
    assert_eq!(
        decode_sha256_hex_simd(&format!("\"{FP_A_COLON}\"")),
        Some(fp_raw)
    );
    assert_eq!(decode_sha256_hex_simd("not-hex"), None);
    let bad_64: String = format!("{}z", &FP_A[..63]);
    assert_eq!(decode_sha256_hex_simd(&bad_64), None);
    let bad_colon_hex: String = FP_A_COLON.replacen("01", "zz", 1);
    assert_eq!(decode_sha256_hex_simd(&bad_colon_hex), None);
    let bad_colon_lo: String = FP_A_COLON.replacen("01", "0z", 1);
    assert_eq!(decode_sha256_hex_simd(&bad_colon_lo), None);
    let bad_colon_sep: String = FP_A_COLON.replacen(':', "-", 1);
    assert_eq!(decode_sha256_hex_simd(&bad_colon_sep), None);

    let mut hex_out: String = String::new();
    encode_sha256_hex_into(&fp_raw, &mut hex_out);
    assert_eq!(hex_out, FP_A);
    assert_eq!(length_mask_bit(0), 1);
    assert_eq!(length_mask_bit(100), 1u64 << 63);
    assert_eq!(normalize_request_path("/"), "/");
    assert_eq!(normalize_request_path("///"), "/");
    assert_eq!(normalize_request_path("/api/v1/"), "/api/v1");
    assert!(!matches_segment_prefix(b"/a", b"/api"));
    assert!(!matches_segment_prefix(b"/apx", b"/api"));
    assert!(!matches_segment_prefix(b"/xbi", b"/api"));
    assert!(matches_segment_prefix(b"/api", b"/api"));
    assert!(matches_segment_prefix(b"/api/v1", b"/api"));
    assert!(!matches_segment_prefix(b"/apiv1", b"/api"));
}

#[test]
fn test_xfcc_dn_and_date_parsers() {
    let xfcc: &str = concat!(
        "By=spiffe://prod.mesh/ns/edge/sa/gw;",
        "Hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef;",
        "Subject=\"CN=billing-svc,OU=payments,O=Acme \\\"Corp\\\"\";",
        "URI=spiffe://prod.mesh/ns/payments/sa/billing;",
        "DNS=billing.internal.example;",
        "Cert=pemdata;",
        "Unknown=ignored;",
        "Hash=ignored_duplicate;",
        "Empty=,",
        "By=spiffe://second.hop"
    );
    let p: ParsedXfcc<'_> = parse_xfcc_header(xfcc);
    assert!(!p.malformed);
    assert_eq!(p.by, Some("spiffe://prod.mesh/ns/edge/sa/gw"));
    assert_eq!(p.hash, Some(FP_A));
    assert_eq!(p.uri, Some("spiffe://prod.mesh/ns/payments/sa/billing"));
    assert_eq!(p.dns, Some("billing.internal.example"));
    assert_eq!(p.cert, Some("pemdata"));
    assert!(p.subject.is_some());

    let p_qcomma: ParsedXfcc<'_> = parse_xfcc_header("Subject=\"CN=a\" , Hash=ignored");
    assert!(!p_qcomma.malformed);
    assert_eq!(p_qcomma.subject, Some("CN=a"));
    assert_eq!(p_qcomma.hash, None);

    let p_semi_only: ParsedXfcc<'_> = parse_xfcc_header(" ; ; ");
    assert!(!p_semi_only.malformed);
    assert!(parse_xfcc_header("noequals").malformed);
    assert!(parse_xfcc_header("=val").malformed);
    assert!(parse_xfcc_header("Subject=\"unterminated").malformed);
    assert!(parse_xfcc_header("Subject=\"ok\"garbage").malformed);
    assert!(parse_xfcc_header("Subject=\"escaped\\\"").malformed);
    let p_trailing_q: ParsedXfcc<'_> = parse_xfcc_header("Subject=\"ok\"  ");
    assert!(!p_trailing_q.malformed);
    assert_eq!(p_trailing_q.subject, Some("ok"));
    let p_comma_unquoted: ParsedXfcc<'_> = parse_xfcc_header("URI=spiffe://a/b,URI=spiffe://c/d");
    assert_eq!(p_comma_unquoted.uri, Some("spiffe://a/b"));
    let p_lead_comma: ParsedXfcc<'_> = parse_xfcc_header(",Hash=abc");
    assert!(!p_lead_comma.malformed);
    assert_eq!(p_lead_comma.hash, None);

    assert_eq!(extract_dn_attribute("", "CN"), None);
    assert_eq!(
        extract_dn_attribute("CN=svc-a,OU=core,O=Acme", "CN"),
        Some("svc-a")
    );
    assert_eq!(
        extract_dn_attribute("/C=US/CN=svc-b/OU=edge", "OU"),
        Some("edge")
    );
    assert_eq!(extract_dn_attribute("CN=,O=Acme", "CN"), None);
    assert_eq!(extract_dn_attribute("broken,O=Acme", "CN"), None);

    assert!(days_from_civil(2025, 0, 1).is_none());
    assert!(days_from_civil(2025, 13, 1).is_none());
    assert!(days_from_civil(2025, 1, 0).is_none());
    assert!(days_from_civil(2025, 1, 32).is_none());
    assert_eq!(days_from_civil(1970, 1, 1), Some(0));
    assert!(days_from_civil(-1, 2, 15).is_some());

    let months: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    for (idx, m) in months.iter().enumerate() {
        assert_eq!(parse_month_abbr(m), Some((idx + 1) as u32));
    }
    assert_eq!(parse_month_abbr("X"), None);
    assert_eq!(parse_month_abbr("Foo"), None);

    assert_eq!(parse_hms_seconds("00:00:00"), Some(0));
    assert_eq!(parse_hms_seconds("23:59:59"), Some(86_399));
    assert_eq!(parse_hms_seconds("12:00"), None);
    assert_eq!(parse_hms_seconds("12-00:00"), None);
    assert_eq!(parse_hms_seconds("12:00-00"), None);
    assert_eq!(parse_hms_seconds("xx:00:00"), None);
    assert_eq!(parse_hms_seconds("00:xx:00"), None);
    assert_eq!(parse_hms_seconds("00:00:xx"), None);
    assert_eq!(parse_hms_seconds("24:00:00"), None);
    assert_eq!(parse_hms_seconds("00:60:00"), None);
    assert_eq!(parse_hms_seconds("00:00:60"), None);

    assert_eq!(parse_cert_not_after_unix(""), None);
    assert_eq!(parse_cert_not_after_unix("1893456000"), Some(1_893_456_000));
    assert!(parse_cert_not_after_unix("Sun, 06 Nov 2099 08:49:37 GMT").is_some());
    assert!(parse_cert_not_after_unix("Sun, 06 Nov 2099 08:49:37 UTC").is_none());
    assert!(parse_cert_not_after_unix("Sun, 06 Nov 2099 08:49:37 GMT extra").is_none());
    assert!(parse_cert_not_after_unix("Sun, 06 Nov 1960 08:49:37 GMT").is_none());
    assert!(parse_cert_not_after_unix("Sun, bad").is_none());
    assert!(parse_cert_not_after_unix("Sun, xx Nov 2099 08:49:37 GMT").is_none());
    assert!(parse_cert_not_after_unix("Sun, 06 Foo 2099 08:49:37 GMT").is_none());
    assert!(parse_cert_not_after_unix("Sun, 06 Nov xxxx 08:49:37 GMT").is_none());
    assert!(parse_cert_not_after_unix("Sun, 06 Nov 2099 99:00:00 GMT").is_none());
    assert!(parse_cert_not_after_unix("Sun, 99 Nov 2099 08:49:37 GMT").is_none());

    assert!(parse_cert_not_after_unix("Nov  6 08:49:37 2099 GMT").is_some());
    assert!(parse_cert_not_after_unix("Nov  6 08:49:37 2099 UTC").is_none());
    assert!(parse_cert_not_after_unix("Nov  6 08:49:37 2099 GMT extra").is_none());
    assert!(parse_cert_not_after_unix("Nov  6 08:49:37 1960 GMT").is_none());
    assert!(parse_cert_not_after_unix("Nov").is_none());
    assert!(parse_cert_not_after_unix("Foo  6 08:49:37 2099 GMT").is_none());
    assert!(parse_cert_not_after_unix("Nov xx 08:49:37 2099 GMT").is_none());
    assert!(parse_cert_not_after_unix("Nov  6 99:49:37 2099 GMT").is_none());
    assert!(parse_cert_not_after_unix("Nov  6 08:49:37 xxxx GMT").is_none());
    assert!(parse_cert_not_after_unix("Nov 99 08:49:37 2099 GMT").is_none());
}

#[test]
fn test_cidr_dir16_and_spiffe_and_errors() {
    let cidrs: CompiledProxyCidrs = compile_proxy_cidrs(&[
        "10.0.0.0/8".to_owned(),
        "10.1.0.0/16".to_owned(),
        "192.168.1.0/24".to_owned(),
        "192.168.2.0/24".to_owned(),
        "192.168.1.10/32".to_owned(),
        "203.0.113.5".to_owned(),
        "fd00::/8".to_owned(),
        "fd01::/16".to_owned(),
        "2001:db8::1/128".to_owned(),
        "2001:db8::2".to_owned(),
    ])
    .unwrap();
    assert!(proxy_cidr_contains(
        &cidrs,
        IpAddr::V4(Ipv4Addr::new(10, 5, 6, 7))
    ));
    assert!(proxy_cidr_contains(
        &cidrs,
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 55))
    ));
    assert!(proxy_cidr_contains(
        &cidrs,
        IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1))
    ));
    assert!(!proxy_cidr_contains(
        &cidrs,
        IpAddr::V4(Ipv4Addr::new(192, 168, 3, 1))
    ));
    assert!(!proxy_cidr_contains(
        &cidrs,
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))
    ));
    assert!(!proxy_cidr_contains(
        &cidrs,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
    ));
    assert!(proxy_cidr_contains(
        &cidrs,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))
    ));
    assert!(proxy_cidr_contains(
        &cidrs,
        IpAddr::V6("::ffff:10.0.0.1".parse::<Ipv6Addr>().unwrap())
    ));
    assert!(!proxy_cidr_contains(
        &cidrs,
        IpAddr::V6("::ffff:8.8.8.8".parse::<Ipv6Addr>().unwrap())
    ));
    assert!(proxy_cidr_contains(
        &cidrs,
        IpAddr::V6("fd12::1".parse::<Ipv6Addr>().unwrap())
    ));
    assert!(proxy_cidr_contains(
        &cidrs,
        IpAddr::V6("2001:db8::2".parse::<Ipv6Addr>().unwrap())
    ));
    assert!(!proxy_cidr_contains(
        &cidrs,
        IpAddr::V6("2001:db9::1".parse::<Ipv6Addr>().unwrap())
    ));

    let v6_only: CompiledProxyCidrs = compile_proxy_cidrs(&["::/0".to_owned()]).unwrap();
    assert!(!proxy_cidr_contains(
        &v6_only,
        IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))
    ));
    assert!(proxy_cidr_contains(
        &v6_only,
        IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap())
    ));

    let v4_all: CompiledProxyCidrs = compile_proxy_cidrs(&["0.0.0.0/0".to_owned()]).unwrap();
    assert!(proxy_cidr_contains(
        &v4_all,
        IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))
    ));
    assert!(!proxy_cidr_contains(
        &v4_all,
        IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap())
    ));

    assert!(!compile_proxy_cidrs(&[]).unwrap().has_rules);
    assert!(parse_cidr_rule("").is_err());
    assert!(parse_cidr_rule("not-an-ip").is_err());
    assert!(parse_cidr_rule("10.0.0.0/abc").is_err());
    assert!(parse_cidr_rule("10.0.0.0/33").is_err());
    assert!(parse_cidr_rule("fd00::/abc").is_err());
    assert!(parse_cidr_rule("fd00::/129").is_err());
    assert_eq!(merge_ipv4_ranges(vec![(1, 5), (2, 3)]), vec![(1, 5)]);
    assert_eq!(merge_ipv6_ranges(vec![(1, 5), (2, 3)]), vec![(1, 5)]);

    let r_td: CompiledSpiffeRule = compile_spiffe_rule("spiffe://prod.mesh").unwrap();
    assert!(matches_spiffe_rule("spiffe://prod.mesh/ns/a/sa/b", &r_td));
    assert!(matches_spiffe_rule("spiffe://PROD.MESH", &r_td));
    assert!(!matches_spiffe_rule("spiffe://prod.mesh.evil/a", &r_td));
    assert!(!matches_spiffe_rule("spiffe://prod", &r_td));
    assert!(!matches_spiffe_rule("spiffe://other.mesh/ns/a", &r_td));

    let r_wild: CompiledSpiffeRule = compile_spiffe_rule("spiffe://prod.mesh/ns/pay/*").unwrap();
    assert!(matches_spiffe_rule(
        "spiffe://prod.mesh/ns/pay/sa/api",
        &r_wild
    ));
    assert!(!matches_spiffe_rule(
        "spiffe://prod.mesh/ns/payments",
        &r_wild
    ));

    let r_slash: CompiledSpiffeRule = compile_spiffe_rule("spiffe://prod.mesh/ns/pay/").unwrap();
    assert!(r_slash.is_prefix);

    let r_exact: CompiledSpiffeRule =
        compile_spiffe_rule("spiffe://prod.mesh/ns/pay/sa/api").unwrap();
    assert!(matches_spiffe_rule(
        "spiffe://prod.mesh/ns/pay/sa/api",
        &r_exact
    ));
    assert!(!matches_spiffe_rule(
        "spiffe://prod.mesh/ns/pay/sa/api/extra",
        &r_exact
    ));
    assert!(!matches_spiffe_rule(
        "spiffe://prod.mesh/ns/pay/sa/apx",
        &r_exact
    ));

    assert!(compile_spiffe_rule("https://example.com").is_err());
    assert!(compile_spiffe_rule("spiffe://").is_err());
    assert!(compile_spiffe_rule("spiffe:///ns/a").is_err());
    assert!(compile_spiffe_rule("spiffe://bad domain").is_err());
    assert!(compile_spiffe_rule("spiffe://bad\ndomain").is_err());

    let errs: [MtlsGuardError; 10] = [
        MtlsGuardError::AlreadyInitialized,
        MtlsGuardError::InvalidCidr("x".to_owned()),
        MtlsGuardError::InvalidFingerprint("x".to_owned()),
        MtlsGuardError::InvalidSpiffeRule("x".to_owned()),
        MtlsGuardError::InvalidPath("x".to_owned()),
        MtlsGuardError::InvalidRuleName("x".to_owned()),
        MtlsGuardError::InvalidIdentityRule("x".to_owned()),
        MtlsGuardError::InvalidStatusCode(200),
        MtlsGuardError::InvalidContentType("".to_owned()),
        MtlsGuardError::DuplicateRouteRule("/a".to_owned()),
    ];
    for e in &errs {
        assert!(!e.to_string().is_empty());
    }

    assert!(reason_phrase_for_status(400) == "Bad Request");
    assert!(reason_phrase_for_status(401) == "Unauthorized");
    assert!(reason_phrase_for_status(403) == "Forbidden");
    assert!(reason_phrase_for_status(421) == "Misdirected Request");
    assert!(reason_phrase_for_status(495) == "SSL Certificate Error");
    assert!(reason_phrase_for_status(496) == "SSL Certificate Required");
    assert!(reason_phrase_for_status(500) == "Error");
}

#[test]
fn test_presets_config_validation_and_decisions() {
    let presets: [MtlsGuardPreset; 5] = [
        MtlsGuardPreset::SpiffeServiceMesh,
        MtlsGuardPreset::StrictPinnedFingerprints,
        MtlsGuardPreset::NginxIngressClientCert,
        MtlsGuardPreset::EnvoyXfccZeroTrust,
        MtlsGuardPreset::MonitorAudit,
    ];
    for p in presets {
        let eng: MtlsGuardEngine = MtlsGuardEngine::from_preset(p).unwrap();
        assert!(eng.is_enabled());
    }
    let _def: MtlsGuardConfig = MtlsGuardConfig::default();

    let mut bad_unauth: MtlsGuardConfig = MtlsGuardConfig::default();
    bad_unauth.set_unauthenticated_status_code(200);
    assert!(matches!(
        MtlsGuardEngine::compile(bad_unauth),
        Err(MtlsGuardError::InvalidStatusCode(200))
    ));

    let mut bad_forb: MtlsGuardConfig = MtlsGuardConfig::default();
    bad_forb.set_forbidden_status_code(302);
    assert!(matches!(
        MtlsGuardEngine::compile(bad_forb),
        Err(MtlsGuardError::InvalidStatusCode(302))
    ));

    let mut bad_ct: MtlsGuardConfig = MtlsGuardConfig::default();
    bad_ct.set_reject_content_type("text/plain\r\nEvil: 1".to_owned());
    assert!(matches!(
        MtlsGuardEngine::compile(bad_ct),
        Err(MtlsGuardError::InvalidContentType(_))
    ));

    let mut bad_ct_empty: MtlsGuardConfig = MtlsGuardConfig::default();
    bad_ct_empty.set_reject_content_type("   ".to_owned());
    assert!(MtlsGuardEngine::compile(bad_ct_empty).is_err());

    assert!(
        MtlsGuardEngine::compile(MtlsGuardConfig::default().with_trusted_proxy_cidr("bad"))
            .is_err()
    );
    assert!(
        MtlsGuardEngine::compile(MtlsGuardConfig::default().with_revoked_fingerprint("bad"))
            .is_err()
    );
    assert!(
        MtlsGuardEngine::compile(MtlsGuardConfig::default().with_allowed_fingerprint("bad"))
            .is_err()
    );
    assert!(
        MtlsGuardEngine::compile(MtlsGuardConfig::default().with_allowed_spiffe_rule("bad"))
            .is_err()
    );
    assert!(MtlsGuardEngine::compile(MtlsGuardConfig::default().with_allowed_cn("")).is_err());
    assert!(
        MtlsGuardEngine::compile(MtlsGuardConfig::default().with_allowed_ou("bad\x01")).is_err()
    );
    assert!(MtlsGuardEngine::compile(MtlsGuardConfig::default().with_allowed_issuer("")).is_err());
    assert!(MtlsGuardEngine::compile(MtlsGuardConfig::default().with_allowed_dns_san("")).is_err());
    assert!(
        MtlsGuardEngine::compile(MtlsGuardConfig::default().with_excluded_path("no-slash"))
            .is_err()
    );
    assert!(
        MtlsGuardEngine::compile(MtlsGuardConfig::default().with_excluded_path("/has space"))
            .is_err()
    );
    assert!(
        MtlsGuardEngine::compile(MtlsGuardConfig::default().with_excluded_path("/has\x7f"))
            .is_err()
    );
    assert!(
        MtlsGuardEngine::compile(MtlsGuardConfig::default().with_excluded_prefix("bad")).is_err()
    );
    assert!(
        MtlsGuardEngine::compile(
            MtlsGuardConfig::default().with_route_rule(MtlsRouteRule::exact("", "/a"))
        )
        .is_err()
    );
    assert!(
        MtlsGuardEngine::compile(
            MtlsGuardConfig::default().with_route_rule(MtlsRouteRule::exact("bad\x01", "/a"))
        )
        .is_err()
    );
    assert!(
        MtlsGuardEngine::compile(
            MtlsGuardConfig::default().with_route_rule(MtlsRouteRule::exact("r", "no-slash"))
        )
        .is_err()
    );
    assert!(
        MtlsGuardEngine::compile(
            MtlsGuardConfig::default()
                .with_route_rule(MtlsRouteRule::exact("r1", "/"))
                .with_route_rule(MtlsRouteRule::exact("r2", "/"))
        )
        .is_err()
    );
    assert!(
        MtlsGuardEngine::compile(
            MtlsGuardConfig::default()
                .with_route_rule(MtlsRouteRule::exact("r1", "/a"))
                .with_route_rule(MtlsRouteRule::exact("r2", "/a/"))
        )
        .is_err()
    );
    assert!(
        MtlsGuardEngine::compile(
            MtlsGuardConfig::default()
                .with_route_rule(MtlsRouteRule::prefix("p1", "/a"))
                .with_route_rule(MtlsRouteRule::prefix("p2", "/a"))
        )
        .is_err()
    );
    assert!(
        MtlsGuardEngine::compile(
            MtlsGuardConfig::default()
                .with_route_rule(MtlsRouteRule::exact("r1", "/a").with_allowed_fingerprint("bad"))
        )
        .is_err()
    );

    let decisions: [MtlsGuardDecision; 18] = [
        MtlsGuardDecision::AllowedDisabled,
        MtlsGuardDecision::AllowedExcluded,
        MtlsGuardDecision::AllowedExemptRoute,
        MtlsGuardDecision::AllowedVerified,
        MtlsGuardDecision::AllowedSpiffe,
        MtlsGuardDecision::AllowedPinnedFingerprint,
        MtlsGuardDecision::AllowedSubjectMatch,
        MtlsGuardDecision::AllowedSanMatch,
        MtlsGuardDecision::BlockedMissingCert,
        MtlsGuardDecision::BlockedVerifyFailed,
        MtlsGuardDecision::BlockedExpiredCert,
        MtlsGuardDecision::BlockedRevokedFingerprint,
        MtlsGuardDecision::BlockedUntrustedProxy,
        MtlsGuardDecision::BlockedUnpinnedFingerprint,
        MtlsGuardDecision::BlockedSpiffeDenied,
        MtlsGuardDecision::BlockedSubjectDenied,
        MtlsGuardDecision::BlockedSanDenied,
        MtlsGuardDecision::BlockedMalformedHeader,
    ];
    for d in decisions {
        let _: bool = d.is_unauthenticated();
        assert!(!d.status_label(false, MtlsGuardMode::Block).is_empty());
        assert!(!d.status_label(true, MtlsGuardMode::Block).is_empty());
        assert!(!d.status_label(false, MtlsGuardMode::TagOnly).is_empty());
    }
}

#[test]
fn test_full_policy_matrix_exclusions_routes_crl_expiry_and_spoofing() {
    let mut cfg: MtlsGuardConfig = MtlsGuardConfig::spiffe_service_mesh()
        .with_allowed_fingerprint(FP_A)
        .with_revoked_fingerprint(FP_B)
        .with_allowed_spiffe_rule("spiffe://prod.mesh/ns/pay/*")
        .with_allowed_spiffe_rule("spiffe://prod.mesh/ns/pay/*")
        .with_allowed_cn("billing-svc")
        .with_allowed_cn("billing-svc")
        .with_allowed_ou("payments")
        .with_allowed_issuer("CN=MeshRootCA")
        .with_allowed_dns_san("billing.internal")
        .with_excluded_path("/")
        .with_excluded_path("/metrics")
        .with_excluded_path("/metrics")
        .with_excluded_prefix("/public")
        .with_excluded_prefix("/public")
        .with_route_rule(MtlsRouteRule::exact("exempt_ping", "/ping").with_exempt(true))
        .with_route_rule(MtlsRouteRule::exact("root_rule", "/root_only"))
        .with_route_rule(
            MtlsRouteRule::prefix("admin_pin", "/admin")
                .with_require_pinned_fingerprint(true)
                .with_allowed_fingerprint(FP_A)
                .with_allowed_spiffe_rule("spiffe://admin.mesh")
                .with_allowed_cn("admin-cli")
                .with_allowed_dns_san("admin.internal"),
        )
        .with_route_rule(MtlsRouteRule::prefix("catchall", "/"));
    cfg.set_accept_nginx_ssl_headers(true);
    let eng: MtlsGuardEngine = MtlsGuardEngine::compile(cfg).unwrap();
    let trusted: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)));
    let untrusted: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)));

    let mut ctx: Context = Context::default();
    add_unrelated_attr(&mut ctx);
    ctx.get_mut_request().set_path("/".to_owned());
    assert_eq!(
        eng.evaluate_request_at_unix(trusted, &mut ctx, 1000),
        Some(Status::Continue)
    );
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::AllowedExcluded
    );

    ctx.get_mut_request().set_path("/metrics".to_owned());
    assert_eq!(
        eng.evaluate_request_at_unix(trusted, &mut ctx, 1000),
        Some(Status::Continue)
    );
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::AllowedExcluded
    );

    ctx.get_mut_request()
        .set_path("/public/logo.png".to_owned());
    assert_eq!(
        eng.evaluate_request_at_unix(trusted, &mut ctx, 1000),
        Some(Status::Continue)
    );
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::AllowedExcluded
    );

    ctx.get_mut_request().set_path("/ping".to_owned());
    assert_eq!(
        eng.evaluate_request_at_unix(trusted, &mut ctx, 1000),
        Some(Status::Continue)
    );
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::AllowedExemptRoute
    );

    ctx.get_mut_request().set_path("/api/v1/charge".to_owned());
    let valid_xfcc: String = format!(
        "Hash={FP_A};Subject=\"CN=billing-svc,OU=payments\";URI=spiffe://prod.mesh/ns/pay/sa/billing;DNS=billing.internal"
    );
    set_req_hdr(&mut ctx, HEADER_X_FORWARDED_CLIENT_CERT, &valid_xfcc);
    set_req_hdr(&mut ctx, HEADER_X_SSL_CLIENT_I_DN, "CN=MeshRootCA");
    set_req_hdr(&mut ctx, HEADER_X_SSL_CLIENT_NOT_AFTER, "2000");
    assert_eq!(
        eng.evaluate_request_at_unix(trusted, &mut ctx, 1000),
        Some(Status::Continue)
    );
    let sum: MtlsGuardSummary = MtlsGuardPlugin::summary(&ctx).unwrap();
    assert_eq!(sum.get_decision(), MtlsGuardDecision::AllowedSpiffe);
    assert_eq!(sum.get_fingerprint_hex().as_str(), FP_A);
    assert_eq!(
        ctx.get_request()
            .try_get_header_back(HEADER_X_CLIENT_SPIFFE_ID)
            .as_deref(),
        Some("spiffe://prod.mesh/ns/pay/sa/billing")
    );
    assert_eq!(eng.apply_response_sync(&mut ctx), Status::Continue);
    assert_eq!(
        ctx.get_response()
            .try_get_header_back(HEADER_X_MTLS_STATUS)
            .as_deref(),
        Some("verified-spiffe")
    );

    assert_eq!(eng.evaluate_request_at_unix(trusted, &mut ctx, 2500), None);
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::BlockedExpiredCert
    );

    set_req_hdr(&mut ctx, HEADER_X_SSL_CLIENT_NOT_AFTER, "bad-date");
    assert_eq!(eng.evaluate_request_at_unix(trusted, &mut ctx, 1000), None);
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::BlockedMalformedHeader
    );

    set_req_hdr(&mut ctx, HEADER_X_SSL_CLIENT_NOT_AFTER, "9999");
    let revoked_xfcc: String = format!(
        "Hash={FP_B};Subject=\"CN=billing-svc,OU=payments\";URI=spiffe://prod.mesh/ns/pay/sa/billing;DNS=billing.internal"
    );
    set_req_hdr(&mut ctx, HEADER_X_FORWARDED_CLIENT_CERT, &revoked_xfcc);
    assert_eq!(eng.evaluate_request_at_unix(trusted, &mut ctx, 1000), None);
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::BlockedRevokedFingerprint
    );

    assert_eq!(
        eng.evaluate_request_at_unix(untrusted, &mut ctx, 1000),
        None
    );
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::BlockedUntrustedProxy
    );
    assert!(MtlsGuardPlugin::summary(&ctx).unwrap().get_spoof_stripped());
    assert!(
        ctx.get_request()
            .try_get_header_back(HEADER_X_FORWARDED_CLIENT_CERT)
            .is_none()
    );

    assert_eq!(eng.evaluate_request_at_unix(trusted, &mut ctx, 1000), None);
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::BlockedMissingCert
    );

    let malformed_xfcc: &str = "Subject=\"unterminated";
    set_req_hdr(&mut ctx, HEADER_X_FORWARDED_CLIENT_CERT, malformed_xfcc);
    assert_eq!(eng.evaluate_request_at_unix(trusted, &mut ctx, 1000), None);
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::BlockedMalformedHeader
    );

    let bad_fp_xfcc: &str = "Hash=nothex;URI=spiffe://prod.mesh/ns/pay/sa/billing";
    set_req_hdr(&mut ctx, HEADER_X_FORWARDED_CLIENT_CERT, bad_fp_xfcc);
    assert_eq!(eng.evaluate_request_at_unix(trusted, &mut ctx, 1000), None);
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::BlockedMalformedHeader
    );

    let unpinned_xfcc: &str = "Hash=1111111111111111111111111111111111111111111111111111111111111111;URI=spiffe://prod.mesh/ns/pay/sa/billing";
    set_req_hdr(&mut ctx, HEADER_X_FORWARDED_CLIENT_CERT, unpinned_xfcc);
    assert_eq!(eng.evaluate_request_at_unix(trusted, &mut ctx, 1000), None);
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::BlockedUnpinnedFingerprint
    );

    let bad_spiffe_xfcc: String = format!("Hash={FP_A};URI=spiffe://evil.mesh/ns/pay/sa/x");
    set_req_hdr(&mut ctx, HEADER_X_FORWARDED_CLIENT_CERT, &bad_spiffe_xfcc);
    assert_eq!(eng.evaluate_request_at_unix(trusted, &mut ctx, 1000), None);
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::BlockedSpiffeDenied
    );

    let bad_cn_xfcc: String =
        format!("Hash={FP_A};Subject=\"CN=wrong,OU=payments\";URI=spiffe://prod.mesh/ns/pay/sa/x");
    set_req_hdr(&mut ctx, HEADER_X_FORWARDED_CLIENT_CERT, &bad_cn_xfcc);
    assert_eq!(eng.evaluate_request_at_unix(trusted, &mut ctx, 1000), None);
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::BlockedSubjectDenied
    );

    let bad_ou_xfcc: String = format!(
        "Hash={FP_A};Subject=\"CN=billing-svc,OU=wrong\";URI=spiffe://prod.mesh/ns/pay/sa/x"
    );
    set_req_hdr(&mut ctx, HEADER_X_FORWARDED_CLIENT_CERT, &bad_ou_xfcc);
    assert_eq!(eng.evaluate_request_at_unix(trusted, &mut ctx, 1000), None);
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::BlockedSubjectDenied
    );

    let bad_issuer_xfcc: String = format!(
        "Hash={FP_A};Subject=\"CN=billing-svc,OU=payments\";URI=spiffe://prod.mesh/ns/pay/sa/x"
    );
    set_req_hdr(&mut ctx, HEADER_X_FORWARDED_CLIENT_CERT, &bad_issuer_xfcc);
    set_req_hdr(&mut ctx, HEADER_X_SSL_CLIENT_I_DN, "CN=WrongCA");
    assert_eq!(eng.evaluate_request_at_unix(trusted, &mut ctx, 1000), None);
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::BlockedSubjectDenied
    );

    set_req_hdr(&mut ctx, HEADER_X_SSL_CLIENT_I_DN, "CN=MeshRootCA");
    let bad_san_xfcc: String = format!(
        "Hash={FP_A};Subject=\"CN=billing-svc,OU=payments\";URI=spiffe://prod.mesh/ns/pay/sa/x;DNS=other.internal"
    );
    set_req_hdr(&mut ctx, HEADER_X_FORWARDED_CLIENT_CERT, &bad_san_xfcc);
    assert_eq!(eng.evaluate_request_at_unix(trusted, &mut ctx, 1000), None);
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::BlockedSanDenied
    );

    ctx.get_mut_request().set_path("/admin/panel".to_owned());
    let admin_xfcc: String = format!(
        "Hash={FP_A};Subject=\"CN=admin-cli,OU=payments\";URI=spiffe://admin.mesh/op;DNS=admin.internal"
    );
    set_req_hdr(&mut ctx, HEADER_X_FORWARDED_CLIENT_CERT, &admin_xfcc);
    assert_eq!(
        eng.evaluate_request_at_unix(trusted, &mut ctx, 1000),
        Some(Status::Continue)
    );
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_matched_route(),
        "admin_pin"
    );

    let st: MtlsGuardStats = eng.stats();
    assert!(st.get_total_requests() > 10);
    assert!(st.get_blocked_revoked() >= 1);
    assert!(st.get_blocked_expired() >= 1);
    assert!(st.get_blocked_untrusted_proxy() >= 1);
    assert!(st.get_spoofed_headers_stripped() >= 1);
    assert!(st.get_identity_headers_propagated() >= 1);
}

#[test]
fn test_nginx_headers_modes_optional_cert_and_large_collections() {
    let mut cfg_nginx: MtlsGuardConfig = MtlsGuardConfig::nginx_ingress_client_cert()
        .with_allowed_cn("client-cn")
        .with_allowed_ou("eng")
        .with_allowed_issuer("CN=CorpCA");
    cfg_nginx.set_check_expiration(false);
    let eng_nginx: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_nginx).unwrap();

    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/v1/data".to_owned());
    set_req_hdr(&mut ctx, HEADER_X_SSL_CLIENT_VERIFY, "SUCCESS");
    set_req_hdr(&mut ctx, HEADER_X_SSL_CLIENT_S_DN, "CN=client-cn,OU=eng");
    set_req_hdr(&mut ctx, HEADER_X_SSL_CLIENT_I_DN, "CN=CorpCA");
    set_req_hdr(&mut ctx, HEADER_X_SSL_CLIENT_FINGERPRINT, FP_A);
    assert_eq!(
        eng_nginx.evaluate_request_sync(None, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::AllowedSubjectMatch
    );
    assert_eq!(
        ctx.get_request()
            .try_get_header_back(HEADER_X_CLIENT_IDENTITY)
            .as_deref(),
        Some("client-cn")
    );

    set_req_hdr(&mut ctx, HEADER_X_SSL_CLIENT_VERIFY, "NONE");
    assert_eq!(eng_nginx.evaluate_request_sync(None, &mut ctx), None);
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::BlockedMissingCert
    );

    set_req_hdr(
        &mut ctx,
        HEADER_X_SSL_CLIENT_VERIFY,
        "FAILED:unable to verify",
    );
    assert_eq!(eng_nginx.evaluate_request_sync(None, &mut ctx), None);
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx).unwrap().get_decision(),
        MtlsGuardDecision::BlockedVerifyFailed
    );

    let mut ctx_no_ver: Context = Context::default();
    ctx_no_ver.get_mut_request().set_path("/v1/data".to_owned());
    set_req_hdr(
        &mut ctx_no_ver,
        HEADER_X_SSL_CLIENT_S_DN,
        "CN=client-cn,OU=eng",
    );
    set_req_hdr(&mut ctx_no_ver, HEADER_X_SSL_CLIENT_I_DN, "CN=CorpCA");
    assert_eq!(
        eng_nginx.evaluate_request_sync(None, &mut ctx_no_ver),
        Some(Status::Continue)
    );

    let mut cfg_opt: MtlsGuardConfig = MtlsGuardConfig::spiffe_service_mesh();
    cfg_opt.set_require_client_cert(false);
    cfg_opt.set_accept_nginx_ssl_headers(true);
    cfg_opt.set_strip_untrusted_client_cert_headers(false);
    let eng_opt: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_opt).unwrap();
    let mut ctx_opt: Context = Context::default();
    ctx_opt.get_mut_request().set_path("/open".to_owned());
    assert_eq!(
        eng_opt.evaluate_request_sync(
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            &mut ctx_opt
        ),
        Some(Status::Continue)
    );
    set_req_hdr(&mut ctx_opt, HEADER_X_SSL_CLIENT_VERIFY, "NONE");
    assert_eq!(
        eng_opt.evaluate_request_sync(Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), &mut ctx_opt),
        Some(Status::Continue)
    );
    ctx_opt.get_mut_request().get_mut_headers().clear();
    assert_eq!(
        eng_opt.evaluate_request_sync(Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), &mut ctx_opt),
        Some(Status::Continue)
    );

    let mut cfg_tag: MtlsGuardConfig = MtlsGuardConfig::default();
    cfg_tag.set_mode(MtlsGuardMode::TagOnly);
    cfg_tag.set_enforce_trusted_proxy(false);
    let eng_tag: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_tag).unwrap();
    let mut ctx_tag: Context = Context::default();
    ctx_tag.get_mut_request().set_path("/tag".to_owned());
    assert_eq!(
        eng_tag.evaluate_request_sync(None, &mut ctx_tag),
        Some(Status::Continue)
    );
    assert_eq!(eng_tag.stats().get_blocked_tagged(), 1);
    assert_eq!(eng_tag.apply_response_sync(&mut ctx_tag), Status::Continue);
    assert_eq!(
        ctx_tag
            .get_response()
            .try_get_header_back(HEADER_X_MTLS_STATUS)
            .as_deref(),
        Some("tagged-blocked")
    );

    let eng_mon: MtlsGuardEngine =
        MtlsGuardEngine::from_preset(MtlsGuardPreset::MonitorAudit).unwrap();
    let mut ctx_mon: Context = Context::default();
    ctx_mon.get_mut_request().set_path("/mon".to_owned());
    assert_eq!(
        eng_mon.evaluate_request_sync(None, &mut ctx_mon),
        Some(Status::Continue)
    );
    assert_eq!(eng_mon.stats().get_blocked_monitor_only(), 1);

    let mut cfg_dis: MtlsGuardConfig = MtlsGuardConfig::default();
    cfg_dis.set_enabled(false);
    let eng_dis: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_dis).unwrap();
    let mut ctx_dis: Context = Context::default();
    assert_eq!(
        eng_dis.evaluate_request_sync(None, &mut ctx_dis),
        Some(Status::Continue)
    );
    assert_eq!(eng_dis.apply_response_sync(&mut ctx_dis), Status::Continue);
    assert_eq!(eng_dis.stats().get_allowed_disabled(), 1);

    let mut cfg_san: MtlsGuardConfig =
        MtlsGuardConfig::default().with_allowed_dns_san("edge.internal");
    cfg_san.set_enforce_trusted_proxy(false);
    let eng_san: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_san).unwrap();
    let mut ctx_san: Context = Context::default();
    ctx_san.get_mut_request().set_path("/san".to_owned());
    set_req_hdr(
        &mut ctx_san,
        HEADER_X_FORWARDED_CLIENT_CERT,
        "DNS=edge.internal",
    );
    assert_eq!(
        eng_san.evaluate_request_sync(None, &mut ctx_san),
        Some(Status::Continue)
    );
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx_san).unwrap().get_decision(),
        MtlsGuardDecision::AllowedSanMatch
    );
    assert_eq!(
        ctx_san
            .get_request()
            .try_get_header_back(HEADER_X_CLIENT_IDENTITY)
            .as_deref(),
        Some("edge.internal")
    );

    let mut cfg_pin_only: MtlsGuardConfig =
        MtlsGuardConfig::strict_pinned_fingerprints().with_allowed_fingerprint(FP_A);
    cfg_pin_only.set_propagate_identity_headers(true);
    let eng_pin: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_pin_only).unwrap();
    let mut ctx_pin: Context = Context::default();
    ctx_pin.get_mut_request().set_path("/pin".to_owned());
    set_req_hdr(
        &mut ctx_pin,
        HEADER_X_FORWARDED_CLIENT_CERT,
        &format!("Hash={FP_A}"),
    );
    assert_eq!(
        eng_pin.evaluate_request_sync(None, &mut ctx_pin),
        Some(Status::Continue)
    );
    assert_eq!(
        MtlsGuardPlugin::summary(&ctx_pin).unwrap().get_decision(),
        MtlsGuardDecision::AllowedPinnedFingerprint
    );

    let mut cfg_many: MtlsGuardConfig = MtlsGuardConfig::default();
    cfg_many.set_enforce_trusted_proxy(false);
    cfg_many.set_excluded_paths(Vec::new());
    for i in 0..12 {
        cfg_many = cfg_many.with_excluded_path(format!("/ex{i}"));
    }
    cfg_many = cfg_many
        .with_excluded_prefix("/")
        .with_route_rule(MtlsRouteRule::exact("root_ex", "/"))
        .with_route_rule(MtlsRouteRule::exact("p_ex", "/special"));
    let eng_many: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_many).unwrap();
    let mut ctx_many: Context = Context::default();
    ctx_many.get_mut_request().set_path("/ex5".to_owned());
    assert_eq!(
        eng_many.evaluate_request_sync(None, &mut ctx_many),
        Some(Status::Continue)
    );
    ctx_many.get_mut_request().set_path("/anything".to_owned());
    assert_eq!(
        eng_many.evaluate_request_sync(None, &mut ctx_many),
        Some(Status::Continue)
    );

    let mut cfg_routes: MtlsGuardConfig = MtlsGuardConfig::default();
    cfg_routes.set_enforce_trusted_proxy(false);
    cfg_routes.set_excluded_paths(Vec::new());
    cfg_routes = cfg_routes
        .with_route_rule(MtlsRouteRule::exact("r_root", "/").with_exempt(true))
        .with_route_rule(MtlsRouteRule::exact("r_ex", "/exact").with_exempt(true))
        .with_route_rule(MtlsRouteRule::prefix("p_api", "/api").with_exempt(true));
    let eng_routes: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_routes).unwrap();
    let mut ctx_r: Context = Context::default();
    ctx_r.get_mut_request().set_path("/".to_owned());
    assert_eq!(
        eng_routes.evaluate_request_sync(None, &mut ctx_r),
        Some(Status::Continue)
    );
    ctx_r.get_mut_request().set_path("/exact".to_owned());
    assert_eq!(
        eng_routes.evaluate_request_sync(None, &mut ctx_r),
        Some(Status::Continue)
    );
    ctx_r.get_mut_request().set_path("/api/x".to_owned());
    assert_eq!(
        eng_routes.evaluate_request_sync(None, &mut ctx_r),
        Some(Status::Continue)
    );
    ctx_r.get_mut_request().set_path("/other".to_owned());
    assert_eq!(eng_routes.evaluate_request_sync(None, &mut ctx_r), None);
}

#[test]
fn test_compact_and_large_maps_and_slot_reuse_edges() {
    let mut ctx: Context = Context::default();
    assert!(find_summary_ref(&ctx).is_none());
    assert_eq!(take_reject_pending(&mut ctx), REJECT_KIND_NONE);

    add_unrelated_attr(&mut ctx);
    assert!(find_summary_ref(&ctx).is_none());
    assert_eq!(take_reject_pending(&mut ctx), REJECT_KIND_NONE);

    let fp: [u8; 32] = decode_sha256_hex_simd(FP_A).unwrap();
    let upd: SummaryUpdate<'_> = SummaryUpdate {
        decision: MtlsGuardDecision::AllowedVerified,
        cert_source: MtlsCertSource::EnvoyXfcc,
        blocked: false,
        monitor_only: false,
        enforced: false,
        spoof_stripped: false,
        matched_route: "r1",
        fingerprint: Some(&fp),
        spiffe_id: "spiffe://a/b",
        subject_cn: "cn1",
        subject_ou: "ou1",
        issuer_dn: "iss1",
        dns_san: "san1",
    };
    store_summary_reusing_slot(&mut ctx, upd);
    store_summary_reusing_slot(&mut ctx, upd);
    let mut upd2: SummaryUpdate<'_> = upd;
    upd2.fingerprint = None;
    upd2.matched_route = "r2";
    store_summary_reusing_slot(&mut ctx, upd2);

    let shared_slot: ArcAnySendSync = ctx
        .get_attributes()
        .get(ATTR_SUMMARY_MAP_KEY)
        .unwrap()
        .clone();
    store_summary_reusing_slot(&mut ctx, upd);
    drop(shared_slot);

    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(99u64));
    store_summary_reusing_slot(&mut ctx, upd2);

    store_reject_pending(&mut ctx, REJECT_KIND_UNAUTHENTICATED);
    store_reject_pending(&mut ctx, REJECT_KIND_FORBIDDEN);
    let shared_rej: ArcAnySendSync = ctx
        .get_attributes()
        .get(ATTR_REJECT_PENDING_KEY)
        .unwrap()
        .clone();
    assert_eq!(take_reject_pending(&mut ctx), REJECT_KIND_FORBIDDEN);
    drop(shared_rej);
    store_reject_pending(&mut ctx, REJECT_KIND_UNAUTHENTICATED);
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_REJECT_PENDING_KEY.to_owned(), Arc::new(99u64));
    assert_eq!(take_reject_pending(&mut ctx), REJECT_KIND_NONE);
    store_reject_pending(&mut ctx, REJECT_KIND_UNAUTHENTICATED);
    assert_eq!(take_reject_pending(&mut ctx), REJECT_KIND_UNAUTHENTICATED);

    for i in 0..24 {
        let _: Option<ArcAnySendSync> = ctx
            .get_mut_attributes()
            .insert(format!("k_{i}"), Arc::new(i as u64));
    }
    assert!(find_summary_ref(&ctx).is_some());
    store_summary_reusing_slot(&mut ctx, upd);
    store_reject_pending(&mut ctx, REJECT_KIND_FORBIDDEN);
    assert_eq!(take_reject_pending(&mut ctx), REJECT_KIND_FORBIDDEN);

    let req_h: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
    set_request_header_in_place(req_h, "x-a", "v1");
    set_request_header_in_place(req_h, "x-mtls-status", "v1");
    set_request_header_in_place(req_h, "x-mtls-status", "v1");
    set_request_header_in_place(req_h, "x-mtls-status", "v2");
    req_h.insert("x-empty".to_owned(), VecDeque::new());
    set_request_header_in_place(req_h, "x-empty", "filled");
    req_h.insert("X-Mixed".to_owned(), VecDeque::from(["old".to_owned()]));
    set_request_header_in_place(req_h, "x-mixed", "new");
    for i in 0..24 {
        set_request_header_in_place(req_h, &format!("x-bulk-{i}"), "val");
    }
    set_request_header_in_place(req_h, "x-mtls-status", "v2");
    set_request_header_in_place(req_h, "x-mtls-status", "v3");
    req_h.insert("X-Big-Mixed".to_owned(), VecDeque::from(["old".to_owned()]));
    set_request_header_in_place(req_h, "x-big-mixed", "new");

    let resp_h: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
    set_response_header_in_place(resp_h, "x-mtls-status", "ok");
    set_response_header_in_place(resp_h, "x-other", "1");
    set_response_header_in_place(resp_h, "x-mtls-status", "ok");
    set_response_header_in_place(resp_h, "x-mtls-status", "changed");
    resp_h.insert("x-empty".to_owned(), VecDeque::new());
    set_response_header_in_place(resp_h, "x-empty", "filled");
    resp_h.insert("X-Mixed".to_owned(), VecDeque::from(["old".to_owned()]));
    set_response_header_in_place(resp_h, "x-mixed", "new");
    for i in 0..24 {
        set_response_header_in_place(resp_h, &format!("x-bulk-{i}"), "val");
    }
    set_response_header_in_place(resp_h, "x-mtls-status", "changed");
    set_response_header_in_place(resp_h, "x-mtls-status", "final");
    resp_h.insert("X-Big-Mixed".to_owned(), VecDeque::from(["old".to_owned()]));
    set_response_header_in_place(resp_h, "x-big-mixed", "new");

    assert!(is_client_cert_header_name("X-SSL-Client-S-DN"));
    assert!(is_client_cert_header_name("X-SSL-Client-I-DN"));
    assert!(is_client_cert_header_name("X-SSL-Client-Verify"));
    assert!(is_client_cert_header_name("X-SSL-Client-Not-After"));
    assert!(is_client_cert_header_name("X-Forwarded-Client-Cert"));
    assert!(is_client_cert_header_name("X-SSL-Client-Fingerprint"));
    assert!(!is_client_cert_header_name("X-Other"));
    set_resp_hdr(&mut ctx, "x-test", "1");
    let mut ctx_empty_hdr: Context = Context::default();
    ctx_empty_hdr
        .get_mut_request()
        .get_mut_headers()
        .insert(HEADER_X_FORWARDED_CLIENT_CERT.to_owned(), VecDeque::new());
    assert!(
        !extract_cert_headers_single_pass(ctx_empty_hdr.get_request().get_headers())
            .has_any_cert_header
    );
}

#[tokio::test]
async fn test_hooks_singleton_and_http1_wire_rejection() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    let mut ctx_pre: Context = Context::default();
    let client_pre: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (_srv_pre, _) = listener.accept().await.unwrap();
    let mut stream_pre: Stream = Stream::new(client_pre, RequestConfig::default(), false);
    if MtlsGuardPlugin::get().is_none() {
        assert_eq!(
            MtlsGuardRequestHook::try_handle_sync(&mut stream_pre, &mut ctx_pre),
            Some(Status::Continue)
        );
        let h_req: MtlsGuardRequestHook =
            MtlsGuardRequestHook::new(&mut stream_pre, &mut ctx_pre).await;
        assert_eq!(
            h_req.handle(&mut stream_pre, &mut ctx_pre).await,
            Status::Continue
        );
        assert_eq!(
            MtlsGuardResponseHook::try_handle_sync(&mut stream_pre, &mut ctx_pre),
            Some(Status::Continue)
        );
        let h_resp: MtlsGuardResponseHook =
            MtlsGuardResponseHook::new(&mut stream_pre, &mut ctx_pre).await;
        assert_eq!(
            h_resp.handle(&mut stream_pre, &mut ctx_pre).await,
            Status::Continue
        );
        assert!(MtlsGuardPlugin::stats().is_none());
    }

    let cfg: MtlsGuardConfig = MtlsGuardConfig::spiffe_service_mesh()
        .with_allowed_fingerprint(FP_A)
        .with_revoked_fingerprint(FP_B);
    let _: Result<&'static MtlsGuardEngine, MtlsGuardError> = MtlsGuardPlugin::init(cfg);
    assert!(matches!(
        MtlsGuardPlugin::init_preset(MtlsGuardPreset::MonitorAudit),
        Err(MtlsGuardError::AlreadyInitialized)
    ));
    assert!(MtlsGuardPlugin::stats().is_some());

    let client_401: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (mut srv_401, _) = listener.accept().await.unwrap();
    let mut stream_401: Stream = Stream::new(client_401, RequestConfig::default(), false);
    let mut ctx_401: Context = Context::default();
    ctx_401
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/secure".to_owned());
    assert_eq!(
        MtlsGuardRequestHook::try_handle_sync(&mut stream_401, &mut ctx_401),
        None
    );
    let h1: MtlsGuardRequestHook = MtlsGuardRequestHook::new(&mut stream_401, &mut ctx_401).await;
    assert_eq!(
        h1.handle(&mut stream_401, &mut ctx_401).await,
        Status::Reject
    );
    let mut buf: Vec<u8> = vec![0u8; 512];
    let n: usize = srv_401.read(&mut buf).await.unwrap();
    let wire_401: String = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(wire_401.starts_with("HTTP/1.1 401 Unauthorized"));
    assert!(wire_401.contains("X-Mtls-Status: blocked"));

    let client_403_head: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (mut srv_403, _) = listener.accept().await.unwrap();
    let mut stream_403: Stream = Stream::new(client_403_head, RequestConfig::default(), false);
    let mut ctx_403: Context = Context::default();
    ctx_403
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/secure".to_owned());
    set_req_hdr(
        &mut ctx_403,
        HEADER_X_FORWARDED_CLIENT_CERT,
        &format!("Hash={FP_B}"),
    );
    let h2: MtlsGuardRequestHook = MtlsGuardRequestHook::new(&mut stream_403, &mut ctx_403).await;
    assert_eq!(
        h2.handle(&mut stream_403, &mut ctx_403).await,
        Status::Reject
    );
    let n2: usize = srv_403.read(&mut buf).await.unwrap();
    let wire_403: String = String::from_utf8_lossy(&buf[..n2]).into_owned();
    assert!(wire_403.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(wire_403.ends_with("\r\n\r\n"));

    let client_401_head: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (mut srv_401_h, _) = listener.accept().await.unwrap();
    let mut stream_401_h: Stream = Stream::new(client_401_head, RequestConfig::default(), false);
    let mut ctx_401_h: Context = Context::default();
    ctx_401_h
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/secure".to_owned());
    let h3: MtlsGuardRequestHook =
        MtlsGuardRequestHook::new(&mut stream_401_h, &mut ctx_401_h).await;
    assert_eq!(
        h3.handle(&mut stream_401_h, &mut ctx_401_h).await,
        Status::Reject
    );
    let n3: usize = srv_401_h.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n3]).starts_with("HTTP/1.1 401 Unauthorized"));

    let client_403_get: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (mut srv_403_g, _) = listener.accept().await.unwrap();
    let mut stream_403_g: Stream = Stream::new(client_403_get, RequestConfig::default(), false);
    let mut ctx_403_g: Context = Context::default();
    ctx_403_g
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/secure".to_owned());
    set_req_hdr(
        &mut ctx_403_g,
        HEADER_X_FORWARDED_CLIENT_CERT,
        &format!("Hash={FP_B}"),
    );
    let h4: MtlsGuardRequestHook =
        MtlsGuardRequestHook::new(&mut stream_403_g, &mut ctx_403_g).await;
    assert_eq!(
        h4.handle(&mut stream_403_g, &mut ctx_403_g).await,
        Status::Reject
    );
    let n4: usize = srv_403_g.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n4]).starts_with("HTTP/1.1 403 Forbidden"));

    let client_ok: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (_srv_ok, _) = listener.accept().await.unwrap();
    let mut stream_ok: Stream = Stream::new(client_ok, RequestConfig::default(), false);
    let mut ctx_ok: Context = Context::default();
    ctx_ok
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/secure".to_owned());
    set_req_hdr(
        &mut ctx_ok,
        HEADER_X_FORWARDED_CLIENT_CERT,
        &format!("Hash={FP_A}"),
    );
    let h5: MtlsGuardRequestHook = MtlsGuardRequestHook::new(&mut stream_ok, &mut ctx_ok).await;
    assert_eq!(
        h5.handle(&mut stream_ok, &mut ctx_ok).await,
        Status::Continue
    );
    let hr: MtlsGuardResponseHook = MtlsGuardResponseHook::new(&mut stream_ok, &mut ctx_ok).await;
    assert_eq!(
        hr.handle(&mut stream_ok, &mut ctx_ok).await,
        Status::Continue
    );
    assert_eq!(
        ctx_ok
            .get_response()
            .try_get_header_back(HEADER_X_MTLS_STATUS)
            .as_deref(),
        Some("verified-pinned")
    );

    let mut cfg_h2: MtlsGuardConfig = MtlsGuardConfig::spiffe_service_mesh();
    cfg_h2.set_emit_status_header(false);
    let eng_h2: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_h2).unwrap();
    for (kind, method) in [
        (REJECT_KIND_UNAUTHENTICATED, Method::Get),
        (REJECT_KIND_FORBIDDEN, Method::Head),
    ] {
        let cli: TcpStream = TcpStream::connect(addr).await.unwrap();
        let (_srv, _) = listener.accept().await.unwrap();
        let mut s_h2: Stream = Stream::new(cli, RequestConfig::default(), false);
        let mut c_h2: Context = Context::default();
        c_h2.get_mut_request()
            .set_version(HttpVersion::Http2)
            .set_method(method);
        eng_h2.send_reject(&mut s_h2, &mut c_h2, kind).await;
    }
    let eng_h2_hdr: MtlsGuardEngine =
        MtlsGuardEngine::from_preset(MtlsGuardPreset::EnvoyXfccZeroTrust).unwrap();
    let cli_hdr: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (_srv_hdr, _) = listener.accept().await.unwrap();
    let mut s_h2_hdr: Stream = Stream::new(cli_hdr, RequestConfig::default(), false);
    let mut c_h2_hdr: Context = Context::default();
    c_h2_hdr
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_method(Method::Get);
    eng_h2_hdr
        .send_reject(&mut s_h2_hdr, &mut c_h2_hdr, REJECT_KIND_FORBIDDEN)
        .await;
    assert_eq!(
        c_h2_hdr
            .get_response()
            .try_get_header_back(HEADER_X_MTLS_STATUS)
            .as_deref(),
        Some("blocked")
    );
    assert_eq!(eng_h2.apply_response_sync(&mut c_h2_hdr), Status::Continue);
    let mut c_no_sum: Context = Context::default();
    assert_eq!(
        eng_h2_hdr.apply_response_sync(&mut c_no_sum),
        Status::Continue
    );
}

#[test]
fn test_mtls_guard_remaining_branch_edges() {
    assert!(normalize_path_rule("").is_err());
    let dir16_mix: CompiledProxyCidrs = compile_proxy_cidrs(&[
        "10.5.0.0/17".to_owned(),
        "10.5.192.0/18".to_owned(),
        "10.6.0.0/16".to_owned(),
    ])
    .unwrap();
    assert!(proxy_cidr_contains(
        &dir16_mix,
        IpAddr::V4(Ipv4Addr::new(10, 6, 1, 1))
    ));
    assert!(proxy_cidr_contains(
        &dir16_mix,
        IpAddr::V4(Ipv4Addr::new(10, 5, 192, 1))
    ));
    assert!(!proxy_cidr_contains(
        &dir16_mix,
        IpAddr::V6("::ffff:8.8.8.8".parse::<Ipv6Addr>().unwrap())
    ));

    let p_edge: ParsedXfcc<'_> = parse_xfcc_header(
        "\tBy=a;By=b;Xx=1;URI=spiffe://a/b;URI=spiffe://c/d;DNS=d1;DNS=d2;Foo=3;Cert=c1;Cert=c2;Subject=\"s1\"\t;Subject=\"s2\";Unknown=7;Val=",
    );
    assert!(!p_edge.malformed);
    assert_eq!(p_edge.by, Some("a"));
    assert!(parse_xfcc_header("Subject=\"abc\\").malformed);
    assert_eq!(parse_xfcc_header("Key=").hash, None);

    let mut ctx_hdrs: Context = Context::default();
    set_req_hdr(&mut ctx_hdrs, "x-17-char-unknown", "v");
    set_req_hdr(&mut ctx_hdrs, "x-19-char-unknown-1", "v");
    set_req_hdr(&mut ctx_hdrs, "x-22-char-unknown-1234", "v");
    set_req_hdr(&mut ctx_hdrs, "x-23-char-unknown-12345", "v");
    set_req_hdr(&mut ctx_hdrs, "x-24-char-unknown-123456", "v");
    assert!(
        !extract_cert_headers_single_pass(ctx_hdrs.get_request().get_headers()).has_any_cert_header
    );

    let req_h: &mut RequestHeaders = ctx_hdrs.get_mut_request().get_mut_headers();
    for i in 0..24 {
        set_request_header_in_place(req_h, &format!("x-pad-{i}"), "1");
    }
    req_h.insert("x-big-empty".to_owned(), VecDeque::new());
    set_request_header_in_place(req_h, "x-big-empty", "filled");
    let resp_h: &mut ResponseHeaders = ctx_hdrs.get_mut_response().get_mut_headers();
    for i in 0..24 {
        set_response_header_in_place(resp_h, &format!("x-rpad-{i}"), "1");
    }
    resp_h.insert("x-rbig-empty".to_owned(), VecDeque::new());
    set_response_header_in_place(resp_h, "x-rbig-empty", "filled");

    store_reject_pending(&mut ctx_hdrs, REJECT_KIND_UNAUTHENTICATED);
    let shared_r: ArcAnySendSync = Arc::clone(
        ctx_hdrs
            .get_attributes()
            .get(ATTR_REJECT_PENDING_KEY)
            .unwrap(),
    );
    store_reject_pending(&mut ctx_hdrs, REJECT_KIND_FORBIDDEN);
    drop(shared_r);

    let ids: Box<[Box<str>]> = Box::from([Box::from("abc"), Box::from("def")]);
    assert!(!matches_identity_list("xyz", length_mask_bit(3), &ids));

    let scope: CompiledPolicyScope = CompiledPolicyScope::compile(
        false,
        &[],
        &["spiffe://prod.mesh/ns/a".to_owned()],
        &[],
        &[],
        &[],
        &[],
    )
    .unwrap();
    assert!(!scope.matches_spiffe("spiffe://"));
    assert!(!scope.matches_spiffe("spiffe://prod.mesh/ns/b"));

    let mut cfg_root_pref_only: MtlsGuardConfig = MtlsGuardConfig::default();
    cfg_root_pref_only.set_excluded_paths(Vec::new());
    cfg_root_pref_only = cfg_root_pref_only
        .with_excluded_prefix("/")
        .with_excluded_prefix("/bb")
        .with_excluded_prefix("/aa");
    let eng_rpo: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_root_pref_only).unwrap();
    let mut ctx_rpo: Context = Context::default();
    ctx_rpo.get_mut_request().set_path("/".to_owned());
    assert_eq!(
        eng_rpo.evaluate_request_sync(None, &mut ctx_rpo),
        Some(Status::Continue)
    );

    let mut cfg_big_ex: MtlsGuardConfig = MtlsGuardConfig::default();
    cfg_big_ex.set_excluded_paths(Vec::new());
    cfg_big_ex.set_enforce_trusted_proxy(false);
    for i in 0..10 {
        cfg_big_ex = cfg_big_ex.with_excluded_path(format!("/path{i}"));
    }
    let eng_big_ex: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_big_ex).unwrap();
    let mut ctx_big_ex: Context = Context::default();
    ctx_big_ex.get_mut_request().set_path("/pathZ".to_owned());
    assert_eq!(
        eng_big_ex.evaluate_request_sync(None, &mut ctx_big_ex),
        None
    );

    let mut cfg_rp: MtlsGuardConfig = MtlsGuardConfig::default();
    cfg_rp.set_excluded_paths(Vec::new());
    cfg_rp.set_enforce_trusted_proxy(false);
    cfg_rp.set_propagate_identity_headers(false);
    let mut r_custom: MtlsRouteRule = MtlsRouteRule::prefix("r_b", "/bb");
    r_custom.set_allowed_ous(vec!["ou1".to_owned()]);
    r_custom.set_allowed_issuers(vec!["CN=Iss".to_owned()]);
    cfg_rp = cfg_rp
        .with_route_rule(MtlsRouteRule::exact("r_ex", "/ex1").with_exempt(true))
        .with_route_rule(r_custom)
        .with_route_rule(MtlsRouteRule::prefix("r_a", "/aa").with_exempt(true))
        .with_route_rule(MtlsRouteRule::prefix("r_root", "/").with_exempt(true));
    let eng_rp: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_rp).unwrap();
    let mut ctx_rp: Context = Context::default();
    ctx_rp.get_mut_request().set_path("/".to_owned());
    assert_eq!(
        eng_rp.evaluate_request_sync(None, &mut ctx_rp),
        Some(Status::Continue)
    );
    ctx_rp.get_mut_request().set_path("/ex2".to_owned());
    assert_eq!(
        eng_rp.evaluate_request_sync(None, &mut ctx_rp),
        Some(Status::Continue)
    );
    ctx_rp.get_mut_request().set_path("/zz".to_owned());
    assert_eq!(
        eng_rp.evaluate_request_sync(None, &mut ctx_rp),
        Some(Status::Continue)
    );

    let mut cfg_empty_proxy: MtlsGuardConfig = MtlsGuardConfig::default();
    cfg_empty_proxy.set_trusted_proxy_cidrs(Vec::new());
    cfg_empty_proxy.set_propagate_identity_headers(false);
    cfg_empty_proxy.set_accept_nginx_ssl_headers(true);
    let eng_ep: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_empty_proxy).unwrap();
    let mut ctx_ep: Context = Context::default();
    ctx_ep.get_mut_request().set_path("/x".to_owned());
    set_req_hdr(&mut ctx_ep, HEADER_X_FORWARDED_CLIENT_CERT, "   ");
    assert_eq!(eng_ep.evaluate_request_sync(None, &mut ctx_ep), None);
    set_req_hdr(&mut ctx_ep, HEADER_X_FORWARDED_CLIENT_CERT, "By=only");
    assert_eq!(eng_ep.evaluate_request_sync(None, &mut ctx_ep), None);
    set_req_hdr(
        &mut ctx_ep,
        HEADER_X_FORWARDED_CLIENT_CERT,
        "URI=spiffe://x/y",
    );
    assert_eq!(
        eng_ep.evaluate_request_sync(None, &mut ctx_ep),
        Some(Status::Continue)
    );
    set_req_hdr(
        &mut ctx_ep,
        HEADER_X_FORWARDED_CLIENT_CERT,
        "Subject=\"CN=a\"",
    );
    assert_eq!(
        eng_ep.evaluate_request_sync(None, &mut ctx_ep),
        Some(Status::Continue)
    );
    set_req_hdr(&mut ctx_ep, HEADER_X_FORWARDED_CLIENT_CERT, "Cert=pem");
    assert_eq!(
        eng_ep.evaluate_request_sync(None, &mut ctx_ep),
        Some(Status::Continue)
    );
    ctx_ep.get_mut_request().get_mut_headers().clear();
    set_req_hdr(&mut ctx_ep, HEADER_X_SSL_CLIENT_FINGERPRINT, FP_A);
    assert_eq!(
        eng_ep.evaluate_request_sync(None, &mut ctx_ep),
        Some(Status::Continue)
    );

    let mut cfg_untr_nostrip: MtlsGuardConfig = MtlsGuardConfig::spiffe_service_mesh();
    cfg_untr_nostrip.set_strip_untrusted_client_cert_headers(false);
    cfg_untr_nostrip.set_require_client_cert(false);
    let eng_untr: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_untr_nostrip).unwrap();
    let mut ctx_untr: Context = Context::default();
    ctx_untr.get_mut_request().set_path("/x".to_owned());
    set_req_hdr(&mut ctx_untr, HEADER_X_FORWARDED_CLIENT_CERT, "Cert=pem");
    assert_eq!(
        eng_untr.evaluate_request_sync(
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            &mut ctx_untr
        ),
        None
    );

    let mut cfg_ou_only: MtlsGuardConfig = MtlsGuardConfig::default().with_allowed_ou("eng");
    cfg_ou_only.set_enforce_trusted_proxy(false);
    let eng_ou: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_ou_only).unwrap();
    let mut ctx_ou: Context = Context::default();
    ctx_ou.get_mut_request().set_path("/x".to_owned());
    set_req_hdr(
        &mut ctx_ou,
        HEADER_X_FORWARDED_CLIENT_CERT,
        "Subject=\"OU=eng\"",
    );
    assert_eq!(
        eng_ou.evaluate_request_sync(None, &mut ctx_ou),
        Some(Status::Continue)
    );
    set_req_hdr(
        &mut ctx_ou,
        HEADER_X_FORWARDED_CLIENT_CERT,
        "Subject=\"CN=only\"",
    );
    assert_eq!(eng_ou.evaluate_request_sync(None, &mut ctx_ou), None);

    let mut cfg_iss_only: MtlsGuardConfig = MtlsGuardConfig::default().with_allowed_issuer("CN=CA");
    cfg_iss_only.set_enforce_trusted_proxy(false);
    let eng_iss: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_iss_only).unwrap();
    let mut ctx_iss: Context = Context::default();
    ctx_iss.get_mut_request().set_path("/x".to_owned());
    set_req_hdr(&mut ctx_iss, HEADER_X_FORWARDED_CLIENT_CERT, "Cert=pem");
    assert_eq!(eng_iss.evaluate_request_sync(None, &mut ctx_iss), None);
    set_req_hdr(&mut ctx_iss, HEADER_X_SSL_CLIENT_I_DN, "CN=CA");
    assert_eq!(
        eng_iss.evaluate_request_sync(None, &mut ctx_iss),
        Some(Status::Continue)
    );

    let mut cfg_empty_checks: MtlsGuardConfig =
        MtlsGuardConfig::default().with_allowed_spiffe_rule("spiffe://a/b");
    cfg_empty_checks.set_enforce_trusted_proxy(false);
    let eng_ec1: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_empty_checks).unwrap();
    let mut ctx_ec: Context = Context::default();
    ctx_ec.get_mut_request().set_path("/x".to_owned());
    set_req_hdr(&mut ctx_ec, HEADER_X_FORWARDED_CLIENT_CERT, "Cert=pem");
    assert_eq!(eng_ec1.evaluate_request_sync(None, &mut ctx_ec), None);

    let mut cfg_cn_req: MtlsGuardConfig = MtlsGuardConfig::default().with_allowed_cn("c");
    cfg_cn_req.set_enforce_trusted_proxy(false);
    let eng_cn_req: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_cn_req).unwrap();
    assert_eq!(eng_cn_req.evaluate_request_sync(None, &mut ctx_ec), None);

    let mut cfg_san_req: MtlsGuardConfig = MtlsGuardConfig::default().with_allowed_dns_san("s");
    cfg_san_req.set_enforce_trusted_proxy(false);
    let eng_san_req: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_san_req).unwrap();
    assert_eq!(eng_san_req.evaluate_request_sync(None, &mut ctx_ec), None);

    let ids_diff_len: Box<[Box<str>]> = Box::from([Box::from("a"), Box::from("abc")]);
    assert!(matches_identity_list(
        "abc",
        length_mask_bit(1) | length_mask_bit(3),
        &ids_diff_len
    ));

    let mut cfg_noroot_r: MtlsGuardConfig = MtlsGuardConfig::default()
        .with_route_rule(MtlsRouteRule::prefix("p1", "/api").with_exempt(true));
    cfg_noroot_r.set_excluded_paths(Vec::new());
    cfg_noroot_r.set_enforce_trusted_proxy(false);
    let eng_noroot_r: MtlsGuardEngine = MtlsGuardEngine::compile(cfg_noroot_r).unwrap();
    let mut ctx_nr: Context = Context::default();
    ctx_nr.get_mut_request().set_path("/".to_owned());
    assert_eq!(eng_noroot_r.evaluate_request_sync(None, &mut ctx_nr), None);

    let eng_untr_req: MtlsGuardEngine =
        MtlsGuardEngine::from_preset(MtlsGuardPreset::EnvoyXfccZeroTrust).unwrap();
    let mut ctx_untr_no_hdr: Context = Context::default();
    ctx_untr_no_hdr
        .get_mut_request()
        .set_path("/secure".to_owned());
    assert_eq!(
        eng_untr_req.evaluate_request_sync(
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))),
            &mut ctx_untr_no_hdr,
        ),
        None
    );
    let mut mapped_v4_only: CompiledProxyCidrs =
        compile_proxy_cidrs(&["10.5.1.0/24".to_owned()]).unwrap();
    assert!(proxy_cidr_contains(
        &mapped_v4_only,
        IpAddr::V6("::ffff:10.5.1.9".parse::<Ipv6Addr>().unwrap())
    ));
    assert!(!proxy_cidr_contains(
        &mapped_v4_only,
        IpAddr::V6("::ffff:10.5.2.9".parse::<Ipv6Addr>().unwrap())
    ));
    mapped_v4_only.ipv6_ranges = Box::from([(1u128, 2u128)]);
    assert!(!proxy_cidr_contains(
        &mapped_v4_only,
        IpAddr::V6("::ffff:10.5.2.9".parse::<Ipv6Addr>().unwrap())
    ));
    assert!(!proxy_cidr_contains(
        &mapped_v4_only,
        IpAddr::V6("::ffff:10.5.0.1".parse::<Ipv6Addr>().unwrap())
    ));
    let v6_no_v4: CompiledProxyCidrs = compile_proxy_cidrs(&["fd00::/8".to_owned()]).unwrap();
    assert!(!proxy_cidr_contains(
        &v6_no_v4,
        IpAddr::V6("::ffff:10.5.1.9".parse::<Ipv6Addr>().unwrap())
    ));
}
